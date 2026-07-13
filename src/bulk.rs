//! Bounded-memory external sorting for RocksDB external-SST ingestion.

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use rocksdb::{Options, SstFileWriter};

use crate::error::{Error, Result};
use crate::validity::ValiditySummary;

const RUN_HEADER_BYTES: usize = 8;
const MAX_RUN_RECORD_BYTES: usize = 64 * 1024 * 1024;
const MAX_MERGE_FAN_IN: usize = 64;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub(crate) enum BulkColumn {
    CertificateMetadata = 0,
    CertificateDer = 1,
    ExactName = 2,
    SuffixName = 3,
    SuffixValidityHierarchy = 4,
    CtEntry = 5,
}

impl BulkColumn {
    pub(crate) const ALL: [Self; 6] = [
        Self::CertificateMetadata,
        Self::CertificateDer,
        Self::ExactName,
        Self::SuffixName,
        Self::SuffixValidityHierarchy,
        Self::CtEntry,
    ];

    pub(crate) fn ordinal(self) -> usize {
        self as usize
    }

    pub(crate) fn from_ordinal(ordinal: usize) -> Option<Self> {
        Self::ALL.get(ordinal).copied()
    }

    pub(crate) fn stem(self) -> &'static str {
        match self {
            Self::CertificateMetadata => "certificate-meta",
            Self::CertificateDer => "certificate-der",
            Self::ExactName => "name-exact",
            Self::SuffixName => "name-suffix",
            Self::SuffixValidityHierarchy => "name-suffix-validity-hierarchy",
            Self::CtEntry => "ct-entry",
        }
    }

    pub(crate) fn is_name_index(self) -> bool {
        matches!(self, Self::ExactName | Self::SuffixName)
    }

    fn is_merge_operand(self) -> bool {
        self == Self::SuffixValidityHierarchy
    }
}

#[derive(Debug)]
struct KeyValue {
    key: Vec<u8>,
    value: Vec<u8>,
}

/// Accumulates approximately `memory_limit_bytes` of key/value material,
/// emits sorted runs, and merges those runs into non-overlapping SST files.
pub(crate) struct ExternalSorter {
    root: PathBuf,
    memory_limit_bytes: usize,
    target_sst_bytes: u64,
    buffered_bytes: usize,
    buckets: [Vec<KeyValue>; BulkColumn::ALL.len()],
    run_counts: [usize; BulkColumn::ALL.len()],
}

impl ExternalSorter {
    pub(crate) fn create(
        root: PathBuf,
        memory_limit_bytes: usize,
        target_sst_bytes: u64,
    ) -> Result<Self> {
        if memory_limit_bytes == 0 || target_sst_bytes == 0 {
            return Err(Error::SourceProtocol(
                "bulk sort memory and target SST sizes must be nonzero".to_owned(),
            ));
        }
        fs::create_dir_all(&root)?;
        for column in BulkColumn::ALL {
            fs::create_dir_all(run_directory(&root, column))?;
            fs::create_dir_all(sst_directory(&root, column))?;
        }
        Ok(Self {
            root,
            memory_limit_bytes,
            target_sst_bytes,
            buffered_bytes: 0,
            buckets: std::array::from_fn(|_| Vec::new()),
            run_counts: [0; BulkColumn::ALL.len()],
        })
    }

    pub(crate) fn push(&mut self, column: BulkColumn, key: Vec<u8>, value: Vec<u8>) -> Result<()> {
        let record_bytes = key
            .len()
            .checked_add(value.len())
            .and_then(|size| size.checked_add(RUN_HEADER_BYTES))
            .ok_or_else(|| Error::SourceProtocol("bulk record size overflow".to_owned()))?;
        if key.is_empty() || record_bytes > MAX_RUN_RECORD_BYTES {
            return Err(Error::SourceProtocol(format!(
                "bulk record has {} key bytes and {} value bytes",
                key.len(),
                value.len()
            )));
        }
        self.buffered_bytes = self
            .buffered_bytes
            .checked_add(record_bytes)
            .ok_or_else(|| Error::SourceProtocol("bulk sort memory counter overflow".to_owned()))?;
        self.buckets[column.ordinal()].push(KeyValue { key, value });
        if self.buffered_bytes >= self.memory_limit_bytes {
            self.flush_runs()?;
        }
        Ok(())
    }

    pub(crate) fn finish_runs(&mut self) -> Result<()> {
        self.flush_runs()
    }

    pub(crate) fn merge_column(
        &self,
        column: BulkColumn,
        options: &Options,
    ) -> Result<Vec<PathBuf>> {
        let mut run_paths = sorted_files(&run_directory(&self.root, column), "run")?;
        if run_paths.is_empty() {
            return Ok(Vec::new());
        }

        // A single merge over every run eventually exceeds process file-handle
        // limits at historical-CT cardinality. Reduce in deterministic bounded
        // fan-in passes until the final SST merge opens at most 64 inputs.
        let intermediate_root = self.root.join("merge").join(column.stem());
        let mut pass = 0usize;
        while run_paths.len() > MAX_MERGE_FAN_IN {
            let pass_directory = intermediate_root.join(format!("pass-{pass:06}"));
            fs::create_dir_all(&pass_directory)?;
            let mut next_paths = Vec::with_capacity(run_paths.len().div_ceil(MAX_MERGE_FAN_IN));
            for (group, inputs) in run_paths.chunks(MAX_MERGE_FAN_IN).enumerate() {
                let output = pass_directory.join(format!("group-{group:06}.run"));
                merge_run_group(inputs, &output, column)?;
                next_paths.push(output);
            }
            for path in &run_paths {
                fs::remove_file(path)?;
            }
            run_paths = next_paths;
            pass = pass.checked_add(1).ok_or_else(|| {
                Error::SourceProtocol("external merge pass counter overflow".to_owned())
            })?;
        }

        let mut readers: Vec<_> = run_paths
            .iter()
            .map(RunReader::open)
            .collect::<Result<_>>()?;
        let mut heap = BinaryHeap::new();
        for (reader_index, reader) in readers.iter_mut().enumerate() {
            if let Some(record) = reader.read_record()? {
                heap.push(HeapRecord {
                    reader_index,
                    key: record.key,
                    value: record.value,
                });
            }
        }

        let output_directory = sst_directory(&self.root, column);
        let mut output_paths = Vec::new();
        let mut writer = None;
        let mut last_written_key: Option<Vec<u8>> = None;

        while let Some(first) = heap.pop() {
            let key = first.key;
            let mut value = first.value;
            advance_reader(first.reader_index, &mut readers, &mut heap)?;

            while heap.peek().is_some_and(|next| next.key == key) {
                let duplicate = heap.pop().expect("heap was checked as nonempty");
                coalesce_value(column, &key, &mut value, &duplicate.value)?;
                advance_reader(duplicate.reader_index, &mut readers, &mut heap)?;
            }

            if last_written_key
                .as_ref()
                .is_some_and(|previous| previous >= &key)
            {
                return Err(Error::SourceProtocol(format!(
                    "external sort emitted non-increasing key in {}",
                    column.stem()
                )));
            }
            if writer.is_none() {
                let path = output_directory.join(format!("part-{:06}.sst", output_paths.len()));
                let opened = open_sst_writer(options, &path)?;
                output_paths.push(path);
                writer = Some(opened);
            }
            let active = writer.as_mut().expect("writer was initialized");
            if column.is_merge_operand() {
                active.merge(&key, &value)?;
            } else {
                active.put(&key, &value)?;
            }
            last_written_key = Some(key);
            if active.file_size() >= self.target_sst_bytes {
                active.finish()?;
                writer = None;
            }
        }
        if let Some(mut active) = writer {
            active.finish()?;
        }
        for path in run_paths {
            fs::remove_file(path)?;
        }
        if intermediate_root.exists() {
            fs::remove_dir_all(intermediate_root)?;
        }
        Ok(output_paths)
    }

    fn flush_runs(&mut self) -> Result<()> {
        for column in BulkColumn::ALL {
            let bucket = &mut self.buckets[column.ordinal()];
            if bucket.is_empty() {
                continue;
            }
            bucket.sort_unstable_by(|left, right| left.key.cmp(&right.key));
            let path = run_directory(&self.root, column)
                .join(format!("run-{:06}.run", self.run_counts[column.ordinal()]));
            self.run_counts[column.ordinal()] += 1;
            let mut writer = BufWriter::new(File::create(path)?);
            let mut position = 0usize;
            while position < bucket.len() {
                let key = bucket[position].key.clone();
                let mut value = bucket[position].value.clone();
                position += 1;
                while position < bucket.len() && bucket[position].key == key {
                    coalesce_value(column, &key, &mut value, &bucket[position].value)?;
                    position += 1;
                }
                write_record(&mut writer, &KeyValue { key, value })?;
            }
            writer.flush()?;
            bucket.clear();
        }
        self.buffered_bytes = 0;
        Ok(())
    }
}

pub(crate) fn discover_sst_files(root: &Path, column: BulkColumn) -> Result<Vec<PathBuf>> {
    sorted_files(&sst_directory(root, column), "sst")
}

fn run_directory(root: &Path, column: BulkColumn) -> PathBuf {
    root.join("runs").join(column.stem())
}

fn sst_directory(root: &Path, column: BulkColumn) -> PathBuf {
    root.join("sst").join(column.stem())
}

fn sorted_files(directory: &Path, extension: &str) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    if !directory.exists() {
        return Ok(paths);
    }
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if path.extension().and_then(|value| value.to_str()) == Some(extension) {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

fn write_record(writer: &mut impl Write, record: &KeyValue) -> Result<()> {
    let key_length = u32::try_from(record.key.len())
        .map_err(|_| Error::SourceProtocol("bulk run key exceeds u32 length".to_owned()))?;
    let value_length = u32::try_from(record.value.len())
        .map_err(|_| Error::SourceProtocol("bulk run value exceeds u32 length".to_owned()))?;
    writer.write_all(&key_length.to_be_bytes())?;
    writer.write_all(&value_length.to_be_bytes())?;
    writer.write_all(&record.key)?;
    writer.write_all(&record.value)?;
    Ok(())
}

struct RunReader {
    reader: BufReader<File>,
}

impl RunReader {
    fn open(path: &PathBuf) -> Result<Self> {
        Ok(Self {
            reader: BufReader::new(File::open(path)?),
        })
    }

    fn read_record(&mut self) -> Result<Option<KeyValue>> {
        let mut header = [0_u8; RUN_HEADER_BYTES];
        let first = self.reader.read(&mut header[..1])?;
        if first == 0 {
            return Ok(None);
        }
        self.reader.read_exact(&mut header[1..])?;
        let key_length = u32::from_be_bytes(header[..4].try_into().expect("fixed header")) as usize;
        let value_length =
            u32::from_be_bytes(header[4..].try_into().expect("fixed header")) as usize;
        let total = key_length
            .checked_add(value_length)
            .and_then(|size| size.checked_add(RUN_HEADER_BYTES))
            .ok_or_else(|| Error::SourceProtocol("bulk run record size overflow".to_owned()))?;
        if key_length == 0 || total > MAX_RUN_RECORD_BYTES {
            return Err(Error::SourceProtocol(format!(
                "invalid bulk run record lengths {key_length}/{value_length}"
            )));
        }
        let mut key = vec![0; key_length];
        let mut value = vec![0; value_length];
        self.reader.read_exact(&mut key)?;
        self.reader.read_exact(&mut value)?;
        Ok(Some(KeyValue { key, value }))
    }
}

#[derive(Debug, Eq, PartialEq)]
struct HeapRecord {
    reader_index: usize,
    key: Vec<u8>,
    value: Vec<u8>,
}

impl Ord for HeapRecord {
    fn cmp(&self, other: &Self) -> Ordering {
        // BinaryHeap is a max-heap; reverse key and reader ordering.
        other
            .key
            .cmp(&self.key)
            .then_with(|| other.reader_index.cmp(&self.reader_index))
            .then_with(|| other.value.cmp(&self.value))
    }
}

impl PartialOrd for HeapRecord {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn advance_reader(
    reader_index: usize,
    readers: &mut [RunReader],
    heap: &mut BinaryHeap<HeapRecord>,
) -> Result<()> {
    if let Some(record) = readers[reader_index].read_record()? {
        heap.push(HeapRecord {
            reader_index,
            key: record.key,
            value: record.value,
        });
    }
    Ok(())
}

fn merge_run_group(inputs: &[PathBuf], output: &Path, column: BulkColumn) -> Result<()> {
    let mut readers: Vec<_> = inputs.iter().map(RunReader::open).collect::<Result<_>>()?;
    let mut heap = BinaryHeap::new();
    for (reader_index, reader) in readers.iter_mut().enumerate() {
        if let Some(record) = reader.read_record()? {
            heap.push(HeapRecord {
                reader_index,
                key: record.key,
                value: record.value,
            });
        }
    }

    let mut writer = BufWriter::new(File::create(output)?);
    while let Some(first) = heap.pop() {
        let key = first.key;
        let mut value = first.value;
        advance_reader(first.reader_index, &mut readers, &mut heap)?;
        while heap.peek().is_some_and(|next| next.key == key) {
            let duplicate = heap.pop().expect("heap was checked as nonempty");
            coalesce_value(column, &key, &mut value, &duplicate.value)?;
            advance_reader(duplicate.reader_index, &mut readers, &mut heap)?;
        }
        write_record(&mut writer, &KeyValue { key, value })?;
    }
    writer.flush()?;
    Ok(())
}

fn coalesce_value(
    column: BulkColumn,
    key: &[u8],
    aggregate: &mut Vec<u8>,
    incoming: &[u8],
) -> Result<()> {
    if column.is_merge_operand() {
        let mut summary = ValiditySummary::decode("bulk validity summary", aggregate)?;
        summary.include(ValiditySummary::decode("bulk validity summary", incoming)?);
        *aggregate = summary.encode().to_vec();
        return Ok(());
    }
    if aggregate != incoming {
        return Err(Error::SourceProtocol(format!(
            "external sort found conflicting values for key {} in {}",
            hex::encode(key),
            column.stem()
        )));
    }
    Ok(())
}

fn open_sst_writer<'a>(options: &'a Options, path: &Path) -> Result<SstFileWriter<'a>> {
    if path.exists() {
        fs::remove_file(path)?;
    }
    let writer = SstFileWriter::create(options);
    writer.open(path)?;
    Ok(writer)
}

#[cfg(test)]
mod tests {
    use rocksdb::{DB, IngestExternalFileOptions};

    use super::*;

    #[test]
    fn external_merge_sorts_and_deduplicates_across_runs() {
        let directory = tempfile::tempdir().unwrap();
        let work = directory.path().join("work");
        let mut sorter = ExternalSorter::create(work, 20, 64).unwrap();
        for (key, value) in [
            (b"z".to_vec(), b"3".to_vec()),
            (b"a".to_vec(), b"1".to_vec()),
            (b"m".to_vec(), b"2".to_vec()),
            (b"a".to_vec(), b"1".to_vec()),
        ] {
            sorter
                .push(BulkColumn::CertificateMetadata, key, value)
                .unwrap();
        }
        sorter.finish_runs().unwrap();
        let options = Options::default();
        let ssts = sorter
            .merge_column(BulkColumn::CertificateMetadata, &options)
            .unwrap();
        assert!(!ssts.is_empty());

        let database_path = directory.path().join("db");
        let mut database_options = Options::default();
        database_options.create_if_missing(true);
        let database = DB::open(&database_options, database_path).unwrap();
        let mut ingest = IngestExternalFileOptions::default();
        ingest.set_move_files(false);
        database.ingest_external_file_opts(&ingest, ssts).unwrap();
        assert_eq!(
            database.get(b"a").unwrap().as_deref(),
            Some(b"1".as_slice())
        );
        assert_eq!(
            database.get(b"m").unwrap().as_deref(),
            Some(b"2".as_slice())
        );
        assert_eq!(
            database.get(b"z").unwrap().as_deref(),
            Some(b"3".as_slice())
        );
    }

    #[test]
    fn conflicting_duplicate_values_are_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let mut sorter = ExternalSorter::create(directory.path().join("work"), 1, 64).unwrap();
        sorter
            .push(
                BulkColumn::CertificateMetadata,
                b"same".to_vec(),
                b"first".to_vec(),
            )
            .unwrap();
        sorter
            .push(
                BulkColumn::CertificateMetadata,
                b"same".to_vec(),
                b"second".to_vec(),
            )
            .unwrap();
        sorter.finish_runs().unwrap();
        assert!(
            sorter
                .merge_column(BulkColumn::CertificateMetadata, &Options::default())
                .is_err()
        );
    }

    #[test]
    fn external_merge_bounds_open_runs_with_multiple_passes() {
        let directory = tempfile::tempdir().unwrap();
        let work = directory.path().join("work");
        let mut sorter = ExternalSorter::create(work.clone(), 1, 1_048_576).unwrap();
        for index in (0..MAX_MERGE_FAN_IN + 7).rev() {
            sorter
                .push(
                    BulkColumn::CertificateMetadata,
                    format!("key-{index:04}").into_bytes(),
                    format!("value-{index:04}").into_bytes(),
                )
                .unwrap();
        }
        sorter.finish_runs().unwrap();

        let options = Options::default();
        let ssts = sorter
            .merge_column(BulkColumn::CertificateMetadata, &options)
            .unwrap();
        assert_eq!(ssts.len(), 1);
        assert!(!work.join("merge").join("certificate-meta").exists());

        let mut database_options = Options::default();
        database_options.create_if_missing(true);
        let database = DB::open(&database_options, directory.path().join("db")).unwrap();
        let mut ingest = IngestExternalFileOptions::default();
        ingest.set_move_files(false);
        database.ingest_external_file_opts(&ingest, ssts).unwrap();
        for index in 0..MAX_MERGE_FAN_IN + 7 {
            assert_eq!(
                database
                    .get(format!("key-{index:04}").as_bytes())
                    .unwrap()
                    .as_deref(),
                Some(format!("value-{index:04}").as_bytes())
            );
        }
    }
}
