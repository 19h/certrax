use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use rocksdb::{
    AsColumnFamilyRef, BlockBasedIndexType, BlockBasedOptions, ColumnFamilyDescriptor,
    DBRawIteratorWithThreadMode, DBWithThreadMode, Direction, FlushOptions,
    IngestExternalFileOptions, IteratorMode, MultiThreaded, Options, ReadOptions, SliceTransform,
    SnapshotWithThreadMode, WaitForCompactOptions, WriteBatch, WriteOptions,
};

use crate::bulk::{BulkColumn, ExternalSorter, discover_sst_files};
use crate::domain::NormalizedDnsName;
use crate::error::{Error, Result};
use crate::merkle::MerkleFrontier;
use crate::model::{
    CertificateId, CertificateInput, CertificateMetadata, CtEntry, LogId, StoredCtEntry,
    VerifiedTreeHead,
};
use crate::query::{Query, QueryCursor, QueryPage, QueryResult};
use crate::registry::{Registry, RegistryAuthentication, RegistryProgram};
use crate::stream::ExternalSstConfig;
#[cfg(test)]
use crate::validity::VALIDITY_BUCKET_WIDTH_MS;
use crate::validity::{
    VALIDITY_LEVELS, ValiditySummary, merge_validity_summaries, validity_bucket,
    validity_bucket_at_level, validity_bucket_width_ms,
};

const CF_DEFAULT: &str = "default";
const CF_CERTIFICATE_META: &str = "certificate_meta";
const CF_CERTIFICATE_DER: &str = "certificate_der";
const CF_NAME_EXACT: &str = "name_exact_v1";
const CF_NAME_SUFFIX: &str = "name_suffix_v1";
// The persisted CF name predates the hierarchy; retaining it avoids a costly
// column-family migration. The versioned ready marker defines interpretation.
const CF_NAME_SUFFIX_VALIDITY_HIERARCHY: &str = "name_suffix_validity_day_v1";
const CF_CT_ENTRY: &str = "ct_entry";
const CF_LOG_CURSOR: &str = "log_cursor";
const CF_VERIFIED_HEAD: &str = "verified_head";
const CF_MERKLE_FRONTIER: &str = "merkle_frontier_v1";
const CF_STAGED_ENTRY: &str = "staged_entry_v1";
const CF_STAGING_STATE: &str = "staging_state_v1";
const CF_ISSUER_DER: &str = "issuer_der_v1";
const CF_REGISTRY_SNAPSHOT: &str = "registry_snapshot_v1";
const CF_REGISTRY_AUTHENTICATION: &str = "registry_authentication_v1";
const CF_BULK_PROMOTION: &str = "bulk_promotion_v1";

const ALL_CFS: &[&str] = &[
    CF_DEFAULT,
    CF_CERTIFICATE_META,
    CF_CERTIFICATE_DER,
    CF_NAME_EXACT,
    CF_NAME_SUFFIX,
    CF_NAME_SUFFIX_VALIDITY_HIERARCHY,
    CF_CT_ENTRY,
    CF_LOG_CURSOR,
    CF_VERIFIED_HEAD,
    CF_MERKLE_FRONTIER,
    CF_STAGED_ENTRY,
    CF_STAGING_STATE,
    CF_ISSUER_DER,
    CF_REGISTRY_SNAPSHOT,
    CF_REGISTRY_AUTHENTICATION,
    CF_BULK_PROMOTION,
];

const INDEX_TAIL_LEN: usize = 8 + 8 + 32;
const SCHEMA_VERSION_KEY: &[u8] = b"certrax/schema-version";
const SCHEMA_VERSION: u32 = 1;
const BULK_PROMOTION_KEY: &[u8] = b"active";
const LEGACY_VALIDITY_SUMMARIES_READY_KEY: &[u8] = b"certrax/name-suffix-validity-day-v1-ready";
const VALIDITY_SUMMARIES_READY_KEY: &[u8] = b"certrax/name-suffix-validity-hierarchy-v1-ready";
const VALIDITY_SUMMARIES_READY_VALUE: &[u8] = b"1";
const BULK_STAGING_READ_ENTRIES: usize = 4_096;
const VALIDITY_REBUILD_BATCH_SUMMARIES: usize = 10_000;

#[derive(Clone, Debug)]
pub struct IndexConfig {
    /// Shared uncompressed block cache. The default is 256 MiB.
    pub block_cache_bytes: usize,
    /// Approximate aggregate write-buffer budget across column families.
    pub write_buffer_bytes: usize,
    /// If true, cursor/index commits request an fsync before acknowledgment.
    pub durable_writes: bool,
    /// RocksDB background parallelism (flush and compaction workers).
    pub background_threads: i32,
    /// Maximum number of RocksDB table files held open. A finite default
    /// leaves descriptors available for concurrent HTTP connections and
    /// compaction output even when a database contains many SSTs.
    pub max_open_files: i32,
    /// Per-memtable staging budget; capped by the aggregate write-buffer budget.
    pub staging_write_buffer_bytes: usize,
    /// Target compressed staging SST size.
    pub staging_target_file_bytes: u64,
}

impl Default for IndexConfig {
    fn default() -> Self {
        Self {
            block_cache_bytes: 256 * 1024 * 1024,
            write_buffer_bytes: 512 * 1024 * 1024,
            durable_writes: true,
            background_threads: std::thread::available_parallelism().map_or(4, |parallelism| {
                parallelism.get().min(i32::MAX as usize) as i32
            }),
            max_open_files: 256,
            staging_write_buffer_bytes: 256 * 1024 * 1024,
            staging_target_file_bytes: 256 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CommitOutcome {
    pub entries: usize,
    pub new_certificates: usize,
    pub rejected_dns_names: usize,
    pub next_leaf_index: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct ColumnFamilyMetrics {
    pub name: String,
    pub estimated_keys: u64,
    pub estimated_live_data_bytes: u64,
    pub live_sst_bytes: u64,
    pub total_sst_bytes: u64,
    pub pending_compaction_bytes: u64,
    pub memtable_bytes: u64,
    pub table_reader_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct StorageMetrics {
    pub column_families: Vec<ColumnFamilyMetrics>,
    pub block_cache_capacity_bytes: u64,
    pub block_cache_usage_bytes: u64,
    pub block_cache_pinned_bytes: u64,
    pub sequence_number: u64,
    pub write_stopped: bool,
    pub delayed_write_rate: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub struct LogIngestionProgress {
    pub log_id: LogId,
    /// Entries before this offset were intentionally excluded from ingestion.
    pub start_leaf: u64,
    pub durable_entries: u64,
    pub staged_entries: u64,
    pub target_entries: u64,
    pub has_staging: bool,
    pub root_verified: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize)]
pub struct ValiditySummaryRebuildOutcome {
    pub postings_scanned: u64,
    pub summaries_written: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct StagingState {
    pub base_size: u64,
    pub next_staged: u64,
    pub target_head: VerifiedTreeHead,
    pub frontier: MerkleFrontier,
    pub root_verified: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
enum BulkPromotionPhase {
    Building,
    Ingesting { next_column: usize },
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
struct BulkPromotionState {
    log_id: LogId,
    base_size: u64,
    target_size: u64,
    target_root: [u8; 32],
    work_directory: PathBuf,
    sort_memory_bytes: usize,
    target_sst_bytes: u64,
    phase: BulkPromotionPhase,
}

/// RocksDB allows fully parallel snapshot reads and background compaction. A
/// process-local gate serializes index/cursor changes. Staging batches take
/// shared access plus a per-log stripe, allowing concurrent durable writes
/// without racing a generation change or a same-log compare-and-write.
#[derive(Clone)]
pub struct RocksIndex {
    db: Arc<DBWithThreadMode<MultiThreaded>>,
    writer: Arc<RwLock<()>>,
    staging_writers: Arc<[Mutex<()>; 256]>,
    durable_writes: bool,
    /// True when this handle is a read-only follower of another process's
    /// primary instance, which cannot write and must be caught up explicitly.
    secondary: bool,
}

/// A consistent read position for one query.
///
/// A primary instance pins a RocksDB snapshot, because compaction and
/// concurrent commits would otherwise let the posting scan and the metadata
/// lookups disagree. A secondary instance cannot take a snapshot, and does not
/// need one: its view of the LSM only advances inside
/// [`RocksIndex::catch_up_with_primary`], so plain reads between two catch-ups
/// are already consistent.
enum ReadView<'a> {
    Snapshot(SnapshotWithThreadMode<'a, DBWithThreadMode<MultiThreaded>>),
    Follower(&'a DBWithThreadMode<MultiThreaded>),
}

impl ReadView<'_> {
    fn get_cf(
        &self,
        cf: &impl AsColumnFamilyRef,
        key: impl AsRef<[u8]>,
    ) -> std::result::Result<Option<Vec<u8>>, rocksdb::Error> {
        match self {
            Self::Snapshot(snapshot) => snapshot.get_cf(cf, key),
            Self::Follower(db) => db.get_cf(cf, key),
        }
    }

    fn multi_get_cf<'b, K, I, W>(
        &self,
        keys_cf: I,
    ) -> Vec<std::result::Result<Option<Vec<u8>>, rocksdb::Error>>
    where
        K: AsRef<[u8]>,
        I: IntoIterator<Item = (&'b W, K)>,
        W: AsColumnFamilyRef + 'b,
    {
        match self {
            Self::Snapshot(snapshot) => snapshot.multi_get_cf(keys_cf),
            Self::Follower(db) => db.multi_get_cf(keys_cf),
        }
    }

    fn raw_iterator_cf_opt(
        &self,
        cf: &impl AsColumnFamilyRef,
        read_options: ReadOptions,
    ) -> DBRawIteratorWithThreadMode<'_, DBWithThreadMode<MultiThreaded>> {
        match self {
            Self::Snapshot(snapshot) => snapshot.raw_iterator_cf_opt(cf, read_options),
            Self::Follower(db) => db.raw_iterator_cf_opt(cf, read_options),
        }
    }
}

impl RocksIndex {
    pub fn open(path: impl AsRef<Path>, config: IndexConfig) -> Result<Self> {
        let (mut db_options, descriptors) = Self::open_arguments(&config);
        db_options.create_if_missing(true);
        db_options.create_missing_column_families(true);

        let db =
            DBWithThreadMode::<MultiThreaded>::open_cf_descriptors(&db_options, path, descriptors)?;
        let index = Self {
            db: Arc::new(db),
            writer: Arc::new(RwLock::new(())),
            staging_writers: Arc::new(std::array::from_fn(|_| Mutex::new(()))),
            durable_writes: config.durable_writes,
            secondary: false,
        };
        index.initialize_schema()?;
        Ok(index)
    }

    /// Opens a read-only follower of a database another process holds open for
    /// writing. The primary's LOCK is untouched; the follower reads the
    /// manifest and SSTs the primary has already published, and needs its own
    /// writable `secondary_path` for per-instance metadata. The view is a
    /// point-in-time snapshot of the primary until
    /// [`Self::catch_up_with_primary`] advances it.
    pub fn open_secondary(
        path: impl AsRef<Path>,
        secondary_path: impl AsRef<Path>,
        config: IndexConfig,
    ) -> Result<Self> {
        let secondary_path = secondary_path.as_ref();
        fs::create_dir_all(secondary_path)?;
        let (mut db_options, descriptors) = Self::open_arguments(&config);
        db_options.create_if_missing(false);

        let db = DBWithThreadMode::<MultiThreaded>::open_cf_descriptors_as_secondary(
            &db_options,
            path.as_ref(),
            secondary_path,
            descriptors,
        )?;
        let index = Self {
            db: Arc::new(db),
            writer: Arc::new(RwLock::new(())),
            staging_writers: Arc::new(std::array::from_fn(|_| Mutex::new(()))),
            durable_writes: false,
            secondary: true,
        };
        index.verify_schema()?;
        Ok(index)
    }

    /// Replays everything the primary has published since this follower last
    /// looked. A no-op on a primary instance.
    pub fn catch_up_with_primary(&self) -> Result<()> {
        if self.secondary {
            self.db.try_catch_up_with_primary()?;
        }
        Ok(())
    }

    #[inline]
    pub fn is_secondary(&self) -> bool {
        self.secondary
    }

    fn open_arguments(config: &IndexConfig) -> (Options, Vec<ColumnFamilyDescriptor>) {
        let mut db_options = Options::default();
        db_options.set_max_background_jobs(config.background_threads);
        db_options.set_max_open_files(config.max_open_files);
        db_options.set_bytes_per_sync(4 * 1024 * 1024);
        db_options.set_wal_bytes_per_sync(1024 * 1024);
        db_options.set_db_write_buffer_size(config.write_buffer_bytes);
        db_options.increase_parallelism(config.background_threads);

        let cache = rocksdb::Cache::new_lru_cache(config.block_cache_bytes);
        let descriptors = ALL_CFS
            .iter()
            .map(|name| {
                let options = if *name == CF_STAGED_ENTRY {
                    staging_options(cache.clone(), config)
                } else if *name == CF_NAME_EXACT || *name == CF_NAME_SUFFIX {
                    index_options(cache.clone())
                } else if *name == CF_NAME_SUFFIX_VALIDITY_HIERARCHY {
                    validity_summary_options(cache.clone())
                } else {
                    value_options(cache.clone())
                };
                ColumnFamilyDescriptor::new(*name, options)
            })
            .collect();
        (db_options, descriptors)
    }

    /// Atomically stores raw leaves, all newly observed certificates and index
    /// postings, then advances one log cursor. Entries must be contiguous and
    /// ordered. An empty batch is allowed and does not advance the cursor.
    pub fn commit_log_batch(
        &self,
        log_id: LogId,
        expected_next_leaf: u64,
        entries: &[CtEntry],
    ) -> Result<CommitOutcome> {
        self.commit_log_batch_with_head(log_id, expected_next_leaf, entries, None)
    }

    /// As [`Self::commit_log_batch`], optionally anchoring the resulting cursor
    /// to a newly verified signed tree head in the same atomic write.
    pub fn commit_log_batch_with_head(
        &self,
        log_id: LogId,
        expected_next_leaf: u64,
        entries: &[CtEntry],
        verified_head: Option<&VerifiedTreeHead>,
    ) -> Result<CommitOutcome> {
        self.commit_log_batch_with_anchor(log_id, expected_next_leaf, entries, verified_head, None)
    }

    pub(crate) fn commit_log_batch_with_anchor(
        &self,
        log_id: LogId,
        expected_next_leaf: u64,
        entries: &[CtEntry],
        verified_head: Option<&VerifiedTreeHead>,
        frontier: Option<&MerkleFrontier>,
    ) -> Result<CommitOutcome> {
        validate_batch(log_id, expected_next_leaf, entries)?;
        let _writer = self
            .writer
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let actual_cursor = self.log_cursor(log_id)?;
        if actual_cursor != expected_next_leaf {
            return Err(Error::CursorConflict {
                log_id,
                expected: expected_next_leaf,
                actual: actual_cursor,
            });
        }

        let mut batch = WriteBatch::default();
        let mut outcome = CommitOutcome {
            entries: entries.len(),
            next_leaf_index: expected_next_leaf,
            ..CommitOutcome::default()
        };
        let mut certificates_seen_in_batch = HashMap::new();
        let mut validity_summaries = BTreeMap::new();

        for entry in entries {
            let certificate_id = if let Some(certificate) = &entry.certificate {
                let id = certificate.id();
                let prepared = self.prepare_certificate(certificate)?;
                if let Some(previous) = certificates_seen_in_batch.get(&id) {
                    if previous != &prepared.metadata {
                        return Err(Error::CertificateConflict { certificate_id: id });
                    }
                } else {
                    outcome.rejected_dns_names += prepared.metadata.rejected_dns_names.len();
                    certificates_seen_in_batch.insert(id, prepared.metadata.clone());
                    if prepared.is_new {
                        outcome.new_certificates += 1;
                        self.append_certificate(&mut batch, prepared, &mut validity_summaries)?;
                    }
                }
                Some(id)
            } else {
                None
            };

            let stored = StoredCtEntry {
                leaf_timestamp_ms: entry.leaf_timestamp_ms,
                entry_type: entry.entry_type,
                certificate_id,
                leaf_input: entry.leaf_input.clone(),
                extra_data: entry.extra_data.clone(),
                issuer_fingerprints: entry.issuer_fingerprints.clone(),
            };
            let entry_key = ct_entry_key(log_id, entry.leaf_index);
            batch.put_cf(&self.cf(CF_CT_ENTRY)?, entry_key, encode(&stored)?);
        }

        let summary_cf = self.cf(CF_NAME_SUFFIX_VALIDITY_HIERARCHY)?;
        for (key, summary) in validity_summaries {
            batch.merge_cf(&summary_cf, key, summary.encode());
        }

        let advanced = expected_next_leaf
            .checked_add(entries.len() as u64)
            .ok_or_else(|| Error::CorruptValue {
                column_family: CF_LOG_CURSOR,
                reason: "leaf cursor overflow".to_owned(),
            })?;
        if let Some(head) = verified_head {
            if head.log_id != log_id {
                return Err(Error::MixedLogHead {
                    expected: log_id,
                    actual: head.log_id,
                });
            }
            if head.tree_size != advanced {
                return Err(Error::HeadCursorMismatch {
                    head_size: head.tree_size,
                    next_leaf: advanced,
                });
            }
            if let Some(durable) = self.verified_head(log_id)? {
                if head.tree_size < durable.tree_size {
                    return Err(Error::TreeHeadRegression {
                        log_id,
                        durable_size: durable.tree_size,
                        proposed_size: head.tree_size,
                    });
                }
                if head.tree_size == durable.tree_size && head.root_hash != durable.root_hash {
                    return Err(Error::TreeHeadConflict {
                        log_id,
                        tree_size: head.tree_size,
                    });
                }
            }
            batch.put_cf(
                &self.cf(CF_VERIFIED_HEAD)?,
                log_id.as_bytes(),
                encode(head)?,
            );
        }
        if let Some(frontier) = frontier {
            let head = verified_head.ok_or_else(|| {
                Error::SourceProtocol(
                    "a Merkle frontier can only be anchored with a verified head".to_owned(),
                )
            })?;
            if frontier.size() != head.tree_size || frontier.root()? != head.root_hash {
                return Err(Error::SourceProtocol(format!(
                    "Merkle frontier does not match verified head at size {}",
                    head.tree_size
                )));
            }
            batch.put_cf(
                &self.cf(CF_MERKLE_FRONTIER)?,
                log_id.as_bytes(),
                encode(frontier)?,
            );
        }
        if !entries.is_empty() {
            batch.put_cf(
                &self.cf(CF_LOG_CURSOR)?,
                log_id.as_bytes(),
                advanced.to_be_bytes(),
            );
        }
        outcome.next_leaf_index = advanced;

        let mut write_options = WriteOptions::default();
        write_options.set_sync(self.durable_writes);
        self.db.write_opt(batch, &write_options)?;
        Ok(outcome)
    }

    pub fn verified_head(&self, log_id: LogId) -> Result<Option<VerifiedTreeHead>> {
        self.db
            .get_cf(&self.cf(CF_VERIFIED_HEAD)?, log_id.as_bytes())?
            .map(|bytes| decode(CF_VERIFIED_HEAD, bytes.as_ref()))
            .transpose()
    }

    pub fn merkle_frontier(&self, log_id: LogId) -> Result<Option<MerkleFrontier>> {
        self.db
            .get_cf(&self.cf(CF_MERKLE_FRONTIER)?, log_id.as_bytes())?
            .map(|bytes| decode(CF_MERKLE_FRONTIER, bytes.as_ref()))
            .transpose()
    }

    /// First leaf covered by ingestion. Legacy/full-history logs start at zero.
    pub fn ingestion_start(&self, log_id: LogId) -> Result<u64> {
        self.db
            .get(stream_start_key(log_id))?
            .map(|bytes| decode(CF_DEFAULT, &bytes))
            .transpose()
            .map(|start| start.unwrap_or(0))
    }

    pub(crate) fn needs_stream_bootstrap(&self, log_id: LogId) -> Result<bool> {
        Ok(self.db.get(stream_start_key(log_id))?.is_none()
            && self.log_cursor(log_id)? == 0
            && self.verified_head(log_id)?.is_none()
            && self.merkle_frontier(log_id)?.is_none()
            && self.staging_state(log_id)?.is_none())
    }

    /// Atomically publish an authenticated starting point, with no historical
    /// CT entries or name postings. Never replace existing ingestion state.
    pub(crate) fn initialize_stream_at_head(
        &self,
        head: &VerifiedTreeHead,
        frontier: &MerkleFrontier,
    ) -> Result<bool> {
        let _writer = self.writer.write().unwrap_or_else(|p| p.into_inner());
        if !self.needs_stream_bootstrap(head.log_id)? {
            return Ok(false);
        }
        if frontier.size() != head.tree_size || frontier.root()? != head.root_hash {
            return Err(Error::SourceProtocol(
                "stream bootstrap frontier does not match signed head".to_owned(),
            ));
        }
        let mut batch = WriteBatch::default();
        batch.put(stream_start_key(head.log_id), encode(&head.tree_size)?);
        batch.put_cf(
            &self.cf(CF_LOG_CURSOR)?,
            head.log_id.as_bytes(),
            head.tree_size.to_be_bytes(),
        );
        batch.put_cf(
            &self.cf(CF_VERIFIED_HEAD)?,
            head.log_id.as_bytes(),
            encode(head)?,
        );
        batch.put_cf(
            &self.cf(CF_MERKLE_FRONTIER)?,
            head.log_id.as_bytes(),
            encode(frontier)?,
        );
        // Even relaxed ingestion must not forget its start and skip ahead again
        // after a host crash. The complete anchor is one synchronous WAL batch.
        let mut options = WriteOptions::default();
        options.set_sync(true);
        self.db.write_opt(batch, &options)?;
        Ok(true)
    }

    /// Point-in-time progress for one log. Without an active staging
    /// generation, staged and target entries equal the durable cursor.
    pub fn ingestion_progress(&self, log_id: LogId) -> Result<LogIngestionProgress> {
        let durable_entries = self.log_cursor(log_id)?;
        let staging = self.staging_state(log_id)?;
        Ok(LogIngestionProgress {
            log_id,
            start_leaf: self.ingestion_start(log_id)?,
            durable_entries,
            staged_entries: staging
                .as_ref()
                .map_or(durable_entries, |state| state.next_staged),
            target_entries: staging
                .as_ref()
                .map_or(durable_entries, |state| state.target_head.tree_size),
            has_staging: staging.is_some(),
            root_verified: staging.is_some_and(|state| state.root_verified),
        })
    }

    pub(crate) fn prepare_staging(&self, head: &VerifiedTreeHead) -> Result<StagingState> {
        let _writer = self
            .writer
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = self.staging_state(head.log_id)? {
            if existing.target_head.tree_size == head.tree_size
                && existing.target_head.root_hash == head.root_hash
            {
                return Ok(existing);
            }
            return Err(Error::SourceProtocol(format!(
                "log {} already has staging target size {} with a different head",
                head.log_id, existing.target_head.tree_size
            )));
        }

        let cursor = self.log_cursor(head.log_id)?;
        if cursor > head.tree_size {
            return Err(Error::TreeHeadRegression {
                log_id: head.log_id,
                durable_size: cursor,
                proposed_size: head.tree_size,
            });
        }
        let frontier = match self.merkle_frontier(head.log_id)? {
            Some(frontier) => frontier,
            None if cursor == 0 => MerkleFrontier::new(),
            None => {
                return Err(Error::SourceProtocol(format!(
                    "log {} has cursor {cursor} but no durable Merkle frontier",
                    head.log_id
                )));
            }
        };
        if frontier.size() != cursor {
            return Err(Error::SourceProtocol(format!(
                "log {} cursor {cursor} differs from frontier size {}",
                head.log_id,
                frontier.size()
            )));
        }
        if let Some(previous) = self.verified_head(head.log_id)?
            && (previous.tree_size != cursor || frontier.root()? != previous.root_hash)
        {
            return Err(Error::SourceProtocol(format!(
                "log {} durable frontier/cursor does not match its verified head",
                head.log_id
            )));
        }
        let state = StagingState {
            base_size: cursor,
            next_staged: cursor,
            target_head: head.clone(),
            frontier,
            root_verified: cursor == head.tree_size,
        };
        let mut batch = WriteBatch::default();
        batch.put_cf(
            &self.cf(CF_STAGING_STATE)?,
            head.log_id.as_bytes(),
            encode(&state)?,
        );
        self.write_batch(batch)?;
        Ok(state)
    }

    /// Repeated unchanged checkpoints must not create empty generations and
    /// range tombstones. Check under the gate so staging/cursor reads agree.
    pub(crate) fn is_head_current(&self, head: &VerifiedTreeHead) -> Result<bool> {
        let _writer = self.writer.read().unwrap_or_else(|p| p.into_inner());
        if self.staging_state(head.log_id)?.is_some()
            || self.log_cursor(head.log_id)? != head.tree_size
        {
            return Ok(false);
        }
        let Some(previous) = self.verified_head(head.log_id)? else {
            return Ok(false);
        };
        if previous.tree_size != head.tree_size {
            return Ok(false);
        }
        if previous.root_hash != head.root_hash {
            return Err(Error::TreeHeadConflict {
                log_id: head.log_id,
                tree_size: head.tree_size,
            });
        }
        Ok(self.merkle_frontier(head.log_id)?.is_some_and(|frontier| {
            frontier.size() == head.tree_size && frontier.root().ok() == Some(head.root_hash)
        }))
    }

    pub(crate) fn stage_log_batch(
        &self,
        log_id: LogId,
        expected_next_staged: u64,
        entries: &[CtEntry],
    ) -> Result<StagingState> {
        validate_batch(log_id, expected_next_staged, entries)?;
        if entries.is_empty() {
            return Err(Error::SourceProtocol(
                "cannot stage an empty CT entry batch".to_owned(),
            ));
        }
        let _writer = self
            .writer
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Different logs may enter RocksDB together, allowing WAL group commit.
        // A stripe serializes compare-and-write for the same log. All generation
        // changes and index commits retain the exclusive writer guard.
        let _log_writer = self.staging_writers[usize::from(log_id.as_bytes()[0])]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut state = self.staging_state(log_id)?.ok_or_else(|| {
            Error::SourceProtocol(format!("log {log_id} has no active staging state"))
        })?;
        if state.root_verified {
            return Err(Error::SourceProtocol(format!(
                "log {log_id} staging root is already verified"
            )));
        }
        if state.next_staged != expected_next_staged {
            return Err(Error::CursorConflict {
                log_id,
                expected: expected_next_staged,
                actual: state.next_staged,
            });
        }
        let advanced = expected_next_staged
            .checked_add(entries.len() as u64)
            .ok_or_else(|| Error::SourceProtocol("staging cursor overflow".to_owned()))?;
        if advanced > state.target_head.tree_size {
            return Err(Error::SourceProtocol(format!(
                "staging batch ends at {advanced}, beyond target {}",
                state.target_head.tree_size
            )));
        }

        let mut batch = WriteBatch::default();
        for entry in entries {
            state.frontier.append_leaf_input(&entry.leaf_input)?;
            batch.put_cf(
                &self.cf(CF_STAGED_ENTRY)?,
                ct_entry_key(log_id, entry.leaf_index),
                encode(entry)?,
            );
        }
        state.next_staged = advanced;
        batch.put_cf(
            &self.cf(CF_STAGING_STATE)?,
            log_id.as_bytes(),
            encode(&state)?,
        );
        self.write_batch(batch)?;
        Ok(state)
    }

    pub(crate) fn verify_staging_root(&self, log_id: LogId) -> Result<StagingState> {
        let _writer = self
            .writer
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut state = self.staging_state(log_id)?.ok_or_else(|| {
            Error::SourceProtocol(format!("log {log_id} has no active staging state"))
        })?;
        if state.next_staged != state.target_head.tree_size {
            return Err(Error::SourceProtocol(format!(
                "staging cursor {} has not reached target {}",
                state.next_staged, state.target_head.tree_size
            )));
        }
        let root = state.frontier.root()?;
        if root != state.target_head.root_hash {
            return Err(Error::SourceProtocol(format!(
                "staged leaves reconstruct root {}, expected {}",
                hex::encode(root),
                hex::encode(state.target_head.root_hash)
            )));
        }
        state.root_verified = true;
        let mut batch = WriteBatch::default();
        batch.put_cf(
            &self.cf(CF_STAGING_STATE)?,
            log_id.as_bytes(),
            encode(&state)?,
        );
        self.write_batch(batch)?;
        Ok(state)
    }

    pub(crate) fn staged_entries(
        &self,
        log_id: LogId,
        start: u64,
        maximum: usize,
    ) -> Result<Vec<CtEntry>> {
        self.staged_entries_bounded(log_id, start, maximum, usize::MAX)
    }

    pub(crate) fn staged_entries_bounded(
        &self,
        log_id: LogId,
        start: u64,
        maximum: usize,
        maximum_bytes: usize,
    ) -> Result<Vec<CtEntry>> {
        let state = self.staging_state(log_id)?.ok_or_else(|| {
            Error::SourceProtocol(format!("log {log_id} has no active staging state"))
        })?;
        if !state.root_verified {
            return Err(Error::SourceProtocol(format!(
                "log {log_id} staged root has not been verified"
            )));
        }
        if start < state.base_size || start >= state.target_head.tree_size || maximum == 0 {
            return Err(Error::SourceProtocol(format!(
                "invalid staged read at {start} with maximum {maximum}"
            )));
        }
        let cf = self.cf(CF_STAGED_ENTRY)?;
        let seek = ct_entry_key(log_id, start);
        let mut entries = Vec::with_capacity(maximum);
        let mut payload_bytes = 0_usize;
        let mut read = ReadOptions::default();
        read.fill_cache(false);
        read.set_readahead_size(1024 * 1024);
        let end = start
            .saturating_add(maximum as u64)
            .min(state.target_head.tree_size);
        read.set_iterate_upper_bound(ct_entry_key(log_id, end));
        for item in
            self.db
                .iterator_cf_opt(&cf, read, IteratorMode::From(&seek, Direction::Forward))
        {
            let (key, value) = item?;
            if !key.starts_with(log_id.as_bytes()) || entries.len() == maximum {
                break;
            }
            // Always allow at least one entry, even when it exceeds the cap.
            if !entries.is_empty() && payload_bytes.saturating_add(value.len()) > maximum_bytes {
                break;
            }
            let entry: CtEntry = decode(CF_STAGED_ENTRY, value.as_ref())?;
            let expected = start + entries.len() as u64;
            if entry.leaf_index != expected {
                return Err(Error::NonContiguousBatch {
                    log_id,
                    expected,
                    actual: entry.leaf_index,
                });
            }
            payload_bytes = payload_bytes.saturating_add(value.len());
            entries.push(entry);
        }
        if entries.is_empty() {
            return Err(Error::SourceProtocol(format!(
                "no staged entry exists at leaf {start}"
            )));
        }
        Ok(entries)
    }

    /// Promote a complete root-verified staging generation through externally
    /// sorted SST files. A durable marker is written before the first external
    /// file is ingested. Queries inspect that marker in the same RocksDB
    /// snapshot as their postings and therefore observe either the pre-bulk
    /// state or the complete finalized generation, never a cross-CF prefix.
    pub(crate) fn promote_staging_external(
        &self,
        staging: &StagingState,
        config: &ExternalSstConfig,
    ) -> Result<()> {
        if !staging.root_verified
            || staging.next_staged != staging.target_head.tree_size
            || staging.frontier.size() != staging.target_head.tree_size
            || staging.frontier.root()? != staging.target_head.root_hash
        {
            return Err(Error::SourceProtocol(
                "external promotion requires a complete root-verified staging generation"
                    .to_owned(),
            ));
        }
        if config.sort_memory_bytes == 0 || config.target_sst_bytes == 0 {
            return Err(Error::SourceProtocol(
                "external SST memory and file-size limits must be nonzero".to_owned(),
            ));
        }

        let _writer = self
            .writer
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let durable_staging = self.staging_state(staging.target_head.log_id)?;
        if durable_staging.as_ref() != Some(staging) {
            return Err(Error::SourceProtocol(
                "durable staging state changed before external promotion".to_owned(),
            ));
        }
        let cursor = self.log_cursor(staging.target_head.log_id)?;
        if cursor != staging.base_size {
            return Err(Error::CursorConflict {
                log_id: staging.target_head.log_id,
                expected: staging.base_size,
                actual: cursor,
            });
        }

        let mut promotion = match self.bulk_promotion_state()? {
            Some(existing) => {
                if existing.log_id != staging.target_head.log_id
                    || existing.base_size != staging.base_size
                    || existing.target_size != staging.target_head.tree_size
                    || existing.target_root != staging.target_head.root_hash
                {
                    return Err(Error::BulkPromotionInProgress {
                        log_id: existing.log_id,
                    });
                }
                existing
            }
            None => {
                let generation = format!(
                    "{}-{}-{}-{}",
                    staging.target_head.log_id,
                    staging.base_size,
                    staging.target_head.tree_size,
                    hex::encode(&staging.target_head.root_hash[..8])
                );
                let state = BulkPromotionState {
                    log_id: staging.target_head.log_id,
                    base_size: staging.base_size,
                    target_size: staging.target_head.tree_size,
                    target_root: staging.target_head.root_hash,
                    work_directory: config.work_directory.join(generation),
                    sort_memory_bytes: config.sort_memory_bytes,
                    target_sst_bytes: config.target_sst_bytes,
                    phase: BulkPromotionPhase::Building,
                };
                self.persist_bulk_promotion_state(&state)?;
                state
            }
        };

        if promotion.phase == BulkPromotionPhase::Building {
            self.build_bulk_sst_files(staging, &promotion)?;
            promotion.phase = BulkPromotionPhase::Ingesting { next_column: 0 };
            self.persist_bulk_promotion_state(&promotion)?;
        }

        let next_column = match promotion.phase {
            BulkPromotionPhase::Building => unreachable!("building phase was completed"),
            BulkPromotionPhase::Ingesting { next_column } => next_column,
        };
        if next_column > BulkColumn::ALL.len() {
            return Err(Error::CorruptValue {
                column_family: CF_BULK_PROMOTION,
                reason: format!("next bulk column {next_column} is out of range"),
            });
        }
        for ordinal in next_column..BulkColumn::ALL.len() {
            let column = BulkColumn::from_ordinal(ordinal).ok_or_else(|| Error::CorruptValue {
                column_family: CF_BULK_PROMOTION,
                reason: format!("bulk column {ordinal} is out of range"),
            })?;
            let paths = discover_sst_files(&promotion.work_directory, column)?;
            if column == BulkColumn::CtEntry
                && promotion.target_size > promotion.base_size
                && paths.is_empty()
            {
                return Err(Error::SourceProtocol(
                    "bulk generation contains no CT-entry SST file".to_owned(),
                ));
            }
            if !paths.is_empty() {
                let mut options = IngestExternalFileOptions::default();
                options.set_move_files(false);
                options.set_snapshot_consistency(true);
                options.set_allow_global_seqno(true);
                options.set_allow_blocking_flush(true);
                self.db.ingest_external_file_cf_opts(
                    &self.cf(bulk_column_family(column))?,
                    &options,
                    paths,
                )?;
            }
            promotion.phase = BulkPromotionPhase::Ingesting {
                next_column: ordinal + 1,
            };
            self.persist_bulk_promotion_state(&promotion)?;
        }

        // All externally ingested data precedes this atomic visibility point.
        // Snapshots taken before it contain the marker and reject queries;
        // snapshots taken after it contain the cursor/head/frontier and no
        // marker. Snapshot-consistent ingestion prevents a pre-marker snapshot
        // from seeing files assigned later sequence numbers.
        let mut batch = WriteBatch::default();
        batch.put_cf(
            &self.cf(CF_LOG_CURSOR)?,
            staging.target_head.log_id.as_bytes(),
            staging.target_head.tree_size.to_be_bytes(),
        );
        batch.put_cf(
            &self.cf(CF_VERIFIED_HEAD)?,
            staging.target_head.log_id.as_bytes(),
            encode(&staging.target_head)?,
        );
        batch.put_cf(
            &self.cf(CF_MERKLE_FRONTIER)?,
            staging.target_head.log_id.as_bytes(),
            encode(&staging.frontier)?,
        );
        delete_staged_range(
            &mut batch,
            &self.cf(CF_STAGED_ENTRY)?,
            staging.target_head.log_id,
        );
        batch.delete_cf(
            &self.cf(CF_STAGING_STATE)?,
            staging.target_head.log_id.as_bytes(),
        );
        batch.delete_cf(&self.cf(CF_BULK_PROMOTION)?, BULK_PROMOTION_KEY);
        self.write_batch(batch)?;
        let _ = fs::remove_dir_all(&promotion.work_directory);
        Ok(())
    }

    fn build_bulk_sst_files(
        &self,
        staging: &StagingState,
        promotion: &BulkPromotionState,
    ) -> Result<()> {
        if promotion.work_directory.exists() {
            fs::remove_dir_all(&promotion.work_directory)?;
        }
        let mut sorter = ExternalSorter::create(
            promotion.work_directory.clone(),
            promotion.sort_memory_bytes,
            promotion.target_sst_bytes,
        )?;
        let mut cursor = staging.base_size;
        while cursor < staging.target_head.tree_size {
            let entries = self.staged_entries(
                staging.target_head.log_id,
                cursor,
                BULK_STAGING_READ_ENTRIES,
            )?;
            for entry in &entries {
                self.append_bulk_entry(&mut sorter, entry)?;
            }
            cursor = cursor
                .checked_add(entries.len() as u64)
                .ok_or_else(|| Error::SourceProtocol("bulk build cursor overflow".to_owned()))?;
        }
        sorter.finish_runs()?;
        for column in BulkColumn::ALL {
            let cache = rocksdb::Cache::new_lru_cache(16 * 1024 * 1024);
            let options = if column.is_name_index() {
                index_options(cache)
            } else if column == BulkColumn::SuffixValidityHierarchy {
                validity_summary_options(cache)
            } else {
                value_options(cache)
            };
            sorter.merge_column(column, &options)?;
            let run_directory = promotion.work_directory.join("runs").join(column.stem());
            if run_directory.exists() {
                fs::remove_dir_all(run_directory)?;
            }
        }
        Ok(())
    }

    fn append_bulk_entry(&self, sorter: &mut ExternalSorter, entry: &CtEntry) -> Result<()> {
        let certificate_id = if let Some(certificate) = &entry.certificate {
            let prepared = self.prepare_certificate(certificate)?;
            let id = prepared.metadata.certificate_id;
            if prepared.is_new {
                sorter.push(
                    BulkColumn::CertificateMetadata,
                    id.as_bytes().to_vec(),
                    encode(&prepared.metadata)?,
                )?;
                sorter.push(
                    BulkColumn::CertificateDer,
                    id.as_bytes().to_vec(),
                    prepared.der,
                )?;
                let mut exact = BTreeSet::new();
                let mut suffix = BTreeSet::new();
                for name in &prepared.metadata.dns_names {
                    if !name.wildcard {
                        exact.insert(name.base.as_str());
                    }
                    suffix.extend(name.wildcard_postings());
                }
                for domain in exact {
                    sorter.push(
                        BulkColumn::ExactName,
                        index_key(
                            domain,
                            prepared.metadata.not_before_ms,
                            prepared.metadata.not_after_ms,
                            id,
                        ),
                        Vec::new(),
                    )?;
                }
                for domain in suffix {
                    sorter.push(
                        BulkColumn::SuffixName,
                        index_key(
                            domain,
                            prepared.metadata.not_before_ms,
                            prepared.metadata.not_after_ms,
                            id,
                        ),
                        Vec::new(),
                    )?;
                    for level in 0..VALIDITY_LEVELS {
                        sorter.push(
                            BulkColumn::SuffixValidityHierarchy,
                            validity_summary_key(domain, prepared.metadata.not_before_ms, level),
                            ValiditySummary::singleton(prepared.metadata.not_after_ms)
                                .encode()
                                .to_vec(),
                        )?;
                    }
                }
            }
            Some(id)
        } else {
            None
        };
        let stored = StoredCtEntry {
            leaf_timestamp_ms: entry.leaf_timestamp_ms,
            entry_type: entry.entry_type,
            certificate_id,
            leaf_input: entry.leaf_input.clone(),
            extra_data: entry.extra_data.clone(),
            issuer_fingerprints: entry.issuer_fingerprints.clone(),
        };
        sorter.push(
            BulkColumn::CtEntry,
            ct_entry_key(entry.log_id, entry.leaf_index).to_vec(),
            encode(&stored)?,
        )
    }

    fn bulk_promotion_state(&self) -> Result<Option<BulkPromotionState>> {
        self.db
            .get_cf(&self.cf(CF_BULK_PROMOTION)?, BULK_PROMOTION_KEY)?
            .map(|bytes| decode(CF_BULK_PROMOTION, bytes.as_ref()))
            .transpose()
    }

    fn persist_bulk_promotion_state(&self, state: &BulkPromotionState) -> Result<()> {
        let mut batch = WriteBatch::default();
        batch.put_cf(
            &self.cf(CF_BULK_PROMOTION)?,
            BULK_PROMOTION_KEY,
            encode(state)?,
        );
        self.write_batch(batch)
    }

    pub(crate) fn finish_staging(&self, log_id: LogId) -> Result<()> {
        let _writer = self
            .writer
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let state = self.staging_state(log_id)?.ok_or_else(|| {
            Error::SourceProtocol(format!("log {log_id} has no active staging state"))
        })?;
        if !state.root_verified || self.log_cursor(log_id)? != state.target_head.tree_size {
            return Err(Error::SourceProtocol(format!(
                "cannot finish incomplete staging state for log {log_id}"
            )));
        }
        let mut batch = WriteBatch::default();
        delete_staged_range(&mut batch, &self.cf(CF_STAGED_ENTRY)?, log_id);
        batch.delete_cf(&self.cf(CF_STAGING_STATE)?, log_id.as_bytes());
        self.write_batch(batch)
    }

    pub(crate) fn abort_staging(&self, log_id: LogId) -> Result<()> {
        let _writer = self
            .writer
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(state) = self.staging_state(log_id)? else {
            return Ok(());
        };
        if self.log_cursor(log_id)? != state.base_size {
            return Err(Error::SourceProtocol(format!(
                "cannot abort log {log_id} after verified promotion began"
            )));
        }
        let mut batch = WriteBatch::default();
        delete_staged_range(&mut batch, &self.cf(CF_STAGED_ENTRY)?, log_id);
        batch.delete_cf(&self.cf(CF_STAGING_STATE)?, log_id.as_bytes());
        self.write_batch(batch)
    }

    pub(crate) fn staging_state(&self, log_id: LogId) -> Result<Option<StagingState>> {
        self.db
            .get_cf(&self.cf(CF_STAGING_STATE)?, log_id.as_bytes())?
            .map(|bytes| decode(CF_STAGING_STATE, bytes.as_ref()))
            .transpose()
    }

    /// Current durable next leaf index; an unseen log starts at index zero.
    pub fn log_cursor(&self, log_id: LogId) -> Result<u64> {
        let value = self
            .db
            .get_cf(&self.cf(CF_LOG_CURSOR)?, log_id.as_bytes())?;
        match value {
            None => Ok(0),
            Some(bytes) if bytes.len() == 8 => {
                Ok(u64::from_be_bytes(bytes.as_slice().try_into().unwrap()))
            }
            Some(bytes) => Err(Error::CorruptValue {
                column_family: CF_LOG_CURSOR,
                reason: format!("cursor has {} bytes, expected 8", bytes.len()),
            }),
        }
    }

    pub fn certificate(&self, id: CertificateId) -> Result<Option<CertificateMetadata>> {
        let value = self
            .db
            .get_cf(&self.cf(CF_CERTIFICATE_META)?, id.as_bytes())?;
        value
            .map(|bytes| decode(CF_CERTIFICATE_META, bytes.as_ref()))
            .transpose()
    }

    pub fn certificate_der(&self, id: CertificateId) -> Result<Option<Vec<u8>>> {
        Ok(self
            .db
            .get_cf(&self.cf(CF_CERTIFICATE_DER)?, id.as_bytes())?)
    }

    pub fn issuer_certificate(&self, fingerprint: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        Ok(self.db.get_cf(&self.cf(CF_ISSUER_DER)?, fingerprint)?)
    }

    pub fn put_issuer_certificate(&self, fingerprint: [u8; 32], der: &[u8]) -> Result<bool> {
        use sha2::{Digest as _, Sha256};

        let actual: [u8; 32] = Sha256::digest(der).into();
        if actual != fingerprint {
            return Err(Error::SourceProtocol(format!(
                "issuer object hashes to {}, expected {}",
                hex::encode(actual),
                hex::encode(fingerprint)
            )));
        }
        let _writer = self
            .writer
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = self.issuer_certificate(&fingerprint)? {
            if existing != der {
                return Err(Error::SourceProtocol(format!(
                    "issuer fingerprint collision for {}",
                    hex::encode(fingerprint)
                )));
            }
            return Ok(false);
        }
        let mut batch = WriteBatch::default();
        batch.put_cf(&self.cf(CF_ISSUER_DER)?, fingerprint, der);
        self.write_batch(batch)?;
        Ok(true)
    }

    /// Durably records the exact distributed JSON inputs and their verified
    /// authentication status. Keying by program and SHA-256 makes refreshes
    /// idempotent.
    pub fn persist_registry(&self, registry: &Registry) -> Result<usize> {
        let _writer = self
            .writer
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let cf = self.cf(CF_REGISTRY_SNAPSHOT)?;
        let authentication_cf = self.cf(CF_REGISTRY_AUTHENTICATION)?;
        let mut batch = WriteBatch::default();
        let mut inserted = 0usize;
        let mut changed = false;
        for snapshot in &registry.snapshots {
            let mut key = [0_u8; 33];
            key[0] = match snapshot.program {
                RegistryProgram::Chrome => 0,
                RegistryProgram::Apple => 1,
            };
            key[1..].copy_from_slice(&snapshot.raw_sha256);
            if self.db.get_cf(&cf, key)?.is_none() {
                batch.put_cf(&cf, key, &snapshot.raw_json);
                inserted += 1;
                changed = true;
            }
            let existing_authentication = self
                .db
                .get_cf(&authentication_cf, key)?
                .map(|bytes| decode(CF_REGISTRY_AUTHENTICATION, bytes.as_ref()))
                .transpose()?;
            match existing_authentication {
                None => {
                    batch.put_cf(&authentication_cf, key, encode(&snapshot.authentication)?);
                    changed = true;
                }
                Some(existing) if existing == snapshot.authentication => {}
                Some(RegistryAuthentication::TransportTls)
                    if matches!(
                        &snapshot.authentication,
                        RegistryAuthentication::ChromeDetachedRsaSha256 { .. }
                    ) =>
                {
                    batch.put_cf(&authentication_cf, key, encode(&snapshot.authentication)?);
                    changed = true;
                }
                Some(RegistryAuthentication::ChromeDetachedRsaSha256 { .. })
                    if snapshot.authentication == RegistryAuthentication::TransportTls => {}
                Some(_) => {
                    return Err(Error::Registry(format!(
                        "conflicting authentication evidence for {:?} registry {}",
                        snapshot.program,
                        hex::encode(snapshot.raw_sha256)
                    )));
                }
            }
        }
        if changed {
            self.write_batch(batch)?;
        }
        Ok(inserted)
    }

    pub fn registry_snapshot(
        &self,
        program: RegistryProgram,
        sha256: [u8; 32],
    ) -> Result<Option<Vec<u8>>> {
        let mut key = [0_u8; 33];
        key[0] = match program {
            RegistryProgram::Chrome => 0,
            RegistryProgram::Apple => 1,
        };
        key[1..].copy_from_slice(&sha256);
        Ok(self.db.get_cf(&self.cf(CF_REGISTRY_SNAPSHOT)?, key)?)
    }

    pub fn registry_authentication(
        &self,
        program: RegistryProgram,
        sha256: [u8; 32],
    ) -> Result<Option<RegistryAuthentication>> {
        let mut key = [0_u8; 33];
        key[0] = match program {
            RegistryProgram::Chrome => 0,
            RegistryProgram::Apple => 1,
        };
        key[1..].copy_from_slice(&sha256);
        self.db
            .get_cf(&self.cf(CF_REGISTRY_AUTHENTICATION)?, key)?
            .map(|bytes| decode(CF_REGISTRY_AUTHENTICATION, bytes.as_ref()))
            .transpose()
    }

    /// Point-in-time RocksDB cardinality, SST, compaction-debt, and cache
    /// telemetry. Values are RocksDB estimates except the cache counters.
    pub fn storage_metrics(&self) -> Result<StorageMetrics> {
        use rocksdb::properties;

        let property = |cf: &Arc<rocksdb::BoundColumnFamily<'_>>, name| {
            self.db
                .property_int_value_cf(cf, name)
                .map(|value| value.unwrap_or(0))
        };
        let mut column_families = Vec::with_capacity(ALL_CFS.len());
        for name in ALL_CFS {
            let cf = self.cf(name)?;
            column_families.push(ColumnFamilyMetrics {
                name: (*name).to_owned(),
                estimated_keys: property(&cf, properties::ESTIMATE_NUM_KEYS)?,
                estimated_live_data_bytes: property(&cf, properties::ESTIMATE_LIVE_DATA_SIZE)?,
                live_sst_bytes: property(&cf, properties::LIVE_SST_FILES_SIZE)?,
                total_sst_bytes: property(&cf, properties::TOTAL_SST_FILES_SIZE)?,
                pending_compaction_bytes: property(
                    &cf,
                    properties::ESTIMATE_PENDING_COMPACTION_BYTES,
                )?,
                memtable_bytes: property(&cf, properties::SIZE_ALL_MEM_TABLES)?,
                table_reader_bytes: property(&cf, properties::ESTIMATE_TABLE_READERS_MEM)?,
            });
        }
        let default_cf = self.cf(CF_DEFAULT)?;
        Ok(StorageMetrics {
            column_families,
            block_cache_capacity_bytes: property(&default_cf, properties::BLOCK_CACHE_CAPACITY)?,
            block_cache_usage_bytes: property(&default_cf, properties::BLOCK_CACHE_USAGE)?,
            block_cache_pinned_bytes: property(&default_cf, properties::BLOCK_CACHE_PINNED_USAGE)?,
            sequence_number: self.db.latest_sequence_number(),
            write_stopped: property(&default_cf, properties::IS_WRITE_STOPPED)? != 0,
            delayed_write_rate: property(&default_cf, properties::ACTUAL_DELAYED_WRITE_RATE)?,
        })
    }

    /// Flush every column-family memtable and wait for SST creation. This is
    /// primarily an observability/benchmark boundary; ordinary durable writes
    /// remain WAL-protected without explicit flushes.
    pub fn flush_all(&self) -> Result<()> {
        let _writer = self
            .writer
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut options = FlushOptions::default();
        options.set_wait(true);
        for name in ALL_CFS {
            self.db.flush_cf_opt(&self.cf(name)?, &options)?;
        }
        Ok(())
    }

    pub fn wait_for_background_work(&self) -> Result<()> {
        let mut options = WaitForCompactOptions::default();
        options.set_abort_on_pause(true);
        self.db.wait_for_compact(&options)?;
        Ok(())
    }

    /// Offline scale-fixture hook. It atomically ingests production-formatted,
    /// mutually non-overlapping suffix-posting SSTs without exposing database
    /// internals to the benchmark binary.
    #[doc(hidden)]
    pub fn benchmark_ingest_suffix_ssts(&self, paths: &[PathBuf]) -> Result<()> {
        if paths.is_empty() {
            return Err(Error::SourceProtocol(
                "scale fixture cannot ingest an empty SST set".to_owned(),
            ));
        }
        let _writer = self
            .writer
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut options = IngestExternalFileOptions::default();
        options.set_move_files(true);
        options.set_snapshot_consistency(false);
        options.set_allow_global_seqno(true);
        options.set_allow_blocking_flush(true);
        self.db.ingest_external_file_cf_opts(
            &self.cf(CF_NAME_SUFFIX)?,
            &options,
            paths.to_vec(),
        )?;
        Ok(())
    }

    /// Exact live suffix-posting count from RocksDB table metadata. This is a
    /// scale-fixture verifier, not the approximate telemetry property.
    #[doc(hidden)]
    pub fn benchmark_suffix_live_entries(&self) -> Result<u64> {
        self.db
            .live_files()?
            .into_iter()
            .filter(|file| file.column_family_name == CF_NAME_SUFFIX)
            .try_fold(0_u64, |total, file| {
                total.checked_add(file.num_entries).ok_or_else(|| {
                    Error::SourceProtocol("suffix live-entry count overflow".to_owned())
                })
            })
    }

    /// Last suffix posting in production byte order, used to resume a
    /// deterministic benchmark fixture after a completed SST ingestion.
    #[doc(hidden)]
    pub fn benchmark_suffix_last_key(&self) -> Result<Option<Vec<u8>>> {
        let cf = self.cf(CF_NAME_SUFFIX)?;
        let mut iterator = self.db.raw_iterator_cf(&cf);
        iterator.seek_to_last();
        let key = iterator.key().map(<[u8]>::to_vec);
        iterator.status()?;
        Ok(key)
    }

    #[doc(hidden)]
    pub fn benchmark_suffix_contains_key(&self, key: &[u8]) -> Result<bool> {
        Ok(self.db.get_cf(&self.cf(CF_NAME_SUFFIX)?, key)?.is_some())
    }

    /// Adds query metadata for deterministic scale-fixture certificate IDs.
    /// DER and CT evidence remain deliberately absent from this index-only
    /// fixture and production ingestion never calls this method.
    #[doc(hidden)]
    pub fn benchmark_put_certificate_metadata(
        &self,
        metadata: &[CertificateMetadata],
    ) -> Result<()> {
        let _writer = self
            .writer
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let cf = self.cf(CF_CERTIFICATE_META)?;
        for chunk in metadata.chunks(10_000) {
            let mut batch = WriteBatch::default();
            for certificate in chunk {
                batch.put_cf(
                    &cf,
                    certificate.certificate_id.as_bytes(),
                    encode(certificate)?,
                );
            }
            self.write_batch(batch)?;
        }
        Ok(())
    }

    /// Disables validity-summary reads while an offline scale fixture is being
    /// extended. A subsequent full rebuild republishes the ready marker.
    #[doc(hidden)]
    pub fn benchmark_disable_validity_summaries(&self) -> Result<()> {
        let _writer = self
            .writer
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut batch = WriteBatch::default();
        let cf = self.cf(CF_DEFAULT)?;
        batch.delete_cf(&cf, VALIDITY_SUMMARIES_READY_KEY);
        batch.delete_cf(&cf, LEGACY_VALIDITY_SUMMARIES_READY_KEY);
        self.write_batch(batch)
    }

    pub fn validity_summaries_ready(&self) -> Result<bool> {
        validity_summaries_ready_value(
            self.db
                .get_cf(&self.cf(CF_DEFAULT)?, VALIDITY_SUMMARIES_READY_KEY)?
                .as_deref(),
        )
    }

    /// Reconstructs the wildcard validity hierarchy from the authoritative
    /// suffix postings. Queries ignore partial state while the ready marker is
    /// absent; the process-local writer lock keeps ingestion from racing the
    /// scan. A crash leaves the synopsis disabled and a later call starts over.
    pub fn rebuild_validity_summaries(&self) -> Result<ValiditySummaryRebuildOutcome> {
        let _writer = self
            .writer
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let default_cf = self.cf(CF_DEFAULT)?;
        let summary_cf = self.cf(CF_NAME_SUFFIX_VALIDITY_HIERARCHY)?;
        let suffix_cf = self.cf(CF_NAME_SUFFIX)?;

        let mut disable = WriteBatch::default();
        disable.delete_cf(&default_cf, VALIDITY_SUMMARIES_READY_KEY);
        disable.delete_cf(&default_cf, LEGACY_VALIDITY_SUMMARIES_READY_KEY);
        self.write_batch(disable)?;

        let mut clear = WriteBatch::default();
        clear.delete_range_cf(&summary_cf, &[][..], &[0xff][..]);
        self.write_batch(clear)?;

        let mut outcome = ValiditySummaryRebuildOutcome::default();
        let mut pending = WriteBatch::default();
        let mut pending_count = 0usize;
        let mut current: [Option<(Vec<u8>, ValiditySummary)>; VALIDITY_LEVELS] =
            std::array::from_fn(|_| None);
        for item in self.db.iterator_cf(&suffix_cf, IteratorMode::Start) {
            let (posting_key, _) = item?;
            let prefix_len = posting_key
                .iter()
                .position(|byte| *byte == 0)
                .map(|position| position + 1)
                .ok_or_else(|| Error::CorruptValue {
                    column_family: CF_NAME_SUFFIX,
                    reason: "posting has no domain terminator".to_owned(),
                })?;
            let (not_before_ms, not_after_ms, _) = decode_index_tail(&posting_key, prefix_len)?;
            let singleton = ValiditySummary::singleton(not_after_ms);
            outcome.postings_scanned =
                outcome.postings_scanned.checked_add(1).ok_or_else(|| {
                    Error::SourceProtocol("validity rebuild posting counter overflow".to_owned())
                })?;

            for (level, active) in current.iter_mut().enumerate() {
                let summary_key = validity_summary_key_from_prefix(
                    &posting_key[..prefix_len],
                    level,
                    validity_bucket_at_level(not_before_ms, level),
                );
                match active {
                    Some((key, summary)) if *key == summary_key => summary.include(singleton),
                    Some(_) => {
                        let (key, summary) = active
                            .replace((summary_key, singleton))
                            .expect("current summary was matched as present");
                        pending.put_cf(&summary_cf, key, summary.encode());
                        pending_count += 1;
                        outcome.summaries_written =
                            outcome.summaries_written.checked_add(1).ok_or_else(|| {
                                Error::SourceProtocol(
                                    "validity rebuild summary counter overflow".to_owned(),
                                )
                            })?;
                    }
                    None => *active = Some((summary_key, singleton)),
                }
            }

            if pending_count >= VALIDITY_REBUILD_BATCH_SUMMARIES {
                self.write_batch(std::mem::take(&mut pending))?;
                pending_count = 0;
            }
        }
        for active in current.into_iter().flatten() {
            let (key, summary) = active;
            pending.put_cf(&summary_cf, key, summary.encode());
            outcome.summaries_written =
                outcome.summaries_written.checked_add(1).ok_or_else(|| {
                    Error::SourceProtocol("validity rebuild summary counter overflow".to_owned())
                })?;
        }
        if outcome.summaries_written > 0 {
            self.write_batch(pending)?;
        }

        let mut enable = WriteBatch::default();
        enable.put_cf(
            &default_cf,
            VALIDITY_SUMMARIES_READY_KEY,
            VALIDITY_SUMMARIES_READY_VALUE,
        );
        self.write_batch(enable)?;
        Ok(outcome)
    }

    /// Prefix seek plus bounded sequential scan. Results are already ordered by
    /// descending `not_before`, descending `not_after`, then SHA-256 identity.
    /// No result-set sort is performed.
    pub fn query(&self, query: &Query) -> Result<QueryPage> {
        query.validate()?;
        let cf_name = if query.pattern.is_wildcard() {
            CF_NAME_SUFFIX
        } else {
            CF_NAME_EXACT
        };
        let prefix = index_prefix(query.pattern.domain().as_str());
        let cursor_key = query
            .cursor
            .as_ref()
            .map(|cursor| cursor.posting_key(query.pattern.is_wildcard()))
            .transpose()?;
        if cursor_key.is_some_and(|key| !key.starts_with(&prefix)) {
            return Err(Error::CursorPatternMismatch);
        }

        // Both predicates imply `notBefore <= upper_bound`. Because notBefore
        // is encoded in descending order immediately after the domain prefix,
        // this seek skips every newer, necessarily ineligible posting instead
        // of spending scan budget on it. The zero tail selects the first key
        // at the inclusive boundary.
        let upper_not_before = match (query.issued_before_ms, query.valid_at_ms) {
            (Some(issued_before), Some(valid_at)) => Some(issued_before.min(valid_at)),
            (Some(issued_before), None) => Some(issued_before),
            (None, Some(valid_at)) => Some(valid_at),
            (None, None) => None,
        };
        let initial_seek =
            upper_not_before.map_or_else(|| prefix.clone(), |upper| index_seek_key(&prefix, upper));
        let seek = cursor_key.map_or(initial_seek.as_slice(), |cursor| {
            if cursor > initial_seek.as_slice() {
                cursor
            } else {
                initial_seek.as_slice()
            }
        });
        let mut read_options = ReadOptions::default();
        read_options.set_prefix_same_as_start(true);
        read_options.set_pin_data(true);
        let snapshot = if self.secondary {
            ReadView::Follower(&self.db)
        } else {
            ReadView::Snapshot(self.db.snapshot())
        };
        if let Some(state) = snapshot.get_cf(&self.cf(CF_BULK_PROMOTION)?, BULK_PROMOTION_KEY)? {
            let state: BulkPromotionState = decode(CF_BULK_PROMOTION, state.as_ref())?;
            return Err(Error::BulkPromotionInProgress {
                log_id: state.log_id,
            });
        }
        let minimum_not_after = match (query.expires_after_ms, query.valid_at_ms) {
            (Some(expires_after), Some(valid_at)) => Some(expires_after.max(valid_at)),
            (Some(expires_after), None) => Some(expires_after),
            (None, Some(valid_at)) => Some(valid_at),
            (None, None) => None,
        };
        let maximum_not_after = query.expires_before_ms;
        if minimum_not_after
            .zip(maximum_not_after)
            .is_some_and(|(minimum, maximum)| minimum > maximum)
        {
            return Ok(QueryPage {
                results: Vec::new(),
                next_cursor: None,
                postings_scanned: 0,
                validity_buckets_checked: 0,
                validity_buckets_skipped: 0,
                truncated: false,
            });
        }

        let ready_marker = snapshot.get_cf(&self.cf(CF_DEFAULT)?, VALIDITY_SUMMARIES_READY_KEY)?;
        let use_validity_summaries = query.pattern.is_wildcard()
            && (minimum_not_after.is_some() || maximum_not_after.is_some())
            && validity_summaries_ready_value(ready_marker.as_deref())?;
        let postings_cf = self.cf(cf_name)?;
        let summary_cf = self.cf(CF_NAME_SUFFIX_VALIDITY_HIERARCHY)?;
        let mut iterator = snapshot.raw_iterator_cf_opt(&postings_cf, read_options);
        iterator.seek(seek);

        let mut matched_ids = Vec::with_capacity(query.limit);
        let mut scanned = 0usize;
        let mut last_scanned = None;
        let mut has_more = false;
        let mut current_validity_bucket = None;
        let mut validity_buckets_checked = 0usize;
        let mut validity_buckets_skipped = 0usize;

        while iterator.valid() {
            let key = iterator
                .key()
                .expect("a valid RocksDB iterator has a key")
                .to_vec();
            if !key.starts_with(&prefix) {
                break;
            }
            if cursor_key.is_some_and(|cursor| key.as_slice() <= cursor) {
                iterator.next();
                continue;
            }
            if scanned == query.scan_budget || matched_ids.len() == query.limit {
                has_more = true;
                break;
            }

            let (not_before_ms, not_after_ms, certificate_id) =
                decode_index_tail(&key, prefix.len())?;

            if use_validity_summaries {
                let day_bucket = validity_bucket(not_before_ms);
                if current_validity_bucket != Some(day_bucket) {
                    if validity_buckets_checked == query.validity_bucket_budget {
                        has_more = true;
                        break;
                    }
                    validity_buckets_checked =
                        validity_buckets_checked.checked_add(1).ok_or_else(|| {
                            Error::SourceProtocol(
                                "validity bucket check counter overflow".to_owned(),
                            )
                        })?;
                    let summary_key = validity_summary_key_from_prefix(&prefix, 0, day_bucket);
                    let encoded = snapshot.get_cf(&summary_cf, &summary_key)?.ok_or_else(|| {
                        Error::CorruptValue {
                            column_family: CF_NAME_SUFFIX_VALIDITY_HIERARCHY,
                            reason: format!(
                                "ready synopsis lacks level 0 bucket {} for {}",
                                day_bucket,
                                query.pattern.domain()
                            ),
                        }
                    })?;
                    let summary =
                        ValiditySummary::decode(CF_NAME_SUFFIX_VALIDITY_HIERARCHY, &encoded)?;
                    if !summary.could_match(minimum_not_after, maximum_not_after) {
                        let mut selected_level = 0usize;
                        let mut selected_bucket = day_bucket;
                        for level in (1..VALIDITY_LEVELS).rev() {
                            if validity_buckets_checked == query.validity_bucket_budget {
                                break;
                            }
                            validity_buckets_checked =
                                validity_buckets_checked.checked_add(1).ok_or_else(|| {
                                    Error::SourceProtocol(
                                        "validity bucket check counter overflow".to_owned(),
                                    )
                                })?;
                            let bucket = validity_bucket_at_level(not_before_ms, level);
                            let summary_key =
                                validity_summary_key_from_prefix(&prefix, level, bucket);
                            let encoded = snapshot.get_cf(&summary_cf, &summary_key)?.ok_or_else(
                                || Error::CorruptValue {
                                    column_family: CF_NAME_SUFFIX_VALIDITY_HIERARCHY,
                                    reason: format!(
                                        "ready synopsis lacks level {level} bucket {bucket} for {}",
                                        query.pattern.domain()
                                    ),
                                },
                            )?;
                            let summary = ValiditySummary::decode(
                                CF_NAME_SUFFIX_VALIDITY_HIERARCHY,
                                &encoded,
                            )?;
                            if !summary.could_match(minimum_not_after, maximum_not_after) {
                                selected_level = level;
                                selected_bucket = bucket;
                                break;
                            }
                        }
                        validity_buckets_skipped =
                            validity_buckets_skipped.checked_add(1).ok_or_else(|| {
                                Error::SourceProtocol(
                                    "validity bucket skip counter overflow".to_owned(),
                                )
                            })?;
                        last_scanned = Some(QueryCursor::from_posting_key(
                            true,
                            &validity_bucket_end_key(&prefix, selected_level, selected_bucket),
                        ));
                        let Some(older_upper) =
                            previous_validity_bucket_upper_ms(selected_level, selected_bucket)
                        else {
                            break;
                        };
                        if query
                            .issued_after_ms
                            .is_some_and(|lower| older_upper < lower)
                        {
                            break;
                        }
                        iterator.seek(index_seek_key(&prefix, older_upper));
                        current_validity_bucket = None;
                        continue;
                    }
                    current_validity_bucket = Some(day_bucket);
                }
            }

            scanned += 1;
            last_scanned = Some(QueryCursor::from_posting_key(
                query.pattern.is_wildcard(),
                &key,
            ));

            // The posting order allows a sound early stop at the inclusive
            // issued-after bound; all subsequent postings are still older.
            if query
                .issued_after_ms
                .is_some_and(|lower_bound| not_before_ms < lower_bound)
            {
                has_more = false;
                break;
            }
            if !query.matches_times(not_before_ms, not_after_ms) {
                iterator.next();
                continue;
            }

            matched_ids.push(certificate_id);
            iterator.next();
        }
        iterator.status()?;

        // RocksDB can group these point reads by SST and avoid repeated filter
        // and index-block work. The result vector retains input order, so the
        // posting key remains the sole ordering authority.
        let metadata_cf = self.cf(CF_CERTIFICATE_META)?;
        let metadata = snapshot.multi_get_cf(
            matched_ids
                .iter()
                .map(|certificate_id| (&metadata_cf, certificate_id.as_bytes())),
        );
        let mut results = Vec::with_capacity(matched_ids.len());
        for (certificate_id, value) in matched_ids.into_iter().zip(metadata) {
            let value = value?.ok_or_else(|| Error::CorruptValue {
                column_family: CF_CERTIFICATE_META,
                reason: format!("posting refers to absent certificate {certificate_id}"),
            })?;
            results.push(QueryResult {
                certificate: decode(CF_CERTIFICATE_META, value.as_ref())?,
            });
        }

        Ok(QueryPage {
            next_cursor: has_more.then_some(last_scanned).flatten(),
            truncated: has_more,
            results,
            postings_scanned: scanned,
            validity_buckets_checked,
            validity_buckets_skipped,
        })
    }

    fn prepare_certificate(&self, certificate: &CertificateInput) -> Result<PreparedCertificate> {
        let certificate_id = certificate.id();
        let (dns_names, rejected_dns_names) = normalize_names(&certificate.dns_names);
        let metadata = CertificateMetadata {
            certificate_id,
            not_before_ms: certificate.not_before_ms,
            not_after_ms: certificate.not_after_ms,
            dns_names,
            rejected_dns_names,
        };

        if let Some(existing) = self.certificate(certificate_id)? {
            if existing != metadata {
                return Err(Error::CertificateConflict { certificate_id });
            }
            let existing_der = self.certificate_der(certificate_id)?;
            if existing_der.as_deref() != Some(certificate.der.as_slice()) {
                return Err(Error::CertificateConflict { certificate_id });
            }
            return Ok(PreparedCertificate {
                metadata,
                der: Vec::new(),
                is_new: false,
            });
        }

        Ok(PreparedCertificate {
            metadata,
            der: certificate.der.clone(),
            is_new: true,
        })
    }

    fn append_certificate(
        &self,
        batch: &mut WriteBatch,
        prepared: PreparedCertificate,
        validity_summaries: &mut BTreeMap<Vec<u8>, ValiditySummary>,
    ) -> Result<()> {
        let id = prepared.metadata.certificate_id;
        batch.put_cf(
            &self.cf(CF_CERTIFICATE_META)?,
            id.as_bytes(),
            encode(&prepared.metadata)?,
        );
        batch.put_cf(&self.cf(CF_CERTIFICATE_DER)?, id.as_bytes(), prepared.der);

        let mut exact = BTreeSet::new();
        let mut suffix = BTreeSet::new();
        for name in &prepared.metadata.dns_names {
            if !name.wildcard {
                exact.insert(name.base.as_str());
            }
            suffix.extend(name.wildcard_postings());
        }
        for name in exact {
            batch.put_cf(
                &self.cf(CF_NAME_EXACT)?,
                index_key(
                    name,
                    prepared.metadata.not_before_ms,
                    prepared.metadata.not_after_ms,
                    id,
                ),
                [],
            );
        }
        for name in suffix {
            batch.put_cf(
                &self.cf(CF_NAME_SUFFIX)?,
                index_key(
                    name,
                    prepared.metadata.not_before_ms,
                    prepared.metadata.not_after_ms,
                    id,
                ),
                [],
            );
            include_validity_summary(
                validity_summaries,
                name,
                prepared.metadata.not_before_ms,
                prepared.metadata.not_after_ms,
            );
        }
        Ok(())
    }

    fn write_batch(&self, batch: WriteBatch) -> Result<()> {
        let mut options = WriteOptions::default();
        options.set_sync(self.durable_writes);
        self.db.write_opt(batch, &options)?;
        Ok(())
    }

    fn initialize_schema(&self) -> Result<()> {
        let cf = self.cf(CF_DEFAULT)?;
        if self.db.get_cf(&cf, SCHEMA_VERSION_KEY)?.is_none() {
            let mut batch = WriteBatch::default();
            batch.put_cf(&cf, SCHEMA_VERSION_KEY, SCHEMA_VERSION.to_be_bytes());
            batch.put_cf(
                &cf,
                VALIDITY_SUMMARIES_READY_KEY,
                VALIDITY_SUMMARIES_READY_VALUE,
            );
            return self.write_batch(batch);
        }
        self.verify_schema()
    }

    /// Accepts an already-initialized schema without writing, so a read-only
    /// follower can reject a version it cannot interpret.
    fn verify_schema(&self) -> Result<()> {
        let cf = self.cf(CF_DEFAULT)?;
        match self.db.get_cf(&cf, SCHEMA_VERSION_KEY)? {
            Some(value) if value.as_ref() == SCHEMA_VERSION.to_be_bytes() => Ok(()),
            Some(value) => Err(Error::CorruptValue {
                column_family: CF_DEFAULT,
                reason: format!(
                    "unsupported schema version bytes {}; expected {}",
                    hex::encode(value),
                    SCHEMA_VERSION
                ),
            }),
            None => Err(Error::CorruptValue {
                column_family: CF_DEFAULT,
                reason: "the database has no schema version; run `certrax init` first".to_owned(),
            }),
        }
    }

    fn cf(&self, name: &'static str) -> Result<Arc<rocksdb::BoundColumnFamily<'_>>> {
        self.db
            .cf_handle(name)
            .ok_or(Error::MissingColumnFamily(name))
    }
}

fn validity_summaries_ready_value(value: Option<&[u8]>) -> Result<bool> {
    match value {
        None => Ok(false),
        Some(value) if value == VALIDITY_SUMMARIES_READY_VALUE => Ok(true),
        Some(value) => Err(Error::CorruptValue {
            column_family: CF_DEFAULT,
            reason: format!(
                "validity-summary ready marker has bytes {}, expected {}",
                hex::encode(value),
                hex::encode(VALIDITY_SUMMARIES_READY_VALUE)
            ),
        }),
    }
}

fn delete_staged_range(
    batch: &mut WriteBatch,
    cf: &impl rocksdb::AsColumnFamilyRef,
    log_id: LogId,
) {
    let mut start = Vec::with_capacity(40);
    start.extend_from_slice(log_id.as_bytes());
    start.extend_from_slice(&0_u64.to_be_bytes());
    let mut end = Vec::with_capacity(41);
    end.extend_from_slice(log_id.as_bytes());
    end.extend_from_slice(&u64::MAX.to_be_bytes());
    end.push(0);
    batch.delete_range_cf(cf, start, end);
}

fn bulk_column_family(column: BulkColumn) -> &'static str {
    match column {
        BulkColumn::CertificateMetadata => CF_CERTIFICATE_META,
        BulkColumn::CertificateDer => CF_CERTIFICATE_DER,
        BulkColumn::ExactName => CF_NAME_EXACT,
        BulkColumn::SuffixName => CF_NAME_SUFFIX,
        BulkColumn::SuffixValidityHierarchy => CF_NAME_SUFFIX_VALIDITY_HIERARCHY,
        BulkColumn::CtEntry => CF_CT_ENTRY,
    }
}

#[derive(Debug)]
struct PreparedCertificate {
    metadata: CertificateMetadata,
    der: Vec<u8>,
    is_new: bool,
}

fn normalize_names(raw_names: &[String]) -> (Vec<NormalizedDnsName>, Vec<String>) {
    let mut accepted = BTreeSet::new();
    let mut rejected = BTreeSet::new();
    for raw in raw_names {
        match NormalizedDnsName::parse_certificate_name(raw) {
            Ok(name) => {
                accepted.insert(name);
            }
            Err(_) => {
                rejected.insert(raw.clone());
            }
        }
    }
    (
        accepted.into_iter().collect(),
        rejected.into_iter().collect(),
    )
}

fn validate_batch(log_id: LogId, expected: u64, entries: &[CtEntry]) -> Result<()> {
    for (offset, entry) in entries.iter().enumerate() {
        if entry.log_id != log_id {
            return Err(Error::MixedLogBatch {
                expected: log_id,
                actual: entry.log_id,
            });
        }
        let wanted = expected
            .checked_add(offset as u64)
            .ok_or(Error::NonContiguousBatch {
                log_id,
                expected: u64::MAX,
                actual: entry.leaf_index,
            })?;
        if entry.leaf_index != wanted {
            return Err(Error::NonContiguousBatch {
                log_id,
                expected: wanted,
                actual: entry.leaf_index,
            });
        }
    }
    Ok(())
}

fn value_options(cache: rocksdb::Cache) -> Options {
    let mut block = BlockBasedOptions::default();
    block.set_block_cache(&cache);
    block.set_bloom_filter(10.0, false);
    block.set_cache_index_and_filter_blocks(true);
    block.set_pin_l0_filter_and_index_blocks_in_cache(true);

    let mut options = Options::default();
    options.set_block_based_table_factory(&block);
    options.set_compression_type(rocksdb::DBCompressionType::Lz4);
    options.set_level_compaction_dynamic_level_bytes(true);
    options
}

fn staging_options(cache: rocksdb::Cache, config: &IndexConfig) -> Options {
    // Staging is scanned in log/leaf order and later deleted. Its multi-KiB
    // values benefit from shared compression across entries and larger SSTs.
    let mut block = BlockBasedOptions::default();
    block.set_block_cache(&cache);
    block.set_block_size(64 * 1024);
    block.set_index_type(BlockBasedIndexType::TwoLevelIndexSearch);
    block.set_cache_index_and_filter_blocks(true);
    block.set_pin_top_level_index_and_filter(true);
    let mut options = Options::default();
    options.set_block_based_table_factory(&block);
    options.set_compression_type(rocksdb::DBCompressionType::Lz4);
    options.set_level_compaction_dynamic_level_bytes(true);
    options.set_write_buffer_size(
        config
            .staging_write_buffer_bytes
            .min(config.write_buffer_bytes)
            .max(1),
    );
    options.set_max_write_buffer_number(4);
    options.set_target_file_size_base(config.staging_target_file_bytes);
    options
}

fn validity_summary_options(cache: rocksdb::Cache) -> Options {
    let mut options = value_options(cache);
    options.set_merge_operator_associative("certrax-validity-summary-v1", merge_validity_summaries);
    options
}

/// Constructs the exact table/index configuration used by exact and suffix
/// posting column families. Public exposure keeps standalone scale validation
/// mechanically identical to production instead of duplicating RocksDB knobs.
#[doc(hidden)]
pub fn index_options(cache: rocksdb::Cache) -> Options {
    let mut block = BlockBasedOptions::default();
    block.set_block_cache(&cache);
    block.set_block_size(16 * 1024);
    block.set_bloom_filter(10.0, false);
    // Search uses domain-prefix seeks, never whole posting-key point lookups.
    // Storing only prefix hashes avoids approximately 10 Bloom bits for every
    // certificate posting at billion-key cardinalities.
    block.set_whole_key_filtering(false);
    // Large SST index/filter structures remain demand-paged in the bounded
    // block cache. Only their compact top-level indexes are pinned.
    block.set_index_type(BlockBasedIndexType::TwoLevelIndexSearch);
    block.set_partition_filters(true);
    block.set_metadata_block_size(32 * 1024);
    block.set_cache_index_and_filter_blocks(true);
    block.set_pin_l0_filter_and_index_blocks_in_cache(true);
    block.set_pin_top_level_index_and_filter(true);

    let mut options = Options::default();
    options.set_block_based_table_factory(&block);
    options.set_compression_type(rocksdb::DBCompressionType::Lz4);
    options.set_level_compaction_dynamic_level_bytes(true);
    options.set_prefix_extractor(SliceTransform::create(
        "domain-through-nul",
        posting_prefix_transform,
        Some(posting_prefix_in_domain),
    ));
    options.set_memtable_prefix_bloom_ratio(0.1);
    options
}

fn posting_prefix_transform(key: &[u8]) -> &[u8] {
    let end = key
        .iter()
        .position(|byte| *byte == 0)
        .map_or(key.len(), |position| position + 1);
    &key[..end]
}

fn posting_prefix_in_domain(key: &[u8]) -> bool {
    key.iter()
        .position(|byte| *byte == 0)
        .is_some_and(|position| position > 0)
}

#[inline]
fn descending_i64(value: i64) -> [u8; 8] {
    (!(value as u64 ^ (1_u64 << 63))).to_be_bytes()
}

#[inline]
fn from_descending_i64(encoded: [u8; 8]) -> i64 {
    ((!u64::from_be_bytes(encoded)) ^ (1_u64 << 63)) as i64
}

fn index_prefix(domain: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(domain.len() + 1);
    key.extend_from_slice(domain.as_bytes());
    key.push(0);
    key
}

fn validity_summary_key(domain: &str, not_before_ms: i64, level: usize) -> Vec<u8> {
    validity_summary_key_from_prefix(
        &index_prefix(domain),
        level,
        validity_bucket_at_level(not_before_ms, level),
    )
}

fn validity_summary_key_from_prefix(prefix: &[u8], level: usize, bucket: i64) -> Vec<u8> {
    let mut key = Vec::with_capacity(prefix.len() + 9);
    key.extend_from_slice(prefix);
    key.push(level as u8);
    key.extend_from_slice(&bucket.to_be_bytes());
    key
}

fn include_validity_summary(
    summaries: &mut BTreeMap<Vec<u8>, ValiditySummary>,
    domain: &str,
    not_before_ms: i64,
    not_after_ms: i64,
) {
    let incoming = ValiditySummary::singleton(not_after_ms);
    for level in 0..VALIDITY_LEVELS {
        summaries
            .entry(validity_summary_key(domain, not_before_ms, level))
            .and_modify(|summary| summary.include(incoming))
            .or_insert(incoming);
    }
}

fn previous_validity_bucket_upper_ms(level: usize, bucket: i64) -> Option<i64> {
    let start = i128::from(bucket) * i128::from(validity_bucket_width_ms(level));
    (start > i128::from(i64::MIN))
        .then(|| start - 1)
        .and_then(|upper| i64::try_from(upper).ok())
}

fn validity_bucket_end_key(prefix: &[u8], level: usize, bucket: i64) -> Vec<u8> {
    let mathematical_start = i128::from(bucket) * i128::from(validity_bucket_width_ms(level));
    let oldest_representable =
        mathematical_start.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
    let mut key = Vec::with_capacity(prefix.len() + INDEX_TAIL_LEN);
    key.extend_from_slice(prefix);
    key.extend_from_slice(&descending_i64(oldest_representable));
    key.resize(prefix.len() + INDEX_TAIL_LEN, 0xff);
    key
}

fn index_key(
    domain: &str,
    not_before_ms: i64,
    not_after_ms: i64,
    certificate_id: CertificateId,
) -> Vec<u8> {
    let mut key = index_prefix(domain);
    key.reserve(INDEX_TAIL_LEN);
    key.extend_from_slice(&descending_i64(not_before_ms));
    key.extend_from_slice(&descending_i64(not_after_ms));
    key.extend_from_slice(certificate_id.as_bytes());
    key
}

fn index_seek_key(prefix: &[u8], upper_not_before_ms: i64) -> Vec<u8> {
    let mut key = Vec::with_capacity(prefix.len() + INDEX_TAIL_LEN);
    key.extend_from_slice(prefix);
    key.extend_from_slice(&descending_i64(upper_not_before_ms));
    key.resize(prefix.len() + INDEX_TAIL_LEN, 0);
    key
}

fn decode_index_tail(key: &[u8], prefix_len: usize) -> Result<(i64, i64, CertificateId)> {
    if key.len() != prefix_len + INDEX_TAIL_LEN {
        return Err(Error::CorruptValue {
            column_family: "name index",
            reason: format!(
                "posting has {} bytes after prefix, expected {INDEX_TAIL_LEN}",
                key.len().saturating_sub(prefix_len)
            ),
        });
    }
    let tail = &key[prefix_len..];
    let not_before = from_descending_i64(tail[0..8].try_into().unwrap());
    let not_after = from_descending_i64(tail[8..16].try_into().unwrap());
    let id = CertificateId::from_bytes(tail[16..48].try_into().unwrap());
    Ok((not_before, not_after, id))
}

fn stream_start_key(log_id: LogId) -> Vec<u8> {
    let mut key = b"certrax/stream-start-v1/".to_vec();
    key.extend_from_slice(log_id.as_bytes());
    key
}

fn ct_entry_key(log_id: LogId, leaf_index: u64) -> [u8; 40] {
    let mut key = [0_u8; 40];
    key[..32].copy_from_slice(log_id.as_bytes());
    key[32..].copy_from_slice(&leaf_index.to_be_bytes());
    key
}

fn encode<T: serde::Serialize>(value: &T) -> Result<Vec<u8>> {
    postcard::to_allocvec(value).map_err(|error| Error::Serialization(error.to_string()))
}

fn decode<T: serde::de::DeserializeOwned>(column_family: &'static str, bytes: &[u8]) -> Result<T> {
    postcard::from_bytes(bytes).map_err(|error| Error::CorruptValue {
        column_family,
        reason: error.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::thread;

    use tempfile::TempDir;

    use super::*;
    use crate::domain::NamePattern;
    use crate::model::EntryType;

    fn log(byte: u8) -> LogId {
        LogId::from_bytes([byte; 32])
    }

    #[test]
    fn stream_anchor_is_durable_excludes_history_and_never_replaces_saved_progress() {
        let (directory, index) = database();
        let id = log(201);
        let mut frontier = MerkleFrontier::new();
        for i in 0..17 {
            frontier.append_leaf_input(&[i]).unwrap();
        }
        let head = VerifiedTreeHead {
            log_id: id,
            tree_size: 17,
            root_hash: frontier.root().unwrap(),
            signed_payload: b"verified".to_vec(),
        };
        let mut wrong = head.clone();
        wrong.root_hash[0] ^= 1;
        assert!(index.initialize_stream_at_head(&wrong, &frontier).is_err());
        assert!(index.needs_stream_bootstrap(id).unwrap());
        assert!(index.initialize_stream_at_head(&head, &frontier).unwrap());
        assert_eq!(
            index
                .db
                .iterator_cf(&index.cf(CF_CT_ENTRY).unwrap(), IteratorMode::Start)
                .count(),
            0
        );
        assert_eq!(
            index
                .db
                .iterator_cf(&index.cf(CF_CERTIFICATE_META).unwrap(), IteratorMode::Start)
                .count(),
            0
        );
        assert_eq!(index.ingestion_start(id).unwrap(), 17);
        assert!(!index.initialize_stream_at_head(&head, &frontier).unwrap());
        drop(index);
        let index = RocksIndex::open(directory.path(), IndexConfig::default()).unwrap();
        assert!(!index.needs_stream_bootstrap(id).unwrap());
        assert_eq!(index.log_cursor(id).unwrap(), 17);
        assert_eq!(index.verified_head(id).unwrap(), Some(head.clone()));
        assert_eq!(index.merkle_frontier(id).unwrap(), Some(frontier.clone()));
        assert_eq!(index.ingestion_start(id).unwrap(), 17);
        let next = entry(id, 17, 0, 0, 1, &["new.example"]);
        frontier.append_leaf_input(&next.leaf_input).unwrap();
        let grown = VerifiedTreeHead {
            tree_size: 18,
            root_hash: frontier.root().unwrap(),
            ..head
        };
        index.prepare_staging(&grown).unwrap();
        index
            .stage_log_batch(id, 17, std::slice::from_ref(&next))
            .unwrap();
        assert!(!index.initialize_stream_at_head(&grown, &frontier).unwrap());
        assert_eq!(index.log_cursor(id).unwrap(), 17);
        assert_eq!(index.staging_state(id).unwrap().unwrap().next_staged, 18);

        // Existing legacy staging at cursor zero must not be silently skipped.
        let staged_id = log(202);
        let staged_head = VerifiedTreeHead {
            log_id: staged_id,
            ..grown.clone()
        };
        index.prepare_staging(&staged_head).unwrap();
        assert!(
            !index
                .initialize_stream_at_head(&staged_head, &frontier)
                .unwrap()
        );
        assert_eq!(index.ingestion_start(staged_id).unwrap(), 0);
        let committed_id = log(203);
        let legacy = entry(committed_id, 0, 0, 0, 1, &[]);
        index.commit_log_batch(committed_id, 0, &[legacy]).unwrap();
        assert!(!index.needs_stream_bootstrap(committed_id).unwrap());

        // Empty logs still need a durable marker: their future entries start at zero.
        let empty_id = log(204);
        let empty_head = VerifiedTreeHead {
            log_id: empty_id,
            tree_size: 0,
            root_hash: crate::merkle::empty_root(),
            signed_payload: vec![],
        };
        assert!(
            index
                .initialize_stream_at_head(&empty_head, &MerkleFrontier::new())
                .unwrap()
        );
        drop(index);
        let index = RocksIndex::open(directory.path(), IndexConfig::default()).unwrap();
        assert!(!index.needs_stream_bootstrap(empty_id).unwrap());
        assert_eq!(index.ingestion_start(empty_id).unwrap(), 0);
    }

    /// Isolated staging benchmark: includes hashing, serialization, WAL sync,
    /// and concurrent log writers. Does not contact CT servers or index DER.
    #[test]
    #[ignore = "writes a temporary synthetic staging database; run with --nocapture"]
    fn benchmark_concurrent_staging() {
        let directory = tempfile::tempdir().unwrap();
        let unique_payloads = std::env::var_os("CERTRAX_BENCH_UNIQUE_PAYLOADS").is_some();
        fn fill_unique(payload: &mut [u8], log: u64, leaf: u64) {
            let mut random = ((log + 1) << 32) | (leaf + 1);
            for byte in &mut payload[..2048] {
                random ^= random << 13;
                random ^= random >> 7;
                random ^= random << 17;
                *byte = random as u8;
            }
        }
        let logs = 16_u64;
        let entries_per_log = 16_384_u64;
        let batch_entries = 256_u64;
        let index = RocksIndex::open(directory.path(), IndexConfig::default()).unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(logs as usize));
        let mut workers = Vec::new();
        let started = std::time::Instant::now();
        for number in 0..logs {
            let index = index.clone();
            let barrier = barrier.clone();
            workers.push(thread::spawn(move || {
                let log_id = log(number as u8);
                // Partly shared payloads approximate compressible CT chains;
                // this is not a representative public-certificate corpus.
                let mut payload = vec![0_u8; 4096];
                let mut random = number + 1;
                for byte in &mut payload[..2048] {
                    random ^= random << 13;
                    random ^= random >> 7;
                    random ^= random << 17;
                    *byte = random as u8;
                }
                let mut entries: Vec<_> = (0..batch_entries)
                    .map(|i| {
                        let mut entry = entry(log_id, i, 1, 0, 1, &[]);
                        entry.leaf_input = payload.clone();
                        entry.certificate = None;
                        entry
                    })
                    .collect();
                let mut frontier = MerkleFrontier::new();
                for leaf in 0..entries_per_log {
                    if unique_payloads {
                        fill_unique(&mut payload, number, leaf);
                    }
                    frontier.append_leaf_input(&payload).unwrap();
                }
                let head = VerifiedTreeHead {
                    log_id,
                    tree_size: entries_per_log,
                    root_hash: frontier.root().unwrap(),
                    signed_payload: Vec::new(),
                };
                index.prepare_staging(&head).unwrap();
                barrier.wait();
                let ingest_started = std::time::Instant::now();
                for start in (0..entries_per_log).step_by(batch_entries as usize) {
                    for (offset, entry) in entries.iter_mut().enumerate() {
                        entry.leaf_index = start + offset as u64;
                        if unique_payloads {
                            fill_unique(&mut entry.leaf_input, number, entry.leaf_index);
                        }
                    }
                    index.stage_log_batch(log_id, start, &entries).unwrap();
                }
                let elapsed = ingest_started.elapsed();
                index.verify_staging_root(log_id).unwrap();
                elapsed
            }));
        }
        let ingest_seconds = workers
            .into_iter()
            .map(|worker| worker.join().unwrap().as_secs_f64())
            .fold(0.0_f64, f64::max);
        index.flush_all().unwrap();
        eprintln!(
            "staging_benchmark entries={} unique_payloads={unique_payloads} sync=true logs={logs} batch_entries={batch_entries} ingest_seconds={ingest_seconds:.3} entries_per_second={:.0} elapsed_with_setup_and_flush={:.3}",
            logs * entries_per_log,
            (logs * entries_per_log) as f64 / ingest_seconds,
            started.elapsed().as_secs_f64()
        );
        eprintln!(
            "storage={}",
            serde_json::to_string(&index.storage_metrics().unwrap()).unwrap()
        );
        drop(index);
        let reopened = RocksIndex::open(directory.path(), IndexConfig::default()).unwrap();
        for number in 0..logs {
            let state = reopened.staging_state(log(number as u8)).unwrap().unwrap();
            assert_eq!(state.next_staged, entries_per_log);
            assert!(state.root_verified);
        }
    }

    fn entry(
        log_id: LogId,
        leaf_index: u64,
        der_byte: u8,
        not_before_ms: i64,
        not_after_ms: i64,
        names: &[&str],
    ) -> CtEntry {
        CtEntry {
            log_id,
            leaf_index,
            leaf_timestamp_ms: not_before_ms.max(0) as u64,
            entry_type: EntryType::X509,
            leaf_input: vec![leaf_index as u8],
            extra_data: vec![],
            certificate: Some(CertificateInput {
                der: vec![der_byte],
                not_before_ms,
                not_after_ms,
                dns_names: names.iter().map(ToString::to_string).collect(),
            }),
            issuer_fingerprints: Vec::new(),
        }
    }

    fn database() -> (TempDir, RocksIndex) {
        let directory = tempfile::tempdir().unwrap();
        let index = RocksIndex::open(
            directory.path(),
            IndexConfig {
                block_cache_bytes: 8 * 1024 * 1024,
                write_buffer_bytes: 16 * 1024 * 1024,
                durable_writes: false,
                background_threads: 2,
                ..IndexConfig::default()
            },
        )
        .unwrap();
        (directory, index)
    }

    #[test]
    fn follower_queries_a_locked_primary_and_advances_only_on_catch_up() {
        let (directory, primary) = database();
        let follower_directory = tempfile::tempdir().unwrap();
        let log_id = log(7);
        primary
            .commit_log_batch(
                log_id,
                0,
                &[entry(log_id, 0, 1, 10, 20, &["a.example.com"])],
            )
            .unwrap();

        // The follower opens while the primary still holds the LOCK, which a
        // second primary open would fail on.
        assert!(RocksIndex::open(directory.path(), IndexConfig::default()).is_err());
        let follower = RocksIndex::open_secondary(
            directory.path(),
            follower_directory.path(),
            IndexConfig::default(),
        )
        .unwrap();
        assert!(follower.is_secondary());
        follower.catch_up_with_primary().unwrap();

        let query = Query::new(NamePattern::parse("*.example.com").unwrap());
        assert_eq!(follower.query(&query).unwrap().results.len(), 1);

        // A write the follower has not caught up to stays invisible, so a
        // paged scan cannot observe a moving target mid-page.
        primary
            .commit_log_batch(
                log_id,
                1,
                &[entry(log_id, 1, 2, 30, 40, &["b.example.com"])],
            )
            .unwrap();
        assert_eq!(follower.query(&query).unwrap().results.len(), 1);

        follower.catch_up_with_primary().unwrap();
        assert_eq!(follower.query(&query).unwrap().results.len(), 2);
    }

    #[test]
    fn concurrent_staging_same_log_compares_cursor_atomically() {
        let (_directory, index) = database();
        let log_id = log(42);
        let entries = vec![entry(log_id, 0, 1, 0, 1, &[])];
        let mut frontier = MerkleFrontier::new();
        frontier.append_leaf_input(&entries[0].leaf_input).unwrap();
        let head = VerifiedTreeHead {
            log_id,
            tree_size: 1,
            root_hash: frontier.root().unwrap(),
            signed_payload: vec![],
        };
        index.prepare_staging(&head).unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let index = index.clone();
                let entries = entries.clone();
                let barrier = barrier.clone();
                thread::spawn(move || {
                    barrier.wait();
                    index.stage_log_batch(log_id, 0, &entries)
                })
            })
            .collect();
        let mut committed = 0;
        for worker in workers {
            match worker.join().unwrap() {
                Ok(_) => committed += 1,
                Err(Error::CursorConflict {
                    expected: 0,
                    actual: 1,
                    ..
                }) => {}
                other => panic!("unexpected concurrent stage result: {other:?}"),
            }
        }
        assert_eq!(committed, 1);
        let state = index.verify_staging_root(log_id).unwrap();
        assert_eq!(state.frontier, frontier);
        assert_eq!(
            index.staged_entries_bounded(log_id, 0, 16, 1).unwrap(),
            entries
        );
    }

    #[test]
    fn signed_timestamp_encoding_is_descending_for_extremes() {
        let values = [i64::MAX, 100, 0, -100, i64::MIN];
        let encoded: Vec<_> = values.into_iter().map(descending_i64).collect();
        assert!(encoded.windows(2).all(|pair| pair[0] < pair[1]));
        for value in values {
            assert_eq!(from_descending_i64(descending_i64(value)), value);
        }
    }

    #[test]
    fn exact_and_descendant_queries_are_sorted_and_distinct() {
        let (_directory, index) = database();
        let log_id = log(1);
        let entries = vec![
            entry(log_id, 0, 1, 100, 1_000, &["example.com"]),
            entry(log_id, 1, 2, 300, 900, &["a.example.com"]),
            entry(log_id, 2, 3, 200, 800, &["b.a.example.com"]),
            entry(log_id, 3, 4, 400, 700, &["*.example.com"]),
        ];
        index.commit_log_batch(log_id, 0, &entries).unwrap();

        let exact = index
            .query(&Query::new(NamePattern::parse("example.com").unwrap()))
            .unwrap();
        assert_eq!(exact.results.len(), 1, "apex exact excludes wildcard SAN");
        assert_eq!(exact.results[0].certificate.not_before_ms, 100);

        let descendants = index
            .query(&Query::new(NamePattern::parse("*.example.com").unwrap()))
            .unwrap();
        let starts: Vec<_> = descendants
            .results
            .iter()
            .map(|result| result.certificate.not_before_ms)
            .collect();
        assert_eq!(starts, vec![400, 300, 200]);
    }

    #[test]
    fn one_certificate_with_multiple_matching_sans_has_one_suffix_posting() {
        let (_directory, index) = database();
        let log_id = log(2);
        index
            .commit_log_batch(
                log_id,
                0,
                &[entry(
                    log_id,
                    0,
                    7,
                    100,
                    200,
                    &["a.example.com", "b.example.com", "x.a.example.com"],
                )],
            )
            .unwrap();
        let page = index
            .query(&Query::new(NamePattern::parse("*.example.com").unwrap()))
            .unwrap();
        assert_eq!(page.results.len(), 1);
        assert_eq!(page.postings_scanned, 1);
    }

    #[test]
    fn filters_and_cursor_pagination_make_progress_without_duplicates() {
        let (_directory, index) = database();
        let log_id = log(3);
        let entries: Vec<_> = (0..8)
            .map(|offset| {
                entry(
                    log_id,
                    offset,
                    offset as u8,
                    800 - offset as i64 * 100,
                    2_000,
                    &["a.example.com"],
                )
            })
            .collect();
        index.commit_log_batch(log_id, 0, &entries).unwrap();

        let mut query = Query::new(NamePattern::parse("*.example.com").unwrap());
        query.limit = 2;
        query.scan_budget = 3;
        query.issued_before_ms = Some(600);

        let first = index.query(&query).unwrap();
        assert_eq!(
            first
                .results
                .iter()
                .map(|result| result.certificate.not_before_ms)
                .collect::<Vec<_>>(),
            vec![600, 500]
        );
        assert!(first.truncated);
        assert_eq!(first.postings_scanned, 2);

        query.cursor = first.next_cursor;
        let second = index.query(&query).unwrap();
        assert_eq!(
            second
                .results
                .iter()
                .map(|result| result.certificate.not_before_ms)
                .collect::<Vec<_>>(),
            vec![400, 300]
        );

        let mut wrong_index = Query::new(NamePattern::parse("a.example.com").unwrap());
        wrong_index.cursor = second.next_cursor;
        if wrong_index.cursor.is_some() {
            assert!(matches!(
                index.query(&wrong_index),
                Err(Error::CursorPatternMismatch)
            ));
        }
    }

    #[test]
    fn upper_not_before_filters_seek_without_scanning_newer_postings() {
        let (_directory, index) = database();
        let log_id = log(13);
        let entries: Vec<_> = (0..8)
            .map(|offset| {
                entry(
                    log_id,
                    offset,
                    (offset + 20) as u8,
                    800 - offset as i64 * 100,
                    2_000,
                    &["historical.example"],
                )
            })
            .collect();
        index.commit_log_batch(log_id, 0, &entries).unwrap();

        let mut issued = Query::new(NamePattern::parse("historical.example").unwrap());
        issued.limit = 1;
        issued.scan_budget = 1;
        issued.issued_before_ms = Some(200);
        let page = index.query(&issued).unwrap();
        assert_eq!(page.postings_scanned, 1);
        assert_eq!(page.results[0].certificate.not_before_ms, 200);

        let mut valid = Query::new(NamePattern::parse("historical.example").unwrap());
        valid.limit = 1;
        valid.scan_budget = 1;
        valid.valid_at_ms = Some(250);
        let page = index.query(&valid).unwrap();
        assert_eq!(page.postings_scanned, 1);
        assert_eq!(page.results[0].certificate.not_before_ms, 200);
    }

    #[test]
    fn raw_parse_failure_advances_cursor_but_gap_does_not() {
        let (_directory, index) = database();
        let log_id = log(4);
        let opaque = CtEntry {
            log_id,
            leaf_index: 0,
            leaf_timestamp_ms: 1,
            entry_type: EntryType::Opaque,
            leaf_input: vec![0xff],
            extra_data: vec![0xfe],
            certificate: None,
            issuer_fingerprints: Vec::new(),
        };
        index.commit_log_batch(log_id, 0, &[opaque]).unwrap();
        assert_eq!(index.log_cursor(log_id).unwrap(), 1);

        let gap = entry(log_id, 2, 1, 0, 1, &["a.example"]);
        assert!(matches!(
            index.commit_log_batch(log_id, 1, &[gap]),
            Err(Error::NonContiguousBatch { .. })
        ));
        assert_eq!(index.log_cursor(log_id).unwrap(), 1);
    }

    #[test]
    fn malformed_names_are_retained_but_do_not_block_commit() {
        let (_directory, index) = database();
        let log_id = log(5);
        let input = entry(log_id, 0, 42, 100, 200, &["good.example", "bad..example"]);
        let id = input.certificate.as_ref().unwrap().id();
        let outcome = index.commit_log_batch(log_id, 0, &[input]).unwrap();
        assert_eq!(outcome.rejected_dns_names, 1);
        let metadata = index.certificate(id).unwrap().unwrap();
        assert_eq!(metadata.dns_names.len(), 1);
        assert_eq!(metadata.rejected_dns_names, vec!["bad..example"]);
    }

    #[test]
    fn conflicting_metadata_for_same_der_is_rejected_within_one_batch() {
        let (_directory, index) = database();
        let log_id = log(7);
        let first = entry(log_id, 0, 55, 100, 200, &["a.example"]);
        let second = entry(log_id, 1, 55, 101, 200, &["a.example"]);
        assert!(matches!(
            index.commit_log_batch(log_id, 0, &[first, second]),
            Err(Error::CertificateConflict { .. })
        ));
        assert_eq!(index.log_cursor(log_id).unwrap(), 0);
    }

    #[test]
    fn concurrent_readers_observe_atomic_commits() {
        let (_directory, index) = database();
        let index = Arc::new(index);
        let log_id = log(6);
        let entries: Vec<_> = (0..100)
            .map(|offset| {
                entry(
                    log_id,
                    offset,
                    offset as u8,
                    offset as i64,
                    1_000,
                    &["parallel.example"],
                )
            })
            .collect();
        index.commit_log_batch(log_id, 0, &entries).unwrap();

        let readers: Vec<_> = (0..8)
            .map(|_| {
                let index = Arc::clone(&index);
                thread::spawn(move || {
                    let mut query = Query::new(NamePattern::parse("parallel.example").unwrap());
                    query.limit = 100;
                    query.scan_budget = 100;
                    index.query(&query).unwrap().results.len()
                })
            })
            .collect();
        assert!(
            readers
                .into_iter()
                .all(|reader| reader.join().unwrap() == 100)
        );
    }

    #[test]
    fn cursor_postings_and_metadata_survive_reopen() {
        let (directory, index) = database();
        let log_id = log(8);
        index
            .commit_log_batch(
                log_id,
                0,
                &[entry(log_id, 0, 88, 123, 456, &["durable.example"])],
            )
            .unwrap();
        drop(index);

        let reopened = RocksIndex::open(
            directory.path(),
            IndexConfig {
                block_cache_bytes: 8 * 1024 * 1024,
                write_buffer_bytes: 16 * 1024 * 1024,
                durable_writes: false,
                background_threads: 2,
                ..IndexConfig::default()
            },
        )
        .unwrap();
        assert_eq!(reopened.log_cursor(log_id).unwrap(), 1);
        let page = reopened
            .query(&Query::new(NamePattern::parse("durable.example").unwrap()))
            .unwrap();
        assert_eq!(page.results.len(), 1);
        assert_eq!(page.results[0].certificate.not_before_ms, 123);
    }

    #[test]
    fn conflicting_root_at_same_tree_size_is_rejected() {
        let (_directory, index) = database();
        let log_id = log(9);
        let entry = entry(log_id, 0, 99, 100, 200, &["head.example"]);
        let head = VerifiedTreeHead {
            log_id,
            tree_size: 1,
            root_hash: [1; 32],
            signed_payload: vec![1],
        };
        index
            .commit_log_batch_with_head(log_id, 0, &[entry], Some(&head))
            .unwrap();

        let conflicting = VerifiedTreeHead {
            root_hash: [2; 32],
            ..head
        };
        assert!(matches!(
            index.commit_log_batch_with_head(log_id, 1, &[], Some(&conflicting)),
            Err(Error::TreeHeadConflict { .. })
        ));
    }

    #[test]
    fn browser_registry_snapshots_are_persisted_idempotently() {
        let (_directory, index) = database();
        let chrome_json = br#"{"version":"test","operators":[]}"#;
        let apple_json = br#"{"version":"other","operators":[]}"#;
        let chrome =
            crate::registry::RegistrySnapshot::parse(RegistryProgram::Chrome, chrome_json).unwrap();
        let apple =
            crate::registry::RegistrySnapshot::parse(RegistryProgram::Apple, apple_json).unwrap();
        let chrome_hash = chrome.raw_sha256;
        let registry = Registry::reconcile(vec![chrome, apple]).unwrap();
        assert_eq!(index.persist_registry(&registry).unwrap(), 2);
        assert_eq!(index.persist_registry(&registry).unwrap(), 0);
        assert_eq!(
            index
                .registry_snapshot(RegistryProgram::Chrome, chrome_hash)
                .unwrap()
                .unwrap(),
            chrome_json
        );
        assert_eq!(
            index
                .registry_authentication(RegistryProgram::Chrome, chrome_hash)
                .unwrap(),
            Some(RegistryAuthentication::TransportTls)
        );

        let mut authenticated =
            crate::registry::RegistrySnapshot::parse(RegistryProgram::Chrome, chrome_json).unwrap();
        authenticated.authentication = RegistryAuthentication::ChromeDetachedRsaSha256 {
            signature_sha256: [7; 32],
        };
        let authenticated = Registry::reconcile(vec![authenticated]).unwrap();
        assert_eq!(index.persist_registry(&authenticated).unwrap(), 0);
        assert_eq!(
            index
                .registry_authentication(RegistryProgram::Chrome, chrome_hash)
                .unwrap(),
            Some(RegistryAuthentication::ChromeDetachedRsaSha256 {
                signature_sha256: [7; 32]
            })
        );
    }

    fn verified_staging(index: &RocksIndex, log_id: LogId, entries: &[CtEntry]) -> StagingState {
        let mut frontier = MerkleFrontier::new();
        for entry in entries {
            frontier.append_leaf_input(&entry.leaf_input).unwrap();
        }
        let head = VerifiedTreeHead {
            log_id,
            tree_size: entries.len() as u64,
            root_hash: frontier.root().unwrap(),
            signed_payload: b"test-signed-head".to_vec(),
        };
        index.prepare_staging(&head).unwrap();
        index.stage_log_batch(log_id, 0, entries).unwrap();
        index.verify_staging_root(log_id).unwrap()
    }

    #[test]
    fn external_sst_promotion_preserves_queries_and_anchor() {
        let (_directory, index) = database();
        let work = tempfile::tempdir().unwrap();
        let log_id = log(14);
        let entries: Vec<_> = (0..20)
            .map(|leaf| {
                entry(
                    log_id,
                    leaf,
                    (leaf + 30) as u8,
                    1_000 + leaf as i64,
                    2_000 + leaf as i64,
                    &["bulk.example.com"],
                )
            })
            .collect();
        let staging = verified_staging(&index, log_id, &entries);
        index
            .promote_staging_external(
                &staging,
                &ExternalSstConfig {
                    work_directory: work.path().to_path_buf(),
                    sort_memory_bytes: 256,
                    target_sst_bytes: 512,
                },
            )
            .unwrap();

        assert_eq!(index.log_cursor(log_id).unwrap(), 20);
        assert_eq!(
            index.verified_head(log_id).unwrap(),
            Some(staging.target_head)
        );
        assert_eq!(
            index.merkle_frontier(log_id).unwrap(),
            Some(staging.frontier)
        );
        assert!(index.staging_state(log_id).unwrap().is_none());
        assert!(index.bulk_promotion_state().unwrap().is_none());
        let page = index
            .query(&Query::new(NamePattern::parse("bulk.example.com").unwrap()))
            .unwrap();
        assert_eq!(page.results.len(), 20);
        assert!(
            page.results
                .windows(2)
                .all(|pair| pair[0].certificate.not_before_ms > pair[1].certificate.not_before_ms)
        );
    }

    #[test]
    fn external_sst_promotion_resumes_after_partial_cf_ingestion() {
        let (directory, index) = database();
        let work = tempfile::tempdir().unwrap();
        let log_id = log(15);
        let entries: Vec<_> = (0..12)
            .map(|leaf| {
                entry(
                    log_id,
                    leaf,
                    (leaf + 60) as u8,
                    2_000 + leaf as i64,
                    4_000 + leaf as i64,
                    &["resume.bulk.example"],
                )
            })
            .collect();
        let staging = verified_staging(&index, log_id, &entries);
        let mut promotion = BulkPromotionState {
            log_id,
            base_size: 0,
            target_size: entries.len() as u64,
            target_root: staging.target_head.root_hash,
            work_directory: work.path().join("generation"),
            sort_memory_bytes: 192,
            target_sst_bytes: 384,
            phase: BulkPromotionPhase::Building,
        };
        index.persist_bulk_promotion_state(&promotion).unwrap();
        assert!(matches!(
            index.query(&Query::new(
                NamePattern::parse("resume.bulk.example").unwrap()
            )),
            Err(Error::BulkPromotionInProgress { log_id: active }) if active == log_id
        ));

        index.build_bulk_sst_files(&staging, &promotion).unwrap();
        promotion.phase = BulkPromotionPhase::Ingesting { next_column: 0 };
        index.persist_bulk_promotion_state(&promotion).unwrap();
        let first_column = BulkColumn::CertificateMetadata;
        let paths = discover_sst_files(&promotion.work_directory, first_column).unwrap();
        let mut ingest = IngestExternalFileOptions::default();
        ingest.set_move_files(false);
        ingest.set_snapshot_consistency(true);
        ingest.set_allow_global_seqno(true);
        ingest.set_allow_blocking_flush(true);
        index
            .db
            .ingest_external_file_cf_opts(
                &index.cf(bulk_column_family(first_column)).unwrap(),
                &ingest,
                paths,
            )
            .unwrap();
        // Simulate a crash after RocksDB accepted the first CF but before the
        // durable phase marker advanced. Recovery must safely re-ingest the
        // identical SSTs and continue.
        drop(index);

        let reopened = RocksIndex::open(
            directory.path(),
            IndexConfig {
                block_cache_bytes: 8 * 1024 * 1024,
                write_buffer_bytes: 16 * 1024 * 1024,
                durable_writes: false,
                background_threads: 2,
                ..IndexConfig::default()
            },
        )
        .unwrap();
        let durable_staging = reopened.staging_state(log_id).unwrap().unwrap();
        reopened
            .promote_staging_external(
                &durable_staging,
                &ExternalSstConfig {
                    work_directory: work.path().join("unused-on-resume"),
                    sort_memory_bytes: 1,
                    target_sst_bytes: 1,
                },
            )
            .unwrap();
        assert_eq!(reopened.log_cursor(log_id).unwrap(), entries.len() as u64);
        let page = reopened
            .query(&Query::new(
                NamePattern::parse("resume.bulk.example").unwrap(),
            ))
            .unwrap();
        assert_eq!(page.results.len(), entries.len());
    }

    #[test]
    fn external_sst_promotion_rebuilds_incomplete_building_generation() {
        let (_directory, index) = database();
        let work = tempfile::tempdir().unwrap();
        let log_id = log(16);
        let entries = vec![entry(
            log_id,
            0,
            96,
            3_000,
            6_000,
            &["building.bulk.example"],
        )];
        let staging = verified_staging(&index, log_id, &entries);
        let generation = work.path().join("interrupted-generation");
        let promotion = BulkPromotionState {
            log_id,
            base_size: 0,
            target_size: 1,
            target_root: staging.target_head.root_hash,
            work_directory: generation.clone(),
            sort_memory_bytes: 128,
            target_sst_bytes: 256,
            phase: BulkPromotionPhase::Building,
        };
        index.persist_bulk_promotion_state(&promotion).unwrap();
        fs::create_dir_all(generation.join("partial-output")).unwrap();
        fs::write(generation.join("partial-output/junk"), b"incomplete").unwrap();

        index
            .promote_staging_external(
                &staging,
                &ExternalSstConfig {
                    work_directory: work.path().join("ignored-on-resume"),
                    sort_memory_bytes: 1,
                    target_sst_bytes: 1,
                },
            )
            .unwrap();

        assert_eq!(index.log_cursor(log_id).unwrap(), 1);
        assert!(!generation.exists());
        assert!(index.bulk_promotion_state().unwrap().is_none());
    }

    #[test]
    fn wildcard_validity_summaries_skip_impossible_days_without_posting_scans() {
        let (_directory, index) = database();
        let log_id = log(17);
        let entries: Vec<_> = (0..3)
            .map(|leaf| {
                let not_before = leaf as i64 * VALIDITY_BUCKET_WIDTH_MS;
                entry(
                    log_id,
                    leaf,
                    (110 + leaf) as u8,
                    not_before,
                    not_before + 1_000,
                    &["host.bucket.example.com"],
                )
            })
            .collect();
        index.commit_log_batch(log_id, 0, &entries).unwrap();

        let mut query = Query::new(NamePattern::parse("*.bucket.example.com").unwrap());
        query.limit = 1;
        query.scan_budget = 1;
        query.valid_at_ms = Some(4 * VALIDITY_BUCKET_WIDTH_MS);
        let page = index.query(&query).unwrap();
        assert!(page.results.is_empty());
        assert_eq!(page.postings_scanned, 0);
        assert_eq!(page.validity_buckets_checked, 2);
        assert_eq!(page.validity_buckets_skipped, 1);
        assert!(!page.truncated);
    }

    #[test]
    fn validity_bucket_budget_pages_across_summary_only_skips() {
        let (_directory, index) = database();
        let log_id = log(21);
        let entries: Vec<_> = (0..3)
            .map(|leaf| {
                let not_before = leaf as i64 * VALIDITY_BUCKET_WIDTH_MS;
                entry(
                    log_id,
                    leaf,
                    (140 + leaf) as u8,
                    not_before,
                    not_before + 1_000,
                    &["host.budget.example.com"],
                )
            })
            .collect();
        index.commit_log_batch(log_id, 0, &entries).unwrap();

        let mut query = Query::new(NamePattern::parse("*.budget.example.com").unwrap());
        query.limit = 1;
        query.scan_budget = 1;
        query.validity_bucket_budget = 1;
        query.valid_at_ms = Some(4 * VALIDITY_BUCKET_WIDTH_MS);
        let first = index.query(&query).unwrap();
        assert!(first.results.is_empty());
        assert_eq!(first.postings_scanned, 0);
        assert_eq!(first.validity_buckets_skipped, 1);
        assert!(first.truncated);
        query.cursor = first.next_cursor;

        let second = index.query(&query).unwrap();
        assert_eq!(second.validity_buckets_skipped, 1);
        assert!(second.truncated);
        query.cursor = second.next_cursor;

        let third = index.query(&query).unwrap();
        assert_eq!(third.validity_buckets_skipped, 1);
        assert!(!third.truncated);
        assert!(third.next_cursor.is_none());
    }

    #[test]
    fn rebuild_enables_complete_validity_summaries_for_existing_postings() {
        let (_directory, index) = database();
        let log_id = log(18);
        let entries: Vec<_> = (0..3)
            .map(|leaf| {
                let not_before = leaf as i64 * VALIDITY_BUCKET_WIDTH_MS;
                entry(
                    log_id,
                    leaf,
                    (120 + leaf) as u8,
                    not_before,
                    not_before + 1_000,
                    &["host.rebuild.example.com"],
                )
            })
            .collect();
        index.commit_log_batch(log_id, 0, &entries).unwrap();
        index
            .db
            .delete_cf(&index.cf(CF_DEFAULT).unwrap(), VALIDITY_SUMMARIES_READY_KEY)
            .unwrap();
        assert!(!index.validity_summaries_ready().unwrap());

        let mut query = Query::new(NamePattern::parse("*.rebuild.example.com").unwrap());
        query.limit = 1;
        query.scan_budget = 1;
        query.valid_at_ms = Some(4 * VALIDITY_BUCKET_WIDTH_MS);
        let before = index.query(&query).unwrap();
        assert_eq!(before.postings_scanned, 1);
        assert_eq!(before.validity_buckets_checked, 0);
        assert!(before.truncated);

        let rebuilt = index.rebuild_validity_summaries().unwrap();
        assert_eq!(rebuilt.postings_scanned, 9);
        assert_eq!(rebuilt.summaries_written, 18);
        assert!(index.validity_summaries_ready().unwrap());
        let after = index.query(&query).unwrap();
        assert_eq!(after.postings_scanned, 0);
        assert_eq!(after.validity_buckets_checked, 2);
        assert_eq!(after.validity_buckets_skipped, 1);
        assert!(!after.truncated);
    }

    #[test]
    fn external_sst_validity_operand_unions_with_existing_bucket() {
        let (_directory, index) = database();
        let work = tempfile::tempdir().unwrap();
        let existing_log = log(19);
        index
            .commit_log_batch(
                existing_log,
                0,
                &[entry(
                    existing_log,
                    0,
                    130,
                    1_000,
                    2_000,
                    &["host.union.example.com"],
                )],
            )
            .unwrap();

        let bulk_log = log(20);
        let bulk_entries = vec![entry(
            bulk_log,
            0,
            131,
            1_500,
            9_000,
            &["host.union.example.com"],
        )];
        let staging = verified_staging(&index, bulk_log, &bulk_entries);
        index
            .promote_staging_external(
                &staging,
                &ExternalSstConfig {
                    work_directory: work.path().to_path_buf(),
                    sort_memory_bytes: 128,
                    target_sst_bytes: 256,
                },
            )
            .unwrap();

        for level in 0..VALIDITY_LEVELS {
            let encoded = index
                .db
                .get_cf(
                    &index.cf(CF_NAME_SUFFIX_VALIDITY_HIERARCHY).unwrap(),
                    validity_summary_key("union.example.com", 1_000, level),
                )
                .unwrap()
                .unwrap();
            assert_eq!(
                ValiditySummary::decode(CF_NAME_SUFFIX_VALIDITY_HIERARCHY, &encoded).unwrap(),
                ValiditySummary {
                    minimum_not_after_ms: 2_000,
                    maximum_not_after_ms: 9_000,
                }
            );
        }

        let mut query = Query::new(NamePattern::parse("*.union.example.com").unwrap());
        query.valid_at_ms = Some(5_000);
        let page = index.query(&query).unwrap();
        assert_eq!(page.results.len(), 1);
        assert_eq!(page.results[0].certificate.not_after_ms, 9_000);
    }

    #[test]
    fn validity_summary_pagination_matches_authoritative_linear_scan() {
        fn collect(index: &RocksIndex, mut query: Query) -> Vec<CertificateId> {
            let mut identities = Vec::new();
            for _ in 0..1_000 {
                let page = index.query(&query).unwrap();
                identities.extend(
                    page.results
                        .iter()
                        .map(|result| result.certificate.certificate_id),
                );
                if !page.truncated {
                    return identities;
                }
                query.cursor = Some(
                    page.next_cursor
                        .expect("every truncated page must advance its cursor"),
                );
            }
            panic!("query pagination did not terminate");
        }

        let (_directory, index) = database();
        let log_id = log(22);
        let entries: Vec<_> = (0..100)
            .map(|leaf| {
                let not_before = leaf as i64 * VALIDITY_BUCKET_WIDTH_MS;
                let lifetime_days = (leaf % 7 + 1) as i64;
                entry(
                    log_id,
                    leaf,
                    leaf as u8,
                    not_before,
                    not_before + lifetime_days * VALIDITY_BUCKET_WIDTH_MS,
                    &["host.equivalence.example.com"],
                )
            })
            .collect();
        index.commit_log_batch(log_id, 0, &entries).unwrap();

        let mut queries = Vec::new();
        for valid_day in [3_i64, 17, 55, 105] {
            let mut query = Query::new(NamePattern::parse("*.equivalence.example.com").unwrap());
            query.valid_at_ms = Some(valid_day * VALIDITY_BUCKET_WIDTH_MS);
            queries.push(query);
        }
        let mut expires_after =
            Query::new(NamePattern::parse("*.equivalence.example.com").unwrap());
        expires_after.expires_after_ms = Some(70 * VALIDITY_BUCKET_WIDTH_MS);
        queries.push(expires_after);
        let mut expires_before =
            Query::new(NamePattern::parse("*.equivalence.example.com").unwrap());
        expires_before.expires_before_ms = Some(30 * VALIDITY_BUCKET_WIDTH_MS);
        queries.push(expires_before);
        let mut rectangle = Query::new(NamePattern::parse("*.equivalence.example.com").unwrap());
        rectangle.issued_after_ms = Some(20 * VALIDITY_BUCKET_WIDTH_MS);
        rectangle.issued_before_ms = Some(80 * VALIDITY_BUCKET_WIDTH_MS);
        rectangle.expires_after_ms = Some(40 * VALIDITY_BUCKET_WIDTH_MS);
        rectangle.expires_before_ms = Some(85 * VALIDITY_BUCKET_WIDTH_MS);
        queries.push(rectangle);

        index
            .db
            .delete_cf(&index.cf(CF_DEFAULT).unwrap(), VALIDITY_SUMMARIES_READY_KEY)
            .unwrap();
        let baseline: Vec<_> = queries
            .iter()
            .cloned()
            .map(|mut query| {
                query.limit = 3;
                query.scan_budget = 5;
                query.validity_bucket_budget = 2;
                collect(&index, query)
            })
            .collect();

        index
            .db
            .put_cf(
                &index.cf(CF_DEFAULT).unwrap(),
                VALIDITY_SUMMARIES_READY_KEY,
                VALIDITY_SUMMARIES_READY_VALUE,
            )
            .unwrap();
        for (mut query, expected) in queries.into_iter().zip(baseline) {
            query.limit = 3;
            query.scan_budget = 5;
            query.validity_bucket_budget = 2;
            assert_eq!(collect(&index, query), expected);
        }
    }
}
