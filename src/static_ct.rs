//! C2SP Static Certificate Transparency monitoring protocol.

use std::collections::BTreeSet;
use std::sync::Arc;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use url::Url;

use crate::error::{Error, Result};
use crate::http::get_limited;
use crate::merkle::{Hash32, MerkleFrontier, empty_root};
use crate::model::{CtEntry, EntryType, LogId, VerifiedTreeHead};
use crate::registry::LogDescriptor;
use crate::rfc6962::{
    StagedEntrySource, backfill_staged_source, backfill_staged_source_with_shutdown, decode_entry,
    verify_digitally_signed,
};
use crate::store::RocksIndex;
use crate::stream::{BackfillConfig, BackfillOutcome, wait_for_shutdown};

const TILE_WIDTH: u64 = 256;
const MAX_CHECKPOINT_BYTES: usize = 128 * 1024;
const MAX_DATA_TILE_BYTES: usize = 128 * 1024 * 1024;
const MAX_ISSUER_BYTES: usize = 16 * 1024 * 1024;
const MAX_NOTE_SIGNATURES: usize = 64;
const RFC6962_NOTE_SIGNATURE_TYPE: u8 = 0x05;

#[derive(Clone)]
pub struct StaticCtClient {
    http: reqwest::Client,
    log_id: LogId,
    public_key_spki: Arc<[u8]>,
    monitoring_url: Url,
    submission_url: Url,
    checkpoint_origin: Arc<str>,
    issuer_parallelism: Arc<Semaphore>,
}

impl StaticCtClient {
    pub fn from_descriptor(
        http: reqwest::Client,
        descriptor: &LogDescriptor,
        monitoring_url: Option<&str>,
    ) -> Result<Self> {
        let selected = match monitoring_url {
            Some(url) if descriptor.static_monitoring_urls.contains(url) => url,
            Some(url) => {
                return Err(Error::Registry(format!(
                    "static monitoring endpoint {url} is not registered for {}",
                    descriptor.log_id
                )));
            }
            None => descriptor
                .static_monitoring_urls
                .first()
                .map(String::as_str)
                .ok_or_else(|| {
                    Error::Registry(format!(
                        "log {} has no static monitoring endpoint",
                        descriptor.log_id
                    ))
                })?,
        };
        let submission = descriptor.static_submission_urls.first().ok_or_else(|| {
            Error::Registry(format!(
                "static log {} has no submission endpoint/origin",
                descriptor.log_id
            ))
        })?;
        Self::new(
            http,
            descriptor.log_id,
            descriptor.public_key_spki.clone(),
            Url::parse(selected).map_err(|error| {
                Error::Registry(format!("invalid static monitoring URL {selected}: {error}"))
            })?,
            Url::parse(submission).map_err(|error| {
                Error::Registry(format!(
                    "invalid static submission URL {submission}: {error}"
                ))
            })?,
        )
    }

    pub fn new(
        http: reqwest::Client,
        log_id: LogId,
        public_key_spki: Vec<u8>,
        monitoring_url: Url,
        submission_url: Url,
    ) -> Result<Self> {
        if (!cfg!(test))
            && (monitoring_url.scheme() != "https" || submission_url.scheme() != "https")
        {
            return Err(Error::Registry(
                "static CT endpoints must use HTTPS".to_owned(),
            ));
        }
        let derived = LogId::from_bytes(Sha256::digest(&public_key_spki).into());
        if derived != log_id {
            return Err(Error::Registry(format!(
                "static CT key hashes to {derived}, expected {log_id}"
            )));
        }
        let checkpoint_origin = checkpoint_origin(&submission_url)?;
        Ok(Self {
            http,
            log_id,
            public_key_spki: public_key_spki.into(),
            monitoring_url,
            submission_url,
            checkpoint_origin: checkpoint_origin.into(),
            issuer_parallelism: Arc::new(Semaphore::new(32)),
        })
    }

    pub const fn log_id(&self) -> LogId {
        self.log_id
    }

    pub fn monitoring_url(&self) -> &Url {
        &self.monitoring_url
    }

    pub fn submission_url(&self) -> &Url {
        &self.submission_url
    }

    pub fn checkpoint_origin(&self) -> &str {
        &self.checkpoint_origin
    }

    /// Verifies the Static-CT RFC6962 note signature. For a larger checkpoint,
    /// append-only consistency is completed by staged frontier reconstruction.
    pub async fn signed_checkpoint(
        &self,
        previous: Option<&VerifiedTreeHead>,
    ) -> Result<VerifiedTreeHead> {
        let url = self.endpoint("checkpoint")?;
        let body = get_limited(&self.http, url, MAX_CHECKPOINT_BYTES).await?;
        let head = verify_checkpoint(
            self.log_id,
            &self.public_key_spki,
            &self.checkpoint_origin,
            &body,
        )?;
        if let Some(previous) = previous {
            if previous.log_id != self.log_id {
                return Err(Error::MixedLogHead {
                    expected: self.log_id,
                    actual: previous.log_id,
                });
            }
            if previous.tree_size > head.tree_size {
                return Err(Error::TreeHeadRegression {
                    log_id: self.log_id,
                    durable_size: previous.tree_size,
                    proposed_size: head.tree_size,
                });
            }
            if previous.tree_size == head.tree_size && previous.root_hash != head.root_hash {
                return Err(Error::TreeHeadConflict {
                    log_id: self.log_id,
                    tree_size: head.tree_size,
                });
            }
        }
        Ok(head)
    }

    async fn data_tile(&self, tile_index: u64, width: u16) -> Result<Vec<CtEntry>> {
        if width == 0 || width > 256 {
            return Err(Error::SourceProtocol(format!(
                "invalid static data tile width {width}"
            )));
        }
        let path = data_tile_path(tile_index, width);
        let url = self.endpoint(&path)?;
        let body = match get_limited(&self.http, url, MAX_DATA_TILE_BYTES).await {
            Ok(body) => body,
            Err(partial_error) if width < 256 && partial_error.http_status() == Some(404) => {
                // A checkpoint-specific partial tile may have become full and
                // been removed. The immutable full-tile fallback is valid only
                // if it exists and still parses to 256 entries; slice later.
                let full_url = self.endpoint(&data_tile_path(tile_index, 256))?;
                get_limited(&self.http, full_url, MAX_DATA_TILE_BYTES)
                    .await
                    .map_err(|full_error| {
                        Error::Http(format!(
                            "partial data tile failed ({partial_error}); full fallback failed ({full_error})"
                        ))
                    })?
            }
            Err(error) => return Err(error),
        };
        let actual_width = if width < 256 {
            // The fallback can contain a full tile. Parsing 256 first is
            // unambiguous; an actual partial tile will fail and use its width.
            parse_data_tile(self.log_id, tile_index, 256, &body)
                .or_else(|_| parse_data_tile(self.log_id, tile_index, width, &body))?
        } else {
            parse_data_tile(self.log_id, tile_index, width, &body)?
        };
        Ok(actual_width)
    }

    /// Reconstruct the compact prefix from the right edge of the hash tiles.
    /// Only checkpoint-required partial tiles (or full replacements) are read.
    pub async fn bootstrap_frontier(&self, head: &VerifiedTreeHead) -> Result<MerkleFrontier> {
        if head.log_id != self.log_id {
            return Err(Error::MixedLogHead {
                expected: self.log_id,
                actual: head.log_id,
            });
        }
        // Static CT defines tile levels 0 through 5.
        if head.tree_size >= (1_u64 << 48) {
            return Err(Error::SourceProtocol(
                "static tree exceeds supported tile levels".to_owned(),
            ));
        }
        let mut levels = vec![None; 48];
        for tile_level in 0..6 {
            let count = head.tree_size >> (8 * tile_level);
            let width = (count % TILE_WIDTH) as usize;
            if width == 0 {
                continue;
            }
            let path = format!("tile/{tile_level}/{}", tile_index_path(count / TILE_WIDTH));
            let partial = self.endpoint(&format!("{path}.p/{width}"))?;
            let (body, expected_width) = match get_limited(&self.http, partial, 8192).await {
                Ok(body) => (body, width),
                Err(error) if error.http_status() == Some(404) => (
                    get_limited(&self.http, self.endpoint(&path)?, 8192).await?,
                    256,
                ),
                Err(error) => return Err(error),
            };
            if body.len() != expected_width * 32 {
                return Err(Error::SourceProtocol(format!(
                    "hash tile {path} has invalid length {}",
                    body.len()
                )));
            }
            let hashes: Vec<Hash32> = body[..width * 32]
                .chunks_exact(32)
                .map(|chunk| chunk.try_into().expect("32-byte hash"))
                .collect();
            // A partial tile's binary decomposition supplies the occupied
            // frontier levels within this eight-level band.
            let mut offset = 0;
            for bit in (0..8).rev() {
                if width & (1 << bit) == 0 {
                    continue;
                }
                let end = offset + (1 << bit);
                let mut subtree = MerkleFrontier::new();
                for hash in &hashes[offset..end] {
                    subtree.append_leaf_hash(*hash)?;
                }
                levels[tile_level * 8 + bit] = Some(subtree.root()?);
                offset = end;
            }
        }
        let frontier = MerkleFrontier::from_parts(head.tree_size, levels)?;
        if frontier.root()? != head.root_hash {
            return Err(Error::SourceProtocol(
                "bootstrap hash tiles do not match signed root".to_owned(),
            ));
        }
        Ok(frontier)
    }

    async fn issuer(&self, fingerprint: [u8; 32]) -> Result<Vec<u8>> {
        let _permit = Arc::clone(&self.issuer_parallelism)
            .acquire_owned()
            .await
            .map_err(|_| Error::WorkerJoin("issuer semaphore closed".to_owned()))?;
        let url = self.endpoint(&format!("issuer/{}", hex::encode(fingerprint)))?;
        let der = get_limited(&self.http, url, MAX_ISSUER_BYTES).await?;
        let actual: [u8; 32] = Sha256::digest(&der).into();
        if actual != fingerprint {
            return Err(Error::SourceProtocol(format!(
                "issuer response hashes to {}, expected {}",
                hex::encode(actual),
                hex::encode(fingerprint)
            )));
        }
        Ok(der)
    }

    fn endpoint(&self, relative: &str) -> Result<Url> {
        self.monitoring_url.join(relative).map_err(|error| {
            Error::Registry(format!(
                "cannot join {relative:?} to {}: {error}",
                self.monitoring_url
            ))
        })
    }
}

#[async_trait::async_trait]
impl StagedEntrySource for StaticCtClient {
    fn log_id(&self) -> LogId {
        self.log_id
    }

    async fn entries(&self, head: &VerifiedTreeHead, start: u64, end: u64) -> Result<Vec<CtEntry>> {
        if head.log_id != self.log_id {
            return Err(Error::MixedLogHead {
                expected: self.log_id,
                actual: head.log_id,
            });
        }
        if start >= end || end > head.tree_size {
            return Err(Error::SourceProtocol(format!(
                "static entry range [{start}, {end}) is invalid for size {}",
                head.tree_size
            )));
        }
        let first_tile = start / TILE_WIDTH;
        let last_tile = (end - 1) / TILE_WIDTH;
        let full_tiles = head.tree_size / TILE_WIDTH;
        let partial_width = (head.tree_size % TILE_WIDTH) as u16;
        let mut output = Vec::with_capacity((end - start) as usize);
        for tile_index in first_tile..=last_tile {
            let width = if tile_index < full_tiles {
                256
            } else if tile_index == full_tiles && partial_width != 0 {
                partial_width
            } else {
                return Err(Error::SourceProtocol(format!(
                    "tile {tile_index} is outside checkpoint size {}",
                    head.tree_size
                )));
            };
            let tile = self.data_tile(tile_index, width).await?;
            let tile_start = tile_index * TILE_WIDTH;
            let local_start = start.saturating_sub(tile_start) as usize;
            let local_end = end.min(tile_start + TILE_WIDTH).saturating_sub(tile_start) as usize;
            if local_end > tile.len() {
                return Err(Error::SourceProtocol(format!(
                    "data tile {tile_index} has {} entries, need through {local_end}",
                    tile.len()
                )));
            }
            output.extend(
                tile.into_iter()
                    .skip(local_start)
                    .take(local_end - local_start),
            );
        }
        Ok(output)
    }
}

struct CachingStaticSource {
    client: Arc<StaticCtClient>,
    index: RocksIndex,
}

#[async_trait::async_trait]
impl StagedEntrySource for CachingStaticSource {
    fn log_id(&self) -> LogId {
        self.client.log_id()
    }

    async fn entries(&self, head: &VerifiedTreeHead, start: u64, end: u64) -> Result<Vec<CtEntry>> {
        let entries =
            <StaticCtClient as StagedEntrySource>::entries(self.client.as_ref(), head, start, end)
                .await?;
        let fingerprints: BTreeSet<_> = entries
            .iter()
            .flat_map(|entry| entry.issuer_fingerprints.iter().copied())
            .collect();
        let mut workers = JoinSet::new();
        for fingerprint in fingerprints {
            if self.index.issuer_certificate(&fingerprint)?.is_some() {
                continue;
            }
            let client = Arc::clone(&self.client);
            let index = self.index.clone();
            workers.spawn(async move {
                let der = client.issuer(fingerprint).await?;
                tokio::task::spawn_blocking(move || {
                    index.put_issuer_certificate(fingerprint, &der)
                })
                .await
                .map_err(|error| Error::WorkerJoin(error.to_string()))??;
                Ok::<_, Error>(())
            });
        }
        while let Some(joined) = workers.join_next().await {
            joined.map_err(|error| Error::WorkerJoin(error.to_string()))??;
        }
        Ok(entries)
    }
}

pub async fn backfill_static_ct(
    client: Arc<StaticCtClient>,
    index: RocksIndex,
    checkpoint: VerifiedTreeHead,
    config: &BackfillConfig,
) -> Result<BackfillOutcome> {
    let source = Arc::new(CachingStaticSource {
        client,
        index: index.clone(),
    });
    backfill_staged_source(source, index, checkpoint, config).await
}

async fn backfill_static_ct_with_shutdown(
    client: Arc<StaticCtClient>,
    index: RocksIndex,
    checkpoint: VerifiedTreeHead,
    config: &BackfillConfig,
    shutdown: watch::Receiver<bool>,
) -> Result<BackfillOutcome> {
    let source = Arc::new(CachingStaticSource {
        client,
        index: index.clone(),
    });
    backfill_staged_source_with_shutdown(source, index, checkpoint, config, Some(shutdown)).await
}

pub async fn stream_static_ct(
    client: Arc<StaticCtClient>,
    index: RocksIndex,
    config: BackfillConfig,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    config.validate()?;
    loop {
        if *shutdown.borrow() {
            return Ok(());
        }
        let previous = index.verified_head(client.log_id())?;
        let checkpoint = tokio::select! {
            () = wait_for_shutdown(&mut shutdown) => return Ok(()),
            result = client.signed_checkpoint(previous.as_ref()) => result?,
        };
        if config.start_at_head {
            tokio::select! {
                () = wait_for_shutdown(&mut shutdown) => return Ok(()),
                result = crate::stream::bootstrap_stream(&index, &checkpoint, &config, || client.bootstrap_frontier(&checkpoint)) => { result?; }
            }
        }
        match backfill_static_ct_with_shutdown(
            Arc::clone(&client),
            index.clone(),
            checkpoint,
            &config,
            shutdown.clone(),
        )
        .await
        {
            Err(Error::Shutdown) if *shutdown.borrow() => return Ok(()),
            result => {
                result?;
            }
        }
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            () = tokio::time::sleep(config.poll_interval) => {}
        }
    }
}

pub fn verify_checkpoint(
    log_id: LogId,
    public_key_spki: &[u8],
    expected_origin: &str,
    checkpoint_bytes: &[u8],
) -> Result<VerifiedTreeHead> {
    let checkpoint = std::str::from_utf8(checkpoint_bytes)
        .map_err(|error| Error::SourceProtocol(format!("checkpoint is not UTF-8: {error}")))?;
    if !checkpoint.ends_with('\n')
        || checkpoint
            .chars()
            .any(|character| character < ' ' && character != '\n')
    {
        return Err(Error::SourceProtocol(
            "checkpoint has invalid control characters or no final newline".to_owned(),
        ));
    }
    let (note_body, signature_block) = checkpoint.rsplit_once("\n\n").ok_or_else(|| {
        Error::SourceProtocol("checkpoint has no note/signature separator".to_owned())
    })?;
    let lines: Vec<_> = note_body.split('\n').collect();
    if lines.len() != 3 || lines.iter().any(|line| line.is_empty()) {
        return Err(Error::SourceProtocol(
            "static CT checkpoint must contain exactly three non-empty note lines".to_owned(),
        ));
    }
    let origin = lines[0];
    if origin != expected_origin {
        return Err(Error::SourceProtocol(format!(
            "checkpoint origin {origin:?} does not match registered origin {expected_origin:?}"
        )));
    }
    let tree_size = parse_tree_size(lines[1])?;
    let root_hash = decode_hash(lines[2])?;
    if tree_size == 0 && root_hash != empty_root() {
        return Err(Error::SourceProtocol(
            "zero-size checkpoint root is not SHA-256(empty)".to_owned(),
        ));
    }
    let note_text = format!("{note_body}\n");
    let expected_key_id = checkpoint_key_id(origin, log_id);
    let signature_lines: Vec<_> = signature_block.trim_end_matches('\n').split('\n').collect();
    if signature_lines.len() > MAX_NOTE_SIGNATURES {
        return Err(Error::SourceProtocol(format!(
            "checkpoint has {} signatures; limit is {MAX_NOTE_SIGNATURES}",
            signature_lines.len()
        )));
    }
    let mut verified_known_signature = false;
    for line in signature_lines {
        let line = line.strip_prefix("— ").ok_or_else(|| {
            Error::SourceProtocol("malformed checkpoint signature line".to_owned())
        })?;
        let (name, encoded) = line.split_once(' ').ok_or_else(|| {
            Error::SourceProtocol("checkpoint signature has no key/signature separator".to_owned())
        })?;
        if name != origin {
            continue;
        }
        let signature = decode_base64(encoded)?;
        if signature.len() < 12 || signature[..4] != expected_key_id {
            continue;
        }
        let timestamp = u64::from_be_bytes(signature[4..12].try_into().unwrap());
        let digitally_signed = &signature[12..];
        let mut message = vec![0, 1];
        message.extend_from_slice(&timestamp.to_be_bytes());
        message.extend_from_slice(&tree_size.to_be_bytes());
        message.extend_from_slice(&root_hash);
        verify_digitally_signed(public_key_spki, &message, digitally_signed)?;
        verified_known_signature = true;
    }
    if !verified_known_signature {
        return Err(Error::SourceProtocol(
            "checkpoint contains no valid registered RFC6962 note signature".to_owned(),
        ));
    }
    // Retain the exact note, including witness signatures, for audit.
    let _ = note_text;
    Ok(VerifiedTreeHead {
        log_id,
        tree_size,
        root_hash,
        signed_payload: checkpoint_bytes.to_vec(),
    })
}

fn parse_data_tile(
    log_id: LogId,
    tile_index: u64,
    expected_width: u16,
    bytes: &[u8],
) -> Result<Vec<CtEntry>> {
    let mut cursor = TileCursor::new(bytes);
    let mut entries = Vec::with_capacity(expected_width as usize);
    for offset in 0..u64::from(expected_width) {
        let leaf_index = tile_index
            .checked_mul(TILE_WIDTH)
            .and_then(|base| base.checked_add(offset))
            .ok_or_else(|| Error::SourceProtocol("static leaf index overflow".to_owned()))?;
        entries.push(cursor.tile_leaf(log_id, leaf_index)?);
    }
    if !cursor.remaining().is_empty() {
        return Err(Error::SourceProtocol(format!(
            "static data tile has {} trailing bytes after {expected_width} entries",
            cursor.remaining().len()
        )));
    }
    Ok(entries)
}

struct TileCursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> TileCursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn remaining(&self) -> &'a [u8] {
        &self.bytes[self.position..]
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(length)
            .ok_or_else(|| Error::SourceProtocol("static tile offset overflow".to_owned()))?;
        if end > self.bytes.len() {
            return Err(Error::SourceProtocol(format!(
                "static tile needs {length} bytes at {}, only {} remain",
                self.position,
                self.bytes.len().saturating_sub(self.position)
            )));
        }
        let value = &self.bytes[self.position..end];
        self.position = end;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn vector_u16(&mut self) -> Result<&'a [u8]> {
        let length = self.u16()? as usize;
        self.take(length)
    }

    fn vector_u24(&mut self) -> Result<&'a [u8]> {
        let length = self.take(3)?;
        let length =
            (usize::from(length[0]) << 16) | (usize::from(length[1]) << 8) | usize::from(length[2]);
        self.take(length)
    }

    fn tile_leaf(&mut self, log_id: LogId, leaf_index: u64) -> Result<CtEntry> {
        let leaf_start = self.position;
        let timestamped_start = self.position;
        self.u64()?;
        let entry_type = self.u16()?;
        match entry_type {
            0 => {
                self.vector_u24()?;
            }
            1 => {
                self.take(32)?;
                self.vector_u24()?;
            }
            value => {
                return Err(Error::SourceProtocol(format!(
                    "static tile contains unsupported LogEntryType {value}"
                )));
            }
        }
        let extensions = self.vector_u16()?;
        validate_leaf_index_extension(extensions, leaf_index)?;
        let timestamped_end = self.position;
        let pre_certificate = if entry_type == 1 {
            Some(self.vector_u24()?.to_vec())
        } else {
            None
        };
        let fingerprints = self.vector_u16()?;
        if fingerprints.len() % 32 != 0 {
            return Err(Error::SourceProtocol(format!(
                "static issuer fingerprint vector has {} bytes, not a multiple of 32",
                fingerprints.len()
            )));
        }
        let leaf_end = self.position;

        let mut leaf_input = Vec::with_capacity(2 + timestamped_end - timestamped_start);
        leaf_input.extend_from_slice(&[0, 0]);
        leaf_input.extend_from_slice(&self.bytes[timestamped_start..timestamped_end]);
        let synthetic_extra = pre_certificate.map_or_else(Vec::new, |certificate| {
            let mut extra = Vec::with_capacity(certificate.len() + 6);
            let length = certificate.len() as u32;
            extra.extend_from_slice(&length.to_be_bytes()[1..]);
            extra.extend_from_slice(&certificate);
            extra.extend_from_slice(&[0, 0, 0]);
            extra
        });
        let mut entry = decode_entry(log_id, leaf_index, leaf_input, synthetic_extra);
        entry.extra_data = self.bytes[leaf_start..leaf_end].to_vec();
        entry.issuer_fingerprints = fingerprints
            .chunks_exact(32)
            .map(|fingerprint| fingerprint.try_into().unwrap())
            .collect();
        if entry.entry_type == EntryType::Opaque {
            return Err(Error::SourceProtocol(format!(
                "static tile leaf {leaf_index} could not be reconstructed"
            )));
        }
        Ok(entry)
    }
}

fn validate_leaf_index_extension(extensions: &[u8], expected_index: u64) -> Result<()> {
    let mut cursor = TileCursor::new(extensions);
    let mut seen = BTreeSet::new();
    let mut found = false;
    while !cursor.remaining().is_empty() {
        let extension_type = cursor.u8()?;
        if !seen.insert(extension_type) {
            return Err(Error::SourceProtocol(format!(
                "duplicate static SCT extension type {extension_type}"
            )));
        }
        let data = cursor.vector_u16()?;
        if extension_type == 0 {
            if data.len() != 5 {
                return Err(Error::SourceProtocol(format!(
                    "leaf_index extension has {} bytes, expected 5",
                    data.len()
                )));
            }
            let mut encoded = [0_u8; 8];
            encoded[3..].copy_from_slice(data);
            let actual = u64::from_be_bytes(encoded);
            if actual != expected_index {
                return Err(Error::SourceProtocol(format!(
                    "leaf_index extension says {actual}, expected {expected_index}"
                )));
            }
            found = true;
        }
    }
    if !found {
        return Err(Error::SourceProtocol(
            "static TimestampedEntry has no leaf_index extension".to_owned(),
        ));
    }
    Ok(())
}

fn checkpoint_origin(submission_url: &Url) -> Result<String> {
    let authority = submission_url
        .host_str()
        .ok_or_else(|| Error::Registry(format!("submission URL has no host: {submission_url}")))?;
    let mut origin = authority.to_owned();
    if let Some(port) = submission_url.port() {
        origin.push(':');
        origin.push_str(&port.to_string());
    }
    let path = submission_url.path().trim_matches('/');
    if !path.is_empty() {
        origin.push('/');
        origin.push_str(path);
    }
    Ok(origin)
}

fn checkpoint_key_id(origin: &str, log_id: LogId) -> [u8; 4] {
    let mut hash = Sha256::new();
    hash.update(origin.as_bytes());
    hash.update(b"\n");
    hash.update([RFC6962_NOTE_SIGNATURE_TYPE]);
    hash.update(log_id.as_bytes());
    let digest: Hash32 = hash.finalize().into();
    digest[..4].try_into().unwrap()
}

fn parse_tree_size(value: &str) -> Result<u64> {
    if value.is_empty() || (value.len() > 1 && value.starts_with('0')) {
        return Err(Error::SourceProtocol(format!(
            "invalid checkpoint tree size {value:?}"
        )));
    }
    value
        .parse()
        .map_err(|error| Error::SourceProtocol(format!("invalid tree size {value:?}: {error}")))
}

fn decode_hash(encoded: &str) -> Result<Hash32> {
    let bytes = decode_base64(encoded)?;
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        Error::SourceProtocol(format!(
            "checkpoint root has {} bytes, expected 32",
            bytes.len()
        ))
    })
}

fn decode_base64(encoded: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|error| Error::SourceProtocol(format!("invalid checkpoint base64: {error}")))
}

fn data_tile_path(tile_index: u64, width: u16) -> String {
    let mut path = format!("tile/data/{}", tile_index_path(tile_index));
    if width < 256 {
        path.push_str(&format!(".p/{width}"));
    }
    path
}

fn tile_index_path(index: u64) -> String {
    let decimal = index.to_string();
    let padded_length = decimal.len().div_ceil(3) * 3;
    let padded = format!("{index:0padded_length$}");
    let chunks: Vec<_> = padded.as_bytes().chunks(3).collect();
    chunks
        .iter()
        .enumerate()
        .map(|(position, chunk)| {
            let chunk = std::str::from_utf8(chunk).expect("decimal digits are UTF-8");
            if position + 1 == chunks.len() {
                chunk.to_owned()
            } else {
                format!("x{chunk}")
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IssuerReference {
    pub sha256: Hash32,
}

#[cfg(test)]
mod tests {
    use ring::rand::SystemRandom;
    use ring::signature::{self, EcdsaKeyPair, KeyPair};

    use super::*;

    fn p256_spki(public_key: &[u8]) -> Vec<u8> {
        let mut spki = hex::decode("3059301306072a8648ce3d020106082a8648ce3d030107034200").unwrap();
        spki.extend_from_slice(public_key);
        spki
    }

    fn encode_u24(length: usize) -> [u8; 3] {
        let bytes = (length as u32).to_be_bytes();
        [bytes[1], bytes[2], bytes[3]]
    }

    fn leaf_index_extensions(index: u64) -> Vec<u8> {
        let mut extensions = vec![0, 0, 5];
        extensions.extend_from_slice(&index.to_be_bytes()[3..]);
        extensions
    }

    fn invalid_x509_tile_leaf(index: u64) -> Vec<u8> {
        let certificate = [1, 2, 3];
        let extensions = leaf_index_extensions(index);
        let mut leaf = Vec::new();
        leaf.extend_from_slice(&123_u64.to_be_bytes());
        leaf.extend_from_slice(&0_u16.to_be_bytes());
        leaf.extend_from_slice(&encode_u24(certificate.len()));
        leaf.extend_from_slice(&certificate);
        leaf.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        leaf.extend_from_slice(&extensions);
        leaf.extend_from_slice(&0_u16.to_be_bytes());
        leaf
    }

    #[tokio::test]
    async fn bootstrap_hash_tiles_cover_boundaries_fallback_and_reject_corruption() {
        use crate::test_support::{HttpFixture, signing_key};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (_, spki, log_id) = signing_key();
        let hashes: Vec<_> = (0_u64..131072)
            .map(|i| crate::merkle::hash_leaf(&i.to_be_bytes()))
            .collect();
        let mut tree_levels = vec![hashes.clone()];
        for level in 1..3 {
            let upper = tree_levels[level - 1]
                .chunks_exact(256)
                .map(|chunk| {
                    let mut f = MerkleFrontier::new();
                    for h in chunk {
                        f.append_leaf_hash(*h).unwrap();
                    }
                    f.root().unwrap()
                })
                .collect();
            tree_levels.push(upper);
        }
        let mode = Arc::new(AtomicUsize::new(0));
        let serving = mode.clone();
        let fixture = HttpFixture::new(move |path| {
            let parts: Vec<_> = path.trim_start_matches('/').split('/').collect();
            assert_eq!(parts[0], "tile");
            let level: usize = parts[1].parse().unwrap();
            let partial = path.contains(".p/");
            let mut tile = 0_usize;
            let last = if partial {
                parts.len() - 1
            } else {
                parts.len()
            };
            for part in &parts[2..last] {
                tile = tile * 1000
                    + part
                        .trim_start_matches('x')
                        .trim_end_matches(".p")
                        .parse::<usize>()
                        .unwrap();
            }
            let width = if partial {
                parts.last().unwrap().parse().unwrap()
            } else {
                256
            };
            let mode = serving.load(Ordering::SeqCst);
            if partial && mode == 1 {
                return (404, Vec::new());
            }
            let mut body: Vec<u8> = tree_levels[level][tile * 256..tile * 256 + width]
                .iter()
                .flatten()
                .copied()
                .collect();
            if mode == 2 {
                body[0] ^= 1;
            }
            if mode == 3 {
                body.pop();
            }
            if mode == 4 {
                body.extend_from_slice(&[0; 32]);
            }
            (200, body)
        });
        let client = StaticCtClient::new(
            reqwest::Client::new(),
            log_id,
            spki,
            fixture.url.clone(),
            Url::parse("https://ct.example/test/").unwrap(),
        )
        .unwrap();
        for size in [
            0, 1, 2, 7, 255, 256, 257, 511, 512, 65535, 65536, 65537, 70000,
        ] {
            let mut expected = MerkleFrontier::new();
            for hash in &hashes[..size] {
                expected.append_leaf_hash(*hash).unwrap();
            }
            let head = VerifiedTreeHead {
                log_id,
                tree_size: size as u64,
                root_hash: expected.root().unwrap(),
                signed_payload: vec![],
            };
            let mut actual = client.bootstrap_frontier(&head).await.unwrap();
            actual.append_leaf_hash(hashes[size]).unwrap();
            expected.append_leaf_hash(hashes[size]).unwrap();
            assert_eq!(
                actual.root().unwrap(),
                expected.root().unwrap(),
                "size {size}"
            );
        }
        let mut expected = MerkleFrontier::new();
        for hash in &hashes[..257] {
            expected.append_leaf_hash(*hash).unwrap();
        }
        let head = VerifiedTreeHead {
            log_id,
            tree_size: 257,
            root_hash: expected.root().unwrap(),
            signed_payload: vec![],
        };
        mode.store(1, Ordering::SeqCst);
        assert_eq!(
            client
                .bootstrap_frontier(&head)
                .await
                .unwrap()
                .root()
                .unwrap(),
            head.root_hash
        );
        for invalid in [2, 3, 4] {
            mode.store(invalid, Ordering::SeqCst);
            assert!(client.bootstrap_frontier(&head).await.is_err());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn static_stream_starts_at_checkpoint_and_indexes_only_appended_tile_entries() {
        use crate::test_support::{HttpFixture, sign_head, signing_key};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;
        let (key, spki, log_id) = signing_key();
        let origin = "ct.example/test";
        let tile: Vec<_> = (0..4).flat_map(invalid_x509_tile_leaf).collect();
        let entries = parse_data_tile(log_id, 0, 4, &tile).unwrap();
        let hashes: Vec<_> = entries
            .iter()
            .map(|e| crate::merkle::hash_leaf(&e.leaf_input))
            .collect();
        let checkpoints: Vec<_> = [2_u64, 4]
            .into_iter()
            .map(|size| {
                let mut f = MerkleFrontier::new();
                for hash in &hashes[..size as usize] {
                    f.append_leaf_hash(*hash).unwrap();
                }
                let root = f.root().unwrap();
                let (timestamp, signature) = sign_head(&key, size, &root);
                let mut signed = checkpoint_key_id(origin, log_id).to_vec();
                signed.extend_from_slice(&timestamp.to_be_bytes());
                signed.extend_from_slice(&signature);
                let b64 = base64::engine::general_purpose::STANDARD;
                format!(
                    "{origin}\n{size}\n{}\n\n— {origin} {}\n",
                    b64.encode(root),
                    b64.encode(signed)
                )
                .into_bytes()
            })
            .collect();
        let phase = Arc::new(AtomicUsize::new(0));
        let serving = phase.clone();
        let fixture = HttpFixture::new(move |path| match path {
            "/checkpoint" => (200, checkpoints[serving.load(Ordering::SeqCst)].clone()),
            "/tile/0/000.p/2" => (200, hashes[..2].iter().flatten().copied().collect()),
            "/tile/data/000.p/4" => {
                assert_eq!(serving.load(Ordering::SeqCst), 1);
                (200, tile.clone())
            }
            _ => panic!("unexpected request {path}"),
        });
        let client = Arc::new(
            StaticCtClient::new(
                reqwest::Client::new(),
                log_id,
                spki,
                fixture.url.clone(),
                Url::parse("https://ct.example/test/").unwrap(),
            )
            .unwrap(),
        );
        let directory = tempfile::tempdir().unwrap();
        let storage = crate::IndexConfig {
            block_cache_bytes: 8 * 1024 * 1024,
            write_buffer_bytes: 16 * 1024 * 1024,
            background_threads: 2,
            ..crate::IndexConfig::default()
        };
        let mut index = RocksIndex::open(directory.path(), storage.clone()).unwrap();
        let config = BackfillConfig {
            start_at_head: true,
            poll_interval: Duration::from_millis(10),
            ..BackfillConfig::default()
        };
        for target in [2, 4] {
            let (tx, rx) = watch::channel(false);
            let task = tokio::spawn(stream_static_ct(
                client.clone(),
                index.clone(),
                config.clone(),
                rx,
            ));
            tokio::time::timeout(Duration::from_secs(10), async {
                while index.log_cursor(log_id).unwrap() != target {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            tx.send(true).unwrap();
            task.await.unwrap().unwrap();
            assert_eq!(index.ingestion_start(log_id).unwrap(), 2);
            assert_eq!(
                index.ingestion_progress(log_id).unwrap().durable_entries - 2,
                target - 2
            );
            drop(index);
            index = RocksIndex::open(directory.path(), storage.clone()).unwrap();
            phase.store(1, Ordering::SeqCst);
        }
        assert_eq!(
            fixture
                .requests
                .lock()
                .unwrap()
                .iter()
                .filter(|p| p.as_str() == "/tile/0/000.p/2")
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn bootstrap_large_static_trees_uses_all_supported_tile_levels() {
        use crate::test_support::{HttpFixture, signing_key};
        let (_, spki, log_id) = signing_key();
        // A tree of identical leaves has a known complete-subtree hash at
        // every height, so enormous tree sizes need no enormous fixture.
        let mut roots = vec![crate::merkle::hash_leaf(b"same leaf")];
        for height in 1..48 {
            roots.push(crate::merkle::hash_children(
                &roots[height - 1],
                &roots[height - 1],
            ));
        }
        let serving_roots = roots.clone();
        let fixture = HttpFixture::new(move |path| {
            let parts: Vec<_> = path.trim_start_matches('/').split('/').collect();
            let level: usize = parts[1].parse().unwrap();
            let width: usize = parts.last().unwrap().parse().unwrap();
            assert!(level <= 5 && (1..256).contains(&width));
            (200, serving_roots[level * 8].repeat(width))
        });
        let client = StaticCtClient::new(
            reqwest::Client::new(),
            log_id,
            spki,
            fixture.url.clone(),
            Url::parse("https://ct.example/test/").unwrap(),
        )
        .unwrap();
        for size in [(1_u64 << 32) + 1, (1_u64 << 40) - 1, (1_u64 << 48) - 1] {
            let levels = roots
                .iter()
                .enumerate()
                .map(|(height, hash)| (size & (1 << height) != 0).then_some(*hash))
                .collect();
            let expected = MerkleFrontier::from_parts(size, levels).unwrap();
            let head = VerifiedTreeHead {
                log_id,
                tree_size: size,
                root_hash: expected.root().unwrap(),
                signed_payload: vec![],
            };
            let actual = client.bootstrap_frontier(&head).await.unwrap();
            assert_eq!(actual, expected);
        }
        assert!(
            fixture
                .requests
                .lock()
                .unwrap()
                .iter()
                .any(|path| path.starts_with("/tile/5/"))
        );
    }

    #[test]
    fn verifies_static_checkpoint_signature_and_origin_binding() {
        let random = SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, &random)
                .unwrap();
        let key = EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            pkcs8.as_ref(),
            &random,
        )
        .unwrap();
        let spki = p256_spki(key.public_key().as_ref());
        let log_id = LogId::from_bytes(Sha256::digest(&spki).into());
        let origin = "ct.example/2026h2";
        let root = crate::merkle::hash_leaf(b"leaf");
        let size = 1_u64;
        let timestamp = 1_700_000_000_000_u64;
        let mut message = vec![0, 1];
        message.extend_from_slice(&timestamp.to_be_bytes());
        message.extend_from_slice(&size.to_be_bytes());
        message.extend_from_slice(&root);
        let signature = key.sign(&random, &message).unwrap();
        let mut digitally_signed = vec![4, 3];
        digitally_signed.extend_from_slice(&(signature.as_ref().len() as u16).to_be_bytes());
        digitally_signed.extend_from_slice(signature.as_ref());
        let mut note_signature = checkpoint_key_id(origin, log_id).to_vec();
        note_signature.extend_from_slice(&timestamp.to_be_bytes());
        note_signature.extend_from_slice(&digitally_signed);
        let checkpoint = format!(
            "{origin}\n{size}\n{}\n\n— {origin} {}\n",
            base64::engine::general_purpose::STANDARD.encode(root),
            base64::engine::general_purpose::STANDARD.encode(note_signature)
        );
        let head = verify_checkpoint(log_id, &spki, origin, checkpoint.as_bytes()).unwrap();
        assert_eq!(head.tree_size, 1);
        assert_eq!(head.root_hash, root);
        assert!(verify_checkpoint(log_id, &spki, "other.example", checkpoint.as_bytes()).is_err());
    }

    #[test]
    fn parses_data_tile_and_reconstructs_merkle_leaf_bytes() {
        let leaf0 = invalid_x509_tile_leaf(0);
        let leaf1 = invalid_x509_tile_leaf(1);
        let mut tile = leaf0.clone();
        tile.extend_from_slice(&leaf1);
        let entries = parse_data_tile(LogId::from_bytes([3; 32]), 0, 2, &tile).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].entry_type, EntryType::X509);
        assert!(entries[0].certificate.is_none());
        assert_eq!(entries[0].extra_data, leaf0);
        assert_eq!(&entries[0].leaf_input[..2], &[0, 0]);
    }

    #[test]
    fn rejects_wrong_or_duplicate_leaf_index_extensions() {
        let mut wrong = invalid_x509_tile_leaf(5);
        assert!(parse_data_tile(LogId::from_bytes([4; 32]), 0, 1, &wrong).is_err());

        let extension_offset = 8 + 2 + 3 + 3;
        let extensions = leaf_index_extensions(0);
        let mut duplicate = extensions.clone();
        duplicate.extend_from_slice(&extensions);
        wrong.splice(
            extension_offset..extension_offset + 2 + extensions.len(),
            (duplicate.len() as u16)
                .to_be_bytes()
                .into_iter()
                .chain(duplicate),
        );
        assert!(parse_data_tile(LogId::from_bytes([4; 32]), 0, 1, &wrong).is_err());
    }

    #[test]
    fn encodes_tile_index_paths_and_partial_widths() {
        assert_eq!(tile_index_path(0), "000");
        assert_eq!(tile_index_path(1_234_067), "x001/x234/067");
        assert_eq!(data_tile_path(1_234_067, 256), "tile/data/x001/x234/067");
        assert_eq!(
            data_tile_path(1_234_067, 17),
            "tile/data/x001/x234/067.p/17"
        );
    }
}
