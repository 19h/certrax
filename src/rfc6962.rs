//! RFC 6962 v1 HTTP transport, STH verification, consistency verification,
//! and leaf decoding. `get-entries` bytes remain unauthenticated until the
//! staged backfiller reconstructs the signed root.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use base64::Engine as _;
use ring::signature;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tokio::task::JoinSet;
use url::Url;
use x509_parser::prelude::{FromDer, GeneralName, SubjectPublicKeyInfo};

use crate::error::{Error, Result};
use crate::http::get_limited;
use crate::merkle::{
    Hash32, MerkleFrontier, empty_root, hash_leaf, verify_consistency_proof, verify_inclusion_proof,
};
use crate::model::{CertificateInput, CtEntry, EntryType, LogId, VerifiedTreeHead};
use crate::registry::LogDescriptor;
use crate::store::RocksIndex;
use crate::stream::{
    BackfillConfig, BackfillOutcome, PromotionMode, backfill_window_end, shutdown_requested,
    wait_for_shutdown,
};

const MAX_STH_BYTES: usize = 64 * 1024;
const MAX_PROOF_BYTES: usize = 256 * 1024;
const MAX_ENTRIES_BYTES: usize = 128 * 1024 * 1024;
const MAX_ENTRY_PROOF_BYTES: usize = 16 * 1024 * 1024;
const TLS_HASH_SHA256: u8 = 4;
const TLS_HASH_SHA384: u8 = 5;
const TLS_SIGNATURE_RSA: u8 = 1;
const TLS_SIGNATURE_ECDSA: u8 = 3;

#[derive(Clone)]
pub struct Rfc6962Client {
    http: reqwest::Client,
    log_id: LogId,
    public_key_spki: Arc<[u8]>,
    base_url: Url,
}

impl Rfc6962Client {
    pub fn from_descriptor(
        http: reqwest::Client,
        descriptor: &LogDescriptor,
        base_url: Option<&str>,
    ) -> Result<Self> {
        let selected = match base_url {
            Some(url) if descriptor.rfc6962_urls.contains(url) => url,
            Some(url) => {
                return Err(Error::Registry(format!(
                    "RFC 6962 endpoint {url} is not registered for {}",
                    descriptor.log_id
                )));
            }
            None => descriptor
                .rfc6962_urls
                .first()
                .map(String::as_str)
                .ok_or_else(|| {
                    Error::Registry(format!(
                        "log {} has no RFC 6962 endpoint",
                        descriptor.log_id
                    ))
                })?,
        };
        Self::new(
            http,
            descriptor.log_id,
            descriptor.public_key_spki.clone(),
            Url::parse(selected).map_err(|error| {
                Error::Registry(format!("invalid RFC 6962 URL {selected}: {error}"))
            })?,
        )
    }

    pub fn new(
        http: reqwest::Client,
        log_id: LogId,
        public_key_spki: Vec<u8>,
        base_url: Url,
    ) -> Result<Self> {
        if base_url.scheme() != "https" && !cfg!(test) {
            return Err(Error::Registry(format!(
                "RFC 6962 endpoint must use HTTPS: {base_url}"
            )));
        }
        let derived = LogId::from_bytes(Sha256::digest(&public_key_spki).into());
        if derived != log_id {
            return Err(Error::Registry(format!(
                "RFC 6962 key hashes to {derived}, expected {log_id}"
            )));
        }
        // Parse once at construction so an unsupported/malformed registry key
        // is rejected before the first polling cycle.
        parse_spki_key(&public_key_spki)?;
        Ok(Self {
            http,
            log_id,
            public_key_spki: public_key_spki.into(),
            base_url,
        })
    }

    pub const fn log_id(&self) -> LogId {
        self.log_id
    }

    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    /// Fetches and verifies the STH signature, then verifies append-only
    /// consistency against `previous` when its size is nonzero and smaller.
    pub async fn verified_tree_head(
        &self,
        previous: Option<&VerifiedTreeHead>,
    ) -> Result<VerifiedTreeHead> {
        if let Some(previous) = previous
            && previous.log_id != self.log_id
        {
            return Err(Error::MixedLogHead {
                expected: self.log_id,
                actual: previous.log_id,
            });
        }

        let url = self.endpoint("ct/v1/get-sth")?;
        let body = get_limited(&self.http, url, MAX_STH_BYTES).await?;
        let head = verify_sth_json(self.log_id, &self.public_key_spki, &body)?;
        if let Some(previous) = previous {
            if previous.tree_size > head.tree_size {
                return Err(Error::TreeHeadRegression {
                    log_id: self.log_id,
                    durable_size: previous.tree_size,
                    proposed_size: head.tree_size,
                });
            }
            if previous.tree_size == head.tree_size {
                if previous.root_hash != head.root_hash {
                    return Err(Error::TreeHeadConflict {
                        log_id: self.log_id,
                        tree_size: head.tree_size,
                    });
                }
            } else if previous.tree_size > 0 {
                let proof = self
                    .consistency_proof(previous.tree_size, head.tree_size)
                    .await?;
                verify_consistency_proof(
                    previous.tree_size,
                    head.tree_size,
                    &previous.root_hash,
                    &head.root_hash,
                    &proof,
                )?;
            }
        }
        Ok(head)
    }

    pub async fn consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Result<Vec<Hash32>> {
        if first_size == 0 || first_size > second_size {
            return Err(Error::SourceProtocol(format!(
                "invalid consistency range {first_size}->{second_size}"
            )));
        }
        if first_size == second_size {
            return Ok(Vec::new());
        }
        let mut url = self.endpoint("ct/v1/get-sth-consistency")?;
        url.query_pairs_mut()
            .append_pair("first", &first_size.to_string())
            .append_pair("second", &second_size.to_string());
        let body = get_limited(&self.http, url, MAX_PROOF_BYTES).await?;
        let response: ConsistencyResponse = serde_json::from_slice(&body)?;
        response
            .consistency
            .iter()
            .map(|encoded| decode_hash("consistency node", encoded))
            .collect()
    }

    /// Fetches a server-selected non-empty prefix of `[start, end)`. The RFC
    /// endpoint uses an inclusive `end` parameter. Returned bytes are decoded
    /// but not yet authenticated to `head`.
    pub async fn entries(
        &self,
        head: &VerifiedTreeHead,
        start: u64,
        end: u64,
    ) -> Result<Vec<CtEntry>> {
        if head.log_id != self.log_id {
            return Err(Error::MixedLogHead {
                expected: self.log_id,
                actual: head.log_id,
            });
        }
        if start >= end || end > head.tree_size {
            return Err(Error::SourceProtocol(format!(
                "entry range [{start}, {end}) is invalid for tree size {}",
                head.tree_size
            )));
        }
        let inclusive_end = end - 1;
        let mut url = self.endpoint("ct/v1/get-entries")?;
        url.query_pairs_mut()
            .append_pair("start", &start.to_string())
            .append_pair("end", &inclusive_end.to_string());
        let body = get_limited(&self.http, url, MAX_ENTRIES_BYTES).await?;
        let response: EntriesResponse = serde_json::from_slice(&body)?;
        if response.entries.is_empty() {
            return Err(Error::SourceProtocol(format!(
                "get-entries returned zero leaves for [{start}, {end})"
            )));
        }
        if response.entries.len() as u64 > end - start {
            return Err(Error::SourceProtocol(format!(
                "get-entries returned {} leaves for range of {}",
                response.entries.len(),
                end - start
            )));
        }
        response
            .entries
            .into_iter()
            .enumerate()
            .map(|(offset, raw)| {
                let leaf_input = decode_base64("leaf_input", &raw.leaf_input)?;
                let extra_data = decode_base64("extra_data", &raw.extra_data)?;
                let leaf_index = start
                    .checked_add(offset as u64)
                    .ok_or_else(|| Error::SourceProtocol("leaf index overflow".to_owned()))?;
                Ok(decode_entry(
                    self.log_id,
                    leaf_index,
                    leaf_input,
                    extra_data,
                ))
            })
            .collect()
    }

    /// Fetches and cryptographically authenticates one leaf with RFC 6962's
    /// `get-entry-and-proof` endpoint. This is useful for targeted auditing;
    /// bulk ingestion uses staged root reconstruction to avoid one request per
    /// leaf.
    pub async fn entry_and_proof(
        &self,
        head: &VerifiedTreeHead,
        leaf_index: u64,
    ) -> Result<CtEntry> {
        if head.log_id != self.log_id || leaf_index >= head.tree_size {
            return Err(Error::SourceProtocol(format!(
                "leaf {leaf_index} is invalid for log {} tree size {}",
                head.log_id, head.tree_size
            )));
        }
        let mut url = self.endpoint("ct/v1/get-entry-and-proof")?;
        url.query_pairs_mut()
            .append_pair("leaf_index", &leaf_index.to_string())
            .append_pair("tree_size", &head.tree_size.to_string());
        let body = get_limited(&self.http, url, MAX_ENTRY_PROOF_BYTES).await?;
        let response: EntryAndProofResponse = serde_json::from_slice(&body)?;
        let leaf_input = decode_base64("leaf_input", &response.leaf_input)?;
        let extra_data = decode_base64("extra_data", &response.extra_data)?;
        let proof: Vec<_> = response
            .audit_path
            .iter()
            .map(|node| decode_hash("audit_path node", node))
            .collect::<Result<_>>()?;
        verify_inclusion_proof(
            &hash_leaf(&leaf_input),
            leaf_index,
            head.tree_size,
            &proof,
            &head.root_hash,
        )?;
        Ok(decode_entry(
            self.log_id,
            leaf_index,
            leaf_input,
            extra_data,
        ))
    }

    /// Authenticate the compact prefix with one rightmost-leaf proof, without
    /// downloading or indexing the historical prefix.
    pub async fn bootstrap_frontier(&self, head: &VerifiedTreeHead) -> Result<MerkleFrontier> {
        if head.log_id != self.log_id {
            return Err(Error::MixedLogHead {
                expected: self.log_id,
                actual: head.log_id,
            });
        }
        if head.tree_size == 0 {
            if head.root_hash != empty_root() {
                return Err(Error::SourceProtocol(
                    "nonempty root for empty tree".to_owned(),
                ));
            }
            return Ok(MerkleFrontier::new());
        }
        let mut url = self.endpoint("ct/v1/get-entry-and-proof")?;
        url.query_pairs_mut()
            .append_pair("leaf_index", &(head.tree_size - 1).to_string())
            .append_pair("tree_size", &head.tree_size.to_string());
        let body = get_limited(&self.http, url, MAX_ENTRY_PROOF_BYTES).await?;
        let response: EntryAndProofResponse = serde_json::from_slice(&body)?;
        let leaf = decode_base64("leaf_input", &response.leaf_input)?;
        let proof = response
            .audit_path
            .iter()
            .map(|node| decode_hash("audit_path node", node))
            .collect::<Result<Vec<_>>>()?;
        MerkleFrontier::from_last_leaf_proof(
            head.tree_size,
            hash_leaf(&leaf),
            &proof,
            &head.root_hash,
        )
    }

    fn endpoint(&self, relative: &str) -> Result<Url> {
        self.base_url.join(relative).map_err(|error| {
            Error::Registry(format!(
                "cannot join {relative:?} to {}: {error}",
                self.base_url
            ))
        })
    }
}

#[async_trait::async_trait]
pub(crate) trait StagedEntrySource: Send + Sync + 'static {
    fn log_id(&self) -> LogId;

    async fn entries(&self, head: &VerifiedTreeHead, start: u64, end: u64) -> Result<Vec<CtEntry>>;
}

#[async_trait::async_trait]
impl StagedEntrySource for Rfc6962Client {
    fn log_id(&self) -> LogId {
        self.log_id
    }

    async fn entries(&self, head: &VerifiedTreeHead, start: u64, end: u64) -> Result<Vec<CtEntry>> {
        Rfc6962Client::entries(self, head, start, end).await
    }
}

#[derive(Debug)]
struct FetchedRange {
    requested_start: u64,
    requested_end: u64,
    entries: Vec<CtEntry>,
}

/// Parallel RFC 6962 range fetch with crash-resumable disk staging. Leaves are
/// not promoted into the certificate/name index until their reconstructed
/// compact-frontier root equals the signed STH root.
pub async fn backfill_rfc6962(
    client: Arc<Rfc6962Client>,
    index: RocksIndex,
    head: VerifiedTreeHead,
    config: &BackfillConfig,
) -> Result<BackfillOutcome> {
    backfill_staged_source(client, index, head, config).await
}

pub(crate) async fn backfill_staged_source<S>(
    source: Arc<S>,
    index: RocksIndex,
    proposed_head: VerifiedTreeHead,
    config: &BackfillConfig,
) -> Result<BackfillOutcome>
where
    S: StagedEntrySource + ?Sized,
{
    backfill_staged_source_with_shutdown(source, index, proposed_head, config, None).await
}

pub(crate) async fn backfill_staged_source_with_shutdown<S>(
    source: Arc<S>,
    index: RocksIndex,
    proposed_head: VerifiedTreeHead,
    config: &BackfillConfig,
    mut shutdown: Option<watch::Receiver<bool>>,
) -> Result<BackfillOutcome>
where
    S: StagedEntrySource + ?Sized,
{
    config.validate()?;
    if shutdown_requested(shutdown.as_ref()) {
        return Err(Error::Shutdown);
    }
    if source.log_id() != proposed_head.log_id {
        return Err(Error::MixedLogHead {
            expected: source.log_id(),
            actual: proposed_head.log_id,
        });
    }

    // A crash during an older target must finish that authenticated session
    // before a newer STH can start a distinct staging generation.
    let index_for_prepare = index.clone();
    let proposed_size = proposed_head.tree_size;
    let prepared = tokio::task::spawn_blocking(move || {
        if index_for_prepare.is_head_current(&proposed_head)? {
            return Ok::<_, Error>(None);
        }
        let effective_head = index_for_prepare
            .staging_state(proposed_head.log_id)?
            .map_or(proposed_head, |state| state.target_head);
        index_for_prepare.prepare_staging(&effective_head).map(Some)
    })
    .await
    .map_err(|error| Error::WorkerJoin(error.to_string()))??;
    let Some(mut state) = prepared else {
        return Ok(BackfillOutcome {
            first_leaf: proposed_size,
            next_leaf: proposed_size,
            entries_committed: 0,
            ranges_fetched: 0,
        });
    };
    let effective_head = state.target_head.clone();
    let first_leaf = state.base_size;
    let mut ranges_fetched = 0_u64;

    if !state.root_verified {
        let mut next_unscheduled = state.next_staged;
        let mut next_stage = state.next_staged;
        let mut retry_queue = VecDeque::new();
        let mut pending = BTreeMap::<u64, Vec<CtEntry>>::new();
        let mut workers = JoinSet::<Result<FetchedRange>>::new();
        let head = Arc::new(effective_head.clone());

        while next_stage < head.tree_size {
            // Drain completions accumulated during the last durable write so
            // contiguous short responses can share the next WAL sync.
            while let Some(joined) = workers.try_join_next() {
                let fetched = joined.map_err(|error| Error::WorkerJoin(error.to_string()))??;
                accept_fetched_range(fetched, &mut pending, &mut retry_queue)?;
                ranges_fetched += 1;
            }
            while let Some(mut entries) = pending.remove(&next_stage) {
                if shutdown_requested(shutdown.as_ref()) {
                    return Err(Error::Shutdown);
                }
                let mut bytes = staging_payload_bytes(&entries);
                while entries.len() < config.commit_batch_entries {
                    let end = next_stage + entries.len() as u64;
                    let Some(next) = pending.get(&end) else { break };
                    let next_bytes = staging_payload_bytes(next);
                    if entries.len().saturating_add(next.len()) > config.commit_batch_entries
                        || bytes.saturating_add(next_bytes) > config.commit_batch_bytes
                    {
                        break;
                    }
                    entries.extend(pending.remove(&end).expect("contiguous range exists"));
                    bytes = bytes.saturating_add(next_bytes);
                }
                let index_for_stage = index.clone();
                let log_id = source.log_id();
                let expected = next_stage;
                state = tokio::task::spawn_blocking(move || {
                    index_for_stage.stage_log_batch(log_id, expected, &entries)
                })
                .await
                .map_err(|error| Error::WorkerJoin(error.to_string()))??;
                next_stage = state.next_staged;
            }
            if next_stage == head.tree_size {
                break;
            }

            let window_end = backfill_window_end(
                next_stage,
                head.tree_size,
                config.range_entries,
                config.max_in_flight_ranges,
            );
            while workers.len() < config.max_in_flight_ranges {
                let range = retry_queue.pop_front().or_else(|| {
                    if next_unscheduled >= window_end {
                        None
                    } else {
                        let start = next_unscheduled;
                        let end = start.saturating_add(config.range_entries).min(window_end);
                        next_unscheduled = end;
                        Some((start, end))
                    }
                });
                let Some((start, end)) = range else {
                    break;
                };
                let source = Arc::clone(&source);
                let head = Arc::clone(&head);
                let config = config.clone();
                workers.spawn(async move {
                    fetch_entries_with_retry(source, head, start, end, &config).await
                });
            }

            let joined = if let Some(receiver) = shutdown.as_mut() {
                tokio::select! {
                    () = wait_for_shutdown(receiver) => return Err(Error::Shutdown),
                    joined = workers.join_next() => joined,
                }
            } else {
                workers.join_next().await
            }
            .ok_or_else(|| {
                Error::SourceProtocol(format!(
                    "RFC scheduler stalled at leaf {next_stage} with no active range"
                ))
            })?;
            let fetched = joined.map_err(|error| Error::WorkerJoin(error.to_string()))??;
            ranges_fetched += 1;
            accept_fetched_range(fetched, &mut pending, &mut retry_queue)?;
        }

        if shutdown_requested(shutdown.as_ref()) {
            return Err(Error::Shutdown);
        }
        let index_for_verify = index.clone();
        let log_id = source.log_id();
        state = tokio::task::spawn_blocking(move || {
            match index_for_verify.verify_staging_root(log_id) {
                Ok(state) => Ok(state),
                Err(error) => {
                    index_for_verify.abort_staging(log_id)?;
                    Err(error)
                }
            }
        })
        .await
        .map_err(|error| Error::WorkerJoin(error.to_string()))??;
    }

    let promotion = config.promotion.clone();
    let maximum_batch = config.commit_batch_entries;
    let maximum_batch_bytes = config.commit_batch_bytes;
    let index_for_promotion = index.clone();
    let state_for_promotion = state.clone();
    let shutdown_for_promotion = shutdown.clone();
    tokio::task::spawn_blocking(move || match promotion {
        PromotionMode::ExternalSst(external)
            if index_for_promotion.log_cursor(state_for_promotion.target_head.log_id)?
                == state_for_promotion.base_size =>
        {
            if shutdown_requested(shutdown_for_promotion.as_ref()) {
                return Err(Error::Shutdown);
            }
            index_for_promotion.promote_staging_external(&state_for_promotion, &external)
        }
        PromotionMode::AtomicBatches | PromotionMode::ExternalSst(_) => promote_verified_staging(
            &index_for_promotion,
            &state_for_promotion,
            maximum_batch,
            maximum_batch_bytes,
            shutdown_for_promotion.as_ref(),
        ),
    })
    .await
    .map_err(|error| Error::WorkerJoin(error.to_string()))??;
    Ok(BackfillOutcome {
        first_leaf,
        next_leaf: state.target_head.tree_size,
        entries_committed: state.target_head.tree_size - first_leaf,
        ranges_fetched,
    })
}

fn staging_payload_bytes(entries: &[CtEntry]) -> usize {
    entries.iter().fold(0_usize, |total, entry| {
        total
            .saturating_add(entry.leaf_input.len())
            .saturating_add(entry.extra_data.len())
            .saturating_add(entry.certificate.as_ref().map_or(0, |cert| cert.der.len()))
    })
}

fn accept_fetched_range(
    fetched: FetchedRange,
    pending: &mut BTreeMap<u64, Vec<CtEntry>>,
    retry_queue: &mut VecDeque<(u64, u64)>,
) -> Result<()> {
    let returned_end = fetched
        .requested_start
        .checked_add(fetched.entries.len() as u64)
        .ok_or_else(|| Error::SourceProtocol("leaf index overflow".to_owned()))?;
    if returned_end < fetched.requested_end {
        retry_queue.push_front((returned_end, fetched.requested_end));
    }
    if pending
        .insert(fetched.requested_start, fetched.entries)
        .is_some()
    {
        return Err(Error::SourceProtocol(format!(
            "duplicate RFC range at leaf {}",
            fetched.requested_start
        )));
    }
    Ok(())
}

async fn fetch_entries_with_retry<S>(
    source: Arc<S>,
    head: Arc<VerifiedTreeHead>,
    start: u64,
    end: u64,
    config: &BackfillConfig,
) -> Result<FetchedRange>
where
    S: StagedEntrySource + ?Sized,
{
    let mut last_error = None;
    for attempt in 0..config.max_attempts {
        let permit = config
            .global_fetch_concurrency
            .acquire(source.log_id(), config.max_in_flight_ranges)
            .await?;
        let response =
            tokio::time::timeout(config.request_timeout, source.entries(&head, start, end)).await;
        let response = match response {
            Ok(result) => result,
            Err(_) => Err(Error::SourceTimeout {
                milliseconds: config.request_timeout.as_millis().min(u64::MAX as u128) as u64,
            }),
        };
        match response
            .and_then(|entries| validate_fetched_entries(source.log_id(), start, end, entries))
        {
            Ok(entries) => {
                config
                    .global_fetch_concurrency
                    .record_success(source.log_id());
                drop(permit);
                return Ok(FetchedRange {
                    requested_start: start,
                    requested_end: end,
                    entries,
                });
            }
            Err(error) => {
                last_error = Some(error.to_string());
                let retry_delay = if attempt + 1 < config.max_attempts {
                    let exponent = attempt.min(20) as u32;
                    let exponential_delay = config
                        .retry_base_delay
                        .checked_mul(1_u32 << exponent)
                        .unwrap_or(std::time::Duration::MAX);
                    Some(config.global_fetch_concurrency.retry_delay_after(
                        source.log_id(),
                        &error,
                        exponential_delay,
                    ))
                } else {
                    None
                };
                drop(permit);
                if let Some(delay) = retry_delay {
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
    Err(Error::SourceExhausted {
        attempts: config.max_attempts,
        message: last_error.unwrap_or_else(|| "unknown RFC source error".to_owned()),
    })
}

fn validate_fetched_entries(
    log_id: LogId,
    start: u64,
    end: u64,
    entries: Vec<CtEntry>,
) -> Result<Vec<CtEntry>> {
    if entries.is_empty() || entries.len() as u64 > end - start {
        return Err(Error::SourceProtocol(format!(
            "RFC range [{start}, {end}) returned {} entries",
            entries.len()
        )));
    }
    for (offset, entry) in entries.iter().enumerate() {
        let expected = start + offset as u64;
        if entry.log_id != log_id {
            return Err(Error::MixedLogBatch {
                expected: log_id,
                actual: entry.log_id,
            });
        }
        if entry.leaf_index != expected {
            return Err(Error::NonContiguousBatch {
                log_id,
                expected,
                actual: entry.leaf_index,
            });
        }
    }
    Ok(entries)
}

fn promote_verified_staging(
    index: &RocksIndex,
    state: &crate::store::StagingState,
    maximum_batch: usize,
    maximum_batch_bytes: usize,
    shutdown: Option<&watch::Receiver<bool>>,
) -> Result<()> {
    let log_id = state.target_head.log_id;
    let mut cursor = index.log_cursor(log_id)?;
    while cursor < state.target_head.tree_size {
        if shutdown_requested(shutdown) {
            return Err(Error::Shutdown);
        }
        let entries = index.staged_entries_bounded(
            log_id,
            cursor,
            maximum_batch.max(1),
            maximum_batch_bytes,
        )?;
        let end = cursor
            .checked_add(entries.len() as u64)
            .ok_or_else(|| Error::SourceProtocol("promotion cursor overflow".to_owned()))?;
        let final_batch = end == state.target_head.tree_size;
        index.commit_log_batch_with_anchor(
            log_id,
            cursor,
            &entries,
            final_batch.then_some(&state.target_head),
            final_batch.then_some(&state.frontier),
        )?;
        cursor = end;
    }

    if shutdown_requested(shutdown) {
        return Err(Error::Shutdown);
    }
    let anchored = index.verified_head(log_id)?.is_some_and(|head| {
        head.tree_size == state.target_head.tree_size
            && head.root_hash == state.target_head.root_hash
    }) && index
        .merkle_frontier(log_id)?
        .is_some_and(|frontier| frontier == state.frontier);
    if !anchored {
        index.commit_log_batch_with_anchor(
            log_id,
            cursor,
            &[],
            Some(&state.target_head),
            Some(&state.frontier),
        )?;
    }
    index.finish_staging(log_id)
}

/// Continuous RFC 6962 polling with signature/consistency verification and
/// staged root reconstruction before index promotion.
pub async fn stream_rfc6962(
    client: Arc<Rfc6962Client>,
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
        let head = tokio::select! {
            () = wait_for_shutdown(&mut shutdown) => return Ok(()),
            result = client.verified_tree_head(previous.as_ref()) => result?,
        };
        if config.start_at_head {
            tokio::select! {
                () = wait_for_shutdown(&mut shutdown) => return Ok(()),
                result = crate::stream::bootstrap_stream(&index, &head, &config, || client.bootstrap_frontier(&head)) => { result?; }
            }
        }
        match backfill_staged_source_with_shutdown(
            Arc::clone(&client),
            index.clone(),
            head,
            &config,
            Some(shutdown.clone()),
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

#[derive(Debug, Deserialize)]
struct SthResponse {
    tree_size: u64,
    timestamp: u64,
    sha256_root_hash: String,
    tree_head_signature: String,
}

#[derive(Debug, Deserialize)]
struct ConsistencyResponse {
    consistency: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct EntriesResponse {
    entries: Vec<EntryResponse>,
}

#[derive(Debug, Deserialize)]
struct EntryResponse {
    leaf_input: String,
    extra_data: String,
}

#[derive(Debug, Deserialize)]
struct EntryAndProofResponse {
    leaf_input: String,
    extra_data: String,
    audit_path: Vec<String>,
}

pub fn verify_sth_json(
    log_id: LogId,
    public_key_spki: &[u8],
    response_bytes: &[u8],
) -> Result<VerifiedTreeHead> {
    let response: SthResponse = serde_json::from_slice(response_bytes)?;
    let root_hash = decode_hash("sha256_root_hash", &response.sha256_root_hash)?;
    if response.tree_size == 0 && root_hash != empty_root() {
        return Err(Error::SourceProtocol(
            "zero-size STH root is not SHA-256(empty)".to_owned(),
        ));
    }
    let digitally_signed = decode_base64("tree_head_signature", &response.tree_head_signature)?;
    let mut signed = Vec::with_capacity(50);
    signed.extend_from_slice(&[0, 1]); // Version v1, SignatureType tree_hash.
    signed.extend_from_slice(&response.timestamp.to_be_bytes());
    signed.extend_from_slice(&response.tree_size.to_be_bytes());
    signed.extend_from_slice(&root_hash);
    verify_digitally_signed(public_key_spki, &signed, &digitally_signed)?;
    Ok(VerifiedTreeHead {
        log_id,
        tree_size: response.tree_size,
        root_hash,
        signed_payload: response_bytes.to_vec(),
    })
}

pub(crate) fn verify_digitally_signed(
    public_key_spki: &[u8],
    message: &[u8],
    digitally_signed: &[u8],
) -> Result<()> {
    if digitally_signed.len() < 4 {
        return Err(Error::SourceProtocol(
            "DigitallySigned structure is shorter than 4 bytes".to_owned(),
        ));
    }
    let hash_algorithm = digitally_signed[0];
    let signature_algorithm = digitally_signed[1];
    let length = u16::from_be_bytes([digitally_signed[2], digitally_signed[3]]) as usize;
    if length != digitally_signed.len() - 4 {
        return Err(Error::SourceProtocol(format!(
            "DigitallySigned declares {length} signature bytes but contains {}",
            digitally_signed.len() - 4
        )));
    }
    let signature_bytes = &digitally_signed[4..];
    let public_key = parse_spki_key(public_key_spki)?;
    let algorithm: &dyn signature::VerificationAlgorithm =
        match (hash_algorithm, signature_algorithm) {
            (TLS_HASH_SHA256, TLS_SIGNATURE_ECDSA) => &signature::ECDSA_P256_SHA256_ASN1,
            (TLS_HASH_SHA384, TLS_SIGNATURE_ECDSA) => &signature::ECDSA_P384_SHA384_ASN1,
            (TLS_HASH_SHA256, TLS_SIGNATURE_RSA) => &signature::RSA_PKCS1_2048_8192_SHA256,
            (TLS_HASH_SHA384, TLS_SIGNATURE_RSA) => &signature::RSA_PKCS1_2048_8192_SHA384,
            pair => {
                return Err(Error::SourceProtocol(format!(
                    "unsupported TLS hash/signature algorithm pair {pair:?}"
                )));
            }
        };
    signature::UnparsedPublicKey::new(algorithm, public_key)
        .verify(message, signature_bytes)
        .map_err(|_| Error::SourceProtocol("STH signature verification failed".to_owned()))
}

fn parse_spki_key(spki_der: &[u8]) -> Result<Vec<u8>> {
    let (remaining, spki) = SubjectPublicKeyInfo::from_der(spki_der)
        .map_err(|error| Error::Registry(format!("invalid log SPKI: {error}")))?;
    if !remaining.is_empty() || spki.subject_public_key.unused_bits != 0 {
        return Err(Error::Registry(
            "log SPKI has trailing DER or nonzero unused key bits".to_owned(),
        ));
    }
    Ok(spki.subject_public_key.data.into_owned())
}

fn decode_hash(field: &str, encoded: &str) -> Result<Hash32> {
    let bytes = decode_base64(field, encoded)?;
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        Error::SourceProtocol(format!(
            "{field} has {} decoded bytes, expected 32",
            bytes.len()
        ))
    })
}

fn decode_base64(field: &str, encoded: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(encoded))
        .map_err(|error| Error::SourceProtocol(format!("invalid base64 {field}: {error}")))
}

/// Best-effort parse of a hashable CT leaf. Structural or X.509 failures retain
/// the original bytes and yield an opaque/no-metadata entry instead of losing
/// evidence needed for Merkle verification.
pub fn decode_entry(
    log_id: LogId,
    leaf_index: u64,
    leaf_input: Vec<u8>,
    extra_data: Vec<u8>,
) -> CtEntry {
    let decoded = decode_timestamped_entry(&leaf_input, &extra_data);
    match decoded {
        Ok((leaf_timestamp_ms, entry_type, certificate)) => CtEntry {
            log_id,
            leaf_index,
            leaf_timestamp_ms,
            entry_type,
            leaf_input,
            extra_data,
            certificate,
            issuer_fingerprints: Vec::new(),
        },
        Err(_) => CtEntry {
            log_id,
            leaf_index,
            leaf_timestamp_ms: leaf_input
                .get(2..10)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u64::from_be_bytes)
                .unwrap_or(0),
            entry_type: EntryType::Opaque,
            leaf_input,
            extra_data,
            certificate: None,
            issuer_fingerprints: Vec::new(),
        },
    }
}

fn decode_timestamped_entry(
    leaf_input: &[u8],
    extra_data: &[u8],
) -> Result<(u64, EntryType, Option<CertificateInput>)> {
    let mut cursor = Cursor::new(leaf_input);
    if cursor.u8()? != 0 || cursor.u8()? != 0 {
        return Err(Error::SourceProtocol(
            "unsupported MerkleTreeLeaf version or type".to_owned(),
        ));
    }
    let timestamp = cursor.u64()?;
    let entry_type = cursor.u16()?;
    let (kind, certificate_der) = match entry_type {
        0 => (EntryType::X509, cursor.vector_u24()?.to_vec()),
        1 => {
            cursor.take(32)?; // issuer_key_hash
            cursor.vector_u24()?; // TBSCertificate bytes in the signed entry
            let mut extra = Cursor::new(extra_data);
            (EntryType::Precertificate, extra.vector_u24()?.to_vec())
        }
        value => {
            return Err(Error::SourceProtocol(format!(
                "unsupported LogEntryType {value}"
            )));
        }
    };
    cursor.vector_u16()?; // CtExtensions
    if !cursor.remaining().is_empty() {
        return Err(Error::SourceProtocol(
            "trailing bytes after TimestampedEntry".to_owned(),
        ));
    }
    Ok((timestamp, kind, parse_certificate(&certificate_der).ok()))
}

fn parse_certificate(der: &[u8]) -> Result<CertificateInput> {
    let (remaining, certificate) = x509_parser::parse_x509_certificate(der)
        .map_err(|error| Error::SourceProtocol(format!("invalid X.509 certificate: {error}")))?;
    if !remaining.is_empty() {
        return Err(Error::SourceProtocol(
            "trailing bytes after X.509 certificate".to_owned(),
        ));
    }
    let validity = certificate.validity();
    let not_before_ms = validity
        .not_before
        .timestamp()
        .checked_mul(1_000)
        .ok_or_else(|| Error::SourceProtocol("notBefore millisecond overflow".to_owned()))?;
    let not_after_ms = validity
        .not_after
        .timestamp()
        .checked_mul(1_000)
        .ok_or_else(|| Error::SourceProtocol("notAfter millisecond overflow".to_owned()))?;
    let mut dns_names = Vec::new();
    if let Some(san) = certificate
        .subject_alternative_name()
        .map_err(|error| Error::SourceProtocol(format!("invalid SAN extension: {error}")))?
    {
        dns_names.extend(
            san.value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DNSName(value) => Some((*value).to_owned()),
                    _ => None,
                }),
        );
    }
    Ok(CertificateInput {
        der: der.to_vec(),
        not_before_ms,
        not_after_ms,
        dns_names,
    })
}

struct Cursor<'a> {
    remaining: &'a [u8],
}

impl<'a> Cursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    const fn remaining(&self) -> &'a [u8] {
        self.remaining
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        if self.remaining.len() < length {
            return Err(Error::SourceProtocol(format!(
                "TLS vector requires {length} bytes, only {} remain",
                self.remaining.len()
            )));
        }
        let (value, remaining) = self.remaining.split_at(length);
        self.remaining = remaining;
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
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::time::Duration;

    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair};
    use tempfile::TempDir;
    use tokio::sync::Semaphore;

    use super::*;
    use crate::merkle::{MerkleFrontier, hash_leaf};
    use crate::store::IndexConfig;

    fn p256_spki(public_key: &[u8]) -> Vec<u8> {
        let mut spki = hex::decode("3059301306072a8648ce3d020106082a8648ce3d030107034200").unwrap();
        spki.extend_from_slice(public_key);
        spki
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn start_at_head_stream_bootstraps_then_resumes_new_entries_after_reopen() {
        use crate::test_support::{HttpFixture, sign_head, signing_key};
        let (key, spki, log_id) = signing_key();
        let leaves: Vec<_> = (0..8)
            .map(|i| format!("test-leaf-{i}").into_bytes())
            .collect();
        let roots: Vec<_> = [4, 8]
            .into_iter()
            .map(|size| {
                let mut f = MerkleFrontier::new();
                for leaf in &leaves[..size] {
                    f.append_leaf_input(leaf).unwrap();
                }
                f.root().unwrap()
            })
            .collect();
        let b64 = base64::engine::general_purpose::STANDARD;
        let heads: Vec<_> = [4_u64, 8].into_iter().zip(&roots).map(|(size, root)| {
            let (timestamp, signature) = sign_head(&key, size, root);
            serde_json::to_vec(&serde_json::json!({"tree_size": size, "timestamp": timestamp,
                "sha256_root_hash": b64.encode(root), "tree_head_signature": b64.encode(signature)})).unwrap()
        }).collect();
        let phase = Arc::new(AtomicUsize::new(0));
        let serving = phase.clone();
        let fixture = HttpFixture::new(move |path| {
            let parsed = Url::parse(&format!("http://fixture{path}")).unwrap();
            let params: BTreeMap<_, _> = parsed.query_pairs().into_owned().collect();
            let body = match parsed.path() {
                "/ct/v1/get-sth" => return (200, heads[serving.load(Ordering::SeqCst)].clone()),
                "/ct/v1/get-entry-and-proof" => {
                    assert_eq!(params["leaf_index"], "3");
                    assert_eq!(params["tree_size"], "4");
                    serde_json::json!({"leaf_input": b64.encode(&leaves[3]), "extra_data": "",
                        "audit_path": [b64.encode(hash_leaf(&leaves[2])), b64.encode(crate::merkle::hash_children(&hash_leaf(&leaves[0]), &hash_leaf(&leaves[1])))]})
                }
                "/ct/v1/get-sth-consistency" => {
                    assert_eq!(params["first"], "4");
                    assert_eq!(params["second"], "8");
                    let mut f = MerkleFrontier::new();
                    for leaf in &leaves[4..] {
                        f.append_leaf_input(leaf).unwrap();
                    }
                    serde_json::json!({"consistency": [b64.encode(f.root().unwrap())]})
                }
                "/ct/v1/get-entries" => {
                    let start: usize = params["start"].parse().unwrap();
                    let end: usize = params["end"].parse().unwrap();
                    assert!(start >= 4 && end < 8, "historical leaf requested");
                    serde_json::json!({"entries": leaves[start..=end].iter().map(|leaf| serde_json::json!({"leaf_input": b64.encode(leaf), "extra_data": ""})).collect::<Vec<_>>()})
                }
                _ => panic!("unexpected request {path}"),
            };
            (200, serde_json::to_vec(&body).unwrap())
        });
        let client = Arc::new(
            Rfc6962Client::new(reqwest::Client::new(), log_id, spki, fixture.url.clone()).unwrap(),
        );
        let (directory, mut index) = database();
        let config = BackfillConfig {
            start_at_head: true,
            poll_interval: Duration::from_millis(10),
            ..backfill_config()
        };
        for target in [4, 8] {
            let (tx, rx) = watch::channel(false);
            let task = tokio::spawn(stream_rfc6962(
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
            assert_eq!(index.ingestion_start(log_id).unwrap(), 4);
            let progress = index.ingestion_progress(log_id).unwrap();
            assert_eq!(progress.durable_entries - progress.start_leaf, target - 4);
            drop(index);
            index = RocksIndex::open(directory.path(), IndexConfig::default()).unwrap();
            phase.store(1, Ordering::SeqCst);
        }
        let requests = fixture.requests.lock().unwrap();
        assert_eq!(
            requests
                .iter()
                .filter(|p| p.starts_with("/ct/v1/get-entry-and-proof"))
                .count(),
            1
        );
        assert!(requests.iter().any(|p| p.starts_with("/ct/v1/get-entries")));
    }

    #[test]
    fn verifies_rfc6962_ecdsa_sth_signature_and_rejects_mutation() {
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
        let root = hash_leaf(b"leaf");
        let timestamp = 1_700_000_000_000_u64;
        let tree_size = 1_u64;
        let mut message = vec![0, 1];
        message.extend_from_slice(&timestamp.to_be_bytes());
        message.extend_from_slice(&tree_size.to_be_bytes());
        message.extend_from_slice(&root);
        let signature = key.sign(&random, &message).unwrap();
        let mut digitally_signed = vec![TLS_HASH_SHA256, TLS_SIGNATURE_ECDSA];
        digitally_signed.extend_from_slice(&(signature.as_ref().len() as u16).to_be_bytes());
        digitally_signed.extend_from_slice(signature.as_ref());
        let response = serde_json::json!({
            "tree_size": tree_size,
            "timestamp": timestamp,
            "sha256_root_hash": base64::engine::general_purpose::STANDARD.encode(root),
            "tree_head_signature": base64::engine::general_purpose::STANDARD.encode(digitally_signed),
        });
        let encoded = serde_json::to_vec(&response).unwrap();
        let verified = verify_sth_json(log_id, &spki, &encoded).unwrap();
        assert_eq!(verified.tree_size, 1);
        assert_eq!(verified.root_hash, root);

        let mut mutated = response;
        mutated["tree_size"] = serde_json::json!(2);
        assert!(verify_sth_json(log_id, &spki, &serde_json::to_vec(&mutated).unwrap()).is_err());
    }

    #[test]
    fn decodes_timestamped_x509_shape_without_losing_invalid_der() {
        let timestamp = 123_456_u64;
        let mut leaf = vec![0, 0];
        leaf.extend_from_slice(&timestamp.to_be_bytes());
        leaf.extend_from_slice(&0_u16.to_be_bytes());
        leaf.extend_from_slice(&[0, 0, 3]);
        leaf.extend_from_slice(&[1, 2, 3]);
        leaf.extend_from_slice(&0_u16.to_be_bytes());
        let decoded = decode_entry(LogId::from_bytes([1; 32]), 7, leaf.clone(), Vec::new());
        assert_eq!(decoded.leaf_timestamp_ms, timestamp);
        assert_eq!(decoded.entry_type, EntryType::X509);
        assert!(decoded.certificate.is_none());
        assert_eq!(decoded.leaf_input, leaf);
    }

    #[test]
    fn malformed_leaf_remains_opaque_and_hashable() {
        let bytes = vec![0xff, 0xff, 1, 2, 3];
        let decoded = decode_entry(LogId::from_bytes([2; 32]), 0, bytes.clone(), vec![9]);
        assert_eq!(decoded.entry_type, EntryType::Opaque);
        assert_eq!(decoded.leaf_input, bytes);
        assert!(decoded.certificate.is_none());
    }

    struct MockRfcSource {
        log_id: LogId,
        leaves: Vec<Vec<u8>>,
        response_cap: usize,
        active: AtomicUsize,
        maximum_active: AtomicUsize,
        stall_first: bool,
        release_first: Semaphore,
        later_completed: Semaphore,
        maximum_requested_end: AtomicU64,
    }

    impl MockRfcSource {
        fn new(count: usize, response_cap: usize) -> Self {
            Self {
                log_id: LogId::from_bytes([0x69; 32]),
                leaves: (0..count)
                    .map(|index| format!("leaf-{index}").into_bytes())
                    .collect(),
                response_cap,
                active: AtomicUsize::new(0),
                maximum_active: AtomicUsize::new(0),
                stall_first: false,
                release_first: Semaphore::new(0),
                later_completed: Semaphore::new(0),
                maximum_requested_end: AtomicU64::new(0),
            }
        }

        fn new_stalled(count: usize, response_cap: usize) -> Self {
            Self {
                stall_first: true,
                ..Self::new(count, response_cap)
            }
        }

        fn head(&self) -> VerifiedTreeHead {
            let mut frontier = MerkleFrontier::new();
            for leaf in &self.leaves {
                frontier.append_leaf_input(leaf).unwrap();
            }
            VerifiedTreeHead {
                log_id: self.log_id,
                tree_size: self.leaves.len() as u64,
                root_hash: frontier.root().unwrap(),
                signed_payload: b"mock-signed-sth".to_vec(),
            }
        }

        fn entry(&self, index: u64) -> CtEntry {
            decode_entry(
                self.log_id,
                index,
                self.leaves[index as usize].clone(),
                Vec::new(),
            )
        }
    }

    #[async_trait::async_trait]
    impl StagedEntrySource for MockRfcSource {
        fn log_id(&self) -> LogId {
            self.log_id
        }

        async fn entries(
            &self,
            _head: &VerifiedTreeHead,
            start: u64,
            end: u64,
        ) -> Result<Vec<CtEntry>> {
            self.maximum_requested_end.fetch_max(end, Ordering::SeqCst);
            if self.stall_first && start == 0 {
                self.release_first
                    .acquire()
                    .await
                    .map_err(|_| Error::SourceProtocol("test semaphore closed".to_owned()))?
                    .forget();
            }
            let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.maximum_active.fetch_max(active, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(
                (self.leaves.len() as u64 - start).min(20),
            ))
            .await;
            self.active.fetch_sub(1, Ordering::SeqCst);
            if self.stall_first && start != 0 {
                self.later_completed.add_permits(1);
            }
            let end = end.min(start + self.response_cap as u64);
            Ok((start..end).map(|index| self.entry(index)).collect())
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

    fn backfill_config() -> BackfillConfig {
        BackfillConfig {
            start_at_head: false,
            range_entries: 5,
            commit_batch_entries: 5,
            commit_batch_bytes: 16 * 1024 * 1024,
            max_in_flight_ranges: 4,
            global_fetch_concurrency: crate::stream::GlobalFetchConcurrency::new(2),
            max_attempts: 2,
            request_timeout: Duration::from_secs(1),
            retry_base_delay: Duration::from_millis(1),
            poll_interval: Duration::from_secs(1),
            promotion: PromotionMode::AtomicBatches,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stages_parallel_short_ranges_then_promotes_only_matching_root() {
        let (_directory, index) = database();
        let source = Arc::new(MockRfcSource::new(31, 2));
        let outcome = backfill_staged_source(
            Arc::clone(&source),
            index.clone(),
            source.head(),
            &backfill_config(),
        )
        .await
        .unwrap();
        assert_eq!(outcome.next_leaf, 31);
        assert_eq!(outcome.entries_committed, 31);
        assert!(outcome.ranges_fetched > 7);
        assert_eq!(source.maximum_active.load(Ordering::SeqCst), 2);
        assert_eq!(index.log_cursor(source.log_id).unwrap(), 31);
        assert_eq!(
            index.verified_head(source.log_id).unwrap(),
            Some(source.head())
        );
        assert_eq!(
            index
                .merkle_frontier(source.log_id)
                .unwrap()
                .unwrap()
                .size(),
            31
        );
        assert!(index.staging_state(source.log_id).unwrap().is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn unchanged_heads_do_not_write_or_create_staging() {
        let (_directory, index) = database();
        let source = Arc::new(MockRfcSource::new(17, 2));
        let mut config = backfill_config();
        config.commit_batch_entries = 16;
        backfill_staged_source(source.clone(), index.clone(), source.head(), &config)
            .await
            .unwrap();
        let sequence = index.storage_metrics().unwrap().sequence_number;
        for _ in 0..10 {
            let mut head = source.head();
            head.signed_payload = b"new signature, unchanged size and root".to_vec();
            let outcome = backfill_staged_source(source.clone(), index.clone(), head, &config)
                .await
                .unwrap();
            assert_eq!(outcome.entries_committed, 0);
            assert_eq!(outcome.ranges_fetched, 0);
            assert!(index.staging_state(source.log_id).unwrap().is_none());
        }
        assert_eq!(index.storage_metrics().unwrap().sequence_number, sequence);
        let mut conflicting = source.head();
        conflicting.root_hash[0] ^= 1;
        assert!(matches!(
            backfill_staged_source(source, index, conflicting, &config).await,
            Err(Error::TreeHeadConflict { .. })
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stalled_rfc_staging_frontier_bounds_scheduled_leaf_window() {
        let (_directory, index) = database();
        let source = Arc::new(MockRfcSource::new_stalled(100, 5));
        let mut config = backfill_config();
        config.global_fetch_concurrency = crate::stream::GlobalFetchConcurrency::new(4);
        let task_source = Arc::clone(&source);
        let head = source.head();
        let task =
            tokio::spawn(
                async move { backfill_staged_source(task_source, index, head, &config).await },
            );

        let completed = tokio::time::timeout(
            Duration::from_secs(1),
            source.later_completed.acquire_many(3),
        )
        .await
        .expect("the three non-frontier RFC ranges should complete")
        .expect("test semaphore remains open");
        completed.forget();
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(source.maximum_requested_end.load(Ordering::SeqCst), 20);

        source.release_first.add_permits(1);
        assert_eq!(task.await.unwrap().unwrap().next_leaf, 100);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn shutdown_cancels_stalled_staged_backfill_and_preserves_progress() {
        let (_directory, index) = database();
        let source = Arc::new(MockRfcSource::new_stalled(100, 5));
        let mut config = backfill_config();
        config.global_fetch_concurrency = crate::stream::GlobalFetchConcurrency::new(4);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task_source = Arc::clone(&source);
        let task_index = index.clone();
        let head = source.head();
        let task = tokio::spawn(async move {
            backfill_staged_source_with_shutdown(
                task_source,
                task_index,
                head,
                &config,
                Some(shutdown_rx),
            )
            .await
        });

        tokio::time::timeout(Duration::from_secs(1), source.later_completed.acquire())
            .await
            .expect("a non-frontier range should complete")
            .expect("test semaphore remains open")
            .forget();
        shutdown_tx.send(true).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("shutdown should not wait for the stalled request")
            .unwrap();
        assert!(matches!(result, Err(Error::Shutdown)));

        let progress = index.ingestion_progress(source.log_id).unwrap();
        assert!(progress.has_staging);
        assert_eq!(progress.target_entries, 100);
        assert!(progress.staged_entries <= progress.target_entries);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn staged_backfill_integrates_external_sst_promotion() {
        let (_directory, index) = database();
        let work = tempfile::tempdir().unwrap();
        let source = Arc::new(MockRfcSource::new(37, 3));
        let mut config = backfill_config();
        config.promotion = PromotionMode::ExternalSst(crate::stream::ExternalSstConfig {
            work_directory: work.path().to_path_buf(),
            sort_memory_bytes: 256,
            target_sst_bytes: 512,
        });
        let outcome =
            backfill_staged_source(Arc::clone(&source), index.clone(), source.head(), &config)
                .await
                .unwrap();
        assert_eq!(outcome.entries_committed, 37);
        assert_eq!(index.log_cursor(source.log_id).unwrap(), 37);
        assert_eq!(
            index.verified_head(source.log_id).unwrap(),
            Some(source.head())
        );
        assert!(index.staging_state(source.log_id).unwrap().is_none());
        let ct_entries = index
            .storage_metrics()
            .unwrap()
            .column_families
            .into_iter()
            .find(|metrics| metrics.name == "ct_entry")
            .unwrap();
        assert_eq!(ct_entries.estimated_keys, 37);
    }

    #[tokio::test]
    async fn root_mismatch_aborts_staging_without_advancing_search_cursor() {
        let (_directory, index) = database();
        let source = Arc::new(MockRfcSource::new(8, 8));
        let mut wrong_head = source.head();
        wrong_head.root_hash = [0xff; 32];
        assert!(
            backfill_staged_source(
                Arc::clone(&source),
                index.clone(),
                wrong_head,
                &backfill_config(),
            )
            .await
            .is_err()
        );
        assert_eq!(index.log_cursor(source.log_id).unwrap(), 0);
        assert!(index.verified_head(source.log_id).unwrap().is_none());
        assert!(index.staging_state(source.log_id).unwrap().is_none());
    }

    #[tokio::test]
    async fn resumes_partially_staged_generation_after_reopen() {
        let (directory, index) = database();
        let source = Arc::new(MockRfcSource::new(12, 3));
        let head = source.head();
        index.prepare_staging(&head).unwrap();
        let prefix: Vec<_> = (0..4).map(|index| source.entry(index)).collect();
        index.stage_log_batch(source.log_id, 0, &prefix).unwrap();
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
        let outcome = backfill_staged_source(
            Arc::clone(&source),
            reopened.clone(),
            head,
            &backfill_config(),
        )
        .await
        .unwrap();
        assert_eq!(outcome.next_leaf, 12);
        assert_eq!(reopened.log_cursor(source.log_id).unwrap(), 12);
        assert!(reopened.staging_state(source.log_id).unwrap().is_none());
    }
}
