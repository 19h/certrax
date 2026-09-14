//! Bounded parallel backfill and continuous tailing.
//!
//! Fetch completion is deliberately decoupled from commit order. At most
//! `max_in_flight_ranges * range_entries` leaves can wait behind one slow range,
//! while durable commits remain strictly increasing within each log.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::error::{Error, Result};
use crate::model::{CtEntry, LogId, VerifiedTreeHead};
use crate::store::RocksIndex;

#[async_trait]
pub trait CtLogSource: Send + Sync + 'static {
    fn log_id(&self) -> LogId;

    /// Return a signature- and consistency-verified head. The implementation
    /// must reject a split view or invalid proof rather than returning it.
    async fn verified_tree_head(
        &self,
        previous: Option<&VerifiedTreeHead>,
    ) -> Result<VerifiedTreeHead>;

    /// Return a non-empty contiguous prefix of `[start, end)`, authenticated to
    /// `head`. Short responses are legal (RFC 6962 servers commonly impose
    /// their own batch cap); the engine reschedules the omitted suffix.
    async fn fetch_verified_entries(
        &self,
        head: &VerifiedTreeHead,
        start: u64,
        end: u64,
    ) -> Result<Vec<CtEntry>>;
}

#[derive(Clone, Debug)]
pub struct BackfillConfig {
    /// Only continuous streams use this: initialize untracked logs at the signed head.
    /// Existing durable or staged progress is always resumed.
    pub start_at_head: bool,
    pub range_entries: u64,
    /// Maximum entries per staging/promotion batch, independent of HTTP ranges.
    pub commit_batch_entries: usize,
    /// Coalescing stops at this approximate payload budget. A single fetched
    /// range is never split, so it can exceed this budget.
    pub commit_batch_bytes: usize,
    pub max_in_flight_ranges: usize,
    /// Shared across clones of this configuration, bounding the aggregate
    /// number of range fetches across every concurrently streamed log.
    pub global_fetch_concurrency: GlobalFetchConcurrency,
    pub max_attempts: usize,
    pub request_timeout: Duration,
    pub retry_base_delay: Duration,
    pub poll_interval: Duration,
    pub promotion: PromotionMode,
}

/// Cloneable process-local range-fetch gate. It enforces the aggregate bound
/// and retains adaptive per-log limits/cooldowns across configuration clones.
/// Per-log schedulers still use `max_in_flight_ranges` as their hard ceiling.
#[derive(Clone, Debug)]
pub struct GlobalFetchConcurrency {
    maximum: usize,
    semaphore: Arc<Semaphore>,
    sources: Arc<Mutex<HashMap<LogId, Arc<SourceFetchConcurrency>>>>,
    rate_limits: Arc<AtomicU64>,
    timeouts: Arc<AtomicU64>,
}

#[derive(Debug)]
struct SourceFetchConcurrency {
    state: Mutex<SourceFetchState>,
    changed: Notify,
}

#[derive(Debug)]
struct SourceFetchState {
    active: usize,
    ceiling: usize,
    limit: usize,
    successes_since_increase: usize,
    cooldown_until: Option<Instant>,
}

struct SourceFetchPermit {
    source: Arc<SourceFetchConcurrency>,
}

pub(crate) struct FetchPermit {
    _global: OwnedSemaphorePermit,
    _source: SourceFetchPermit,
}

impl GlobalFetchConcurrency {
    pub fn new(maximum: usize) -> Self {
        Self {
            maximum,
            semaphore: Arc::new(Semaphore::new(maximum)),
            sources: Arc::new(Mutex::new(HashMap::new())),
            rate_limits: Arc::new(AtomicU64::new(0)),
            timeouts: Arc::new(AtomicU64::new(0)),
        }
    }

    pub const fn maximum(&self) -> usize {
        self.maximum
    }

    /// Current range permits in use, cumulative rate limits and timeouts.
    pub fn metrics(&self) -> (usize, u64, u64) {
        (
            self.maximum
                .saturating_sub(self.semaphore.available_permits()),
            self.rate_limits.load(Ordering::Relaxed),
            self.timeouts.load(Ordering::Relaxed),
        )
    }

    pub(crate) async fn acquire(
        &self,
        log_id: LogId,
        per_source_maximum: usize,
    ) -> Result<FetchPermit> {
        let source = self.source(log_id, per_source_maximum);
        loop {
            source.wait_until_ready(per_source_maximum).await;
            let global = Arc::clone(&self.semaphore)
                .acquire_owned()
                .await
                .map_err(|_| {
                    Error::SourceProtocol("global fetch semaphore was closed".to_owned())
                })?;
            if let Some(source_permit) = source.try_acquire(per_source_maximum) {
                return Ok(FetchPermit {
                    _global: global,
                    _source: source_permit,
                });
            }
            // The source may have entered cooldown or reached a lower adaptive
            // limit while this task waited for global capacity. Do not retain
            // scarce global capacity while waiting for that source.
            drop(global);
        }
    }

    pub(crate) fn record_success(&self, log_id: LogId) {
        if let Some(source) = self.existing_source(log_id) {
            source.record_success();
        }
    }

    pub(crate) fn retry_delay_after(
        &self,
        log_id: LogId,
        error: &Error,
        exponential_delay: Duration,
    ) -> Duration {
        if error.is_rate_limited() {
            self.rate_limits.fetch_add(1, Ordering::Relaxed);
        }
        if matches!(error, Error::SourceTimeout { .. }) {
            self.timeouts.fetch_add(1, Ordering::Relaxed);
        }
        let retry_delay = error.retry_after().map_or_else(
            || {
                if error.is_rate_limited() {
                    exponential_delay.max(Duration::from_secs(1))
                } else {
                    exponential_delay
                }
            },
            |retry_after| retry_after.max(exponential_delay),
        );
        if let Some(source) = self.existing_source(log_id) {
            if error.is_rate_limited() {
                source.reduce_limit(retry_delay, true);
            } else if matches!(error, Error::SourceTimeout { .. }) {
                source.reduce_limit(retry_delay, false);
            }
        }
        retry_delay
    }

    fn source(&self, log_id: LogId, ceiling: usize) -> Arc<SourceFetchConcurrency> {
        let mut sources = self
            .sources
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        Arc::clone(
            sources
                .entry(log_id)
                .or_insert_with(|| Arc::new(SourceFetchConcurrency::new(ceiling))),
        )
    }

    fn existing_source(&self, log_id: LogId) -> Option<Arc<SourceFetchConcurrency>> {
        self.sources
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&log_id)
            .cloned()
    }
}

impl SourceFetchConcurrency {
    fn new(ceiling: usize) -> Self {
        Self {
            state: Mutex::new(SourceFetchState {
                active: 0,
                ceiling,
                limit: ceiling,
                successes_since_increase: 0,
                cooldown_until: None,
            }),
            changed: Notify::new(),
        }
    }

    async fn wait_until_ready(&self, ceiling: usize) {
        loop {
            let changed = self.changed.notified();
            let cooldown_until = {
                let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
                Self::refresh(&mut state, ceiling);
                if state.cooldown_until.is_none() && state.active < state.limit {
                    return;
                }
                state.cooldown_until
            };
            if let Some(until) = cooldown_until {
                tokio::select! {
                    () = tokio::time::sleep_until(until) => {}
                    () = changed => {}
                }
            } else {
                changed.await;
            }
        }
    }

    fn try_acquire(self: &Arc<Self>, ceiling: usize) -> Option<SourceFetchPermit> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        Self::refresh(&mut state, ceiling);
        if state.cooldown_until.is_some() || state.active >= state.limit {
            return None;
        }
        state.active += 1;
        Some(SourceFetchPermit {
            source: Arc::clone(self),
        })
    }

    fn refresh(state: &mut SourceFetchState, ceiling: usize) {
        state.ceiling = ceiling;
        state.limit = state.limit.min(ceiling).max(1);
        if state
            .cooldown_until
            .is_some_and(|until| until <= Instant::now())
        {
            state.cooldown_until = None;
        }
    }

    fn record_success(&self) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.limit >= state.ceiling || state.cooldown_until.is_some() {
            return;
        }
        state.successes_since_increase = state.successes_since_increase.saturating_add(1);
        let threshold = state.limit.saturating_mul(16).max(16);
        if state.successes_since_increase >= threshold {
            state.limit += 1;
            state.successes_since_increase = 0;
            drop(state);
            self.changed.notify_waiters();
        }
    }

    fn reduce_limit(&self, cooldown: Duration, multiplicative: bool) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.limit = if multiplicative {
            (state.limit / 2).max(1)
        } else {
            state.limit.saturating_sub(1).max(1)
        };
        state.successes_since_increase = 0;
        if let Some(until) = Instant::now().checked_add(cooldown) {
            state.cooldown_until = Some(state.cooldown_until.map_or(until, |old| old.max(until)));
        }
        drop(state);
        self.changed.notify_waiters();
    }
}

impl Drop for SourceFetchPermit {
    fn drop(&mut self) {
        let mut state = self
            .source
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.active = state.active.saturating_sub(1);
        drop(state);
        self.source.changed.notify_waiters();
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PromotionMode {
    /// Promote root-verified entries through ordinary atomic write batches.
    AtomicBatches,
    /// Externally sort a complete root-verified generation, generate
    /// non-overlapping SST files, and ingest them under a visibility marker.
    ExternalSst(ExternalSstConfig),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExternalSstConfig {
    pub work_directory: PathBuf,
    pub sort_memory_bytes: usize,
    pub target_sst_bytes: u64,
}

impl Default for BackfillConfig {
    fn default() -> Self {
        Self {
            start_at_head: false,
            range_entries: 1_024,
            commit_batch_entries: 16_384,
            commit_batch_bytes: 16 * 1024 * 1024,
            max_in_flight_ranges: 16,
            global_fetch_concurrency: GlobalFetchConcurrency::new(128),
            max_attempts: 5,
            request_timeout: Duration::from_secs(30),
            retry_base_delay: Duration::from_secs(1),
            poll_interval: Duration::from_secs(2),
            promotion: PromotionMode::AtomicBatches,
        }
    }
}

impl BackfillConfig {
    pub(crate) fn validate(&self) -> Result<()> {
        if self.commit_batch_entries == 0 || self.commit_batch_bytes == 0 {
            return Err(Error::SourceProtocol(
                "commit batch limits must be greater than zero".to_owned(),
            ));
        }
        if self.range_entries == 0 {
            return Err(Error::SourceProtocol(
                "range_entries must be greater than zero".to_owned(),
            ));
        }
        if self.max_in_flight_ranges == 0 {
            return Err(Error::SourceProtocol(
                "max_in_flight_ranges must be greater than zero".to_owned(),
            ));
        }
        if self.global_fetch_concurrency.maximum() == 0 {
            return Err(Error::SourceProtocol(
                "global fetch concurrency must be greater than zero".to_owned(),
            ));
        }
        if self.max_attempts == 0 {
            return Err(Error::SourceProtocol(
                "max_attempts must be greater than zero".to_owned(),
            ));
        }
        if let PromotionMode::ExternalSst(external) = &self.promotion {
            if external.sort_memory_bytes == 0 || external.target_sst_bytes == 0 {
                return Err(Error::SourceProtocol(
                    "external SST memory and file-size limits must be greater than zero".to_owned(),
                ));
            }
            if external.work_directory.as_os_str().is_empty() {
                return Err(Error::SourceProtocol(
                    "external SST work directory must not be empty".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// The signed head stays fixed throughout bootstrap retries. Cancellation by
/// the caller leaves either no anchor or one complete, durable anchor.
pub(crate) async fn bootstrap_stream<F, Fut>(
    index: &RocksIndex,
    head: &VerifiedTreeHead,
    config: &BackfillConfig,
    mut fetch: F,
) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<crate::merkle::MerkleFrontier>>,
{
    if !index.needs_stream_bootstrap(head.log_id)? {
        return Ok(());
    }
    for attempt in 0..config.max_attempts {
        let permit = config
            .global_fetch_concurrency
            .acquire(head.log_id, config.max_in_flight_ranges)
            .await?;
        let result = tokio::time::timeout(config.request_timeout, fetch())
            .await
            .unwrap_or_else(|_| {
                Err(Error::SourceTimeout {
                    milliseconds: config.request_timeout.as_millis().min(u64::MAX as u128) as u64,
                })
            });
        drop(permit);
        match result {
            Ok(frontier) => {
                let index = index.clone();
                let anchor = head.clone();
                let initialized = tokio::task::spawn_blocking(move || {
                    index.initialize_stream_at_head(&anchor, &frontier)
                })
                .await
                .map_err(|error| Error::WorkerJoin(error.to_string()))??;
                config.global_fetch_concurrency.record_success(head.log_id);
                if initialized {
                    eprintln!(
                        "stream starts at head: log={} first_leaf={} (historical entries skipped)",
                        head.log_id, head.tree_size
                    );
                }
                return Ok(());
            }
            Err(error) if attempt + 1 < config.max_attempts => {
                let delay = config
                    .retry_base_delay
                    .saturating_mul(1_u32 << attempt.min(20));
                let delay =
                    config
                        .global_fetch_concurrency
                        .retry_delay_after(head.log_id, &error, delay);
                tokio::time::sleep(delay).await;
            }
            Err(error) => {
                return Err(Error::SourceExhausted {
                    attempts: config.max_attempts,
                    message: error.to_string(),
                });
            }
        }
    }
    Err(Error::SourceProtocol(
        "bootstrap requires at least one attempt".to_owned(),
    ))
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BackfillOutcome {
    pub first_leaf: u64,
    pub next_leaf: u64,
    pub entries_committed: u64,
    pub ranges_fetched: u64,
}

/// Exclusive upper leaf index that may be scheduled while `frontier` is the
/// next durable commit. Saturating arithmetic preserves the bound at `u64`
/// extremes without wrapping into an earlier range.
pub(crate) fn backfill_window_end(
    frontier: u64,
    target: u64,
    range_entries: u64,
    max_in_flight_ranges: usize,
) -> u64 {
    let parallelism = u64::try_from(max_in_flight_ranges).unwrap_or(u64::MAX);
    frontier
        .saturating_add(range_entries.saturating_mul(parallelism))
        .min(target)
}

#[derive(Debug)]
struct FetchedRange {
    requested_start: u64,
    requested_end: u64,
    entries: Vec<CtEntry>,
}

/// Backfill one verified tree head with bounded download parallelism and ordered
/// durable commits. Network work is `O(n)` plus retries; pending memory is
/// `O(c * b)`, where `c=max_in_flight_ranges` and `b=range_entries`.
pub async fn backfill_head(
    source: Arc<dyn CtLogSource>,
    index: RocksIndex,
    head: VerifiedTreeHead,
    config: &BackfillConfig,
) -> Result<BackfillOutcome> {
    backfill_head_with_shutdown(source, index, head, config, None).await
}

pub(crate) async fn backfill_head_with_shutdown(
    source: Arc<dyn CtLogSource>,
    index: RocksIndex,
    head: VerifiedTreeHead,
    config: &BackfillConfig,
    mut shutdown: Option<watch::Receiver<bool>>,
) -> Result<BackfillOutcome> {
    config.validate()?;
    if shutdown_requested(shutdown.as_ref()) {
        return Err(Error::Shutdown);
    }
    if source.log_id() != head.log_id {
        return Err(Error::MixedLogHead {
            expected: source.log_id(),
            actual: head.log_id,
        });
    }

    let first_leaf = index.log_cursor(head.log_id)?;
    if first_leaf > head.tree_size {
        return Err(Error::TreeHeadRegression {
            log_id: head.log_id,
            durable_size: first_leaf,
            proposed_size: head.tree_size,
        });
    }
    if first_leaf == head.tree_size {
        let index_for_write = index.clone();
        let head_for_write = head.clone();
        tokio::task::spawn_blocking(move || {
            index_for_write.commit_log_batch_with_head(
                head_for_write.log_id,
                first_leaf,
                &[],
                Some(&head_for_write),
            )
        })
        .await
        .map_err(|error| Error::WorkerJoin(error.to_string()))??;
        return Ok(BackfillOutcome {
            first_leaf,
            next_leaf: first_leaf,
            ..BackfillOutcome::default()
        });
    }

    let head = Arc::new(head);
    let mut next_unscheduled = first_leaf;
    let mut retry_queue = VecDeque::new();
    let mut pending = BTreeMap::<u64, Vec<CtEntry>>::new();
    let mut workers = JoinSet::new();
    let mut next_commit = first_leaf;
    let mut ranges_fetched = 0_u64;

    loop {
        while let Some(entries) = pending.remove(&next_commit) {
            if shutdown_requested(shutdown.as_ref()) {
                return Err(Error::Shutdown);
            }
            let count = entries.len() as u64;
            let end = next_commit
                .checked_add(count)
                .ok_or_else(|| Error::SourceProtocol("leaf index overflow".to_owned()))?;
            let final_head = (end == head.tree_size).then_some(Arc::clone(&head));
            let index_for_write = index.clone();
            let log_id = head.log_id;
            let expected = next_commit;
            tokio::task::spawn_blocking(move || {
                index_for_write.commit_log_batch_with_head(
                    log_id,
                    expected,
                    &entries,
                    final_head.as_deref(),
                )
            })
            .await
            .map_err(|error| Error::WorkerJoin(error.to_string()))??;
            next_commit = end;
        }

        if next_commit == head.tree_size {
            // Dropping JoinSet aborts only redundant later work. Under normal
            // operation no such work remains because ranges are disjoint.
            return Ok(BackfillOutcome {
                first_leaf,
                next_leaf: next_commit,
                entries_committed: next_commit - first_leaf,
                ranges_fetched,
            });
        }

        let window_end = backfill_window_end(
            next_commit,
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
            let request_config = config.clone();
            workers.spawn(async move {
                fetch_with_retry(source, head, start, end, &request_config).await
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
                "scheduler stalled at leaf {next_commit} with no active range"
            ))
        })?;
        let fetched = joined.map_err(|error| Error::WorkerJoin(error.to_string()))??;
        ranges_fetched += 1;
        let returned = fetched.entries.len() as u64;
        let returned_end = fetched
            .requested_start
            .checked_add(returned)
            .ok_or_else(|| Error::SourceProtocol("leaf index overflow".to_owned()))?;
        if returned_end < fetched.requested_end {
            retry_queue.push_front((returned_end, fetched.requested_end));
        }
        if pending
            .insert(fetched.requested_start, fetched.entries)
            .is_some()
        {
            return Err(Error::SourceProtocol(format!(
                "duplicate completed range at leaf {}",
                fetched.requested_start
            )));
        }
    }
}

pub(crate) fn shutdown_requested(shutdown: Option<&watch::Receiver<bool>>) -> bool {
    shutdown.is_some_and(|receiver| *receiver.borrow())
}

pub(crate) async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown.borrow() {
            return;
        }
        if shutdown.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

async fn fetch_with_retry(
    source: Arc<dyn CtLogSource>,
    head: Arc<VerifiedTreeHead>,
    start: u64,
    end: u64,
    config: &BackfillConfig,
) -> Result<FetchedRange> {
    let mut last_error = None;
    for attempt in 0..config.max_attempts {
        let permit = config
            .global_fetch_concurrency
            .acquire(source.log_id(), config.max_in_flight_ranges)
            .await?;
        let request = source.fetch_verified_entries(&head, start, end);
        let response = match tokio::time::timeout(config.request_timeout, request).await {
            Ok(result) => result,
            Err(_) => Err(Error::SourceTimeout {
                milliseconds: config.request_timeout.as_millis().min(u64::MAX as u128) as u64,
            }),
        };
        match response.and_then(|entries| validate_response(source.log_id(), start, end, entries)) {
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
                        .unwrap_or(Duration::MAX);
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
        message: last_error.unwrap_or_else(|| "unknown source error".to_owned()),
    })
}

fn validate_response(
    log_id: LogId,
    start: u64,
    end: u64,
    entries: Vec<CtEntry>,
) -> Result<Vec<CtEntry>> {
    if entries.is_empty() {
        return Err(Error::SourceProtocol(format!(
            "empty response for non-empty range [{start}, {end})"
        )));
    }
    if entries.len() as u64 > end - start {
        return Err(Error::SourceProtocol(format!(
            "range [{start}, {end}) returned {} entries",
            entries.len()
        )));
    }
    for (offset, entry) in entries.iter().enumerate() {
        if entry.log_id != log_id {
            return Err(Error::MixedLogBatch {
                expected: log_id,
                actual: entry.log_id,
            });
        }
        let expected = start + offset as u64;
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

/// Continuously polls one source. Shutdown aborts outstanding range futures;
/// already-started RocksDB writes remain atomic and resumable.
pub async fn stream_log(
    source: Arc<dyn CtLogSource>,
    index: RocksIndex,
    config: BackfillConfig,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    config.validate()?;
    loop {
        if *shutdown.borrow() {
            return Ok(());
        }
        let previous = index.verified_head(source.log_id())?;
        let head = tokio::select! {
            () = wait_for_shutdown(&mut shutdown) => return Ok(()),
            result = source.verified_tree_head(previous.as_ref()) => result?,
        };
        match backfill_head_with_shutdown(
            Arc::clone(&source),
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

#[derive(Debug)]
pub struct StreamExit {
    pub log_id: LogId,
    pub result: Result<()>,
}

/// Runs one independently bounded tailer per log. A failed log is quarantined
/// as a `StreamExit`; it does not cancel healthy logs.
pub async fn stream_all(
    sources: Vec<Arc<dyn CtLogSource>>,
    index: RocksIndex,
    config: BackfillConfig,
    shutdown: watch::Receiver<bool>,
) -> Vec<StreamExit> {
    let mut workers = JoinSet::new();
    for source in sources {
        let log_id = source.log_id();
        let index = index.clone();
        let config = config.clone();
        let shutdown = shutdown.clone();
        workers.spawn(async move {
            StreamExit {
                log_id,
                result: stream_log(source, index, config, shutdown).await,
            }
        });
    }

    let mut exits = Vec::with_capacity(workers.len());
    while let Some(joined) = workers.join_next().await {
        match joined {
            Ok(exit) => exits.push(exit),
            Err(error) => exits.push(StreamExit {
                log_id: LogId::from_bytes([0; 32]),
                result: Err(Error::WorkerJoin(error.to_string())),
            }),
        }
    }
    exits
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use tempfile::TempDir;

    use super::*;
    use crate::model::EntryType;
    use crate::store::IndexConfig;

    #[derive(Default)]
    struct SharedActivity {
        active: AtomicUsize,
        maximum_active: AtomicUsize,
    }

    struct ReorderingSource {
        log_id: LogId,
        size: u64,
        response_cap: usize,
        activity: Arc<SharedActivity>,
    }

    struct StalledFrontierSource {
        log_id: LogId,
        size: u64,
        release_first: Semaphore,
        later_completed: Semaphore,
        maximum_requested_end: AtomicU64,
    }

    impl StalledFrontierSource {
        fn new(size: u64) -> Self {
            Self {
                log_id: LogId::from_bytes([0x44; 32]),
                size,
                release_first: Semaphore::new(0),
                later_completed: Semaphore::new(0),
                maximum_requested_end: AtomicU64::new(0),
            }
        }

        fn head(&self) -> VerifiedTreeHead {
            VerifiedTreeHead {
                log_id: self.log_id,
                tree_size: self.size,
                root_hash: [0x55; 32],
                signed_payload: b"mock-verified-head".to_vec(),
            }
        }
    }

    #[async_trait]
    impl CtLogSource for StalledFrontierSource {
        fn log_id(&self) -> LogId {
            self.log_id
        }

        async fn verified_tree_head(
            &self,
            _previous: Option<&VerifiedTreeHead>,
        ) -> Result<VerifiedTreeHead> {
            Ok(self.head())
        }

        async fn fetch_verified_entries(
            &self,
            _head: &VerifiedTreeHead,
            start: u64,
            end: u64,
        ) -> Result<Vec<CtEntry>> {
            self.maximum_requested_end.fetch_max(end, Ordering::SeqCst);
            if start == 0 {
                self.release_first
                    .acquire()
                    .await
                    .map_err(|_| Error::SourceProtocol("test semaphore closed".to_owned()))?
                    .forget();
            } else {
                self.later_completed.add_permits(1);
            }
            Ok((start..end)
                .map(|leaf_index| CtEntry {
                    log_id: self.log_id,
                    leaf_index,
                    leaf_timestamp_ms: leaf_index,
                    entry_type: EntryType::Opaque,
                    leaf_input: leaf_index.to_be_bytes().to_vec(),
                    extra_data: Vec::new(),
                    certificate: None,
                    issuer_fingerprints: Vec::new(),
                })
                .collect())
        }
    }

    impl ReorderingSource {
        fn new(size: u64, response_cap: usize) -> Self {
            Self::with_activity(9, size, response_cap, Arc::new(SharedActivity::default()))
        }

        fn with_activity(
            log_byte: u8,
            size: u64,
            response_cap: usize,
            activity: Arc<SharedActivity>,
        ) -> Self {
            Self {
                log_id: LogId::from_bytes([log_byte; 32]),
                size,
                response_cap,
                activity,
            }
        }

        fn head(&self) -> VerifiedTreeHead {
            VerifiedTreeHead {
                log_id: self.log_id,
                tree_size: self.size,
                root_hash: [7; 32],
                signed_payload: b"mock-verified-head".to_vec(),
            }
        }
    }

    #[async_trait]
    impl CtLogSource for ReorderingSource {
        fn log_id(&self) -> LogId {
            self.log_id
        }

        async fn verified_tree_head(
            &self,
            _previous: Option<&VerifiedTreeHead>,
        ) -> Result<VerifiedTreeHead> {
            Ok(self.head())
        }

        async fn fetch_verified_entries(
            &self,
            _head: &VerifiedTreeHead,
            start: u64,
            end: u64,
        ) -> Result<Vec<CtEntry>> {
            let active = self.activity.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.activity
                .maximum_active
                .fetch_max(active, Ordering::SeqCst);
            // Earlier ranges finish later, proving completion reordering.
            tokio::time::sleep(Duration::from_millis((self.size - start).min(20))).await;
            self.activity.active.fetch_sub(1, Ordering::SeqCst);
            let returned_end = end.min(start + self.response_cap as u64);
            Ok((start..returned_end)
                .map(|leaf_index| CtEntry {
                    log_id: self.log_id,
                    leaf_index,
                    leaf_timestamp_ms: leaf_index,
                    entry_type: EntryType::Opaque,
                    leaf_input: vec![leaf_index as u8],
                    extra_data: Vec::new(),
                    certificate: None,
                    issuer_fingerprints: Vec::new(),
                })
                .collect())
        }
    }

    fn database() -> (TempDir, RocksIndex) {
        let directory = tempfile::tempdir().unwrap();
        let index = RocksIndex::open(
            directory.path(),
            IndexConfig {
                durable_writes: false,
                block_cache_bytes: 8 * 1024 * 1024,
                write_buffer_bytes: 16 * 1024 * 1024,
                background_threads: 2,
                ..IndexConfig::default()
            },
        )
        .unwrap();
        (directory, index)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn parallel_short_responses_reorder_into_contiguous_commits() {
        let (_directory, index) = database();
        let source = Arc::new(ReorderingSource::new(25, 2));
        let config = BackfillConfig {
            start_at_head: false,
            range_entries: 5,
            commit_batch_entries: 5,
            commit_batch_bytes: 16 * 1024 * 1024,
            max_in_flight_ranges: 4,
            global_fetch_concurrency: GlobalFetchConcurrency::new(3),
            max_attempts: 2,
            request_timeout: Duration::from_secs(1),
            retry_base_delay: Duration::from_millis(1),
            poll_interval: Duration::from_secs(1),
            promotion: PromotionMode::AtomicBatches,
        };
        let outcome = backfill_head(
            Arc::clone(&source) as Arc<dyn CtLogSource>,
            index.clone(),
            source.head(),
            &config,
        )
        .await
        .unwrap();
        assert_eq!(outcome.first_leaf, 0);
        assert_eq!(outcome.next_leaf, 25);
        assert_eq!(outcome.entries_committed, 25);
        assert_eq!(index.log_cursor(source.log_id).unwrap(), 25);
        assert_eq!(
            index.verified_head(source.log_id).unwrap(),
            Some(source.head())
        );
        assert!(source.activity.maximum_active.load(Ordering::SeqCst) > 1);
        assert!(
            outcome.ranges_fetched > 5,
            "short responses were rescheduled"
        );
    }

    #[tokio::test]
    async fn bootstrap_failure_and_cancellation_leave_no_cursor_or_coverage() {
        let (_directory, index) = database();
        let head = ReorderingSource::new(2, 1).head();
        let config = BackfillConfig {
            max_attempts: 2,
            retry_base_delay: Duration::from_millis(1),
            ..BackfillConfig::default()
        };
        let attempts = AtomicUsize::new(0);
        let error = bootstrap_stream(&index, &head, &config, || {
            attempts.fetch_add(1, Ordering::SeqCst);
            async { Err(Error::Http("fixture unavailable".to_owned())) }
        })
        .await
        .unwrap_err();
        assert!(matches!(error, Error::SourceExhausted { attempts: 2, .. }));
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert!(index.needs_stream_bootstrap(head.log_id).unwrap());
        assert_eq!(index.log_cursor(head.log_id).unwrap(), 0);
        let cancelled = tokio::time::timeout(
            Duration::from_millis(20),
            bootstrap_stream(&index, &head, &config, std::future::pending),
        )
        .await;
        assert!(cancelled.is_err());
        assert!(index.needs_stream_bootstrap(head.log_id).unwrap());
        assert_eq!(config.global_fetch_concurrency.metrics().0, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn global_fetch_gate_is_shared_across_log_backfills() {
        let (_directory, index) = database();
        let activity = Arc::new(SharedActivity::default());
        let first = Arc::new(ReorderingSource::with_activity(
            9,
            20,
            5,
            Arc::clone(&activity),
        ));
        let second = Arc::new(ReorderingSource::with_activity(
            10,
            20,
            5,
            Arc::clone(&activity),
        ));
        let config = BackfillConfig {
            start_at_head: false,
            range_entries: 5,
            commit_batch_entries: 5,
            commit_batch_bytes: 16 * 1024 * 1024,
            max_in_flight_ranges: 4,
            global_fetch_concurrency: GlobalFetchConcurrency::new(2),
            max_attempts: 2,
            request_timeout: Duration::from_secs(1),
            retry_base_delay: Duration::from_millis(1),
            poll_interval: Duration::from_secs(1),
            promotion: PromotionMode::AtomicBatches,
        };

        let first_future = backfill_head(
            Arc::clone(&first) as Arc<dyn CtLogSource>,
            index.clone(),
            first.head(),
            &config,
        );
        let second_future = backfill_head(
            Arc::clone(&second) as Arc<dyn CtLogSource>,
            index.clone(),
            second.head(),
            &config,
        );
        let (first_outcome, second_outcome) = tokio::join!(first_future, second_future);
        assert_eq!(first_outcome.unwrap().next_leaf, 20);
        assert_eq!(second_outcome.unwrap().next_leaf, 20);
        assert_eq!(activity.maximum_active.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stalled_commit_frontier_bounds_scheduled_leaf_window() {
        let (_directory, index) = database();
        let source = Arc::new(StalledFrontierSource::new(100));
        let config = BackfillConfig {
            start_at_head: false,
            range_entries: 5,
            commit_batch_entries: 5,
            commit_batch_bytes: 16 * 1024 * 1024,
            max_in_flight_ranges: 4,
            global_fetch_concurrency: GlobalFetchConcurrency::new(4),
            max_attempts: 1,
            request_timeout: Duration::from_secs(2),
            retry_base_delay: Duration::from_millis(1),
            poll_interval: Duration::from_secs(1),
            promotion: PromotionMode::AtomicBatches,
        };
        let task_source = Arc::clone(&source);
        let head = source.head();
        let task = tokio::spawn(async move {
            backfill_head(task_source as Arc<dyn CtLogSource>, index, head, &config).await
        });

        let completed = tokio::time::timeout(
            Duration::from_secs(1),
            source.later_completed.acquire_many(3),
        )
        .await
        .expect("the three non-frontier ranges should complete")
        .expect("test semaphore remains open");
        completed.forget();
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(source.maximum_requested_end.load(Ordering::SeqCst), 20);

        source.release_first.add_permits(1);
        assert_eq!(task.await.unwrap().unwrap().next_leaf, 100);
    }

    #[tokio::test]
    async fn already_current_cursor_still_anchors_new_verified_head() {
        let (_directory, index) = database();
        let source = Arc::new(ReorderingSource::new(0, 2));
        let config = BackfillConfig::default();
        let outcome = backfill_head(
            Arc::clone(&source) as Arc<dyn CtLogSource>,
            index.clone(),
            source.head(),
            &config,
        )
        .await
        .unwrap();
        assert_eq!(outcome.entries_committed, 0);
        assert_eq!(
            index.verified_head(source.log_id).unwrap(),
            Some(source.head())
        );
    }

    #[test]
    fn rejects_zero_global_fetch_concurrency() {
        let config = BackfillConfig {
            global_fetch_concurrency: GlobalFetchConcurrency::new(0),
            ..BackfillConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[tokio::test]
    async fn rate_limit_reduces_per_source_parallelism() {
        let gate = GlobalFetchConcurrency::new(8);
        let log_id = LogId::from_bytes([0x77; 32]);
        let mut initial = Vec::new();
        for _ in 0..4 {
            initial.push(gate.acquire(log_id, 4).await.unwrap());
        }
        let error = Error::HttpStatus {
            url: "https://example.test/".to_owned(),
            status: 429,
            retry_after: Some(Duration::ZERO),
        };
        assert_eq!(
            gate.retry_delay_after(log_id, &error, Duration::ZERO),
            Duration::ZERO
        );
        drop(initial);

        let first = gate.acquire(log_id, 4).await.unwrap();
        let second = gate.acquire(log_id, 4).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(10), gate.acquire(log_id, 4))
                .await
                .is_err(),
            "a 429 should halve the source limit from four to two"
        );
        drop(first);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), gate.acquire(log_id, 4))
                .await
                .is_ok()
        );
        drop(second);
    }

    #[test]
    fn scheduling_window_saturates_without_wrapping() {
        assert_eq!(backfill_window_end(100, 1_000, 5, 4), 120);
        assert_eq!(backfill_window_end(u64::MAX - 3, u64::MAX, 5, 4), u64::MAX);
    }
}
