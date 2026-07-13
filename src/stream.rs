//! Bounded parallel backfill and continuous tailing.
//!
//! Fetch completion is deliberately decoupled from commit order. At most
//! `max_in_flight_ranges * range_entries` leaves can wait behind one slow range,
//! while durable commits remain strictly increasing within each log.

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;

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
    pub range_entries: u64,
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

/// Cloneable process-local aggregate range-fetch gate. Per-log schedulers keep
/// their own `max_in_flight_ranges` bound; this second bound prevents the sum
/// across a large registry selection from growing with the number of logs.
#[derive(Clone, Debug)]
pub struct GlobalFetchConcurrency {
    maximum: usize,
    semaphore: Arc<Semaphore>,
}

impl GlobalFetchConcurrency {
    pub fn new(maximum: usize) -> Self {
        Self {
            maximum,
            semaphore: Arc::new(Semaphore::new(maximum)),
        }
    }

    pub const fn maximum(&self) -> usize {
        self.maximum
    }

    pub(crate) async fn acquire(&self) -> Result<OwnedSemaphorePermit> {
        Arc::clone(&self.semaphore)
            .acquire_owned()
            .await
            .map_err(|_| Error::SourceProtocol("global fetch semaphore was closed".to_owned()))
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
            range_entries: 1_024,
            max_in_flight_ranges: 16,
            global_fetch_concurrency: GlobalFetchConcurrency::new(128),
            max_attempts: 5,
            request_timeout: Duration::from_secs(30),
            retry_base_delay: Duration::from_millis(100),
            poll_interval: Duration::from_secs(2),
            promotion: PromotionMode::AtomicBatches,
        }
    }
}

impl BackfillConfig {
    pub(crate) fn validate(&self) -> Result<()> {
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
    config.validate()?;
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

        let joined = workers.join_next().await.ok_or_else(|| {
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

async fn fetch_with_retry(
    source: Arc<dyn CtLogSource>,
    head: Arc<VerifiedTreeHead>,
    start: u64,
    end: u64,
    config: &BackfillConfig,
) -> Result<FetchedRange> {
    let mut last_error = None;
    for attempt in 0..config.max_attempts {
        let permit = config.global_fetch_concurrency.acquire().await?;
        let request = source.fetch_verified_entries(&head, start, end);
        let response = match tokio::time::timeout(config.request_timeout, request).await {
            Ok(result) => result,
            Err(_) => Err(Error::SourceTimeout {
                milliseconds: config.request_timeout.as_millis().min(u64::MAX as u128) as u64,
            }),
        };
        drop(permit);
        match response.and_then(|entries| validate_response(source.log_id(), start, end, entries)) {
            Ok(entries) => {
                return Ok(FetchedRange {
                    requested_start: start,
                    requested_end: end,
                    entries,
                });
            }
            Err(error) => last_error = Some(error.to_string()),
        }

        if attempt + 1 < config.max_attempts {
            let exponent = attempt.min(20) as u32;
            let delay = config
                .retry_base_delay
                .checked_mul(1_u32 << exponent)
                .unwrap_or(Duration::MAX);
            tokio::time::sleep(delay).await;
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

/// Continuously polls one source. Shutdown is cooperative between completed
/// heads; in-flight HTTP work remains bounded by `request_timeout`.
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
        let head = source.verified_tree_head(previous.as_ref()).await?;
        backfill_head(Arc::clone(&source), index.clone(), head, &config).await?;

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
            range_entries: 5,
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
            range_entries: 5,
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
            range_entries: 5,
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

    #[test]
    fn scheduling_window_saturates_without_wrapping() {
        assert_eq!(backfill_window_end(100, 1_000, 5, 4), 120);
        assert_eq!(backfill_window_end(u64::MAX - 3, u64::MAX, 5, 4), u64::MAX);
    }
}
