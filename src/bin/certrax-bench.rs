//! Reproducible single-node smoke benchmark, not a billion-entry substitute.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Instant;

use certrax::{
    CertificateInput, CtEntry, EntryType, IndexConfig, LogId, NamePattern, Query, RocksIndex,
    StorageMetrics,
};
use clap::Parser;
use rocksdb::perf::set_perf_stats;
use rocksdb::{PerfContext, PerfMetric, PerfStatsLevel};
use serde::Serialize;

const DAY_MS: i64 = 86_400_000;

#[derive(Debug, Parser)]
struct Arguments {
    #[arg(long)]
    database: PathBuf,
    #[arg(long, default_value_t = 100_000)]
    certificates: u64,
    #[arg(long, default_value_t = 1_000)]
    query_iterations: usize,
    /// Unrecorded query-set repetitions before latency sampling.
    #[arg(long, default_value_t = 0)]
    query_warmup_iterations: usize,
    #[arg(long, default_value_t = 1_024)]
    batch_entries: usize,
    #[arg(long, default_value_t = 10_000)]
    adversarial_scan_budget: usize,
    /// Query a database produced by this generator instead of ingesting it.
    #[arg(long)]
    reuse_existing: bool,
    /// Reconstruct the wildcard validity synopsis before measurements.
    #[arg(long)]
    rebuild_validity_summaries: bool,
    /// Exact-domain reader threads active throughout synthetic ingestion.
    #[arg(long, default_value_t = 0)]
    concurrent_query_workers: usize,
    /// Total deterministic pseudo-random reservoir capacity across readers.
    #[arg(long, default_value_t = 1_000_000)]
    concurrent_query_sample_cap: usize,
}

#[derive(Debug, Serialize)]
struct LatencyMicros {
    p50: u64,
    p95: u64,
    p99: u64,
    maximum: u64,
}

#[derive(Debug, Serialize)]
struct Report {
    certificates: u64,
    logical_postings: u64,
    query_warmup_iterations: usize,
    reused_existing_database: bool,
    ingest_seconds: Option<f64>,
    certificates_per_second: Option<f64>,
    validity_summary_rebuild: Option<ValidityRebuildReport>,
    validity_summaries_ready: bool,
    concurrent_query_workers: usize,
    concurrent_ingest_queries_observed: u64,
    concurrent_ingest_queries_sampled: usize,
    concurrent_query_sample_cap: usize,
    concurrent_query_sampling: &'static str,
    concurrent_ingest_exact_query_us: Option<LatencyMicros>,
    exact_query_us: LatencyMicros,
    suffix_query_us: LatencyMicros,
    historical_valid_suffix_query_us: LatencyMicros,
    expired_heavy_suffix_query_us: LatencyMicros,
    expired_heavy_scan_budget: usize,
    expired_heavy_postings_scanned: usize,
    expired_heavy_validity_buckets_checked: usize,
    expired_heavy_validity_buckets_skipped: usize,
    rocksdb_work_profile_cache_state: &'static str,
    exact_query_rocksdb_work: QueryWorkProfile,
    suffix_query_rocksdb_work: QueryWorkProfile,
    historical_valid_suffix_rocksdb_work: QueryWorkProfile,
    expired_heavy_suffix_rocksdb_work: QueryWorkProfile,
    storage: StorageMetrics,
    caveat: &'static str,
}

#[derive(Debug, Serialize)]
struct ValidityRebuildReport {
    elapsed_seconds: f64,
    postings_scanned: u64,
    summaries_written: u64,
}

#[derive(Debug, Serialize)]
struct QueryWorkProfile {
    queries: usize,
    user_key_comparisons: u64,
    block_cache_hits: u64,
    block_reads: u64,
    block_read_bytes: u64,
    get_read_bytes: u64,
    multiget_read_bytes: u64,
    iterator_read_bytes: u64,
    internal_keys_skipped: u64,
    child_seeks: u64,
    sst_bloom_hits: u64,
    sst_bloom_misses: u64,
}

struct WorkerLatencies {
    observed: u64,
    reservoir: Vec<u64>,
    maximum: u64,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments = Arguments::parse();
    if arguments.certificates == 0
        || arguments.query_iterations == 0
        || arguments.batch_entries == 0
        || arguments.adversarial_scan_budget == 0
        || arguments.concurrent_query_sample_cap == 0
    {
        return Err("all numeric arguments must be greater than zero".into());
    }
    if arguments.reuse_existing && arguments.concurrent_query_workers > 0 {
        return Err("--concurrent-query-workers requires a new ingestion run".into());
    }
    if arguments.concurrent_query_workers > arguments.concurrent_query_sample_cap {
        return Err(
            "--concurrent-query-sample-cap must be at least --concurrent-query-workers".into(),
        );
    }

    let index = RocksIndex::open(
        &arguments.database,
        IndexConfig {
            durable_writes: false,
            ..IndexConfig::default()
        },
    )?;
    let log_id = LogId::from_bytes([0x0b; 32]);
    let existing_cursor = index.log_cursor(log_id)?;
    if arguments.reuse_existing {
        if existing_cursor != arguments.certificates {
            return Err(format!(
                "benchmark cursor is {existing_cursor}, expected --certificates {}",
                arguments.certificates
            )
            .into());
        }
    } else if existing_cursor != 0 {
        return Err(
            "benchmark log already exists; use --reuse-existing or an empty database directory"
                .into(),
        );
    }

    let epoch_ms = 1_767_225_600_000_i64;
    let mut concurrent_worker_latencies = Vec::new();
    let mut concurrent_queries_observed = 0_u64;
    let ingest_seconds = if arguments.reuse_existing {
        None
    } else {
        let committed = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let workers = start_concurrent_query_workers(
            &index,
            arguments.concurrent_query_workers,
            arguments.concurrent_query_sample_cap,
            Arc::clone(&committed),
            Arc::clone(&stop),
        );
        let ingest_started = Instant::now();
        let mut next_leaf = 0_u64;
        let ingest_result = (|| -> certrax::Result<()> {
            while next_leaf < arguments.certificates {
                let end = next_leaf
                    .saturating_add(arguments.batch_entries as u64)
                    .min(arguments.certificates);
                let entries: Vec<_> = (next_leaf..end)
                    .map(|leaf_index| synthetic_entry(log_id, leaf_index, epoch_ms))
                    .collect();
                index.commit_log_batch(log_id, next_leaf, &entries)?;
                next_leaf = end;
                committed.store(next_leaf, Ordering::Release);
            }
            Ok(())
        })();
        let elapsed = ingest_started.elapsed().as_secs_f64();
        stop.store(true, Ordering::Release);
        for worker in workers {
            let worker = worker
                .join()
                .map_err(|_| "concurrent query worker panicked")??;
            concurrent_queries_observed = concurrent_queries_observed
                .checked_add(worker.observed)
                .ok_or("concurrent query count overflow")?;
            concurrent_worker_latencies.push(worker);
        }
        ingest_result?;
        Some(elapsed)
    };
    let validity_summary_rebuild = if arguments.rebuild_validity_summaries {
        let started = Instant::now();
        let outcome = index.rebuild_validity_summaries()?;
        Some(ValidityRebuildReport {
            elapsed_seconds: started.elapsed().as_secs_f64(),
            postings_scanned: outcome.postings_scanned,
            summaries_written: outcome.summaries_written,
        })
    } else {
        None
    };
    index.flush_all()?;

    let mut exact_latencies = Vec::with_capacity(arguments.query_iterations);
    let mut suffix_latencies = Vec::with_capacity(arguments.query_iterations);
    let mut historical_latencies = Vec::with_capacity(arguments.query_iterations);
    let adversarial_iterations = arguments.query_iterations.min(100);
    let mut expired_heavy_latencies = Vec::with_capacity(adversarial_iterations);
    let historical_instant = epoch_ms.saturating_add(
        i64::try_from(arguments.certificates / 4)
            .unwrap_or(i64::MAX)
            .saturating_mul(1_000),
    );
    for iteration in 0..arguments.query_warmup_iterations {
        let selected = (iteration as u64 * 7_919) % arguments.certificates;
        let pattern = format!("host-{selected}.shard-{}.example.com", selected % 1_024);
        let mut exact = Query::new(NamePattern::parse(&pattern)?);
        exact.limit = 1;
        exact.scan_budget = 1;
        let _ = index.query(&exact)?;

        let mut suffix = Query::new(NamePattern::parse("*.example.com")?);
        suffix.limit = 100;
        suffix.scan_budget = 100;
        let _ = index.query(&suffix)?;

        let mut historical = Query::new(NamePattern::parse("*.example.com")?);
        historical.limit = 100;
        historical.scan_budget = 100;
        historical.valid_at_ms = Some(historical_instant);
        let _ = index.query(&historical)?;
    }
    for iteration in 0..arguments.query_iterations {
        let selected = (iteration as u64 * 7_919) % arguments.certificates;
        let pattern = format!("host-{selected}.shard-{}.example.com", selected % 1_024);
        let mut exact = Query::new(NamePattern::parse(&pattern)?);
        exact.limit = 1;
        exact.scan_budget = 1;
        exact_latencies.push(timed_query_us(&index, &exact, true)?);

        let mut suffix = Query::new(NamePattern::parse("*.example.com")?);
        suffix.limit = 100;
        suffix.scan_budget = 100;
        suffix_latencies.push(timed_query_us(&index, &suffix, true)?);

        let mut historical = Query::new(NamePattern::parse("*.example.com")?);
        historical.limit = 100;
        historical.scan_budget = 100;
        historical.valid_at_ms = Some(historical_instant);
        historical_latencies.push(timed_query_us(&index, &historical, true)?);
    }

    let definitely_expired_at = epoch_ms
        .saturating_add(
            i64::try_from(arguments.certificates)
                .unwrap_or(i64::MAX)
                .saturating_mul(1_000),
        )
        .saturating_add(91 * DAY_MS);
    let mut expired_heavy_postings_scanned = 0usize;
    let mut expired_heavy_validity_buckets_checked = 0usize;
    let mut expired_heavy_validity_buckets_skipped = 0usize;
    for iteration in 0..adversarial_iterations {
        let mut expired = Query::new(NamePattern::parse("*.example.com")?);
        expired.limit = 1;
        expired.scan_budget = arguments.adversarial_scan_budget;
        expired.valid_at_ms = Some(definitely_expired_at);
        if iteration == 0 {
            let page = index.query(&expired)?;
            expired_heavy_postings_scanned = page.postings_scanned;
            expired_heavy_validity_buckets_checked = page.validity_buckets_checked;
            expired_heavy_validity_buckets_skipped = page.validity_buckets_skipped;
        }
        expired_heavy_latencies.push(timed_query_us(&index, &expired, false)?);
    }

    let exact_query_rocksdb_work = profile_query_work(arguments.query_iterations, |iteration| {
        let selected = (iteration as u64 * 7_919) % arguments.certificates;
        let pattern = format!("host-{selected}.shard-{}.example.com", selected % 1_024);
        let mut query = Query::new(NamePattern::parse(&pattern)?);
        query.limit = 1;
        query.scan_budget = 1;
        assert!(!index.query(&query)?.results.is_empty());
        Ok(())
    })?;
    let mut suffix_profile_query = Query::new(NamePattern::parse("*.example.com")?);
    suffix_profile_query.limit = 100;
    suffix_profile_query.scan_budget = 100;
    let suffix_query_rocksdb_work = profile_query_work(arguments.query_iterations, |_| {
        assert!(!index.query(&suffix_profile_query)?.results.is_empty());
        Ok(())
    })?;
    let mut historical_profile_query = suffix_profile_query.clone();
    historical_profile_query.valid_at_ms = Some(historical_instant);
    let historical_valid_suffix_rocksdb_work =
        profile_query_work(arguments.query_iterations, |_| {
            assert!(!index.query(&historical_profile_query)?.results.is_empty());
            Ok(())
        })?;
    let mut expired_profile_query = Query::new(NamePattern::parse("*.example.com")?);
    expired_profile_query.limit = 1;
    expired_profile_query.scan_budget = arguments.adversarial_scan_budget;
    expired_profile_query.valid_at_ms = Some(definitely_expired_at);
    let expired_heavy_suffix_rocksdb_work = profile_query_work(adversarial_iterations, |_| {
        assert!(index.query(&expired_profile_query)?.results.is_empty());
        Ok(())
    })?;

    let report = Report {
        certificates: arguments.certificates,
        logical_postings: arguments.certificates.saturating_mul(4),
        query_warmup_iterations: arguments.query_warmup_iterations,
        reused_existing_database: arguments.reuse_existing,
        ingest_seconds,
        certificates_per_second: ingest_seconds
            .map(|seconds| arguments.certificates as f64 / seconds),
        validity_summary_rebuild,
        validity_summaries_ready: index.validity_summaries_ready()?,
        concurrent_query_workers: arguments.concurrent_query_workers,
        concurrent_ingest_queries_observed: concurrent_queries_observed,
        concurrent_ingest_queries_sampled: concurrent_worker_latencies
            .iter()
            .map(|worker| worker.reservoir.len())
            .sum(),
        concurrent_query_sample_cap: arguments.concurrent_query_sample_cap,
        concurrent_query_sampling: "deterministic pseudo-random reservoir per worker; percentiles weighted by each worker's observed sample count",
        concurrent_ingest_exact_query_us: (!concurrent_worker_latencies.is_empty())
            .then(|| summarize_stratified(&concurrent_worker_latencies)),
        exact_query_us: summarize(exact_latencies),
        suffix_query_us: summarize(suffix_latencies),
        historical_valid_suffix_query_us: summarize(historical_latencies),
        expired_heavy_suffix_query_us: summarize(expired_heavy_latencies),
        expired_heavy_scan_budget: arguments.adversarial_scan_budget,
        expired_heavy_postings_scanned,
        expired_heavy_validity_buckets_checked,
        expired_heavy_validity_buckets_skipped,
        rocksdb_work_profile_cache_state: "profiled after all timed query series in the same process; RocksDB and OS caches were not evicted",
        exact_query_rocksdb_work,
        suffix_query_rocksdb_work,
        historical_valid_suffix_rocksdb_work,
        expired_heavy_suffix_rocksdb_work,
        storage: index.storage_metrics()?,
        caveat: "synthetic benchmark; cache warmup is reported explicitly; does not establish billion-entry or controlled cold-I/O latency",
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn start_concurrent_query_workers(
    index: &RocksIndex,
    worker_count: usize,
    total_sample_cap: usize,
    committed: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
) -> Vec<thread::JoinHandle<certrax::Result<WorkerLatencies>>> {
    (0..worker_count)
        .map(|worker_index| {
            let per_worker_capacity = total_sample_cap / worker_count
                + usize::from(worker_index < total_sample_cap % worker_count);
            let index = index.clone();
            let committed = Arc::clone(&committed);
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                let mut iteration = worker_index as u64;
                let mut observed = 0_u64;
                let mut reservoir = Vec::with_capacity(per_worker_capacity);
                let mut maximum = 0_u64;
                while !stop.load(Ordering::Acquire) {
                    let available = committed.load(Ordering::Acquire);
                    if available == 0 {
                        thread::yield_now();
                        continue;
                    }
                    let selected = iteration.wrapping_mul(7_919) % available;
                    let pattern = format!("host-{selected}.shard-{}.example.com", selected % 1_024);
                    let mut query = Query::new(NamePattern::parse(&pattern)?);
                    query.limit = 1;
                    query.scan_budget = 1;
                    let latency = timed_query_us(&index, &query, true)?;
                    maximum = maximum.max(latency);
                    observed = observed.checked_add(1).ok_or_else(|| {
                        certrax::Error::SourceProtocol(
                            "concurrent benchmark sample counter overflow".to_owned(),
                        )
                    })?;
                    if reservoir.len() < per_worker_capacity {
                        reservoir.push(latency);
                    } else {
                        let candidate = splitmix64(observed ^ worker_index as u64) % observed;
                        if candidate < per_worker_capacity as u64 {
                            reservoir[candidate as usize] = latency;
                        }
                    }
                    iteration = iteration.wrapping_add(worker_count.max(1) as u64);
                }
                Ok(WorkerLatencies {
                    observed,
                    reservoir,
                    maximum,
                })
            })
        })
        .collect()
}

fn summarize_stratified(workers: &[WorkerLatencies]) -> LatencyMicros {
    let total_observed: u64 = workers.iter().map(|worker| worker.observed).sum();
    let mut weighted =
        Vec::with_capacity(workers.iter().map(|worker| worker.reservoir.len()).sum());
    for worker in workers {
        if worker.reservoir.is_empty() {
            continue;
        }
        let weight = worker.observed as f64 / worker.reservoir.len() as f64;
        weighted.extend(
            worker
                .reservoir
                .iter()
                .copied()
                .map(|latency| (latency, weight)),
        );
    }
    weighted.sort_unstable_by_key(|(latency, _)| *latency);
    let percentile = |wanted: usize| {
        let target = total_observed as f64 * wanted as f64 / 100.0;
        let mut cumulative = 0.0;
        for (latency, weight) in &weighted {
            cumulative += weight;
            if cumulative >= target {
                return *latency;
            }
        }
        weighted.last().expect("worker reservoirs are nonempty").0
    };
    LatencyMicros {
        p50: percentile(50),
        p95: percentile(95),
        p99: percentile(99),
        maximum: workers
            .iter()
            .map(|worker| worker.maximum)
            .max()
            .unwrap_or(0),
    }
}

fn splitmix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

fn synthetic_entry(log_id: LogId, leaf_index: u64, epoch_ms: i64) -> CtEntry {
    let not_before_ms = epoch_ms.saturating_add(leaf_index as i64 * 1_000);
    CtEntry {
        log_id,
        leaf_index,
        leaf_timestamp_ms: not_before_ms as u64,
        entry_type: EntryType::X509,
        leaf_input: leaf_index.to_be_bytes().to_vec(),
        extra_data: Vec::new(),
        certificate: Some(CertificateInput {
            der: leaf_index.to_be_bytes().to_vec(),
            not_before_ms,
            not_after_ms: not_before_ms.saturating_add(90 * DAY_MS),
            dns_names: vec![format!(
                "host-{leaf_index}.shard-{}.example.com",
                leaf_index % 1_024
            )],
        }),
        issuer_fingerprints: Vec::new(),
    }
}

fn timed_query_us(index: &RocksIndex, query: &Query, require_result: bool) -> certrax::Result<u64> {
    let started = Instant::now();
    let page = index.query(query)?;
    assert!(!require_result || !page.results.is_empty());
    Ok(started.elapsed().as_micros().min(u64::MAX as u128) as u64)
}

fn profile_query_work(
    queries: usize,
    mut operation: impl FnMut(usize) -> certrax::Result<()>,
) -> certrax::Result<QueryWorkProfile> {
    set_perf_stats(PerfStatsLevel::EnableCount);
    let mut context = PerfContext::default();
    context.reset();
    let result = (0..queries).try_for_each(&mut operation);
    let profile = QueryWorkProfile {
        queries,
        user_key_comparisons: context.metric(PerfMetric::UserKeyComparisonCount),
        block_cache_hits: context.metric(PerfMetric::BlockCacheHitCount),
        block_reads: context.metric(PerfMetric::BlockReadCount),
        block_read_bytes: context.metric(PerfMetric::BlockReadByte),
        get_read_bytes: context.metric(PerfMetric::GetReadBytes),
        multiget_read_bytes: context.metric(PerfMetric::MultigetReadBytes),
        iterator_read_bytes: context.metric(PerfMetric::IterReadBytes),
        internal_keys_skipped: context.metric(PerfMetric::InternalKeySkippedCount),
        child_seeks: context.metric(PerfMetric::SeekChildSeekCount),
        sst_bloom_hits: context.metric(PerfMetric::BloomSstHitCount),
        sst_bloom_misses: context.metric(PerfMetric::BloomSstMissCount),
    };
    set_perf_stats(PerfStatsLevel::Disable);
    result?;
    Ok(profile)
}

fn summarize(mut samples: Vec<u64>) -> LatencyMicros {
    samples.sort_unstable();
    LatencyMicros {
        p50: percentile(&samples, 50),
        p95: percentile(&samples, 95),
        p99: percentile(&samples, 99),
        maximum: *samples.last().expect("validated non-empty sample count"),
    }
}

fn percentile(samples: &[u64], percentile: usize) -> u64 {
    let rank = (samples.len() - 1) * percentile / 100;
    samples[rank]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stratified_percentiles_weight_worker_observation_counts() {
        let summary = summarize_stratified(&[
            WorkerLatencies {
                observed: 100,
                reservoir: vec![1, 1],
                maximum: 7,
            },
            WorkerLatencies {
                observed: 300,
                reservoir: vec![9, 9],
                maximum: 13,
            },
        ]);
        assert_eq!(summary.p50, 9);
        assert_eq!(summary.p99, 9);
        assert_eq!(summary.maximum, 13);
    }

    #[test]
    fn splitmix_sequence_is_deterministic_and_nonconstant() {
        assert_eq!(splitmix64(42), splitmix64(42));
        assert_ne!(splitmix64(42), splitmix64(43));
    }

    #[test]
    fn empty_profile_has_explicit_query_cardinality() {
        let profile = profile_query_work(3, |_| Ok(())).unwrap();
        assert_eq!(profile.queries, 3);
        assert_eq!(profile.block_reads, 0);
    }
}
