//! Resumable production-format posting-index scale benchmark.
//!
//! Raw mode isolates RocksDB prefix seek/scan. Production-fixture mode adds the
//! public suffix-query path, sampled metadata, and validity summaries. Both
//! exclude CT evidence, DER, exact postings, and a complete metadata corpus,
//! so neither is an end-to-end certificate-corpus benchmark.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use certrax::{
    CertificateId, CertificateMetadata, DomainName, IndexConfig, NamePattern, NormalizedDnsName,
    Query, RocksIndex, StorageMetrics,
};
use clap::Parser;
use rocksdb::perf::set_perf_stats;
use rocksdb::{
    ColumnFamilyDescriptor, DBWithThreadMode, IngestExternalFileOptions, MultiThreaded, Options,
    PerfContext, PerfMetric, PerfStatsLevel, ReadOptions, SstFileWriter, WaitForCompactOptions,
};
use serde::{Deserialize, Serialize};

const POSTINGS_CF: &str = "production_postings_v1";
const MANIFEST_KEY: &[u8] = b"certrax/posting-scale-manifest-v1";
const MANIFEST_VERSION: u32 = 1;
const INDEX_TAIL_LEN: usize = 8 + 8 + 32;

type ScaleDb = DBWithThreadMode<MultiThreaded>;

#[derive(Debug, Parser)]
struct Arguments {
    /// Dedicated benchmark database; never point this at a certrax corpus.
    #[arg(long)]
    database: PathBuf,
    /// Use the real RocksIndex suffix CF, metadata MultiGet, validity rebuild,
    /// and public wildcard-query path instead of the isolated raw posting CF.
    #[arg(long)]
    production_fixture: bool,
    /// Reuse validated SSTs from an isolated raw scale database through
    /// `cp -c`; the platform may fall back from cloning to a physical copy.
    #[arg(long)]
    production_reuse_raw_database: Option<PathBuf>,
    /// Target number of posting keys. Existing compatible databases resume.
    #[arg(long)]
    entries: u64,
    /// Posting keys written per directly generated, non-overlapping SST.
    #[arg(long, default_value_t = 5_000_000)]
    sst_entries: u64,
    /// Non-overlapping SSTs atomically ingested per production-fixture batch.
    #[arg(long, default_value_t = 8)]
    ingest_files_per_batch: usize,
    #[arg(long, default_value = "example.com")]
    domain: String,
    #[arg(long, default_value_t = 2_000_000_000_000_i64)]
    newest_not_before_ms: i64,
    #[arg(long, default_value_t = 7_776_000_000_i64)]
    validity_duration_ms: i64,
    #[arg(long, default_value_t = 100)]
    scan_results: usize,
    #[arg(long, default_value_t = 1_000)]
    query_iterations: usize,
    #[arg(long, default_value_t = 1_000)]
    query_warmup_iterations: usize,
    #[arg(long, default_value_t = 256)]
    block_cache_mib: usize,
    #[arg(long, default_value_t = default_background_threads())]
    background_threads: i32,
    /// Require the target to exist; perform no fixture writes.
    #[arg(long)]
    query_only: bool,
    /// Wait until RocksDB reports that queued flush/compaction work is done.
    #[arg(long)]
    wait_for_compaction: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct ScaleManifest {
    version: u32,
    domain: String,
    newest_not_before_ms: i64,
    validity_duration_ms: i64,
}

#[derive(Debug, Serialize)]
struct Report {
    scope: &'static str,
    target_entries: u64,
    exact_live_posting_entries: u64,
    domain: String,
    scan_results: usize,
    resumed_from_entries: u64,
    generated_entries: u64,
    generation_seconds: Option<f64>,
    generated_entries_per_second: Option<f64>,
    query_warmup_iterations: usize,
    newest_prefix_scan_ns: LatencyNanos,
    random_issued_seek_scan_ns: LatencyNanos,
    timed_query_series_rocksdb_work: QueryWorkProfile,
    newest_prefix_rocksdb_work: QueryWorkProfile,
    random_issued_seek_rocksdb_work: QueryWorkProfile,
    storage: ScaleStorage,
    caveat: &'static str,
}

#[derive(Debug, Serialize)]
struct LatencyNanos {
    p50: u64,
    p95: u64,
    p99: u64,
    maximum: u64,
}

#[derive(Debug, Serialize)]
struct QueryWorkProfile {
    queries: usize,
    user_key_comparisons: u64,
    block_cache_hits: u64,
    block_reads: u64,
    block_read_bytes: u64,
    iterator_read_bytes: u64,
    internal_keys_skipped: u64,
    child_seeks: u64,
    sst_bloom_hits: u64,
    sst_bloom_misses: u64,
}

#[derive(Debug, Serialize)]
struct ScaleStorage {
    live_sst_files: usize,
    live_sst_bytes: u64,
    live_entries_by_level: BTreeMap<i32, u64>,
    block_cache_capacity_bytes: u64,
    block_cache_usage_bytes: u64,
    block_cache_pinned_bytes: u64,
}

#[derive(Debug, Serialize)]
struct ProductionReport {
    scope: &'static str,
    target_entries: u64,
    exact_live_suffix_postings: u64,
    domain: String,
    scan_results: usize,
    resumed_from_entries: u64,
    generated_entries: u64,
    generation_seconds: Option<f64>,
    generated_entries_per_second: Option<f64>,
    extension_source: &'static str,
    validity_rebuild: Option<ProductionRebuild>,
    validity_summaries_ready: bool,
    query_warmup_iterations: usize,
    newest_wildcard_query_ns: LatencyNanos,
    random_historical_valid_query_ns: LatencyNanos,
    expired_wildcard_query_ns: LatencyNanos,
    timed_query_series_rocksdb_work: QueryWorkProfile,
    newest_wildcard_rocksdb_work: QueryWorkProfile,
    historical_valid_rocksdb_work: QueryWorkProfile,
    expired_wildcard_rocksdb_work: QueryWorkProfile,
    expired_postings_scanned: usize,
    expired_validity_buckets_checked: usize,
    expired_validity_buckets_skipped: usize,
    storage: StorageMetrics,
    caveat: &'static str,
}

#[derive(Debug, Serialize)]
struct ProductionRebuild {
    elapsed_seconds: f64,
    postings_scanned: u64,
    summaries_written: u64,
}

#[derive(Debug)]
struct ReusablePostingSst {
    path: PathBuf,
    start_ordinal: u64,
    end_ordinal_exclusive: u64,
    bytes: u64,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments = Arguments::parse();
    validate_arguments(&arguments)?;
    let domain = DomainName::parse(&arguments.domain)?.to_string();
    let manifest = ScaleManifest {
        version: MANIFEST_VERSION,
        domain,
        newest_not_before_ms: arguments.newest_not_before_ms,
        validity_duration_ms: arguments.validity_duration_ms,
    };
    validate_time_range(&arguments)?;
    if arguments.production_fixture {
        return run_production_fixture(&arguments, manifest);
    }

    let cache_bytes = arguments
        .block_cache_mib
        .checked_mul(1024 * 1024)
        .ok_or("block-cache byte count overflow")?;
    let cache = rocksdb::Cache::new_lru_cache(cache_bytes);
    let db = open_database(&arguments.database, &arguments, cache.clone())?;
    initialize_or_validate_manifest(&db, &manifest)?;
    let resumed_from = validate_contiguous_tail(&db, &manifest)?;
    if resumed_from > arguments.entries {
        return Err(format!(
            "database contains {resumed_from} postings, exceeding target {}",
            arguments.entries
        )
        .into());
    }
    if arguments.query_only && resumed_from != arguments.entries {
        return Err(format!(
            "--query-only requires {} postings, database contains {resumed_from}",
            arguments.entries
        )
        .into());
    }

    let generation_started = Instant::now();
    if !arguments.query_only && resumed_from < arguments.entries {
        generate_postings(&db, &arguments, &manifest, resumed_from)?;
    }
    let generated_entries = arguments.entries - resumed_from;
    let generation_seconds =
        (generated_entries != 0).then(|| generation_started.elapsed().as_secs_f64());

    if arguments.wait_for_compaction {
        let mut wait = WaitForCompactOptions::default();
        wait.set_abort_on_pause(true);
        db.wait_for_compact(&wait)?;
    }

    let exact_live_entries = exact_live_posting_entries(&db)?;
    if exact_live_entries != arguments.entries {
        return Err(format!(
            "live SST metadata reports {exact_live_entries} postings, expected {}",
            arguments.entries
        )
        .into());
    }
    let completed = validate_contiguous_tail(&db, &manifest)?;
    if completed != arguments.entries {
        return Err(format!(
            "last posting implies {completed} contiguous entries, expected {}",
            arguments.entries
        )
        .into());
    }

    let prefix = posting_prefix(&manifest.domain);
    for iteration in 0..arguments.query_warmup_iterations {
        assert_eq!(
            scan_from(&db, &prefix, &prefix, arguments.scan_results)?,
            arguments.scan_results
        );
        let ordinal = sampled_ordinal(iteration, arguments.entries, arguments.scan_results);
        let seek = issued_seek_key(&manifest, ordinal)?;
        assert_eq!(
            scan_from(&db, &prefix, &seek, arguments.scan_results)?,
            arguments.scan_results
        );
    }

    let mut newest_latencies = Vec::with_capacity(arguments.query_iterations);
    let mut random_latencies = Vec::with_capacity(arguments.query_iterations);
    set_perf_stats(PerfStatsLevel::EnableCount);
    let mut timed_context = PerfContext::default();
    timed_context.reset();
    for iteration in 0..arguments.query_iterations {
        newest_latencies.push(timed_scan_ns(
            &db,
            &prefix,
            &prefix,
            arguments.scan_results,
        )?);
        let ordinal = sampled_ordinal(iteration, arguments.entries, arguments.scan_results);
        let seek = issued_seek_key(&manifest, ordinal)?;
        random_latencies.push(timed_scan_ns(&db, &prefix, &seek, arguments.scan_results)?);
    }
    let timed_query_series_rocksdb_work =
        query_work_profile(&timed_context, arguments.query_iterations.saturating_mul(2));
    set_perf_stats(PerfStatsLevel::Disable);

    let newest_prefix_rocksdb_work = profile_query_work(arguments.query_iterations, |_| {
        if scan_from(&db, &prefix, &prefix, arguments.scan_results)? != arguments.scan_results {
            return Err("short newest-prefix scan".into());
        }
        Ok(())
    })?;
    let random_issued_seek_rocksdb_work =
        profile_query_work(arguments.query_iterations, |iteration| {
            let ordinal = sampled_ordinal(iteration, arguments.entries, arguments.scan_results);
            let seek = issued_seek_key(&manifest, ordinal)?;
            if scan_from(&db, &prefix, &seek, arguments.scan_results)? != arguments.scan_results {
                return Err("short random issued-time scan".into());
            }
            Ok(())
        })?;

    // Point-check every generated-SST boundary only after latency and work
    // profiling, so validation cannot pre-warm all files under test.
    validate_sst_boundaries(&db, &arguments, &manifest)?;
    let storage = storage_metrics(&db, &cache, cache_bytes)?;
    let report = Report {
        scope: "index-only production-format posting CF; no CT evidence, certificate metadata/DER, MultiGet, or validity synopsis",
        target_entries: arguments.entries,
        exact_live_posting_entries: exact_live_entries,
        domain: manifest.domain,
        scan_results: arguments.scan_results,
        resumed_from_entries: resumed_from,
        generated_entries,
        generation_seconds,
        generated_entries_per_second: generation_seconds
            .map(|seconds| generated_entries as f64 / seconds),
        query_warmup_iterations: arguments.query_warmup_iterations,
        newest_prefix_scan_ns: summarize(newest_latencies),
        random_issued_seek_scan_ns: summarize(random_latencies),
        timed_query_series_rocksdb_work,
        newest_prefix_rocksdb_work,
        random_issued_seek_rocksdb_work,
        storage,
        caveat: "actual posting cardinality, but structured compressible keys and an index-only workload; does not establish end-to-end billion-certificate capacity or latency",
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn run_production_fixture(
    arguments: &Arguments,
    manifest: ScaleManifest,
) -> Result<(), Box<dyn std::error::Error>> {
    let cache_bytes = arguments
        .block_cache_mib
        .checked_mul(1024 * 1024)
        .ok_or("block-cache byte count overflow")?;
    let index = RocksIndex::open(
        &arguments.database,
        IndexConfig {
            block_cache_bytes: cache_bytes,
            durable_writes: false,
            background_threads: arguments.background_threads,
            ..IndexConfig::default()
        },
    )?;
    initialize_or_validate_production_manifest(&index, &arguments.database, &manifest)?;
    let resumed_from = production_completed(&index, &manifest)?;
    if resumed_from > arguments.entries {
        return Err(format!(
            "production fixture contains {resumed_from} postings, exceeding target {}",
            arguments.entries
        )
        .into());
    }
    if arguments.query_only && resumed_from != arguments.entries {
        return Err(format!(
            "--query-only requires {} postings, production fixture contains {resumed_from}",
            arguments.entries
        )
        .into());
    }

    let generation_started = Instant::now();
    if !arguments.query_only && resumed_from < arguments.entries {
        index.benchmark_disable_validity_summaries()?;
        if let Some(raw_database) = &arguments.production_reuse_raw_database {
            reuse_raw_posting_ssts(&index, arguments, &manifest, resumed_from, raw_database)?;
        } else {
            generate_production_postings(&index, arguments, &manifest, resumed_from)?;
        }
    }
    let generated_entries = arguments.entries - resumed_from;
    let generation_seconds =
        (generated_entries != 0).then(|| generation_started.elapsed().as_secs_f64());
    let live_entries = index.benchmark_suffix_live_entries()?;
    if live_entries != arguments.entries {
        return Err(format!(
            "production live SST metadata reports {live_entries} suffix postings, expected {}",
            arguments.entries
        )
        .into());
    }
    if production_completed(&index, &manifest)? != arguments.entries {
        return Err("production last-key continuity check failed".into());
    }

    if !arguments.query_only {
        seed_production_query_metadata(&index, arguments, &manifest)?;
    }
    let validity_rebuild = if !index.validity_summaries_ready()? {
        eprintln!(
            "posting-scale: rebuilding validity hierarchy over {} suffix postings",
            arguments.entries
        );
        let started = Instant::now();
        let outcome = index.rebuild_validity_summaries()?;
        Some(ProductionRebuild {
            elapsed_seconds: started.elapsed().as_secs_f64(),
            postings_scanned: outcome.postings_scanned,
            summaries_written: outcome.summaries_written,
        })
    } else {
        None
    };
    index.flush_all()?;
    if arguments.wait_for_compaction {
        index.wait_for_background_work()?;
    }

    let wildcard_pattern = NamePattern::parse(&format!("*.{}", manifest.domain))?;
    let mut newest_query = Query::new(wildcard_pattern.clone());
    newest_query.limit = arguments.scan_results;
    newest_query.scan_budget = arguments.scan_results;
    let expired_at = manifest
        .newest_not_before_ms
        .checked_add(manifest.validity_duration_ms)
        .and_then(|instant| instant.checked_add(1))
        .ok_or("cannot construct an instant after the fixture validity range")?;
    let mut expired_query = Query::new(wildcard_pattern.clone());
    expired_query.limit = 1;
    expired_query.scan_budget = 10_000;
    expired_query.valid_at_ms = Some(expired_at);

    for iteration in 0..arguments.query_warmup_iterations {
        let newest = index.query(&newest_query)?;
        if newest.results.len() != arguments.scan_results {
            return Err("short production newest-query warmup".into());
        }
        let historical = historical_query(arguments, &manifest, &wildcard_pattern, iteration)?;
        if index.query(&historical)?.results.len() != arguments.scan_results {
            return Err("short production historical-query warmup".into());
        }
    }
    let expired_page = index.query(&expired_query)?;
    if !expired_page.results.is_empty() {
        return Err("expired production fixture query unexpectedly matched".into());
    }

    let mut newest_latencies = Vec::with_capacity(arguments.query_iterations);
    let mut historical_latencies = Vec::with_capacity(arguments.query_iterations);
    set_perf_stats(PerfStatsLevel::EnableCount);
    let mut timed_context = PerfContext::default();
    timed_context.reset();
    for iteration in 0..arguments.query_iterations {
        newest_latencies.push(timed_index_query_ns(
            &index,
            &newest_query,
            arguments.scan_results,
        )?);
        let historical = historical_query(arguments, &manifest, &wildcard_pattern, iteration)?;
        historical_latencies.push(timed_index_query_ns(
            &index,
            &historical,
            arguments.scan_results,
        )?);
    }
    let timed_query_series_rocksdb_work =
        query_work_profile(&timed_context, arguments.query_iterations.saturating_mul(2));
    set_perf_stats(PerfStatsLevel::Disable);

    let expired_iterations = arguments.query_iterations.min(100);
    let mut expired_latencies = Vec::with_capacity(expired_iterations);
    for _ in 0..expired_iterations {
        expired_latencies.push(timed_index_query_ns(&index, &expired_query, 0)?);
    }
    let newest_wildcard_rocksdb_work = profile_query_work(arguments.query_iterations, |_| {
        if index.query(&newest_query)?.results.len() != arguments.scan_results {
            return Err("short profiled production newest query".into());
        }
        Ok(())
    })?;
    let historical_valid_rocksdb_work =
        profile_query_work(arguments.query_iterations, |iteration| {
            let query = historical_query(arguments, &manifest, &wildcard_pattern, iteration)?;
            if index.query(&query)?.results.len() != arguments.scan_results {
                return Err("short profiled production historical query".into());
            }
            Ok(())
        })?;
    let expired_wildcard_rocksdb_work = profile_query_work(expired_iterations, |_| {
        if !index.query(&expired_query)?.results.is_empty() {
            return Err("profiled production expired query matched".into());
        }
        Ok(())
    })?;

    validate_production_boundaries(&index, arguments, &manifest)?;
    let report = ProductionReport {
        scope: "production RocksIndex suffix CF and Query API with sampled metadata; no CT evidence, DER, exact postings, or complete certificate metadata corpus",
        target_entries: arguments.entries,
        exact_live_suffix_postings: live_entries,
        domain: manifest.domain,
        scan_results: arguments.scan_results,
        resumed_from_entries: resumed_from,
        generated_entries,
        generation_seconds,
        generated_entries_per_second: generation_seconds
            .map(|seconds| generated_entries as f64 / seconds),
        extension_source: if generated_entries == 0 {
            "existing validated production fixture; original ingestion source not inferred"
        } else if arguments.production_reuse_raw_database.is_some() {
            "validated cp -c copies from isolated production-format SSTs; cloning was requested but filesystem allocation was not measured"
        } else {
            "directly generated production-format SSTs"
        },
        validity_rebuild,
        validity_summaries_ready: index.validity_summaries_ready()?,
        query_warmup_iterations: arguments.query_warmup_iterations,
        newest_wildcard_query_ns: summarize(newest_latencies),
        random_historical_valid_query_ns: summarize(historical_latencies),
        expired_wildcard_query_ns: summarize(expired_latencies),
        timed_query_series_rocksdb_work,
        newest_wildcard_rocksdb_work,
        historical_valid_rocksdb_work,
        expired_wildcard_rocksdb_work,
        expired_postings_scanned: expired_page.postings_scanned,
        expired_validity_buckets_checked: expired_page.validity_buckets_checked,
        expired_validity_buckets_skipped: expired_page.validity_buckets_skipped,
        storage: index.storage_metrics()?,
        caveat: "actual target-cardinality production query path with a single structured domain and sampled metadata; not a complete CT corpus or controlled OS-cold measurement",
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn production_manifest_path(database: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let mut filename = database
        .file_name()
        .ok_or("database path has no file name")?
        .to_os_string();
    filename.push(".production-scale-manifest.json");
    Ok(database
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(filename))
}

fn initialize_or_validate_production_manifest(
    index: &RocksIndex,
    database: &Path,
    expected: &ScaleManifest,
) -> Result<(), Box<dyn std::error::Error>> {
    let path = production_manifest_path(database)?;
    if path.exists() {
        let actual: ScaleManifest = serde_json::from_slice(&fs::read(path)?)?;
        if actual != *expected {
            return Err(format!(
                "production scale manifest mismatch: database={actual:?}, requested={expected:?}"
            )
            .into());
        }
    } else {
        if index.benchmark_suffix_live_entries()? != 0 {
            return Err("production fixture has suffix postings but no sidecar manifest".into());
        }
        fs::write(path, serde_json::to_vec_pretty(expected)?)?;
    }
    Ok(())
}

fn production_completed(
    index: &RocksIndex,
    manifest: &ScaleManifest,
) -> Result<u64, Box<dyn std::error::Error>> {
    index.benchmark_suffix_last_key()?.map_or(Ok(0), |key| {
        decode_ordinal(manifest, &key)?
            .checked_add(1)
            .ok_or_else(|| "production posting ordinal overflow".into())
    })
}

fn generate_production_postings(
    index: &RocksIndex,
    arguments: &Arguments,
    manifest: &ScaleManifest,
    mut ordinal: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    for file_index in 0..arguments.ingest_files_per_batch {
        let temporary = temporary_sst_path_at(&arguments.database, file_index)?;
        if temporary.exists() {
            fs::remove_file(temporary)?;
        }
    }
    let options = certrax::store::index_options(rocksdb::Cache::new_lru_cache(16 * 1024 * 1024));
    while ordinal < arguments.entries {
        let batch_start = ordinal;
        let started = Instant::now();
        let mut paths = Vec::with_capacity(arguments.ingest_files_per_batch);
        let mut batch_file_bytes = 0_u64;
        for file_index in 0..arguments.ingest_files_per_batch {
            if ordinal == arguments.entries {
                break;
            }
            let end = ordinal
                .saturating_add(arguments.sst_entries)
                .min(arguments.entries);
            let temporary = temporary_sst_path_at(&arguments.database, file_index)?;
            let mut writer = SstFileWriter::create(&options);
            writer.open(&temporary)?;
            for current in ordinal..end {
                writer.put(posting_key(manifest, current)?, [])?;
            }
            writer.finish()?;
            batch_file_bytes = batch_file_bytes
                .checked_add(fs::metadata(&temporary)?.len())
                .ok_or("scale fixture batch byte count overflow")?;
            paths.push(temporary);
            ordinal = end;
        }
        index.benchmark_ingest_suffix_ssts(&paths)?;
        let elapsed = started.elapsed().as_secs_f64();
        eprintln!(
            "posting-scale/production: ingested [{batch_start}, {ordinal}) in {elapsed:.3} s, {} SSTs / {batch_file_bytes} B",
            paths.len()
        );
    }
    Ok(())
}

fn reuse_raw_posting_ssts(
    index: &RocksIndex,
    arguments: &Arguments,
    manifest: &ScaleManifest,
    completed: u64,
    raw_database: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    if !raw_database.is_dir() {
        return Err(format!(
            "raw posting-scale source is not a database directory: {}",
            raw_database.display()
        )
        .into());
    }
    cleanup_production_temporary_ssts(arguments)?;

    let raw = open_database(
        raw_database,
        arguments,
        rocksdb::Cache::new_lru_cache(16 * 1024 * 1024),
    )?;
    initialize_or_validate_manifest(&raw, manifest)?;
    let raw_entries = exact_live_posting_entries(&raw)?;
    if raw_entries != arguments.entries {
        return Err(format!(
            "raw source contains {raw_entries} live postings, expected {}",
            arguments.entries
        )
        .into());
    }
    if validate_contiguous_tail(&raw, manifest)? != arguments.entries {
        return Err("raw source last-key continuity check failed".into());
    }

    let mut files = Vec::new();
    for file in raw
        .live_files()?
        .into_iter()
        .filter(|file| file.column_family_name == POSTINGS_CF)
    {
        if file.num_deletions != 0 {
            return Err(format!(
                "raw source SST {} contains {} deletion entries",
                file.name, file.num_deletions
            )
            .into());
        }
        let start_key = file
            .start_key
            .as_deref()
            .ok_or_else(|| format!("raw source SST {} has no smallest key", file.name))?;
        let end_key = file
            .end_key
            .as_deref()
            .ok_or_else(|| format!("raw source SST {} has no largest key", file.name))?;
        let start_ordinal = decode_ordinal(manifest, start_key)?;
        let end_ordinal_exclusive = decode_ordinal(manifest, end_key)?
            .checked_add(1)
            .ok_or("raw source SST ordinal overflow")?;
        let range_entries = end_ordinal_exclusive
            .checked_sub(start_ordinal)
            .ok_or("raw source SST has a reversed ordinal range")?;
        if file.num_entries != range_entries {
            return Err(format!(
                "raw source SST {} spans [{start_ordinal}, {end_ordinal_exclusive}) but reports {} entries",
                file.name, file.num_entries
            )
            .into());
        }
        let relative_name = file.name.trim_start_matches('/');
        let mut components = Path::new(relative_name).components();
        if !matches!(components.next(), Some(Component::Normal(_))) || components.next().is_some() {
            return Err(format!("raw source returned unsafe SST name {:?}", file.name).into());
        }
        let path = raw_database.join(relative_name);
        let disk_bytes = fs::metadata(&path)?.len();
        if disk_bytes != u64::try_from(file.size)? {
            return Err(format!(
                "raw source SST {} changed size: live metadata={} B, disk={} B",
                file.name, file.size, disk_bytes
            )
            .into());
        }
        files.push(ReusablePostingSst {
            path,
            start_ordinal,
            end_ordinal_exclusive,
            bytes: disk_bytes,
        });
    }
    files.sort_unstable_by_key(|file| file.start_ordinal);

    let mut expected_start = 0_u64;
    for file in &files {
        if file.start_ordinal != expected_start {
            return Err(format!(
                "raw source SST coverage is not contiguous: expected ordinal {expected_start}, found {}",
                file.start_ordinal
            )
            .into());
        }
        expected_start = file.end_ordinal_exclusive;
    }
    if expected_start != arguments.entries {
        return Err(format!(
            "raw source SST ranges end at {expected_start}, expected {}",
            arguments.entries
        )
        .into());
    }
    if files
        .iter()
        .any(|file| file.start_ordinal < completed && completed < file.end_ordinal_exclusive)
    {
        return Err(
            format!("production resume boundary {completed} splits a raw source SST").into(),
        );
    }

    let remaining: Vec<_> = files
        .iter()
        .filter(|file| file.start_ordinal >= completed)
        .collect();
    for batch in remaining.chunks(arguments.ingest_files_per_batch) {
        let batch_start = batch
            .first()
            .ok_or("internal empty raw-source ingestion batch")?
            .start_ordinal;
        let batch_end = batch
            .last()
            .ok_or("internal empty raw-source ingestion batch")?
            .end_ordinal_exclusive;
        let started = Instant::now();
        let mut clone_paths = Vec::with_capacity(batch.len());
        let mut batch_bytes = 0_u64;
        for (file_index, source) in batch.iter().enumerate() {
            let clone_path = temporary_sst_path_at(&arguments.database, file_index)?;
            if clone_path.exists() {
                fs::remove_file(&clone_path)?;
            }
            let status = Command::new("cp")
                .arg("-c")
                .arg(&source.path)
                .arg(&clone_path)
                .status()?;
            if !status.success() {
                return Err(format!(
                    "cp -c failed for {} with status {status}",
                    source.path.display()
                )
                .into());
            }
            let cloned_bytes = fs::metadata(&clone_path)?.len();
            if cloned_bytes != source.bytes {
                return Err(format!(
                    "copy-on-write clone size mismatch for {}: source={} B, clone={} B",
                    source.path.display(),
                    source.bytes,
                    cloned_bytes
                )
                .into());
            }
            batch_bytes = batch_bytes
                .checked_add(cloned_bytes)
                .ok_or("cloned SST batch byte count overflow")?;
            clone_paths.push(clone_path);
        }
        index.benchmark_ingest_suffix_ssts(&clone_paths)?;
        let elapsed = started.elapsed().as_secs_f64();
        eprintln!(
            "posting-scale/production-reuse: ingested [{batch_start}, {batch_end}) in {elapsed:.3} s, {} cloned SSTs / {batch_bytes} B",
            clone_paths.len()
        );
    }
    Ok(())
}

fn cleanup_production_temporary_ssts(
    arguments: &Arguments,
) -> Result<(), Box<dyn std::error::Error>> {
    for file_index in 0..arguments.ingest_files_per_batch {
        let temporary = temporary_sst_path_at(&arguments.database, file_index)?;
        if temporary.exists() {
            fs::remove_file(temporary)?;
        }
    }
    let legacy_temporary = temporary_sst_path(&arguments.database)?;
    if legacy_temporary.exists() {
        fs::remove_file(legacy_temporary)?;
    }
    Ok(())
}

fn seed_production_query_metadata(
    index: &RocksIndex,
    arguments: &Arguments,
    manifest: &ScaleManifest,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut ordinals = BTreeSet::new();
    ordinals.extend(0..u64::try_from(arguments.scan_results)?);
    let iterations = arguments
        .query_iterations
        .max(arguments.query_warmup_iterations);
    for iteration in 0..iterations {
        let start = sampled_ordinal(iteration, arguments.entries, arguments.scan_results);
        ordinals.extend(start..start + arguments.scan_results as u64);
    }
    let dns_name =
        NormalizedDnsName::parse_certificate_name(&format!("fixture-host.{}", manifest.domain))?;
    let mut metadata = Vec::with_capacity(ordinals.len());
    for ordinal in ordinals {
        let not_before_ms = not_before_for_ordinal(manifest, ordinal)?;
        metadata.push(CertificateMetadata {
            certificate_id: scale_certificate_id(ordinal),
            not_before_ms,
            not_after_ms: not_before_ms
                .checked_add(manifest.validity_duration_ms)
                .ok_or("fixture notAfter overflow")?,
            dns_names: vec![dns_name.clone()],
            rejected_dns_names: Vec::new(),
        });
    }
    eprintln!(
        "posting-scale/production: seeding {} sampled metadata records",
        metadata.len()
    );
    index.benchmark_put_certificate_metadata(&metadata)?;
    Ok(())
}

fn historical_query(
    arguments: &Arguments,
    manifest: &ScaleManifest,
    pattern: &NamePattern,
    iteration: usize,
) -> Result<Query, Box<dyn std::error::Error>> {
    let ordinal = sampled_ordinal(iteration, arguments.entries, arguments.scan_results);
    let mut query = Query::new(pattern.clone());
    query.limit = arguments.scan_results;
    query.scan_budget = arguments.scan_results;
    query.valid_at_ms = Some(not_before_for_ordinal(manifest, ordinal)?);
    Ok(query)
}

fn timed_index_query_ns(
    index: &RocksIndex,
    query: &Query,
    expected_results: usize,
) -> Result<u64, Box<dyn std::error::Error>> {
    let started = Instant::now();
    let page = index.query(query)?;
    if page.results.len() != expected_results {
        return Err(format!(
            "production query returned {} results, expected {expected_results}",
            page.results.len()
        )
        .into());
    }
    Ok(started.elapsed().as_nanos().min(u64::MAX as u128) as u64)
}

fn validate_production_boundaries(
    index: &RocksIndex,
    arguments: &Arguments,
    manifest: &ScaleManifest,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut ordinal = 0_u64;
    while ordinal < arguments.entries {
        if !index.benchmark_suffix_contains_key(&posting_key(manifest, ordinal)?)? {
            return Err(format!("missing production posting boundary ordinal {ordinal}").into());
        }
        ordinal = ordinal.saturating_add(arguments.sst_entries);
    }
    if !index.benchmark_suffix_contains_key(&posting_key(manifest, arguments.entries - 1)?)? {
        return Err("missing final production posting".into());
    }
    Ok(())
}

fn default_background_threads() -> i32 {
    std::thread::available_parallelism().map_or(4, |parallelism| {
        parallelism.get().min(i32::MAX as usize) as i32
    })
}

fn validate_arguments(arguments: &Arguments) -> Result<(), Box<dyn std::error::Error>> {
    if arguments.entries == 0
        || arguments.sst_entries == 0
        || arguments.ingest_files_per_batch == 0
        || arguments.scan_results == 0
        || arguments.query_iterations == 0
        || arguments.block_cache_mib == 0
        || arguments.background_threads <= 0
    {
        return Err("entries, SST entries, ingest files per batch, scan results, query iterations, cache, and background threads must be greater than zero".into());
    }
    if arguments.production_reuse_raw_database.is_some() && !arguments.production_fixture {
        return Err("--production-reuse-raw-database requires --production-fixture".into());
    }
    let scan_results = u64::try_from(arguments.scan_results)?;
    if scan_results > arguments.entries {
        return Err("--scan-results cannot exceed --entries".into());
    }
    if arguments.validity_duration_ms < 0 {
        return Err("--validity-duration-ms must be nonnegative".into());
    }
    Ok(())
}

fn validate_time_range(arguments: &Arguments) -> Result<(), Box<dyn std::error::Error>> {
    let oldest_offset = i64::try_from(arguments.entries - 1)
        .map_err(|_| "--entries does not fit the signed millisecond key domain")?;
    arguments
        .newest_not_before_ms
        .checked_sub(oldest_offset)
        .ok_or("notBefore range underflow")?;
    arguments
        .newest_not_before_ms
        .checked_add(arguments.validity_duration_ms)
        .ok_or("notAfter range overflow")?;
    Ok(())
}

fn open_database(
    path: &Path,
    arguments: &Arguments,
    cache: rocksdb::Cache,
) -> Result<ScaleDb, rocksdb::Error> {
    let mut db_options = Options::default();
    db_options.create_if_missing(true);
    db_options.create_missing_column_families(true);
    db_options.set_max_background_jobs(arguments.background_threads);
    db_options.increase_parallelism(arguments.background_threads);
    db_options.set_bytes_per_sync(4 * 1024 * 1024);
    let descriptors = [
        ColumnFamilyDescriptor::new("default", Options::default()),
        ColumnFamilyDescriptor::new(POSTINGS_CF, certrax::store::index_options(cache)),
    ];
    ScaleDb::open_cf_descriptors(&db_options, path, descriptors)
}

fn initialize_or_validate_manifest(
    db: &ScaleDb,
    expected: &ScaleManifest,
) -> Result<(), Box<dyn std::error::Error>> {
    let default_cf = db
        .cf_handle("default")
        .ok_or("default column family unavailable")?;
    match db.get_cf(&default_cf, MANIFEST_KEY)? {
        None => {
            if exact_live_posting_entries(db)? != 0 {
                return Err("posting database has data but no scale manifest".into());
            }
            db.put_cf(&default_cf, MANIFEST_KEY, serde_json::to_vec(expected)?)?;
        }
        Some(encoded) => {
            let actual: ScaleManifest = serde_json::from_slice(&encoded)?;
            if actual != *expected {
                return Err(format!(
                    "scale manifest mismatch: database={actual:?}, requested={expected:?}"
                )
                .into());
            }
        }
    }
    Ok(())
}

fn generate_postings(
    db: &ScaleDb,
    arguments: &Arguments,
    manifest: &ScaleManifest,
    mut ordinal: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let temporary = temporary_sst_path(&arguments.database)?;
    if temporary.exists() {
        fs::remove_file(&temporary)?;
    }
    let options = certrax::store::index_options(rocksdb::Cache::new_lru_cache(16 * 1024 * 1024));
    let postings_cf = db
        .cf_handle(POSTINGS_CF)
        .ok_or("posting column family unavailable")?;
    while ordinal < arguments.entries {
        let end = ordinal
            .saturating_add(arguments.sst_entries)
            .min(arguments.entries);
        let started = Instant::now();
        let mut writer = SstFileWriter::create(&options);
        writer.open(&temporary)?;
        for current in ordinal..end {
            writer.put(posting_key(manifest, current)?, [])?;
        }
        writer.finish()?;
        let file_bytes = fs::metadata(&temporary)?.len();
        let mut ingest = IngestExternalFileOptions::default();
        ingest.set_move_files(true);
        ingest.set_snapshot_consistency(false);
        ingest.set_allow_global_seqno(true);
        ingest.set_allow_blocking_flush(true);
        db.ingest_external_file_cf_opts(&postings_cf, &ingest, vec![temporary.clone()])?;
        let elapsed = started.elapsed().as_secs_f64();
        eprintln!(
            "posting-scale: ingested [{ordinal}, {end}) in {elapsed:.3} s, SST {file_bytes} B"
        );
        ordinal = end;
    }
    Ok(())
}

fn temporary_sst_path(database: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let mut filename = database
        .file_name()
        .ok_or("database path has no file name")?
        .to_os_string();
    filename.push(".next-postings.sst");
    Ok(database
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(filename))
}

fn temporary_sst_path_at(
    database: &Path,
    file_index: usize,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let mut filename = database
        .file_name()
        .ok_or("database path has no file name")?
        .to_os_string();
    filename.push(format!(".next-postings-{file_index:03}.sst"));
    Ok(database
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(filename))
}

fn exact_live_posting_entries(db: &ScaleDb) -> Result<u64, Box<dyn std::error::Error>> {
    db.live_files()?
        .into_iter()
        .filter(|file| file.column_family_name == POSTINGS_CF)
        .try_fold(0_u64, |total, file| {
            total.checked_add(file.num_entries).ok_or_else(|| {
                Box::<dyn std::error::Error>::from("live posting-entry count overflow")
            })
        })
}

fn validate_contiguous_tail(
    db: &ScaleDb,
    manifest: &ScaleManifest,
) -> Result<u64, Box<dyn std::error::Error>> {
    let postings_cf = db
        .cf_handle(POSTINGS_CF)
        .ok_or("posting column family unavailable")?;
    let mut iterator = db.raw_iterator_cf(&postings_cf);
    iterator.seek_to_last();
    if !iterator.valid() {
        return Ok(0);
    }
    let key = iterator.key().ok_or("valid iterator has no key")?;
    let ordinal = decode_ordinal(manifest, key)?;
    ordinal
        .checked_add(1)
        .ok_or_else(|| "posting ordinal overflow".into())
}

fn validate_sst_boundaries(
    db: &ScaleDb,
    arguments: &Arguments,
    manifest: &ScaleManifest,
) -> Result<(), Box<dyn std::error::Error>> {
    let postings_cf = db
        .cf_handle(POSTINGS_CF)
        .ok_or("posting column family unavailable")?;
    let mut ordinal = 0_u64;
    while ordinal < arguments.entries {
        if db
            .get_cf(&postings_cf, posting_key(manifest, ordinal)?)?
            .is_none()
        {
            return Err(format!("missing posting at SST boundary ordinal {ordinal}").into());
        }
        ordinal = ordinal.saturating_add(arguments.sst_entries);
    }
    let final_ordinal = arguments.entries - 1;
    if db
        .get_cf(&postings_cf, posting_key(manifest, final_ordinal)?)?
        .is_none()
    {
        return Err(format!("missing final posting ordinal {final_ordinal}").into());
    }
    Ok(())
}

fn posting_prefix(domain: &str) -> Vec<u8> {
    let mut prefix = Vec::with_capacity(domain.len() + 1);
    prefix.extend_from_slice(domain.as_bytes());
    prefix.push(0);
    prefix
}

fn posting_key(
    manifest: &ScaleManifest,
    ordinal: u64,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let not_before_ms = not_before_for_ordinal(manifest, ordinal)?;
    let not_after_ms = not_before_ms
        .checked_add(manifest.validity_duration_ms)
        .ok_or("notAfter overflow")?;
    let certificate_id = scale_certificate_id(ordinal);
    let mut key = posting_prefix(&manifest.domain);
    key.reserve(INDEX_TAIL_LEN);
    key.extend_from_slice(&descending_i64(not_before_ms));
    key.extend_from_slice(&descending_i64(not_after_ms));
    key.extend_from_slice(certificate_id.as_bytes());
    Ok(key)
}

fn not_before_for_ordinal(
    manifest: &ScaleManifest,
    ordinal: u64,
) -> Result<i64, Box<dyn std::error::Error>> {
    let offset = i64::try_from(ordinal)?;
    manifest
        .newest_not_before_ms
        .checked_sub(offset)
        .ok_or_else(|| "notBefore underflow".into())
}

fn scale_certificate_id(ordinal: u64) -> CertificateId {
    let mut bytes = [0_u8; 32];
    bytes[..8].copy_from_slice(&splitmix64(ordinal).to_be_bytes());
    bytes[24..].copy_from_slice(&ordinal.to_be_bytes());
    CertificateId::from_bytes(bytes)
}

fn issued_seek_key(
    manifest: &ScaleManifest,
    ordinal: u64,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let offset = i64::try_from(ordinal)?;
    let not_before_ms = manifest
        .newest_not_before_ms
        .checked_sub(offset)
        .ok_or("notBefore underflow")?;
    let mut key = posting_prefix(&manifest.domain);
    key.extend_from_slice(&descending_i64(not_before_ms));
    key.resize(key.len() + 8 + 32, 0);
    Ok(key)
}

fn decode_ordinal(manifest: &ScaleManifest, key: &[u8]) -> Result<u64, Box<dyn std::error::Error>> {
    let prefix = posting_prefix(&manifest.domain);
    if key.len() != prefix.len() + INDEX_TAIL_LEN || !key.starts_with(&prefix) {
        return Err("last posting has an invalid production key shape".into());
    }
    let encoded: [u8; 8] = key[prefix.len()..prefix.len() + 8].try_into()?;
    let not_before_ms = from_descending_i64(encoded);
    let ordinal = manifest
        .newest_not_before_ms
        .checked_sub(not_before_ms)
        .ok_or("last posting is newer than manifest origin")?;
    Ok(u64::try_from(ordinal)?)
}

#[inline]
fn descending_i64(value: i64) -> [u8; 8] {
    (!(value as u64 ^ (1_u64 << 63))).to_be_bytes()
}

#[inline]
fn from_descending_i64(encoded: [u8; 8]) -> i64 {
    ((!u64::from_be_bytes(encoded)) ^ (1_u64 << 63)) as i64
}

fn sampled_ordinal(iteration: usize, entries: u64, scan_results: usize) -> u64 {
    let maximum_start = entries - scan_results as u64;
    if maximum_start == 0 {
        0
    } else {
        splitmix64(iteration as u64) % maximum_start
    }
}

fn splitmix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

fn scan_from(
    db: &ScaleDb,
    prefix: &[u8],
    seek: &[u8],
    wanted: usize,
) -> Result<usize, Box<dyn std::error::Error>> {
    let postings_cf = db
        .cf_handle(POSTINGS_CF)
        .ok_or("posting column family unavailable")?;
    let snapshot = db.snapshot();
    let mut read_options = ReadOptions::default();
    read_options.set_prefix_same_as_start(true);
    read_options.set_pin_data(true);
    let mut iterator = snapshot.raw_iterator_cf_opt(&postings_cf, read_options);
    iterator.seek(seek);
    let mut found = 0usize;
    while iterator.valid() && found < wanted {
        let key = iterator.key().ok_or("valid iterator has no key")?;
        if !key.starts_with(prefix) {
            break;
        }
        found += 1;
        iterator.next();
    }
    iterator.status()?;
    Ok(found)
}

fn timed_scan_ns(
    db: &ScaleDb,
    prefix: &[u8],
    seek: &[u8],
    wanted: usize,
) -> Result<u64, Box<dyn std::error::Error>> {
    let started = Instant::now();
    let found = scan_from(db, prefix, seek, wanted)?;
    if found != wanted {
        return Err(format!("posting scan returned {found}, expected {wanted}").into());
    }
    Ok(started.elapsed().as_nanos().min(u64::MAX as u128) as u64)
}

fn profile_query_work(
    queries: usize,
    mut operation: impl FnMut(usize) -> Result<(), Box<dyn std::error::Error>>,
) -> Result<QueryWorkProfile, Box<dyn std::error::Error>> {
    set_perf_stats(PerfStatsLevel::EnableCount);
    let mut context = PerfContext::default();
    context.reset();
    let result = (0..queries).try_for_each(&mut operation);
    let profile = query_work_profile(&context, queries);
    set_perf_stats(PerfStatsLevel::Disable);
    result?;
    Ok(profile)
}

fn query_work_profile(context: &PerfContext, queries: usize) -> QueryWorkProfile {
    QueryWorkProfile {
        queries,
        user_key_comparisons: context.metric(PerfMetric::UserKeyComparisonCount),
        block_cache_hits: context.metric(PerfMetric::BlockCacheHitCount),
        block_reads: context.metric(PerfMetric::BlockReadCount),
        block_read_bytes: context.metric(PerfMetric::BlockReadByte),
        iterator_read_bytes: context.metric(PerfMetric::IterReadBytes),
        internal_keys_skipped: context.metric(PerfMetric::InternalKeySkippedCount),
        child_seeks: context.metric(PerfMetric::SeekChildSeekCount),
        sst_bloom_hits: context.metric(PerfMetric::BloomSstHitCount),
        sst_bloom_misses: context.metric(PerfMetric::BloomSstMissCount),
    }
}

fn storage_metrics(
    db: &ScaleDb,
    cache: &rocksdb::Cache,
    cache_capacity: usize,
) -> Result<ScaleStorage, Box<dyn std::error::Error>> {
    let files: Vec<_> = db
        .live_files()?
        .into_iter()
        .filter(|file| file.column_family_name == POSTINGS_CF)
        .collect();
    let mut live_sst_bytes = 0_u64;
    let mut live_entries_by_level = BTreeMap::<i32, u64>::new();
    for file in &files {
        live_sst_bytes = live_sst_bytes
            .checked_add(u64::try_from(file.size)?)
            .ok_or("live SST byte count overflow")?;
        let entries = live_entries_by_level.entry(file.level).or_default();
        *entries = entries
            .checked_add(file.num_entries)
            .ok_or("per-level entry count overflow")?;
    }
    Ok(ScaleStorage {
        live_sst_files: files.len(),
        live_sst_bytes,
        live_entries_by_level,
        block_cache_capacity_bytes: u64::try_from(cache_capacity)?,
        block_cache_usage_bytes: u64::try_from(cache.get_usage())?,
        block_cache_pinned_bytes: u64::try_from(cache.get_pinned_usage())?,
    })
}

fn summarize(mut samples: Vec<u64>) -> LatencyNanos {
    samples.sort_unstable();
    LatencyNanos {
        p50: percentile(&samples, 50),
        p95: percentile(&samples, 95),
        p99: percentile(&samples, 99),
        maximum: *samples.last().expect("validated non-empty query count"),
    }
}

fn percentile(samples: &[u64], percentile: usize) -> u64 {
    samples[(samples.len() - 1) * percentile / 100]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> ScaleManifest {
        ScaleManifest {
            version: MANIFEST_VERSION,
            domain: "example.com".to_owned(),
            newest_not_before_ms: 1_000,
            validity_duration_ms: 90,
        }
    }

    #[test]
    fn production_keys_are_strictly_ordered_and_decodable() {
        let manifest = manifest();
        let first = posting_key(&manifest, 0).unwrap();
        let second = posting_key(&manifest, 1).unwrap();
        assert!(first < second);
        assert_eq!(decode_ordinal(&manifest, &second).unwrap(), 1);
        assert!(issued_seek_key(&manifest, 1).unwrap() < second);
    }

    #[test]
    fn sampled_ordinal_leaves_room_for_bounded_scan() {
        for iteration in 0..1_000 {
            assert!(sampled_ordinal(iteration, 10_000, 100) <= 9_900);
        }
        assert_eq!(sampled_ordinal(7, 100, 100), 0);
    }
}
