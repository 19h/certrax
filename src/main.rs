#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use tokio::sync::watch;
use tokio::task::JoinSet;

use certrax::{
    ApiKind, BackfillConfig, ExternalSstConfig, IndexConfig, LogId, NamePattern, PromotionMode,
    Query, QueryCursor, RegistryClient, RegistryFilter, RegistryProgram, Rfc6962Client, RocksIndex,
    StaticCtClient, backfill_rfc6962, backfill_static_ct, stream_rfc6962, stream_static_ct,
};

#[derive(Debug, Parser)]
#[command(name = "certrax", version, about)]
struct Cli {
    /// RocksDB directory.
    #[arg(long, env = "CERTRAX_DB", default_value = "./certrax.db")]
    database: PathBuf,

    #[command(flatten)]
    storage: StorageArguments,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, clap::Args)]
struct StorageArguments {
    /// Shared RocksDB block cache in MiB.
    #[arg(long, global = true, default_value_t = 256)]
    block_cache_mib: usize,
    /// Approximate aggregate RocksDB write-buffer budget in MiB.
    #[arg(long, global = true, default_value_t = 512)]
    write_buffer_mib: usize,
    /// Per-memtable staging buffer in MiB, capped by the aggregate budget.
    #[arg(long, global = true, default_value_t = 256)]
    staging_write_buffer_mib: usize,
    /// Target staging SST size in MiB.
    #[arg(long, global = true, default_value_t = 256)]
    staging_sst_mib: u64,
    /// RocksDB background jobs; defaults to the available CPU count.
    #[arg(long, global = true)]
    db_background_threads: Option<i32>,
    /// RocksDB table-file descriptor limit; leave room for sockets and compaction.
    #[arg(long, global = true, default_value_t = 256)]
    db_max_open_files: i32,
    /// Keep the WAL but omit per-write fsync. A host crash can lose recent progress.
    #[arg(long, global = true)]
    relaxed_durability: bool,
}

impl StorageArguments {
    fn index_config(&self) -> certrax::Result<IndexConfig> {
        let mib = |value: usize| {
            value
                .checked_mul(1024 * 1024)
                .filter(|bytes| *bytes > 0)
                .ok_or_else(|| {
                    certrax::Error::SourceProtocol(
                        "storage sizes must be positive and fit in memory address space".to_owned(),
                    )
                })
        };
        let defaults = IndexConfig::default();
        let background_threads = self
            .db_background_threads
            .unwrap_or(defaults.background_threads);
        if background_threads <= 0 || self.db_max_open_files <= 0 || self.staging_sst_mib == 0 {
            return Err(certrax::Error::SourceProtocol(
                "database thread, file, and SST limits must be positive".to_owned(),
            ));
        }
        Ok(IndexConfig {
            block_cache_bytes: mib(self.block_cache_mib)?,
            write_buffer_bytes: mib(self.write_buffer_mib)?,
            staging_write_buffer_bytes: mib(self.staging_write_buffer_mib)?,
            staging_target_file_bytes: self.staging_sst_mib.checked_mul(1024 * 1024).ok_or_else(
                || certrax::Error::SourceProtocol("staging SST size overflow".to_owned()),
            )?,
            background_threads,
            max_open_files: self.db_max_open_files,
            durable_writes: !self.relaxed_durability,
        })
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create or validate the database schema.
    Init,
    /// Fetch, validate, and reconcile the Chrome and Apple registries.
    Registry,
    /// Report RocksDB cardinality, SST, compaction-debt, and cache telemetry.
    Stats,
    /// Rebuild the wildcard hierarchical validity synopsis from suffix postings.
    RebuildValiditySummaries,
    /// Fetch one signed head and backfill it with staged Merkle verification.
    BackfillRfc {
        /// Hex or base64 LogID from the browser registry.
        log_id: String,
        #[command(flatten)]
        backfill: BackfillArguments,
    },
    /// Verify one live RFC 6962 signed tree head without downloading leaves.
    ProbeRfc {
        /// Hex or base64 LogID from the browser registry.
        log_id: String,
    },
    /// Verify one live RFC 6962 leaf and inclusion proof.
    ProbeRfcEntry {
        /// Hex or base64 LogID from the browser registry.
        log_id: String,
        /// Defaults to the newest leaf in the fetched STH.
        #[arg(long)]
        leaf_index: Option<u64>,
    },
    /// Fetch one signed checkpoint and backfill a static/tiled CT log.
    BackfillStatic {
        /// Hex or base64 LogID from the browser registry.
        log_id: String,
        #[command(flatten)]
        backfill: BackfillArguments,
    },
    /// Verify one live static-CT checkpoint without downloading data tiles.
    ProbeStatic {
        /// Hex or base64 LogID from the browser registry.
        log_id: String,
    },
    /// Continuously stream selected static/tiled CT logs until SIGINT/SIGTERM.
    StreamStatic {
        /// Start untracked logs at their current signed head; saved logs always resume.
        #[arg(long)]
        start_at_head: bool,
        #[arg(long = "log-id", required = true)]
        log_ids: Vec<String>,
        #[command(flatten)]
        backfill: BackfillArguments,
    },
    /// Continuously stream selected RFC 6962 logs until SIGINT/SIGTERM.
    StreamRfc {
        /// Start untracked logs at their current signed head; saved logs always resume.
        #[arg(long)]
        start_at_head: bool,
        /// Repeat for each hex/base64 LogID. At least one is required.
        #[arg(long = "log-id", required = true)]
        log_ids: Vec<String>,
        #[command(flatten)]
        backfill: BackfillArguments,
    },
    /// Stream a registry-filtered mixed set of RFC 6962 and static CT logs.
    StreamRegistry {
        /// Start untracked logs at their current signed head; saved logs always resume.
        #[arg(long)]
        start_at_head: bool,
        /// Repeat to select registry states, for example usable or qualified.
        #[arg(long = "state", required = true)]
        states: Vec<String>,
        #[arg(long, value_enum, default_value_t = ApiSelection::Both)]
        api: ApiSelection,
        /// Repeat to restrict browser programs; empty selects both.
        #[arg(long = "program", value_enum)]
        programs: Vec<ProgramSelection>,
        #[arg(long)]
        operator_contains: Option<String>,
        #[arg(long)]
        description_contains: Option<String>,
        /// Optional exact LogID restriction; repeat for multiple logs.
        #[arg(long = "log-id")]
        log_ids: Vec<String>,
        #[arg(long)]
        maximum_logs: Option<usize>,
        /// Print the selected log set and exit without starting workers.
        #[arg(long)]
        list_only: bool,
        #[command(flatten)]
        backfill: BackfillArguments,
    },
    /// Query exact or descendant (`*.example.com`) DNS names.
    Query {
        pattern: String,
        /// Read a database another process is streaming into, without taking
        /// its lock. The view includes everything the writer has published.
        #[arg(long)]
        follow: bool,
        /// Scratch directory for the follower's own metadata. Defaults to
        /// `<database>.follower`.
        #[arg(long, requires = "follow")]
        follow_path: Option<PathBuf>,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        scan_budget: Option<usize>,
        #[arg(long)]
        validity_bucket_budget: Option<usize>,
        #[arg(long)]
        cursor: Option<String>,
        #[arg(long)]
        issued_after_ms: Option<i64>,
        #[arg(long)]
        issued_before_ms: Option<i64>,
        #[arg(long)]
        expires_after_ms: Option<i64>,
        #[arg(long)]
        expires_before_ms: Option<i64>,
        #[arg(long)]
        valid_at_ms: Option<i64>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum ApiSelection {
    Rfc6962,
    StaticCt,
    Both,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum ProgramSelection {
    Chrome,
    Apple,
}

#[derive(Clone, Debug, clap::Args)]
struct BackfillArguments {
    #[arg(long, default_value_t = 1_024)]
    range_entries: u64,
    /// Entry cap for coalesced staging writes and index promotion batches.
    #[arg(long, default_value_t = 16_384)]
    commit_batch_entries: usize,
    /// Approximate staging coalescing payload cap in MiB; one HTTP range may exceed it.
    #[arg(long, default_value_t = 16)]
    commit_batch_mib: usize,
    #[arg(long, default_value_t = 16)]
    in_flight_ranges: usize,
    /// Aggregate range-fetch ceiling shared by all selected log workers.
    #[arg(long, default_value_t = 128)]
    global_in_flight_ranges: usize,
    #[arg(long, default_value_t = 5)]
    max_attempts: usize,
    #[arg(long, default_value_t = 30_000)]
    request_timeout_ms: u64,
    #[arg(long, default_value_t = 1_000)]
    retry_base_ms: u64,
    #[arg(long, default_value_t = 2_000)]
    poll_ms: u64,
    /// Enable bounded-memory external sorting and SST ingestion in this directory.
    #[arg(long)]
    bulk_work_directory: Option<PathBuf>,
    /// Approximate memory limit for external-sort runs.
    #[arg(long, default_value_t = 512)]
    bulk_sort_memory_mib: usize,
    /// Target uncompressed size of each generated SST file.
    #[arg(long, default_value_t = 256)]
    bulk_sst_mib: u64,
}

impl From<BackfillArguments> for BackfillConfig {
    fn from(arguments: BackfillArguments) -> Self {
        let promotion =
            arguments
                .bulk_work_directory
                .map_or(PromotionMode::AtomicBatches, |work_directory| {
                    PromotionMode::ExternalSst(ExternalSstConfig {
                        work_directory,
                        sort_memory_bytes: arguments
                            .bulk_sort_memory_mib
                            .saturating_mul(1024 * 1024),
                        target_sst_bytes: arguments.bulk_sst_mib.saturating_mul(1024 * 1024),
                    })
                });
        Self {
            start_at_head: false,
            range_entries: arguments.range_entries,
            commit_batch_entries: arguments.commit_batch_entries,
            commit_batch_bytes: arguments.commit_batch_mib.saturating_mul(1024 * 1024),
            max_in_flight_ranges: arguments.in_flight_ranges,
            global_fetch_concurrency: certrax::GlobalFetchConcurrency::new(
                arguments.global_in_flight_ranges,
            ),
            max_attempts: arguments.max_attempts,
            request_timeout: Duration::from_millis(arguments.request_timeout_ms),
            retry_base_delay: Duration::from_millis(arguments.retry_base_ms),
            poll_interval: Duration::from_millis(arguments.poll_ms),
            promotion,
        }
    }
}

fn streaming_config(arguments: BackfillArguments, start_at_head: bool) -> BackfillConfig {
    BackfillConfig {
        start_at_head,
        ..BackfillConfig::from(arguments)
    }
}

#[derive(Serialize)]
struct JsonPage<'a> {
    results: &'a [certrax::QueryResult],
    next_cursor: Option<String>,
    postings_scanned: usize,
    validity_buckets_checked: usize,
    validity_buckets_skipped: usize,
    truncated: bool,
}

#[derive(Serialize)]
struct RegistryRow {
    log_id_hex: String,
    descriptions: Vec<String>,
    programs: Vec<String>,
    states: Vec<String>,
    rfc6962_urls: Vec<String>,
    static_monitoring_urls: Vec<String>,
}

const STREAM_PROGRESS_INTERVAL: Duration = Duration::from_secs(5);

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let index_config = cli.storage.index_config()?;
    match cli.command {
        Command::Init => {
            RocksIndex::open(&cli.database, index_config.clone())?;
            println!("initialized {}", cli.database.display());
        }
        Command::Registry => {
            let registry = fetch_registry().await?;
            let snapshots: Vec<_> = registry
                .snapshots
                .iter()
                .map(|snapshot| {
                    serde_json::json!({
                        "program": format!("{:?}", snapshot.program),
                        "version": snapshot.version.as_deref(),
                        "published_at": snapshot.published_at.as_deref(),
                        "raw_sha256_hex": hex::encode(snapshot.raw_sha256),
                        "authentication": &snapshot.authentication,
                    })
                })
                .collect();
            let rows: Vec<_> = registry
                .logs
                .values()
                .map(|descriptor| RegistryRow {
                    log_id_hex: descriptor.log_id.to_string(),
                    descriptions: descriptor.descriptions.iter().cloned().collect(),
                    programs: descriptor
                        .programs
                        .iter()
                        .map(|program| format!("{program:?}"))
                        .collect(),
                    states: descriptor
                        .states
                        .iter()
                        .map(|state| format!("{:?}:{}", state.program, state.name))
                        .collect(),
                    rfc6962_urls: descriptor.rfc6962_urls.iter().cloned().collect(),
                    static_monitoring_urls: descriptor
                        .static_monitoring_urls
                        .iter()
                        .cloned()
                        .collect(),
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "snapshots": snapshots,
                    "logs": rows,
                }))?
            );
        }
        Command::Stats => {
            let index = RocksIndex::open(&cli.database, index_config.clone())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "storage": index.storage_metrics()?,
                    "validity_summaries_ready": index.validity_summaries_ready()?,
                }))?
            );
        }
        Command::RebuildValiditySummaries => {
            let index = RocksIndex::open(&cli.database, index_config.clone())?;
            let outcome = index.rebuild_validity_summaries()?;
            println!("{}", serde_json::to_string_pretty(&outcome)?);
        }
        Command::BackfillRfc { log_id, backfill } => {
            let index = RocksIndex::open(&cli.database, index_config.clone())?;
            let registry = fetch_registry().await?;
            index.persist_registry(&registry)?;
            let client = rfc_client(&registry, parse_log_id(&log_id)?)?;
            let previous = index.verified_head(client.log_id())?;
            let head = client.verified_tree_head(previous.as_ref()).await?;
            let outcome = backfill_rfc6962(
                Arc::clone(&client),
                index,
                head,
                &BackfillConfig::from(backfill),
            )
            .await?;
            println!(
                "{}",
                serde_json::json!({
                    "log_id": client.log_id().to_string(),
                    "first_leaf": outcome.first_leaf,
                    "next_leaf": outcome.next_leaf,
                    "entries_committed": outcome.entries_committed,
                    "ranges_fetched": outcome.ranges_fetched,
                })
            );
        }
        Command::ProbeRfc { log_id } => {
            let registry = fetch_registry().await?;
            let client = rfc_client(&registry, parse_log_id(&log_id)?)?;
            let head = client.verified_tree_head(None).await?;
            println!(
                "{}",
                serde_json::json!({
                    "log_id": client.log_id().to_string(),
                    "base_url": client.base_url().as_str(),
                    "tree_size": head.tree_size,
                    "root_hash_hex": hex::encode(head.root_hash),
                    "signature_verified": true,
                })
            );
        }
        Command::ProbeRfcEntry { log_id, leaf_index } => {
            let registry = fetch_registry().await?;
            let client = rfc_client(&registry, parse_log_id(&log_id)?)?;
            let head = client.verified_tree_head(None).await?;
            let leaf_index = match leaf_index {
                Some(index) => index,
                None => head.tree_size.checked_sub(1).ok_or_else(|| {
                    certrax::Error::SourceProtocol(
                        "cannot probe an entry in an empty tree".to_owned(),
                    )
                })?,
            };
            let entry = client.entry_and_proof(&head, leaf_index).await?;
            let certificate = entry.certificate.as_ref().map(|certificate| {
                serde_json::json!({
                    "certificate_id": certificate.id().to_string(),
                    "not_before_ms": certificate.not_before_ms,
                    "not_after_ms": certificate.not_after_ms,
                    "dns_names": certificate.dns_names,
                })
            });
            println!(
                "{}",
                serde_json::json!({
                    "log_id": client.log_id().to_string(),
                    "tree_size": head.tree_size,
                    "leaf_index": leaf_index,
                    "leaf_timestamp_ms": entry.leaf_timestamp_ms,
                    "entry_type": format!("{:?}", entry.entry_type),
                    "inclusion_verified": true,
                    "certificate": certificate,
                })
            );
        }
        Command::BackfillStatic { log_id, backfill } => {
            let index = RocksIndex::open(&cli.database, index_config.clone())?;
            let registry = fetch_registry().await?;
            index.persist_registry(&registry)?;
            let client = static_client(&registry, parse_log_id(&log_id)?)?;
            let previous = index.verified_head(client.log_id())?;
            let checkpoint = client.signed_checkpoint(previous.as_ref()).await?;
            let outcome = backfill_static_ct(
                Arc::clone(&client),
                index,
                checkpoint,
                &BackfillConfig::from(backfill),
            )
            .await?;
            println!(
                "{}",
                serde_json::json!({
                    "log_id": client.log_id().to_string(),
                    "first_leaf": outcome.first_leaf,
                    "next_leaf": outcome.next_leaf,
                    "entries_committed": outcome.entries_committed,
                    "ranges_fetched": outcome.ranges_fetched,
                })
            );
        }
        Command::ProbeStatic { log_id } => {
            let registry = fetch_registry().await?;
            let client = static_client(&registry, parse_log_id(&log_id)?)?;
            let checkpoint = client.signed_checkpoint(None).await?;
            println!(
                "{}",
                serde_json::json!({
                    "log_id": client.log_id().to_string(),
                    "monitoring_url": client.monitoring_url().as_str(),
                    "submission_url": client.submission_url().as_str(),
                    "checkpoint_origin": client.checkpoint_origin(),
                    "tree_size": checkpoint.tree_size,
                    "root_hash_hex": hex::encode(checkpoint.root_hash),
                    "signature_verified": true,
                })
            );
        }
        Command::StreamStatic {
            log_ids,
            backfill,
            start_at_head,
        } => {
            eprintln!("opening database {}", cli.database.display());
            let index = RocksIndex::open(&cli.database, index_config.clone())?;
            eprintln!("fetching browser log registries");
            let registry = fetch_registry().await?;
            index.persist_registry(&registry)?;
            let shared_http = http_client()?;
            let mut clients = Vec::with_capacity(log_ids.len());
            for log_id in log_ids {
                clients.push(static_client_with_http(
                    &registry,
                    parse_log_id(&log_id)?,
                    shared_http.clone(),
                )?);
            }
            run_static_streams(clients, index, streaming_config(backfill, start_at_head)).await?;
        }
        Command::StreamRfc {
            log_ids,
            backfill,
            start_at_head,
        } => {
            eprintln!("opening database {}", cli.database.display());
            let index = RocksIndex::open(&cli.database, index_config.clone())?;
            eprintln!("fetching browser log registries");
            let registry = fetch_registry().await?;
            index.persist_registry(&registry)?;
            let shared_http = http_client()?;
            let mut clients = Vec::with_capacity(log_ids.len());
            for log_id in log_ids {
                clients.push(rfc_client_with_http(
                    &registry,
                    parse_log_id(&log_id)?,
                    shared_http.clone(),
                )?);
            }
            run_rfc_streams(clients, index, streaming_config(backfill, start_at_head)).await?;
        }
        Command::StreamRegistry {
            start_at_head,
            states,
            api,
            programs,
            operator_contains,
            description_contains,
            log_ids,
            maximum_logs,
            list_only,
            backfill,
        } => {
            if maximum_logs == Some(0) {
                return Err(certrax::Error::Registry(
                    "maximum_logs must be greater than zero".to_owned(),
                )
                .into());
            }
            eprintln!("opening database {}", cli.database.display());
            let index = RocksIndex::open(&cli.database, index_config.clone())?;
            eprintln!("fetching browser log registries");
            let registry = fetch_registry().await?;
            index.persist_registry(&registry)?;
            let api_kinds = match api {
                ApiSelection::Rfc6962 => [ApiKind::Rfc6962].into_iter().collect(),
                ApiSelection::StaticCt => [ApiKind::StaticCt].into_iter().collect(),
                ApiSelection::Both => [ApiKind::Rfc6962, ApiKind::StaticCt].into_iter().collect(),
            };
            let filter = RegistryFilter {
                log_ids: log_ids
                    .iter()
                    .map(|value| parse_log_id(value))
                    .collect::<certrax::Result<_>>()?,
                programs: programs
                    .into_iter()
                    .map(|program| match program {
                        ProgramSelection::Chrome => RegistryProgram::Chrome,
                        ProgramSelection::Apple => RegistryProgram::Apple,
                    })
                    .collect(),
                api_kinds,
                states: states.into_iter().collect(),
                operator_substring: operator_contains,
                description_substring: description_contains,
            };
            let mut descriptors = registry.matching_logs(&filter);
            if let Some(maximum) = maximum_logs {
                descriptors.truncate(maximum);
            }
            if descriptors.is_empty() {
                return Err(certrax::Error::Registry(
                    "registry filters selected no logs".to_owned(),
                )
                .into());
            }

            if list_only {
                let rows: Vec<_> = descriptors
                    .iter()
                    .map(|descriptor| RegistryRow {
                        log_id_hex: descriptor.log_id.to_string(),
                        descriptions: descriptor.descriptions.iter().cloned().collect(),
                        programs: descriptor
                            .programs
                            .iter()
                            .map(|program| format!("{program:?}"))
                            .collect(),
                        states: descriptor
                            .states
                            .iter()
                            .map(|state| format!("{:?}:{}", state.program, state.name))
                            .collect(),
                        rfc6962_urls: descriptor.rfc6962_urls.iter().cloned().collect(),
                        static_monitoring_urls: descriptor
                            .static_monitoring_urls
                            .iter()
                            .cloned()
                            .collect(),
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&rows)?);
                return Ok(());
            }

            if api == ApiSelection::Both
                && let Some(descriptor) = descriptors.iter().find(|descriptor| {
                    !descriptor.rfc6962_urls.is_empty()
                        && !descriptor.static_monitoring_urls.is_empty()
                })
            {
                return Err(certrax::Error::Registry(format!(
                    "LogID {} has both RFC 6962 and static-CT endpoints; select one --api because cursor equivalence is unverified",
                    descriptor.log_id
                ))
                .into());
            }

            let shared_http = http_client()?;
            let mut rfc_clients = Vec::new();
            let mut static_clients = Vec::new();
            for descriptor in descriptors {
                if filter.api_kinds.contains(&ApiKind::Rfc6962)
                    && !descriptor.rfc6962_urls.is_empty()
                {
                    rfc_clients.push(Arc::new(Rfc6962Client::from_descriptor(
                        shared_http.clone(),
                        descriptor,
                        None,
                    )?));
                }
                if filter.api_kinds.contains(&ApiKind::StaticCt)
                    && !descriptor.static_monitoring_urls.is_empty()
                {
                    static_clients.push(Arc::new(StaticCtClient::from_descriptor(
                        shared_http.clone(),
                        descriptor,
                        None,
                    )?));
                }
            }
            run_mixed_streams(
                rfc_clients,
                static_clients,
                index,
                streaming_config(backfill, start_at_head),
            )
            .await?;
        }
        Command::Query {
            pattern,
            follow,
            follow_path,
            limit,
            scan_budget,
            validity_bucket_budget,
            cursor,
            issued_after_ms,
            issued_before_ms,
            expires_after_ms,
            expires_before_ms,
            valid_at_ms,
        } => {
            let index = if follow {
                let follower_path = follow_path.unwrap_or_else(|| follower_path(&cli.database));
                let index =
                    RocksIndex::open_secondary(&cli.database, follower_path, index_config.clone())?;
                index.catch_up_with_primary()?;
                index
            } else {
                RocksIndex::open(&cli.database, index_config.clone())?
            };
            let mut query = Query::new(NamePattern::parse(&pattern)?);
            query.limit = limit;
            query.scan_budget = scan_budget.unwrap_or_else(|| limit.saturating_mul(16));
            if let Some(budget) = validity_bucket_budget {
                query.validity_bucket_budget = budget;
            }
            query.cursor = cursor.as_deref().map(QueryCursor::decode).transpose()?;
            query.issued_after_ms = issued_after_ms;
            query.issued_before_ms = issued_before_ms;
            query.expires_after_ms = expires_after_ms;
            query.expires_before_ms = expires_before_ms;
            query.valid_at_ms = valid_at_ms;
            let page = index.query(&query)?;
            println!(
                "{}",
                serde_json::to_string(&JsonPage {
                    results: &page.results,
                    next_cursor: page.next_cursor.map(|cursor| cursor.encode()),
                    postings_scanned: page.postings_scanned,
                    validity_buckets_checked: page.validity_buckets_checked,
                    validity_buckets_skipped: page.validity_buckets_skipped,
                    truncated: page.truncated,
                })?
            );
        }
    }
    Ok(())
}

/// Sibling of the primary directory, so repeat follower opens reuse their
/// cached manifest state instead of rebuilding it per query.
fn follower_path(database: &Path) -> PathBuf {
    let mut path = database.as_os_str().to_owned();
    path.push(".follower");
    PathBuf::from(path)
}

async fn fetch_registry() -> certrax::Result<certrax::Registry> {
    RegistryClient::browser_defaults(http_client()?)?
        .fetch()
        .await
}

fn http_client() -> certrax::Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(concat!("certrax/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .pool_max_idle_per_host(32)
        .build()
        .map_err(|error| certrax::Error::Http(format!("build HTTP client: {error}")))
}

fn rfc_client(registry: &certrax::Registry, log_id: LogId) -> certrax::Result<Arc<Rfc6962Client>> {
    rfc_client_with_http(registry, log_id, http_client()?)
}

fn rfc_client_with_http(
    registry: &certrax::Registry,
    log_id: LogId,
    http: reqwest::Client,
) -> certrax::Result<Arc<Rfc6962Client>> {
    let descriptor = registry.logs.get(&log_id).ok_or_else(|| {
        certrax::Error::Registry(format!("LogID {log_id} is absent from browser registries"))
    })?;
    Ok(Arc::new(Rfc6962Client::from_descriptor(
        http, descriptor, None,
    )?))
}

fn static_client(
    registry: &certrax::Registry,
    log_id: LogId,
) -> certrax::Result<Arc<StaticCtClient>> {
    static_client_with_http(registry, log_id, http_client()?)
}

fn static_client_with_http(
    registry: &certrax::Registry,
    log_id: LogId,
    http: reqwest::Client,
) -> certrax::Result<Arc<StaticCtClient>> {
    let descriptor = registry.logs.get(&log_id).ok_or_else(|| {
        certrax::Error::Registry(format!("LogID {log_id} is absent from browser registries"))
    })?;
    Ok(Arc::new(StaticCtClient::from_descriptor(
        http, descriptor, None,
    )?))
}

fn parse_log_id(value: &str) -> certrax::Result<LogId> {
    let bytes = hex::decode(value).or_else(|_| {
        base64::engine::general_purpose::STANDARD
            .decode(value)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(value))
    });
    let bytes = bytes.map_err(|error| {
        certrax::Error::Registry(format!("invalid hex/base64 LogID {value:?}: {error}"))
    })?;
    let bytes: [u8; 32] = bytes.try_into().map_err(|bytes: Vec<u8>| {
        certrax::Error::Registry(format!(
            "LogID has {} decoded bytes, expected 32",
            bytes.len()
        ))
    })?;
    Ok(LogId::from_bytes(bytes))
}

fn spawn_stream_progress_reporter(
    index: RocksIndex,
    log_ids: Vec<LogId>,
    rfc_streams: usize,
    static_streams: usize,
    fetch_gate: certrax::GlobalFetchConcurrency,
    mut shutdown: watch::Receiver<bool>,
) {
    eprintln!(
        "starting {} streams ({rfc_streams} RFC 6962, {static_streams} static CT); progress every {}s; Ctrl-C requests resumable shutdown",
        log_ids.len(),
        STREAM_PROGRESS_INTERVAL.as_secs()
    );
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(STREAM_PROGRESS_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut previous = None;
        loop {
            if *shutdown.borrow() {
                return;
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
                _ = interval.tick() => {
                    let index = index.clone();
                    let ids = log_ids.clone();
                    let snapshot = tokio::task::spawn_blocking(move || {
                        let progress = ids.into_iter()
                            .map(|log_id| index.ingestion_progress(log_id))
                            .collect::<certrax::Result<Vec<_>>>()?;
                        Ok::<_, certrax::Error>((progress, index.storage_metrics()?))
                    })
                    .await;
                    match snapshot {
                        Ok(Ok((progress, storage))) => {
                            print_stream_progress(&progress, &storage, &fetch_gate, &mut previous);
                        }
                        Ok(Err(error)) => eprintln!("progress unavailable: {error}"),
                        Err(error) => eprintln!("progress worker failed: {error}"),
                    }
                }
            }
        }
    });
}

fn print_stream_progress(
    progress: &[certrax::LogIngestionProgress],
    storage: &certrax::StorageMetrics,
    fetch_gate: &certrax::GlobalFetchConcurrency,
    previous: &mut Option<(std::time::Instant, u128, u128)>,
) {
    let mut downloading = 0_usize;
    let mut verifying = 0_usize;
    let mut promoting = 0_usize;
    let mut polling = 0_usize;
    let mut staged = 0_u128;
    let mut durable = 0_u128;
    let mut target = 0_u128;
    let mut skipped = 0_u128;
    for log in progress {
        staged += u128::from(log.staged_entries.saturating_sub(log.start_leaf));
        durable += u128::from(log.durable_entries.saturating_sub(log.start_leaf));
        target += u128::from(log.target_entries.saturating_sub(log.start_leaf));
        skipped += u128::from(log.start_leaf);
        if !log.has_staging {
            polling += 1;
        } else if log.staged_entries < log.target_entries {
            downloading += 1;
        } else if !log.root_verified {
            verifying += 1;
        } else if log.durable_entries < log.target_entries {
            promoting += 1;
        } else {
            polling += 1;
        }
    }
    let now = std::time::Instant::now();
    let (fetch_rate, index_rate) = previous.map_or((0.0, 0.0), |(time, fetched, indexed)| {
        let seconds = now.duration_since(time).as_secs_f64().max(f64::EPSILON);
        (
            staged.saturating_sub(fetched) as f64 / seconds,
            durable.saturating_sub(indexed) as f64 / seconds,
        )
    });
    *previous = Some((now, staged, durable));
    let debt: u128 = storage
        .column_families
        .iter()
        .map(|cf| u128::from(cf.pending_compaction_bytes))
        .sum();
    let (active, rate_limits, timeouts) = fetch_gate.metrics();
    eprintln!(
        "progress: logs={} downloading={downloading} verifying={verifying} promoting={promoting} polling={polling} fetched={staged}/{target} ({:.2}%) indexed={durable}/{target} ({:.2}%) fetched/s={fetch_rate:.0} indexed/s={index_rate:.0} skipped={skipped} active_ranges={active}/{} retry429={rate_limits} retry_timeout={timeouts} compaction_gib={:.2} db_stopped={} db_limit_bps={}",
        progress.len(),
        progress_percent(staged, target),
        progress_percent(durable, target),
        fetch_gate.maximum(),
        debt as f64 / (1024.0 * 1024.0 * 1024.0),
        storage.write_stopped,
        storage.delayed_write_rate,
    );
}

fn progress_percent(value: u128, target: u128) -> f64 {
    if target == 0 {
        0.0
    } else {
        100.0 * value as f64 / target as f64
    }
}

async fn run_rfc_streams(
    clients: Vec<Arc<Rfc6962Client>>,
    index: RocksIndex,
    config: BackfillConfig,
) -> certrax::Result<()> {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    forward_shutdown_signal(shutdown_tx.clone());
    spawn_stream_progress_reporter(
        index.clone(),
        clients.iter().map(|client| client.log_id()).collect(),
        clients.len(),
        0,
        config.global_fetch_concurrency.clone(),
        shutdown_rx.clone(),
    );

    let mut workers = JoinSet::new();
    for client in clients {
        let log_id = client.log_id();
        let index = index.clone();
        let config = config.clone();
        let shutdown = shutdown_rx.clone();
        workers.spawn(async move {
            (
                log_id,
                stream_rfc6962(client, index, config, shutdown).await,
            )
        });
    }
    drop(shutdown_rx);

    let mut failures = Vec::new();
    while let Some(joined) = workers.join_next().await {
        match joined {
            Ok((_, Ok(()))) => {}
            Ok((log_id, Err(error))) => {
                eprintln!("stream failed: {log_id}: {error}");
                failures.push(format!("{log_id}: {error}"));
            }
            Err(error) => {
                eprintln!("stream worker failed: {error}");
                failures.push(format!("worker: {error}"));
            }
        }
        if workers.is_empty() {
            let _ = shutdown_tx.send(true);
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(certrax::Error::SourceProtocol(format!(
            "RFC streams exited with errors: {}",
            failures.join("; ")
        )))
    }
}

async fn run_static_streams(
    clients: Vec<Arc<StaticCtClient>>,
    index: RocksIndex,
    config: BackfillConfig,
) -> certrax::Result<()> {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    forward_shutdown_signal(shutdown_tx.clone());
    spawn_stream_progress_reporter(
        index.clone(),
        clients.iter().map(|client| client.log_id()).collect(),
        0,
        clients.len(),
        config.global_fetch_concurrency.clone(),
        shutdown_rx.clone(),
    );

    let mut workers = JoinSet::new();
    for client in clients {
        let log_id = client.log_id();
        let index = index.clone();
        let config = config.clone();
        let shutdown = shutdown_rx.clone();
        workers.spawn(async move {
            (
                log_id,
                stream_static_ct(client, index, config, shutdown).await,
            )
        });
    }
    drop(shutdown_rx);

    let mut failures = Vec::new();
    while let Some(joined) = workers.join_next().await {
        match joined {
            Ok((_, Ok(()))) => {}
            Ok((log_id, Err(error))) => {
                eprintln!("stream failed: {log_id}: {error}");
                failures.push(format!("{log_id}: {error}"));
            }
            Err(error) => {
                eprintln!("stream worker failed: {error}");
                failures.push(format!("worker: {error}"));
            }
        }
        if workers.is_empty() {
            let _ = shutdown_tx.send(true);
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(certrax::Error::SourceProtocol(format!(
            "static CT streams exited with errors: {}",
            failures.join("; ")
        )))
    }
}

async fn run_mixed_streams(
    rfc_clients: Vec<Arc<Rfc6962Client>>,
    static_clients: Vec<Arc<StaticCtClient>>,
    index: RocksIndex,
    config: BackfillConfig,
) -> certrax::Result<()> {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    forward_shutdown_signal(shutdown_tx.clone());
    let rfc_count = rfc_clients.len();
    let static_count = static_clients.len();
    let log_ids = rfc_clients
        .iter()
        .map(|client| client.log_id())
        .chain(static_clients.iter().map(|client| client.log_id()))
        .collect();
    spawn_stream_progress_reporter(
        index.clone(),
        log_ids,
        rfc_count,
        static_count,
        config.global_fetch_concurrency.clone(),
        shutdown_rx.clone(),
    );

    let mut workers = JoinSet::new();
    for client in rfc_clients {
        let log_id = client.log_id();
        let index = index.clone();
        let config = config.clone();
        let shutdown = shutdown_rx.clone();
        workers.spawn(async move {
            (
                "rfc6962",
                log_id,
                stream_rfc6962(client, index, config, shutdown).await,
            )
        });
    }
    for client in static_clients {
        let log_id = client.log_id();
        let index = index.clone();
        let config = config.clone();
        let shutdown = shutdown_rx.clone();
        workers.spawn(async move {
            (
                "static-ct",
                log_id,
                stream_static_ct(client, index, config, shutdown).await,
            )
        });
    }
    drop(shutdown_rx);

    let mut failures = Vec::new();
    while let Some(joined) = workers.join_next().await {
        match joined {
            Ok((_, _, Ok(()))) => {}
            Ok((protocol, log_id, Err(error))) => {
                eprintln!("stream failed: {protocol}/{log_id}: {error}");
                failures.push(format!("{protocol}/{log_id}: {error}"));
            }
            Err(error) => {
                eprintln!("stream worker failed: {error}");
                failures.push(format!("worker: {error}"));
            }
        }
        if workers.is_empty() {
            let _ = shutdown_tx.send(true);
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(certrax::Error::SourceProtocol(format!(
            "registry-selected streams exited with errors: {}",
            failures.join("; ")
        )))
    }
}

fn forward_shutdown_signal(sender: watch::Sender<bool>) {
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        eprintln!("shutdown requested; preserving resumable staging state...");
        let _ = sender.send(true);
    });
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
        } else {
            let _ = tokio::signal::ctrl_c().await;
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_at_head_is_explicit_and_only_available_on_stream_commands() {
        for command in ["stream-rfc", "stream-static", "stream-registry"] {
            let selector = if command == "stream-registry" {
                "--state"
            } else {
                "--log-id"
            };
            for enabled in [false, true] {
                let mut args = vec!["certrax", command, selector, "usable"];
                if enabled {
                    args.push("--start-at-head");
                }
                let cli = Cli::try_parse_from(args).unwrap();
                let (start, arguments) = match cli.command {
                    Command::StreamRfc {
                        start_at_head,
                        backfill,
                        ..
                    }
                    | Command::StreamStatic {
                        start_at_head,
                        backfill,
                        ..
                    }
                    | Command::StreamRegistry {
                        start_at_head,
                        backfill,
                        ..
                    } => (start_at_head, backfill),
                    _ => panic!("unexpected command"),
                };
                assert_eq!(streaming_config(arguments, start).start_at_head, enabled);
            }
        }
        assert!(
            Cli::try_parse_from(["certrax", "backfill-rfc", "log", "--start-at-head"]).is_err()
        );
    }

    #[test]
    fn storage_cli_preserves_sync_and_maps_independent_batch_limits() {
        let cli = Cli::try_parse_from([
            "certrax",
            "stream-registry",
            "--state",
            "usable",
            "--range-entries",
            "256",
            "--commit-batch-entries",
            "8192",
            "--commit-batch-mib",
            "8",
            "--write-buffer-mib",
            "2048",
            "--staging-write-buffer-mib",
            "512",
            "--db-max-open-files",
            "4096",
        ])
        .unwrap();
        let storage = cli.storage.index_config().unwrap();
        assert!(storage.durable_writes);
        assert_eq!(storage.write_buffer_bytes, 2 * 1024 * 1024 * 1024);
        assert_eq!(storage.staging_write_buffer_bytes, 512 * 1024 * 1024);
        assert_eq!(storage.max_open_files, 4096);
        let Command::StreamRegistry { backfill, .. } = cli.command else {
            panic!("wrong command")
        };
        let config = BackfillConfig::from(backfill);
        assert_eq!(config.range_entries, 256);
        assert_eq!(config.commit_batch_entries, 8192);
        assert_eq!(config.commit_batch_bytes, 8 * 1024 * 1024);
    }

    #[test]
    fn relaxed_durability_requires_explicit_flag_and_zero_budgets_are_rejected() {
        let cli = Cli::try_parse_from(["certrax", "--relaxed-durability", "init"]).unwrap();
        assert!(!cli.storage.index_config().unwrap().durable_writes);
        for flag in [
            "--write-buffer-mib",
            "--block-cache-mib",
            "--staging-write-buffer-mib",
            "--staging-sst-mib",
            "--db-background-threads",
            "--db-max-open-files",
        ] {
            let cli = Cli::try_parse_from(["certrax", flag, "0", "init"]).unwrap();
            assert!(cli.storage.index_config().is_err(), "accepted {flag}=0");
        }
    }
}
