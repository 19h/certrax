# Throughput investigation — 2026-09-14

The current bottleneck is a combination of storage work, application
serialization, and buffering. Raising HTTP concurrency alone does not address
it. This investigation inspected the running process and its RocksDB log,
sampled CPU execution, and tested changes against isolated databases. It did
not restart the live ingestion process or change the pool configuration.

## Evidence from the running workload

The selected target is about **51.68 billion CT leaves**, not unique
certificates. A certificate can appear in several logs. Downloaded staging
advanced substantially while the indexed count barely changed because this
implementation authenticates a complete target generation before promotion.
The frequent `promoting` status also included empty generations from already
caught-up logs.

Observed on PID 250941, with 4,096 entries/range, 16 ranges/log and 128 global
active ranges:

| Observation | Implication |
|---|---|
| Around two CPU cores used by Certrax, out of 16 available | More network workers are not sufficient evidence of a CPU scaling opportunity |
| About 25 GiB resident process memory | Pending responses already have substantial memory cost |
| `dpool` scrub still active | The workload competes with pool maintenance |
| Approximately 305.6 GiB staging SSTs and 5,443 staging files at one statistics snapshot | The temporary corpus is already a substantial LSM workload |
| 778.89 GiB cumulative compaction writes; 670.90 GiB reads | Staging rewrites full payloads before those payloads ever reach the searchable index |
| 345.80 GiB cumulative WAL bytes; 50K writes and 50K syncs | No WAL sync amortization across writes in that snapshot |
| 222.9 seconds cumulative RocksDB stall, 4.1% of elapsed time | Write stalls occurred, but do not alone explain all elapsed time |
| Approximately 46–63 GB estimated pending compaction bytes across samples | Additional ingestion can accumulate work faster than storage retires it |
| 14.46% of sampled cycles in compaction-thread LZ4 compression; 2.56% in decompression | Reducing repeated compaction/compression work matters |
| 1.79% of sampled cycles in the fallback CRC32 implementation | Native CPU builds are worth a separate experiment, with a limited expected contribution from this function alone |

RocksDB statistics above label binary GiB as `GB`. CPU percentages are from an
eight-second, 99 Hz `perf` sample with 2,102 samples; they describe CPU execution,
not where blocked threads spent elapsed time. Different observations were
taken at different moments. The host and production workload remained active
during the synthetic benchmarks.

## Changes implemented

1. **No writes for unchanged anchored heads.** The old path created a staging
   record, verified it, and deleted the staging range on every poll, even for
   an empty generation. This consumed synchronization work and introduced
   unnecessary range tombstones. Repeated matching heads now return without
   fetching or writing. A regression test checks the database sequence number;
   same-size conflicting roots remain rejected.
2. **Concurrent staging across logs.** Staging takes a shared writer gate and
   one of 256 log lock stripes. Same-log compare-and-write remains serialized;
   promotion, registry mutations, generation changes, and maintenance retain
   exclusive access. Hashing and serialization can overlap across logs.
   RocksDB can group sufficiently small concurrent writes. Its default group
   limit is still 1 MiB; large batches do not automatically share one sync.
3. **Blocking lifecycle operations leave the async runtime.** Preparation,
   root verification, and abort operations run on blocking workers so waiting
   for the database writer does not occupy network runtime workers. Promotion
   and batch staging already used blocking workers.
4. **Separate HTTP ranges and commit batches.** Completed contiguous ranges
   are drained and opportunistically coalesced, with entry and approximate
   payload limits. No timer waits to fill a batch. Promotion separately obeys
   entry and encoded-byte caps. The original scheduling window remains bounded.
5. **Staging-specific RocksDB layout.** New staging files use 64 KiB blocks,
   partitioned indexes, a 256 MiB memtable target, four write buffers, and
   256 MiB SST targets. The aggregate memtable budget still applies. Larger
   blocks can share compression across entries instead of frequently storing
   one multi-KiB entry per block. Existing files remain readable and change
   only as normal writes/compactions replace them.
6. **Cheaper promotion reads and tile assembly.** Promotion scans have an upper
   iterator bound, 1 MiB readahead, and avoid filling the query block cache.
   Static tile assembly moves entries instead of deep-cloning each entry.
7. **Usable controls and telemetry.** CLI options expose cache, memtable, SST,
   descriptor and background-job budgets. Strict WAL synchronization remains
   the default; relaxed durability is explicit. Progress includes durable
   staging/index rates, active fetch permits, retried 429/timeouts, compaction
   debt and write backpressure. Worker failures print immediately.

The changes preserve the existing on-disk key and value formats and full-root
authentication requirement. Index promotion still takes the exclusive writer
gate. This patch does not establish concurrent index-promotion scalability.

Validation: `cargo test --release --all-targets` passes 67 tests; the expensive
staging benchmark is explicitly ignored by the regular suite and run
separately. `cargo clippy --all-targets -- -D warnings`, formatting, and patch
whitespace checks also pass. The added tests cover unchanged checkpoints,
conflicting roots, same-log concurrent staging, byte-limited staged reads,
independent CLI batch/storage limits, and explicit relaxed-durability selection.

## Measurements and reproducibility

The staging-only benchmark runs 16 logs, 16,384 entries per log, 256 entries per
batch, 4,096-byte leaf payloads and synchronous WAL writes. It verifies every
completed Merkle root, flushes the database, reopens it, and checks persisted
staging frontiers. Temporary databases are on `/tmp` (`/dev/md2`), not the
production ZFS dataset. HTTP, X.509 decoding, certificate indexing, and idle
polling are outside this benchmark.

| Fixture | Before | After | Change |
|---|---:|---:|---:|
| Repeated payloads within each log | 20,129 entries/s | 33,108 entries/s | 1.64× |
| Distinct pseudorandom prefix per leaf | 14,423 entries/s | 15,901 entries/s | 1.10× |

The repeated fixture contains 2 KiB of per-log pseudorandom bytes and 2 KiB of
zeros. It strongly favors shared-block compression: staging live SST bytes
after flush were 558,810,986 before and 44,411,735 after. Compaction was not
drained, so these are observations at the measurement boundary, not settled
storage ratios or public-CT capacity estimates.

Run the two fixtures independently:

```sh
cargo test --release --lib benchmark_concurrent_staging -- --ignored --nocapture
CERTRAX_BENCH_UNIQUE_PAYLOADS=1 cargo test --release --lib \
  benchmark_concurrent_staging -- --ignored --nocapture
```

The second mode generates a distinct pseudorandom 2 KiB prefix for every leaf,
retaining a zero-filled suffix. Generation is included in its ingest timing.
The baseline is commit `f44decd` with only the identical benchmark function
added. The isolated baseline checkout is `/tmp/certrax-throughput-baseline`.
Raw benchmark transcripts are under `/tmp/certrax-staging-*.log`; the CPU sample
is `/tmp/certrax-throughput-perf.data`. These synthetic results have no computed
confidence interval and are not a forecast of live CT throughput.

The less repetitive fixture is the stronger constraint on interpretation: it
improved by about 10%, not 64%. Repeated-payload compression accounts for a
substantial part of the first fixture's benefit. Neither fixture exercises
the removal of empty polling writes or the async lifecycle changes. Much
higher sustained throughput still requires addressing the larger storage and
pipeline architecture, then measuring the real workload.

## Operational tuning order

1. Compare several minutes with the scrub paused, then resume it. Keep the
   ingestion configuration unchanged during this comparison:
   `sudo zpool scrub -p dpool`, then `sudo zpool scrub dpool`. These commands
   preserve scrub progress. [OpenZFS scrub reference](https://openzfs.github.io/openzfs-docs/man/v2.0/8/zpool-scrub.8.html)
2. Restart with the new binary and the existing database. Measure sustained
   `fetched/s`, compaction debt, retries, and RSS for at least ten minutes.
   An initial burst is not sustained throughput. Existing compaction debt
   does not disappear when options change.
3. Test a 2 GiB aggregate write budget, 512 MiB staging memtables, and a
   512 MiB cache. These are experiment settings, not a hardware-derived
   optimum. Do not allocate most free memory to RocksDB: network queues, the
   ZFS ARC, compactions, and other host workloads also consume memory.
4. Raise the process descriptor limit before raising the table cache. The
   observed process soft limit was 1,024. `ulimit -n 8192` with
   `--db-max-open-files 4096` leaves capacity for sockets and other files.
5. Test fewer per-log ranges before increasing the global limit. At the
   current setting, `75 × 16 × 4096 = 4,915,200` leaves can be scheduled behind
   commit frontiers. At roughly 5 KB per leaf that is 24.6 GB of payload alone.
   Eight ranges/log halves this bound while still allowing up to 128 active
   ranges across the selected logs. The actual throughput effect must be
   measured; slow-frontier behavior matters.
6. Only increase active fetch concurrency when storage debt is stable, memory
   has headroom and throughput is network-limited. Increasing 429/timeouts is
   evidence to reduce load or fix request granularity, not to raise ceilings.

Example starting experiment after graceful shutdown:

```sh
ulimit -n 8192
./target/release/certrax --database ./certrax.db \
  --write-buffer-mib 2048 --staging-write-buffer-mib 512 \
  --block-cache-mib 512 --db-max-open-files 4096 \
  stream-registry --state usable --state qualified --state readonly \
  --api both --range-entries 4096 --commit-batch-entries 16384 \
  --commit-batch-mib 16 --in-flight-ranges 8 \
  --global-in-flight-ranges 128 --request-timeout-ms 30000 --poll-ms 2000
```

`--relaxed-durability` is a separate experiment if losing recent progress on a
host crash is acceptable. It keeps the WAL and atomic batches but omits
per-write synchronization. It does not eliminate compaction or authenticate
entries earlier. [RocksDB synchronous-write semantics](https://github.com/facebook/rocksdb/wiki/Basic-Operations#synchronous-writes)

## Larger opportunities, ranked

| Priority | Change | Why it could matter | Required validation |
|---|---|---|---|
| Highest architectural priority | Append-only per-log staging segments; keep frontiers/manifests in RocksDB | Full raw payloads would avoid repeated LSM compaction and could be deleted by segment after promotion | Crash ordering between segment sync and cursor publication, checksums, resume, partial segments, retention |
| High | Put the active staging/index workload on a dedicated SSD/NVMe data tier | The current main data vdev is RAIDZ2; NVMe log/cache/special devices do not automatically put every SST on NVMe | Sustained throughput and latency under compaction, capacity, endurance; the pool already has a mirrored NVMe SLOG |
| High | Authenticate bounded static tiles against signed checkpoints | Enables indexing verified ranges without waiting for a multi-billion-leaf generation | Tile hash paths, partial tiles, checkpoint consistency, malicious-root tests, compatibility with cursor/frontier semantics |
| High | Split raw CT evidence from deduplicated certificate material | Staging stores both raw leaf DER and decoded certificate DER; final evidence again carries raw leaves across logs | Exact raw-byte reconstruction or preserved immutable evidence, parser-version behavior, rejected/opaque entries |
| High when promotion becomes busy | Prepare certificate metadata outside the exclusive writer; batch metadata/DER lookups | Current promotion normalizes names and performs per-certificate reads while holding the writer | Duplicate DER and conflicting metadata, snapshot/compare semantics, concurrent query visibility |
| Medium | Tile-aware request scheduling, bounded tile parallelism, and issuer request coalescing | A 4,096-entry static range makes 16 serial data-tile requests; concurrent ranges can request the same uncached issuer | One shared request budget, operator limits, cancellation, partial tile fallback, no unbounded cache |
| Medium | A global retained-byte budget with reserved capacity for each commit frontier | Current global permits bound active fetches, not completed pending responses | Prove absence of deadlock when later ranges fill the budget before an earliest missing range |
| Medium | Application group-commit coordinator or a binding for a larger RocksDB write-group limit | Concurrent staging batches above RocksDB's 1 MiB default still need separate write groups | Bound group bytes/latency, propagate failures to every waiter, preserve per-log ordering and durability |
| Medium | Shard ingestion ownership across processes/disks | Can distribute hashing, staging and storage bandwidth beyond one database gate | Disjoint log ownership; separate DB directories; deduplication/query merging and cursor semantics |
| Experiment | Native CPU build and pipelined RocksDB writes | Can improve CRC/compression and overlap WAL/memtable work | Same-host controlled comparison; native binaries may not run on older CPUs |
| Experiment | Dedicated dataset with alternative record size/compression | Current dataset uses 1 MiB records and ZSTD while RocksDB uses LZ4 | Compare physical I/O, CPU, space and random reads; avoid changing the shared pool wholesale |

Static CT exposes hash tiles from which authentication paths can be built; the
incremental-verification proposal is a new implementation, not functionality
already supplied by this patch. [Static CT specification](https://github.com/C2SP/C2SP/blob/main/static-ct-api.md)

RocksDB tuning trades write, read and space amplification. Increasing stall
thresholds or disabling compaction can make short runs look faster while
accumulating an unsustainable backlog. Buffer/file sizes should be evaluated
under sustained load. [RocksDB tuning guide](https://github.com/facebook/rocksdb/wiki/RocksDB-Tuning-Guide)

ZFS record-size and compression changes likewise require workload-specific
measurement; smaller records increase metadata and can reduce space efficiency
on RAIDZ. [OpenZFS workload tuning](https://openzfs.github.io/openzfs-docs/Performance%20and%20Tuning/Workload%20Tuning.html)

At this corpus size, a useful capacity model must include staging, final raw
evidence, deduplicated DER, domain postings, compaction headroom, and any bulk
sort files. Multiplying 51.68 billion leaves by an illustrative 5 KB staging
record already gives about 258 TB of uncompressed logical staging data. This
is a scale illustration, not a physical-capacity forecast. The synthetic
certificate benchmark in BENCHMARKS.md cannot establish capacity or ingest
speed for this public corpus.
