# Benchmark evidence

These measurements are observations, not extrapolated service guarantees.

## Environment

- Date: 2026-07-13
- CPU: Apple M4 Max, 16 logical CPUs
- RAM: 137,438,953,472 bytes (128 GiB)
- OS: macOS 27.0, build 26A5378j
- Rust: `rustc 1.99.0-nightly (77cf889bc 2026-07-12)`
- Storage device/model: unknown; benchmark database was under `/tmp`
- RocksDB: 10.4.2 through `rocksdb` crate 0.24.0
- Query cache state: labeled per run; the OS cache was not explicitly evicted
- Durability during synthetic load: WAL enabled, `sync=false`

## Synthetic ten-million-certificate run

Command:

```sh
cargo run --release --bin certrax-bench -- \
  --database /tmp/certrax-bench-seek-10m-20260713 \
  --certificates 10000000 --query-iterations 1000 \
  --batch-entries 16384 --adversarial-scan-budget 10000
```

The generator created 10,000,000 certificates, 40,000,000 exact/suffix
postings, and 70,000,002 total RocksDB keys. Measurements were taken after a
synchronous memtable flush while 187,439,514 bytes of compaction debt remained.

| Metric | Result |
|---|---:|
| Ingest elapsed | 76.471790542 s |
| Ingest throughput | 130,767 certificates/s |
| Live SST bytes | 3,579,304,208 bytes |
| Estimated live logical data | 2,727,687,812 bytes |
| Exact p50 / p95 / p99 / maximum | 34 / 150 / 184 / 908 µs |
| `*.example.com`, 100 results | 91 / 108 / 170 / 400 µs |
| Historical `valid_at`, 100 results | 304 / 365 / 442 / 726 µs |
| Expired-heavy, 10,000 postings scanned | 1,116 / 1,186 / 1,246 / 1,367 µs |
| Block-cache capacity / use / pinned | 268,435,456 / 261,030,436 / 29,608,393 bytes |

The synthetic live-SST ratio and its algebraic same-shape scaling identity are:

```text
3,579,304,208 bytes / 10,000,000 certificates
= 357.9304208 bytes/certificate

357.9304208 bytes/certificate × 1,000,000,000 certificates
= 357,930,420,800 bytes = 357.930 GB = 333.349 GiB
```

The second line applies only to the identical minimal-DER generator under
linear scaling. Its systematic error for public CT data is unknown because SAN
multiplicity, DER/chain size, issuer reuse, compression, and compaction state
differ. Latencies use an integer-microsecond timer, giving 1 µs reporting
resolution; the 1,000-sample empirical percentiles have no computed confidence
interval and run-to-run error is unknown.

## Superseded ten-million daily-synopsis experiment

The preserved ten-million database predated the daily suffix-validity
synopsis. An intermediate daily-only implementation rebuilt it and then
measured a fresh process. The final implementation uses the hierarchy measured
in the next section.

```sh
target/release/certrax-bench \
  --database /tmp/certrax-bench-seek-10m-20260713 \
  --certificates 10000000 --query-iterations 1000 \
  --adversarial-scan-budget 10000 --reuse-existing \
  --rebuild-validity-summaries
```

The offline reconstruction scanned 30,000,000 authoritative suffix postings in
3.627647792 s (8,269,822 postings/s), wrote 119,016 domain/day summaries, and
published the ready marker after the final batch. The summary CF occupied
2,007,095 live SST bytes. Telemetry reported 70,119,019 estimated total keys,
zero pending compaction bytes, and 3,549,383,643 total live SST bytes, so the
synopsis represented:

```text
2,007,095 bytes / 3,549,383,643 bytes × 100 = 0.05655%
```

The post-compaction, synopsis-inclusive same-shape identity is:

```text
3,549,383,643 bytes / 10,000,000 certificates
= 354.9383643 bytes/certificate

354.9383643 bytes/certificate × 1,000,000,000 certificates
= 354,938,364,300 bytes = 354.938 GB = 330.562 GiB
```

It inherits the same unknown public-CT systematic error as the earlier
extrapolation and is not a capacity guarantee.

The first measurement used a newly allocated 256 MiB RocksDB block cache. The
OS cache was uncontrolled, and rebuilding had sequentially read the suffix CF,
so this is not a storage-cold result.

| Metric | p50 / p95 / p99 / maximum |
|---|---:|
| Exact | 282 / 501 / 2,112 / 4,106 µs |
| `*.example.com`, 100 results | 100 / 119 / 143 / 9,483 µs |
| Historical `valid_at`, 100 results | 318 / 394 / 454 / 10,070 µs |
| Expired-heavy validity | 289 / 318 / 369 / 423 µs |

After 2,000 unrecorded iterations of each query distribution, 2,000 measured
iterations produced:

| Metric | p50 / p95 / p99 / maximum |
|---|---:|
| Exact | 14 / 132 / 155 / 214 µs |
| `*.example.com`, 100 results | 88 / 100 / 122 / 191 µs |
| Historical `valid_at`, 100 results | 287 / 348 / 414 / 3,118 µs |
| Expired-heavy validity | 280 / 302 / 311 / 334 µs |

The expired-heavy query checked and skipped 116 day summaries and scanned zero
postings. Its warmed p99 decreased from 1,246 µs for 10,000 rejected postings
to 311 µs, a 75.04% decrease. This comparison changes both the algorithm and
the compaction/cache state; it is not an isolated causal estimate.

## Thirty-million hierarchy falsification and replacement

The daily-only implementation was next ingested at three times the prior
cardinality:

```sh
target/release/certrax-bench \
  --database /tmp/certrax-bench-validity-30m-20260713 \
  --certificates 30000000 --batch-entries 16384 \
  --query-warmup-iterations 2000 --query-iterations 2000
```

It produced 30,000,000 certificates, 120,000,000 postings, and approximately
210 million RocksDB keys in 318.827631084 s (94,095 certificates/s). Exact and
broad-suffix p99 remained 111 µs and 168 µs, respectively. The longer synthetic
time axis required 348 daily checks: expired-heavy p99 was 1,874 µs, and
historical-valid p99 was 1,105 µs. This falsified daily-only synopsis scaling.

The replacement synopsis uses 1-, 32-, 1,024-, and 32,768-day levels. A
single-pass offline rebuild and warmed measurement used:

```sh
target/release/certrax-bench \
  --database /tmp/certrax-bench-validity-30m-20260713 \
  --certificates 30000000 --reuse-existing \
  --rebuild-validity-summaries \
  --query-warmup-iterations 2000 --query-iterations 2000
```

Reconstruction scanned 90,000,000 suffix postings in 14.945929375 s
(6,021,706 postings/s) and wrote 372,438 hierarchical summaries. Telemetry
reported approximately 210,372,442 keys, 10,669,870,745 live SST bytes, zero
pending compaction bytes, and 6,221,611 synopsis bytes:

```text
6,221,611 bytes / 10,669,870,745 bytes × 100 = 0.058310%
```

| Metric | p50 / p95 / p99 / maximum |
|---|---:|
| Exact | 12 / 20 / 30 / 48 µs |
| `*.example.com`, 100 results | 85 / 94 / 130 / 183 µs |
| Historical `valid_at`, 100 results | 121 / 135 / 213 / 1,863 µs |
| Expired-heavy validity | 12 / 13 / 16 / 19 µs |

The expired-heavy query checked two summaries, skipped one enclosing range,
and scanned zero postings. Relative to the daily-only run, expired-heavy p99
decreased by 99.15%. The post-compaction same-shape storage identity is:

```text
10,669,870,745 bytes / 30,000,000 certificates
= 355.6623582 bytes/certificate

355.6623582 bytes/certificate × 1,000,000,000 certificates
= 355,662,358,200 bytes = 355.662 GB = 331.236 GiB
```

This extrapolation retains unknown public-CT systematic error and does not
establish latency or capacity at one billion certificates.

## RocksDB work-counter scaling audit

The benchmark now enables RocksDB `PerfContext` count statistics only after
all timed query series, then emits raw thread-local counters for each query
distribution. Instrumentation therefore does not affect the reported latency
samples. The profiles are cache-warmed observations: they run in the same
process after the timed queries, and neither the RocksDB nor OS cache is
evicted. A RocksDB block read can still be satisfied by the OS page cache and
is not evidence of a physical device I/O.

The preserved one-million and thirty-million hierarchy databases were measured
with 2,000 warmup and 2,000 measured/profiled queries per principal
distribution (100 expired-heavy queries):

```sh
target/release/certrax-bench \
  --database /tmp/certrax-bench-hierarchy-concurrent-weighted-1m-20260713 \
  --certificates 1000000 --reuse-existing \
  --query-warmup-iterations 2000 --query-iterations 2000

target/release/certrax-bench \
  --database /tmp/certrax-bench-validity-30m-20260713 \
  --certificates 30000000 --reuse-existing \
  --query-warmup-iterations 2000 --query-iterations 2000
```

Normalized counts are exact raw totals divided by their respective query
counts:

| Query / counter per query | 1,000,000 certificates | 30,000,000 certificates |
|---|---:|---:|
| Exact: user-key comparisons | 23.8065 | 38.1240 |
| Exact: child seeks | 3.0000 | 6.0000 |
| Exact: block-cache hits | 3.0240 | 8.2205 |
| Exact: RocksDB block reads | 0 | 0.0450 |
| Exact: block-read bytes | 0 B | 1,006.3835 B |
| Broad suffix: user-key comparisons | 1,194.0000 | 1,298.0000 |
| Broad suffix: child seeks | 3.0000 | 7.0000 |
| Broad suffix: RocksDB block reads | 0 | 0.0020 |
| Historical-valid suffix: user-key comparisons | 1,134.0000 | 1,818.0000 |
| Historical-valid suffix: child seeks | 3.0000 | 7.0000 |
| Historical-valid suffix: RocksDB block reads | 0 | 0.0015 |
| Expired-heavy suffix: user-key comparisons | 98.0000 | 199.0000 |
| Expired-heavy suffix: child seeks | 6.0000 | 14.0000 |
| Expired-heavy suffix: RocksDB block reads | 0 | 0 |

The corresponding warmed p99 values were 13/100/107/14 µs at one million and
23/112/190/16 µs at thirty million for exact, broad suffix,
historical-valid suffix, and expired-heavy suffix queries, respectively. Work
is not strictly cardinality-constant: additional LSM files/levels increased
child seeks and comparisons. Posting scans remained fixed at the configured
1/100/100/0 bounds, and the thirty-million broad suffix profile averaged
0.002 RocksDB block reads per query. These observations strengthen the
mechanistic evidence but do not extrapolate the LSM shape to one billion
certificates.

## Concurrent ingestion and queries

The final benchmark uses a bounded deterministic pseudo-random reservoir per
reader; percentiles weight each reader stratum by its observed query count,
while the reported maximum is the maximum over every observation. No claim of
cryptographic randomness is made for the SplitMix64 sampling sequence.

```sh
target/release/certrax-bench \
  --database /tmp/certrax-bench-hierarchy-concurrent-weighted-1m-20260713 \
  --certificates 1000000 --batch-entries 8192 \
  --concurrent-query-workers 4 --concurrent-query-sample-cap 1000000 \
  --query-warmup-iterations 2000 --query-iterations 2000
```

| Metric | Result |
|---|---:|
| Ingest elapsed | 9.579000959 s |
| Ingest throughput with four readers | 104,395 certificates/s |
| Concurrent exact queries observed | 6,517,963 |
| Reservoir samples retained | 1,000,000 |
| Concurrent exact p50 / p95 / p99 / maximum | 5 / 8 / 12 / 1,942 µs |
| Post-ingest exact p50 / p95 / p99 / maximum | 7 / 9 / 13 / 50 µs |
| Post-ingest suffix p50 / p95 / p99 / maximum | 79 / 90 / 97 / 231 µs |
| Post-ingest historical-valid p50 / p95 / p99 / maximum | 85 / 97 / 109 / 189 µs |
| Expired-heavy, 2 checks / 1 range skipped / 0 postings | 6 / 7 / 7 / 10 µs |

The concurrent p99 remained below 1 ms, but the 1.942 ms maximum falsifies a
claim that every query completed within 1 ms during this run. No confidence
interval was computed for the weighted reservoir percentiles.

## Earlier synthetic one-million-certificate run

Command:

```sh
cargo run --release --bin certrax-bench -- \
  --database /tmp/certrax-bench-1m-20260713 \
  --certificates 1000000 --query-iterations 2000 --batch-entries 8192
```

Each generated certificate has one unique four-label SAN. Consequently each
certificate produces one exact posting and three proper-suffix postings. DER
and raw leaf payloads are deliberately minimal, so disk size is not
representative of public CT certificates.

| Metric | Result |
|---|---:|
| Certificates | 1,000,000 |
| Ingest elapsed | 7.289401833 s |
| Ingest throughput | 137,185 certificates/s |
| Database size reported by `du -sh` | 820 MiB |
| Exact query p50 / p95 / p99 / maximum | 9 / 13 / 21 / 136 µs |
| `*.example.com`, 100 results, p50 / p95 / p99 / maximum | 72 / 78 / 100 / 212 µs |

The database-size ratio is approximately 860 bytes per synthetic certificate:

```text
820 MiB × 1,048,576 bytes/MiB ÷ 1,000,000 certificates
= 859.8 bytes/certificate
```

This ratio cannot be applied to public CT data without measuring real DER,
chain evidence, SAN multiplicity/depth, staging, compaction, and issuer reuse.

## Live static-CT integration

The browser-listed IPng `Halloumi2027h2` static log was independently probed and
then backfilled from leaf zero into a fresh database.

| Metric | Result |
|---|---:|
| Signed checkpoint size | 13,885 leaves |
| Ranges completed | 14 |
| Root-verified leaves promoted | 13,885 |
| Database size after issuer caching | 34 MiB |
| Example exact query | `flowers-to-the-world.com` |

The live query returned SHA-256 certificate identities and monotonically
descending `notBefore` values. The run exercised registry reconciliation,
checkpoint signature verification, gzip-capable HTTP, full/partial data tiles,
leaf-index extensions, compact-frontier root reconstruction, X.509 SAN and
validity extraction, issuer fingerprint validation, atomic promotion, and the
ordered exact/suffix indexes.

A second fresh backfill used external SST promotion with 8 MiB sort memory and
4 MiB target SST size. It committed the same 13,885 leaves in 14 ranges. The
final database reported 69,411 keys, 34,834,147 live SST bytes, and zero pending
compaction bytes; the exact query returned ten correctly ordered results. The
bulk generation directory was empty after atomic finalization.

## Live RFC 6962 integration

The browser-listed DigiCert `Wyvern2027h1` log was probed using LogID
`001a5d1a1c2d9375b6485578f82f71a1ae6eef397d297c8ae3157bcadee1a01e`.
The STH signature for tree size 40,225,229 was verified. Leaf 40,225,228 was
then fetched using `get-entry-and-proof`; its audit path verified against that
STH root. The decoded precertificate contained two dNSNames and certificate
identity `SHA-256(DER) =
5bb4f671bc7ef34974ad80ef48c278b885907206666a2c841ce907c286cda037`.

## Live registry integration

On 2026-07-13, the default fetch verified Chrome's detached v3-list signature,
validated every published LogID as `SHA-256(SPKI)`, parsed Apple independently,
and reconciled 174 unique LogIDs: 137 RFC 6962 and 37 static-CT. No LogID was
published as both protocol types in that snapshot.

The registry selector was independently exercised with Chrome, `usable`, both
protocols, and a deterministic five-log cap. It returned five logs: two RFC
6962 and three static-CT. No stream workers were started in `--list-only` mode.

## Scheduler-bound falsification

The initial scheduler limited active tasks but did not include completed
out-of-order ranges in its scheduling decision. A permanently slow earliest
range could therefore allow later completions to advance `next_unscheduled`
through the entire tree and grow the pending map to `O(N)` leaves. This
contradicted the documented `O(c × b)` bound.

Both the generic/static and staged RFC schedulers now cap the exclusive
scheduled position at:

```text
min(tree_size, next_commit + range_entries × max_in_flight_ranges)
```

Adversarial tests hold leaf range `[0, 5)` while `[5, 10)`, `[10, 15)`, and
`[15, 20)` finish, with `range_entries = 5`, `max_in_flight_ranges = 4`, and a
100-leaf target. After allowing the scheduler to run, the maximum requested end
remains exactly 20 for each implementation. Releasing the first range then
allows both backfills to reach leaf 100. Saturating-arithmetic tests cover a
frontier near `u64::MAX`. The proven bound counts leaves; retained bytes remain
dependent on encoded leaf sizes and the number of simultaneously selected
logs.

## Falsification boundaries

- No billion-certificate corpus has been loaded. The largest measured workload
  contains 30,000,000 certificates, 120,000,000 postings, and approximately
  210,372,442 database keys; billion-cardinality latency remains unverified.
- Warm-cache microsecond results and the fresh-block-cache observation do not
  bound cold random-I/O latency because the OS cache was not evicted.
- Synthetic DER and leaf bytes substantially understate real storage.
- Sustained synthetic ingestion with four exact-query clients was measured at
  one million certificates, not at ten million or one billion. Compaction work
  was not instrumented separately from that run.
- An unselective validity predicate can consume either `scan_budget` or
  `validity_bucket_budget`; the response is explicitly truncated and advances
  a continuation cursor rather than violating bounded query work.
