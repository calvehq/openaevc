# 0029. Performance budgets and measurement methodology (PADR-15; plan §9.5, §18.2, §18.2.1)

- Status: **budgets provisionally approved by the owner (2026-11-28)**: startup ≤ 10 s and peak RSS ≤ 256 MiB at 100 000 packs. R-06 may be deferred **only** when repeatable benchmarks on the designated reference environment meet the budget. Those runs have not been made, so R-06 is **not** deferred yet. Full integrity verification is never removed. Reference environment (owner): a dedicated non-WSL Linux x86-64 host, ≥ 4 dedicated cores, 16 GiB RAM, local NVMe/ext4, with software and durability configuration fully recorded. Gate M6 stays NOT MET.
- Date: 2026-11-20
- Evidence: the O11 baseline, startup and D7 stall measurements (kept outside the repository)

## Context

Plan §18.2 lists provisional targets: an indexed first page ≤ 100 ms p95 and a common status read
≤ 150 ms p95 at L. They come from Calve INT-07, not from OpenAEVC profiling. §18.2.1 forbids
inventing numbers: each threshold must come from measurements recorded here. §9.1.1 and R-06
need a startup budget before any checkpoint-state commitment can be considered.

## Measurement host, and its limits

All figures come from one host: Intel i5-8300H (4 vCPUs under WSL2, Linux 6.6), release builds
(`cargo test --release`), SQLite data roots on the WSL2 virtual disk.

- **This host is not the "frozen reference environment"** that §9.5 and §18.2 require.
- **CPU.** Its CPU throughput is low: OpenSSL SHA-256 (Python `hashlib`) reaches 59–67 MB/s,
  where this CPU model typically does several hundred.
- **Disk.** It is often I/O-saturated by other jobs, with PSI `io some` 60–85 % during
  several runs (recorded per evidence file).
- **Use of the figures.** They are valid as **relative** baselines on this host (same build,
  same disk, same load class). They are not absolute budgets.
- **Owner decision.** Designating a reference environment is the owner's decision
  (PENDING_EXTERNAL).

## Measurements (§18.2.1 areas)

| Area | Measurement | Result | Source |
|---|---|---|---|
| Command overhead (no fsync) | whole command on the in-memory store, 200 samples | `CreateChangePack` as root p50 2.13 / p95 4.49 / p99 4.93 ms; as a delegated-grant holder p50 2.63 / p95 5.39 ms (authority-chain walk ≈ +0.5 ms p50); `SealChangePack` p50 2.46 ms; `GetChangePack` p50 0.67 ms | O11 extension run |
| Signature | Ed25519 over 1 KiB | sign p50 0.27 ms; `verify_strict` p50 0.44 ms | same |
| Encoding | canonical encode / SHA-256 against size | 1 KiB: 0.005 / 0.041 ms; 64 KiB: 0.036 / 2.49 ms; 1 MiB: 0.64 / 30.5 ms. SHA-256 (`sha2`, software, no SHA-NI) ≈ 33 MB/s on this host, about half of OpenSSL here | same |
| Effect admission | one `kv_set` through reference-kv (`validate_effect` + `apply_effect`, two process spawns) | ≈ 270 ms p50 (run with one effect 291 ms − run without 21 ms). After D7 the runtime lock is not held during these calls | same |
| Durable mutation | SQLite, `Durability::Full` | `CreateChangePack` p50 ≈ 62–68 ms, dominated by fsync on WSL2; multi-second p99 at 1 000 packs on both v0.1 and v0.2 (WAL checkpoints) | O11 baseline |
| Growth (D3) | 10 000 `CreateChangePack` commands | 10 000 request rows (one per command, pruned after the retention horizon); data root +46.3 MB (all packs, events, receipts and request rows, including WAL), ≈ 4.6 KB per command | O11 extension run |
| Event volume | canonical event bytes per command | 960 B mean (create/seal/create mix) | same |
| Receipt | canonical receipt object | 726–730 B | O11 baseline |
| Integrity check | full startup verification (journal + D11 state replay) | 1k / 10k / 100k packs: ≈ 36 ms / ≈ 0.43 s / 5.3–6.1 s; peak RSS 60.5 MB at 100k. v0.1 (chain only): 2.2 / 18.6 / 163 ms | startup measurements |
| Contention | another Namespace's query or command during a slow extension call | before D7: the whole remaining call (816–2 820 ms); after: 0.2–1.2 ms (baseline 0.2–1.1 ms) | D7 stall measurements |
| Lookups per query | — | **not measured** (needs store instrumentation; part of the derived-index work) | |
| Recovery scan with a crash backlog | — | **not measured** (startup above has no backlog) | |
| Large objects | peak RSS during chunked admission | 96 MiB admission: RSS +2 MiB; a 2^63-byte claim refused at decode with < 4 MiB growth. Exchange (Scenario K, 160 MiB growth bound): in-process SQLite 300 MiB profile +37 MiB; remote daemon +76 to +103 MiB at 24 and 300 MiB. Throughput is **not measured** | `chunked_rss.rs`; `scenario.k` |
| Indexed first page / status read at L | — | **not measured on the reference environment**. Supplemental hosted figures (2026-12-29) are in the later-status section below | `bench_queries.rs` |

## Proposed decision

1. **Durability is never traded for speed.** `Durability::Full` remains the default. Command
   latency is fsync-bound and is reported with its fsync cost, as §18.2 asks.
2. **Regression thresholds are relative and per area.** Comparisons use the same host and
   build profile, with ≥ 30 samples and ≥ 3 repeated runs. A change regresses an area when its
   p50 exceeds the recorded baseline by more than 1.5×, or its p99 by more than 2×, in the
   median of the repeated runs. Single runs on this host vary by up to about 2×
   (O11 baseline), so no single run decides. Absolute targets wait for the reference
   environment.
3. **Startup budget, which decides R-06.** Full verification from genesis must finish within
   **10 s at 100 000 packs** on the reference host, with peak RSS ≤ 256 MB. Measured here: 5.3–6.1 s
   and 60.5 MB, so it is within budget. R-06's checkpoint-state commitment is therefore
   **not adopted** (recommendation (b), defer). It is revisited only if a measurement
   exceeds the budget. Linear extrapolation to 1M packs (≈ 55 s) is not a measurement and
   decides nothing.
4. **Contention.** A slow extension call must not delay another Namespace's operations by more
   than their own baseline plus scheduling noise. The D7 benchmark is the guard
   (`bench_d7`, `concurrency.rs`, conformance `concurrency.query_during_extension_call`).
5. **Effect admission** is dominated by process spawn and extension work, not by the runtime.
   Its budget is the extension deadline (10 s default). The runtime's own share (≈ 2–3 ms per
   command on the in-memory store) is guarded by threshold 2.
6. **Provisional figures stay provisional.** The 100 ms first-page and 150 ms status-read
   targets cannot be confirmed or replaced until the derived index exists (O10 step B) and a
   reference environment is designated. Gate M6 depends on them and stays **NOT MET**.

## Consequences

- R-06 can be closed as "defer" if the owner accepts decision 3.
- The derived-index work must report scanned rows, cache hits, bytes and projection lag (§9.3),
  and measure first-page latency at L/XL against decision 6.
- The large-object RSS measurements are recorded above. Throughput on the reference
  environment is still to be measured.
- SHA-256 throughput bounds large-object admission (INV-053 re-hashes the content). At this
  host's 33 MB/s, a 4 GiB manifest needs about 2 minutes of hashing. That is recorded for the D9
  design, not optimised here.

## Later status (2026-12-29): first hosted measurements (supplemental)

The qualification workflow (`.github/workflows/qualification.yml`, `native-linux.sh`) ran the
benchmarks on candidate `862e2c8` on a GitHub-hosted `ubuntu-24.04` runner. That runner is
**not** the reference environment:

- a VM with 4 vCPUs (2 cores × 2 threads, AMD EPYC 9V45) shared with other tenants, not 4
  dedicated cores;
- 15 GiB RAM;
- ext4 on NVMe mounted `nobarrier,data=writeback`, a weaker durability setting than a
  reference host should use;
- fsync median 0.5 ms and maximum 248 ms; I/O PSI peak avg10 29 %.

These figures are **supplemental**. They neither meet nor fail a budget, R-06 is not deferred
on their strength, and gate M6 stays NOT MET until the reference runs are made.

Results (3 runs of 50 samples after 20 warm-up queries, median of the runs):

| Area | 10 000 packs | 100 000 packs | Provisional target |
|---|---|---|---|
| Indexed first page, OPEN (p95) | 0.73 ms | 4.6 ms | ≤ 100 ms |
| Indexed first page, SEALED (p95) | 0.66 ms | 2.0 ms | ≤ 100 ms |
| Status read, `GetChangePack` (p95) | 0.10 ms | 0.25 ms | ≤ 150 ms |
| Startup with full verification, median of 5 | 263 ms | 3.1 s | ≤ 10 s |
| Peak RSS of the query benchmark | 20 MiB | 63 MiB | — |

Startup includes the whole-chain re-hash added on 2026-12-29 (AEVC-REC-0002). The O11 and D7
benchmarks and the load test also passed. The raw files are kept with the run's workflow
artifacts, for 90 days.
