# Architecture decision records

ADRs are numbered in order of creation (`NNNN-title.md`, template `0000-template.md`).

## Plan decisions (PADR) → ADRs

The v0.2 plan names its decisions PADR-01–26. This table maps each one to the ADRs that
record it. An ADR written before this index may decide a PADR without naming it.

| PADR | Decision | ADRs |
|---|---|---|
| PADR-01 | Authoritative transaction boundary, journal order, idempotency, response loss | 0016, 0017, 0020 |
| PADR-02 | Rescoped to PADR-16 (plan §1.4.4) | 0015 |
| PADR-03 | Concurrent writers, revision epochs, conflict oracle, stale Baselines | 0024, 0026, 0034, 0040 |
| PADR-04 | Verification subject identity, evidence claims, policy epoch | 0023, 0034, 0035, 0036, 0039 |
| PADR-05 | Acceptance decision and receipt, reviewer authority, revalidation | 0041 (accepted) |
| PADR-06 | Runner ABI, sandbox policy, native/WASM trust tiers | 0007, 0012, 0021, 0027, 0037 |
| PADR-07 | Capability negotiation; compatibility with the v0.1 operation enum | 0021, 0033 |
| PADR-08 | CAS staging, durable commit, SQLite transactions, checkpoints, repair, GC | 0005, 0017, 0019, 0038 |
| PADR-09 | Authoritative facts versus derived projections; index freshness | 0030 |
| PADR-10 | Checkout-free query protocol, cursors, streaming, pagination | 0028, 0042 (conditionally approved) |
| PADR-11 | External resource identity and replaceable adapters | 0024, 0043 (accepted) |
| PADR-12 | Backward compatibility, wire range, store migrations, SDK packaging | 0022, 0033 |
| PADR-13 | Single-host guarantees versus distributed coordination | 0032 |
| PADR-14 | Trust, provenance, export/import policy; tamper and rollback threats | 0023, 0025; v0.2 threat register |
| PADR-15 | Performance budgets and measurement | 0029 |
| PADR-16 | O1 carry-forward, revocation timing, failed-effect contract | 0015 |
| PADR-17 | O2 bounded replay window, nonce/receipt split, effect idempotency | 0016, 0020 |
| PADR-18 | O4 commit points, D11 `state_delta`, verification from genesis | 0017, 0019 |
| PADR-19 | D4 contract-0.2 `apply_effect` narrowing, verifier side-effect classes, transcript | 0021 |
| PADR-20 | D5 reserved fact namespaces, producer ownership, `fact_namespace` | 0014, 0031 |
| PADR-21 | D6 fallible `AuthorityView` | 0013 |
| PADR-22 | O6 `aevc.packs` constraint | 0018 |
| PADR-23 | O3/O7 trust classes, runtime-derived `origin`, producer facts | 0023 |
| PADR-24 | O5 optional Baseline head, `ResourceRef` identity, `aevc.` reservation | 0024 |
| PADR-25 | O8 ordered `blob_manifest` | 0025 |
| PADR-26 | D7 lock scope and snapshot fencing | 0026 |
