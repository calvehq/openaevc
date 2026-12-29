# 0020. Request records: keep nonce and request in one row (approved exception, PADR-17 / R-02)

- Status: **accepted — owner-approved exception to plan §5.6.2 for v0.2.0** (2026-11-19),
  conditional on the guarantees below
- Date: 2026-11-18 (proposed), 2026-11-19 (approved)

## Context

Plan §5.6.2 splits the nonce index (needed only for the freshness window plus skew) from the
request→receipt index (retained for R) and lists it as a track-3 store change. The v0.1 schema
keeps both in `request_nonce_window` with `UNIQUE (principal, nonce)`.

## Evidence

Measured with SQLite 3.45 on the exact v0.1 table definition, 200 000 rows, after `VACUUM`:
401 B/row with the nonce unique index, 339 B/row without it — the nonce index is **15.5 %** of
request-table storage. Splitting would let nonce rows expire after the replay window instead of R
and save at most that share. Storage is otherwise dominated by R × command rate and is bounded
per caller by `max_requests_per_caller` (AEVC-AUTH-0008).

## Options

1. Split now: a schema-v2 DDL migration for every data root plus a data-copy step, before the M10
   migration framework exists; changes nonce semantics nowhere visible on the wire.
2. **Keep one row (chosen).** Nonce uniqueness is checked over R instead of the window, which is
   strictly stronger than required; the 15.5 % overhead is bounded by the per-caller quota.

## Decision

Keep the combined row for v0.2.0; revisit with the M10 schema-migration framework (R-02). The
split is **not** an open v0.2.0 implementation item. The exception holds only while every
guarantee below holds; a regression in any of them revokes it and reopens the split.

| Guarantee | Requirement | Executable evidence |
|---|---|---|
| Replay of an identical envelope returns the original receipt, before freshness, within R | AEVC-AUTH-0006/0008 | `known_defect_d2_receipt_replay_after_freshness`, `authority.retention_horizon`, `crash_points.rs` |
| Same request ID with a different envelope, and nonce reuse, are `REPLAY_DETECTED` | AEVC-AUTH-0006 | `namespace_authority.rs` (request/nonce reuse) |
| A nonce stays unique for all of R and is released only by pruning | ADR 0020 | `requests::nonce_stays_unique_for_the_retention_horizon` |
| Rows older than R are pruned by maintenance; a request ID older than R is refused with `outcome_unknown` | AEVC-AUTH-0008 | `known_defect_d3_requests_pruned_after_retention`, `authority.retention_horizon` |
| Per-caller row quota (`RESOURCE_LIMIT`, retryable), replays exempt, freed by pruning | AEVC-AUTH-0008 | `requests::request_quota_refuses_then_recovers_after_pruning` |

## Consequences

- Nonce rows live for R (default 7 days) instead of the freshness window; storage per caller is
  capped by the quota.
- M10 (schema migration framework) re-evaluates the split with R-02; changing it later is a
  storage-only migration with no wire change.
