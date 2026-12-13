# 0016. Bounded replay window and effect idempotency (PADR-17, D2, D3)

- Status: accepted
- Date: 2026-11-18

## Decision

- Request records are looked up after authentication and **before** freshness. Identical envelope
  → stored receipt; different envelope → `REPLAY_DETECTED`.
- A request ID's UUIDv7 time must be within the replay window of `issued_at`. An unrecorded request
  ID older than the retention horizon R (default 7 days, ≥ 2 × window) is refused with
  `outcome_unknown: true`; a pruned ID can never become a new request, so no tombstones are kept.
- Pruning deletes rows with `issued_at` older than now − R − window, at most once per window, from
  commands and `tick()`. The nonce/request split and a per-caller quota are deferred (rows are
  bounded by R × command rate; nonce uniqueness is checked over the longer R, which is stricter).
- `SubmitEffectProposal.idempotency_key` (optional, 1–128 bytes, per execution) records
  `(proposal digest, APPLIED|REJECTED, effect)` in the committing transaction and is looked up
  after the actor/provider check, before lease and state checks.
- Execution idempotency keys replay the admission whatever the execution state when the full
  admission fingerprint (including actor) matches.

## Consequences

Key-less re-signed retries may still duplicate effects (documented legacy behaviour). Clients must
mint request IDs from the same clock as `issued_at` (all SDKs already do).
