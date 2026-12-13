# 0015. Effect carry-forward across linear generations (PADR-16, D1, D10)

- Status: accepted
- Date: 2026-11-18

## Context

Generation bumps (reopen, `UpdateChangePack`, work-unit and dependency edits) kept
`candidate_effects`, but promotion demanded `provenance.generation == generation`, so any
effect-bearing pack that was reopened could never promote. Effects of failed executions stayed in
the candidate with no policy visibility. Generations are linear under the existing generation CAS;
no supersession primitive is needed.

## Decision

- Effects keep their immutable provenance; candidates contain every effect admitted at any
  generation ≤ N, in admission order.
- `SealChangePack` and `PromoteChangePack` revalidate every effect against its recorded admission
  authority (pack, execution, admitted scope, still-provided and bound kind, resolvable manifest,
  unrevoked grant chain) — AEVC-LIFE-0008, AEVC-PRO-0001. Revocation after admission fails with
  `CAPABILITY_REVOKED`; expiry does not. Effect IDs are listed in `object_ids`.
- Effects of `FAILED`/`CANCELLED`/`LOST` executions stay and are counted in runtime facts
  `candidate.effects.total` / `candidate.effects.unsuccessful_execution` (AEVC-LIFE-0009).
- Rejected: generic effect withdrawal and excluding failed effects at seal (later effects were
  validated against them as `prior`).

## Consequences

Packs stuck by D1 become promotable after re-verification. Remediation-bound verifier results
(INV-058) are future work; clean recreation (abandon + new pack) is always available.
