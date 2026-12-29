# 0024. Optional Baseline head; canonical resource identity and `aevc.` reservation (PADR-24)

- Status: **decided by the owner (2026-11-28): the named Baseline head does NOT ship in v0.2.0.**
  Head-specific tests are NOT_APPLICABLE. The `aevc.` reservation part stays (implemented,
  AEVC-EXT-0012). DEV-04 is resolved independently by explicit, immutable Baseline-context
  binding in verification and acceptance subjects; there is no implicit "current Baseline".
  That binding is not implemented yet. *(Later status, 2026-12-14: implemented per ADR 0034,
  AEVC-VRF-0007 and AEVC-PRO-0001.)*
- Plan: §6.3.1 (O5; C9, C22), §1.4.7, milestones M1 → M3

## Context

v0.1 Baselines are immutable and have no "current" pointer. Plan §6.3.1 defines an *optional*
mutable selector (Baseline head) with revision compare-and-swap. The plan states the head is not a
v0.2.0 release blocker and not needed by agent integration (Scenarios A–C); if it ships, its tests
and INV-052 become mandatory gates.

## Proposed decision

1. **Canonical identity and reservation (done).** The prefix `aevc.` is reserved for the runtime:
   registration rejects any extension ID or declared kind under it, and `SubmitEffectProposal`
   rejects targets with an `aevc.` kind or `extension: "aevc.runtime"` (AEVC-EXT-0012,
   `extension.reserved_names`). Only the runtime constructs refs with `extension: "aevc.runtime"`;
   a head's protocol-owned resource would be exactly
   `ResourceRef{kind: "aevc.baseline_head", locator: <head name>, extension: "aevc.runtime"}`.
2. **Do not ship the Baseline head in v0.2.0** (recommendation). Head-specific tests are reported
   `NOT_APPLICABLE`, never as passed; the immutable-Baseline tests (MA-30 rule) still apply.
   Selector-scoped `baseline.publish` and revision CAS ship together with the head in a later
   minor version, using the model in plan §6.3.1 unchanged (`bhd_` record, `{namespace, name,
   baseline, revision, updated_by, updated_at}`, CAS on revision **and** Baseline, ABA-safe).
3. **Historical `aevc.` names in v0.1 roots** are handled only by the offline, history-preserving
   plan §13.5 procedure (`openaevc-inspect reserved-prefix-report`, `openaevc-migrate
   reserved-prefix`), implemented in M10.

## Consequences

- No new mutable state or commands in v0.2.0; M3 does not depend on the head.
- If the owner chooses to ship the head instead, M3 gains `CreateBaselineHead`,
  `UpdateBaselineHead`, `GetBaselineHead`, `ListBaselineHeads`, `baseline_head.*` events, INV-052
  and `promotion.stale_baseline_context` / `baseline.head_moved_before_acceptance` as gates.

## Owner decision (2026-11-28)

Do not ship. Decision 2 above stands, and the "if the owner chooses to ship" consequences do not apply.
