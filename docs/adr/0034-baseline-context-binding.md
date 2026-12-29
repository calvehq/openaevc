# 0034. Immutable Baseline-context binding in verification and acceptance subjects (DEV-04)

- Status: **accepted** (owner decision of 2026-11-28, confirmed after step 7b: explicit
  immutable Baseline-context binding with an explicit no-Baseline state; the mutable Baseline
  head stays deferred, ADR 0024)
- Date: 2026-11-30

## Context

MA-04 asks promotion to enforce "the exact verified Baseline-context digest". Packs carried no
Baseline binding at all. Verification bound only (generation, candidate), and step 7b
correctly reclassified MA-04 as PARTIAL.

## Decision

- **The context belongs to the pack (AEVC-VRF-0007).**
  - A pack created by a protocol-0.2 request records `baseline_context`. That is either
    `{"baseline": <digest>}` for a Baseline of its Namespace (`NOT_FOUND` otherwise), or
    `"none"` when the request names no Baseline. "None" is explicit, never an absent field.
  - The context changes only through `ReopenChangePack{baseline_context}` (a rebase), which
    starts a new generation.
- **The verification subject is (generation, candidate, Baseline context).**
  - Result refs, verification and evaluation results, policy decisions and PromotedPacks
    record the context.
  - `verification::bound` requires all three, so a result produced against one context never
    counts for another.
- **Promotion rechecks at its commit point.** Inside the promotion transaction, under the
  Namespace writer lock, together with the existing candidate, policy and dependency
  revalidation (AEVC-PRO-0001):
  - the qualification decision's context must equal the pack's current context (`CONFLICT`
    otherwise);
  - a named Baseline must still exist and verify.
- **Independent Baselines never stale a pack.** Creating another Baseline changes no pack's
  context or results (Baselines are immutable).
- **v0.1 history keeps its meaning.** Packs stored before v0.2, or created by a protocol-0.1
  request, record no context; their subjects bind (generation, candidate) as in v0.1, and
  their objects carry no context field, so they stay 0.1-representable (ADR 0033).
- **No mutable head.** `baseline.head_moved_before_acceptance` stays NOT_APPLICABLE
  (ADR 0024).

## Consequences

- MA-04 is covered by the conformance case `promotion.stale_baseline_context`, in process and
  through the daemon (Scenario K):
  - verification against X;
  - a rebase onto Y before acceptance refuses the X-verified promotion, and X-bound results
    never qualify the Y generation;
  - re-verification against Y is promoted with Y recorded;
  - another pack verified against X is promoted although an independent Baseline Z appeared;
  - the default context is explicitly none, and an unknown context is refused.
- Within one generation the context cannot change, so a stale context can only arise through
  a rebase. The generation and context checks are both enforced: defence in depth.
- New optional fields on 0.1 kinds (`verification_result`, `evaluation_result`,
  `policy_decision`, `promoted_pack`) make those objects 0.2 when the context is recorded.
  The `compat_tables` oracle covers this.
