# 0043. External resources and replaceable adapters (PADR-11)

- Status: proposed (as-built record, 2026-12-12; the Git-integration choice is the owner's)
- Date: 2026-12-12

## Context

Plan §11 asks that no VCS become a protocol dependency. It asks for:

- opaque external references;
- a generic adapter contract with declared capabilities (§11.2);
- a non-Git reference adapter;
- either a Git reference integration outside the core, or, if Git stays Calve-owned, a consumer
  fixture plus a recorded Calve task (§11.3).

## Decision (as built)

- **Identity.** An external resource is a `ResourceRef {kind, locator, version?, extension}`
  (ADR 0024). The `extension` that registers the kind interprets it, and `version` is an
  optional content digest. The core never parses locators. Acceptance identity is digests:
  the candidate, effects and results, and the Baseline context (ADR 0034). Locators are
  recorded as declared references (for example `promoted_pack.resources`) but prove nothing on
  their own.
- **Adapters are extensions.** Every domain integration uses the extension contract. That
  contract declares kinds, operations, capabilities, `side_effect_class`, `verifier_traits` and
  `fact_namespace` (AEVC-EXT-*, ADR 0021). Adapter claims are untrusted until a policy evaluates
  them (ADR 0014, ADR 0023).
- **Non-Git proof.**
  - `extensions/reference-kv` (generic key/value) runs create → promote → Baseline with no
    `git` on `PATH` and no Git crate in the build graph (B-05, Scenario N).
  - `examples/inventory-ledger` is a non-software domain (B-06, Scenario O).
  - The reference runtime has no Calve, Git or vendor-SDK dependency
    (`boundary.rs::b_boundary_dependencies`).
- **Git** has no code in this repository. The core compiles without it (architecture check).

## Open

- The §11.2 capability declarations are not a manifest field: resolve-to-immutable,
  independently verifiable identities, compare without materialization, streaming bounds,
  conditional publish and idempotency, conflict-evaluation quality.
- No Git reference integration and no Calve consumer fixture exist here. Per §11.3 the owner
  chooses between:
  1. a Git example under `examples/`;
  2. a Calve-owned adapter, with a consumer fixture here and the Calve task recorded in
     the Calve v0.2.0 handoff.
