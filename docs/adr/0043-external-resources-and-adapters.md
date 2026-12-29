# 0043. External resources and replaceable adapters (PADR-11)

- Status: **accepted** (owner decision 2026-12-13). Earlier decision (2026-12-12): Git stays
  Calve-owned; this repository provides a consumer-contract fixture, not a Git adapter. The
  acceptance covers the domain-neutral capability contract and that fixture. Integration of the
  real consumer is still pending outside this repository.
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

- **Adapter contract** (`spec/adapters.md`, AEVC-ADP-0001..0007). The §11.2 capabilities are
  extension-defined operations under `org.openaevc.adapter@1`: `describe`, `resolve`
  (mutable reference to immutable version), `compare` and `read` (no materialization; `read` is
  a `bounded_stream` with a host-computed digest), `publish` (`external`, conditional on the
  expected version, with an idempotency key) and `reconcile`. Declaration, discovery,
  capability grants and streaming reuse AEVC-EXT-0017/0018; no manifest field was added. An
  uncertain publication is unknown, never retried, and settled only by `reconcile`.
- **Host library.** `openaevc::extension::adapter` is the single host-side implementation. The
  reference daemon invokes no adapter operations.
- **Consumer-contract fixture** (owner's §11.3 choice). The `adapter` conformance fixture
  implements the contract over a versioned key/value tree. It has no Git dependency and no
  consumer-specific fields. `adapter.consumer_workflow` drives the consumer flow: resolve,
  bind, compare, selective read, admitted effects, verification, qualification, re-resolution
  and acceptance of the bound version. `adapter.host_contract` drives the refusals:
  undeclared operation, untrusted digest, classified failure, conflict, unknown outcome
  without retry, reconcile and idempotent resend. Both run in-process and against the daemon.

## Not decided here

- Conflict-evaluation quality (§11.2) is not a contract operation. `compare` reports
  differences and makes no claim about mergeability.
- A fixture in this repository is not evidence that an external consumer works. Integration
  of the real consumer is tracked outside this repository.
