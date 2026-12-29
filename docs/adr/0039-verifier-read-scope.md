# 0039. A verifier's default read scope is the candidate's effect targets (AEVC-VRF-0008)

- Status: **accepted**. Owner decision of 2026-12-05, step 7h: "for protocol v0.2, a verifier's
  default resource-read scope is derived from the canonical admitted effects in the exact
  candidate it verifies".
- Date: 2026-12-05
- Context: DEV-17 (gap ledger), found by the step-7g simulator (seed `0x5eed0008`).

## Context

AEVC-EXT-0005 requires a host call that reads "a resource outside the invocation's scope" to
terminate the invocation (`EXTENSION_FAILED`). No spec text defined a `verify` or `evaluate`
invocation's scope. The reference runtime (v0.1.0 and v0.2 alike) used the distinct targets of
the candidate's effects. The independent reference model could not predict that rule from the
spec, so DEV-17 was opened instead of importing the runtime's behaviour into the model.

## Decision

1. **Derivation** (domain-neutral). The read scope of a `verify` or `evaluate` invocation is the
   set of distinct `(kind, locator, extension)` triples of the `target` ResourceRefs of the
   effects in the exact candidate being verified (its admitted effects). `version` is not part
   of the match. Nothing else adds to it: not extension manifests or registration labels,
   verifier configuration, the pack's declared `resource_refs`, worker metadata, observations,
   registered evidence or evidence inputs, imported objects, active dependencies, and not the
   Baseline context or any immutable Baseline.
2. **Checks are conjunctive.** A `resource.read` is served only when:
   - the request was authorized (`verification.run` / `evaluation.run` on the pack, in its
     Namespace);
   - the invocation was granted `resource.read` (AEVC-EXT-0005: manifest ∩ approval ∩
     operation);
   - the requested triple is a member of the scope.

   What it returns is that candidate's effects on the resource, from the pack's own Namespace.
3. **Out of scope fails closed.** The invocation terminates with `EXTENSION_FAILED`. No
   verification or evaluation result is recorded, so the read is never an ordinary `FAIL` and
   never a trusted `PASS`. If the invocation is external-class, it was recorded `STARTED`
   before the spawn and is left `INDETERMINATE` (AEVC-EXT-0014). A further run of that verifier
   on the subject then needs an explicit `rerun_of`.
4. **No other read access in v0.2.** There is no generic read-only access to further resources,
   and no implicit Namespace-wide permission. A future explicit read-set feature must bind the
   permitted resources, the authorization that permits them, the relevant revisions, and the
   verification identity (subject and result) that used them.
5. **v0.1.** The frozen v0.1.0 runtime applied the same derivation and match, so v0.1 semantics
   are unchanged. The rule is written as a v0.2 requirement and adds no behaviour.

## Consequences

- AEVC-VRF-0008 is added to `spec/verification.md`, and AEVC-EXT-0005 refers to it.
  `spec/security-model.md` states the bound.
- The conformance case `verification.read_scope` runs in-process and remotely. It checks the
  positive reads, the negative reads, and every widening attempt in decision 1.
- The simulator verifies only touched keys in randomized runs. A scripted transition now
  predicts `EXTENSION_FAILED` for an unrelated key from AEVC-VRF-0008. The step-7g traces stay
  as the regression record.
- Mutant `verifier_scope_widened` (any requested resource treated as in scope) must be killed.
- A verifier that needs context outside the candidate, such as a Baseline's value of an untouched
  key, cannot get it in v0.2. It has to work from the candidate's effects.
