# Execution

Roles: the **runtime** owns lifecycle, authority, provenance and candidate state; a **provider** supplies workers; a **worker** is the process, service, agent or human-operated tool doing the work; a **harness** coordinates the worker through structured commands; **extensions** interpret resources and effects. Workers never mutate accepted state.

## Providers

`RegisterProvider` (action `provider.register`) records a provider descriptor: ID, version, worker kinds, harnesses, required actions, cancellation/resumability/heartbeat support, resource limits, provenance fields, and the principal that speaks for the provider.

**AEVC-EXE-0009** Re-registering an existing provider ID MUST be refused (`FORBIDDEN`) unless the caller is that provider's current principal or a Namespace root: the provider principal may drive every execution of the provider (AEVC-EXE-0004).

## Admission

`StartExecution{request}` (action `execution.start`). The request names pack and expected generation, work unit, provider, harness, optional worker, allowed resource selectors, allowed effect kinds, context object digests, timeout, budget, `max_attempts`, an idempotency key and optionally `retry_of`.

**AEVC-EXE-0001** *(v0.2, DEV-18 (i))* Authentication, Namespace visibility, `execution.start` on the pack, the provider's required actions on the pack, and the scope authorization of AEVC-EXE-0002 for every registered allowed effect kind are decided first, so an unauthorized caller cannot infer pack state from the error code; a provider or effect kind that is not registered is reported by the ordered checks below. Before an execution starts the runtime MUST then validate, in order: the pack is `OPEN` (otherwise `INVALID_TRANSITION`, `QUARANTINED` or `IMMUTABLE_OBJECT`); the generation matches (`STALE_GENERATION`); the work unit exists and is `OPEN`; every dependency is satisfied (`EXECUTION_NOT_READY`, listing the waiting nodes); the provider is registered (`NOT_FOUND`) and supports the harness and worker kind (`INVALID_ARGUMENT`); every allowed effect kind is a namespaced name (`INVALID_ARGUMENT`) provided by an active extension bound to the pack (`EXTENSION_INCOMPATIBLE`); the work unit has no active execution (`CONFLICT`); retry constraints hold.

**AEVC-EXE-0002** The actor MUST hold every allowed effect kind's `required_actions` over every allowed resource selector (a grant's selectors must cover the requested selector); otherwise `FORBIDDEN`. The grant chains used are recorded on the execution.

**AEVC-EXE-0003** Reusing an execution idempotency key with the same admission fingerprint (actor, pack, expected generation, work unit, provider, harness, worker, allowed resources and effects, context, timeout, budget, attempt limit and `retry_of`) returns the existing execution with `execution.admission_replayed`, **whatever its current state** *(v0.2; v0.1 returned `CONFLICT` once the execution was terminal)*. Reusing it with any other fingerprint fails with `CONFLICT`.

**AEVC-EXE-0010** *(v0.2; fixes D2)* `SubmitEffectProposal` MAY carry an `idempotency_key` (1–128 bytes) scoped to its execution. The runtime records `(execution, key) → (proposal digest, APPLIED | REJECTED, effect ID)` in the same transaction as the effect or the rejection event. The key is looked up after the caller is authenticated as the execution's actor or provider and before lease, liveness or state checks: a retry with the same key and the same proposal (`kind`, `target`, `payload`, `preconditions`, `outputs`) returns the recorded outcome, even after a restart, a lost lease or a terminal transition; the same key with a different proposal fails with `CONFLICT`. Errors write no record and are re-evaluated on retry. Exactly-once admission of a logical proposal holds only with a stable key (or an identical envelope retried within the retention horizon, AEVC-AUTH-0008); a key-less, re-signed retry may admit a duplicate.

**AEVC-EXE-0011** *(v0.2; attempt history, O10)* `ListExecutions{pack?, state?, work_unit?, after?, limit?}` (action `namespace.read`) with `after` or `limit` returns one keyset page `{executions, next}` ordered by the execution ID's text form (the stable store key; not creation time). The page scans at most `limit` executions (capped by the runtime's page maximum), keeps those matching every given filter, and sets `next` to the last scanned ID while the scan filled the page. Pages never repeat an execution: keys are unique and the cursor strictly increases. Every execution that existed before the first page and still exists is returned exactly once. An execution recorded *while* a client pages appears only if its ID sorts after the cursor, so it may be missed. A client that needs everything up to a known point reads `ListEvents` to that sequence. Each execution carries `attempt` and `retry_of`, so a client reconstructs the retry chain of a work unit without further lookups. Without `after` and `limit` the result is the v0.1 unpaged array, filtered by any given `work_unit`.

## State machine and leases

`PENDING → ADMITTED → STARTING → RUNNING → SUCCEEDED`; `ADMITTED | STARTING | RUNNING → CANCELLED | FAILED | LOST`. Admission issues a lease `{id, execution, generation, provider, expires_at, heartbeat_interval_ms}` and moves the execution to `STARTING`; the first worker command moves it to `RUNNING`. *(v0.2)* Besides `CancelExecution`, the runtime itself cancels live executions when their pack is quarantined (reason "fenced by quarantine") or abandoned (reason "fenced by abandonment"), in that command's commit (AEVC-LIFE-0006); a fenced execution is terminal and its lease is never renewed.

**AEVC-EXE-0004** Only the execution's actor or its provider principal, presenting the current lease ID, may heartbeat, submit effects, append observations, complete or fail the execution (`FORBIDDEN` otherwise). *(v0.2, DEV-18 (g))* A worker command is decided in this order: an unknown execution is `NOT_FOUND` only to a caller holding the action; a caller that is neither the actor nor the provider principal receives its authorization outcome (`FORBIDDEN`, or AEVC-CAP-0010's code for its own grants) and never execution state; for the actor or provider, a `LOST` execution is `EXECUTION_LOST` (AEVC-EXE-0006) even if its authority has since failed; otherwise the owner's authorization applies (a live execution enforces grant failures), then `QUARANTINED` while the pack is quarantined (AEVC-LIFE-0006), then the execution's state and lease. Effect idempotency replay (AEVC-EXE-0010) and identical-envelope replay (AEVC-AUTH-0006) keep their own semantics.

**AEVC-EXE-0005** When a lease expires the execution MUST become `LOST` (runtime sweep before each command and periodically). For a resumable provider the sweep waits one additional lease period, during which only `HeartbeatExecution` with the exact lease ID and generation (the recovery proof) may renew it; other commands fail with `CONFLICT`.

**AEVC-EXE-0006** A `LOST` execution never becomes successful: every later command for it fails with `EXECUTION_LOST`. Recovery starts a new attempt with `retry_of` naming a `FAILED`, `LOST` or `CANCELLED` attempt of the same work unit; the new attempt's number increments and a `DERIVED_FROM` edge links the attempts.

## Effects

`SubmitEffectProposal{execution, lease, effect}`:

**AEVC-EXE-0007** The effect kind MUST be in the execution's allowed effects and its target within the allowed resources (`FORBIDDEN`); the target must be of the kind the effect declares (`INVALID_ARGUMENT`); and the execution actor MUST hold every `required_action` on the target resource (`FORBIDDEN`).

**AEVC-EXE-0008** The pack MUST still be `OPEN` at the execution's generation (`STALE_GENERATION` otherwise). The owning extension validates the proposal against the effects already applied to the same resource in this candidate; a rejected proposal is recorded (`effect.rejected`, result state `REJECTED`) and not applied. An accepted proposal is applied by the extension and appended to the candidate with its outcome and complete provenance (`effect.applied`, result state `APPLIED`).

An effect's `preconditions` are opaque to the runtime: it passes them, with the candidate's earlier effects on the same resource (`prior`), to the owning extension, which alone defines what they mean and what state they are evaluated against. The protocol defines no generic precondition or resource-state semantics; in particular, `prior` is candidate-local and says nothing about accepted Baselines.

Sealing freezes the candidate (changepack.md). Structural mutation during an execution creates a new generation, after which that execution can no longer contribute effects.
