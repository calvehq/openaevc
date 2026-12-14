# ChangePack Lifecycle

A ChangePack (`cpk_`) is mutable pre-promotion work under a stable identity. RevisionPacks (`rpk_`, revisions.md) follow the same lifecycle.

## Generations

Every structural mutation (`UpdateChangePack`, `AddWorkUnit`, `UpdateWorkUnit`, `AddActiveDependency`, `RemoveActiveDependency`, `ReopenChangePack`) creates a new generation. Creation yields generation 1. Every generation's state remains queryable (`GetChangePack{generation}`).

**AEVC-LIFE-0001** Every structural mutation MUST name `expected_generation`; if it differs from the pack's current generation the request MUST fail with `STALE_GENERATION` (reporting expected and actual generations) and change nothing.

Effects accepted from executions are added to the candidate of the current generation without creating a new generation (execution.md).

## States

```text
OPEN ──seal──▶ SEALED ──qualify──▶ QUALIFIED ──promote──▶ PROMOTED
  ▲              │                     │
  └────reopen────┴─────────────────────┘
OPEN | SEALED | QUALIFIED ──▶ ABANDONED
OPEN | SEALED | QUALIFIED ──▶ QUARANTINED ──release──▶ previous state
                               QUARANTINED ──abandon──▶ ABANDONED   (v0.2, DEV-19)
```

**AEVC-LIFE-0002** Only an `OPEN` pack accepts structural mutations and effects. Mutating a `SEALED` or `QUALIFIED` pack MUST fail with `INVALID_TRANSITION`; the caller must `ReopenChangePack` first.

**AEVC-LIFE-0003** `SealChangePack` freezes the current generation: it writes an immutable `candidate` object of the generation's applied effects and records its digest. Sealing fails with `CONFLICT` while any work unit of the pack has an active execution.

**AEVC-LIFE-0004** `ReopenChangePack` moves `SEALED`/`QUALIFIED` to `OPEN`, increments the generation and clears seal and qualification. All verification, evaluation, evidence and policy decisions bound to earlier generations become historical and can never qualify the pack again.

**AEVC-LIFE-0005** `PROMOTED` and `ABANDONED` are terminal. Any command changing a promoted pack MUST fail with `IMMUTABLE_OBJECT`; one changing an abandoned pack MUST fail with `INVALID_TRANSITION`. An abandoned pack can never be promoted.

**AEVC-LIFE-0006** `QuarantineChangePack` (action `quarantine.manage`) records the previous state. While quarantined, lifecycle commands fail with `QUARANTINED`. `ReleaseQuarantine` restores exactly the previous state. Quarantine never bypasses authority. *(v0.2, DEV-18 (e), (f); DEV-19)* Every check below comes after authentication and authorization (AEVC-ERR-0003):
- **Refused with `QUARANTINED`:** structural mutations, sealing, reopening, `StartExecution`, every worker command (`HeartbeatExecution`, `SubmitEffectProposal`, `AppendObservation`, `CompleteExecution`, `FailExecution`), `CancelExecution`, `RegisterEvidence`, `RunVerification`, `RunEvaluation`, `RefreshQualification`, `PromoteChangePack`, and a second `QuarantineChangePack`.
- **Permitted:** authorized read-only queries; identical-envelope replay of an earlier command, which returns its receipt (AEVC-AUTH-0006); `ReleaseQuarantine`; and `AbandonChangePack`.
- **Fencing:** quarantining a pack with live executions is permitted. In the same commit every active execution of the pack becomes `CANCELLED` (`execution.cancelled`, reason "fenced by quarantine"), so it can neither continue during the quarantine nor resume after release; a new attempt needs an explicit `StartExecution`, with `retry_of` naming the fenced attempt.
- **Preserved:** already admitted effects stay in the candidate unchanged (AEVC-LIFE-0009); recorded outcomes are kept, and so are external-invocation records (`STARTED`, `INDETERMINATE`; AEVC-EXT-0014). Quarantine neither clears nor completes an invocation record.
- **Abandonment (DEV-19):** an authorized `AbandonChangePack` (action `changepack.abandon` on the pack) moves a quarantined pack directly to `ABANDONED` without a release. The transition is terminal and irreversible (AEVC-LIFE-0005): the abandoned pack is never promoted, its effects and results are never rewritten, the fenced executions stay terminal, its invocation records stay as recorded and no rerun is admitted. It is journaled as `changepack.abandoned` after the pack's `changepack.quarantined`.
- **Abandonment fences live work** *(v0.2, interpretation 6 as refined by the owner at step 7j)*: an authorized `AbandonChangePack` of an `OPEN` pack moves every live execution of the pack to `CANCELLED` (`execution.cancelled`, reason "fenced by abandonment") in the abandonment's own commit, before `changepack.abandoned`. No intermediate state is durable: a crash leaves either the pack `OPEN` with its executions live, or `ABANDONED` with them `CANCELLED`. Afterwards every worker command on those executions fails with `INVALID_TRANSITION` (no heartbeat, lease renewal, effect, observation, completion or failure), and `GetExecution` / `ListExecutions` report `CANCELLED` with that reason. Admitted effects, receipts, provenance, immutable objects and external-invocation records (`STARTED`, `INDETERMINATE`) are kept: the cancellation stops further work and never states that an external side effect was stopped, undone or completed. Commands of a Namespace are serialized, so a worker command racing the abandonment either commits before it (its effect is kept) or is refused. Authorization, generation compare-and-set (AEVC-LIFE-0001) and replay are unchanged: the identical envelope returns the original receipt and cancels nothing again.

**AEVC-LIFE-0007** Promotion requires `QUALIFIED` (`NOT_QUALIFIED` otherwise; promotion.md).

**AEVC-LIFE-0008** *(v0.2; fixes D1)* Effects admitted at any generation ≤ N stay in the candidate of generation N, in admission order, with their provenance (including its generation) unchanged. Before writing a candidate, `SealChangePack` MUST revalidate every effect against the authority recorded at its admission: it belongs to this pack; its execution is a recorded execution of this pack admitted at the effect's provenance generation; its kind is still provided by a registered extension the pack binds (when the pack binds any), its recorded manifest resolves and *(v0.2, AEVC-EXT-0019, ADR 0031)* its recorded registration has not been retired from the reserved prefix, whatever registration now provides the kind; its kind and target lie within the execution's admitted `allowed_effects` and `allowed_resources`; and no grant of its recorded chain has been revoked since. Failures are `CONFLICT`, or `CAPABILITY_REVOKED` when only revocation fails, listing the effect IDs in `object_ids`; the pack stays `OPEN`. Expiry of a grant after admission does not invalidate an effect. A structural change (`UpdateChangePack`, rebinding extensions, editing dependencies) never widens a past effect's authority. Promotion repeats this check inside its transaction (AEVC-PRO-0001). Recovery from an invalid effect is a compensating domain effect and a re-seal, or abandoning the pack and recreating it.

**AEVC-LIFE-0009** *(v0.2; fixes D10)* An effect admitted under a live lease stays in the candidate whatever the later state of its execution, and is never presented as removed. The runtime facts `candidate.effects.total` and `candidate.effects.unsuccessful_execution` (effects whose execution ended `FAILED`, `CANCELLED` or `LOST`) are part of every fact map assembled for qualification and promotion, so a Namespace can gate on them (for example `eq(candidate.effects.unsuccessful_execution, 0)`).

**AEVC-LIFE-0010** *(v0.2, INV-058)* For a verifier kind declared `remediation_capable` by its contract-0.2 registration, `RunVerification` passes a `remediation_subject`: the sealed candidate digest, every effect of an unsuccessful execution, and every later effect on the same targets. The runtime fact `candidate.remediation.<kind>.status` MUST exist only for the latest result of that kind whose echoed `remediation_subject_digest` equals the digest the runtime computes for the current sealed candidate and whose pinned manifest declares the kind remediation-capable; it then equals the result's status. An unrelated verification status, a result for another candidate, a forged or missing echo, or an undeclared verifier never produces it.

**AEVC-LIFE-0011** *(v0.2)* Generation history is immutable lineage. `GetChangePack{pack, generation}` returns the final recorded state of that generation, and `ListGenerations{pack, after?, limit?}` (action `namespace.read`) returns every generation of the pack in ascending order with its `cause` — `CREATED` (generation 1), `REOPENED` (`ReopenChangePack`; with the `invalidated_candidate` of the previous generation) or `STRUCTURAL_CHANGE` (`UpdateChangePack` or a work-unit or dependency edit) — its `state`, number of candidate `effects`, sealed `candidate` digest if any, and `updated_at`; `next` is the cursor while more remain. Once a pack has moved past a generation, that generation's record never changes, and no command rewrites it.

**AEVC-LIFE-0012** *(v0.2, ADR 0030)* `ListChangePacks{state?, after?, limit?, authoritative?}` (requires `namespace.read`) returns one page `{packs: [{pack, state, generation}], next, index, index_stale, scanned}`, ordered by pack ID. Its answer MUST equal what the authoritative pack aggregates give. A runtime MAY serve a state listing from a derived index (`index: "derived"`), and otherwise or on request scans the authoritative packs (`index: "authoritative"`). Every derived row MUST be checked against the authoritative pack before it is returned: a row that does not match is left out and reported with `index_stale: true`, so a stale or corrupted index can omit or delay rows but never change an answer. `next` is a cursor bound to the listing it came from. A runtime MUST refuse it with `CONFLICT` once that listing has changed (for a derived listing, its index changed; for an authoritative one, the journal moved), so one paging session never shows a pack twice or skips one. Derived indexes are disposable and outside the state commitment: nothing that authorizes, qualifies or promotes may read them (INV-024).

Consumer review workflows (reviewing, approved, rejected, submitted) are not protocol states. A consumer may require review before granting the capability or policy fact that promotion needs.
