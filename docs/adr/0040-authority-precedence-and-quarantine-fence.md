# 0040. Authority failure precedence, protected-state ordering and the quarantine fence (DEV-18, DEV-19)

- Status: **accepted** (owner decisions DEV-18 (a)–(i) and DEV-19, supplied at step 7i). The six
  interpretations were decided by the owner at step 7j (2026-12-11): 1–5 approved as written,
  6 approved in a refined form (decision 7).
- Date: 2026-12-10
- Context: DEV-18 and DEV-19 (gap ledger), found by the step-7h simulator while it wrote
  expected outcomes from the spec before consulting the runtime.

## Context

The spec did not order the failures of several applicable grant chains, did not name the codes
of an invalid delegation, a repeated revocation or a duplicate dependency edge, left open
which commands a quarantine refuses and whether it may interrupt live work, did not order
authorization against the state of a LOST execution or against AEVC-EXE-0001's start checks,
and its state diagram had no QUARANTINED → ABANDONED edge although the runtime has always
allowed it. The step-7h model therefore accepted either code or avoided the cases.

## Decision

1. **Chains** (AEVC-CAP-0010, AEVC-CAP-0011). Every applicable chain is evaluated; any fully
   valid chain authorizes. Otherwise `CAPABILITY_EXPIRED` if an otherwise-authorizing chain is
   expired (anywhere in it), else `CAPABILITY_REVOKED`, else `FORBIDDEN`. Storage and integrity
   failures abort. The chain recorded at admission is the one revalidated at seal and promotion;
   another valid chain never substitutes for it. Selection need not be deterministic.
2. **Issue and revocation codes** (AEVC-CAP-0012, AEVC-CAP-0005). Malformed grants and unknown
   constraint types: `INVALID_ARGUMENT`. Well-formed delegations that widen, outlive or
   out-depth the parent, or that the issuer may not issue: `FORBIDDEN`. A repeated revocation:
   `ALREADY_EXISTS` without state change.
3. **Duplicate edge** (AEVC-ACG-0004): `ALREADY_EXISTS`, no event, no state change.
4. **Ordering** (AEVC-ERR-0003, AEVC-EXE-0001, AEVC-EXE-0004). Authentication, Namespace
   visibility and authorization against the pack and resource scope come before any
   state-sensitive error. A worker command establishes ownership first; its owner learns
   `EXECUTION_LOST` for a LOST execution even after its grant failed; on a live execution grant
   failures apply. An unauthorized caller never learns execution or pack state.
5. **Quarantine** (AEVC-LIFE-0006). Refused with `QUARANTINED`: effect admission, worker
   commands and cancellation, verification, qualification, evidence binding, promotion,
   dependency edits and other trust-affecting mutations. Permitted: read-only queries, replay,
   audit, `ReleaseQuarantine` and abandonment. Quarantine cancels every live execution of the
   pack in its own commit (`execution.cancelled`, reason "fenced by quarantine"), so none
   resumes after release. Admitted effects, outcomes and invocation records are preserved.
6. **Abandonment of a quarantined pack** (DEV-19): permitted for a principal holding
   `changepack.abandon`, irreversible and terminal.
7. **Abandonment fences live work** (interpretation 6, owner refinement at step 7j, replacing the
   earlier conditional allowance to keep historical RUNNING statuses). An authorized abandonment
   of an `OPEN` pack cancels every live execution of the pack in its own commit
   (`execution.cancelled`, reason "fenced by abandonment", before `changepack.abandoned`). No
   intermediate state is durable. No worker command succeeds afterwards; queries report
   `CANCELLED`. Admitted effects, receipts, provenance, immutable objects and `STARTED` /
   `INDETERMINATE` invocation records are kept; cancellation never implies an external side
   effect was stopped, undone or completed. CAS, authorization, replay and Namespace isolation are
   unchanged. The implementation reuses the quarantine fence (`execution::fence_pack`, now taking
   the reason) after checking that it runs inside the command's single transaction, emits only
   `execution.cancelled` events and touches no invocation record.

Replay and idempotency are unchanged: an identical envelope returns its original receipt.

## Consequences

- Runtime changes: (1) chain walking and ranking; (4) `StartExecution` scope authorization
  moved before the pack is loaded, and worker-command ordering; (5) the fence, worker and
  evidence refusals. (2), (3), (6) and chain recording already matched.
- v0.1 clients see different codes only in mixed-authority, LOST-execution and quarantine
  paths, and live executions now end when their pack is quarantined; no identifier, receipt or
  record changes (owner decisions DEV-18, DEV-19).
- Owner-decided interpretations (step 7j): (1) a lapsed parent at issue reports the lapse, after
  structural validation and caller authorization, expiry first; (2) a grant naming another
  Namespace is `INVALID_ARGUMENT` at issue for an authenticated caller, without disclosing foreign
  state; (3) `not_before` stays `FORBIDDEN` until activation; (4) fenced executions are
  `CANCELLED`, not `LOST`, keeping effects and invocation history; (5) `EXECUTION_LOST` precedes
  `QUARANTINED` for an already LOST execution, after authentication, ownership and visibility;
  (6) refined as decision 7.
- Step 7j runtime change (decision 7): before it, after abandoning an OPEN pack a live execution
  could still heartbeat (renewing its lease without limit), append observations and fail, and
  queries showed it RUNNING; effects and completion were already refused by the pack state.
  v0.1 clients now see `execution.cancelled` events in an abandonment commit and
  `INVALID_TRANSITION` for worker commands after it; v0.2.0 is a minor version (pre-1.0) and
  the v0.1.1 maintenance stream does not change.
- Evidence: `owner_decisions.rs`, the step-7i conformance cases and `lifecycle.abandon_fence`,
  `crash_boundaries::abandonment_fence_is_one_commit_across_crashes`, the simulator without its
  DEV-18 tolerances, and nine mutants (`abandon_does_not_fence` added at step 7j).
