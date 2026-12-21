# 0026. D7: writer-lock scope during extension calls and snapshot fencing (PADR-26)

- Status: **accepted by the owner (2026-11-28)**: per-Namespace writer locks, released global lock during extension calls, fencing, bounded queueing, conservative external-outcome handling. The owner rejected the in-memory denial coalescing of `d41c40c` and required durable auditing; the audit semantics below are the revision made for that, and they await owner confirmation.
- Plan: §6.4.1 (O5; C6), milestone M6

## Context

Every extension call (`validate_effect`, `apply_effect`, `verify`, `evaluate`, `compose`) runs
while the runtime-wide writer mutex is held, so one slow extension (bounded only by its deadline)
stalls queries and commands in every Namespace (D7; `known_defect_d7_query_during_extension_call`,
still ignored).

## What this ADR fixes now

Only the procedure and the pass criteria; the design choice is made from measurements.

1. **Measure first (M6):** query and other-Namespace command latency while an extension call is
   held open, and command throughput, at the §18.2 scales.
2. **Candidate design**, adopted only if the measurements justify it: snapshot inputs and fences
   (journal head, aggregate versions, generation, lease, registration digest, policy epoch) under
   the lock; release it; invoke only candidate-local or class-`none` operations outside the lock;
   re-take and revalidate; commit by the existing CAS; on conflict discard, retry at most once,
   then `CONFLICT` (INV-049). `external`-class verifier runs are never retried: a fencing
   conflict records `INDETERMINATE`. One write connection plus read connections; bounded
   extension pool with per-Namespace fair queueing (`RESOURCE_LIMIT` when full). Per-Namespace
   writer locks only if cross-Namespace contention is measured.
3. **Resolved** only if `concurrency.query_during_extension_call` and the fencing tests pass as
   mandatory tests, the D7 reproduction passes with its `ignore` removed, and M6 shows extension
   latency no longer adds to query or other-Namespace latency.
4. **Accepted limitation** only with the M6 evidence of the measured stall, a release-note and
   COMPATIBILITY.md non-promise, and explicit owner sign-off (R-04); D7 is then recorded as
   "Accepted limitation", never "Resolved". An unchanged implementation never counts as a fix.

## Measurement (step 1, 2026-11-19)

Measured: during an extension call of length D, a query and a command
in another Namespace each wait D − 200 ms plus about 16 ms (816 ms at D = 1 s, 2 816 ms at
D = 3 s; baseline under 1 ms). The stall is the whole remaining call, bounded only by the
extension deadline (10 s by default). The §18.2 throughput scales are not measured yet.

## Decision needed from the owner

**Requested now (2026-11-20).** Review the implementation section below, in particular its
differences from the candidate (which work runs outside the runtime lock, no read pool, no
cross-Namespace extension pool), and approve or redirect. The "Resolved" conditions are met
on the branch: the reproduction passes, the fencing and concurrency tests are mandatory, and
the benchmark matches baseline (D7 stall measurements, after the fix). The earlier
recommendation is kept below for the record.

Earlier text: Recommendation, from the measurement: pursue **Resolved** (the step-2 fencing
design) rather than an accepted limitation. A cross-Namespace stall of up to the full extension
deadline contradicts Namespace isolation as users experience it. Step 2 is an implementation
proposal and changes no lifecycle semantics: commits keep the existing CAS, and any conflict
fails closed.

## Implementation (step 2, 2026-11-20): what was built, and where it differs from the candidate

This section describes code on `feat/v0.2.0`. The ADR status stays **proposed** until the
owner reviews it; nothing here implies approval. *(Later status: accepted by the owner on
2026-11-28; see Status.)*

**Built** (`runtime/locks.rs`, `runtime/mod.rs`, `runtime/tx.rs`, `runtime/ext.rs`,
AEVC-EVT-0006):

1. **Per-Namespace writer locks (step 7).** Adopted, because step 1 measured exactly the
   contention step 7 asks for: an unrelated Namespace waited for the whole call. Every command
   holds its Namespace's writer lock from authentication to commit. Lock order is always
   writer lock → runtime lock. Writer locks are FIFO (ticket order). A command is
   authenticated *before* it queues, so unauthenticated requests cannot occupy a Namespace's
   queue. The read-only replay, freshness and quota checks also run before queueing, so
   replayed, stale or over-quota requests are refused without queueing. A retry of a
   completed request gets its durable receipt at once. Authentication and those checks run
   again under the lock, which is authoritative because principals, grants and request records
   may change while the command waits.
2. **Runtime lock released during extension processes (steps 1–3).** The artifact hash and the
   process run in `Tx::unlocked`. This covers every invocation and the registration handshake.
   Queries (any Namespace) and other Namespaces' commands proceed meanwhile.
3. **Fence and revalidation (INV-049).** After an unlocked section, before committing, the
   command checks:
   - that the Namespace's journal head is unchanged. Generation, lease, registration and policy
     are all Namespace aggregates whose changes append to that journal, so the head covers them;
   - that its request ID and nonce are still unused;
   - that the caller's quota still holds.
   On a moved head the result is discarded:
   - a run whose unlocked processes were all class `none` (confined runner, no external
     grant) is re-run once, then fails with `CONFLICT`. Each unlocked section declares its
     process's class. The registration handshake is always `External`, because it runs the
     executable unconfined. Any `External` section stops the re-run. The check does not rely
     on the invocation journal, which records only verifier runs;
   - every external-class invocation started in the attempt (even one whose completion was
     staged) becomes `INDETERMINATE`, with no re-run.
   The existing commit CAS is unchanged.
4. **Backpressure (part of step 6).** A command that would wait behind more than
   `max_namespace_queue` commands of its Namespace (default 64) fails with `RESOURCE_LIMIT`.
5. **Maintenance and audit writes** follow the lock order. The tick only *tries* writer locks:
   a busy Namespace expires its own leases. A query, or a command before it queues, that
   journals a denial drops the runtime lock, takes the writer lock, then re-takes the runtime
   lock. **Audit semantics (revised 2026-11-28 at the owner's direction):**
   - Every *processed* authorization denial is journalled durably before the
     authorization-denied response is returned (AEVC-AUTH-0007). Denial writers always wait
     for their turn, outside the command bound, so a denial flood cannot lock commands out.
     If the denial cannot be written, the caller gets that storage error, never `FORBIDDEN`.
   - What bounds the waiters is **pre-admission overload control**. After the caller is
     authenticated and before any authorization is evaluated, a request is admitted only
     while that caller has fewer than `max_inflight_per_principal` (default 64) requests in
     flight in the Namespace, and the Namespace has fewer than `max_inflight_per_namespace` (default
     1024) in all, so colluding principals cannot exceed a total either. Beyond that it gets `RESOURCE_LIMIT` ("overloaded … not
     processed"). The refusal is outcome-independent (an allowed and a denied request are
     refused alike, so it is no oracle), records nothing in the journal, and is counted only
     in `openaevc_overload_rejections_volatile_total`. That counter is volatile, best-effort
     telemetry: in memory, reset at restart.
   - The earlier designs (a dropped record at an audit bound in `3764c39`; in-memory
     coalescing in `d41c40c`) are withdrawn.

**Differences from the candidate, for review:**

- *Which work runs outside the lock.* The candidate allowed only candidate-local or class-`none`
  operations. Here every extension process runs outside the **runtime** lock, including
  external-class verifiers, but always inside its Namespace's writer lock. Lifecycle semantics
  within a Namespace are unchanged: its commands stay strictly serialized, and ordinary
  operation produces no new `CONFLICT`s. External-class runs keep the candidate's rule: a fence
  conflict makes them `INDETERMINATE`, never re-run.
- *When the fence fires.* Holding the writer lock means the fence fires only when something
  writes a Namespace without its lock. In one runtime that would be a bug; across runtimes
  sharing a store it is an unsupported deployment. The fence is kept as defence in depth.
  The tests reach it with two runtimes over one store.
- *Step 5 (read connection pool): not done.* The SQLite connection mutex is held per store call,
  never across an extension process, so it does not reproduce D7. However, commits and queries
  share the runtime lock: a slow commit (for example an fsync under disk contention) still
  delays queries. That is commit latency, not extension latency, and it remains an O11 item.
- *Step 6 extension pool and cross-Namespace fair scheduling: not done.* Extension processes run
  on the requesting thread. Concurrency is bounded by the transport's blocking threads and by the
  per-Namespace queue bound. Fairness is FIFO within a Namespace.
- *Freshness* is judged once, when the command starts. A long call never makes an accepted
  command stale.

**Tests:**
- `concurrency.rs` (6):
  - queries in both Namespaces and another Namespace's command proceed during the call;
  - same-Namespace reopen and unregistration wait for the call and commit after it;
  - fence → external result discarded and `INDETERMINATE`;
  - fence → confined (class `none`) result retried once, then `CONFLICT`;
  - fence → unconfined registration handshake not re-run;
  - full queue → `RESOURCE_LIMIT`. With the queue full, a completed request's retry still gets
    its receipt, and concurrent denials are each journalled before their `FORBIDDEN`;
  - a denial flood while the writer lock is busy: no `FORBIDDEN` is returned before its
    denial is journalled; all 6 are journalled; another principal is not crowded out;
  - overload: past `max_inflight_per_principal`, an allowed and a denied request are refused
    alike with `RESOURCE_LIMIT`, nothing is journalled for them, and the volatile counter
    counts them;
  - durability: with the commit failpoint armed the caller gets an error, never `FORBIDDEN`;
    a `FORBIDDEN` denial survives reopening the SQLite root.
- Lock unit tests (3): FIFO order and the command bound, with denial waiters that do not
  consume command slots; admission per caller and Namespace; release on panic.
- Review fixes (2026-11-20, after `5c0d73c`; found by an automated security review of that
  commit): re-run only after class-`none` sections, the pre-queue replay and quota checks,
  and audit acquisition outside the command bound. Each new assertion was confirmed to fail
  with its fix reverted. A second review (of `972c825`) found that an *unbounded* denial queue
  let denied requests consume command slots. Denials now have their own bound. A third review
  (of `3764c39`) objected to dropping denials at that bound (fail-open audit, contrary to
  AEVC-AUTH-0007); `d41c40c` then coalesced them in memory. The owner rejected that as not
  durable (2026-11-28). The current design is the audit revision above.
- `known_defect_d7_query_during_extension_call`, un-ignored and passing.
- Conformance case `concurrency.query_during_extension_call` [AEVC-EVT-0006].
