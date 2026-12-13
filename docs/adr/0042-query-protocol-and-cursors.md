# 0042. Checkout-free query protocol and cursors (PADR-10)

- Status: **conditionally approved** (owner decision 2026-12-13). Final acceptance follows the
  owner's review of the evidence for conditions C1–C3 below.
- Date: 2026-12-12

## Context

Plan §10 asks for bounded, checkout-free queries. Each needs a stable sort key, an `after`
cursor, a limit, a response-size bound and an execution-time bound, plus explicit gap
behaviour for event feeds. This ADR records what v0.2 implements and what is still open.

## Decision

- **Source.** Queries answer from authoritative records or from derived indexes whose health is
  reported (AEVC-QRY-0005, ADR 0030). They never need a checked-out project. A derived read
  failure falls back to the authoritative scan. It is never read as an empty result.
- **Paging.** High-cardinality listings use keyset paging, never offsets: `after` plus `limit`,
  clamped to `1..=max_page` (reference default 1000), with `next` while more remain. Keys are
  stable: event sequence, result creation order, Baseline ID, object digest. Examples:
  `ListEvents`, `ListPackResults`, `ListBaselines`, `ListReceipts`, `ListGenerations`,
  `ListExecutions`, `ListChangePacks`, `ListObjectDigests`, `ListManifestChunks`.
- **Traversal.** Graph traversals take `max_depth` and `limit` and report `truncated`
  (AEVC-QRY-0006).
- **Events.** Cursors never expire: the journal is never pruned (`spec/events.md`, informative
  note under AEVC-EVT-0005). So there is no `CURSOR_EXPIRED`/`SNAPSHOT_REQUIRED` outcome. A
  slow subscriber is disconnected and resumes from its last sequence (AEVC-TRN-0004).
  `namespace.read` is re-authorized on every delivery.
- **Operation status** (AEVC-QRY-0007). `GetOperationStatus` reads the request record and
  receipt, the execution aggregate or the invocation record. It adds no state machine of its
  own. An unrecorded command is `NOT_RECORDED` or `UNKNOWN`, never failed; a lost execution and
  an indeterminate invocation require reconciliation.
- **Large content** goes through chunked manifests with per-chunk verification (ADR 0025,
  ADR 0028), not through query responses.

- **Budgets** (AEVC-QRY-0009). Every answer is bounded by a response-byte budget and is
  refused whole (`RESOURCE_LIMIT`) rather than truncated. Paged answers state completeness
  (`next`) and the journal sequence observed (`source_seq`). Work is bounded per page; no
  execution-time limit is promised, because a transport timeout does not stop the work.
- **Bounded journal page** (AEVC-QRY-0008). `ListEventPage` reads at most `max_event_scan`
  events, says `complete` only when it reached the head, and refuses a cursor ahead of the
  head. `ListEvents` keeps its 0.1 meaning.
- **Evidence reverse references** (AEVC-QRY-0010). Answered from the subject pack's typed
  records and confirmed from immutable objects. There is no derived index to trust or repair.
  The scope (`subject_pack`) is stated in every answer; cross-pack `sources` citations are not
  inventoried.

## Owner conditions (2026-12-13) and how they are met

- **C1. Event cursors do not expire.** They are kept non-expiring (see "Not changed").
- **C2. Transaction-group paging (D12) stays within the hard limits.** Results recorded by one
  transaction share their `sequence`, the paging key, so a page never ends inside such a group
  (AEVC-QRY-0001/0010). The limits:
  - Response bytes (AEVC-QRY-0009): every query answer passes the one budget check at the query
    exit, so a page carrying a group is answered whole or refused `RESOURCE_LIMIT`, never cut.
  - Work: a page never reads more than `max_page` results. A group larger than that is refused
    with `RESOURCE_LIMIT` (not retryable), not split or carried past it. `max_page` must be at
    least 1, checked when the runtime opens.
  - Memory: unchanged. The pack's result index is read whole, as it was before D12.

  In the reference host a group is at most 17 results: the 16 evidence objects one invocation may
  attach, plus its result. Every other command records one result. So with the default
  `max_page` (1000) the refusal is unreachable, and with a `limit` below 17 a page may carry up to
  17 results. A composite cursor was considered and not adopted. It would change the query
  shape, and the group size is already bounded. The refusal is the explicit bounded failure for
  configurations below that bound.
- **C3. Adversarial tests.** `result_paging.rs` covers:
  - a maximal 17-result group, walked with every limit from 1 to 20, against the unpaged answer,
    for both queries and a typed filter: nothing skipped, nothing repeated, the same order on
    every walk;
  - the attachment cap: a 17th attachment fails the invocation and records nothing;
  - a group above a small `max_page`: refused, and no answered page exceeds it;
  - a group page over the response budget: refused whole;
  - authorization of a cursor inside the pack;
  - `max_page = 0` refused when the runtime opens.

  Each new guard has a catalog mutant (`mutant.result_page_*`, `mutant.zero_max_page_opens`).
  A unit test checks the paging function, and the evidence-reference oracle test runs on a
  fixture that always has a shared-sequence group.

## Not changed

- Event cursors never expire, so `CURSOR_EXPIRED` and `SNAPSHOT_REQUIRED` are not introduced.
  Introducing them requires journal retention and an owner decision on public cursor
  semantics (AEVC-EVT-0005).
