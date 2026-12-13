# 0042. Checkout-free query protocol and cursors (PADR-10)

- Status: proposed (as-built record, 2026-12-12; awaiting owner acceptance)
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

## Not changed

- Event cursors never expire, so `CURSOR_EXPIRED` and `SNAPSHOT_REQUIRED` are not introduced.
  Introducing them requires journal retention and an owner decision on public cursor
  semantics (AEVC-EVT-0005).
