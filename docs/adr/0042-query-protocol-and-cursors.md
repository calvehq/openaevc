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
- **Large content** goes through chunked manifests with per-chunk verification (ADR 0025,
  ADR 0028), not through query responses.

## Open (plan §10, P1)

- A per-endpoint maximum response size and execution time. Today a response is bounded only by
  `limit` × the largest entry.
- `GetOperationStatus`, as one view of an operation's reconciliation state. Today that state is
  spread over `GetExecution`, `GetReceipt` and the invocation records on results.
- Evidence reverse references: which packs and results cite an evidence object.

These remain P1 commitments (plan §0.1). Each needs an implementation or an explicit owner
re-scoping.
