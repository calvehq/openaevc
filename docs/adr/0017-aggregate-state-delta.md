# 0017. Aggregate state deltas and startup state verification (PADR-18, D11)

- Status: accepted
- Date: 2026-11-18

## Decision

- The final event of every commit carries `aevc.state_delta`: sorted `(kind, key, digest)` of every
  aggregate written, where `digest = SHA-256("aevc.aggregate.v1\0" || key-sorted JSON)`.
  Aggregates are runtime JSON (they may contain `null`), so canonical CBOR does not apply.
- `validate_batch` (shared by every backend) rejects a batch whose aggregate writes differ from the
  declared delta, or that writes aggregates without an event (INV-057).
- The runtime's checkpoint pointer is exempt: it is written after its events are hashed and is
  authenticated by the runtime-signed checkpoint object, which startup already verifies.
- A new Namespace marks its first event with `aevc.genesis` (empty state). Startup replays every
  delta from genesis and compares with every aggregate row of the Namespace; any difference is
  `STORAGE_INTEGRITY_ERROR` and nothing is repaired.
- Deviation from the plan: genesis is a body marker, not separate `state.genesis.begin/end` events,
  so sequence numbers of existing workflows are unchanged. Paged genesis for existing v0.1 roots
  (M10) will use separate events.

## Consequences

Detection, not reconstruction: contents still need backups. Pre-v0.2 Namespaces are unverified
until migrated. Full verification is O(events + rows) at startup; measure before adding a signed
state root (R-06).
