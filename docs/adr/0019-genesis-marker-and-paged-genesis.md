# 0019. Genesis: first-event marker for new roots, paged genesis for existing roots (PADR-18)

- Status: accepted for new roots; existing-root migration **implemented** per plan §9.1.1 (owner
  sequence step 6, 2026-11-29) with the deviations listed under "Implementation (M10)"; those
  deviations await owner confirmation
- Date: 2026-11-18

## Context

Plan §9.1.1 specifies genesis as runtime events `state.genesis.begin`, N × `state.genesis.page`,
`state.genesis.end`, bound to a content-derived `snapshot_root`. For a **new** Namespace (count 0)
those would be two extra events in the creation command, shifting every later sequence number
that existing tests, SDK examples and v0.1 fixtures assert (e.g. one-event commands have
`first_seq == last_seq`).

## Decision

1. **New Namespaces (implemented, AEVC-REC-0005).** The first event of the journal carries
   `aevc.genesis = {version: 1, count: 0, snapshot_root}` in its body. `snapshot_root` is the
   snapshot commitment of the empty sequence:
   `R0 = SHA-256("aevc.snapshot.v1\0")`,
   `R(i) = SHA-256(R(i-1) || u32be(len kind) || kind || u32be(len key) || key || digest)`.
   Startup verification requires the marker to equal exactly this value and refuses anything else.
   The marker is covered by the event hash chain and signed checkpoints like any body field.
2. **Guarantees reconciled with the plan.** For a count-0 genesis the plan's `begin`/`end` pair
   carries only `{migration_id, snapshot_id, snapshot_root, expected_count = 0, …}`; with no source
   rows there is no snapshot to page, no source head to anchor and no resumption. The marker
   preserves the guarantees that matter for count 0: the starting state is committed (empty, by
   `snapshot_root`), it is journal-anchored, and every later aggregate write must appear in a
   hash-chained delta. No sequence number changes.
3. **Existing v0.1 roots (M10, not implemented).** Migration writes the plan's separate
   `state.genesis.begin/page/end` events with the same `snapshot_commitment` algorithm over the
   complete sorted `(kind, key, aggregate digest)` sequence, under an exclusive `migration_owner`,
   with the trust preconditions, per-page re-reads, crash resumption and refusal states of plan
   §9.1.1 steps 1–8. Until then, Namespaces without genesis are served **unverified** and reported
   as such (COMPATIBILITY.md); this is a release blocker for any claim that v0.1 roots are covered.

## Consequences

- One commitment algorithm (`store::snapshot_commitment`) serves both forms.
- `page_cap` and the maximum-key-length golden fixture are M10 work.

## Implementation (M10, 2026-11-29)

`store::genesis` (AEVC-REC-0006) and `openaevc-migrate genesis`. One reader (`genesis::replay`)
serves startup verification and crash resumption, and the writer runs each page through that
reader's checks before committing it. Deviations from plan §9.1.1, for owner confirmation:

1. **Second opener while the owner is live** gets `CONFLICT` from the existing filesystem writer
   lock ("in use by another runtime process"), not `RECOVERY_REQUIRED`. `RECOVERY_REQUIRED` is
   returned once the lock is free but the durable owner row remains (runtime startup, or a
   migration run without `--take-over`).
2. **Migration progress is the journal itself.** The page events are the progress record; there
   is no separate progress row. Each page event commits alone, so event and progress are atomic
   by construction. Only the owner row (`migration.owner`, an uncovered kind) is separate.
3. **No `RESOURCE_CHANGED` code.** A changed source on resumption fails with
   `STORAGE_INTEGRITY_ERROR` and a "restore the confirmed backup" message; no new wire error code
   was added for an offline tool.
4. **Validation scope after a crash during the final owner release**: the resumed run has no
   pending Namespace left and releases the owner without re-verifying; runtime startup then
   performs the full AEVC-REC-0005 verification of every Namespace before serving.
5. **Memory.** The writer streams (one pass for the snapshot, one bounded page at a time) and
   SQLite pages seek the primary key (row-value keyset). Startup verification still holds the
   `(kind, key) → digest` map of AEVC-REC-0005, O(rows). Peak RSS has not been measured for
   genesis.
6. **Keys are `(kind, key)` pairs** and the first page has index 0; `source_checkpoint_digest` is
   all-zero when a Namespace has no checkpoint; the checkpoint's signing key is checked by the
   runtime at startup (the offline tool has no runtime key).
