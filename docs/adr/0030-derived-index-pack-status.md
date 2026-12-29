# 0030. First derived index: ChangePack status listing (O10 step B; plan §9.1–9.3, MA-15/21/22/24, Scenario Q)

- Status: **implementation authorized by the owner (2026-11-28)**, provided the index is disposable, reproducible, revision-aware, bounded, authorization-safe, and never an authoritative source. **Implemented on `feat/v0.2.0`** (see "Implementation" below).
- Date: 2026-11-20
- Plan: §9.1 (three layers), §9.2 (projection identity, freshness, rebuild), §9.3 (eager
  ChangePack status list), M6 gate (MA-15, MA-21–24, Scenario Q), ADR 0029 decision 6.

## Context

There is no layer-3 (derived) index today. Every query reads authoritative aggregates (layer 2),
which §9.1.1 says are never called derived. A one-state listing ("all SEALED packs") must
scan every ChangePack; §9.3 forbids that for a 10k-pack project. The M6 gate needs a
rebuildable index with equivalence, crash and duplicate-delivery properties, and ADR 0029's
first-page budget cannot be measured without one.

## Decision

1. **Storage without DDL.** Index rows live in the `aggregates` table under a reserved kind
   prefix `derived.` (here `derived.pack_status`, key `{ns}/{state}/{pack}`), plus one
   descriptor row `derived.meta` / `{ns}/pack_status`. Store changes:
   - `derived.*` kinds join `UNCOVERED_KINDS`. They are outside the state commitment, because
     they are rebuildable and never authoritative. Startup verification therefore ignores
     them, and index verification (item 6) checks them instead.
   - `WriteBatch` gains deletes, allowed **only** for `derived.*` kinds and rejected for every
     other kind (INV-057 stays intact for authoritative rows).
2. **Eager maintenance in the same commit** (§9.2 allows this when it is lightweight). When a
   commit writes a ChangePack aggregate whose state changed, the same batch deletes the old
   `{state}/{pack}` row and puts the new one. The work is O(packs changed). The descriptor
   carries `{schema_version, algorithm_version, generation, change_counter,
   source_seq_at_build, status: BUILDING | CURRENT}`. `change_counter` increments in every
   commit that changes an index row.
3. **Query.** `ListChangePacks{state?, after?, limit?}` is a new spec ID, presentation-only.
   - With a `state` and a CURRENT index matching this algorithm version, it is a keyset range
     scan over `{ns}/{state}/`.
   - Otherwise it falls back to the authoritative scan and reports `index: "authoritative"`,
     so the answer is the same and only the cost differs.
   - Each row is cross-checked against the authoritative pack aggregate before it is returned.
     A mismatch excludes the row and flags `index_stale: true`.
4. **Cursors (MA-21).** A cursor carries `{state, last_pack, generation, change_counter}`. A
   page whose index has since changed refuses the cursor with `CONFLICT` ("the listing changed;
   restart"), so one paging session never shows duplicates or gaps.
5. **Authority (INV-024).** No command or policy reads `derived.*`. A unit test asserts that
   handlers never call the index read path; Scenario Q corrupts index rows and shows that
   qualification and promotion are unaffected.
6. **Operator workflows** (`openaevc-inspect index status|verify|rebuild|drop <root>`), offline
   under the data-root lock:
   - `rebuild` writes a new generation's rows under `BUILDING`, then switches the
     descriptor to `CURRENT` in one final commit. A crash mid-rebuild leaves the previous
     generation (or none, and then the authoritative fallback): MA-22.
   - Maintenance is absolute (put/delete by key), never an increment, so applying the same
     change twice gives the same index (MA-24).
   - `verify` compares every row with an oracle built from the authoritative aggregates.
   - `drop` deletes the rows, and queries fall back.
7. **Scope.** One index only (pack status), to prove the mechanism and measure the ADR 0029
   budget. Evidence-by-subject, reverse references and the others in §9.3 follow under
   later ADRs.

## Consequences

- One new store capability: deletes, for derived kinds only. One new query. One inspector
  command group.
- Startup verification cost is unchanged, since derived rows are skipped. Index verification
  is a separate, operator-run O(rows) pass.
- A v0.1 binary opening a v0.2 root sees unknown aggregate kinds.
  *Original text, kept for history and **false** when written:* "It already refuses v0.2 roots
  by schema version, so this changes nothing."
  *Correction (step 7d, 2026-12-02; restated 2026-12-03):* v0.1.0 and v0.2 both used data-root
  schema version 1 until step 7d, so v0.1.0 had nothing to refuse. The frozen v0.1.0 daemon
  served a root that v0.2 had migrated and served (Scenario T, first run failed). Since ADR 0038
  every v0.2 transaction that changes a v0.1 root's rows marks it schema 2 in the same
  transaction, and v0.1.0 refuses schema 2. Roots v0.2 only read stay at 1 and v0.1.0 still opens
  them; there the unknown-aggregate concern does not arise, because v0.2 wrote nothing.

## Alternatives considered

- **A separate SQLite table:** needs DDL and a schema-v2 migration (plan §13.2), for no
  functional gain at this scope.
- **Outbox-driven asynchronous refresh:** adds a worker and lag. It is not needed while eager
  maintenance stays O(packs changed) per commit; it may be needed for later, heavier indexes.

## Implementation (2026-11-28) and the owner's conditions

- **Disposable:** `derived.*` rows are outside the state commitment (`store::is_uncovered`).
  `openaevc-inspect index drop` removes them, and listings then fall back to the
  authoritative scan; maintenance does not resurrect a dropped index.
  Tests: `derived_index.rs` drop/corrupt/rebuild; inspector `index_drop_and_rebuild_round_trip`.
- **Reproducible:** `index rebuild` writes the oracle's rows (`rows_for`, deterministic) in one
  atomic commit. Rebuilding twice gives identical rows (MA-24), and an interruption leaves the
  previous index (MA-22).
- **Revision-aware:** the descriptor carries `algorithm_version` and a `change_counter` that
  increments in every commit changing a row. Cursors carry the counter, and a changed listing
  refuses them with `CONFLICT` (MA-21; authoritative cursors carry the journal head).
- **Bounded:** an indexed page reads at most `limit` index rows plus one pack per row
  (`scanned` = page size at 2 000 packs, against 2 000 for the scan). Pages are clamped to
  `max_page`.
- **Authorization-safe:** `ListChangePacks` needs `namespace.read`, the same authority as
  `GetChangePack`.
- **Never authoritative:** every returned row is checked against the pack aggregate, so a
  forged or stale row is left out and flagged `index_stale`. No command, policy, qualification
  or promotion reads `derived.*`. A forged row did not affect sealing, qualification or
  promotion (INV-024), and startup verification still passes.
- Namespaces created before this change have no descriptor. They are served by the scan until
  `index rebuild` (no implicit partial index).
- Spec: AEVC-LIFE-0012. Conformance: `lifecycle.list_change_packs`.
- Not done: the indexed first-page latency budget (ADR 0029 decision 6) on the designated
  reference environment (PENDING_EXTERNAL).

## Later status (2026-12-28): completeness defect found and fixed

- The heading above read "Proposed decision" until now; the decision was authorized and
  implemented on 2026-11-28, so only the heading changed. Formal acceptance of this ADR is
  still the owner's to record.
- **Defect.** The cross-check caught forged and stale rows, but not a *missing* one: a pack whose
  row was deleted or never written was silently left out of its state's listing, with
  `index_stale: false`. The specification already required the answer to equal the
  authoritative one; its sentence allowing a damaged index to "omit or delay rows" contradicted
  that and was corrected.
- **Fix (algorithm version 2).** The descriptor counts the packs in each state, maintained in the
  same commit as the rows. A derived page is served only when the state's row count equals that
  count and every row on the page matches its pack; with keys unique per pack, the rows are then
  exactly that state's packs. Otherwise a fresh listing is answered by the authoritative scan
  (`index_stale: true`) and a derived cursor is refused with `CONFLICT`. `index verify` also
  compares the counts. Version-1 descriptors are not usable: their listings use the scan until
  `index rebuild`. Counting adds one range count over the state's index rows per page.
- **Residual, for the owner.** The rows and the descriptor are outside the state commitment.
  Someone who can write the database and edits both consistently (deletes a row *and*
  decrements that state's count to match) can still hide a pack from a derived
  page; `index verify` detects it. Closing that too would mean committing the per-state counts
  in authoritative, hash-chained state (a schema change), or giving up the index's speed.
  Test: `derived_index.rs::a_missing_row_is_detected_not_silently_omitted`.


## Later status (2026-12-29): adversarial review

A maintainer-led, AI-assisted adversarial review of the v0.2.0 candidate (not an independent
human review) found two further issues.

- **The residual above is wider than stated. Open against AEVC-LIFE-0012.** The count check
  covers the whole state, but rows are checked only on the requested page. A store writer can
  hide a pack without touching the descriptor:
  - delete the pack's row;
  - add a junk row in the same state beyond the page.

  The count still agrees, and the first page is served as `index: "derived"`,
  `index_stale: false`, without the pack. A later page reaches the junk row and refuses its
  cursor with `CONFLICT`, but the first page was already served as clean. Accidental damage of
  this exact shape is implausible; it takes deliberate writes to derived rows, the same
  attacker as the residual above. The specification's requirement stays as written ("never
  omit, add or change a row"), and the reference runtime does not yet meet it against this
  attacker. Options for the owner:
  - commit the per-state counts, or an order-independent digest of each state's pack IDs, in
    authoritative, hash-chained state, and compare it over the state's index keys;
  - limit the requirement to damage that the checks can see, stating the store-writer
    exclusion. This weakens the specification and needs explicit approval.

  `index verify` and the authoritative listing detect the edit either way.
- **Fixed: a version-skew window.** A binary whose index algorithm version differs from the
  descriptor's does not maintain the rows. It also left the descriptor `CURRENT`, so after a
  rollback a binary of the descriptor's version served rows that miss the packs committed
  meanwhile. Such a binary now marks the descriptor `STALE` (a third status besides `BUILDING`
  and `CURRENT`); listings then use the scan until `index rebuild`.
  Test: `derived_index.rs::packs_written_under_another_index_version_mark_it_stale`.
