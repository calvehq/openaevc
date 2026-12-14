# 0038. A v0.1 data root is marked schema 2 by v0.2's first write

- Status: **accepted** (2026-12-03). Proposed in M11 step 7d (2026-12-02). The owner approved it
  in principle on 2026-12-03, on six conditions. Step 7e met them; see "Conditions of acceptance".
- Date: 2026-12-02; accepted 2026-12-03
- Context: plan §16.5 Scenario T, negative assertion "A v0.1 binary refuses the upgraded root";
  COMPATIBILITY.md ("an older runtime refuses a newer schema version instead of modifying it").

## Context

v0.1.0 and v0.2 both used data-root schema version 1. The v0.2 changes are new aggregate kinds,
genesis events, `derived.*` rows and v0.2 objects. None of them needs DDL, so the version
never changed. v0.1.0 checks only the version on open. It never verifies state.

Step 7d tested Scenario T's negative assertion
(`compat_v01_clients::scenario_t_the_frozen_v01_daemon_refuses_an_upgraded_root`). The test
used the real `populated` v0.1.0 fixture:

- the frozen v0.1.0 `openaevcd` served it (the control);
- the root was migrated by paged genesis;
- the v0.2 daemon served it;
- the frozen v0.1.0 daemon **served it again**.

That run failed the test. COMPATIBILITY.md had recorded the case as "not tested". ADR 0030's
"it already refuses v0.2 roots by schema version" was wrong, because both versions were 1.

A v0.1 binary writing to a root that v0.2 has written could break v0.2's guarantees. It could,
for example, append events without state deltas after genesis. v0.2 would then refuse that root
at startup, and no supported path leads back.

## Decision

1. **Version.** `SCHEMA_VERSION` becomes 2. Migration 2 adds no table. It records
   `meta.format = 'openaevc-0.2'` and sets `schema_version = 2`. v0.1.0 refuses any version
   above 1 with "newer than supported; refusing to downgrade", unchanged code in the frozen
   binary.
2. **When it changes.**
   - A schema-1 (v0.1.0) root is opened and read as it is, so v0.2 still reads every v0.1
     root (C31, `compat_v01_roots`).
   - **Every transaction that changes a legacy root's rows marks it**, in that same SQLite
     transaction (`mark_current` in `store/sqlite.rs`). A failed, refused or crashed transaction
     leaves the root unmarked. There are exactly three such paths, and every v0.2 writer
     (daemon, runtime, `openaevc-migrate genesis` and `reserved-prefix`, `openaevcd gc`) reaches
     the rows only through them:
     - `Store::commit`: every authoritative write, including each genesis page and the reserved
       prefix retirement;
     - `Store::prune_requests`, when it deletes at least one request record;
     - `SqliteStore::collect_garbage`, when it deletes at least one object row.
     Pruning or collection that deletes nothing changes nothing and does not mark.
   - Read-only use never marks a root: `openaevc-migrate genesis --plan`, `openaevc-inspect`,
     and a migration refused by its preconditions ("refuses, without writing").
   - An explicit `migrate: true` open (`openaevcd run --migrate`, `storage.auto_migrate`)
     marks the root at open, as numbered migrations always have.
3. **Recorded source version.** `openaevc-migrate genesis` records the root's on-disk version
   (`SqliteStore::schema_version()`, 1 for a v0.1 root) as `source_schema_version` in the
   genesis begin event. It used to record the constant. A resumed migration keeps the version
   its begin event recorded.

## Consequences

- After any v0.2 change to its rows, the v0.1.0 binary refuses the root.
- **Guarantees for a root v0.2 has only read** (tested; see Tests): its logical state is
  unchanged. Every row of every table, the schema version included, is identical, and so are
  the bytes of every CAS file. The canonical history (the journal rows: sequence, event id,
  hash, previous hash, body) is therefore unchanged, and v0.1.0 still opens the root. *Physical*
  byte identity of the database files is **not** guaranteed and not needed. Opening in WAL mode
  can create or checkpoint `runtime.sqlite3-wal`/`-shm` and leaves free-page layout to SQLite.
  The store also creates its working directories, writes `locks/owner` and empties `tmp/`.
- **Guarantees for the marking transaction** (tested): it changes `meta.schema_version` from 1
  to 2, adds `meta.format = 'openaevc-0.2'`, and adds or changes only the rows its own write
  carries. Every pre-existing row is left byte-for-byte as it was: v0.1 objects (digests and
  stored envelopes with their signatures), index entries, journal entries, aggregates and
  request records. CAS files are not rewritten.
- New roots are created at version 2.
- Downgrades stay unsupported, as COMPATIBILITY.md has always said. Restoring the pre-migration
  backup is the only way back to v0.1.0. That backup is already required by the genesis
  migration's `--backup-confirmed`.
- No data changes and no DDL.
- An operator running `openaevcd gc` on a v0.1 root that has garbage, or a v0.2 daemon whose
  maintenance tick prunes expired request records, marks the root. That is intended: from then
  on the rows differ from what v0.1.0 left.

## Conditions of acceptance (owner, 2026-12-03) and how they are met

1. Verify the implementation against this text. Done in step 7e. That review found that request
   pruning and garbage collection deleted rows of a v0.1 root without marking it. Both now mark,
   in the same transaction (Decision 2).
2. Replace the untested "byte-identical in content" assertion with precise logical-state and
   canonical-history guarantees. See Consequences: logical state (every row), CAS bytes and journal
   rows are guaranteed and tested; physical file bytes are explicitly not guaranteed.
3. Tests for a read-only open, the first write, a rollback, an interrupted commit and refusal by
   the frozen v0.1 daemon. See Tests.
4. Every authoritative v0.2 write, migration paths included, marks the root atomically. Commits
   cover genesis and the reserved-prefix migration; pruning and collection now mark too.
5. Existing v0.1 objects, digests, signatures and journal entries are unchanged. `assert_preserved`
   checks every pre-existing row after marking. The v0.1.0 fixtures store every object inline (they
   have no CAS files), so v0.1 object bytes are covered by the `objects.inline_bytes` rows; CAS
   files the root has are compared too.
6. `mutant.legacy_root_never_marked` fails for the intended reason. Applied in the working tree,
   the frozen-daemon test fails with "the frozen v0.1.0 daemon served the upgraded root". The
   catalog's in-sandbox check is the `t.rs` version assertion and the storage test: the sandbox has
   no `v0.1.0` tag, so the frozen binary cannot be built there.

## Alternatives considered

- **Bump only at the end of genesis.** A v0.1 root with no Namespaces needs no genesis. v0.2
  could then write to it while it stayed at version 1, and v0.1.0 could open it afterwards.
- **Require an explicit migration before v0.2 opens a v0.1 root at all.** Read-only tools and
  `--plan` would then need a writable migration first, contradicting "refuses, without
  writing".
- **A marker file outside SQLite.** v0.1.0 does not read it, so it would not refuse.

## Tests

- `crates/openaevc/tests/storage.rs`, all on the real `populated` v0.1.0 fixture:
  - `read_only_opens_change_no_row_of_any_v01_fixture`: two read-only opens of each of the five
    v0.1.0 fixtures (`empty`, `populated`, `large`, `wal` with an uncheckpointed WAL, `d1-stuck`)
    leave version 1 and an identical logical dump.
  - `a_v01_root_is_marked_by_its_first_commit_only`:
    - two read-only opens leave version 1 and an identical logical dump (every row of every
      table) and identical CAS bytes;
    - a commit failed at a failpoint, and a commit refused and rolled back by validation, both
      leave version 1 and an identical dump;
    - the first commit gives 2 durably; every pre-existing row and CAS file is unchanged;
    - an explicit migration gives 2 at open, again with every pre-existing row unchanged.
  - `an_interrupted_first_commit_marks_only_with_its_write`: a child process aborted
    (`SIGABRT`, no rollback code runs) inside the first commit.
    - Killed before the SQLite commit: the root reopens at 1 with an identical dump.
    - Killed after it: the root is at 2 and holds the write.
  - `maintenance_deletes_mark_a_v01_root_and_no_op_maintenance_does_not`: pruning and
    collection that delete nothing leave 1 and an identical dump; pruning that deletes, and
    collection of an unreferenced object row, give 2.
- `crates/openaevc-testkit/tests/scenarios/t.rs`:
  - every v0.1 fixture is at 1 before migration and at 2 after it;
  - a refused migration leaves 1.
- `bins/openaevcd/tests/compat_v01_clients.rs`
  `scenario_t_the_frozen_v01_daemon_refuses_an_upgraded_root`, with the real frozen v0.1.0
  daemon:
  - it serves the v0.1 root (control);
  - v0.2 opens and plans the root read-only, and the frozen daemon still serves it;
  - the root is migrated and served by v0.2;
  - the frozen daemon must then refuse it.
- Mutation (`tooling/mutants/catalog.toml`):
  - `mutant.legacy_root_never_marked` (commits never mark);
  - `mutant.prune_never_marks` and `mutant.gc_never_marks`.
  The recorded mutation runs also include the kill run against the frozen daemon.
