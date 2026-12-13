# Data roots written by OpenAEVC v0.1.0

Frozen inputs for `compat.v01_sqlite_root` (`crates/openaevc-testkit/tests/compat_v01_roots.rs`),
the genesis migration tests and Scenario T (`crates/openaevc-testkit/tests/scenarios/t.rs`,
`bins/openaevcd/tests/compat_v01_clients.rs`).
Written by the `v0.1.0` tag (`5720d3e`, rusqlite 0.37.0 / bundled SQLite of libsqlite3-sys
0.35.0) with the generator kept here as `gen_v01_roots.rs.txt`:

```text
git worktree add --detach <dir> v0.1.0
cp gen_v01_roots.rs.txt <dir>/crates/openaevc-testkit/tests/gen_v01_roots.rs
OUT=<this directory> cargo test -p openaevc-testkit --all-features --test gen_v01_roots -- --ignored
# large/ and d1-stuck/ (M11 step 7d):
cp gen_v01_roots_t.rs.txt <dir>/crates/openaevc-testkit/tests/gen_v01_roots_t.rs
OUT=<this directory> cargo test -p openaevc-testkit --all-features --test gen_v01_roots_t -- --ignored
```

Step 7d generated `large/` and `d1-stuck/` from `git archive v0.1.0` (commit `5720d3e`), not a
worktree, with the tree's own `Cargo.lock`.

| Directory | State |
|---|---|
| `empty/` | A freshly created root, closed cleanly. |
| `populated/` | A Namespace with principals, a kept and a revoked grant, an open pack, a promoted pack and a Baseline; closed cleanly (WAL checkpointed). |
| `large/` | One Namespace with 400 packs, every other one sealed, qualified and promoted (200 PromotedPacks); closed cleanly. Written by `gen_v01_roots_t.rs.txt` (M11 step 7d, 2026-12-02). |
| `d1-stuck/` | A pack whose generation-2 `reference-kv` effect was carried into generation 3 by a reopen: v0.1.0 qualifies it but refuses to promote it (D1, `NOT_QUALIFIED`, recorded in `fixture.json`). Written by `gen_v01_roots_t.rs.txt`. |
| `oversized-result/` | A promoted pack, and a qualified pack whose stored verification result has 1,025 facts (one over the per-result limit 0.1.1 introduced; v0.1.0 had none). Written by `gen_v01_roots_oversized.rs.txt` from `git archive v0.1.0` with `fact-flood-mode.patch` applied to the conformance-fixtures extension only (runtime, store, SDK and testkit unmodified), 2026-12-12. |
| `wal/` | The same content copied while the root was open: `runtime.sqlite3` is nearly empty and the data lives in uncheckpointed frames of `runtime.sqlite3-wal`. The `-shm` index is omitted and is rebuilt by the next opener, as after a crash. |

`fixture.json` records the deterministic seeds and IDs the test authenticates with. Never edit
these files; regenerate only at the `v0.1.0` tag.
