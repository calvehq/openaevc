# 0022. v0.2 compatibility record, including the rusqlite 0.41.1 decision (PADR-12, C31)

- Status: accepted (partially verified; see "Not verified")
- Date: 2026-11-18

## Decisions

- **Library upgrades do not change the protocol or stored schema.** rusqlite 0.41.1 /
  libsqlite3-sys 0.39.1 (bundled SQLite 3.54.1) is pinned (`=`-compatible `0.41.1`), one link
  provider, `store`-only; no immutable object is recanonicalised; data-root schema stays 1.
- **Wire compatibility.** New fields are optional and omitted when absent; v0.2 runtimes accept
  v0.1 envelopes. v0.1 Rust clients reject unknown fields (`outcome_unknown`, new provenance and
  manifest fields) when decoding responses that carry them.
- **Extension contract.** The host speaks 0.1 and 0.2 and records the negotiated version;
  contract-0.1 extensions keep working, with `apply_effect` narrowed unless approved.
- **Data roots.** v0.1 roots open unchanged; their Namespaces are unverified until M10 genesis.
- **Golden fixtures needed:** a data root written by v0.1.0 (rusqlite 0.37) — empty, populated,
  and with uncheckpointed WAL frames — opened by v0.2 (`fixtures/data-roots/v0.1.0/`).

## Not verified here

Windows/macOS builds, the MSRV 1.89 job, `cargo deny`/`cargo audit` (PENDING_EXTERNAL).

*Later status (2026-12-14):* CI now runs the workspace tests on Linux, macOS and Windows, the
MSRV 1.89 check and `cargo deny`. All pass at the cross-platform candidate `b7d95e0`.
