# Compatibility

| Package version | Released   | Protocol | Extension contract | Conformance suite | Data root schema |
| --------------- | ---------- | -------- | ------------------ | ----------------- | ---------------- |
| 0.1.2           | 2026-12-12 | 0.1.0    | 0.1.0              | 0.1.0             | 1                |
| 0.1.1           | 2026-12-11 | 0.1.0    | 0.1.0              | 0.1.0             | 1                |
| 0.1.0           | 2026-10-12 | 0.1.0    | 0.1.0              | 0.1.0             | 1                |

Pre-1.0, breaking protocol changes increment the minor version. After 1.0: patch = clarification with no wire break, minor = backward-compatible addition, major = incompatible.

Storage: migrations are forward-only and numbered. Release N opens data roots written by N-1. Downgrades are not supported; an older runtime refuses a newer schema version instead of modifying it. This depends on the schema version actually changing: until M11 step 7d, v0.1.0 and v0.2 both wrote version 1, and the v0.1.0 daemon served a root v0.2 had migrated (ADR 0030 wrongly said it was already refused). ADR 0038 closes that gap; see "Migrating a v0.1 root" below.

Immutable objects are never reinterpreted: an incompatible object change introduces a new object kind or schema version.

## Toward 0.2.0 (unreleased)

- **Data roots.** Schema 1 is unchanged; a v0.1 root opens as before. Namespaces created by a v0.2
  runtime start from an empty `aevc.genesis` and are state-verified at every startup. Namespaces
  created before v0.2 are served unverified until the offline `openaevc-migrate genesis` writes
  their paged genesis (AEVC-REC-0006); v0.2 integrity commitments start at genesis and never
  authenticate earlier aggregate history.
- **Behaviour changes.** A v0.1 pack stuck by D1 (reopened with effects) becomes sealable and
  promotable after re-verification. A retried `StartExecution` with the same key and fingerprint
  now returns the execution instead of `CONFLICT` once it is terminal.
- **Extensions.** Contract-0.1 extensions that emit facts outside their extension ID, or under a
  runtime prefix, now fail with `EXTENSION_FAILED`. Stored results with inadmissible facts block
  qualification (`EVIDENCE_INVALID`) until re-verified.
- **Configuration.** `max_page = 0` is refused when the runtime opens. A v0.1 runtime accepted it
  and answered every bounded listing with an empty page.
- **Grants.** Grants carrying `aevc.packs` are rejected by v0.1 runtimes (fail closed).
- **Errors.** `outcome_unknown` is a new optional error field; v0.1 Rust clients reject unknown
  error fields when decoding.
- **Not verified here.** Windows/macOS builds and the MSRV 1.89 job.
- **Extension registrations.** Registrations stored by v0.1 keep running unconfined (their
  implicit approval) until re-registered. Every new registration *and every update* of an
  existing one on an unconfined runner needs `approve_unconfined: true`; an update without it
  stops the extension from running (`SANDBOX_UNAVAILABLE`) instead of inheriting the old approval.
  v0.1 extensions negotiate contract 0.1: their `apply_effect` loses process, network, secret and
  write capabilities unless re-registered with `legacy_external_apply: true`.
- **v0.1.0 data roots** (rusqlite 0.37; empty, populated, uncheckpointed WAL) are verified to open,
  serve history and accept commands (`compat_v01_roots`).
  Their Namespaces have no genesis, so their aggregate state is **not integrity-verified** until
  migrated (AEVC-REC-0006): the daemon logs `daemon.state_unverified` for each at startup,
  `Runtime::unverified_namespaces` lists them, and `openaevc-inspect verify-state` reports them as
  `unverified` and exits non-zero.
- **Migrating a v0.1 root (AEVC-REC-0006).** With the daemon stopped and a verified backup taken:
  `openaevc-migrate genesis <root> --plan` lists the Namespaces without genesis and their journal
  heads (read-only); compare each head with your external anchor, then run
  `openaevc-migrate genesis <root> --backup-confirmed <backup> --head <namespace>=<digest> ...`.
  It refuses, without writing, if the root fails integrity verification or a head differs. It
  appends `state.genesis.begin/page/end` events and changes no aggregate row. Until it has
  verified every migrated Namespace the daemon refuses to start (`RECOVERY_REQUIRED`); after a
  crash, rerun it with `--take-over <migration_id>`, which resumes only if the source rows are
  unchanged and otherwise tells you to restore the backup. Nothing is ever repaired. The
  migration changes no table. Since step 7d (ADR 0038), **every v0.2 transaction that changes a
  v0.1 root's rows** (a commit, including each genesis page; request pruning or garbage collection
  that deletes a row; an explicit `--migrate` open) marks it schema version 2 in the same
  transaction. Read-only use (`--plan`, `openaevc-inspect`, a refused migration) leaves it at 1
  with every row unchanged. The v0.1.0 binary refuses
  schema 2 ("newer than supported; refusing to downgrade"), so it cannot open a root v0.2 has
  changed, and still opens one v0.2 only read: both tested with the frozen v0.1.0 daemon
  (`compat_v01_clients::scenario_t_the_frozen_v01_daemon_refuses_an_upgraded_root`).
  The pre-migration backup is the only way back to v0.1.0.
  Genesis authenticates the rows **as found at migration**, not their v0.1 history.
- **Reserved `aevc.` registrations from v0.1 (AEVC-EXT-0019).** They keep their records and
  history but cannot be re-registered. After genesis, `openaevc-inspect reserved-prefix-report`
  lists them and the unpromoted packs depending on them; `openaevc-migrate reserved-prefix
  --backup-confirmed <backup> --map aevc.x=<new id>` retires each (inactive, replacement
  recorded). Then register the rebuilt extension under the new ID. Unpromoted packs with effects
  of a retired registration's kinds fail to seal and must be recreated.

- **Protocol versions (ADR 0033).** The runtime supports protocol `0.1.0` and `0.2.0` and
  negotiates the highest common version; the v0.2 SDKs send the negotiated version, so they
  speak 0.1 to a v0.1 runtime.
  - **Object versions are decided by content** (AEVC-VER-0005). Objects of 0.1 kinds without
    any 0.2 field keep their v0.1 bytes, digests and signatures, whoever builds them. Objects
    of 0.2 kinds, or with a 0.2 field, are stamped `0.2.0`, and any other stamp is refused.
    The v0.1 golden fixtures are unchanged.
  - **A request sent at 0.1 keeps its 0.1 meaning** (AEVC-VER-0006/0007). It is refused with
    `PROTOCOL_VERSION_UNSUPPORTED`, naming the feature or object, when it:
    - uses a 0.2 command, query or field;
    - would receive an object stamped `0.2.0`.
    A pack created at 0.1 records no Baseline context, so its objects stay readable at 0.1.
  - **Expected compatibility exceptions** (security hardening that is not reversed for 0.1).
    Each is an explicit refusal:
    - Evidence always carries its runtime-derived `origin` (ADR 0023 trust class), so it is a
      0.2 object, and a 0.1 client cannot read evidence back.
    - Extension verification and evaluation results always record invocation provenance (D4),
      so they are 0.2 objects, and a 0.1 client cannot read them back.
    - A candidate whose effects came from a contract-0.2 extension records each effect's
      `provenance.host_call_transcript` (D4), so it is a 0.2 object, and a 0.1 client cannot
      read it back. The frozen v0.1.0 Python, TypeScript and Go e2e flows stop there, at
      their `GetObject` of the sealed candidate, because they use the v0.2 kv artifact; the
      frozen v0.1.0 kv artifact fails D5.
    - Contract-0.1 extension artifacts that emit facts outside their namespace fail (D5).
    - A 0.1 `RegisterExtension` cannot carry `approve_unconfined`, so on an unconfined runner
      the extension is refused when used (`SANDBOX_UNAVAILABLE`).
- **v0.1.0 clients against a v0.2 daemon (MA-28, clients built unmodified from the `v0.1.0`
  tag; classification accepted by the owner 2026-11-30).** Refusing v0.2-only objects to v0.1
  clients is a documented, security-preserving incompatibility: security provenance is never
  stripped, and a 0.2 object is never served as 0.1.

  | Frozen v0.1.0 client operation | Outcome on a v0.2 daemon | Evidence |
  |---|---|---|
  | Negotiation, out-of-range version rejection, error codes and retryability, unsupported host capabilities | **Succeeds** | `compat/v01_python_matrix.py` |
  | Whole lifecycle with a contract-0.1 artifact (frozen v0.1.0 `reference-null`): namespace, registration, provider, pack, execution, effect, seal, mandatory policy, verification, qualification, promotion, Baseline, `ValidateBaseline`, events, `IMMUTABLE_OBJECT`; the candidate, PromotedPack and Baseline fetched, re-hashed and decoded as 0.1.0 objects | **Succeeds** | `compat/v01_python_workflow.py` part 1 |
  | Reading back a verification or evaluation result (invocation provenance, D4) | **Refused explicitly** (`PROTOCOL_VERSION_UNSUPPORTED`, "cannot be represented under protocol 0.1.0") | workflow part 1; frozen suite `evaluation.results` |
  | Reading back evidence (runtime-derived `origin`, ADR 0023) | **Refused explicitly** | frozen suite `evidence.binding` |
  | Reading back a candidate whose effects came from a contract-0.2 artifact (`host_call_transcript`, D4) | **Refused explicitly** | workflow part 2; frozen Python, TypeScript and Go e2e flows stop at this read |
  | A 0.1 request whose answer would need a 0.2 object, command, query or field | **Refused explicitly** | `core.version_0_1_requests` |
  | Making the runtime omit a security field (a 0.1 request still gets `origin` and invocation provenance), or uploading an object that omits or re-stamps one | **Not possible**: recorded objects keep their 0.2 fields; a 0.2 field under a 0.1.0 stamp is `CANONICAL_ENCODING_ERROR`; uploaded evidence is never pack evidence or host evidence | `compat.version_security_fields` |
  | Contract-0.1 artifacts emitting facts outside their namespace (frozen v0.1.0 `reference-kv`, probe fixture) | **Refused** (D5 hardening) | frozen suite `lifecycle.reopen_invalidates`, `verification.results`, `extension.environment` |
  | `RegisterExtension` on an unconfined runner (no `approve_unconfined` in 0.1) | **Refused when used** (`SANDBOX_UNAVAILABLE`); register with a v0.2 client | `ma_28_frozen_v01_sdks_against_the_v02_daemon` |
  | Frozen TypeScript and Go flows after the candidate read; v0.1 clients through `openaevcd` restarts beyond the frozen suite's own cases; frozen clients against a data root migrated from v0.1 | **Not exercised** | — |

  Every failure of the frozen v0.1.0 conformance runner must be one of `compat_v01_clients::EXPECTED_DIFFERENCES`.
- **Baseline context (ADR 0034).** A ChangePack created at protocol 0.2 records an explicit
  Baseline context (a Baseline digest, or explicitly none). Its verifications, decisions and
  PromotedPack bind it, and a rebase is `ReopenChangePack{baseline_context}`. v0.1 packs keep
  v0.1 meaning.
- **Verifier completion (ADR 0036).** A verifier's `result` counts only if, after `shutdown`, it
  writes nothing more and exits 0 within the deadline. Custom extensions that exit non-zero
  after answering now fail with `EXTENSION_FAILED` (`incomplete`).
- **Verified artifact execution (ADR 0037).** A pinned native extension runs from a host-private
  verified copy of the registered bytes (same file name; the working directory is still the
  extension directory) and receives the verified digest in `AEVC_ARTIFACT_DIGEST`. Extensions
  that locate their own files through their executable's path must use the working directory
  instead (the Python example was changed). Startup until `hello` has its own budget
  (`extension_startup_ms`, daemon `[extensions] startup_ms`, default 10 s; expiry
  `EXTENSION_FAILED` / `startup_deadline`); `deadline_ms` now counts from `hello`. Extensions
  built with an older SDK still hash themselves and keep working.
- **Reserved-prefix retirement (ADR 0031, accepted).** Effects admitted under a retired `aevc.`
  registration never revalidate, even once another registration provides the same kinds; their
  packs must be recreated. The mapping is informational and grants nothing.
- **Chunked evidence (ADR 0035).** Each qualification and promotion re-reads every chunk of the
  chunked evidence it relies on. Decision latency grows with evidence size, and a corrupted
  chunk blocks the decision (`STORAGE_INTEGRITY_ERROR`).
- **One host per data root (ADR 0032, accepted).** A data root records its owning host
  (`locks/owner`). An opener on another host is refused until a clean shutdown, or until an
  offline `openaevc-migrate take-over --from <host> --confirm-quiescent <host>` (logged in
  `locks/takeover.log`). A data root on shared or network storage (NFS, SMB, cluster
  filesystems) is refused on Linux. Multi-host writers remain unsupported; this is single-host
  protection, not coordination.

- **Rust API from 0.1.1/0.1.2.** Kept or wrapped where it cannot weaken a check, each wrapper
  forwarding to the one v0.2 implementation: `AuthorityView::try_*` (deprecated, forward to the
  fallible base methods), `verification::normalize_owned` (deprecated; producers come from the
  stored results, the caller's map can only withdraw attribution), `authority::authorize_scope`
  (0.1 signature; never applies a pack-constrained grant). Breaking: the `AuthorityView` base
  methods are fallible (a fail-open infallible lookup cannot be kept), the one-argument
  `normalize` is removed (deprecated in 0.1.1, no ownership or limit checks), `Store` has new
  required methods, and `Request` and several structs gain fields.
- **Stored result fact limits (0.1.2).** Stored verification and evaluation results over the
  extension fact limits are refused (`FACT_LIMIT_EXCEEDED`) at qualification and promotion. This
  is verified against a v0.1.0 data root holding a qualified pack whose stored verification
  result has 1,025 facts (`fixtures/data-roots/v0.1.0/oversized-result/`): the root opens, serves its history unchanged
  and is refused only over that result.

- **New 0.2 queries.** `GetOperationStatus`, `ListEventPage` and `ListEvidenceReferences` are
  protocol-0.2 queries: a 0.1 request naming them is refused (`PROTOCOL_VERSION_UNSUPPORTED`),
  and no 0.1 query changed shape. Every query answer is now bounded by
  `max_query_response_bytes` (default 64 MiB); an answer over it fails `RESOURCE_LIMIT` instead of
  being returned, which affects 0.1 clients only for answers of that size. A 0.2 subscription
  whose cursor is ahead of the journal head is refused; a 0.1 subscription is unchanged.
- **Adapter contract.** The adapter contract (`spec/adapters.md`) adds no protocol message,
  command, query or manifest field. Adapters are extensions declaring operations under
  `org.openaevc.adapter`. An extension that declares none is unaffected.

### Cross-version matrix (v0.1.0, v0.1.1, v0.1.2 → v0.2.0)

v0.1.1 and v0.1.2 have the same protocol (0.1.0), extension contract and data-root schema (1) as
v0.1.0. Their conformance suite, runner, SDK and extension sources are byte-identical to each
other (the frozen-suite test checks this), so one frozen v0.1.2 client run stands for both.

| Area | Evidence | Result |
|---|---|---|
| Wire protocol negotiation; 0.1 requests keep 0.1 meaning | `core.versioning`, `core.version_0_1_requests`; frozen v0.1.0 and v0.1.2 suites | tested |
| Content-determined object versions; no omitted or re-stamped security field | `core.version_stamp`, `compat.version_security_fields` | tested |
| Historical canonical bytes and signatures | golden fixtures (v0.1 goldens byte-identical), `compat_tables` | tested |
| Frozen clients against the v0.2 daemon | `compat_v01_clients`: v0.1.0 SDK flows; v0.1.0 and v0.1.2 FULL suites, remote | explicit refusals only, as classified below. Both suites still hit the open transport-timeout family on loaded hosts |
| v0.1.x data roots: read-only access, schema 2 on the first v0.2 write | `storage.rs`, `compat_v01_roots` (including the genuine `oversized-result` root) | tested |
| Downgrade protection | Scenario T: the v0.1.0, v0.1.1 and v0.1.2 daemons each refuse a root v0.2 upgraded ("refusing to downgrade") and serve it before the upgrade | tested for all three |
| Historical migration | `genesis_migration.rs`, Scenario T | tested |
| D5/D6 hardening and `FACT_LIMIT_EXCEEDED` | frozen v0.1.0 suite (D5 refusals of `kv.count`/`fixture.probe.*`), `full.fail_closed_authority`, `promotion.rs` stored-result-limit tests | tested |
| Rust API compatibility wrappers | deprecated `AuthorityView::try_*` and `normalize_owned` tests over the one v0.2 implementation | tested |

Explicit incompatibilities (intended, not regressions). These are the frozen-suite outcomes the
test accepts:

- v0.1.0 suite: `lifecycle.reopen_invalidates`, `verification.results` and `extension.environment`.
  v0.1.0's reference-kv and probe fixture emit facts outside their namespace, and D5 refuses
  them. `evidence.binding` and `evaluation.results`: protocol-0.2 objects refused to a 0.1
  request.
- v0.1.2 suite: no D5 refusal (its fixtures emit namespaced facts). `evidence.binding`,
  `verification.results`, `evaluation.results` and `extension.environment` are refused because
  they read back a protocol-0.2 object (evidence origin; invocation provenance).

A v0.1 client cannot read v0.2-only objects; it gets `PROTOCOL_VERSION_UNSUPPORTED`, never a
silently downgraded object.

### Integrator requirements for v0.2 (SDKs, Calve)

- **Unconfined approval.** On a host whose runner is `unconfined-native`, pass the approval with
  every `RegisterExtension`, including updates: Rust `register_extension(.., approve_unconfined)`,
  TypeScript `registerExtension(.., {approveUnconfined: true})`, Python
  `register_extension(.., approve_unconfined=True)`, Go and raw HTTP `"approve_unconfined": true`.
  The approval is the host operator's decision; integrations must surface it as configuration
  (never default it to `true` silently) and must not retry a `SANDBOX_UNAVAILABLE` refusal with
  approval added.
- **Calve.** Calve's v0.2 integration must take the approval from its operator configuration for
  each registration and update it performs; registrations it made under v0.1 keep running until
  it re-registers them.
- **Request records.** Nonces stay unique for the retention horizon R (default 7 days), not just
  the freshness window (ADR 0020): clients must generate a fresh random nonce per envelope.
- **Content-determined object stamps.** A client that builds an immutable object itself (for
  example a `blob` for `PutImmutableObject`) must stamp it with
  `protocol::compat::object_version(kind, &body)`, never with `PROTOCOL_VERSION`. An object that
  uses only protocol-0.1 content is `0.1.0`, and any other stamp is refused with
  `CANONICAL_ENCODING_ERROR` (AEVC-VER-0007). Found by the Calve qualification run.
- **Re-running an indeterminate invocation.** An external-class verifier invocation that did
  not complete stays `INDETERMINATE`. That happens when the runner is unconfined, when the
  invocation was refused mid-run (a denied host call included), or after a crash. The next
  `RunVerification` of the same verifier on the same subject is refused with `CONFLICT` naming
  the invocation, until it is sent with `rerun_of: <invocation>` (AEVC-EXT-0014). A retry after
  granting a missing capability is such a re-run. Integrations must surface the possibly
  applied side effects to their user before re-running, never add `rerun_of` silently. Found by
  the Calve qualification run.
