# Changelog

All notable changes are documented here. Protocol, extension-contract and conformance versions are listed separately from package versions.

## [Unreleased]

Work toward protocol 0.2.0. Data root schema stays 1 (no DDL change).

### Breaking (Rust API, relative to 0.1.1)

- `AuthorityView` lookups are fallible: `principal`, `grant`, `grants_for_subject` and
  `is_revoked` return `Result<_, ProtocolError>`. Implementations move their 0.1.1 `try_*` bodies
  into these methods. Callers of `try_*` keep compiling: the methods remain as deprecated
  defaults that forward to the fallible methods (errors are never turned into answers), and
  authorization never calls them.
- `verification::normalize(results, subject, registry)` takes the
  `(fact namespace, extension ID)` registry and returns the normalized facts with the refusals;
  the deprecated one-argument `normalize` of 0.1.x is removed (its name is reused, and it did no
  ownership or limit checks). `verification::normalize_owned` (0.1.1) remains as a deprecated
  wrapper over it: producers come from the stored results, and the caller's producer map can
  only withdraw attribution (a claim the stored result does not confirm is refused as
  `FACT_PRODUCER_MISMATCH`).
- `authority::authorize_scope` keeps its 0.1 signature (no pack context, so a pack-constrained
  grant never applies, as in 0.1); `authorize_scope_for_pack` takes the pack.
- `store::Store` gains required `list_aggregates_page`, `count_requests` and
  `visit_namespace_aggregates_from`; `authority::Request` gains `pack`; several public structs
  gain fields (see the Changed sections).

### Security

- **D5 — extension fact forgery (P0).** Facts under `verification.`, `evaluation.`, `evidence.`,
  `candidate.` and `aevc.` are runtime-only; every extension fact must be owned by its producer
  (segment-aware longest registered namespace); duplicates and oversized outputs are refused;
  normalization never resolves conflicts last-write-wins (AEVC-POL-0007/0008, ADR 0014).
- **D6 — authority lookups failed open (P0).** `AuthorityView` is fallible; storage and integrity
  errors on principal, grant, chain and revocation lookups abort the decision with `INTERNAL` /
  `STORAGE_INTEGRITY_ERROR` and never authorize (AEVC-CAP-0008, ADR 0013).
- **Stored result fact limits (from 0.1.2).** Stored verification and evaluation results over the
  extension fact limits are refused by digest (`FACT_LIMIT_EXCEEDED`); qualification and promotion
  reject them until a fresh result replaces them, and history is kept.

### Added (M11 step 7c)
- **§16.4 mutation-sensitivity suite** (`tooling/mutants/`): 45 catalogued mutants of
  production code, each mapped to requirements, invariants and threats. The runner works on a
  sandbox copy, restores and verifies every mutant, and keeps all logs and verdicts.
  44 are killed; 1 is equivalent, with a proof.
- Tests added where mutants survived:
  - conformance `policy.fact_collision`, `policy.reserved_prefix_owner`,
    `execution.generation_fence`;
  - stricter `events.journal` and `full.staged_upload`;
  - MA-04 and MA-16 variants;
  - a single-key revocation-lookup fault (`FaultyStore::fail_gets`);
  - a re-hashed journal forgery.

### Changed (owner decisions after the post-correctness closure)
- **Verified artifact execution (ADR 0037, AEVC-EXT-0021).** A pinned native extension runs only
  from a host-private copy of exactly the bytes the host verified (no executable-swap window);
  the host passes the verified digest in `AEVC_ARTIFACT_DIGEST`, so SDK extensions no longer
  re-hash their own executable at startup. Startup (spawn → `hello`) has its own budget
  (`extension_startup_ms` / `[extensions] startup_ms`, `EXTENSION_FAILED` `startup_deadline`);
  the invocation deadline now runs from `hello`.
- **ADR 0031 accepted.** Effects admitted under a retired reserved-prefix registration never
  revalidate, even once a replacement provides the same kinds.
- **ADR 0028 accepted within its implemented bounds**; no other streaming mode is offered or
  advertised.
- **MA-28 classification accepted**: refusing v0.2-only objects to v0.1 clients is a documented
  security-preserving incompatibility (COMPATIBILITY.md matrix).

### Changed (owner decisions after step 7b)
- **Protocol 0.2 negotiation (ADR 0033).** The runtime supports protocol 0.1.0–0.2.0; SDKs
  negotiate and send the negotiated version. Object `protocol_version` is decided by content
  (AEVC-VER-0005): 0.1-representable objects keep v0.1 bytes; 0.2 kinds and fields are stamped
  0.2.0; other stamps are refused. Requests sent at 0.1 refuse 0.2 commands, queries and fields
  and never receive 0.2 objects (AEVC-VER-0006/0007). The added fields are checked against the
  frozen v0.1.0 schema (`schemas/json/v0.1/`).
- **Verifier completion (ADR 0036, AEVC-EXT-0020).** A `result` frame counts only when the
  extension then exits successfully after `shutdown`, with no further output, within the
  deadline.
- **Baseline-context binding (ADR 0034, AEVC-VRF-0007).** Packs created at protocol 0.2 record an
  explicit Baseline context (a digest or explicitly none); results, decisions and PromotedPacks
  bind it; `ReopenChangePack{baseline_context}` rebases; promotion rechecks it.
- **Chunked-evidence integrity (ADR 0035, AEVC-REC-0007).** Decisions stream and re-hash every
  relied-upon chunk outside the writer lock and revalidate at commit; nothing is cached.
- **Host ownership finalized (ADR 0032 accepted).** Take-over needs `--confirm-quiescent` and is
  logged to `locks/takeover.log`; data roots on shared or network storage are refused (Linux).
- **Diagnostics.** `host::handshake_timed` reports per-phase handshake timings; the conformance
  handshake case prints them on failure.

### Fixed
- Startup re-hashes the whole event journal, not only the part after the latest signed
  checkpoint. State replay reads every delta from genesis, so a modified event body behind
  the checkpoint was accepted (AEVC-REC-0002, AEVC-REC-0005).
- The remediation subject identified targets including their version digest, and counted
  "later" effects from the first failure on any target. Targets are now identified by kind,
  locator and extension, and "later" is counted per target (AEVC-LIFE-0010). Remediation
  subject digests change.
- Guest WASM tables are bounded (65 536 elements each). `table.grow` could otherwise allocate
  host memory far beyond the guest memory limit (AEVC-EXT-0016).
- The runner (WASM or native) is read from the artifact once per command. The side-effect
  class, the confinement policy and the external-invocation journaling all use that read, and
  the run is refused when the verified bytes are of the other kind. Before, swapping the file
  between separate reads could skip the confinement checks or the external-invocation record
  (AEVC-EXT-0014, AEVC-EXT-0015).
- A binary whose derived-index algorithm version differs from the descriptor's now marks the
  descriptor `STALE` instead of leaving it `CURRENT` with rows it did not maintain (ADR 0030).
- `openaevc-procinfo`: a failed Windows process snapshot, or a full macOS PID buffer, is
  unreadable (`None`), never an empty or partial process list.
- A derived `ListChangePacks` page could silently leave out a pack whose index row was missing
  (`index_stale: false`). The index descriptor now counts packs per state (algorithm version 2),
  and a derived page is served only when the row count matches and every row checks out;
  otherwise the listing falls back to the authoritative scan (`index_stale: true`) or refuses a
  derived cursor with `CONFLICT` (AEVC-LIFE-0012, ADR 0030). Version-1 descriptors are not used
  until `openaevc-inspect index rebuild`. `store::Store` gains `count_aggregates` (with a default
  implementation).
- `max_page = 0` is refused when the runtime opens. It used to answer every bounded listing with
  an empty page.
- Qualification and promotion now re-read every evidence object they count, and its payload, so
  corrupted evidence blocks readiness (`STORAGE_INTEGRITY_ERROR`) instead of being counted from
  its index record (MA-16, gap ledger DEV-06).

- **D1.** Effects carried forward across a reopen or structural change keep their admission
  generation and no longer make the pack unpromotable; seal and promotion revalidate every effect
  against its recorded admission authority, including revocation (AEVC-LIFE-0008, AEVC-PRO-0001).
- **D2.** Request replay is looked up before freshness; request-ID time must agree with
  `issued_at`; request IDs older than the retention horizon (default 7 days) are refused with
  `outcome_unknown` (AEVC-AUTH-0006/0008). New optional `SubmitEffectProposal.idempotency_key`
  (AEVC-EXE-0010). Reusing an execution idempotency key with the same fingerprint now replays the
  admission whatever the execution's state (AEVC-EXE-0003).
- **D3.** Request records are pruned beyond the retention horizon.
- **D8.** Pack identity reaches authorization; grants may carry the `aevc.packs` constraint
  (AEVC-CAP-0003/0006/0009).
- **D10.** Runtime facts `candidate.effects.total` / `candidate.effects.unsuccessful_execution`
  (AEVC-LIFE-0009).
- **D11.** Every commit declares its aggregate writes as a hash-chained `aevc.state_delta`; the
  store rejects undeclared writes and startup verifies every aggregate of a v0.2 Namespace from its
  genesis (AEVC-REC-0005).

- **D4 — external side effects inside authoritative effect application (P0).** `apply_effect`
  is candidate-local (`resource.read`, `clock.read`, `entropy.read`); contract-0.1 extensions need
  an explicit `legacy_external_apply` approval for the old capabilities, labelled in provenance.
  Contract-0.2 `apply_effect` host calls are recorded in an immutable `host_call_transcript`
  (content as separate blobs, read-gated by resource authority, replayable). External verifier
  invocations are journaled before spawn, become INDETERMINATE on any failure, and are never
  retried automatically (`rerun_of`). Host-selected runners: `unconfined-native` (needs
  `approve_unconfined`) and `linux-bwrap`; no fallback (AEVC-EXT-0005, 0013–0015, ADR 0021).

### Added
- Query protocol (plan §10, ADR 0042):
  - `GetOperationStatus` (AEVC-QRY-0007): where a command, execution or external invocation
    stands, read from the existing request records, receipts, executions and invocation
    records. An unrecorded command is `NOT_RECORDED` or `UNKNOWN`, never failed; lost
    executions and indeterminate invocations require reconciliation.
  - `ListEventPage` (AEVC-QRY-0008): a bounded journal page with `next`, `head` and
    `complete`; a cursor ahead of the head is refused. Protocol-0.2 subscriptions refuse such
    a cursor too (AEVC-EVT-0007).
  - `ListEvidenceReferences` (AEVC-QRY-0010): typed citations of an evidence object within its
    subject pack, confirmed from the immutable result objects.
  - Response budget (AEVC-QRY-0009): `max_query_response_bytes` (default 64 MiB); a larger
    answer fails `RESOURCE_LIMIT` and is never truncated. `max_event_scan` (default 10 000)
    bounds one `ListEventPage`. Paged answers carry `source_seq`.
  - SDK helpers in Rust, TypeScript, Python and Go: `get_operation_status`, `list_event_page`,
    `list_evidence_references`.
- External resource adapters (plan §11, ADR 0043, `spec/adapters.md`, AEVC-ADP-0001..0007): a
  generic adapter contract as extension-defined operations `org.openaevc.adapter@1`
  (`describe`, `resolve`, `compare`, `read`, `publish`, `reconcile`), with no vendor or
  version-control fields. The host library `openaevc::extension::adapter` computes read digests
  and treats an uncertain publication as unknown: it is never retried and is settled by
  `reconcile`. New fixture modes `adapter` and `adapter-readonly`; conformance cases
  `adapter.consumer_workflow` and `adapter.host_contract`.
- Step 7b (M11): tests for MA-05 (partial verifier output, including crashes around recording
  and the daemon path), MA-13/14 (writer ownership with real daemon processes) and MA-28 (frozen
  v0.1.0 clients against the v0.2 daemon), plus the missing assertions of 17 other MA scenarios
  (`ma_m11.rs`, `ma_kill.rs`, `writers.rs`, `compat_v01_clients.rs`). New fixture mode `partial`
  and marker option `hang_ms`; conformance case `extension.partial_output`.
- Data-root host ownership (`locks/owner`, ADR 0032): an opener on another host is
  refused with an explicit "multi-host access is unsupported"; `openaevc-migrate take-over`.

- Deterministic multi-agent simulator (plan §16.1, test-only).
  - A reference model predicts every response.
  - Seeded schedules, SQLite crash-and-resend, exhaustive small-case interleavings, and a
    linearizability check against journal sequence.
  - Every MA-01–40 scenario and scenarios A–T are mapped to tests.

- Extension contract 0.2: `fact_namespace` (non-overlapping, AEVC-POL-0009), `verifier_traits`,
  remediation subjects and the `candidate.remediation.<kind>.status` fact (AEVC-LIFE-0010).
- `GetReceipt`, `ListReceipts`, `GetTranscript` queries; per-caller request quota
  (`RESOURCE_LIMIT`); `SANDBOX_UNAVAILABLE`; `openaevc-inspect verify-state`.
- Genesis markers carry an empty-state `snapshot_root` commitment.
- Paged state genesis for Namespaces created before v0.2 (AEVC-REC-0006) and the offline
  `openaevc-migrate genesis` tool: content-bound snapshot, one page per transaction, explicit
  stale-owner takeover with resumption only within the same snapshot, startup refusal while a
  migration owns the root.
- Offline retirement of pre-v0.2 registrations under the reserved `aevc.` prefix
  (AEVC-EXT-0019, ADR 0031): `openaevc-inspect reserved-prefix-report`,
  `openaevc-migrate reserved-prefix`; `ListExtensions` reports `replaced_by`.
- Frozen v0.1.0 data-root fixtures (empty, populated, uncheckpointed WAL) and their
  compatibility test.
- `aevc.` name reservation for extensions and effect targets (AEVC-EXT-0012).
- `ProtocolError.outcome_unknown`; `RuntimeConfig::request_retention_ms`.
- Executable defect reproductions (`crates/openaevc-testkit/tests/known_defects.rs`), ADRs
  0013–0014, conformance cases for every new requirement.
- `openaevc-inspect replay-effect` (`openaevc::runtime::replay::replay_effect`): offline,
  deterministic replay of one recorded contract-0.2 `apply_effect` against its host-call
  transcript (AEVC-EXT-0013). A native artifact runs only with `--approve-unconfined`.
- Golden fixtures for the protocol-0.2 forms of v0.1 kinds (evidence `origin`, result
  `provenance.invocation`, Baseline context, `remediation_subject`) and a pack-scoped grant,
  checked in all four SDKs.

### Changed (breaking)

- `RegisterExtension` gains `legacy_external_apply` and `approve_unconfined`; on an unconfined
  runner, new registrations must approve unconfined execution explicitly (SDK helpers take the
  flag). `RunVerification` gains `rerun_of`; `SubmitEffectProposal` gains `idempotency_key`.
- Extension SDK types: `VerifyOutput.remediation_subject_digest`,
  `Operation::Verify.remediation_subject`, manifest `fact_namespace` / `verifier_traits`.
- Seal, reopen, abandon and structural changes report `STALE_GENERATION` before state errors
  while the pack is live (INV-014).

- `openaevc::authority::AuthorityView` methods return `Result`; `authority::Request` has a `pack`
  field; `authorize_scope_for_pack` takes a pack (`authorize_scope` keeps the 0.1 signature).
- The reference `kv` extension emits `org.openaevc.reference.kv.{count,keys,members}` instead of
  `kv.*`; policies testing the old names must be updated.
- From 0.1.1: the `AuthorityView::try_*` methods are deprecated forwarders to the (now fallible)
  main methods, and `verification::normalize_owned` is a deprecated wrapper over
  `verification::normalize(results, subject, registry)`.
- Dependencies follow 0.1.1: rusqlite 0.43 (bundled SQLite; supersedes the C31 pin of 0.41.1),
  ed25519-dalek 3, `getrandom` 0.4 in place of `rand_core`, rcgen 0.14, serde_json 1.0.157.

## [0.1.2] - 2026-12-12

Protocol 0.1.0, extension contract 0.1.0, conformance suite 0.1.0, data root schema 1.

### Security

- Apply the existing extension fact-size limits to stored verification and evaluation
  results. Qualification and promotion reject oversized results. A fresh result can
  replace an inadmissible result while preserving history.

## [0.1.1] - 2026-12-11

Protocol 0.1.0, extension contract 0.1.0, conformance suite 0.1.0, data root schema 1.

### Security

- Enforce extension ownership of policy facts and reject reserved, foreign,
  duplicate, and oversized facts. Qualification and promotion reject
  inadmissible stored facts.
- Fail closed when authority lookups encounter storage or integrity errors.
  Storage-backed `AuthorityView` implementations should override the new
  defaulted `try_*` methods to propagate lookup errors.

### Changed

- Use `verification::normalize_owned` in place of the deprecated
  `verification::normalize`.
- Update reference KV policies to use `org.openaevc.reference.kv.*` fact names.
  See the [extension authoring guide](docs/extension-authoring/README.md).
- Add a getting-started guide and refresh the SDK and extension documentation.
- Update Rust and TypeScript dependencies and GitHub Actions used by CI.

### Fixed

- Release the SQLite writer lock when the store closes, even if a child process
  still holds an inherited file descriptor.

## [0.1.0] - 2026-10-12

Protocol 0.1.0, extension contract 0.1.0, conformance suite 0.1.0, data root schema 1.

### Added

- Initial OpenAEVC implementation: protocol 0.1.0, extension contract 0.1.0, conformance 0.1.0.
- Protocol specification (`spec/`), JSON Schema, CDDL and OpenAPI 3.1.
- Reference runtime with SQLite + filesystem CAS store, signed receipts and journal checkpoints.
- `openaevcd` daemon (Unix socket, loopback TCP, TLS), `openaevc-inspect`, `openaevc-conformance`.
- Extension Contract host and SDK; reference extensions `reference-kv` and `reference-null`.
- SDKs for Rust, TypeScript, Python and Go.
- Conformance suite: CORE, AUTHORITY, RUNTIME, EXTENSION_HOST and FULL profiles; in-process, remote and extension targets; JSON and JUnit reports.
- `openaevcd gc` for offline removal of unindexed bytes.
- One public Rust crate, `openaevc`, with modules `protocol`, `canonical`, `crypto`, `core`, `authority`, `policy`, `extension`, `execution`, `verification`, `composition`, `store`, `runtime` and `transport`. The default build is the protocol layer; features `store`, `runtime`, `transport` and `full` add the heavy stacks. The Rust SDK (`openaevc-sdk`), conformance suite, binaries and reference extensions are not published to crates.io.
- Release workflow publishes `openaevc` to crates.io, npm (with provenance) and PyPI (trusted publishing) on a `v*` tag.

### Release-candidate audit

- Digest model frozen (ADR 0011): object digest over the full envelope is the only identity and reference; signatures cover the signing digest (32 raw bytes, `object` domain); one signature per key, sorted (AEVC-OBJ-0006); unused `checkpoint`/`receipt` signature domains removed.
- Extension trust boundary stated (ADR 0012): host capabilities are protocol authorization, not OS confinement; `resource.write`, `network.connect` and `secret.read` are reported as unsupported and never granted (AEVC-EXT-0009).
- Imported objects are inert: they never act as grant parents, Baseline members, verification inputs or policy gates (AEVC-XCH-0003).
- Authority: resource-scoped grants no longer confer non-resource actions (AEVC-CAP-0007); grants carrying constraints are refused (AEVC-CAP-0006); provider registrations belong to their principal (AEVC-EXE-0009); every denial of an authenticated request is audited, including `act_as` and reads; unknown Namespaces answer `UNAUTHORIZED`.
- Executions: completion requires the admitted pack generation; a lease past its grace period is never renewed; one timestamp per command.
- Storage/recovery: CAS bytes are fsynced in every durability mode; GC unlinks after commit; checkpoints are written by every commit path, must be signed by the runtime key, and the checkpointed event is re-hashed.
- Extension host: an extension can no longer block the runtime through unread pipes or descendants holding its output; `process.execute` is bounded by the invocation deadline; `entropy.random` uses the OS CSPRNG.
- Conformance: real daemon restart/tamper recovery through a harness lifecycle (Scenario K); `NOT_EXERCISED` status; profiles are conformant only when every case passed; AEVC-EXT-0003 split (EXT-0010); targeted mutation-sensitivity tests.
- SDKs: strict Ed25519 verification and base64url, ASCII-only identifier case folding, Python error codes decoded from CBOR, invalid text rejected by encoders; transport query values are percent-decoded; timeouts report an unknown, non-retryable outcome.
