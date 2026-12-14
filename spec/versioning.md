# Versioning

Versions are tracked separately:

- the **protocol** version: this spec. This runtime supports `0.1.0` and `0.2.0`.
- the **object version**: the `protocol_version` of each immutable object, decided by its
  content (AEVC-VER-0005).
- the **extension contract** version: `0.1.0` and `0.2.0`, negotiated in the extension
  handshake (spec/extensions.md).
- the **stored schema** version of a data root: the reference store's `schema_version`,
  changed only by an explicit migration (spec/recovery.md).
- the **conformance suite** version, and package versions.

Protocol versions are SemVer `MAJOR.MINOR.PATCH`. Before 1.0 a breaking change increments the minor version. After 1.0: patch = clarification with no wire break; minor = backward-compatible addition; major = incompatible change.

**AEVC-VER-0001** `GET /v1/info` and `GetRuntimeInfo` MUST return the supported protocol range and extension contract range. The extension handshake MUST exchange both ranges.

**AEVC-VER-0002** Every request envelope carries `protocol_version`. A runtime MUST reject a request whose version is outside its supported range with `PROTOCOL_VERSION_UNSUPPORTED`.

**AEVC-VER-0003** Negotiation selects the highest version contained in both parties' ranges; if the ranges do not intersect, negotiation fails.

**AEVC-VER-0004** Immutable objects are never reinterpreted: an incompatible change to an object introduces a new object kind or schema version. Signed/canonical objects never accept unknown fields (canonical-encoding.md, AEVC-ENC-0007).

**AEVC-VER-0005** *(v0.2)* An immutable object's `protocol_version` is decided by its content. It is `0.2.0` exactly when the object's kind was introduced by protocol 0.2 (`blob_manifest`, `host_call_transcript`) or its body uses a field that protocol 0.2 added to a 0.1 kind; otherwise it is `0.1.0`. The fields added by 0.2 are: `evidence.origin`; `extension_manifest.fact_namespace`, `operations` and `verifier_traits`; `verification_result.remediation_subject`; `provenance.invocation` of verification and evaluation results; and `provenance.host_call_transcript` and `provenance.legacy_external_apply` of observations and of a candidate's effects. An object stamped otherwise MUST be rejected (`CANONICAL_ENCODING_ERROR`), so the same content never has two identities, and 0.1 content keeps its v0.1 bytes, digest and signatures whichever party built it.

**AEVC-VER-0006** *(v0.2)* A request sent at protocol `0.1.0` has its 0.1 meaning. It MUST be rejected with `PROTOCOL_VERSION_UNSUPPORTED`, naming the feature, when it uses a command or query introduced by 0.2 (`PutImmutableObjects`, `BeginUpload`, `PutStagedChunk`, `FinalizeUpload`, `AbortUpload`; `GetTranscript`, `GetReceipt`, `ListReceipts`, `ListGenerations`, `ListManifestChunks`, `GetUpload`, `ListPackResults`, `GetPackStatus`, `ListBaselines`, `CompareBaselines`, `GetProjectionHealth`, `ListChangePacks`) or a field 0.2 added to a 0.1 command or query (`RegisterExtension.legacy_external_apply` and `approve_unconfined`, `SubmitEffectProposal.idempotency_key`, `AppendObservation.blob_ref`, `RegisterEvidence.payload_ref`, `RunVerification.rerun_of`; the paging fields `after`, `limit`, `max_depth` and `work_unit` of `GetDependencyClosure`, `GetAffectedNodes`, `ListExecutions` and the closure queries). A 0.1 request never re-enables behaviour that later hardening removed (COMPATIBILITY.md).

**AEVC-VER-0007** *(v0.2)* A response to a request sent at protocol `0.1.0` MUST NOT carry an object stamped `0.2.0`. When it would, the request fails with `PROTOCOL_VERSION_UNSUPPORTED`, naming the object, instead of returning bytes a 0.1 client cannot represent. Objects stamped `0.1.0` are returned unchanged.
