//! Commands, queries, receipts, events and request envelopes (spec/transport.md, events.md).
//!
//! Commands and queries are tagged unions (`"type"`), wrapped in a signed [`Envelope`]. The
//! same envelope and semantics are used embedded and over the daemon transport.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::protocol::{
    ActiveEdgeKind, BaselineId, Blob, CompositionEdge, Digest, EffectId, EffectProposal, EventId,
    ExecutionId, ExecutionState, GrantId, HostCapability, Lease, LeaseId, Metadata, NamespaceId,
    NewPrincipal, NodeRef, ObjectKind, PackId, PolicyDocument, PrincipalId, ProtocolVersion,
    ProviderDescriptor, PublicKey, RequestId, ResourceRef, ResourceSelector, RevisionRelation,
    RuntimeInstanceId, SchemaRef, Sequence, Signature, SignedGrant, Timestamp, VersionRange,
    WorkUnitId, WorkUnitState, WorkerInfo,
};

fn is_false(b: &bool) -> bool {
    !*b
}

/// Descriptive fields shared by `CreateChangePack` and `CreateRevisionPack`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PackSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_refs: Vec<ResourceRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_policies: Vec<Digest>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extension_bindings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts_with: Vec<Digest>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: Metadata,
    /// *(v0.2, AEVC-VRF-0007)* The Baseline the pack is built against; absent means explicitly
    /// none for a protocol-0.2 request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_context: Option<crate::protocol::BaselineContext>,
}

/// Execution admission request (spec/execution.md §ExecutionRequest).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecutionRequest {
    pub pack: PackId,
    pub expected_generation: u64,
    pub work_unit: WorkUnitId,
    pub provider: String,
    pub harness: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<WorkerInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_resources: Vec<ResourceSelector>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_effects: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context: Vec<Digest>,
    pub timeout_ms: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub budget: BTreeMap<String, i64>,
    pub max_attempts: u32,
    pub idempotency_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_of: Option<ExecutionId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum Command {
    /// Create a Namespace with its root principals (runtime administrators only).
    CreateNamespace {
        root_principals: Vec<NewPrincipal>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        metadata: Metadata,
    },
    RegisterPrincipal {
        principal: NewPrincipal,
    },
    IssueCapabilityGrant {
        grant: SignedGrant,
    },
    RevokeCapabilityGrant {
        grant: GrantId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Store an immutable PolicyDocument; `mandatory` adds it to the Namespace gates.
    RegisterPolicy {
        document: PolicyDocument,
        #[serde(default, skip_serializing_if = "is_false")]
        mandatory: bool,
    },
    /// Load, handshake and register an extension from a configured extension directory.
    RegisterExtension {
        entrypoint: String,
        artifact_digest: Digest,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        approved_host_capabilities: Vec<HostCapability>,
        /// Contract 0.1 only: approve external capabilities for `apply_effect` (AEVC-EXT-0005,
        /// v0.2). Refused for contract-0.2 extensions.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        legacy_external_apply: bool,
        /// Approve running this pinned artifact without OS confinement when the host's runner
        /// does not confine (AEVC-EXT-0015, v0.2).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        approve_unconfined: bool,
    },
    UnregisterExtension {
        extension: String,
    },
    RegisterProvider {
        provider: ProviderDescriptor,
    },
    CreateChangePack {
        #[serde(default)]
        spec: PackSpec,
    },
    CreateRevisionPack {
        relation: RevisionRelation,
        targets: Vec<Digest>,
        #[serde(default)]
        spec: PackSpec,
    },
    /// Structural update; absent fields are unchanged. Produces a new generation.
    UpdateChangePack {
        pack: PackId,
        expected_generation: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        intent: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resource_refs: Option<Vec<ResourceRef>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        required_policies: Option<Vec<Digest>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        extension_bindings: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conflicts_with: Option<Vec<Digest>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        metadata: Option<Metadata>,
    },
    AddWorkUnit {
        pack: PackId,
        expected_generation: u64,
        kind: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        spec: Option<Value>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        depends_on: Vec<NodeRef>,
    },
    UpdateWorkUnit {
        pack: PackId,
        expected_generation: u64,
        work_unit: WorkUnitId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        spec: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        state: Option<WorkUnitState>,
    },
    AddActiveDependency {
        pack: PackId,
        expected_generation: u64,
        from: NodeRef,
        to: NodeRef,
        kind: ActiveEdgeKind,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        annotations: Metadata,
    },
    RemoveActiveDependency {
        pack: PackId,
        expected_generation: u64,
        from: NodeRef,
        to: NodeRef,
        kind: ActiveEdgeKind,
    },
    SealChangePack {
        pack: PackId,
        expected_generation: u64,
    },
    ReopenChangePack {
        pack: PackId,
        expected_generation: u64,
        /// *(v0.2, AEVC-VRF-0007)* Rebase: the new generation's Baseline context. Absent: the
        /// context is unchanged.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        baseline_context: Option<crate::protocol::BaselineContext>,
    },
    AbandonChangePack {
        pack: PackId,
        expected_generation: u64,
    },
    QuarantineChangePack {
        pack: PackId,
        reason: String,
    },
    ReleaseQuarantine {
        pack: PackId,
    },
    StartExecution {
        request: ExecutionRequest,
    },
    /// Renew the lease. With a resumable provider, also the recovery proof for an expired lease.
    HeartbeatExecution {
        execution: ExecutionId,
        lease: LeaseId,
        generation: u64,
    },
    CancelExecution {
        execution: ExecutionId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    SubmitEffectProposal {
        execution: ExecutionId,
        lease: LeaseId,
        effect: EffectProposal,
        /// Effect idempotency key, 1..=128 bytes, scoped to the execution (AEVC-EXE-0010, v0.2):
        /// a retry with the same key and proposal returns the committed outcome.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idempotency_key: Option<String>,
    },
    AppendObservation {
        execution: ExecutionId,
        lease: LeaseId,
        kind: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        blob: Option<Blob>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        related_resources: Vec<ResourceRef>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        related_effects: Vec<EffectId>,
        /// *(v0.2, AEVC-XCH-0009)* Instead of an inline `blob`: an indexed `blob` or
        /// `blob_manifest` holding the observation's bytes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        blob_ref: Option<Digest>,
    },
    CompleteExecution {
        execution: ExecutionId,
        lease: LeaseId,
    },
    FailExecution {
        execution: ExecutionId,
        lease: LeaseId,
        reason: String,
    },
    RegisterEvidence {
        pack: PackId,
        generation: u64,
        candidate: Digest,
        kind: String,
        payload: Blob,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema: Option<SchemaRef>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        sources: Vec<NodeRef>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        extension: Option<String>,
        /// *(v0.2, AEVC-XCH-0009)* The payload bytes are this indexed `blob` or `blob_manifest`;
        /// `payload` then carries only the media type (its data must be empty).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload_ref: Option<Digest>,
    },
    RunVerification {
        pack: PackId,
        generation: u64,
        verifier: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        config: Option<Value>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        evidence: Vec<Digest>,
        /// Explicit re-run of an INDETERMINATE external invocation (AEVC-EXT-0014, v0.2).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rerun_of: Option<String>,
    },
    RunEvaluation {
        pack: PackId,
        generation: u64,
        evaluator: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        config: Option<Value>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        inputs: Vec<Digest>,
    },
    RefreshQualification {
        pack: PackId,
        generation: u64,
    },
    PromoteChangePack {
        pack: PackId,
        generation: u64,
    },
    CreateBaseline {
        members: Vec<Digest>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        edges: Vec<CompositionEdge>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        policies: Vec<Digest>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        metadata: Metadata,
    },
    /// Import canonical object bytes by digest (object exchange).
    PutImmutableObject {
        digest: Digest,
        #[serde(with = "crate::protocol::b64::serde_bytes")]
        #[schemars(with = "String")]
        bytes: Vec<u8>,
    },
    /// *(v0.2, AEVC-XCH-0008)* Import a batch of objects atomically: every member is verified
    /// and either all are indexed or none.
    PutImmutableObjects {
        objects: Vec<ObjectUpload>,
    },
    /// *(v0.2, AEVC-XCH-0007)* Start (or resume) a private staging session for a manifest.
    BeginUpload {
        manifest: ObjectUpload,
    },
    /// *(v0.2, AEVC-XCH-0007)* Stage chunk `index` of a manifest (canonical `blob` bytes).
    PutStagedChunk {
        manifest: Digest,
        index: u32,
        #[serde(with = "crate::protocol::b64::serde_bytes")]
        #[schemars(with = "String")]
        bytes: Vec<u8>,
    },
    /// *(v0.2, AEVC-XCH-0007)* Admit the manifest and index its staged chunks atomically.
    FinalizeUpload {
        manifest: Digest,
    },
    /// *(v0.2, AEVC-XCH-0007)* End a staging session without indexing anything.
    AbortUpload {
        manifest: Digest,
    },
}

/// The type of a pack result (`ListPackResults`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ResultType {
    Evidence,
    Verification,
    Evaluation,
    Decision,
}

/// One member of [`Command::PutImmutableObjects`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ObjectUpload {
    pub digest: Digest,
    #[serde(with = "crate::protocol::b64::serde_bytes")]
    #[schemars(with = "String")]
    pub bytes: Vec<u8>,
}

impl Command {
    pub const NAMES: &'static [&'static str] = &[
        "CreateNamespace",
        "RegisterPrincipal",
        "IssueCapabilityGrant",
        "RevokeCapabilityGrant",
        "RegisterPolicy",
        "RegisterExtension",
        "UnregisterExtension",
        "RegisterProvider",
        "CreateChangePack",
        "CreateRevisionPack",
        "UpdateChangePack",
        "AddWorkUnit",
        "UpdateWorkUnit",
        "AddActiveDependency",
        "RemoveActiveDependency",
        "SealChangePack",
        "ReopenChangePack",
        "AbandonChangePack",
        "QuarantineChangePack",
        "ReleaseQuarantine",
        "StartExecution",
        "HeartbeatExecution",
        "CancelExecution",
        "SubmitEffectProposal",
        "AppendObservation",
        "CompleteExecution",
        "FailExecution",
        "RegisterEvidence",
        "RunVerification",
        "RunEvaluation",
        "RefreshQualification",
        "PromoteChangePack",
        "CreateBaseline",
        "PutImmutableObject",
        "PutImmutableObjects",
        "BeginUpload",
        "PutStagedChunk",
        "FinalizeUpload",
        "AbortUpload",
    ];

    pub fn name(&self) -> &'static str {
        match self {
            Command::CreateNamespace { .. } => "CreateNamespace",
            Command::RegisterPrincipal { .. } => "RegisterPrincipal",
            Command::IssueCapabilityGrant { .. } => "IssueCapabilityGrant",
            Command::RevokeCapabilityGrant { .. } => "RevokeCapabilityGrant",
            Command::RegisterPolicy { .. } => "RegisterPolicy",
            Command::RegisterExtension { .. } => "RegisterExtension",
            Command::UnregisterExtension { .. } => "UnregisterExtension",
            Command::RegisterProvider { .. } => "RegisterProvider",
            Command::CreateChangePack { .. } => "CreateChangePack",
            Command::CreateRevisionPack { .. } => "CreateRevisionPack",
            Command::UpdateChangePack { .. } => "UpdateChangePack",
            Command::AddWorkUnit { .. } => "AddWorkUnit",
            Command::UpdateWorkUnit { .. } => "UpdateWorkUnit",
            Command::AddActiveDependency { .. } => "AddActiveDependency",
            Command::RemoveActiveDependency { .. } => "RemoveActiveDependency",
            Command::SealChangePack { .. } => "SealChangePack",
            Command::ReopenChangePack { .. } => "ReopenChangePack",
            Command::AbandonChangePack { .. } => "AbandonChangePack",
            Command::QuarantineChangePack { .. } => "QuarantineChangePack",
            Command::ReleaseQuarantine { .. } => "ReleaseQuarantine",
            Command::StartExecution { .. } => "StartExecution",
            Command::HeartbeatExecution { .. } => "HeartbeatExecution",
            Command::CancelExecution { .. } => "CancelExecution",
            Command::SubmitEffectProposal { .. } => "SubmitEffectProposal",
            Command::AppendObservation { .. } => "AppendObservation",
            Command::CompleteExecution { .. } => "CompleteExecution",
            Command::FailExecution { .. } => "FailExecution",
            Command::RegisterEvidence { .. } => "RegisterEvidence",
            Command::RunVerification { .. } => "RunVerification",
            Command::RunEvaluation { .. } => "RunEvaluation",
            Command::RefreshQualification { .. } => "RefreshQualification",
            Command::PromoteChangePack { .. } => "PromoteChangePack",
            Command::CreateBaseline { .. } => "CreateBaseline",
            Command::PutImmutableObject { .. } => "PutImmutableObject",
            Command::PutImmutableObjects { .. } => "PutImmutableObjects",
            Command::BeginUpload { .. } => "BeginUpload",
            Command::PutStagedChunk { .. } => "PutStagedChunk",
            Command::FinalizeUpload { .. } => "FinalizeUpload",
            Command::AbortUpload { .. } => "AbortUpload",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum Query {
    GetRuntimeInfo {},
    GetNamespace {},
    GetPrincipal {
        principal: PrincipalId,
    },
    GetGrant {
        grant: GrantId,
    },
    Authorize {
        principal: PrincipalId,
        action: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resource: Option<ResourceRef>,
    },
    GetChangePack {
        pack: PackId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        generation: Option<u64>,
    },
    GetRevisionPack {
        pack: PackId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        generation: Option<u64>,
    },
    GetActiveChangeGraph {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pack: Option<PackId>,
    },
    GetNode {
        node: NodeRef,
    },
    /// With `max_depth` or `limit` *(v0.2, AEVC-QRY-0006)* the result is `{nodes, truncated}`,
    /// breadth-first within the caps; without either, the v0.1 unbounded array.
    GetDependencyClosure {
        node: NodeRef,
        #[serde(default, skip_serializing_if = "is_false")]
        reverse: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_depth: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    GetAffectedNodes {
        node: NodeRef,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_depth: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    GetReadyWork {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pack: Option<PackId>,
    },
    GetBlockedWork {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pack: Option<PackId>,
    },
    GetExecution {
        execution: ExecutionId,
    },
    /// Executions (attempts) of the Namespace. With `after` or `limit` *(v0.2,
    /// AEVC-EXE-0011)* the result is one keyset page `{executions, next}` ordered by the
    /// execution ID's text; without either it is the v0.1 unpaged array.
    ListExecutions {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pack: Option<PackId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        state: Option<ExecutionState>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        work_unit: Option<WorkUnitId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<ExecutionId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    GetEvidence {
        digest: Digest,
    },
    GetVerification {
        digest: Digest,
    },
    GetEvaluation {
        digest: Digest,
    },
    GetPolicyDecision {
        digest: Digest,
    },
    GetPromotedPack {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pack: Option<PackId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        digest: Option<Digest>,
    },
    GetBaseline {
        baseline: BaselineId,
    },
    ValidateBaseline {
        digest: Digest,
    },
    /// Closures: with `after` or `limit` *(v0.2, AEVC-XCH-0008)* one page `{root, objects,
    /// missing, next}` in digest order; without either the v0.1 unpaged form.
    GetBaselineClosure {
        baseline: BaselineId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<Digest>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    GetObjectClosure {
        digest: Digest,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<Digest>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    GetPackClosure {
        digest: Digest,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<Digest>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    GetObject {
        digest: Digest,
    },
    HasObject {
        digests: Vec<Digest>,
    },
    ComputeMissingObjects {
        digests: Vec<Digest>,
    },
    ListObjectDigests {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kind: Option<ObjectKind>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<Digest>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    ListEvents {
        #[serde(default)]
        after: Sequence,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        kinds: Vec<String>,
    },
    GetJournalCheckpoint {},
    ListExtensions {},
    /// A host-call transcript with entries the caller may not read redacted (AEVC-EXT-0013).
    GetTranscript {
        digest: Digest,
    },
    /// A command receipt by digest (AEVC-AUTH-0009, v0.2). Receipts of other callers need
    /// `object.read`.
    GetReceipt {
        digest: Digest,
    },
    /// Receipts recorded in the Namespace, in digest order (AEVC-AUTH-0009, v0.2). Without
    /// `caller` (or with another caller) `object.read` is required; a page scans at most `limit`
    /// receipts and returns `next` while more remain.
    ListReceipts {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        caller: Option<PrincipalId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<Digest>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    /// *(v0.2)* The generation history of a pack in ascending order, each with the transition
    /// that created it (AEVC-LIFE-0011); `next` is the cursor while more remain.
    ListGenerations {
        pack: PackId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    /// *(v0.2, AEVC-XCH-0008)* One page of a `blob_manifest`'s chunk list, by chunk index.
    ListManifestChunks {
        manifest: Digest,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    /// *(v0.2, AEVC-XCH-0007)* The caller's staging session and a page of missing chunk indices.
    GetUpload {
        manifest: Digest,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    /// *(v0.2, AEVC-QRY-0001)* A pack's evidence, verifications, evaluations and decisions in
    /// creation order, optionally of one type and generation.
    ListPackResults {
        pack: PackId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        result: Option<ResultType>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        generation: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    /// *(v0.2, AEVC-QRY-0002)* Where a pack stands and why: decision, failed rules, staleness,
    /// unpromoted prerequisites.
    GetPackStatus {
        pack: PackId,
    },
    /// *(v0.2, AEVC-QRY-0003)* The Namespace's Baselines, keyset-paged by ID.
    ListBaselines {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<BaselineId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    /// *(v0.2, AEVC-QRY-0004)* Member and head differences between two Baselines.
    CompareBaselines {
        a: BaselineId,
        b: BaselineId,
    },
    /// *(v0.2, AEVC-QRY-0005)* Health of the derived indexes.
    GetProjectionHealth {},
    /// *(v0.2, AEVC-LIFE-0012)* ChangePacks, optionally of one state, paged by pack ID. Served
    /// from the derived index when usable, otherwise (or with `authoritative`) by scanning the
    /// authoritative packs; the result names which (`index`). Presentation only.
    ListChangePacks {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        state: Option<crate::protocol::PackState>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        authoritative: Option<bool>,
    },
    /// *(v0.2, AEVC-QRY-0007)* Where one operation stands, read from authoritative records:
    /// a command by `request` (of `caller`, by default the querying caller), an `execution`,
    /// or an external verifier `invocation`. Exactly one of the three is named.
    GetOperationStatus {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request: Option<RequestId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        caller: Option<PrincipalId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        execution: Option<ExecutionId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        invocation: Option<String>,
    },
    /// *(v0.2, AEVC-QRY-0008)* One bounded page of the journal after `after`, optionally of
    /// some event `kinds`: `{events, next, head, complete, scanned}`. At most `limit` events are
    /// returned and at most the runtime's event-scan budget is read; `next` is the resume
    /// cursor and `complete` says whether it reached `head`.
    ListEventPage {
        #[serde(default)]
        after: Sequence,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        kinds: Vec<String>,
    },
    /// *(v0.2, AEVC-QRY-0010)* The recorded results that cite an evidence object, read from
    /// the typed records of its subject pack, keyset-paged by result sequence.
    ListEvidenceReferences {
        evidence: Digest,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
}

impl Query {
    pub const NAMES: &'static [&'static str] = &[
        "GetRuntimeInfo",
        "GetNamespace",
        "GetPrincipal",
        "GetGrant",
        "Authorize",
        "GetChangePack",
        "GetRevisionPack",
        "GetActiveChangeGraph",
        "GetNode",
        "GetDependencyClosure",
        "GetAffectedNodes",
        "GetReadyWork",
        "GetBlockedWork",
        "GetExecution",
        "ListExecutions",
        "GetEvidence",
        "GetVerification",
        "GetEvaluation",
        "GetPolicyDecision",
        "GetPromotedPack",
        "GetBaseline",
        "ValidateBaseline",
        "GetBaselineClosure",
        "GetObjectClosure",
        "GetPackClosure",
        "GetObject",
        "HasObject",
        "ComputeMissingObjects",
        "ListObjectDigests",
        "ListEvents",
        "GetJournalCheckpoint",
        "ListExtensions",
        "GetTranscript",
        "GetReceipt",
        "ListReceipts",
        "ListGenerations",
        "ListManifestChunks",
        "GetUpload",
        "ListChangePacks",
        "GetOperationStatus",
        "ListEventPage",
        "ListEvidenceReferences",
        "ListPackResults",
        "GetPackStatus",
        "ListBaselines",
        "CompareBaselines",
        "GetProjectionHealth",
    ];

    pub fn name(&self) -> &'static str {
        match self {
            Query::GetRuntimeInfo { .. } => "GetRuntimeInfo",
            Query::GetNamespace { .. } => "GetNamespace",
            Query::GetPrincipal { .. } => "GetPrincipal",
            Query::GetGrant { .. } => "GetGrant",
            Query::Authorize { .. } => "Authorize",
            Query::GetChangePack { .. } => "GetChangePack",
            Query::GetRevisionPack { .. } => "GetRevisionPack",
            Query::GetActiveChangeGraph { .. } => "GetActiveChangeGraph",
            Query::GetNode { .. } => "GetNode",
            Query::GetDependencyClosure { .. } => "GetDependencyClosure",
            Query::GetAffectedNodes { .. } => "GetAffectedNodes",
            Query::GetReadyWork { .. } => "GetReadyWork",
            Query::GetBlockedWork { .. } => "GetBlockedWork",
            Query::GetExecution { .. } => "GetExecution",
            Query::ListExecutions { .. } => "ListExecutions",
            Query::GetEvidence { .. } => "GetEvidence",
            Query::GetVerification { .. } => "GetVerification",
            Query::GetEvaluation { .. } => "GetEvaluation",
            Query::GetPolicyDecision { .. } => "GetPolicyDecision",
            Query::GetPromotedPack { .. } => "GetPromotedPack",
            Query::GetBaseline { .. } => "GetBaseline",
            Query::ValidateBaseline { .. } => "ValidateBaseline",
            Query::GetBaselineClosure { .. } => "GetBaselineClosure",
            Query::GetObjectClosure { .. } => "GetObjectClosure",
            Query::GetPackClosure { .. } => "GetPackClosure",
            Query::GetObject { .. } => "GetObject",
            Query::HasObject { .. } => "HasObject",
            Query::ComputeMissingObjects { .. } => "ComputeMissingObjects",
            Query::ListObjectDigests { .. } => "ListObjectDigests",
            Query::ListEvents { .. } => "ListEvents",
            Query::GetJournalCheckpoint { .. } => "GetJournalCheckpoint",
            Query::ListExtensions { .. } => "ListExtensions",
            Query::GetTranscript { .. } => "GetTranscript",
            Query::GetReceipt { .. } => "GetReceipt",
            Query::ListReceipts { .. } => "ListReceipts",
            Query::ListGenerations { .. } => "ListGenerations",
            Query::ListManifestChunks { .. } => "ListManifestChunks",
            Query::GetUpload { .. } => "GetUpload",
            Query::ListChangePacks { .. } => "ListChangePacks",
            Query::GetOperationStatus { .. } => "GetOperationStatus",
            Query::ListEventPage { .. } => "ListEventPage",
            Query::ListEvidenceReferences { .. } => "ListEvidenceReferences",
            Query::ListPackResults { .. } => "ListPackResults",
            Query::GetPackStatus { .. } => "GetPackStatus",
            Query::ListBaselines { .. } => "ListBaselines",
            Query::CompareBaselines { .. } => "CompareBaselines",
            Query::GetProjectionHealth { .. } => "GetProjectionHealth",
        }
    }
}

/// Signed request envelope. The signature covers the canonical encoding of the envelope with
/// `signature` omitted, in the `request` signature domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "{T}Envelope")]
pub struct Envelope<T> {
    pub protocol_version: ProtocolVersion,
    pub request_id: RequestId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<NamespaceId>,
    pub caller: PrincipalId,
    /// ACTOR principal linked to `caller` on whose behalf the request is made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act_as: Option<PrincipalId>,
    pub nonce: String,
    pub issued_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    pub body: T,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Signature>,
}

pub type CommandEnvelope = Envelope<Command>;
pub type QueryEnvelope = Envelope<Query>;

/// Result data of a successful command (also embedded in its receipt).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CommandResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<Digest>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub digests: Vec<Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<Lease>,
}

/// What a command returns: the result plus the digest of its signed receipt object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CommandReceipt {
    pub receipt: Digest,
    pub request_id: RequestId,
    pub result: CommandResult,
    pub first_seq: Sequence,
    pub last_seq: Sequence,
}

/// Journal event (spec/events.md). `hash = SHA-256(canonical(event without hash) ||
/// previous_hash bytes)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub id: EventId,
    pub namespace: NamespaceId,
    pub sequence: Sequence,
    pub runtime_instance: RuntimeInstanceId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<RequestId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<PrincipalId>,
    pub kind: String,
    pub body: Value,
    /// Typed IDs / digests this event concerns (subscription filtering).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subjects: Vec<String>,
    pub timestamp: Timestamp,
    pub previous_hash: Digest,
    pub hash: Digest,
}

/// Subscription filter. Delivery is at-least-once; consumers deduplicate by sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EventFilter {
    pub namespace: NamespaceId,
    /// Deliver events with sequence strictly greater than this cursor.
    #[serde(default)]
    pub after: Sequence,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<String>,
    /// Match events whose subjects include this ID/digest (object, execution or pack).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subjects: Vec<String>,
}

impl EventFilter {
    pub fn matches(&self, e: &Event) -> bool {
        e.namespace == self.namespace
            && e.sequence > self.after
            && (self.kinds.is_empty() || self.kinds.iter().any(|k| k == &e.kind))
            && (self.subjects.is_empty() || self.subjects.iter().any(|s| e.subjects.contains(s)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImplementationInfo {
    pub name: String,
    pub version: String,
}

/// Answer to `GetRuntimeInfo` and `GET /v1/info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeInfo {
    pub protocol: VersionRange,
    pub contract: VersionRange,
    pub implementation: ImplementationInfo,
    pub runtime_instance: RuntimeInstanceId,
    pub runtime_key: PublicKey,
    pub replay_window_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn commands_are_type_tagged() {
        let c: Command = serde_json::from_value(json!({
            "type": "SealChangePack",
            "pack": "cpk_agjdus24nvyadaareizuivlgo4",
            "expected_generation": 3
        }))
        .unwrap();
        assert_eq!(c.name(), "SealChangePack");
        assert!(serde_json::from_value::<Command>(json!({"type": "DropDatabase"})).is_err());
        assert!(serde_json::from_value::<Command>(json!({
            "type": "SealChangePack", "pack": "cpk_agjdus24nvyadaareizuivlgo4",
            "expected_generation": 3, "force": true
        }))
        .is_err());
    }

    #[test]
    fn every_command_and_query_name_is_listed() {
        assert_eq!(Command::NAMES.len(), 39);
        assert_eq!(Query::NAMES.len(), 47);
        assert!(Command::NAMES.contains(&"PromoteChangePack"));
        assert!(Query::NAMES.contains(&"GetBaselineClosure"));
    }

    #[test]
    fn queries_are_type_tagged() {
        let q: Query = serde_json::from_value(json!({"type": "GetRuntimeInfo"})).unwrap();
        assert_eq!(q.name(), "GetRuntimeInfo");
    }

    #[test]
    fn event_filter_defaults() {
        let f: EventFilter =
            serde_json::from_value(json!({"namespace": "ns_agjdus24nvyadaareizuivlgo4"})).unwrap();
        assert_eq!(f.after, 0);
        assert!(f.kinds.is_empty());
    }
}
