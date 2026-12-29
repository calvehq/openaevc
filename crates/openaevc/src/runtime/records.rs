//! Runtime aggregate kinds, keys and record types (reference implementation detail).

use crate::protocol::{Digest, NamespaceId, SignedGrant};
use serde::{Deserialize, Serialize};

pub(crate) const NAMESPACE: &str = "namespace";
pub(crate) const PRINCIPAL: &str = "principal";
pub(crate) const GRANT: &str = "grant";
pub(crate) const CHECKPOINT: &str = "checkpoint";
pub(crate) const POLICY: &str = "policy";
pub(crate) const PACK: &str = "pack";
pub(crate) const PACK_GENERATION: &str = "pack_gen";
pub(crate) const EDGES: &str = "edges";
pub(crate) const WORK_UNIT: &str = "wu";
/// Active (non-terminal) execution per work unit.
pub(crate) const WU_EXECUTION: &str = "wu_exec";
pub(crate) const EXTENSION: &str = "extension";
pub(crate) const PROVIDER: &str = "provider";
pub(crate) const EXECUTION: &str = "execution";
/// Non-terminal executions of a Namespace (lease sweep index).
pub(crate) const ACTIVE_EXECUTIONS: &str = "active_exe";
pub(crate) const EXECUTION_IDEMPOTENCY: &str = "exe_idem";
/// Effect idempotency key -> committed outcome, per execution (AEVC-EXE-0010).
pub(crate) const EFFECT_IDEMPOTENCY: &str = "effect_idem";
/// Evidence / verification / evaluation / decision index per pack.
pub(crate) const PACK_RESULTS: &str = "pack_results";
pub(crate) const BASELINE: &str = "baseline";
/// Objects whose bytes carry resource content: readable only with read authority over every
/// bound resource (AEVC-EXT-0013).
pub(crate) const PROTECTED_OBJECT: &str = "protected_object";
/// Verifier invocations that may have external side effects (AEVC-EXT-0014).
pub(crate) const INVOCATION: &str = "invocation";
/// Latest external-class invocation per `(pack, generation, verifier)`.
pub(crate) const INVOCATION_LATEST: &str = "invocation_latest";

pub(crate) fn generation_key(
    ns: &NamespaceId,
    pack: impl std::fmt::Display,
    generation: u64,
) -> String {
    format!("{ns}/{pack}/{generation:020}")
}

/// Key of a Namespace-scoped aggregate.
pub(crate) fn key(ns: &NamespaceId, id: impl std::fmt::Display) -> String {
    format!("{ns}/{id}")
}

pub(crate) fn prefix(ns: &NamespaceId) -> String {
    format!("{ns}/")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct GrantRecord {
    pub digest: Digest,
    pub grant: SignedGrant,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CheckpointRecord {
    pub digest: Digest,
    pub sequence: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ExtensionRecord {
    pub manifest: crate::protocol::ExtensionManifest,
    pub manifest_digest: Digest,
    /// Absolute path of the registered executable (never given to extensions or clients).
    pub program: String,
    pub approved: Vec<crate::protocol::HostCapability>,
    pub active: bool,
    pub registered_at: crate::protocol::Timestamp,
    /// Negotiated extension contract (v0.1 records: 0.1.0).
    #[serde(default = "contract_0_1")]
    pub contract: crate::protocol::ProtocolVersion,
    /// Contract 0.1 only: explicit approval to grant external capabilities to `apply_effect`
    /// (AEVC-EXT-0005). Effects then carry the `legacy_external_apply` label.
    #[serde(default)]
    pub legacy_external_apply: bool,
    /// Explicit approval to run this pinned artifact without OS confinement (AEVC-EXT-0015).
    /// v0.1 registrations were unconfined by definition and keep running that way.
    #[serde(default = "legacy_unconfined")]
    pub approve_unconfined: bool,
    /// `RETIRED_RESERVED` (AEVC-EXT-0019): a pre-v0.2 registration under the reserved `aevc.`
    /// prefix, retired offline in favour of this replacement identity. It stays resolvable for
    /// history and is never active again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_reserved: Option<String>,
}

fn contract_0_1() -> crate::protocol::ProtocolVersion {
    crate::protocol::CONTRACT_0_1
}

fn legacy_unconfined() -> bool {
    true
}

impl ExtensionRecord {
    pub fn reference(&self) -> crate::protocol::ExtensionRef {
        crate::protocol::ExtensionRef {
            id: self.manifest.id.clone(),
            version: self.manifest.version.clone(),
            manifest_digest: self.manifest_digest,
        }
    }
}

/// A verifier invocation that may have external side effects (AEVC-EXT-0014).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct InvocationRecord {
    pub id: String,
    pub pack: crate::protocol::PackId,
    pub generation: u64,
    pub verifier: String,
    /// `STARTED`, `COMPLETED` or `INDETERMINATE`.
    pub state: String,
    pub started_at: crate::protocol::Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rerun_of: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Digest>,
}

pub(crate) fn invocation_latest_key(
    ns: &NamespaceId,
    pack: crate::protocol::PackId,
    generation: u64,
    verifier: &str,
) -> String {
    format!("{ns}/{pack}/{generation:020}/{verifier}")
}

#[cfg(test)]
mod legacy_tests {
    use super::*;

    /// A record written before v0.2 (no `contract`, `legacy_external_apply` or
    /// `approve_unconfined`) keeps its documented legacy behavior. Updates write a fresh record
    /// from the new command and never inherit it (contract_02.rs).
    #[test]
    fn pre_v02_extension_records_keep_implicit_unconfined_approval() {
        let golden: serde_json::Value =
            serde_json::from_str(include_str!("../../../../fixtures/canonical/objects.json"))
                .unwrap();
        let manifest = golden["valid"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "extension_manifest")
            .unwrap()["json"]["body"]
            .clone();
        let v01 = serde_json::json!({
            "manifest": manifest,
            "manifest_digest": Digest::ZERO,
            "program": "/x",
            "approved": [],
            "active": true,
            "registered_at": "2025-01-01T00:00:00Z",
        });
        let r: ExtensionRecord = serde_json::from_value(v01).unwrap();
        assert!(r.approve_unconfined);
        assert!(!r.legacy_external_apply);
        assert_eq!(r.contract, crate::protocol::CONTRACT_0_1);
    }
}
