//! Extension manifests and host capabilities (spec/extensions.md).

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::protocol::{Digest, ProtocolVersion, PublicKey, VersionRange};

/// Extension contract version implemented by this crate (versioned independently of the
/// protocol).
/// Highest extension contract this implementation speaks (contract 0.2, spec/extensions.md).
pub const CONTRACT_VERSION: ProtocolVersion = ProtocolVersion::new(0, 2, 0);
pub const SUPPORTED_CONTRACT: VersionRange = VersionRange::new(CONTRACT_0_1, CONTRACT_VERSION);
/// Contract 0.1: the v0.1 closed operation vocabulary with legacy capability rules.
pub const CONTRACT_0_1: ProtocolVersion = ProtocolVersion::new(0, 1, 0);

/// Privileged operations an extension may request through structured host calls.
/// Declarations in a manifest are requests; the runtime grants per invocation.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
pub enum HostCapability {
    #[serde(rename = "resource.read")]
    ResourceRead,
    #[serde(rename = "resource.write")]
    ResourceWrite,
    #[serde(rename = "process.execute")]
    ProcessExecute,
    #[serde(rename = "network.connect")]
    NetworkConnect,
    #[serde(rename = "secret.read")]
    SecretRead,
    #[serde(rename = "clock.read")]
    ClockRead,
    #[serde(rename = "entropy.read")]
    EntropyRead,
}

impl HostCapability {
    pub const ALL: [HostCapability; 7] = [
        HostCapability::ResourceRead,
        HostCapability::ResourceWrite,
        HostCapability::ProcessExecute,
        HostCapability::NetworkConnect,
        HostCapability::SecretRead,
        HostCapability::ClockRead,
        HostCapability::EntropyRead,
    ];
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResourceKindDecl {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EffectKindDecl {
    pub kind: String,
    pub resource_kind: String,
    /// Authority actions the actor must hold on the target resource to propose this effect.
    pub required_actions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Entrypoint {
    /// Executable path relative to the extension directory it was registered from.
    pub command: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExtensionManifest {
    /// Reverse-DNS stable identifier, e.g. `org.openaevc.reference.kv`.
    pub id: String,
    /// SemVer of the extension implementation.
    pub version: String,
    pub protocol: VersionRange,
    pub contract: VersionRange,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<PublicKey>,
    /// SHA-256 of the extension executable/artifact.
    pub artifact_digest: Digest,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_kinds: Vec<ResourceKindDecl>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub effect_kinds: Vec<EffectKindDecl>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verifier_kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evaluator_kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub composition_validators: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_capabilities: Vec<HostCapability>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub schemas: BTreeMap<String, Digest>,
    pub execution_modes: Vec<String>,
    pub entrypoint: Entrypoint,
    /// Contract 0.2: the namespace this extension's facts live in (AEVC-POL-0009); defaults to
    /// its ID. Must not overlap another registered extension's namespace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fact_namespace: Option<String>,
    /// Contract 0.2: declared traits per verifier kind (AEVC-EXT-0014). Declarations never
    /// decide retry safety; the host derives the effective side-effect class from its grants.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub verifier_traits: BTreeMap<String, VerifierTraits>,
    /// Contract 0.2: namespaced, versioned operations beyond the five v0.1 operations
    /// (AEVC-EXT-0017). A host offering none refuses a registration that marks one mandatory.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operations: Vec<OperationDescriptor>,
}

/// *(v0.2)* An extension-defined operation (AEVC-EXT-0017). Identity is
/// `(namespace, name, contract_version)`; nothing is inferred from a name prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OperationDescriptor {
    pub namespace: String,
    pub name: String,
    pub contract_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_schema_digest: Option<Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema_digest: Option<Digest>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_host_capabilities: Vec<HostCapability>,
    pub side_effect_class: OperationSideEffect,
    #[serde(default)]
    pub streaming: StreamingProfile,
    /// The extension cannot work without it: a host that does not offer it refuses the
    /// registration (`EXTENSION_INCOMPATIBLE`) instead of registering a degraded extension.
    #[serde(default)]
    pub mandatory: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OperationSideEffect {
    Pure,
    AuthoritativeInternal,
    External,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StreamingProfile {
    #[default]
    None,
    BoundedStream,
}

/// Side-effect class of a verifier invocation (AEVC-EXT-0014).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SideEffectClass {
    /// No process, network, secret or write capability was granted.
    None,
    /// Anything else: an external side effect may have happened.
    #[default]
    External,
}

impl SideEffectClass {
    /// The class the host's actual grants imply: only capabilities that cannot reach outside
    /// the host's mediation keep an invocation side-effect free.
    pub fn of_grants(granted: &[HostCapability]) -> Self {
        let external = granted.iter().any(|c| {
            matches!(
                c,
                HostCapability::ResourceWrite
                    | HostCapability::ProcessExecute
                    | HostCapability::NetworkConnect
                    | HostCapability::SecretRead
            )
        });
        if external {
            SideEffectClass::External
        } else {
            SideEffectClass::None
        }
    }
}

/// Contract 0.2 per-verifier-kind declarations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VerifierTraits {
    /// The verifier accepts a `remediation_subject` and echoes its digest (AEVC-LIFE-0010).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub remediation_capable: bool,
    /// Declared class; informative only (the host decides from its grants).
    #[serde(default)]
    pub side_effect_class: SideEffectClass,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn host_capabilities_use_dotted_names() {
        assert_eq!(
            serde_json::to_value(HostCapability::ProcessExecute).unwrap(),
            json!("process.execute")
        );
        let c: HostCapability = serde_json::from_value(json!("resource.read")).unwrap();
        assert_eq!(c, HostCapability::ResourceRead);
    }
}
