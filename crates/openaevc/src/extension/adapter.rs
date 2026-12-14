//! Host side of the generic external-resource adapter contract (`spec/adapters.md`,
//! AEVC-ADP-0001..0007, ADR 0043). An adapter is an extension declaring operations under
//! [`NAMESPACE`] at [`CONTRACT`]; this module invokes them through
//! [`host::invoke_operation`] and applies the host's trust rules: only declared operations with
//! the contract's side-effect class and streaming profile are invoked, content identity is
//! computed by the host, and an uncertain publication is reported as unknown and never retried.
//! Nothing an adapter returns grants authority.

use std::str::FromStr;

use serde_json::{json, Value};

use crate::extension::host::{
    self, Entrypoint, HostCallHandler, HostError, HostLimits, OperationResult, StreamSink,
};
use crate::extension::wire::{StreamLimits, WireError};
use crate::protocol::{
    Digest, ExtensionManifest, HostCapability, OperationSideEffect, StreamingProfile,
};

/// Operation namespace of the adapter contract.
pub const NAMESPACE: &str = "org.openaevc.adapter";
/// Contract version of the adapter operations.
pub const CONTRACT: &str = "1";

/// Adapter failure codes (AEVC-ADP-0007).
pub const FAILURE_CODES: &[&str] = &[
    "not_found",
    "conflict",
    "unauthenticated",
    "forbidden",
    "unavailable",
    "timeout",
    "invalid",
    "unsupported",
];

/// The contract's operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Describe,
    Resolve,
    Compare,
    Read,
    Publish,
    Reconcile,
}

impl Op {
    pub const ALL: [Op; 6] = [
        Op::Describe,
        Op::Resolve,
        Op::Compare,
        Op::Read,
        Op::Publish,
        Op::Reconcile,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Op::Describe => "describe",
            Op::Resolve => "resolve",
            Op::Compare => "compare",
            Op::Read => "read",
            Op::Publish => "publish",
            Op::Reconcile => "reconcile",
        }
    }

    pub fn side_effect(self) -> OperationSideEffect {
        match self {
            Op::Publish => OperationSideEffect::External,
            _ => OperationSideEffect::Pure,
        }
    }

    pub fn streaming(self) -> StreamingProfile {
        match self {
            Op::Read => StreamingProfile::BoundedStream,
            _ => StreamingProfile::None,
        }
    }

    fn from_name(name: &str) -> Option<Op> {
        Op::ALL.into_iter().find(|o| o.name() == name)
    }
}

/// Why an adapter call produced no usable answer.
#[derive(Debug)]
pub enum AdapterError {
    /// The operation is not declared (or not declared as the contract requires): nothing ran.
    Unsupported(String),
    /// The adapter answered with a failure (AEVC-ADP-0007).
    Failed(WireError),
    /// The adapter's answer is malformed or contradicts what the host verified (for example a
    /// content digest that does not match the bytes). It is discarded.
    Untrusted(String),
    /// The invocation did not complete (spawn, protocol, deadline, ...).
    Host(HostError),
}

impl From<HostError> for AdapterError {
    fn from(e: HostError) -> Self {
        match e {
            HostError::Extension(w) => AdapterError::Failed(w),
            HostError::Incompatible(m) => AdapterError::Unsupported(m),
            other => AdapterError::Host(other),
        }
    }
}

/// Outcome of a conditional publication (AEVC-ADP-0006).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishOutcome {
    Published(Digest),
    /// The reference was not at the expected version; nothing was published.
    Conflict,
    /// The outcome is not known. It is never retried automatically; use [`Adapter::reconcile`].
    Unknown(String),
}

/// Outcome of reconciling a publication by its idempotency key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconcileOutcome {
    Published(Digest),
    Absent,
}

/// Checks a manifest's adapter declarations (AEVC-ADP-0001): `describe` is declared, and every
/// operation under [`NAMESPACE`] is a contract operation at [`CONTRACT`] with the contract's
/// side-effect class and streaming profile.
pub fn check_manifest(m: &ExtensionManifest) -> Result<Vec<Op>, String> {
    let mut ops = vec![];
    for d in m.operations.iter().filter(|d| d.namespace == NAMESPACE) {
        let op = Op::from_name(&d.name)
            .ok_or_else(|| format!("{} is not an adapter contract operation", d.name))?;
        if d.contract_version != CONTRACT {
            return Err(format!(
                "{} is declared at contract {}, not {CONTRACT}",
                d.name, d.contract_version
            ));
        }
        if d.side_effect_class != op.side_effect() || d.streaming != op.streaming() {
            return Err(format!(
                "{} must be declared {:?} with streaming {:?}",
                d.name,
                op.side_effect(),
                op.streaming()
            ));
        }
        ops.push(op);
    }
    if !ops.contains(&Op::Describe) {
        return Err("an adapter must declare describe".into());
    }
    Ok(ops)
}

/// An adapter extension and the capabilities its caller grants it.
pub struct Adapter<'a> {
    pub ep: &'a Entrypoint,
    pub limits: &'a HostLimits,
    pub manifest: &'a ExtensionManifest,
    pub granted: Vec<HostCapability>,
    pub handler: &'a mut dyn HostCallHandler,
}

impl std::fmt::Debug for Adapter<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Adapter")
            .field("extension", &self.manifest.id)
            .field("granted", &self.granted)
            .finish_non_exhaustive()
    }
}

fn digest_field(v: &Value, field: &str) -> Result<Digest, AdapterError> {
    v[field]
        .as_str()
        .and_then(|s| Digest::from_str(s).ok())
        .ok_or_else(|| AdapterError::Untrusted(format!("{field} is not a content digest: {v}")))
}

impl Adapter<'_> {
    fn call(
        &mut self,
        op: Op,
        input: Value,
        stream: Option<StreamSink<'_>>,
    ) -> Result<OperationResult, AdapterError> {
        let ops = check_manifest(self.manifest).map_err(AdapterError::Unsupported)?;
        if !ops.contains(&op) {
            return Err(AdapterError::Unsupported(format!(
                "the adapter does not declare {}",
                op.name()
            )));
        }
        let d = self
            .manifest
            .operations
            .iter()
            .find(|d| d.namespace == NAMESPACE && d.name == op.name())
            .ok_or_else(|| AdapterError::Unsupported(op.name().into()))?;
        // Grant only what the caller allows and the operation needs.
        let granted = self
            .granted
            .iter()
            .copied()
            .filter(|c| d.required_host_capabilities.contains(c))
            .collect();
        Ok(host::invoke_operation(
            self.ep,
            self.limits,
            self.manifest,
            (NAMESPACE, op.name(), CONTRACT),
            input,
            granted,
            self.handler,
            stream,
        )?)
    }

    /// Capability discovery. The answer is informational (AEVC-ADP-0002).
    pub fn describe(&mut self) -> Result<Value, AdapterError> {
        Ok(self.call(Op::Describe, json!({}), None)?.output)
    }

    /// Resolves a mutable reference to an immutable version (AEVC-ADP-0003).
    pub fn resolve(&mut self, kind: &str, locator: &str) -> Result<Digest, AdapterError> {
        let out = self
            .call(Op::Resolve, json!({"kind": kind, "locator": locator}), None)?
            .output;
        digest_field(&out, "version")
    }

    /// Differences between two immutable versions, without materialization (AEVC-ADP-0005).
    pub fn compare(
        &mut self,
        kind: &str,
        locator: &str,
        from: Digest,
        to: Digest,
    ) -> Result<Value, AdapterError> {
        Ok(self
            .call(
                Op::Compare,
                json!({"kind": kind, "locator": locator, "from": from, "to": to}),
                None,
            )?
            .output)
    }

    /// Reads one selected item of an immutable version. The host computes the content digest
    /// and refuses the answer when the adapter's `content_digest` or `expected` differs
    /// (AEVC-ADP-0004); nothing is returned unless the invocation succeeded.
    pub fn read(
        &mut self,
        kind: &str,
        locator: &str,
        version: Digest,
        path: &str,
        expected: Option<Digest>,
        limits: StreamLimits,
    ) -> Result<Vec<u8>, AdapterError> {
        let mut buf = Vec::new();
        let r = self.call(
            Op::Read,
            json!({"kind": kind, "locator": locator, "version": version, "path": path}),
            Some(StreamSink {
                limits,
                sink: &mut buf,
            }),
        )?;
        let computed = crate::crypto::sha256(&buf);
        let summary = r
            .stream
            .ok_or_else(|| AdapterError::Untrusted("read returned no stream".into()))?;
        let claimed = digest_field(&r.output, "content_digest")?;
        if summary.digest != computed || claimed != computed {
            return Err(AdapterError::Untrusted(format!(
                "content digest claimed {claimed}, computed {computed}"
            )));
        }
        if let Some(e) = expected.filter(|e| *e != computed) {
            return Err(AdapterError::Untrusted(format!(
                "content digest {computed} is not the expected {e}"
            )));
        }
        Ok(buf)
    }

    /// Conditional publication with an idempotency key (AEVC-ADP-0006). Any answer other than
    /// a well-formed `published` or `conflict` is [`PublishOutcome::Unknown`]; there is no retry.
    pub fn publish(
        &mut self,
        kind: &str,
        locator: &str,
        expected_version: Digest,
        content_digest: Digest,
        idempotency_key: &str,
    ) -> Result<PublishOutcome, AdapterError> {
        let input = json!({
            "kind": kind, "locator": locator, "expected_version": expected_version,
            "content_digest": content_digest, "idempotency_key": idempotency_key,
        });
        let out = match self.call(Op::Publish, input, None) {
            Ok(r) => r.output,
            // Refused before anything ran: certainly not published.
            Err(e @ AdapterError::Unsupported(_)) => return Err(e),
            Err(AdapterError::Failed(w)) if w.code == "conflict" => {
                return Ok(PublishOutcome::Conflict)
            }
            Err(e) => return Ok(PublishOutcome::Unknown(format!("{e:?}"))),
        };
        Ok(match out["outcome"].as_str() {
            Some("published") => match digest_field(&out, "version") {
                Ok(v) => PublishOutcome::Published(v),
                Err(e) => PublishOutcome::Unknown(format!("{e:?}")),
            },
            Some("conflict") => PublishOutcome::Conflict,
            _ => PublishOutcome::Unknown(format!("unexpected answer {out}")),
        })
    }

    /// Establishes a publication's outcome by its idempotency key (AEVC-ADP-0006).
    pub fn reconcile(
        &mut self,
        kind: &str,
        locator: &str,
        idempotency_key: &str,
    ) -> Result<ReconcileOutcome, AdapterError> {
        let out = self
            .call(
                Op::Reconcile,
                json!({"kind": kind, "locator": locator, "idempotency_key": idempotency_key}),
                None,
            )?
            .output;
        match out["outcome"].as_str() {
            Some("published") => Ok(ReconcileOutcome::Published(digest_field(&out, "version")?)),
            Some("absent") => Ok(ReconcileOutcome::Absent),
            _ => Err(AdapterError::Untrusted(format!("unexpected answer {out}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::OperationDescriptor;

    fn descriptor(
        name: &str,
        se: OperationSideEffect,
        st: StreamingProfile,
    ) -> OperationDescriptor {
        OperationDescriptor {
            namespace: NAMESPACE.into(),
            name: name.into(),
            contract_version: CONTRACT.into(),
            input_schema_digest: None,
            output_schema_digest: None,
            required_host_capabilities: vec![],
            side_effect_class: se,
            streaming: st,
            mandatory: false,
        }
    }

    fn manifest(ops: Vec<OperationDescriptor>) -> ExtensionManifest {
        let mut m: ExtensionManifest = serde_json::from_value(json!({
            "id": "org.example.adapter", "version": "1.0.0",
            "protocol": {"min": "0.1.0", "max": "0.2.0"}, "contract": {"min": "0.2.0", "max": "0.2.0"},
            "artifact_digest": Digest::ZERO, "execution_modes": ["subprocess"],
            "entrypoint": {"command": "x", "args": []},
        }))
        .unwrap();
        m.operations = ops;
        m
    }

    #[test]
    fn declarations_must_match_the_contract() {
        use OperationSideEffect::*;
        use StreamingProfile::*;
        let ok = manifest(vec![
            descriptor("describe", Pure, None),
            descriptor("read", Pure, BoundedStream),
            descriptor("publish", External, None),
        ]);
        assert_eq!(
            check_manifest(&ok).unwrap(),
            [Op::Describe, Op::Read, Op::Publish]
        );
        // No describe.
        assert!(check_manifest(&manifest(vec![descriptor("resolve", Pure, None)])).is_err());
        // Publish declared pure: it is an external side effect.
        assert!(check_manifest(&manifest(vec![
            descriptor("describe", Pure, None),
            descriptor("publish", Pure, None),
        ]))
        .is_err());
        // Read without streaming, an unknown name, a wrong contract version.
        assert!(check_manifest(&manifest(vec![
            descriptor("describe", Pure, None),
            descriptor("read", Pure, None),
        ]))
        .is_err());
        assert!(check_manifest(&manifest(vec![
            descriptor("describe", Pure, None),
            descriptor("delete", External, None),
        ]))
        .is_err());
        let mut v2 = descriptor("describe", Pure, None);
        v2.contract_version = "2".into();
        assert!(check_manifest(&manifest(vec![v2])).is_err());
    }
}
