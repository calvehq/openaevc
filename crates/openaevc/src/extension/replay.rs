//! Deterministic replay of a contract-0.2 `apply_effect` from its host-call transcript
//! (AEVC-EXT-0013). The extension is re-invoked with the recorded `{effect, prior}` and every
//! host call is answered from the transcript in `seq` order: a different call or request, a call
//! beyond `entry_count`, fewer calls than recorded, or a different outcome is nondeterminism.

use serde_json::{json, Value};

use crate::extension::host::{self, CallError, Entrypoint, HostCallHandler, HostLimits};
use crate::extension::wire::{ApplyOutput, HostCall, Operation, WireError};
use crate::protocol::{
    AppliedEffect, Digest, EffectProposal, ExtensionManifest, HostCallTranscript, HostCapability,
};

/// Canonical transcript request and confidentiality class of a host call. Log text is
/// diagnostics only and is never persisted.
pub fn transcript_request(call: &HostCall) -> (Value, &'static str) {
    match call {
        HostCall::ResourceRead { resource } => (json!({"resource_ref": resource}), "RESOURCE"),
        HostCall::ClockNow {} => (json!({}), "PUBLIC"),
        HostCall::EntropyRandom { len } => (json!({"len": len}), "NONCE"),
        HostCall::Log { .. } => (json!({}), "PUBLIC"),
        other => (serde_json::to_value(other).unwrap_or(Value::Null), "PUBLIC"),
    }
}

struct Replayer<'a> {
    transcript: &'a HostCallTranscript,
    next: usize,
    content: &'a dyn Fn(&Digest) -> Option<Vec<u8>>,
    divergence: Option<String>,
}

impl Replayer<'_> {
    fn diverge(&mut self, why: String) -> Result<Value, CallError> {
        self.divergence.get_or_insert(why.clone());
        Err(CallError::Denied(format!("nondeterministic: {why}")))
    }
}

impl HostCallHandler for Replayer<'_> {
    fn handle(&mut self, call: &HostCall) -> Result<Value, CallError> {
        let Some(e) = self.transcript.entries.get(self.next) else {
            return self.diverge(format!(
                "call {} beyond the {} recorded",
                self.next, self.transcript.entry_count
            ));
        };
        let (request, _) = transcript_request(call);
        if e.call != call.name() || e.request != request {
            return self.diverge(format!(
                "call {} differs from the recorded {}",
                self.next, e.call
            ));
        }
        self.next += 1;
        if let Some(code) = e.response.get("error").and_then(Value::as_str) {
            return Err(CallError::Failed(WireError::new(code, "replayed failure")));
        }
        match call {
            HostCall::ResourceRead { .. } => {
                let d: Option<Digest> = e.response["content"].as_str().and_then(|s| s.parse().ok());
                let bytes = d.and_then(|d| (self.content)(&d));
                match bytes.and_then(|b| serde_json::from_slice(&b).ok()) {
                    Some(v) => Ok(v),
                    None => self.diverge("recorded resource content is unavailable".into()),
                }
            }
            HostCall::EntropyRandom { .. } => Ok(e.response["bytes"].clone()),
            HostCall::Log { .. } => Ok(Value::Bool(true)),
            _ => Ok(e.response["value"].clone()),
        }
    }
}

/// Re-runs `apply_effect` against the transcript; `Ok` only if every recorded call is made in
/// order, nothing more, and the outcome equals `recorded_outcome`.
#[allow(clippy::too_many_arguments)]
pub fn replay_apply_effect(
    ep: &Entrypoint,
    limits: &HostLimits,
    manifest: &ExtensionManifest,
    effect: EffectProposal,
    prior: Vec<AppliedEffect>,
    transcript: &HostCallTranscript,
    recorded_outcome: &Value,
    content: &dyn Fn(&Digest) -> Option<Vec<u8>>,
) -> Result<(), String> {
    let mut r = Replayer {
        transcript,
        next: 0,
        content,
        divergence: None,
    };
    let granted = vec![
        HostCapability::ResourceRead,
        HostCapability::ClockRead,
        HostCapability::EntropyRead,
    ];
    let out = host::invoke(
        ep,
        limits,
        manifest,
        Operation::ApplyEffect { effect, prior },
        granted,
        &mut r,
    );
    if let Some(why) = r.divergence {
        return Err(format!("nondeterministic: {why}"));
    }
    let out = out.map_err(|e| format!("replay failed: {e:?}"))?;
    if r.next != transcript.entries.len() {
        return Err(format!(
            "nondeterministic: {} of {} recorded calls made",
            r.next, transcript.entry_count
        ));
    }
    let applied: ApplyOutput =
        serde_json::from_value(out.output).map_err(|e| format!("malformed output: {e}"))?;
    if &applied.outcome != recorded_outcome {
        return Err("nondeterministic: the replayed outcome differs".into());
    }
    Ok(())
}
