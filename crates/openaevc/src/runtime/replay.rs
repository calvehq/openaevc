//! Offline deterministic replay of one recorded contract-0.2 `apply_effect` (plan §5.3.1,
//! AEVC-EXT-0013): re-invokes the extension with `{effect, prior}`, answers each host call from
//! the stored `host_call_transcript` in `seq` order, and requires the recorded outcome byte for
//! byte. Read-only; the daemon must be stopped. Backs `openaevc-inspect replay-effect`.

use std::path::Path;

use crate::core::ImmutableObject;
use crate::extension::host::{self, Entrypoint, HostLimits};
use crate::protocol::{
    err, Blob, ChangePack, Digest, EffectId, EffectProposal, ExtensionManifest, HostCallTranscript,
    NamespaceId, PackId, ProtocolError,
};
use crate::runtime::records::{self, ExtensionRecord};
use crate::store::{Result, Store};

fn body<T: serde::de::DeserializeOwned>(o: &ImmutableObject) -> Result<T> {
    serde_json::from_value(o.envelope().body.clone())
        .map_err(|_| err::integrity(format!("object {} has a malformed body", o.digest())))
}

/// An object indexed in `ns` (objects of other Namespaces are never read).
fn object<T: serde::de::DeserializeOwned>(
    store: &dyn Store,
    ns: &NamespaceId,
    d: &Digest,
) -> Result<T> {
    if !store.is_indexed(ns, d)? {
        return Err(err::not_found(format!(
            "object {d} is not in namespace {ns}"
        )));
    }
    let o = store
        .get_object(d)?
        .ok_or_else(|| err::integrity(format!("indexed object {d} is missing")))?;
    body(&o)
}

/// Replays effect `effect` of pack `pack`'s current candidate. `Err` means the replay could not
/// run (not found, no transcript, artifact refused); `Ok(Err(why))` means it ran and diverged.
/// `program` overrides the registered artifact path; the artifact must still hash to the pinned
/// digest. A native artifact runs unconfined on this host, so it needs `approve_unconfined`; a
/// WASM artifact runs metered in the interpreter.
pub fn replay_effect(
    store: &dyn Store,
    ns: &NamespaceId,
    pack: PackId,
    effect: EffectId,
    program: Option<&Path>,
    approve_unconfined: bool,
) -> std::result::Result<std::result::Result<(), String>, ProtocolError> {
    let p: ChangePack = store
        .get_aggregate(records::PACK, &records::key(ns, pack))?
        .ok_or_else(|| err::not_found(format!("pack {pack} not found")))?
        .decode()?;
    let at = p
        .candidate_effects
        .iter()
        .position(|e| e.id == effect)
        .ok_or_else(|| {
            err::not_found(format!(
                "effect {effect} is not in pack {pack}'s current candidate"
            ))
        })?;
    let applied = &p.candidate_effects[at];
    let td = applied.provenance.host_call_transcript.ok_or_else(|| {
        err::invalid(format!(
            "effect {effect} has no host_call_transcript (contract 0.1, or applied before v0.2)"
        ))
    })?;
    let transcript: HostCallTranscript = object(store, ns, &td)?;
    let proposal = EffectProposal {
        kind: applied.kind.clone(),
        target: applied.target.clone(),
        payload: applied.payload.clone(),
        preconditions: applied.preconditions.clone(),
        outputs: applied.outputs.clone(),
    };
    if crate::crypto::digest_of(&proposal)? != transcript.effect_proposal_digest {
        return Err(err::integrity(format!(
            "transcript {td} does not belong to effect {effect}"
        )));
    }
    let manifest: ExtensionManifest = object(store, ns, &transcript.extension_manifest_digest)?;
    let program = match program {
        Some(p) => p.to_path_buf(),
        None => store
            .list_aggregates(records::EXTENSION, &records::prefix(ns))?
            .into_iter()
            .map(|(_, r)| r.decode::<ExtensionRecord>())
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .find(|r| r.manifest_digest == transcript.extension_manifest_digest)
            .map(|r| r.program.into())
            .ok_or_else(|| {
                err::not_found("no registration has the transcript's manifest; pass --program")
            })?,
    };
    let wasm = std::fs::read(&program)
        .map(|b| host::is_wasm(&b))
        .map_err(|_| err::not_found(format!("cannot read artifact {}", program.display())))?;
    if !wasm && !approve_unconfined {
        return Err(err::invalid(
            "a native artifact runs unconfined on this host: pass --approve-unconfined",
        ));
    }
    // The prior effects the runtime passed: earlier effects of the candidate on the same target.
    let prior = crate::execution::prior_effects(&p.candidate_effects[..at], &applied.target);
    let ep = Entrypoint {
        program,
        args: manifest.entrypoint.args.clone(),
        pinned: Some(transcript.artifact_digest),
    };
    let content = |d: &Digest| object::<Blob>(store, ns, d).ok().map(|b| b.data);
    Ok(crate::extension::replay::replay_apply_effect(
        &ep,
        &HostLimits::default(),
        &manifest,
        proposal,
        prior,
        &transcript,
        &applied.outcome,
        &content,
    ))
}
