//! Runtime side of the extension contract: registry lookups and invocation with per-invocation
//! capability grants and scoped host calls. Extensions never touch runtime state directly; they
//! only return data that the runtime validates and records.

use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use crate::core::names;
use crate::extension::host::{self, CallError, Entrypoint, HostCallHandler, HostLimits};
use crate::extension::wire::{HostCall, Operation, WireError};
use crate::protocol::{
    b64, err, AppliedEffect, ErrorCode, ExtensionRef, FactValue, Facts, HostCapability,
    ProtocolError, ResourceRef,
};
use serde_json::{json, Value};

use crate::runtime::records::{self, ExtensionRecord};
use crate::runtime::tx::Tx;
use crate::runtime::Result;
use crate::verification::{fact_set_too_large, MAX_FACTS};

/// Resolves a registration entrypoint inside one of the configured extension directories.
pub(crate) fn resolve_entrypoint(dirs: &[PathBuf], entry: &str) -> Result<PathBuf> {
    let rel = Path::new(entry);
    if entry.is_empty() || !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(err::invalid(
            "extension entrypoint must be a plain relative path inside an extension directory",
        ));
    }
    for dir in dirs {
        let Ok(root) = std::fs::canonicalize(dir) else {
            continue;
        };
        let Ok(candidate) = std::fs::canonicalize(root.join(rel)) else {
            continue;
        };
        if candidate.starts_with(&root) && candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(err::not_found(format!(
        "extension entrypoint {entry:?} not found in any extension directory"
    )))
}

pub(crate) fn limits(tx: &Tx<'_>) -> HostLimits {
    HostLimits {
        max_frame: tx.rt.config.max_extension_frame,
        deadline: Duration::from_millis(tx.rt.config.extension_deadline_ms),
        startup: Duration::from_millis(tx.rt.config.extension_startup_ms),
        preflight: Duration::from_millis(tx.rt.config.extension_preflight_ms),
        exec_cache: tx.rt.exec_cache.clone(),
        runner: tx.rt.config.extension_runner.clone(),
        native_quota: tx.rt.config.extension_quota.clone(),
        ..HostLimits::default()
    }
}

pub(crate) fn active_extensions(tx: &Tx<'_>) -> Result<Vec<ExtensionRecord>> {
    Ok(tx
        .peek_list::<ExtensionRecord>(records::EXTENSION, &records::prefix(&tx.ns))?
        .into_iter()
        .map(|(_, r)| r)
        .filter(|r| r.active)
        .collect())
}

/// Active extension declaring `kind` for the selected declaration list.
pub(crate) fn find(
    tx: &Tx<'_>,
    what: &str,
    kind: &str,
    pick: impl Fn(&ExtensionRecord) -> Vec<String>,
) -> Result<ExtensionRecord> {
    active_extensions(tx)?
        .into_iter()
        .find(|r| pick(r).iter().any(|k| k == kind))
        .ok_or_else(|| err::not_found(format!("no registered extension provides {what} {kind}")))
}

pub(crate) fn by_effect(tx: &Tx<'_>, kind: &str) -> Result<ExtensionRecord> {
    find(tx, "effect kind", kind, |r| {
        r.manifest
            .effect_kinds
            .iter()
            .map(|e| e.kind.clone())
            .collect()
    })
}

/// Everything an invocation produced besides its output.
#[derive(Debug, Default)]
pub(crate) struct Collected {
    pub evidence: Vec<(String, String, Vec<u8>)>,
    /// `fact.emit` calls in order; duplicates are kept so admission can reject them.
    pub facts: Vec<(String, FactValue)>,
    pub logs: Vec<Value>,
}

/// Host-call recording of a contract-0.2 `apply_effect` (AEVC-EXT-0013). Resource content is
/// never inline: entries reference `contents[i]` until the caller stores it as a blob.
#[derive(Debug, Default)]
pub(crate) struct Recording {
    pub entries: Vec<crate::protocol::TranscriptEntry>,
    pub contents: Vec<Vec<u8>>,
    pub entropy_bytes: usize,
}

struct Calls<'a> {
    scope: &'a [ResourceRef],
    prior: &'a [AppliedEffect],
    config: Option<&'a Value>,
    now: String,
    /// The invocation's deadline: a `process.execute` child never outlives it.
    deadline: std::time::Instant,
    collected: Collected,
    recording: Option<Recording>,
}

const MAX_EVIDENCE: usize = 16;
const MAX_PROCESS_OUTPUT: usize = 1024 * 1024;

impl HostCallHandler for Calls<'_> {
    fn handle(&mut self, call: &HostCall) -> std::result::Result<Value, CallError> {
        let r = self.serve(call);
        if let Some(rec) = &mut self.recording {
            record(rec, call, &r);
        }
        r
    }
}

/// Appends one transcript entry. A privilege denial aborts the invocation and records nothing.
fn record(rec: &mut Recording, call: &HostCall, r: &std::result::Result<Value, CallError>) {
    let (request, confidentiality) = crate::extension::replay::transcript_request(call);
    if let HostCall::EntropyRandom { len } = call {
        rec.entropy_bytes += *len as usize;
    }
    let response = match r {
        Err(CallError::Denied(_)) => return,
        Err(CallError::Failed(e)) => json!({"error": e.code}),
        Ok(v) => match call {
            HostCall::ResourceRead { .. } => {
                let bytes = serde_json::to_vec(v).unwrap_or_default();
                rec.contents.push(bytes);
                json!({"content_index": rec.contents.len() - 1})
            }
            HostCall::ClockNow {} => json!({"value": v}),
            HostCall::EntropyRandom { .. } => json!({"bytes": v}),
            HostCall::Log { .. } => json!({}),
            _ => json!({"value": v}),
        },
    };
    let confidentiality = if response.get("error").is_some() {
        "PUBLIC"
    } else {
        confidentiality
    };
    rec.entries.push(crate::protocol::TranscriptEntry {
        seq: rec.entries.len() as u32,
        call: call.name().into(),
        request,
        response,
        confidentiality: confidentiality.into(),
    });
}

impl Calls<'_> {
    fn serve(&mut self, call: &HostCall) -> std::result::Result<Value, CallError> {
        let fail = |code: &str, m: &str| Err(CallError::Failed(WireError::new(code, m)));
        match call {
            HostCall::ResourceRead { resource } => {
                let in_scope = self.scope.iter().any(|r| {
                    r.kind == resource.kind
                        && r.locator == resource.locator
                        && r.extension == resource.extension
                });
                if !in_scope {
                    return Err(CallError::Denied(format!(
                        "resource {}:{} is outside the invocation scope",
                        resource.kind, resource.locator
                    )));
                }
                let effects: Vec<&AppliedEffect> = self
                    .prior
                    .iter()
                    .filter(|e| {
                        e.target.kind == resource.kind && e.target.locator == resource.locator
                    })
                    .collect();
                serde_json::to_value(effects)
                    .map_err(|e| CallError::Failed(WireError::new("encode", e.to_string())))
            }
            HostCall::ProcessExecute {
                program,
                args,
                timeout_ms,
            } => host::run_process(
                program,
                args,
                Duration::from_millis((*timeout_ms).min(30_000)).min(
                    self.deadline
                        .saturating_duration_since(std::time::Instant::now()),
                ),
                MAX_PROCESS_OUTPUT,
            )
            .map_err(CallError::Failed),
            HostCall::EvidenceAttach {
                kind,
                media_type,
                data,
            } => {
                if self.collected.evidence.len() >= MAX_EVIDENCE {
                    return fail("limit", "too many evidence attachments");
                }
                if !names::is_namespaced(kind) {
                    return fail("invalid", "evidence kind must be a namespaced name");
                }
                self.collected
                    .evidence
                    .push((kind.clone(), media_type.clone(), data.clone()));
                Ok(Value::Bool(true))
            }
            HostCall::FactEmit { name, value } => {
                if !names::is_namespaced(name) {
                    return fail("invalid", "fact names must be namespaced");
                }
                if self.collected.facts.len() >= MAX_FACTS {
                    return fail("limit", "too many facts");
                }
                self.collected.facts.push((name.clone(), value.clone()));
                Ok(Value::Bool(true))
            }
            HostCall::ConfigResolve { key } => match self.config.and_then(|c| c.get(key)) {
                Some(v) => Ok(v.clone()),
                None => fail("not_found", "configuration key not present"),
            },
            HostCall::ClockNow {} => Ok(Value::String(self.now.clone())),
            HostCall::EntropyRandom { len } => {
                if *len > 1024 {
                    return fail("limit", "at most 1024 random bytes per call");
                }
                Ok(Value::String(b64::encode(&crate::crypto::random_bytes(
                    *len as usize,
                ))))
            }
            HostCall::Log {
                level,
                message,
                fields,
            } => {
                if self.collected.logs.len() < 256 {
                    self.collected
                        .logs
                        .push(json!({"level": level, "message": message, "fields": fields}));
                }
                Ok(Value::Bool(true))
            }
        }
    }
}

/// One finished extension invocation.
pub(crate) struct Invocation {
    pub output: Value,
    pub collected: Collected,
    pub extension: ExtensionRef,
    pub info: crate::protocol::InvocationProvenance,
    /// Contract-0.2 `apply_effect` only.
    pub recording: Option<Recording>,
}

/// Capabilities an invocation of `op` may be granted for this registration (AEVC-EXT-0005):
/// contract-0.2 and unapproved contract-0.1 `apply_effect` get only candidate-local reads.
fn grantable(rec: &ExtensionRecord, op: &Operation) -> &'static [HostCapability] {
    match op {
        Operation::ApplyEffect { .. }
            if rec.contract < crate::protocol::CONTRACT_VERSION && rec.legacy_external_apply =>
        {
            crate::extension::wire::LEGACY_APPLY_CAPABILITIES
        }
        _ => op.allowed_capabilities(),
    }
}

/// A fresh invocation identifier.
pub(crate) fn invocation_id(tx: &Tx<'_>) -> String {
    format!(
        "inv_{}",
        &crate::crypto::sha256(&tx.rt.ids.next_bytes()).hex()[..26]
    )
}

/// The runner `rec` actually runs under: T1 for a WASM artifact, otherwise the host's native
/// runner (AEVC-EXT-0015/0016).
pub(crate) fn runner_of(tx: &Tx<'_>, rec: &ExtensionRecord) -> host::Runner {
    host::effective_runner(
        &tx.rt.config.extension_runner,
        std::path::Path::new(&rec.program),
    )
}

/// Runner policy (AEVC-EXT-0015): operations the Namespace host requires confined never run
/// unconfined, and an unconfined runner needs the registration's explicit approval.
/// `runner` is read once per command ([`runner_of`]) and the same value is compared with the
/// bytes that run, so the policy always applies to what executes.
pub(crate) fn check_runner(
    tx: &Tx<'_>,
    rec: &ExtensionRecord,
    op: &Operation,
    runner: &host::Runner,
) -> Result<()> {
    if runner.confines() {
        return Ok(());
    }
    if tx
        .rt
        .config
        .confinement_required
        .iter()
        .any(|o| o == op.name())
    {
        return Err(ProtocolError::new(
            ErrorCode::SandboxUnavailable,
            format!(
                "{} requires a confining runner; this host runs extensions unconfined",
                op.name()
            ),
        ));
    }
    if !rec.approve_unconfined {
        return Err(ProtocolError::new(
            ErrorCode::SandboxUnavailable,
            format!(
                "extension {} was not approved to run unconfined on this host",
                rec.manifest.id
            ),
        ));
    }
    Ok(())
}

/// The side-effect class an invocation of `op` would have (AEVC-EXT-0014): `none` only under a
/// confining runner with no external capability granted.
pub(crate) fn predicted_class(
    rec: &ExtensionRecord,
    op: &Operation,
    runner: &host::Runner,
) -> crate::protocol::SideEffectClass {
    if !runner.confines() {
        return crate::protocol::SideEffectClass::External;
    }
    let granted: Vec<HostCapability> = grantable(rec, op)
        .iter()
        .copied()
        .filter(|c| rec.manifest.host_capabilities.contains(c) && rec.approved.contains(c))
        .collect();
    crate::protocol::SideEffectClass::of_grants(&granted)
}

/// Durably records an external-class invocation as STARTED in its own commit, before the
/// process is spawned (AEVC-EXT-0014). If the command later fails to commit, the runtime marks
/// it INDETERMINATE; a crash leaves it STARTED and startup recovery marks it INDETERMINATE.
pub(crate) fn begin_invocation(tx: &mut Tx<'_>, rec: records::InvocationRecord) -> Result<()> {
    // The preflight ran unlocked (ADR 0037 step 7d). A change of the Namespace meanwhile must
    // reach the command's fence, not be absorbed by the head refresh below: refuse before
    // journaling anything, so the command is re-run (nothing external has run yet).
    if tx.was_unlocked() && !tx.head_is_current()? {
        return Err(ProtocolError::new(
            ErrorCode::Conflict,
            "the Namespace changed while the extension artifact was verified",
        ));
    }
    let mut t = Tx::new(tx.rt, tx.ns, tx.rt.runtime_principal)?;
    t.now = tx.now;
    t.request_id = tx.request_id;
    t.actor = tx.actor;
    t.put(
        records::INVOCATION_LATEST,
        &records::invocation_latest_key(&tx.ns, rec.pack, rec.generation, &rec.verifier),
        &rec.id,
    )?;
    t.put(records::INVOCATION, &records::key(&tx.ns, &rec.id), &rec)?;
    t.emit(
        "extension.invocation_started",
        json!({"invocation": rec.id, "pack": rec.pack, "generation": rec.generation, "verifier": rec.verifier, "rerun_of": rec.rerun_of}),
        vec![rec.pack.to_string(), rec.id.clone()],
    );
    let events = t.finish_events()?;
    let batch = t.into_batch(events)?;
    tx.rt.store.commit(batch)?;
    tx.rt.notify.send_modify(|v| *v += 1);
    tx.refresh_head()?;
    tx.started_invocations.push(rec.id);
    Ok(())
}

/// Marks an invocation COMPLETED in the committing command (with its result).
pub(crate) fn complete_invocation(
    tx: &mut Tx<'_>,
    id: &str,
    result: crate::protocol::Digest,
) -> Result<()> {
    let key = records::key(&tx.ns, id);
    let mut rec: records::InvocationRecord = tx.require(records::INVOCATION, &key, "invocation")?;
    rec.state = "COMPLETED".into();
    rec.result = Some(result);
    tx.put(records::INVOCATION, &key, &rec)?;
    Ok(())
}

/// Marks STARTED invocations INDETERMINATE in their own commit: they may have had external side
/// effects but produced no committed result. They are never retried automatically.
pub(crate) fn mark_indeterminate(
    rt: &crate::runtime::Shared,
    ns: crate::protocol::NamespaceId,
    ids: &[String],
    reason: &str,
) -> Result<()> {
    let mut t = Tx::new(rt, ns, rt.runtime_principal)?;
    for id in ids {
        let key = records::key(&ns, id);
        let Some(mut rec) = t.get::<records::InvocationRecord>(records::INVOCATION, &key)? else {
            continue;
        };
        if rec.state != "STARTED" {
            continue;
        }
        rec.state = "INDETERMINATE".into();
        t.put(records::INVOCATION, &key, &rec)?;
        t.emit(
            "extension.invocation_indeterminate",
            json!({"invocation": id, "pack": rec.pack, "generation": rec.generation, "verifier": rec.verifier, "reason": reason}),
            vec![rec.pack.to_string(), id.clone()],
        );
    }
    if t.event_count() == 0 {
        return Ok(());
    }
    let events = t.finish_events()?;
    let batch = t.into_batch(events)?;
    rt.store.commit(batch)?;
    rt.notify.send_modify(|v| *v += 1);
    Ok(())
}

/// Invokes an operation on a registered extension. The artifact is re-hashed before every
/// spawn; a changed binary fails with `EXTENSION_INCOMPATIBLE`. Contract-0.2 `apply_effect`
/// host calls are recorded (AEVC-EXT-0013).
pub(crate) fn invoke(
    tx: &Tx<'_>,
    rec: &ExtensionRecord,
    op: Operation,
    config: Option<&Value>,
    scope: &[ResourceRef],
    prior: &[AppliedEffect],
) -> Result<Invocation> {
    invoke_as(
        tx,
        rec,
        op,
        config,
        scope,
        prior,
        invocation_id(tx),
        None,
        None,
        runner_of(tx, rec),
    )
}

/// Host-side preflight of a registered artifact (AEVC-EXT-0008/0021), outside the runtime lock
/// (D7). A caller that journals an `external` invocation before it starts runs this first, so
/// a refusal here (`EXTENSION_INCOMPATIBLE`, `RESOURCE_LIMIT`) is never an external invocation
/// and never becomes INDETERMINATE (AEVC-EXT-0014).
pub(crate) fn preflight(tx: &Tx<'_>, rec: &ExtensionRecord) -> Result<host::Prepared> {
    let ep = entrypoint(rec);
    let lim = limits(tx);
    tx.unlocked(crate::protocol::SideEffectClass::None, || {
        host::prepare(&ep, &lim)
    })?
    .map_err(|e| e.into_protocol(&rec.manifest.id))
}

fn entrypoint(rec: &ExtensionRecord) -> Entrypoint {
    Entrypoint {
        program: PathBuf::from(&rec.program),
        args: rec.manifest.entrypoint.args.clone(),
        pinned: Some(rec.manifest.artifact_digest),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn invoke_as(
    tx: &Tx<'_>,
    rec: &ExtensionRecord,
    op: Operation,
    config: Option<&Value>,
    scope: &[ResourceRef],
    prior: &[AppliedEffect],
    invocation_id: String,
    rerun_of: Option<String>,
    prepared: Option<host::Prepared>,
    runner: host::Runner,
) -> Result<Invocation> {
    check_runner(tx, rec, &op, &runner)?;
    let granted: Vec<HostCapability> = grantable(rec, &op)
        .iter()
        .copied()
        .filter(|c| {
            rec.manifest.host_capabilities.contains(c)
                && rec.approved.contains(c)
                && host::SUPPORTED_HOST_CAPABILITIES.contains(c)
        })
        .collect();
    let class = if runner.confines() {
        crate::protocol::SideEffectClass::of_grants(&granted)
    } else {
        // An unconfined native process can reach the outside without any host call.
        crate::protocol::SideEffectClass::External
    };
    let records = matches!(op, Operation::ApplyEffect { .. })
        && rec.contract >= crate::protocol::CONTRACT_VERSION;
    let mut calls = Calls {
        scope,
        prior,
        config,
        now: tx.now.to_string(),
        deadline: std::time::Instant::now() + limits(tx).deadline,
        collected: Collected::default(),
        recording: records.then(Recording::default),
    };
    let ep = entrypoint(rec);
    let lim = limits(tx);
    // Verifying the artifact and running the process touch no runtime state: other Namespaces
    // and queries proceed meanwhile (D7). The command revalidates before it commits. The host
    // runs only bytes that hash to the pinned digest (AEVC-EXT-0021), so that digest is the
    // executed artifact's.
    let digest = rec.manifest.artifact_digest;
    let result = tx.unlocked(class, || {
        let prepared = match prepared {
            Some(p) => p,
            None => host::prepare(&ep, &lim)?,
        };
        // The policy, the class and the caller's journaling decision were all made for
        // `runner`, read once from the path; the bytes that run must be of the same kind, or a
        // swap would skip the confinement checks or the external-invocation record.
        if prepared.runner(&lim.runner) != runner {
            return Err(host::HostError::Incompatible(
                "extension artifact changed since its runner was checked".into(),
            ));
        }
        host::invoke_prepared(
            prepared,
            &lim,
            &rec.manifest,
            op,
            granted.clone(),
            &mut calls,
        )
    })?;
    tx.rt.metrics.extension(result.is_ok());
    let result = result.map_err(|e| e.into_protocol(&rec.manifest.id))?;
    Ok(Invocation {
        output: result.output,
        collected: calls.collected,
        extension: rec.reference(),
        info: crate::protocol::InvocationProvenance {
            invocation_id,
            contract: rec.contract,
            manifest_digest: rec.manifest_digest,
            artifact_digest: digest,
            granted_capabilities: granted,
            side_effect_class: class,
            runner: runner.name().into(),
            attempt: 1,
            rerun_of,
            legacy_contract_0_1: rec.contract < crate::protocol::CONTRACT_VERSION,
        },
        recording: calls.recording,
    })
}

/// Decodes an extension output strictly into the expected type.
pub(crate) fn decode<T: serde::de::DeserializeOwned + serde::Serialize>(
    rec: &ExtensionRecord,
    v: Value,
) -> Result<T> {
    crate::canonical::from_value(v).map_err(|e| {
        ProtocolError::new(
            ErrorCode::ExtensionFailed,
            format!(
                "extension {} returned malformed output: {e}",
                rec.manifest.id
            ),
        )
        .with_extension_error(crate::protocol::ExtensionErrorInfo {
            extension_id: rec.manifest.id.clone(),
            code: "malformed_output".into(),
            message: e.to_string(),
        })
    })
}

/// The fact namespace of a registration: its ID under contract 0.1, the declared
/// `fact_namespace` (or the ID) under contract 0.2 (AEVC-POL-0008/0009).
pub(crate) fn fact_namespace(rec: &ExtensionRecord) -> String {
    match &rec.manifest.fact_namespace {
        Some(ns) if rec.contract >= crate::protocol::CONTRACT_VERSION => ns.clone(),
        _ => rec.manifest.id.clone(),
    }
}

/// `(fact namespace, extension ID)` of every extension registered in the Namespace (active or
/// not): the fact-ownership registry of AEVC-POL-0008.
pub(crate) fn fact_registry(tx: &Tx<'_>) -> Result<Vec<(String, String)>> {
    Ok(tx
        .peek_list::<ExtensionRecord>(records::EXTENSION, &records::prefix(&tx.ns))?
        .into_iter()
        .map(|(_, r)| (fact_namespace(&r), r.manifest.id))
        .collect())
}

/// The registered extension owning `fact`: the longest segment-boundary namespace match.
pub(crate) fn fact_owner<'r>(registry: &'r [(String, String)], fact: &str) -> Option<&'r str> {
    let ns = names::fact_owner(registry.iter().map(|(n, _)| n.as_str()), fact)?;
    registry
        .iter()
        .find(|(n, _)| n == ns)
        .map(|(_, id)| id.as_str())
}

/// An extension output that decodes but violates the operation's contract.
pub(crate) fn output_invalid(producer: &str, why: String) -> ProtocolError {
    ProtocolError::new(
        ErrorCode::ExtensionFailed,
        format!("extension {producer} returned invalid output: {why}"),
    )
    .with_extension_error(crate::protocol::ExtensionErrorInfo {
        extension_id: producer.to_owned(),
        code: "malformed_output".into(),
        message: why,
    })
}

pub(crate) fn fact_refused(producer: &str, why: String) -> ProtocolError {
    ProtocolError::new(
        ErrorCode::ExtensionFailed,
        format!("extension {producer} produced an inadmissible fact: {why}"),
    )
    .with_extension_error(crate::protocol::ExtensionErrorInfo {
        extension_id: producer.to_owned(),
        code: "fact_refused".into(),
        message: why,
    })
}

/// Admits the facts of one verify/evaluate invocation (AEVC-POL-0007, AEVC-POL-0008). The whole
/// invocation fails with `EXTENSION_FAILED`, recording nothing, if any fact is malformed, sits
/// under a runtime-reserved prefix, lies outside the producer's segment-aware namespace or inside
/// a more specific registered extension's namespace, appears twice, or the output is oversized.
/// Nothing is ever resolved last-write-wins.
pub(crate) fn admit_facts(
    producer: &str,
    registry: &[(String, String)],
    output: Facts,
    emitted: Vec<(String, FactValue)>,
) -> Result<Facts> {
    let mut facts = Facts::new();
    for (k, v) in output.into_iter().chain(emitted) {
        if facts.len() >= MAX_FACTS {
            return Err(fact_refused(producer, "too many facts".into()));
        }
        if names::validate_namespaced(&k).is_err() {
            return Err(fact_refused(
                producer,
                format!("{k:?} is not a namespaced name"),
            ));
        }
        if names::is_reserved_fact(&k) {
            return Err(fact_refused(
                producer,
                format!("{k} is under a runtime-reserved prefix"),
            ));
        }
        let owner = fact_owner(registry, &k);
        if owner != Some(producer) {
            return Err(fact_refused(
                producer,
                match owner {
                    Some(o) => format!("{k} belongs to extension {o}"),
                    None => format!("{k} is outside the extension's namespace {producer}"),
                },
            ));
        }
        if fact_set_too_large(&v) {
            return Err(fact_refused(producer, format!("fact set {k} is too large")));
        }
        if facts.insert(k.clone(), v).is_some() {
            return Err(fact_refused(producer, format!("{k} is produced twice")));
        }
    }
    Ok(facts)
}
