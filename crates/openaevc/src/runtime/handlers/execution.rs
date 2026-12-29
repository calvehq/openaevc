//! Execution commands (spec/execution.md): admission, leases, effect proposals, observations,
//! completion, cancellation and loss.

use std::collections::BTreeSet;

use crate::core::lifecycle::check_execution_transition;
use crate::core::IdGeneratorExt;
use crate::execution::{self as exec, AdmissionFacts, ProviderSupport, RetryFacts};
use crate::extension::wire::{ApplyOutput, Operation, ValidateOutput};
use crate::protocol::{
    err, ActiveEdge, ActiveEdgeKind, AppliedEffect, Blob, ChangePack, CommandResult, Digest,
    EffectId, EffectProposal, ErrorCode, Execution, ExecutionId, ExecutionRequest, ExecutionState,
    LeaseId, NamespaceId, NodeRef, ObjectKind, Observation, PackId, PrincipalId, ProtocolError,
    Provenance, ProviderDescriptor, ResourceRef, WorkUnitState,
};
use serde_json::{json, Value};

use super::packs;
use crate::runtime::records::{self, ExtensionRecord};
use crate::runtime::tx::Tx;
use crate::runtime::view::NsView;
use crate::runtime::{authz, authz_pack, ext, Ctx, Result, Shared};

const MAX_INLINE_OBSERVATION: usize = 64 * 1024;
const MAX_BLOB: usize = 8 * 1024 * 1024;

fn exe_key(tx: &Tx<'_>, id: ExecutionId) -> String {
    records::key(&tx.ns, id)
}

fn provider(tx: &Tx<'_>, id: &str) -> Result<Option<ProviderDescriptor>> {
    tx.peek(records::PROVIDER, &records::key(&tx.ns, id))
}

fn active_list(tx: &mut Tx<'_>) -> Result<Vec<ExecutionId>> {
    Ok(tx
        .get(records::ACTIVE_EXECUTIONS, &tx.ns.to_string())?
        .unwrap_or_default())
}

fn set_active(
    tx: &mut Tx<'_>,
    id: ExecutionId,
    active: bool,
    work_unit: crate::protocol::WorkUnitId,
) -> Result<()> {
    let mut list = active_list(tx)?;
    list.retain(|x| *x != id);
    let wkey = records::key(&tx.ns, work_unit);
    if active {
        list.push(id);
        tx.put(records::WU_EXECUTION, &wkey, &Some(id))?;
    } else {
        tx.put(records::WU_EXECUTION, &wkey, &None::<ExecutionId>)?;
    }
    tx.put(records::ACTIVE_EXECUTIONS, &tx.ns.to_string(), &list)
}

fn add_edges(tx: &mut Tx<'_>, new: Vec<ActiveEdge>) -> Result<()> {
    let key = tx.ns.to_string();
    let mut all: Vec<ActiveEdge> = tx.get(records::EDGES, &key)?.unwrap_or_default();
    all.extend(new);
    tx.put(records::EDGES, &key, &all)
}

fn transition(
    tx: &mut Tx<'_>,
    e: &mut Execution,
    to: ExecutionState,
    kind: &str,
    body: Value,
) -> Result<()> {
    check_execution_transition(e.state, to)?;
    e.state = to;
    e.updated_at = tx.now;
    if to.is_terminal() {
        e.finished_at = Some(tx.now);
    }
    tx.emit(
        kind,
        body,
        vec![
            e.id.to_string(),
            e.pack.to_string(),
            e.work_unit.to_string(),
        ],
    );
    Ok(())
}

/// Grants authorizing `principal` for `action` over `scope` (admission) — authority is
/// evaluated for the execution actor, not merely the caller.
fn authorize_scope(
    tx: &Tx<'_>,
    ctx: &Ctx,
    principal: PrincipalId,
    action: &str,
    scope: &crate::protocol::ResourceSelector,
    pack: PackId,
) -> Result<Vec<Digest>> {
    let view = NsView {
        tx,
        roots: ctx.roots.clone(),
    };
    Ok(crate::authority::authorize_scope_for_pack(
        &view,
        tx.now,
        principal,
        action,
        scope,
        Some(pack),
    )?
    .grants)
}

fn authorize_resource(
    tx: &Tx<'_>,
    ctx: &Ctx,
    principal: PrincipalId,
    action: &str,
    r: &ResourceRef,
    pack: PackId,
) -> Result<Vec<Digest>> {
    let view = NsView {
        tx,
        roots: ctx.roots.clone(),
    };
    let req = crate::authority::Request {
        principal,
        action,
        resource: Some(r),
        pack: Some(pack),
    };
    Ok(crate::authority::authorize(&view, tx.now, &req)?.grants)
}

pub(crate) fn start(tx: &mut Tx<'_>, ctx: &Ctx, req: ExecutionRequest) -> Result<CommandResult> {
    let admission = authz_pack(tx, ctx, "execution.start", req.pack)?;
    for k in req.allowed_effects.iter() {
        exec::check_kind(k)?;
    }
    crate::core::names::validate_keys(&req.budget)?;
    if req.idempotency_key.is_empty() || req.idempotency_key.len() > 128 {
        return Err(err::invalid("idempotency_key must be 1..=128 bytes"));
    }
    let idem_key = records::key(&tx.ns, &req.idempotency_key);
    if let Some(existing) = tx.get::<ExecutionId>(records::EXECUTION_IDEMPOTENCY, &idem_key)? {
        let e: Execution = tx.require(records::EXECUTION, &exe_key(tx, existing), "execution")?;
        // AEVC-EXE-0003 (v0.2): the same key with the same admission fingerprint returns the
        // existing execution whatever its current state; anything else is a conflict.
        let same = e.actor == ctx.principal
            && e.pack == req.pack
            && e.generation == req.expected_generation
            && e.work_unit == req.work_unit
            && e.provider == req.provider
            && e.harness == req.harness
            && e.worker == req.worker
            && e.allowed_resources == req.allowed_resources
            && e.allowed_effects == req.allowed_effects
            && e.context == req.context
            && e.timeout_ms == req.timeout_ms
            && e.budget == req.budget
            && e.max_attempts == req.max_attempts
            && e.retry_of == req.retry_of;
        if same {
            tx.emit(
                "execution.admission_replayed",
                json!({"execution": e.id}),
                vec![e.id.to_string()],
            );
            return Ok(CommandResult {
                id: Some(e.id.to_string()),
                state: Some(e.state.as_str().into()),
                lease: e.lease,
                generation: Some(e.generation),
                ..Default::default()
            });
        }
        return Err(ProtocolError::new(
            ErrorCode::Conflict,
            "idempotency key already used for another execution",
        )
        .with_object(existing));
    }
    // DEV-18 (i): the actor's authority over the requested scope (AEVC-EXE-0002) is decided
    // before any pack-state-sensitive error. A provider or effect kind that is not registered
    // has no required actions to check; the ordered admission checks below report it.
    let mut grants: BTreeSet<Digest> = admission.grants.into_iter().collect();
    if let Some(p) = provider(tx, &req.provider)? {
        for a in &p.required_actions {
            grants.extend(authz_pack(tx, ctx, a, req.pack)?.grants);
        }
    }
    for kind in &req.allowed_effects {
        let rec = match ext::by_effect(tx, kind) {
            Ok(rec) => rec,
            Err(e) if e.code == ErrorCode::NotFound => continue,
            Err(e) => return Err(e),
        };
        let decl = rec
            .manifest
            .effect_kinds
            .iter()
            .find(|e| &e.kind == kind)
            .ok_or_else(|| err::internal("effect declaration"))?;
        for sel in &req.allowed_resources {
            for action in &decl.required_actions {
                grants.extend(authorize_scope(
                    tx,
                    ctx,
                    ctx.principal,
                    action,
                    sel,
                    req.pack,
                )?);
            }
        }
    }
    let pack: ChangePack = packs::load(tx, req.pack)?;
    let unit = pack.work_units.iter().find(|w| w.id == req.work_unit);
    let waiting: Vec<String> = super::work_status(tx, Some(req.pack), false)?
        .into_iter()
        .filter(|w| w["work_unit"] == req.work_unit.to_string())
        .flat_map(|w| w["waiting_on"].as_array().cloned().unwrap_or_default())
        .filter_map(|n| n["node"].as_str().map(str::to_owned))
        .filter(|n| *n != req.pack.to_string())
        .collect();
    let prov = provider(tx, &req.provider)?;
    let support = prov.as_ref().map(|p| ProviderSupport {
        harness_supported: p.harnesses.contains(&req.harness),
        worker_kind_supported: req
            .worker
            .as_ref()
            .is_none_or(|w| p.worker_kinds.contains(&w.kind)),
    });
    let mut extensions: Vec<ExtensionRecord> = Vec::new();
    let (mut unregistered, mut unbound) = (Vec::new(), Vec::new());
    for k in &req.allowed_effects {
        match ext::by_effect(tx, k) {
            Ok(rec) => {
                if !pack.extension_bindings.is_empty()
                    && !pack.extension_bindings.contains(&rec.manifest.id)
                {
                    unbound.push(k.clone());
                }
                if !extensions.iter().any(|x| x.manifest.id == rec.manifest.id) {
                    extensions.push(rec);
                }
            }
            Err(e) if e.code == ErrorCode::NotFound => unregistered.push(k.clone()),
            // A registry lookup failure is not "unregistered" (AEVC-CAP-0008).
            Err(e) => return Err(e),
        }
    }
    let active = tx
        .peek::<Option<ExecutionId>>(records::WU_EXECUTION, &records::key(&tx.ns, req.work_unit))?
        .flatten();
    let (retry, attempt) = match req.retry_of {
        None => (None, 1),
        Some(prev_id) => {
            let prev: Execution = tx.require(
                records::EXECUTION,
                &exe_key(tx, prev_id),
                "retried execution",
            )?;
            (
                Some(RetryFacts {
                    previous_state: prev.state,
                    same_work_unit: prev.work_unit == req.work_unit && prev.pack == req.pack,
                    attempts_used: prev.attempt,
                    max_attempts: prev.max_attempts,
                }),
                prev.attempt + 1,
            )
        }
    };
    exec::check_admission(&AdmissionFacts {
        pack_state: pack.state,
        pack_generation: pack.generation,
        expected_generation: req.expected_generation,
        work_unit: unit.map(|u| u.state),
        waiting_on: waiting,
        provider: support,
        unregistered_effects: unregistered,
        unbound_effects: unbound,
        active_execution: active.map(|a| a.to_string()),
        retry,
        has_scope: req.allowed_effects.is_empty() || !req.allowed_resources.is_empty(),
    })?;
    let provider = prov.ok_or_else(|| err::not_found("provider"))?;
    for d in &req.context {
        tx.load_object(d)?.ok_or_else(|| {
            err::not_found(format!("context object {d} not found")).with_object(d)
        })?;
    }
    if req.max_attempts == 0 || req.timeout_ms == 0 {
        return Err(err::invalid("max_attempts and timeout_ms must be positive"));
    }
    let id: ExecutionId = tx.rt.ids.next();
    let lease = exec::new_lease(
        tx.rt.ids.next(),
        id,
        pack.generation,
        &provider.id,
        tx.now,
        tx.rt.config.lease_ms,
        tx.rt.config.heartbeat_interval_ms,
    );
    let mut e = Execution {
        id,
        namespace: tx.ns,
        pack: req.pack,
        generation: pack.generation,
        work_unit: req.work_unit,
        actor: ctx.principal,
        provider: provider.id.clone(),
        harness: req.harness,
        worker: req.worker,
        state: ExecutionState::Pending,
        allowed_resources: req.allowed_resources,
        allowed_effects: req.allowed_effects,
        grants: grants.into_iter().collect(),
        extensions: extensions.iter().map(ExtensionRecord::reference).collect(),
        context: req.context.clone(),
        timeout_ms: req.timeout_ms,
        budget: req.budget,
        max_attempts: req.max_attempts,
        attempt,
        idempotency_key: req.idempotency_key,
        retry_of: req.retry_of,
        lease: Some(lease.clone()),
        request_id: ctx.request_id,
        created_at: tx.now,
        updated_at: tx.now,
        finished_at: None,
        failure: None,
        effects: vec![],
        observations: vec![],
    };
    let admitted = json!({"execution": id, "attempt": attempt, "retry_of": e.retry_of, "generation": e.generation, "work_unit": e.work_unit});
    transition(
        tx,
        &mut e,
        ExecutionState::Admitted,
        "execution.admitted",
        admitted,
    )?;
    transition(
        tx,
        &mut e,
        ExecutionState::Starting,
        "execution.starting",
        json!({"execution": id, "lease": lease.id, "expires_at": lease.expires_at}),
    )?;
    let mut edges = vec![ActiveEdge {
        from: id.into(),
        to: e.work_unit.into(),
        kind: ActiveEdgeKind::Consumes,
        annotations: Default::default(),
    }];
    if let Some(prev) = e.retry_of {
        edges.push(ActiveEdge {
            from: id.into(),
            to: prev.into(),
            kind: ActiveEdgeKind::DerivedFrom,
            annotations: Default::default(),
        });
    }
    edges.extend(req.context.iter().map(|d| ActiveEdge {
        from: id.into(),
        to: NodeRef::Digest(*d),
        kind: ActiveEdgeKind::Consumes,
        annotations: Default::default(),
    }));
    add_edges(tx, edges)?;
    tx.put(records::EXECUTION, &exe_key(tx, id), &e)?;
    tx.put(records::EXECUTION_IDEMPOTENCY, &idem_key, &id)?;
    set_active(tx, id, true, e.work_unit)?;
    Ok(CommandResult {
        id: Some(id.to_string()),
        state: Some(e.state.as_str().into()),
        generation: Some(e.generation),
        lease: Some(lease),
        ..Default::default()
    })
}

/// Loads an execution and authorizes `action` on its pack (AEVC-CAP-0009). An unknown
/// execution is reported only to principals who hold the action at all.
fn load_authorized(tx: &mut Tx<'_>, ctx: &Ctx, id: ExecutionId, action: &str) -> Result<Execution> {
    match tx.get::<Execution>(records::EXECUTION, &exe_key(tx, id))? {
        Some(e) => {
            authz_pack(tx, ctx, action, e.pack)?;
            Ok(e)
        }
        None => {
            authz(tx, ctx, action, None)?;
            Err(err::not_found("execution not found"))
        }
    }
}

/// Loads an execution for a worker-side command and checks caller, state and lease.
fn load_for_worker(
    tx: &mut Tx<'_>,
    ctx: &Ctx,
    id: ExecutionId,
    lease: LeaseId,
    action: &str,
) -> Result<Execution> {
    // DEV-18 (g): ownership is established before any execution state is disclosed. A caller
    // that is neither the actor nor the provider learns only its authorization outcome; the
    // owner of a LOST execution learns EXECUTION_LOST even if its authority has since failed;
    // on a live execution the owner's grant failures apply.
    let Some(e) = tx.get::<Execution>(records::EXECUTION, &exe_key(tx, id))? else {
        authz(tx, ctx, action, None)?;
        return Err(err::not_found("execution not found"));
    };
    let provider_principal = provider(tx, &e.provider)?.map(|p| p.principal);
    if ctx.principal != e.actor && Some(ctx.principal) != provider_principal {
        authz_pack(tx, ctx, action, e.pack)?;
        return Err(
            err::forbidden("only the execution's actor or provider may drive it").with_object(id),
        );
    }
    if e.state == ExecutionState::Lost {
        return Err(ProtocolError::new(
            ErrorCode::ExecutionLost,
            format!("execution {id} was lost; start a new attempt"),
        )
        .with_object(id));
    }
    authz_pack(tx, ctx, action, e.pack)?;
    refuse_quarantined(tx, e.pack)?;
    if e.state.is_terminal() {
        return Err(ProtocolError::new(
            ErrorCode::InvalidTransition,
            format!("execution {id} is {}", e.state.as_str()),
        )
        .with_object(id));
    }
    if e.lease.as_ref().map(|l| l.id) != Some(lease) {
        return Err(
            err::forbidden("lease does not match the execution's current lease").with_object(id),
        );
    }
    Ok(e)
}

/// DEV-18 (e): no worker command or cancellation while the execution's pack is quarantined.
fn refuse_quarantined(tx: &mut Tx<'_>, pack: PackId) -> Result<()> {
    let p = packs::load(tx, pack)?;
    if p.state == crate::protocol::PackState::Quarantined {
        return Err(packs::state_error(&p, "drive an execution of"));
    }
    Ok(())
}

fn require_live_lease(tx: &Tx<'_>, e: &Execution) -> Result<()> {
    match &e.lease {
        Some(l) if !exec::lease_expired(l, tx.now, 0) => Ok(()),
        _ => Err(
            err::conflict("execution lease expired; resume it with HeartbeatExecution")
                .with_object(e.id),
        ),
    }
}

/// The execution's pack, provided it is still OPEN at the admitted generation: after the pack
/// moves on (new generation, seal, abandon, quarantine) the execution can no longer contribute.
fn admitted_pack(tx: &mut Tx<'_>, e: &Execution) -> Result<ChangePack> {
    let pack = packs::load(tx, e.pack)?;
    if pack.state != crate::protocol::PackState::Open {
        return Err(packs::state_error(&pack, "mutate"));
    }
    if pack.generation != e.generation {
        return Err(ProtocolError::new(
            ErrorCode::StaleGeneration,
            "pack changed since the execution was admitted",
        )
        .with_generations(e.generation, pack.generation));
    }
    Ok(pack)
}

fn ensure_running(tx: &mut Tx<'_>, e: &mut Execution) -> Result<()> {
    if e.state == ExecutionState::Starting {
        let id = e.id;
        transition(
            tx,
            e,
            ExecutionState::Running,
            "execution.running",
            json!({"execution": id}),
        )?;
    }
    Ok(())
}

fn save(tx: &mut Tx<'_>, e: &Execution) -> Result<()> {
    tx.put(records::EXECUTION, &exe_key(tx, e.id), e)
}

pub(crate) fn heartbeat(
    tx: &mut Tx<'_>,
    ctx: &Ctx,
    id: ExecutionId,
    lease: LeaseId,
    generation: u64,
) -> Result<CommandResult> {
    let mut e = load_for_worker(tx, ctx, id, lease, "execution.start")?;
    if generation != e.generation {
        return Err(ProtocolError::new(
            ErrorCode::StaleGeneration,
            "lease generation does not match",
        )
        .with_generations(generation, e.generation));
    }
    let l = e.lease.as_ref().ok_or_else(|| err::internal("lease"))?;
    // Only a resumable provider may renew an expired lease, and only within one extra lease
    // period; past that the execution is LOST even if the sweep has not recorded it yet.
    let resumable = provider(tx, &e.provider)?.is_some_and(|p| p.resumable);
    let grace = if resumable { tx.rt.config.lease_ms } else { 0 };
    if exec::lease_expired(l, tx.now, grace) {
        return Err(ProtocolError::new(
            ErrorCode::ExecutionLost,
            format!("execution {id} lease expired; start a new attempt"),
        )
        .with_object(id));
    }
    let renewed = exec::renew(l, tx.now, tx.rt.config.lease_ms);
    let resumed = exec::lease_expired(l, tx.now, 0);
    e.lease = Some(renewed.clone());
    ensure_running(tx, &mut e)?;
    tx.emit(
        "execution.heartbeat",
        json!({"execution": id, "expires_at": renewed.expires_at, "resumed": resumed}),
        vec![id.to_string()],
    );
    save(tx, &e)?;
    Ok(CommandResult {
        id: Some(id.to_string()),
        state: Some(e.state.as_str().into()),
        lease: Some(renewed),
        ..Default::default()
    })
}

/// Committed outcome of an effect idempotency key (AEVC-EXE-0010).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct EffectKeyRecord {
    proposal_digest: Digest,
    /// `APPLIED` or `REJECTED`.
    outcome: String,
    effect: EffectId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generation: Option<u64>,
}

/// Looks up an effect idempotency key after authenticating the caller as the execution's actor
/// or provider, and before any lease, liveness or state check: a retry after a restart, a lost
/// lease or a terminal transition still returns the committed outcome (AEVC-EXE-0010).
fn replay_effect_key(
    tx: &mut Tx<'_>,
    ctx: &Ctx,
    id: ExecutionId,
    effect: &EffectProposal,
    key: &str,
) -> Result<(String, Digest, Option<CommandResult>)> {
    if key.is_empty() || key.len() > 128 {
        return Err(err::invalid("effect idempotency_key must be 1..=128 bytes"));
    }
    let e = load_authorized(tx, ctx, id, "execution.start")?;
    let provider_principal = provider(tx, &e.provider)?.map(|p| p.principal);
    if ctx.principal != e.actor && Some(ctx.principal) != provider_principal {
        return Err(
            err::forbidden("only the execution's actor or provider may drive it").with_object(id),
        );
    }
    let record_key = records::key(&tx.ns, format!("{id}/{key}"));
    let digest = crate::crypto::digest_of(effect)?;
    let Some(rec) = tx.get::<EffectKeyRecord>(records::EFFECT_IDEMPOTENCY, &record_key)? else {
        return Ok((record_key, digest, None));
    };
    if rec.proposal_digest != digest {
        return Err(ProtocolError::new(
            ErrorCode::Conflict,
            "effect idempotency key already used for a different proposal",
        )
        .with_object(id));
    }
    tx.emit(
        "effect.submission_replayed",
        json!({"execution": id, "effect": rec.effect, "outcome": rec.outcome}),
        vec![id.to_string(), rec.effect.to_string()],
    );
    Ok((
        record_key,
        digest,
        Some(CommandResult {
            id: Some(rec.effect.to_string()),
            state: Some(rec.outcome),
            generation: rec.generation,
            ..Default::default()
        }),
    ))
}

pub(crate) fn submit_effect(
    tx: &mut Tx<'_>,
    ctx: &Ctx,
    id: ExecutionId,
    lease: LeaseId,
    effect: EffectProposal,
    idempotency_key: Option<String>,
) -> Result<CommandResult> {
    let keyed = match idempotency_key {
        Some(k) => match replay_effect_key(tx, ctx, id, &effect, &k)? {
            (_, _, Some(replayed)) => return Ok(replayed),
            (record_key, digest, None) => Some((record_key, digest)),
        },
        None => None,
    };
    let remember =
        |tx: &mut Tx<'_>, outcome: &str, effect: EffectId, generation: Option<u64>| match &keyed {
            Some((record_key, digest)) => tx.put(
                records::EFFECT_IDEMPOTENCY,
                record_key,
                &EffectKeyRecord {
                    proposal_digest: *digest,
                    outcome: outcome.into(),
                    effect,
                    generation,
                },
            ),
            None => Ok(()),
        };
    let mut e = load_for_worker(tx, ctx, id, lease, "execution.start")?;
    require_live_lease(tx, &e)?;
    exec::check_kind(&effect.kind)?;
    // AEVC-EXT-0012: only the runtime constructs refs to its own resources.
    if crate::core::names::is_reserved(&effect.target.kind)
        || crate::core::names::is_reserved(&effect.target.extension)
        || crate::core::names::is_reserved(&effect.kind)
    {
        return Err(err::invalid(
            "effects cannot target runtime-reserved aevc. resources",
        ));
    }
    if !e.allowed_effects.contains(&effect.kind) {
        return Err(err::forbidden(format!(
            "effect kind {} is outside the execution's allowed effects",
            effect.kind
        ))
        .with_missing_action(effect.kind.clone()));
    }
    if !exec::in_scope(&e.allowed_resources, &effect.target) {
        return Err(err::forbidden(format!(
            "resource {}:{} is outside the execution's allowed resources",
            effect.target.kind, effect.target.locator
        )));
    }
    let rec = ext::by_effect(tx, &effect.kind)?;
    let decl = rec
        .manifest
        .effect_kinds
        .iter()
        .find(|d| d.kind == effect.kind)
        .ok_or_else(|| err::internal("effect declaration"))?
        .clone();
    if effect.target.kind != decl.resource_kind || effect.target.extension != rec.manifest.id {
        return Err(err::invalid(format!(
            "{} effects target {} resources of {}",
            effect.kind, decl.resource_kind, rec.manifest.id
        )));
    }
    let mut grants: BTreeSet<Digest> = e.grants.iter().copied().collect();
    for action in &decl.required_actions {
        grants.extend(authorize_resource(
            tx,
            ctx,
            e.actor,
            action,
            &effect.target,
            e.pack,
        )?);
    }
    let mut pack = admitted_pack(tx, &e)?;
    ensure_running(tx, &mut e)?;
    let prior = exec::prior_effects(&pack.candidate_effects, &effect.target);
    let scope = [effect.target.clone()];
    let out = ext::invoke(
        tx,
        &rec,
        Operation::ValidateEffect {
            effect: effect.clone(),
            prior: prior.clone(),
        },
        None,
        &scope,
        &prior,
    )?
    .output;
    let verdict: ValidateOutput = ext::decode(&rec, out)?;
    let effect_id: EffectId = tx.rt.ids.next();
    if !verdict.valid {
        tx.emit(
            "effect.rejected",
            json!({"execution": id, "effect": effect_id, "kind": effect.kind, "target": effect.target, "reason": verdict.reason}),
            vec![id.to_string(), effect_id.to_string()],
        );
        save(tx, &e)?;
        remember(tx, "REJECTED", effect_id, None)?;
        return Ok(CommandResult {
            id: Some(effect_id.to_string()),
            state: Some("REJECTED".into()),
            ..Default::default()
        });
    }
    let proposal_digest = crate::crypto::digest_of(&effect)?;
    let inv = ext::invoke(
        tx,
        &rec,
        Operation::ApplyEffect {
            effect: effect.clone(),
            prior: prior.clone(),
        },
        None,
        &scope,
        &prior,
    )?;
    let applied: ApplyOutput = ext::decode(&rec, inv.output)?;
    let extension = inv.extension;
    let transcript = match inv.recording {
        Some(recording) => Some(store_transcript(
            tx,
            &rec,
            &inv.info,
            id,
            proposal_digest,
            recording,
        )?),
        None => None,
    };
    let provenance = Provenance {
        actor: e.actor,
        caller: ctx.caller,
        provider: e.provider.clone(),
        worker: e.worker.as_ref().map(|w| w.id.clone()),
        harness: e.harness.clone(),
        extension: Some(extension),
        grants: grants.into_iter().collect(),
        request_id: ctx.request_id,
        pack: e.pack,
        generation: e.generation,
        execution: id,
        runtime_instance: tx.rt.instance,
        inputs: e.context.clone(),
        host_call_transcript: transcript,
        legacy_external_apply: rec.contract < crate::protocol::CONTRACT_VERSION
            && rec.legacy_external_apply,
    };
    if !exec::provenance_complete(&provenance) {
        return Err(err::invalid("effect lacks minimum provenance"));
    }
    let record = AppliedEffect {
        id: effect_id,
        work_unit: e.work_unit,
        kind: effect.kind.clone(),
        target: effect.target.clone(),
        payload: effect.payload,
        preconditions: effect.preconditions,
        outputs: effect.outputs,
        outcome: applied.outcome.clone(),
        provenance,
    };
    pack.candidate_effects.push(record);
    packs::save(tx, &mut pack, false)?;
    e.effects.push(effect_id);
    save(tx, &e)?;
    remember(tx, "APPLIED", effect_id, Some(e.generation))?;
    tx.emit(
        "effect.applied",
        json!({"execution": id, "effect": effect_id, "kind": effect.kind, "target": effect.target, "outcome": applied.outcome, "generation": e.generation}),
        vec![id.to_string(), effect_id.to_string(), e.pack.to_string()],
    );
    Ok(CommandResult {
        id: Some(effect_id.to_string()),
        state: Some("APPLIED".into()),
        generation: Some(e.generation),
        ..Default::default()
    })
}

/// Stores a contract-0.2 `apply_effect` transcript (AEVC-EXT-0013): each resource read's
/// content becomes a blob, the transcript references it by digest, both are staged in this
/// command's batch (CAS bytes are written and verified before the SQL commit that indexes them),
/// and both are bound to the resources they reveal so that reads need resource read authority.
fn store_transcript(
    tx: &mut Tx<'_>,
    rec: &ExtensionRecord,
    info: &crate::protocol::InvocationProvenance,
    execution: ExecutionId,
    proposal_digest: Digest,
    recording: ext::Recording,
) -> Result<Digest> {
    use crate::protocol::{
        HostCallTranscript, MAX_TRANSCRIPT_BYTES, MAX_TRANSCRIPT_ENTRIES, MAX_TRANSCRIPT_ENTROPY,
    };
    let limit = |m: &str| {
        ProtocolError::new(
            ErrorCode::ResourceLimit,
            format!("host_call_transcript: {m}"),
        )
    };
    if recording.entries.len() > MAX_TRANSCRIPT_ENTRIES {
        return Err(limit("too many host calls"));
    }
    if recording.entropy_bytes > MAX_TRANSCRIPT_ENTROPY {
        return Err(limit("too much entropy"));
    }
    let mut contents = Vec::with_capacity(recording.contents.len());
    for data in recording.contents {
        let blob = tx.object(
            ObjectKind::Blob,
            None,
            &Blob {
                media_type: "application/json".into(),
                data,
            },
            false,
        )?;
        contents.push(blob.digest());
    }
    let mut entries = recording.entries;
    let mut bindings: Vec<(ResourceRef, Digest)> = Vec::new();
    for e in &mut entries {
        let Some(i) = e.response.get("content_index").and_then(Value::as_u64) else {
            continue;
        };
        let d = *contents
            .get(i as usize)
            .ok_or_else(|| err::integrity("transcript references missing content"))?;
        e.response = json!({"content": d});
        let r: ResourceRef = serde_json::from_value(e.request["resource_ref"].clone())
            .map_err(|_| err::internal("transcript resource"))?;
        bindings.push((r, d));
    }
    let transcript = HostCallTranscript {
        effect_proposal_digest: proposal_digest,
        execution,
        invocation_id: info.invocation_id.clone(),
        extension_manifest_digest: rec.manifest_digest,
        artifact_digest: info.artifact_digest,
        contract_version: info.contract,
        entry_count: entries.len() as u32,
        entries,
    };
    if crate::canonical::to_canonical(&transcript)?.len() > MAX_TRANSCRIPT_BYTES {
        return Err(limit("transcript too large"));
    }
    let obj = tx.object(
        ObjectKind::HostCallTranscript,
        Some(info.invocation_id.clone()),
        &transcript,
        false,
    )?;
    let resources: Vec<ResourceRef> = bindings.iter().map(|(r, _)| r.clone()).collect();
    for (r, d) in &bindings {
        protect(tx, *d, std::slice::from_ref(r))?;
    }
    protect(tx, obj.digest(), &resources)?;
    Ok(obj.digest())
}

/// Binds an object's readability to read authority over `resources` (union with earlier
/// bindings: deduplicated bytes keep the strictest policy).
pub(crate) fn protect(tx: &mut Tx<'_>, digest: Digest, resources: &[ResourceRef]) -> Result<()> {
    let key = records::key(&tx.ns, digest);
    let mut set: BTreeSet<ResourceRef> = tx
        .get::<Vec<ResourceRef>>(records::PROTECTED_OBJECT, &key)?
        .unwrap_or_default()
        .into_iter()
        .collect();
    set.extend(resources.iter().cloned());
    tx.put(
        records::PROTECTED_OBJECT,
        &key,
        &set.into_iter().collect::<Vec<_>>(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn append_observation(
    tx: &mut Tx<'_>,
    ctx: &Ctx,
    id: ExecutionId,
    lease: LeaseId,
    kind: String,
    payload: Option<Value>,
    blob: Option<Blob>,
    related_resources: Vec<ResourceRef>,
    related_effects: Vec<EffectId>,
    blob_ref: Option<Digest>,
) -> Result<CommandResult> {
    let mut e = load_for_worker(tx, ctx, id, lease, "execution.start")?;
    authz_pack(tx, ctx, "observation.append", e.pack)?;
    require_live_lease(tx, &e)?;
    exec::check_kind(&kind)?;
    if payload.is_none() && blob.is_none() && blob_ref.is_none() {
        return Err(err::invalid(
            "an observation needs a payload, a blob or a blob_ref",
        ));
    }
    if let Some(p) = &payload {
        if crate::canonical::to_canonical(p)?.len() > MAX_INLINE_OBSERVATION {
            return Err(err::invalid(
                "inline observation payload too large; use a blob",
            ));
        }
    }
    if blob.as_ref().is_some_and(|b| b.data.len() > MAX_BLOB) {
        return Err(err::invalid("observation blob too large"));
    }
    if let Some(bad) = related_effects.iter().find(|x| !e.effects.contains(x)) {
        return Err(err::invalid(format!(
            "effect {bad} was not produced by this execution"
        )));
    }
    ensure_running(tx, &mut e)?;
    let blob_digest = match (blob, blob_ref) {
        (Some(_), Some(_)) => {
            return Err(err::invalid(
                "an observation has an inline blob or a blob_ref, not both",
            ))
        }
        (Some(b), None) => Some(tx.object(ObjectKind::Blob, None, &b, false)?.digest()),
        (None, Some(r)) => {
            super::exchange::content_ref(tx, ctx, &r, false)?;
            Some(r)
        }
        (None, None) => None,
    };
    let obs_id = tx.rt.ids.next();
    let observation = Observation {
        id: obs_id,
        execution: id,
        pack: e.pack,
        generation: e.generation,
        work_unit: e.work_unit,
        producer: ctx.principal,
        observed_at: tx.now,
        kind: kind.clone(),
        payload,
        blob: blob_digest,
        related_resources,
        related_effects,
        provenance: Provenance {
            actor: e.actor,
            caller: ctx.caller,
            provider: e.provider.clone(),
            worker: e.worker.as_ref().map(|w| w.id.clone()),
            harness: e.harness.clone(),
            extension: e.extensions.first().cloned(),
            grants: e.grants.clone(),
            request_id: ctx.request_id,
            pack: e.pack,
            generation: e.generation,
            execution: id,
            runtime_instance: tx.rt.instance,
            inputs: e.context.clone(),
            host_call_transcript: None,
            legacy_external_apply: false,
        },
    };
    let obj = tx.object(
        ObjectKind::Observation,
        Some(obs_id.to_string()),
        &observation,
        false,
    )?;
    add_edges(
        tx,
        vec![ActiveEdge {
            from: id.into(),
            to: NodeRef::Digest(obj.digest()),
            kind: ActiveEdgeKind::Produces,
            annotations: Default::default(),
        }],
    )?;
    e.observations.push(obs_id);
    save(tx, &e)?;
    tx.emit(
        "observation.appended",
        json!({"execution": id, "observation": obs_id, "digest": obj.digest(), "kind": kind}),
        vec![id.to_string(), obj.digest().to_string()],
    );
    Ok(CommandResult {
        id: Some(obs_id.to_string()),
        digest: Some(obj.digest()),
        ..Default::default()
    })
}

pub(crate) fn complete(
    tx: &mut Tx<'_>,
    ctx: &Ctx,
    id: ExecutionId,
    lease: LeaseId,
) -> Result<CommandResult> {
    let mut e = load_for_worker(tx, ctx, id, lease, "execution.start")?;
    require_live_lease(tx, &e)?;
    let mut pack = admitted_pack(tx, &e)?;
    ensure_running(tx, &mut e)?;
    let body = json!({"execution": id, "effects": e.effects.len()});
    transition(
        tx,
        &mut e,
        ExecutionState::Succeeded,
        "execution.succeeded",
        body,
    )?;
    if let Some(u) = pack.work_units.iter_mut().find(|u| u.id == e.work_unit) {
        u.state = WorkUnitState::Completed;
    }
    packs::save(tx, &mut pack, false)?;
    set_active(tx, id, false, e.work_unit)?;
    save(tx, &e)?;
    Ok(CommandResult {
        id: Some(id.to_string()),
        state: Some("SUCCEEDED".into()),
        ..Default::default()
    })
}

pub(crate) fn fail(
    tx: &mut Tx<'_>,
    ctx: &Ctx,
    id: ExecutionId,
    lease: LeaseId,
    reason: String,
) -> Result<CommandResult> {
    let mut e = load_for_worker(tx, ctx, id, lease, "execution.start")?;
    require_live_lease(tx, &e)?;
    e.failure = Some(reason.clone());
    transition(
        tx,
        &mut e,
        ExecutionState::Failed,
        "execution.failed",
        json!({"execution": id, "reason": reason}),
    )?;
    set_active(tx, id, false, e.work_unit)?;
    save(tx, &e)?;
    Ok(CommandResult {
        id: Some(id.to_string()),
        state: Some("FAILED".into()),
        ..Default::default()
    })
}

pub(crate) fn cancel(
    tx: &mut Tx<'_>,
    ctx: &Ctx,
    id: ExecutionId,
    reason: Option<String>,
) -> Result<CommandResult> {
    let mut e: Execution = load_authorized(tx, ctx, id, "execution.cancel")?;
    if e.state == ExecutionState::Lost {
        return Err(ProtocolError::new(
            ErrorCode::ExecutionLost,
            format!("execution {id} was lost"),
        ));
    }
    refuse_quarantined(tx, e.pack)?;
    e.failure = reason.clone();
    transition(
        tx,
        &mut e,
        ExecutionState::Cancelled,
        "execution.cancelled",
        json!({"execution": id, "reason": reason}),
    )?;
    set_active(tx, id, false, e.work_unit)?;
    save(tx, &e)?;
    Ok(CommandResult {
        id: Some(id.to_string()),
        state: Some("CANCELLED".into()),
        ..Default::default()
    })
}

/// DEV-18 (f) and interpretation 6: quarantine and abandonment fence the pack's live work in
/// their own commit. Every active execution of `pack` becomes CANCELLED with `reason`, so it can
/// neither continue nor resume. Admitted effects, receipts and invocation records (STARTED,
/// INDETERMINATE) are untouched: a cancellation says nothing about external side effects.
pub(crate) fn fence_pack(tx: &mut Tx<'_>, pack: PackId, reason: &str) -> Result<()> {
    for id in active_list(tx)? {
        let Some(mut e) = tx.get::<Execution>(records::EXECUTION, &exe_key(tx, id))? else {
            return Err(err::integrity(format!("active execution {id} is missing")));
        };
        if e.pack != pack || e.state.is_terminal() {
            continue;
        }
        e.failure = Some(reason.into());
        transition(
            tx,
            &mut e,
            ExecutionState::Cancelled,
            "execution.cancelled",
            json!({"execution": id, "reason": reason}),
        )?;
        set_active(tx, id, false, e.work_unit)?;
        save(tx, &e)?;
    }
    Ok(())
}

/// Marks executions whose lease (plus the resumable grace period) has expired as LOST, in a
/// system transaction of its own. A lost execution never becomes successful. Returns the time
/// the sweep used, so the command that follows judges leases at the same instant.
pub(crate) fn expire_leases(rt: &Shared, ns: NamespaceId) -> Result<crate::protocol::Timestamp> {
    let mut tx = Tx::new(rt, ns, rt.runtime_principal)?;
    let now = tx.now;
    let active = active_list(&mut tx)?;
    if active.is_empty() {
        return Ok(now);
    }
    for id in active {
        let Some(mut e) = tx.get::<Execution>(records::EXECUTION, &exe_key(&tx, id))? else {
            continue;
        };
        let resumable = provider(&tx, &e.provider)?.is_some_and(|p| p.resumable);
        let grace = if resumable { rt.config.lease_ms } else { 0 };
        let expired = e
            .lease
            .as_ref()
            .is_some_and(|l| exec::lease_expired(l, tx.now, grace));
        if expired && !e.state.is_terminal() {
            e.failure = Some("lease expired".into());
            transition(
                &mut tx,
                &mut e,
                ExecutionState::Lost,
                "execution.lost",
                json!({"execution": id, "reason": "lease expired"}),
            )?;
            tx.rt.metrics.lost(1);
            set_active(&mut tx, id, false, e.work_unit)?;
            save(&mut tx, &e)?;
        }
    }
    if tx.event_count() == 0 {
        return Ok(now);
    }
    let events = tx.finish_events()?;
    let batch = tx.into_batch(events)?;
    rt.store.commit(batch)?;
    rt.notify.send_modify(|v| *v += 1);
    Ok(now)
}

/// AEVC-LIFE-0008 (D1): seal and promotion revalidate every candidate effect, carried forward
/// across generations or not, against the authority recorded at its admission: (a) it belongs to
/// this pack; (b) its execution is a recorded execution of this pack admitted at its provenance
/// generation, at most `generation`; (c) its kind is still provided by a registered extension
/// the pack binds (when it binds any), its recorded manifest resolves and its recorded
/// registration was not retired from the reserved prefix (AEVC-EXT-0019); (d) its kind and target
/// lie within the execution's admitted scope; (e) no grant of its recorded chain has been revoked
/// (expiry after admission is not a withdrawal). A structural change never widens a past
/// effect's authority. Failures list the effect IDs (`CONFLICT`, or `CAPABILITY_REVOKED`).
pub(crate) fn revalidate_effects(
    tx: &mut Tx<'_>,
    pack: &ChangePack,
    effects: &[AppliedEffect],
    generation: u64,
) -> Result<()> {
    let mut invalid: Vec<(EffectId, String)> = Vec::new();
    let mut revoked: Vec<EffectId> = Vec::new();
    for fx in effects {
        let p = &fx.provenance;
        let why = if p.pack != pack.id {
            Some("belongs to another pack".to_owned())
        } else if p.generation == 0 || p.generation > generation {
            Some(format!("was admitted at generation {}", p.generation))
        } else {
            match tx.get::<Execution>(records::EXECUTION, &exe_key(tx, p.execution))? {
                None => Some("has no recorded execution".into()),
                Some(e) if e.pack != pack.id || e.generation != p.generation => {
                    Some("execution does not match its provenance".into())
                }
                Some(e)
                    if !e.allowed_effects.contains(&fx.kind)
                        || !exec::in_scope(&e.allowed_resources, &fx.target) =>
                {
                    Some("is outside the scope admitted for its execution".into())
                }
                Some(_) => match ext::by_effect(tx, &fx.kind) {
                    Err(err) if err.code == ErrorCode::NotFound => {
                        Some(format!("kind {} is no longer provided", fx.kind))
                    }
                    Err(err) => return Err(err),
                    Ok(rec)
                        if !pack.extension_bindings.is_empty()
                            && !pack.extension_bindings.contains(&rec.manifest.id) =>
                    {
                        Some(format!(
                            "extension {} is not bound to the pack",
                            rec.manifest.id
                        ))
                    }
                    Ok(_) => match &p.extension {
                        None => Some("has no recorded extension".into()),
                        Some(x) if tx.load_object(&x.manifest_digest)?.is_none() => {
                            Some(format!("manifest {} is not resolvable", x.manifest_digest))
                        }
                        // AEVC-EXT-0019 (ADR 0031): a retired reserved registration's authority
                        // ends with it; a replacement providing the same kinds does not inherit
                        // the effects admitted under it.
                        Some(x)
                            if tx
                                .get::<records::ExtensionRecord>(
                                    records::EXTENSION,
                                    &records::key(&tx.ns, &x.id),
                                )?
                                .is_some_and(|r| r.retired_reserved.is_some()) =>
                        {
                            Some(format!(
                                "was admitted under {}, a registration retired from the reserved prefix",
                                x.id
                            ))
                        }
                        Some(_) => None,
                    },
                },
            }
        };
        if let Some(why) = why {
            invalid.push((fx.id, why));
            continue;
        }
        for g in &p.grants {
            if grant_revoked(tx, g)? {
                revoked.push(fx.id);
                break;
            }
        }
    }
    if let Some((first, why)) = invalid.first() {
        let mut e = err::conflict(format!(
            "{} candidate effect(s) fail revalidation; effect {first} {why}",
            invalid.len()
        ));
        for (id, _) in &invalid {
            e = e.with_object(id);
        }
        return Err(e);
    }
    if !revoked.is_empty() {
        let mut e = ProtocolError::new(
            ErrorCode::CapabilityRevoked,
            format!(
                "{} candidate effect(s) rest on a revoked grant",
                revoked.len()
            ),
        );
        for id in &revoked {
            e = e.with_object(id);
        }
        return Err(e);
    }
    Ok(())
}

/// A recorded grant-chain digest refers to a revoked grant. Fails closed on lookup errors.
fn grant_revoked(tx: &Tx<'_>, digest: &Digest) -> Result<bool> {
    let Some(obj) = tx.load_object(digest)? else {
        return Err(err::integrity(format!(
            "recorded grant {digest} is missing"
        )));
    };
    let g: crate::protocol::SignedGrant = obj
        .body()
        .map_err(|_| err::integrity(format!("recorded grant {digest} is malformed")))?;
    Ok(tx
        .peek::<records::GrantRecord>(records::GRANT, &records::key(&tx.ns, g.body.id))?
        .is_some_and(|r| r.revoked))
}

/// Records a runtime-owned VERIFIES/EVALUATES edge from a result object to its candidate.
pub(crate) fn add_result_edge(
    tx: &mut Tx<'_>,
    result: Digest,
    candidate: Digest,
    kind: ActiveEdgeKind,
) -> Result<()> {
    add_edges(
        tx,
        vec![ActiveEdge {
            from: NodeRef::Digest(result),
            to: NodeRef::Digest(candidate),
            kind,
            annotations: Default::default(),
        }],
    )
}
