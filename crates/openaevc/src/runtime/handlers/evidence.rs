//! Evidence, verification, evaluation and qualification (spec/evidence.md, verification.md,
//! evaluation.md, policy.md).

use std::collections::BTreeSet;

use crate::core::{names, IdGeneratorExt};
use crate::extension::wire::{EvaluateOutput, EvidenceInput, Operation, VerifyOutput};
use crate::protocol::{
    err, Blob, Candidate, ChangePack, CommandResult, DecisionOutcome, Digest, ErrorCode,
    EvaluationResult, Evidence, EvidenceOrigin, ExtensionRef, Facts, NodeRef, ObjectKind, PackId,
    PackState, PolicyDecision, PolicyDocument, ProtocolError, QualificationInfo, ResourceRef,
    RunProvenance, SchemaRef, VerificationResult,
};
use crate::verification::{self as verification, PackResults, ResultRef, Subject};
use serde_json::{json, Value};

use super::packs;
use crate::runtime::records::{self, ExtensionRecord};
use crate::runtime::tx::Tx;
use crate::runtime::{authz_pack, ext, Ctx, Result};

fn results_key(tx: &Tx<'_>, pack: PackId) -> String {
    records::key(&tx.ns, pack)
}

pub(crate) fn results(tx: &mut Tx<'_>, pack: PackId) -> Result<PackResults> {
    let k = results_key(tx, pack);
    Ok(tx.get(records::PACK_RESULTS, &k)?.unwrap_or_default())
}

fn subject_of(p: &ChangePack) -> Result<Subject> {
    let s = p
        .sealed
        .as_ref()
        .ok_or_else(|| err::internal("sealed pack without seal info"))?;
    Ok(Subject {
        generation: s.generation,
        candidate: s.candidate,
        baseline_context: p.baseline_context,
    })
}

/// A SEALED or QUALIFIED pack at `generation`, with its sealed subject.
pub(crate) fn load_sealed(
    tx: &mut Tx<'_>,
    pack: PackId,
    generation: u64,
) -> Result<(ChangePack, Subject)> {
    let p = packs::load(tx, pack)?;
    if !matches!(p.state, PackState::Sealed | PackState::Qualified) {
        return Err(match p.state {
            PackState::Open => ProtocolError::new(
                ErrorCode::InvalidTransition,
                format!("pack {pack} must be sealed first"),
            )
            .with_object(pack),
            _ => packs::state_error(&p, "verify"),
        });
    }
    packs::check_generation(&p, generation)?;
    let s = subject_of(&p)?;
    Ok((p, s))
}

pub(crate) fn candidate(tx: &Tx<'_>, s: &Subject) -> Result<Candidate> {
    Ok(tx
        .require_object::<Candidate>(&s.candidate, ObjectKind::Candidate)?
        .1)
}

fn scope_of(c: &Candidate) -> Vec<ResourceRef> {
    let set: BTreeSet<ResourceRef> = c.effects.iter().map(|e| e.target.clone()).collect();
    set.into_iter().collect()
}

/// New results change the facts, so a QUALIFIED pack falls back to SEALED until refreshed.
fn disqualify(tx: &mut Tx<'_>, p: &mut ChangePack) -> Result<()> {
    if p.state == PackState::Qualified {
        p.state = PackState::Sealed;
        p.qualification = None;
        packs::save(tx, p, false)?;
        tx.emit(
            "changepack.disqualified",
            json!({"pack": p.id, "reason": "new qualification facts"}),
            vec![p.id.to_string()],
        );
    }
    Ok(())
}

fn store_evidence(
    tx: &mut Tx<'_>,
    ctx: &Ctx,
    p: &ChangePack,
    s: &Subject,
    kind: &str,
    blob: Blob,
    payload_ref: Option<Digest>,
    schema: Option<SchemaRef>,
    sources: Vec<NodeRef>,
    extension: Option<ExtensionRef>,
    origin: EvidenceOrigin,
    res: &mut PackResults,
) -> Result<Digest> {
    names::validate_namespaced(kind)?;
    if blob.media_type.is_empty() {
        return Err(err::invalid("evidence needs a media type"));
    }
    let payload = match payload_ref {
        None => tx.object(ObjectKind::Blob, None, &blob, false)?.digest(),
        Some(r) => {
            super::exchange::content_ref(tx, ctx, &r, !blob.data.is_empty())?;
            r
        }
    };
    let evidence = Evidence {
        id: tx.rt.ids.next(),
        kind: kind.into(),
        producer: ctx.principal,
        pack: p.id,
        generation: s.generation,
        candidate: s.candidate,
        payload,
        media_type: blob.media_type,
        schema,
        sources,
        extension,
        created_at: tx.now,
        origin: Some(origin),
    };
    let obj = tx.object(
        ObjectKind::Evidence,
        Some(evidence.id.to_string()),
        &evidence,
        false,
    )?;
    res.evidence.push(ResultRef {
        digest: obj.digest(),
        kind: kind.into(),
        generation: s.generation,
        candidate: s.candidate,
        sequence: tx.first_seq,
        outcome: String::new(),
        facts: Facts::new(),
        producer: None,
        principal: Some(ctx.principal),
        origin: Some(origin),
        baseline_context: s.baseline_context,
    });
    tx.emit(
        "evidence.registered",
        json!({"pack": p.id, "evidence": obj.digest(), "kind": kind, "generation": s.generation, "candidate": s.candidate}),
        vec![p.id.to_string(), obj.digest().to_string()],
    );
    Ok(obj.digest())
}

#[allow(clippy::too_many_arguments)]
/// The fields of a `RegisterEvidence` command.
pub(crate) struct Registration {
    pub pack: PackId,
    pub generation: u64,
    pub candidate: Digest,
    pub kind: String,
    pub payload: Blob,
    pub payload_ref: Option<Digest>,
    pub schema: Option<SchemaRef>,
    pub sources: Vec<NodeRef>,
    pub extension: Option<String>,
}

pub(crate) fn register_evidence(
    tx: &mut Tx<'_>,
    ctx: &Ctx,
    r: Registration,
) -> Result<CommandResult> {
    let Registration {
        pack,
        generation,
        candidate: candidate_digest,
        kind,
        payload,
        payload_ref,
        schema,
        sources,
        extension,
    } = r;
    authz_pack(tx, ctx, "evidence.append", pack)?;
    let mut p = packs::load(tx, pack)?;
    if p.state == PackState::Quarantined {
        return Err(packs::state_error(&p, "bind evidence to")); // DEV-18 (e)
    }
    if !matches!(p.state, PackState::Sealed | PackState::Qualified) {
        return Err(ProtocolError::new(
            ErrorCode::EvidenceInvalid,
            "evidence can only bind to a sealed candidate",
        )
        .with_object(pack));
    }
    let s = subject_of(&p)?;
    verification::check_binding(generation, candidate_digest, &s)?;
    for n in &sources {
        if let NodeRef::Digest(d) = n {
            tx.load_object(d)?
                .ok_or_else(|| err::not_found(format!("evidence source {d} not found")))?;
        }
    }
    let ext_ref = match extension {
        Some(id) => {
            let rec: ExtensionRecord =
                tx.require(records::EXTENSION, &records::key(&tx.ns, &id), "extension")?;
            Some(rec.reference())
        }
        None => None,
    };
    let mut res = results(tx, pack)?;
    let d = store_evidence(
        tx,
        ctx,
        &p,
        &s,
        &kind,
        payload,
        payload_ref,
        schema,
        sources,
        ext_ref,
        EvidenceOrigin::Registered,
        &mut res,
    )?;
    tx.put(records::PACK_RESULTS, &results_key(tx, pack), &res)?;
    disqualify(tx, &mut p)?;
    Ok(CommandResult {
        digest: Some(d),
        ..Default::default()
    })
}

fn find_ext(
    tx: &Tx<'_>,
    what: &str,
    kind: &str,
    pick: fn(&ExtensionRecord) -> &Vec<String>,
) -> Result<ExtensionRecord> {
    ext::find(tx, what, kind, |r| pick(r).clone())
}

/// Inputs must have been recorded for this pack (RegisterEvidence, a verifier's attachments,
/// RunVerification, RunEvaluation): an imported object bound to the candidate is inert data
/// (AEVC-XCH-0003) and never stands in for registered evidence.
fn require_recorded(tx: &Tx<'_>, pack: PackId, d: &Digest) -> Result<()> {
    let res: PackResults = tx
        .peek(records::PACK_RESULTS, &results_key(tx, pack))?
        .unwrap_or_default();
    let recorded = res
        .evidence
        .iter()
        .chain(&res.verifications)
        .chain(&res.evaluations)
        .any(|r| r.digest == *d);
    if recorded {
        Ok(())
    } else {
        Err(ProtocolError::new(
            ErrorCode::EvidenceInvalid,
            format!("input {d} was not recorded for pack {pack}"),
        )
        .with_object(d))
    }
}

fn evidence_inputs(
    tx: &Tx<'_>,
    pack: PackId,
    s: &Subject,
    digests: &[Digest],
) -> Result<Vec<EvidenceInput>> {
    let mut out = Vec::new();
    for d in digests {
        require_recorded(tx, pack, d)?;
        let (_, e): (_, Evidence) = tx.require_object(d, ObjectKind::Evidence)?;
        verification::check_binding(e.generation, e.candidate, s)?;
        let (media_type, data) = super::exchange::verifier_payload(tx, &e.payload)?;
        out.push(EvidenceInput {
            digest: *d,
            kind: e.kind,
            media_type,
            data,
        });
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_verification(
    tx: &mut Tx<'_>,
    ctx: &Ctx,
    pack: PackId,
    generation: u64,
    verifier: String,
    config: Option<Value>,
    evidence: Vec<Digest>,
    rerun_of: Option<String>,
) -> Result<CommandResult> {
    authz_pack(tx, ctx, "verification.run", pack)?;
    let (mut p, s) = load_sealed(tx, pack, generation)?;
    let rec = find_ext(tx, "verifier", &verifier, |r| &r.manifest.verifier_kinds)?;
    let inputs = evidence_inputs(tx, pack, &s, &evidence)?;
    let cand = candidate(tx, &s)?;
    let remediation = if remediation_capable(&rec, &verifier) {
        Some(remediation_subject(tx, &s, &cand)?)
    } else {
        None
    };
    let op = Operation::Verify {
        kind: verifier.clone(),
        config: config.clone(),
        pack,
        generation: s.generation,
        candidate: s.candidate,
        effects: cand.effects.clone(),
        evidence: inputs,
        remediation_subject: remediation.clone(),
    };
    let invocation = ext::invocation_id(tx);
    // One read of the artifact decides the runner for the class, the policy, the journaling
    // and the run (`invoke_as` refuses bytes of another kind).
    let runner = ext::runner_of(tx, &rec);
    let external =
        ext::predicted_class(&rec, &op, &runner) == crate::protocol::SideEffectClass::External;
    check_rerun(tx, pack, s.generation, &verifier, rerun_of.as_deref())?;
    // Runner policy first: an invocation refused before any spawn is not an external
    // invocation and must not be journaled as one (MA-37, AEVC-EXT-0014/0015).
    ext::check_runner(tx, &rec, &op, &runner)?;
    // Likewise host-side preflight: a missing, changed or unverifiable artifact, or verification
    // at capacity, is refused before the invocation is journaled (ADR 0037).
    let prepared = if external {
        Some(ext::preflight(tx, &rec)?)
    } else {
        None
    };
    if external {
        ext::begin_invocation(
            tx,
            records::InvocationRecord {
                id: invocation.clone(),
                pack,
                generation: s.generation,
                verifier: verifier.clone(),
                state: "STARTED".into(),
                started_at: tx.now,
                rerun_of: rerun_of.clone(),
                result: None,
            },
        )?;
    }
    let inv = ext::invoke_as(
        tx,
        &rec,
        op,
        config.as_ref(),
        &scope_of(&cand),
        &cand.effects,
        invocation.clone(),
        rerun_of,
        prepared,
        runner,
    )?;
    let (collected, ext_ref, info) = (inv.collected, inv.extension, inv.info);
    let out: VerifyOutput = ext::decode(&rec, inv.output)?;
    let facts = ext::admit_facts(
        &rec.manifest.id,
        &ext::fact_registry(tx)?,
        out.facts,
        collected.facts,
    )?;
    let mut res = results(tx, pack)?;
    let mut evidence_refs = evidence;
    for (kind, media_type, data) in collected.evidence {
        let d = store_evidence(
            tx,
            ctx,
            &p,
            &s,
            &kind,
            Blob { media_type, data },
            None,
            None,
            vec![NodeRef::Digest(s.candidate)],
            Some(ext_ref.clone()),
            EvidenceOrigin::HostInvocation,
            &mut res,
        )?;
        evidence_refs.push(d);
    }
    let result = VerificationResult {
        id: tx.rt.ids.next(),
        pack,
        generation: s.generation,
        candidate: s.candidate,
        verifier: verifier.clone(),
        extension: Some(ext_ref),
        config,
        status: out.status,
        evidence: evidence_refs,
        findings: out.findings,
        facts: facts.clone(),
        started_at: tx.now,
        finished_at: tx.now,
        provenance: RunProvenance {
            caller: ctx.caller,
            request_id: ctx.request_id,
            runtime_instance: tx.rt.instance,
            invocation: Some(info),
        },
        remediation_subject: out.remediation_subject_digest,
        baseline_context: s.baseline_context,
    };
    let obj = tx.object(
        ObjectKind::VerificationResult,
        Some(result.id.to_string()),
        &result,
        false,
    )?;
    res.verifications.push(ResultRef {
        digest: obj.digest(),
        kind: verifier.clone(),
        generation: s.generation,
        candidate: s.candidate,
        sequence: tx.first_seq,
        outcome: out.status.as_str().into(),
        facts,
        producer: Some(rec.manifest.id.clone()),
        principal: None,
        origin: None,
        baseline_context: s.baseline_context,
    });
    tx.put(records::PACK_RESULTS, &results_key(tx, pack), &res)?;
    super::execution::add_result_edge(
        tx,
        obj.digest(),
        s.candidate,
        crate::protocol::ActiveEdgeKind::Verifies,
    )?;
    if external {
        ext::complete_invocation(tx, &invocation, obj.digest())?;
    }
    tx.emit(
        "verification.completed",
        json!({"pack": pack, "verification": obj.digest(), "verifier": verifier, "status": out.status, "generation": s.generation}),
        vec![pack.to_string(), obj.digest().to_string()],
    );
    disqualify(tx, &mut p)?;
    Ok(CommandResult {
        digest: Some(obj.digest()),
        state: Some(out.status.as_str().into()),
        generation: Some(s.generation),
        ..Default::default()
    })
}

fn check_input(tx: &Tx<'_>, pack: PackId, s: &Subject, d: &Digest) -> Result<()> {
    let o = tx
        .load_object(d)?
        .ok_or_else(|| err::not_found(format!("input {d} not found")).with_object(d))?;
    let (generation, candidate) = match o.kind() {
        ObjectKind::Evidence => {
            let e: Evidence = o.body()?;
            (e.generation, e.candidate)
        }
        ObjectKind::VerificationResult => {
            let v: VerificationResult = o.body()?;
            (v.generation, v.candidate)
        }
        ObjectKind::EvaluationResult => {
            let v: EvaluationResult = o.body()?;
            (v.generation, v.candidate)
        }
        k => {
            return Err(ProtocolError::new(
                ErrorCode::EvidenceInvalid,
                format!("{} cannot be an evaluation input", k.as_str()),
            ))
        }
    };
    verification::check_binding(generation, candidate, s)?;
    require_recorded(tx, pack, d)
}

pub(crate) fn run_evaluation(
    tx: &mut Tx<'_>,
    ctx: &Ctx,
    pack: PackId,
    generation: u64,
    evaluator: String,
    config: Option<Value>,
    inputs: Vec<Digest>,
) -> Result<CommandResult> {
    authz_pack(tx, ctx, "evaluation.run", pack)?;
    let (mut p, s) = load_sealed(tx, pack, generation)?;
    let rec = find_ext(tx, "evaluator", &evaluator, |r| &r.manifest.evaluator_kinds)?;
    for d in &inputs {
        check_input(tx, pack, &s, d)?;
    }
    let mut res = results(tx, pack)?;
    let cand = candidate(tx, &s)?;
    let op = Operation::Evaluate {
        kind: evaluator.clone(),
        config: config.clone(),
        facts: normalized(tx, &res, &s)?.facts,
        effects: cand.effects.clone(),
    };
    let inv = ext::invoke(
        tx,
        &rec,
        op,
        config.as_ref(),
        &scope_of(&cand),
        &cand.effects,
    )?;
    let (collected, ext_ref, info) = (inv.collected, inv.extension, inv.info);
    let out: EvaluateOutput = ext::decode(&rec, inv.output)?;
    names::validate_keys(&out.metrics)?;
    let facts = ext::admit_facts(
        &rec.manifest.id,
        &ext::fact_registry(tx)?,
        out.facts,
        collected.facts,
    )?;
    let result = EvaluationResult {
        id: tx.rt.ids.next(),
        pack,
        generation: s.generation,
        candidate: s.candidate,
        evaluator: evaluator.clone(),
        extension: Some(ext_ref),
        config,
        verdict: out.verdict,
        metrics: out.metrics,
        facts: facts.clone(),
        inputs,
        started_at: tx.now,
        finished_at: tx.now,
        provenance: RunProvenance {
            caller: ctx.caller,
            request_id: ctx.request_id,
            runtime_instance: tx.rt.instance,
            invocation: Some(info),
        },
        baseline_context: s.baseline_context,
    };
    let obj = tx.object(
        ObjectKind::EvaluationResult,
        Some(result.id.to_string()),
        &result,
        false,
    )?;
    res.evaluations.push(ResultRef {
        digest: obj.digest(),
        kind: evaluator.clone(),
        generation: s.generation,
        candidate: s.candidate,
        sequence: tx.first_seq,
        outcome: out.verdict.as_str().into(),
        facts,
        producer: Some(rec.manifest.id.clone()),
        principal: None,
        origin: None,
        baseline_context: s.baseline_context,
    });
    tx.put(records::PACK_RESULTS, &results_key(tx, pack), &res)?;
    super::execution::add_result_edge(
        tx,
        obj.digest(),
        s.candidate,
        crate::protocol::ActiveEdgeKind::Evaluates,
    )?;
    tx.emit(
        "evaluation.completed",
        json!({"pack": pack, "evaluation": obj.digest(), "evaluator": evaluator, "verdict": out.verdict, "generation": s.generation}),
        vec![pack.to_string(), obj.digest().to_string()],
    );
    disqualify(tx, &mut p)?;
    Ok(CommandResult {
        digest: Some(obj.digest()),
        state: Some(out.verdict.as_str().into()),
        generation: Some(s.generation),
        ..Default::default()
    })
}

/// The registration declares `verifier` remediation-capable under contract 0.2.
fn remediation_capable(rec: &ExtensionRecord, verifier: &str) -> bool {
    rec.contract >= crate::protocol::CONTRACT_VERSION
        && rec
            .manifest
            .verifier_traits
            .get(verifier)
            .is_some_and(|t| t.remediation_capable)
}

/// Executions of the candidate that ended unsuccessfully (`FAILED`, `CANCELLED`, `LOST`).
fn unsuccessful_executions(
    tx: &Tx<'_>,
    cand: &Candidate,
) -> Result<std::collections::BTreeSet<crate::protocol::ExecutionId>> {
    let mut out = std::collections::BTreeSet::new();
    let mut seen = std::collections::BTreeSet::new();
    for fx in &cand.effects {
        let id = fx.provenance.execution;
        if !seen.insert(id) {
            continue;
        }
        let e: Option<crate::protocol::Execution> =
            tx.peek(records::EXECUTION, &records::key(&tx.ns, id))?;
        let e = e.ok_or_else(|| err::integrity(format!("execution {id} is missing")))?;
        if matches!(
            e.state,
            crate::protocol::ExecutionState::Failed
                | crate::protocol::ExecutionState::Cancelled
                | crate::protocol::ExecutionState::Lost
        ) {
            out.insert(id);
        }
    }
    Ok(out)
}

/// AEVC-LIFE-0010: the sealed candidate, every unsuccessful-execution effect, and the effects
/// admitted after the first of them on the same targets.
pub(crate) fn remediation_subject(
    tx: &Tx<'_>,
    s: &Subject,
    cand: &Candidate,
) -> Result<crate::extension::wire::RemediationSubject> {
    let failed = unsuccessful_executions(tx, cand)?;
    let (unsuccessful, later) = remediation_effects(&cand.effects, &failed);
    Ok(crate::extension::wire::RemediationSubject {
        candidate: s.candidate,
        unsuccessful_effects: unsuccessful,
        later_effects: later,
    })
}

/// AEVC-LIFE-0010: every effect of an unsuccessful execution, and every later effect on the
/// same targets. A target is identified without its version (AEVC-VRF-0008), since later
/// writes to a resource carry new version digests, and "later" is per target: after the first
/// unsuccessful effect on that target.
fn remediation_effects(
    effects: &[crate::protocol::AppliedEffect],
    failed: &BTreeSet<crate::protocol::ExecutionId>,
) -> (
    Vec<crate::protocol::AppliedEffect>,
    Vec<crate::protocol::AppliedEffect>,
) {
    let id = |r: &ResourceRef| (r.kind.clone(), r.locator.clone(), r.extension.clone());
    let mut first_failure = std::collections::BTreeMap::new();
    for (i, fx) in effects.iter().enumerate() {
        if failed.contains(&fx.provenance.execution) {
            first_failure.entry(id(&fx.target)).or_insert(i);
        }
    }
    let unsuccessful = effects
        .iter()
        .filter(|fx| failed.contains(&fx.provenance.execution))
        .cloned()
        .collect();
    let later = effects
        .iter()
        .enumerate()
        .filter(|(i, fx)| {
            !failed.contains(&fx.provenance.execution)
                && first_failure.get(&id(&fx.target)).is_some_and(|f| i > f)
        })
        .map(|(_, fx)| fx.clone())
        .collect();
    (unsuccessful, later)
}

/// An INDETERMINATE external invocation blocks further runs of the same verifier on the same
/// subject until one names it in `rerun_of` (AEVC-EXT-0014). `rerun_of` must name exactly that.
fn check_rerun(
    tx: &Tx<'_>,
    pack: PackId,
    generation: u64,
    verifier: &str,
    rerun_of: Option<&str>,
) -> Result<()> {
    let latest: Option<String> = tx.peek(
        records::INVOCATION_LATEST,
        &records::invocation_latest_key(&tx.ns, pack, generation, verifier),
    )?;
    let previous: Option<records::InvocationRecord> = match &latest {
        Some(id) => tx.peek(records::INVOCATION, &records::key(&tx.ns, id))?,
        None => None,
    };
    let blocked = previous.as_ref().filter(|r| r.state != "COMPLETED");
    match (blocked, rerun_of) {
        (None, None) => Ok(()),
        (Some(r), Some(x)) if r.id == x => Ok(()),
        (Some(r), _) => Err(ProtocolError::new(
            ErrorCode::Conflict,
            format!(
                "invocation {} of {verifier} may have had external side effects; re-run it explicitly with rerun_of",
                r.id
            ),
        )
        .with_object(&r.id)),
        (None, Some(x)) => Err(err::invalid(format!(
            "rerun_of {x} is not an indeterminate invocation of {verifier} on this subject"
        ))),
    }
}

/// Normalized facts for the subject against the current extension registry. v0.1 result
/// records carry no producer: it is resolved from the immutable result object.
pub(crate) fn normalized(
    tx: &Tx<'_>,
    res: &PackResults,
    s: &Subject,
) -> Result<verification::Normalized> {
    let mut res = res.clone();
    for r in res
        .verifications
        .iter_mut()
        .chain(res.evaluations.iter_mut())
    {
        if r.producer.is_some() || r.facts.is_empty() || !verification::bound(r, s) {
            continue;
        }
        let o = tx
            .load_object(&r.digest)?
            .ok_or_else(|| err::integrity(format!("result {} is missing", r.digest)))?;
        r.producer = match o.kind() {
            ObjectKind::VerificationResult => o.body::<VerificationResult>()?.extension,
            ObjectKind::EvaluationResult => o.body::<EvaluationResult>()?.extension,
            _ => None,
        }
        .map(|x| x.id);
    }
    // v0.1 evidence records carry no principal: resolve it from the object (its origin stays
    // unknown and counts as REGISTERED, so legacy evidence never counts as host-obtained).
    // Every bound evidence object and its payload object is read, so it is re-hashed: a decision
    // never counts evidence whose stored bytes fail verification (AEVC-REC-0002, MA-16). The
    // chunks of a `blob_manifest` payload are verified before the writer lock, and `decide`
    // requires that verification (DEV-09, AEVC-REC-0007).
    for e in res.evidence.iter_mut() {
        if !verification::bound(e, s) {
            continue;
        }
        let (_, ev): (_, Evidence) = tx.require_object(&e.digest, ObjectKind::Evidence)?;
        tx.load_object(&ev.payload)?
            .ok_or_else(|| err::integrity(format!("evidence payload {} is missing", ev.payload)))?;
        if e.principal.is_none() {
            e.principal = Some(ev.producer);
        }
    }
    let mut n = verification::normalize(&res, s, &ext::fact_registry(tx)?);
    // AEVC-VRF-0006 (no elevation): a result counts only while the extension that produced it
    // is still registered with the manifest digest recorded on the result.
    let active = ext::active_extensions(tx)?;
    for r in verification::latest_per_kind(&res.verifications, s)
        .into_iter()
        .chain(verification::latest_per_kind(&res.evaluations, s))
    {
        let o = tx
            .load_object(&r.digest)?
            .ok_or_else(|| err::integrity(format!("result {} is missing", r.digest)))?;
        let recorded = match o.kind() {
            ObjectKind::VerificationResult => o.body::<VerificationResult>()?.extension,
            ObjectKind::EvaluationResult => o.body::<EvaluationResult>()?.extension,
            _ => None,
        };
        let current = recorded.as_ref().and_then(|x| {
            active
                .iter()
                .find(|rec| rec.manifest.id == x.id)
                .map(|rec| rec.manifest_digest)
        });
        if recorded.is_none() || current != recorded.as_ref().map(|x| x.manifest_digest) {
            n.problems.push(format!(
                "RESULT_MANIFEST_CHANGED: {} was produced by a registration that is no longer current; re-run it",
                r.kind
            ));
        }
    }
    // AEVC-LIFE-0009 (D10): effects of unsuccessful executions stay in the candidate and are
    // visible to policy as runtime facts.
    let cand = candidate(tx, s)?;
    let failed = unsuccessful_executions(tx, &cand)?;
    let unsuccessful = cand
        .effects
        .iter()
        .filter(|fx| failed.contains(&fx.provenance.execution))
        .count();
    n.facts.insert(
        "candidate.effects.total".into(),
        crate::protocol::FactValue::Int(cand.effects.len() as i64),
    );
    n.facts.insert(
        "candidate.effects.unsuccessful_execution".into(),
        crate::protocol::FactValue::Int(unsuccessful as i64),
    );
    // AEVC-LIFE-0010 / INV-058: a remediation status exists only for the latest result of a
    // verifier kind declared remediation-capable by its pinned registration, whose echoed
    // subject digest equals the runtime-computed subject of this sealed candidate.
    let subject = remediation_subject(tx, s, &cand)?.digest()?;
    for r in verification::latest_per_kind(&res.verifications, s) {
        let o = tx
            .load_object(&r.digest)?
            .ok_or_else(|| err::integrity(format!("result {} is missing", r.digest)))?;
        let v: VerificationResult = o.body()?;
        let Some(echo) = v.remediation_subject else {
            continue;
        };
        let pinned = v.extension.as_ref().map(|x| x.manifest_digest);
        let capable = active
            .iter()
            .any(|rec| Some(rec.manifest_digest) == pinned && remediation_capable(rec, &r.kind));
        if capable && echo == subject {
            n.facts.insert(
                format!("candidate.remediation.{}.status", r.kind),
                crate::protocol::FactValue::Text(r.outcome.clone()),
            );
        }
    }
    Ok(n)
}

/// Policies gating a pack: Namespace mandatory policies first, then the pack's own.
pub(crate) fn gate_policies(
    tx: &mut Tx<'_>,
    p: &ChangePack,
) -> Result<Vec<(Digest, PolicyDocument)>> {
    let ns: crate::protocol::Namespace =
        tx.require(records::NAMESPACE, &tx.ns.to_string(), "namespace")?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for d in ns.mandatory_policies.iter().chain(&p.required_policies) {
        if seen.insert(*d) {
            let (_, doc): (_, PolicyDocument) = tx.require_object(d, ObjectKind::PolicyDocument)?;
            out.push((*d, doc));
        }
    }
    Ok(out)
}

/// DEV-09 (AEVC-REC-0007): the `blob_manifest` payloads of every evidence object bound to the
/// sealed subject of the pack a decision command names, for the integrity pass that runs before
/// the Namespace writer lock. Empty when the command is not a decision, or when the caller may
/// not make it: the locked handler then reports (and audits) the refusal, and nothing is read
/// for an unauthorized caller.
pub(crate) fn decision_payloads(
    tx: &mut Tx<'_>,
    ctx: &Ctx,
    command: &crate::protocol::Command,
) -> Vec<(Digest, crate::protocol::BlobManifest)> {
    let (pack, action) = match command {
        crate::protocol::Command::RefreshQualification { pack, .. } => (*pack, "verification.run"),
        crate::protocol::Command::PromoteChangePack { pack, .. } => (*pack, "changepack.promote"),
        _ => return vec![],
    };
    let collect = |tx: &mut Tx<'_>| -> Result<Vec<_>> {
        authz_pack(tx, ctx, action, pack)?;
        let p = packs::load(tx, pack)?;
        if p.sealed.is_none() {
            return Ok(vec![]);
        }
        let s = subject_of(&p)?;
        let mut out = Vec::new();
        for e in results(tx, pack)?
            .evidence
            .iter()
            .filter(|e| verification::bound(e, &s))
        {
            let (_, ev): (_, Evidence) = tx.require_object(&e.digest, ObjectKind::Evidence)?;
            if let Some(o) = tx.load_object(&ev.payload)? {
                if o.kind() == ObjectKind::BlobManifest {
                    out.push((ev.payload, o.body()?));
                }
            }
        }
        out.sort_by_key(|(d, _)| *d);
        out.dedup_by_key(|(d, _)| *d);
        Ok(out)
    };
    // Errors here are reported authoritatively under the lock.
    collect(tx).unwrap_or_default()
}

/// Re-reads and re-hashes every chunk of the evidence payload `d` (one chunk in memory at a
/// time) and checks its length and content digest. Runs with no lock held: chunks are
/// content-addressed and immutable, so a concurrent change can only make this fail.
pub(crate) fn verify_payload(
    store: &dyn crate::store::Store,
    ns: &crate::protocol::NamespaceId,
    d: &Digest,
    m: &crate::protocol::BlobManifest,
) -> Result<()> {
    let content = super::exchange::reassemble(m, |c| {
        let missing = || {
            err::integrity(format!("chunk {c} of evidence payload {d} is missing")).with_object(c)
        };
        if !store.is_indexed(ns, c)? {
            return Err(missing());
        }
        // `get_object` re-hashes the stored bytes (`STORAGE_INTEGRITY_ERROR` on mismatch).
        let o = store.get_object(c)?.ok_or_else(missing)?;
        if o.kind() != ObjectKind::Blob {
            return Err(err::integrity(format!(
                "chunk {c} of evidence payload {d} is not a blob"
            )));
        }
        o.body::<crate::protocol::Blob>()
    })
    .map_err(|e| match e.code {
        ErrorCode::StorageIntegrityError => e,
        _ => err::integrity(format!(
            "evidence payload {d} fails verification: {}",
            e.message
        ))
        .with_object(d),
    })?;
    if content != m.content_digest {
        return Err(err::integrity(format!(
            "evidence payload {d}: the reassembled chunks do not hash to its content_digest"
        ))
        .with_object(d));
    }
    Ok(())
}

/// Every `blob_manifest` payload of evidence bound to `s` must have been integrity-verified by
/// this command, after the state it was collected from: otherwise the decision fails closed
/// (DEV-09). Nothing is cached across decisions, so an earlier verification never counts.
fn require_verified_payloads(tx: &Tx<'_>, res: &PackResults, s: &Subject) -> Result<()> {
    for e in res.evidence.iter().filter(|e| verification::bound(e, s)) {
        let (_, ev): (_, Evidence) = tx.require_object(&e.digest, ObjectKind::Evidence)?;
        let Some(o) = tx.load_object(&ev.payload)? else {
            continue; // reported by `normalized`
        };
        if o.kind() != ObjectKind::BlobManifest {
            continue;
        }
        let verified = tx
            .verified_payloads
            .as_ref()
            .is_some_and(|v| v.contains(&ev.payload));
        if !verified {
            return Err(ProtocolError::new(
                ErrorCode::Conflict,
                format!(
                    "evidence {} was bound while the payload chunks were being verified; its payload {} is not verified for this decision; retry",
                    e.digest, ev.payload
                ),
            )
            .with_object(e.digest));
        }
    }
    Ok(())
}

/// Evaluates the gate policies over the current facts and records a PolicyDecision.
pub(crate) fn decide(
    tx: &mut Tx<'_>,
    p: &ChangePack,
    s: &Subject,
    res: &mut PackResults,
) -> Result<(Digest, DecisionOutcome)> {
    let policies = gate_policies(tx, p)?;
    let n = normalized(tx, res, s)?;
    require_verified_payloads(tx, res, s)?;
    if !n.problems.is_empty() {
        // Deterministic and fail-closed: never decide over misattributed or colliding facts.
        return Err(ProtocolError::new(
            ErrorCode::EvidenceInvalid,
            format!(
                "qualification facts are inadmissible: {}",
                n.problems.join(", ")
            ),
        )
        .with_object(p.id));
    }
    let facts = n.facts;
    let refs: Vec<(Digest, &PolicyDocument)> = policies.iter().map(|(d, doc)| (*d, doc)).collect();
    let (outcome, rules) = crate::policy::evaluate(&refs, &facts);
    let decision = PolicyDecision {
        pack: p.id,
        generation: s.generation,
        candidate: s.candidate,
        policies: policies.iter().map(|(d, _)| *d).collect(),
        facts,
        outcome,
        rules,
        evaluated_at: tx.now,
        baseline_context: s.baseline_context,
    };
    let obj = tx.object(ObjectKind::PolicyDecision, None, &decision, false)?;
    let label = match outcome {
        DecisionOutcome::Allow => "ALLOW",
        DecisionOutcome::Deny => "DENY",
    };
    res.decisions.push(ResultRef {
        digest: obj.digest(),
        kind: "policy".into(),
        generation: s.generation,
        candidate: s.candidate,
        sequence: tx.first_seq,
        outcome: label.into(),
        facts: Facts::new(),
        producer: None,
        principal: None,
        origin: None,
        baseline_context: s.baseline_context,
    });
    Ok((obj.digest(), outcome))
}

pub(crate) fn refresh_qualification(
    tx: &mut Tx<'_>,
    ctx: &Ctx,
    pack: PackId,
    generation: u64,
) -> Result<CommandResult> {
    authz_pack(tx, ctx, "verification.run", pack)?;
    let (mut p, s) = load_sealed(tx, pack, generation)?;
    let mut res = results(tx, pack)?;
    let (decision, outcome) = decide(tx, &p, &s, &mut res)?;
    tx.put(records::PACK_RESULTS, &results_key(tx, pack), &res)?;
    tx.emit(
        "qualification.evaluated",
        json!({"pack": pack, "decision": decision, "outcome": outcome, "generation": s.generation}),
        vec![pack.to_string(), decision.to_string()],
    );
    match outcome {
        DecisionOutcome::Allow => {
            p.state = PackState::Qualified;
            p.qualification = Some(QualificationInfo {
                generation: s.generation,
                candidate: s.candidate,
                decision,
            });
            packs::save(tx, &mut p, false)?;
            tx.emit(
                "changepack.qualified",
                json!({"pack": pack, "decision": decision, "generation": s.generation}),
                vec![pack.to_string()],
            );
        }
        DecisionOutcome::Deny => disqualify(tx, &mut p)?,
    }
    Ok(CommandResult {
        digest: Some(decision),
        state: Some(p.state.as_str().into()),
        generation: Some(s.generation),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{AppliedEffect, EffectId, ExecutionId};

    fn eff(n: u8, locator: &str, version: Option<u8>, execution: &ExecutionId) -> AppliedEffect {
        let mut fx: AppliedEffect = serde_json::from_value(json!({
            "id": EffectId::from_bytes([1, 2, 3, 4, 5, 6, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, n]).unwrap(),
            "work_unit": "wku_agjdus24nvyadaareizuivlgo4",
            "kind": "kv.set",
            "target": {"kind": "kv.entry", "locator": locator, "extension": "org.x.kv"},
            "payload": {},
            "preconditions": [],
            "outputs": [],
            "outcome": {},
            "provenance": {
                "actor": "pri_agjdus24nvyadaareizuivlgo4",
                "caller": "pri_agjdus24nvyadaareizuivlgo4",
                "provider": "org.x.provider",
                "harness": "org.x.harness",
                "grants": [],
                "request_id": "req_agjdus24nvyadaareizuivlgo4",
                "pack": "cpk_agjdus24nvyadaareizuivlgo4",
                "generation": 1,
                "execution": execution,
                "runtime_instance": "rti_agjdus24nvyadaareizuivlgo4",
                "inputs": [],
            },
        }))
        .unwrap();
        fx.target.version = version.map(|v| crate::crypto::sha256(&[v]));
        fx
    }

    /// A later write to the same resource carries a new version digest and still counts; an
    /// earlier write to a target counts only after that target's own failure.
    #[test]
    fn later_effects_follow_each_target_without_its_version() {
        let bad: ExecutionId = "exe_agjdus24nvyadaareizuivlgo4".parse().unwrap();
        let good: ExecutionId = "exe_agjdus24nvyadaareizuivlgoa".parse().unwrap();
        let effects = vec![
            eff(0, "t1", Some(1), &bad),
            eff(1, "t1", Some(2), &good),
            eff(2, "t2", None, &good),
            eff(3, "t2", None, &bad),
            eff(4, "t2", Some(3), &good),
            eff(5, "t3", None, &good),
        ];
        let failed = BTreeSet::from([bad]);
        let (unsuccessful, later) = remediation_effects(&effects, &failed);
        let ids = |v: &[AppliedEffect]| v.iter().map(|fx| fx.id).collect::<Vec<_>>();
        assert_eq!(ids(&unsuccessful), vec![effects[0].id, effects[3].id]);
        assert_eq!(ids(&later), vec![effects[1].id, effects[4].id]);
    }
}
