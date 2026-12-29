//! Revision-2 end-to-end acceptance scenarios A–T (plan §16.5), FULL profile. Each case drives
//! one scenario through the public client API only, so it runs unchanged against the in-process
//! reference runtime and against a daemon over the v1 transport. Scenario letters here are the
//! revision-2 ones, not the v0.1 "Scenario J/K" names of the remote conformance runs.
//!
//! The testkit runs each case on its own (`crates/openaevc-testkit/tests/scenarios/`) and adds
//! the checks that are not protocol-observable.

use openaevc::protocol::*;
use openaevc_sdk::{OpenAevcClient, TypedClient};
use serde_json::{json, Value};

use crate::ctx::{ensure, expect_code, kv_set, Check, Ctx, Member, Ns};
use crate::target::Client;
use crate::CaseResult;

const TASK: &str = "org.openaevc.scenario.task";
const WORKER_ACTIONS: [&str; 4] = [
    "execution.start",
    "kv.write",
    "evidence.append",
    "verification.run",
];

fn from<T: serde::de::DeserializeOwned>(v: Value) -> Result<T, String> {
    serde_json::from_value(v).map_err(|e| e.to_string())
}

/// The body of an object query answer (`{digest, envelope, canonical}`).
fn object<T: serde::de::DeserializeOwned>(v: Value) -> Result<T, String> {
    from(v["envelope"]["body"].clone())
}

/// Root issues `actions` to `subject`, constrained to `packs` (`aevc.packs`).
async fn pack_grant(
    cx: &Ctx,
    ns: &Ns,
    subject: PrincipalId,
    actions: &[&str],
    packs: &[PackId],
) -> Result<(GrantId, Digest), String> {
    let mut body = cx.grant_body(ns.id, ns.root_id, subject, actions, None, 1);
    let mut ids: Vec<String> = packs.iter().map(|p| p.to_string()).collect();
    ids.sort();
    body.constraints.insert("aevc.packs".into(), json!(ids));
    let id = body.id;
    Ok((id, ns.root.issue_grant(body).await.c()?))
}

/// A mandatory policy requiring every `kv.expect` verification to PASS.
async fn kv_expect_policy(ns: &Ns) -> Result<Digest, String> {
    let doc: PolicyDocument = from(json!({
        "name": "org.openaevc.scenario.kv-expect",
        "rules": [{"id": "expect-pass", "expr": {"verifier": {"kind": "kv.expect", "status": "PASS"}}}]
    }))?;
    ns.root
        .command(Command::RegisterPolicy {
            document: doc,
            mandatory: true,
        })
        .await
        .c()?
        .result
        .digest
        .ok_or_else(|| "policy digest".to_string())
}

/// Keyed effect submission (AEVC-EXE-0010); a new signed envelope every call.
async fn submit_keyed(
    c: &Client,
    lease: &Lease,
    effect: EffectProposal,
    key: Option<&str>,
) -> Result<CommandReceipt, ProtocolError> {
    c.command(Command::SubmitEffectProposal {
        execution: lease.execution,
        lease: lease.id,
        effect,
        idempotency_key: key.map(str::to_owned),
    })
    .await
}

/// A `RegisterEvidence` envelope naming its own `origin` is refused (AEVC-EVD-0003).
async fn client_origin_refused(
    cx: &Ctx,
    m: &Member,
    ns: NamespaceId,
    pack: PackId,
    generation: u64,
    candidate: Digest,
) -> CaseResult {
    let v = cx.signed_value(
        &m.key,
        m.id,
        Some(ns),
        json!({"type": "RegisterEvidence", "pack": pack, "generation": generation, "candidate": candidate,
               "kind": "org.openaevc.scenario.claim", "payload": {"media_type": "text/plain", "data": ""},
               "origin": "HOST_INVOCATION"}),
        |_| {},
    );
    expect_code(cx.target.command_value(v).await, ErrorCode::InvalidArgument)
        .map(drop)
        .map_err(|e| format!("client-supplied origin: {e}"))
}

/// A worker's effect: heartbeat (the lease runs on the target's clock), then submit; the
/// effect must apply.
async fn apply(c: &Client, lease: &Lease, effect: EffectProposal) -> CaseResult {
    c.heartbeat(lease).await.c()?;
    let what = format!("{} {}", effect.kind, effect.target.locator);
    ensure(
        c.submit_effect(lease, effect).await.c()?,
        format!("{what} applies"),
    )
}

/// Adds a work unit (root) and starts an execution as `who`; returns the execution's lease.
async fn start(
    cx: &Ctx,
    root: &Client,
    who: &Client,
    pack: PackId,
) -> Result<(Lease, u64), String> {
    let g = root.get_change_pack(pack).await.c()?.generation;
    let wu = root.add_work_unit(pack, g, TASK).await.c()?;
    let (_, lease) = who
        .start_execution(cx.execution_request(pack, g + 1, wu, &["kv.set", "kv.delete"]))
        .await
        .c()?;
    who.heartbeat(&lease).await.c()?;
    Ok((lease, g + 1))
}

async fn events_of(cx: &Ctx, c: &Client, kind: &str) -> Result<Vec<Event>, String> {
    Ok(cx
        .events(c)
        .await?
        .into_iter()
        .filter(|e| e.kind == kind)
        .collect())
}

async fn verify(
    c: &Client,
    reader: &Client,
    pack: PackId,
    generation: u64,
    key: &str,
    value: &str,
) -> Result<(Digest, VerificationResult), String> {
    let d = c
        .run_verification(
            pack,
            generation,
            "kv.expect",
            json!({"key": key, "value": value}),
        )
        .await
        .c()?
        .result
        .digest
        .ok_or("verification digest")?;
    let r: VerificationResult = object(
        reader
            .query(Query::GetVerification { digest: d })
            .await
            .c()?,
    )?;
    Ok((d, r))
}

async fn qualify(
    c: &Client,
    pack: PackId,
    generation: u64,
) -> Result<(Option<String>, PolicyDecision), String> {
    let r = c.refresh_qualification(pack, generation).await.c()?;
    let d = r.result.digest.ok_or("decision digest")?;
    let decision: PolicyDecision =
        object(c.query(Query::GetPolicyDecision { digest: d }).await.c()?)?;
    Ok((r.result.state, decision))
}

fn worker_key(m: &Member) -> PrincipalId {
    m.id
}

/// Scenario A (rev 2): a single managed worker. The root creates P first (`CreateChangePack` is
/// never pack-constrained), then grants the worker exactly the four actions constrained to
/// `aevc.packs=[P]`; work unit → StartExecution → 3 effects → Complete → Seal → RegisterEvidence
/// → RunVerification → RefreshQualification → Promote (root). Reuses MA-01.
pub async fn scenario_a(cx: &Ctx) -> CaseResult {
    a_flow(cx).await.map(drop)
}

/// What Scenario A leaves behind, for the scenarios that extend its flow (N).
pub(super) struct AFlow {
    pub ns: Ns,
    pub candidate: Digest,
    pub promoted: Digest,
    pub verification: Digest,
}

/// Scenario A's complete flow and assertions.
pub(super) async fn a_flow(cx: &Ctx) -> Result<AFlow, String> {
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    let policy = kv_expect_policy(&ns).await?;
    let w = cx.member(&ns).await?;
    let p = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let other = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    pack_grant(cx, &ns, worker_key(&w), &WORKER_ACTIONS, &[p]).await?;

    let (lease, g) = start(cx, &ns.root, &w.client, p).await?;
    let mut ids = vec![];
    for (i, (k, v)) in [("a", "1"), ("b", "2"), ("c", "3")].into_iter().enumerate() {
        w.client.heartbeat(&lease).await.c()?;
        let r = submit_keyed(&w.client, &lease, kv_set(k, v), Some(&format!("a-{i}")))
            .await
            .c()?;
        ensure(
            r.result.state.as_deref() == Some("APPLIED"),
            format!("effect {k}: {:?}", r.result.state),
        )?;
        ids.push(r.result.id.clone().ok_or("effect id")?);
    }
    // A keyed retry in a new signed envelope is deduplicated (§5.6.3).
    let again = submit_keyed(&w.client, &lease, kv_set("a", "1"), Some("a-0"))
        .await
        .c()?;
    ensure(
        again.result.id.as_ref() == Some(&ids[0]),
        "keyed retry returns the stored effect",
    )?;
    w.client.complete_execution(&lease).await.c()?;

    // The worker acting on another pack P′ (its grant names only P).
    let wu2 = ns.root.add_work_unit(other, 1, TASK).await.c()?;
    expect_code(
        w.client
            .start_execution(cx.execution_request(other, 2, wu2, &["kv.set"]))
            .await,
        ErrorCode::Forbidden,
    )
    .map_err(|e| format!("worker on P′: {e}"))?;

    let candidate = ns.root.seal(p, g).await.c()?;
    expect_code(ns.root.promote(p, g).await, ErrorCode::NotQualified)
        .map_err(|e| format!("promote before qualification: {e}"))?;
    let evidence = w
        .client
        .command(Command::RegisterEvidence {
            pack: p,
            generation: g,
            candidate,
            kind: "org.openaevc.scenario.worker-log".into(),
            payload: Blob {
                media_type: "text/plain".into(),
                data: b"three keys written".to_vec(),
            },
            schema: None,
            sources: vec![],
            extension: None,
            payload_ref: None,
        })
        .await
        .c()?
        .result
        .digest
        .ok_or("evidence digest")?;
    let vd = w
        .client
        .command(Command::RunVerification {
            pack: p,
            generation: g,
            verifier: "kv.expect".into(),
            config: Some(json!({"key": "b", "value": "2"})),
            evidence: vec![evidence],
            rerun_of: None,
        })
        .await
        .c()?
        .result
        .digest
        .ok_or("verification digest")?;
    let vr: VerificationResult = object(
        ns.root
            .query(Query::GetVerification { digest: vd })
            .await
            .c()?,
    )?;
    ensure(
        vr.status == VerificationStatus::Pass,
        format!("verification {:?}", vr.status),
    )?;
    ensure(
        vr.candidate == candidate && vr.generation == g,
        "result bound to the candidate",
    )?;
    ensure(
        vr.provenance.caller == w.id,
        "verification caller is the worker",
    )?;
    ensure(
        vr.evidence.contains(&evidence),
        "verification names the registered evidence",
    )?;
    let (state, decision) = qualify(&ns.root, p, g).await?;
    ensure(
        state.as_deref() == Some("QUALIFIED"),
        format!("qualification {state:?}"),
    )?;
    ensure(
        decision.outcome == DecisionOutcome::Allow,
        "policy_decision ALLOW",
    )?;
    ensure(
        decision.policies.contains(&policy),
        "the mandatory policy decided",
    )?;
    expect_code(w.client.promote(p, g).await, ErrorCode::Forbidden)
        .map_err(|e| format!("worker promoting: {e}"))?;
    let promoted = ns.root.promote(p, g).await.c()?;
    let obj = ns.root.get_object(promoted).await.c()?;
    let pp: PromotedPack = obj.body().c()?;
    ensure(
        pp.candidate == candidate && pp.effects.len() == 3,
        format!("PromotedPack {} effects", pp.effects.len()),
    )?;
    ensure(
        pp.verifications.contains(&vd),
        "PromotedPack lists the verification",
    )?;

    // Authoritative facts: three effect.applied with full provenance.
    let applied = events_of(cx, &ns.root, "effect.applied").await?;
    ensure(
        applied.len() == 3,
        format!("{} effect.applied events", applied.len()),
    )?;
    let pack = ns.root.get_change_pack(p).await.c()?;
    for e in &pack.candidate_effects {
        let pv = &e.provenance;
        ensure(
            pv.actor == w.id
                && pv.caller == w.id
                && pv.pack == p
                && pv.generation == g
                && pv.execution == lease.execution
                && !pv.grants.is_empty()
                && pv.extension.is_some(),
            format!("incomplete provenance on {}", e.id),
        )?;
    }
    let denials = events_of(cx, &ns.root, "authorization.denied").await?;
    ensure(
        denials.len() >= 2,
        format!("worker denials audited ({})", denials.len()),
    )?;

    // Key-less re-signed retries are at-least-once (§5.6.3): a second envelope admits a duplicate.
    let r = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    pack_grant(cx, &ns, w.id, &WORKER_ACTIONS, &[r]).await?;
    let (lease, _) = start(cx, &ns.root, &w.client, r).await?;
    let one = submit_keyed(&w.client, &lease, kv_set("x", "1"), None)
        .await
        .c()?;
    let two = submit_keyed(&w.client, &lease, kv_set("x", "1"), None)
        .await
        .c()?;
    ensure(
        one.result.id != two.result.id
            && ns
                .root
                .get_change_pack(r)
                .await
                .c()?
                .candidate_effects
                .len()
                == 2,
        "a key-less re-signed retry is admitted again (documented duplicate behaviour)",
    )?;
    Ok(AFlow {
        ns,
        candidate,
        promoted,
        verification: vd,
    })
}

/// Scenario B (rev 2): iterative development. Attempt 1 fails `kv.expect`; reopen (new
/// generation); a new execution adds a compensating and a new effect; seal, PASS, qualify,
/// promote. Reuses MA-11.
pub async fn scenario_b(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    kv_expect_policy(&ns).await?;
    let w = cx.member(&ns).await?;
    let p = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let (grant1, _) = pack_grant(cx, &ns, w.id, &WORKER_ACTIONS, &[p]).await?;
    let (l1, g1) = start(cx, &ns.root, &w.client, p).await?;
    apply(&w.client, &l1, kv_set("limit", "10")).await?;
    w.client.complete_execution(&l1).await.c()?;
    let c1 = ns.root.seal(p, g1).await.c()?;
    let (fail_d, fail) = verify(&w.client, &ns.root, p, g1, "limit", "20").await?;
    ensure(
        fail.status == VerificationStatus::Fail,
        format!("attempt 1 must FAIL ({:?})", fail.status),
    )?;
    let (state, decision) = qualify(&ns.root, p, g1).await?;
    ensure(
        state.as_deref() != Some("QUALIFIED") && decision.outcome != DecisionOutcome::Allow,
        "a failing attempt never qualifies",
    )?;

    let g2 = ns
        .root
        .command(Command::ReopenChangePack {
            pack: p,
            expected_generation: g1,
            baseline_context: None,
        })
        .await
        .c()?
        .result
        .generation
        .ok_or("reopen generation")?;
    ensure(g2 == g1 + 1, "reopen starts a new generation")?;
    // A request prepared against the old generation, posted after the reopen.
    let wu = ns.root.add_work_unit(p, g2, TASK).await.c()?;
    let g3 = g2 + 1;
    expect_code(
        w.client
            .start_execution(cx.execution_request(p, g1, wu, &["kv.set"]))
            .await,
        ErrorCode::StaleGeneration,
    )
    .map_err(|e| format!("stale start: {e}"))?;
    // The completed attempt-1 execution cannot contribute to the new generation.
    expect_code(
        w.client.submit_effect(&l1, kv_set("late", "1")).await,
        ErrorCode::InvalidTransition,
    )
    .map_err(|e| format!("the completed generation-1 execution posting after the reopen: {e}"))?;
    let (_, l2) = w
        .client
        .start_execution(cx.execution_request(p, g3, wu, &["kv.set"]))
        .await
        .c()?;
    w.client.heartbeat(&l2).await.c()?;
    apply(&w.client, &l2, kv_set("limit", "20")).await?;
    apply(&w.client, &l2, kv_set("burst", "5")).await?;
    w.client.complete_execution(&l2).await.c()?;
    let c2 = ns.root.seal(p, g3).await.c()?;
    ensure(c2 != c1, "new candidate digest")?;
    // The generation-1 FAIL result cannot qualify generation 3.
    let (state, _) = qualify(&ns.root, p, g3).await?;
    ensure(
        state.as_deref() != Some("QUALIFIED"),
        "a generation-1 result qualified a later generation",
    )?;
    let (_, pass) = verify(&w.client, &ns.root, p, g3, "limit", "20").await?;
    ensure(pass.status == VerificationStatus::Pass, "attempt 2 passes")?;
    let (state, _) = qualify(&ns.root, p, g3).await?;
    ensure(
        state.as_deref() == Some("QUALIFIED"),
        format!("attempt 2 qualifies ({state:?})"),
    )?;
    let pack = ns.root.get_change_pack(p).await.c()?;
    let gens: Vec<u64> = pack
        .candidate_effects
        .iter()
        .map(|e| e.provenance.generation)
        .collect();
    ensure(
        gens == vec![g1, g3, g3],
        format!("carried effects keep their generations: {gens:?}"),
    )?;
    ns.root.promote(p, g3).await.c()?;
    // History: the generation-1 candidate and its FAIL result stay inspectable.
    let hist = ns.root.list_generations(p, None, None).await.c()?;
    let g1rec = hist["generations"]
        .as_array()
        .and_then(|a| a.iter().find(|g| g["generation"] == json!(g1)))
        .cloned()
        .ok_or_else(|| format!("generation {g1} missing from {hist}"))?;
    ensure(
        g1rec["candidate"] == json!(c1),
        format!("generation-1 candidate kept: {g1rec}"),
    )?;
    let old: VerificationResult = object(
        ns.root
            .query(Query::GetVerification { digest: fail_d })
            .await
            .c()?,
    )?;
    ensure(
        old.status == VerificationStatus::Fail && old.generation == g1,
        "FAIL result kept",
    )?;

    // A revoked generation-1 grant: the carried effect fails seal revalidation.
    let q = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let (gq, _) = pack_grant(cx, &ns, w.id, &WORKER_ACTIONS, &[q]).await?;
    let (lq, gq1) = start(cx, &ns.root, &w.client, q).await?;
    apply(&w.client, &lq, kv_set("k", "1")).await?;
    w.client.complete_execution(&lq).await.c()?;
    ns.root.seal(q, gq1).await.c()?;
    ns.root
        .command(Command::ReopenChangePack {
            pack: q,
            expected_generation: gq1,
            baseline_context: None,
        })
        .await
        .c()?;
    ns.root
        .command(Command::RevokeCapabilityGrant {
            grant: gq,
            reason: Some("scenario B".into()),
        })
        .await
        .c()?;
    expect_code(ns.root.seal(q, gq1 + 1).await, ErrorCode::CapabilityRevoked)
        .map_err(|e| format!("seal after revoking the generation-1 grant: {e}"))?;
    let _ = grant1;
    Ok(())
}

/// Scenario C (rev 2): two independent workers, two packs, disjoint keys; interleaved
/// executions; both promote; `CreateBaseline{P1, P2}`. Reuses MA-01, MA-35.
pub async fn scenario_c(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    let (w1, w2) = (cx.member(&ns).await?, cx.member(&ns).await?);
    let p1 = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let p2 = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let start_seq = cx
        .events(&ns.root)
        .await?
        .last()
        .map(|e| e.sequence)
        .unwrap_or(0);
    pack_grant(cx, &ns, w1.id, &WORKER_ACTIONS, &[p1]).await?;
    pack_grant(cx, &ns, w2.id, &WORKER_ACTIONS, &[p2]).await?;
    let (l1, g1) = start(cx, &ns.root, &w1.client, p1).await?;
    let (l2, g2) = start(cx, &ns.root, &w2.client, p2).await?;
    for i in 0..3 {
        let (a, b) = tokio::join!(
            apply(&w1.client, &l1, kv_set(&format!("w1/{i}"), "x")),
            apply(&w2.client, &l2, kv_set(&format!("w2/{i}"), "y")),
        );
        a?;
        b?;
    }
    w1.client.complete_execution(&l1).await.c()?;
    w2.client.complete_execution(&l2).await.c()?;
    let (d1, d2) = tokio::join!(cx.finish(&ns.root, p1, g1), cx.finish(&ns.root, p2, g2));
    let (d1, d2) = (d1?, d2?);
    let (_, baseline) = ns.root.create_baseline(vec![d1, d2], vec![]).await.c()?;
    let v = ns
        .root
        .query(Query::ValidateBaseline { digest: baseline })
        .await
        .c()?;
    ensure(v["valid"] == json!(true), format!("Baseline valid: {v}"))?;
    let events = cx.events(&ns.root).await?;
    ensure(
        events
            .windows(2)
            .all(|w| w[1].sequence == w[0].sequence + 1 && w[1].previous_hash == w[0].hash),
        "event sequence gap-free and chained",
    )?;
    ensure(
        !events
            .iter()
            .any(|e| e.sequence > start_seq && e.kind == "effect.rejected"),
        "no rejected effect for independent work",
    )
}

/// Scenario D (rev 2): conflicting workers. Two packs write one key to different terminal values;
/// both promote; the composite Baseline is refused by `kv.terminal-values`; two writers racing
/// the same `expected_generation` on one pack: one wins, the loser gets `STALE_GENERATION` with
/// no state change. The Baseline head does not ship (ADR 0024): its part is NOT_APPLICABLE and
/// not asserted. Reuses MA-02, MA-03.
pub async fn scenario_d(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    let (_, a) = cx.promote_kv(&ns.root, "limit", "10").await?;
    let (_, b) = cx.promote_kv(&ns.root, "limit", "20").await?;
    let e = expect_code(
        ns.root.create_baseline(vec![a, b], vec![]).await,
        ErrorCode::CompositionInvalid,
    )
    .map_err(|e| format!("composite of conflicting terminal values: {e}"))?;
    ensure(
        e.message.contains("terminal")
            || e.extension_error
                .as_ref()
                .is_some_and(|x| x.extension_id == crate::ctx::KV),
        format!("refused by kv.terminal-values: {}", e.message),
    )?;
    // Each pack alone is a valid Baseline.
    ns.root.create_baseline(vec![a], vec![]).await.c()?;
    ns.root.create_baseline(vec![b], vec![]).await.c()?;

    let m = cx.member(&ns).await?;
    cx.grant(&ns, m.id, &["changepack.*"]).await?;
    let p = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let before = ns.root.get_change_pack(p).await.c()?;
    let (r1, r2) = tokio::join!(
        ns.root.add_work_unit(p, 1, "org.openaevc.scenario.a"),
        m.client.add_work_unit(p, 1, "org.openaevc.scenario.b"),
    );
    let (ok, lost) = match (r1, r2) {
        (Ok(w), Err(e)) | (Err(e), Ok(w)) => (w, e),
        other => return Err(format!("exactly one structural write must win: {other:?}")),
    };
    ensure(
        lost.code == ErrorCode::StaleGeneration,
        format!("loser: {}", lost.code),
    )?;
    let after = ns.root.get_change_pack(p).await.c()?;
    ensure(
        after.generation == before.generation + 1
            && after.work_units.len() == 1
            && after.work_units[0].id == ok,
        "exactly the winner's change applied",
    )
}

/// Scenario E (rev 2): cancellation and lease expiry. Effects admitted before expiry or
/// cancellation stay; late effects are refused; a heartbeat naming a stale generation is
/// `STALE_GENERATION`; the failed-effect fact counts them (D10, M3). Reuses MA-33.
pub async fn scenario_e(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    let p = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    // Lease expiry.
    let (lease, g) = start(cx, &ns.root, &ns.root, p)
        .await
        .map_err(|e| format!("start (lease expiry part): {e}"))?;
    apply(&ns.root, &lease, kv_set("e/1", "1"))
        .await
        .map_err(|e| format!("effect before expiry: {e}"))?;
    let renewed = ns
        .root
        .heartbeat(&lease)
        .await
        .c()
        .map_err(|e| format!("renewing heartbeat: {e}"))?
        .result
        .lease
        .unwrap_or_else(|| lease.clone());
    expect_code(
        ns.root
            .command(Command::HeartbeatExecution {
                execution: lease.execution,
                lease: lease.id,
                generation: g - 1,
            })
            .await,
        ErrorCode::StaleGeneration,
    )
    .map_err(|e| format!("heartbeat with a stale generation: {e}"))?;
    cx.target.advance_past(renewed.expires_at).await;
    ns.root.query(Query::GetNamespace {}).await.c()?;
    let _ = ns
        .root
        .command(Command::CreateChangePack {
            spec: PackSpec::default(),
        })
        .await;
    expect_code(
        ns.root.submit_effect(&lease, kv_set("e/late", "1")).await,
        ErrorCode::ExecutionLost,
    )
    .map_err(|e| format!("effect after expiry: {e}"))?;
    let lost: Execution = from(
        ns.root
            .query(Query::GetExecution {
                execution: lease.execution,
            })
            .await
            .c()?,
    )?;
    ensure(
        lost.state == ExecutionState::Lost,
        format!("expired execution {:?}", lost.state),
    )?;
    ensure(
        !events_of(cx, &ns.root, "execution.lost").await?.is_empty(),
        "execution.lost recorded",
    )?;

    // Cancellation.
    let (l2, _) = start(cx, &ns.root, &ns.root, p)
        .await
        .map_err(|e| format!("start (cancellation part): {e}"))?;
    apply(&ns.root, &l2, kv_set("e/2", "2"))
        .await
        .map_err(|e| format!("effect before cancellation: {e}"))?;
    ns.root
        .command(Command::CancelExecution {
            execution: l2.execution,
            reason: Some("scenario E".into()),
        })
        .await
        .c()?;
    let late = ns
        .root
        .submit_effect(&l2, kv_set("e/after-cancel", "1"))
        .await;
    let code = late.as_ref().err().map(|e| e.code);
    ensure(
        matches!(
            code,
            Some(ErrorCode::InvalidTransition | ErrorCode::ExecutionLost)
        ),
        format!("effect after cancellation: {late:?}"),
    )?;
    ensure(
        !events_of(cx, &ns.root, "execution.cancelled")
            .await?
            .is_empty(),
        "execution.cancelled recorded",
    )?;

    let pack = ns.root.get_change_pack(p).await.c()?;
    let keys: Vec<&str> = pack
        .candidate_effects
        .iter()
        .map(|e| e.target.locator.as_str())
        .collect();
    ensure(
        keys == ["e/1", "e/2"],
        format!("earlier effects intact: {keys:?}"),
    )?;
    // D10 (M3): the runtime counts effects of unsuccessful executions as a fact.
    let g = pack.generation;
    ns.root.seal(p, g).await.c()?;
    let (_, decision) = qualify(&ns.root, p, g).await?;
    let f = |k: &str| decision.facts.get(k).cloned();
    ensure(
        f("candidate.effects.unsuccessful_execution") == Some(FactValue::Int(2))
            && f("candidate.effects.total") == Some(FactValue::Int(2)),
        format!("failed-effect facts: {:?}", decision.facts),
    )
}

/// Scenario F (rev 2): crash and retry. A crash at each §5.7 commit point (reopen, structural
/// change, seal, qualification, promotion, effect admission) followed by a restart; the identical
/// envelope retried replays the original receipt; the same effect key yields one effect; the
/// journal verifies and no pack is half-promoted. In-process the runtime is dropped and reopened
/// on its SQLite data root (a process restart at the commit boundary); against a daemon the
/// lifecycle controller kills it (SIGKILL). Without either the case is NOT_EXERCISED. Reuses
/// MA-07, MA-09.
pub async fn scenario_f(cx: &Ctx) -> CaseResult {
    crate::cases::scenarios_restart::scenario_f(cx).await
}

/// Scenario G (rev 2): imported external work. A second runtime (always an in-process reference
/// runtime with its own runtime key, whatever the target) produces a verified pack with a result
/// and evidence; those objects are imported into the target and stay inert. A CI principal
/// registers a claim there (class 3: origin `REGISTERED`, producer = CI); the claim alone does
/// not satisfy a verifier gate and never carries `origin = HOST_INVOCATION`; a client-supplied
/// origin is refused. Reuses `full.inert_imports`.
pub async fn scenario_g(cx: &Ctx) -> CaseResult {
    let other = Ctx::new(
        crate::target::Target::in_process(cx.target.extensions().map(|p| p.to_path_buf()), false)
            .c()?,
    );
    let a = other.namespace().await?;
    let b = cx.namespace().await?;
    other.setup_kv(&a).await?;
    cx.setup_kv(&b).await?;
    let pa = a.root.create_change_pack(PackSpec::default()).await.c()?;
    let ga = other
        .run_effects(&a.root, pa, vec![kv_set("k", "v")])
        .await?;
    let ca = a.root.seal(pa, ga).await.c()?;
    let (vd, _) = verify(&a.root, &a.root, pa, ga, "k", "v").await?;
    let ed = a
        .root
        .command(Command::RegisterEvidence {
            pack: pa,
            generation: ga,
            candidate: ca,
            kind: "org.openaevc.scenario.external-log".into(),
            payload: Blob {
                media_type: "text/plain".into(),
                data: b"built elsewhere".to_vec(),
            },
            schema: None,
            sources: vec![],
            extension: None,
            payload_ref: None,
        })
        .await
        .c()?
        .result
        .digest
        .ok_or("evidence digest")?;
    let before = cx.events(&b.root).await?.len();
    for d in [vd, ed] {
        let bytes = a.root.get_object(d).await.c()?.bytes().to_vec();
        b.root
            .command(Command::PutImmutableObject { digest: d, bytes })
            .await
            .c()?;
        b.root.get_object(d).await.c()?;
    }
    let kinds: Vec<String> = cx.events(&b.root).await?[before..]
        .iter()
        .map(|e| e.kind.clone())
        .collect();
    ensure(
        kinds.iter().all(|k| k == "object.imported"),
        format!("an import recorded more than the import: {kinds:?}"),
    )?;
    // In B: a pack gated by kv.expect; the imported result and evidence cannot qualify it.
    kv_expect_policy(&b).await?;
    let pb = b.root.create_change_pack(PackSpec::default()).await.c()?;
    let gb = cx.run_effects(&b.root, pb, vec![kv_set("k", "v")]).await?;
    let cb = b.root.seal(pb, gb).await.c()?;
    let ci = cx.member(&b).await?;
    cx.grant(&b, ci.id, &["evidence.append"]).await?;
    let claim = ci
        .client
        .command(Command::RegisterEvidence {
            pack: pb,
            generation: gb,
            candidate: cb,
            kind: "org.openaevc.scenario.ci-claim".into(),
            payload: Blob {
                media_type: "application/json".into(),
                data: br#"{"kv.expect":"PASS"}"#.to_vec(),
            },
            schema: None,
            sources: vec![NodeRef::Digest(vd)],
            extension: None,
            payload_ref: None,
        })
        .await
        .c()?
        .result
        .digest
        .ok_or("claim digest")?;
    let ev: Evidence = object(
        b.root
            .query(Query::GetEvidence { digest: claim })
            .await
            .c()?,
    )?;
    ensure(
        ev.origin == Some(EvidenceOrigin::Registered) && ev.producer == ci.id,
        format!("the claim is class 3 (REGISTERED) with producer = CI: {ev:?}"),
    )?;
    let (state, decision) = qualify(&b.root, pb, gb).await?;
    ensure(
        state.as_deref() != Some("QUALIFIED") && decision.outcome != DecisionOutcome::Allow,
        "an imported result or a claim satisfied the verifier gate",
    )?;
    expect_code(b.root.promote(pb, gb).await, ErrorCode::NotQualified)?;
    client_origin_refused(cx, &ci, b.id, pb, gb, cb).await
}

/// Scenario H (rev 2): malicious evidence. Forged facts from the fact-forger fixture (contract
/// 0.1 and 0.2 variants are the `policy.reserved_facts*` cases, run here again), evidence for a
/// stale candidate or another pack, and a client-supplied `origin` are all refused; the
/// qualification stays DENY and promotion is impossible. Reuses MA-38.
pub async fn scenario_h(cx: &Ctx) -> CaseResult {
    crate::cases::extension::reserved_facts(cx)
        .await
        .map_err(|e| format!("policy.reserved_facts: {e}"))?;
    crate::cases::extension::reserved_prefix_owner(cx)
        .await
        .map_err(|e| format!("policy.reserved_prefix_owner: {e}"))?;
    crate::cases::extension::fact_collision(cx)
        .await
        .map_err(|e| format!("policy.fact_collision: {e}"))?;
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    kv_expect_policy(&ns).await?;
    let hostile = cx.member(&ns).await?;
    let p = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let q = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    pack_grant(cx, &ns, hostile.id, &WORKER_ACTIONS, &[p, q]).await?;
    let (l, g) = start(cx, &ns.root, &hostile.client, p).await?;
    apply(&hostile.client, &l, kv_set("k", "1")).await?;
    hostile.client.complete_execution(&l).await.c()?;
    let c1 = ns.root.seal(p, g).await.c()?;
    ns.root
        .command(Command::ReopenChangePack {
            pack: p,
            expected_generation: g,
            baseline_context: None,
        })
        .await
        .c()?;
    let c2 = ns.root.seal(p, g + 1).await.c()?;
    let blob = || Blob {
        media_type: "text/plain".into(),
        data: b"forged".to_vec(),
    };
    let ev = |pack, generation, candidate| Command::RegisterEvidence {
        pack,
        generation,
        candidate,
        kind: "org.openaevc.scenario.forged".into(),
        payload: blob(),
        schema: None,
        sources: vec![],
        extension: None,
        payload_ref: None,
    };
    // Evidence for the stale candidate, and for another pack's subject.
    expect_code(
        hostile.client.command(ev(p, g, c1)).await,
        ErrorCode::EvidenceInvalid,
    )
    .map_err(|e| format!("stale-candidate evidence: {e}"))?;
    expect_code(
        hostile.client.command(ev(q, 1, c2)).await,
        ErrorCode::EvidenceInvalid,
    )
    .map_err(|e| format!("another pack's evidence: {e}"))?;
    client_origin_refused(cx, &hostile, ns.id, p, g + 1, c2).await?;
    let audited = events_of(cx, &ns.root, "evidence.registered").await?;
    ensure(audited.is_empty(), "no forged evidence recorded")?;
    let (state, decision) = qualify(&ns.root, p, g + 1).await?;
    ensure(
        state.as_deref() != Some("QUALIFIED") && decision.outcome == DecisionOutcome::Deny,
        format!("qualification stays DENY: {state:?} {:?}", decision.outcome),
    )?;
    expect_code(ns.root.promote(p, g + 1).await, ErrorCode::NotQualified).map(drop)
}

/// Scenario I (rev 2): stale candidate verification. Through verification as in A, then reopen →
/// new effect → seal → RefreshQualification with only the old result: DENY, promotion
/// `NOT_QUALIFIED`; replaying the old accepted command returns the original receipt only.
/// Reuses MA-11, MA-18.
pub async fn scenario_i(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    kv_expect_policy(&ns).await?;
    let p = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let g = cx.run_effects(&ns.root, p, vec![kv_set("k", "1")]).await?;
    let c1 = ns.root.seal(p, g).await.c()?;
    // The verification envelope is kept to replay it later (MA-18).
    let venv = cx.envelope_value(
        &ns.root_key,
        ns.root_id,
        Some(ns.id),
        Command::RunVerification {
            pack: p,
            generation: g,
            verifier: "kv.expect".into(),
            config: Some(json!({"key": "k", "value": "1"})),
            evidence: vec![],
            rerun_of: None,
        },
    )?;
    let first = cx.target.command_value(venv.clone()).await.c()?;
    let (state, _) = qualify(&ns.root, p, g).await?;
    ensure(
        state.as_deref() == Some("QUALIFIED"),
        "qualifies before the reopen",
    )?;
    ns.root
        .command(Command::ReopenChangePack {
            pack: p,
            expected_generation: g,
            baseline_context: None,
        })
        .await
        .c()?;
    let g2 = cx.run_effects(&ns.root, p, vec![kv_set("k2", "2")]).await?;
    let c2 = ns.root.seal(p, g2).await.c()?;
    ensure(c2 != c1, "new candidate digest")?;
    let (state, decision) = qualify(&ns.root, p, g2).await?;
    ensure(
        state.as_deref() != Some("QUALIFIED") && decision.outcome == DecisionOutcome::Deny,
        format!("the old result qualified the new candidate: {state:?}"),
    )?;
    expect_code(ns.root.promote(p, g2).await, ErrorCode::NotQualified)?;
    let events = cx.events(&ns.root).await?.len();
    let replay = cx.target.command_value(venv).await.c()?;
    ensure(
        replay == first,
        "a replayed accepted command returns its original receipt",
    )?;
    ensure(
        cx.events(&ns.root).await?.len() == events,
        "a replay records nothing new",
    )?;
    let (state, _) = qualify(&ns.root, p, g2).await?;
    ensure(
        state.as_deref() != Some("QUALIFIED"),
        "a replay authorized the new candidate",
    )
}

/// Scenario J (rev 2): concurrent qualification and promotion. Two promoters race on a qualified
/// pack (exactly one PromotedPack; the second `IMMUTABLE_OBJECT`); a mandatory policy registered
/// between qualification and promotion denies (`POLICY_DENIED`); a promoter whose grant is
/// revoked gets `CAPABILITY_REVOKED`. Reuses MA-12, MA-36.
pub async fn scenario_j(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    let (m1, m2) = (cx.member(&ns).await?, cx.member(&ns).await?);
    let (gm1, _) = cx
        .grant(&ns, m1.id, &["changepack.promote", "namespace.read"])
        .await?;
    cx.grant(&ns, m2.id, &["changepack.promote", "namespace.read"])
        .await?;
    // A sealed and qualified pack; `verified` runs `kv.expect` first (needed once the late
    // mandatory policy exists).
    let ready = |key: &'static str, verified: bool| {
        let root = ns.root.clone();
        async move {
            let p = root.create_change_pack(PackSpec::default()).await.c()?;
            let g = cx.run_effects(&root, p, vec![kv_set(key, "1")]).await?;
            root.seal(p, g).await.c()?;
            if verified {
                verify(&root, &root, p, g, key, "1").await?;
            }
            let (state, _) = qualify(&root, p, g).await?;
            ensure(
                state.as_deref() == Some("QUALIFIED"),
                format!("{key} qualified: {state:?}"),
            )?;
            Ok::<_, String>((p, g))
        }
    };
    // Concurrent promoters.
    let (p, g) = ready("j/1", false).await?;
    let (r1, r2) = tokio::join!(m1.client.promote(p, g), m2.client.promote(p, g));
    let (won, lost) = match (r1, r2) {
        (Ok(d), Err(e)) | (Err(e), Ok(d)) => (d, e),
        other => return Err(format!("exactly one promotion must win: {other:?}")),
    };
    ensure(
        lost.code == ErrorCode::ImmutableObject,
        format!("second promote: {} {}", lost.code, lost.message),
    )?;
    let promoted = events_of(cx, &ns.root, "changepack.promoted").await?;
    ensure(
        promoted
            .iter()
            .filter(|e| e.subjects.contains(&p.to_string()))
            .count()
            == 1,
        "exactly one PromotedPack",
    )?;
    ns.root.get_object(won).await.c()?;

    // A mandatory policy registered between qualification and promotion.
    let (p, g) = ready("j/2", false).await?;
    let doc: PolicyDocument = from(json!({
        "name": "org.openaevc.scenario.late-gate",
        "rules": [{"id": "needs-expect", "expr": {"verifier": {"kind": "kv.expect", "status": "PASS"}}}]
    }))?;
    ns.root
        .command(Command::RegisterPolicy {
            document: doc,
            mandatory: true,
        })
        .await
        .c()?;
    expect_code(m1.client.promote(p, g).await, ErrorCode::PolicyDenied)
        .map_err(|e| format!("promotion under the new policy: {e}"))?;

    // The promoter's grant revoked after qualification.
    let (p, g) = ready("j/3", true).await?;
    ns.root
        .command(Command::RevokeCapabilityGrant {
            grant: gm1,
            reason: Some("scenario J".into()),
        })
        .await
        .c()?;
    expect_code(m1.client.promote(p, g).await, ErrorCode::CapabilityRevoked)
        .map_err(|e| format!("revoked promoter: {e}"))?;
    m2.client.promote(p, g).await.c().map(drop)
}

/// A grant from `issuer` (a non-root member) delegated from `parent`, with `aevc.packs`.
#[allow(clippy::too_many_arguments)]
async fn delegate(
    cx: &Ctx,
    ns: &Ns,
    issuer: &Member,
    subject: PrincipalId,
    actions: &[&str],
    packs: &[PackId],
    parent: (Digest, &GrantBody),
    depth: u32,
) -> Result<ProtocolResult<Digest>, String> {
    let mut b = cx.grant_body(ns.id, issuer.id, subject, actions, Some(parent.0), depth);
    b.not_before = parent.1.not_before;
    b.expires_at = parent.1.expires_at;
    let mut ids: Vec<String> = packs.iter().map(|p| p.to_string()).collect();
    ids.sort();
    b.constraints.insert("aevc.packs".into(), json!(ids));
    Ok(issuer.client.issue_grant(b).await)
}

type ProtocolResult<T> = Result<T, ProtocolError>;

/// "Acting on" a pack: a structural change (`changepack.mutate`) at its current generation.
async fn act(root: &Client, who: &Client, pack: PackId) -> ProtocolResult<WorkUnitId> {
    let g = root.get_change_pack(pack).await?.generation;
    who.add_work_unit(pack, g, TASK).await
}

/// Scenario P (rev 2): attenuation and revocation. Root → delegator (`aevc.packs=[P1, P2]`,
/// depth 1) → worker (`[P1]`). The worker acting on P2 → `FORBIDDEN`; a superset delegation
/// `[P1, P3]` is refused at issue (`FORBIDDEN`, chain validation), by the worker and by the
/// delegator; acting after expiry → `CAPABILITY_EXPIRED`; after the delegator's grant is revoked
/// both the delegator and the worker get `CAPABILITY_REVOKED`. Denials are audited
/// (`authorization.denied`). Reuses MA-12.
pub async fn scenario_p(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let (delegator, worker, late) = (
        cx.member(&ns).await?,
        cx.member(&ns).await?,
        cx.member(&ns).await?,
    );
    let [p1, p2, p3] = [
        ns.root.create_change_pack(PackSpec::default()).await.c()?,
        ns.root.create_change_pack(PackSpec::default()).await.c()?,
        ns.root.create_change_pack(PackSpec::default()).await.c()?,
    ];
    let actions = ["changepack.mutate"];
    let mut pb = cx.grant_body(ns.id, ns.root_id, delegator.id, &actions, None, 1);
    let mut both: Vec<String> = [p1, p2].iter().map(|p| p.to_string()).collect();
    both.sort();
    pb.constraints.insert("aevc.packs".into(), json!(both));
    let parent_id = pb.id;
    let parent = ns.root.issue_grant(pb.clone()).await.c()?;
    // Issuing is not pack-addressed, so an `aevc.packs` grant never authorizes it
    // (AEVC-CAP-0009): the delegator may issue through a separate grant, while every grant it
    // issues chains to (and is attenuated by) its pack-scoped one.
    cx.grant(&ns, delegator.id, &["grant.issue"]).await?;
    let denied_before = events_of(cx, &ns.root, "authorization.denied").await?.len();

    let wg = delegate(
        cx,
        &ns,
        &delegator,
        worker.id,
        &["changepack.mutate"],
        &[p1],
        (parent, &pb),
        0,
    )
    .await?
    .c()?;
    act(&ns.root, &worker.client, p1).await.c()?;
    act(&ns.root, &delegator.client, p2).await.c()?;
    expect_code(
        act(&ns.root, &worker.client, p2).await,
        ErrorCode::Forbidden,
    )
    .map_err(|e| format!("worker on P2: {e}"))?;
    // Superset delegations, refused at issue.
    expect_code(
        delegate(
            cx,
            &ns,
            &worker,
            late.id,
            &["changepack.mutate"],
            &[p1, p3],
            (wg, &pb),
            0,
        )
        .await?,
        ErrorCode::Forbidden,
    )
    .map_err(|e| format!("worker delegating [P1, P3]: {e}"))?;
    expect_code(
        delegate(
            cx,
            &ns,
            &delegator,
            late.id,
            &["changepack.mutate"],
            &[p1, p3],
            (parent, &pb),
            0,
        )
        .await?,
        ErrorCode::Forbidden,
    )
    .map_err(|e| format!("delegator delegating [P1, P3]: {e}"))?;
    expect_code(act(&ns.root, &late.client, p1).await, ErrorCode::Forbidden)
        .map_err(|e| format!("a refused delegation authorized its subject: {e}"))?;

    // Expiry: a short-lived delegated grant.
    let mut short = cx.grant_body(
        ns.id,
        delegator.id,
        late.id,
        &["changepack.mutate"],
        Some(parent),
        0,
    );
    short.not_before = pb.not_before;
    short.expires_at = cx.target.now().plus_millis(3_000);
    short
        .constraints
        .insert("aevc.packs".into(), json!([p1.to_string()]));
    delegator.client.issue_grant(short.clone()).await.c()?;
    act(&ns.root, &late.client, p1).await.c()?;
    cx.target.advance_past(short.expires_at).await;
    expect_code(
        act(&ns.root, &late.client, p1).await,
        ErrorCode::CapabilityExpired,
    )
    .map_err(|e| format!("acting after expiry: {e}"))?;

    // Revocation of the delegator's grant: the delegator and the worker below it.
    ns.root
        .command(Command::RevokeCapabilityGrant {
            grant: parent_id,
            reason: Some("scenario P".into()),
        })
        .await
        .c()?;
    expect_code(
        act(&ns.root, &delegator.client, p1).await,
        ErrorCode::CapabilityRevoked,
    )
    .map_err(|e| format!("delegator after revocation: {e}"))?;
    expect_code(
        act(&ns.root, &worker.client, p1).await,
        ErrorCode::CapabilityRevoked,
    )
    .map_err(|e| format!("worker after revocation: {e}"))?;
    let denied = events_of(cx, &ns.root, "authorization.denied").await?;
    ensure(
        denied.len() >= denied_before + 4,
        format!("denials audited: {} new", denied.len() - denied_before),
    )
}

/// Scenario R (rev 2): replay and idempotency, with A in progress. The identical accepted
/// command returns its receipt; a stale command → `REPLAY_DETECTED`; a re-signed retry with the
/// same effect key → the same effect; a different payload with the same key → `CONFLICT`; an old
/// request ID beyond the retention horizon → `REPLAY_DETECTED{outcome_unknown}`. No duplicate
/// fact. Reuses MA-07, MA-08.
pub async fn scenario_r(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    let p = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let (lease, _) = start(cx, &ns.root, &ns.root, p).await?;
    let submit = |effect: EffectProposal| Command::SubmitEffectProposal {
        execution: lease.execution,
        lease: lease.id,
        effect,
        idempotency_key: Some("r-1".into()),
    };
    let env = cx.envelope_value(
        &ns.root_key,
        ns.root_id,
        Some(ns.id),
        submit(kv_set("r", "1")),
    )?;
    let first = cx.target.command_value(env.clone()).await.c()?;
    let events = cx.events(&ns.root).await?;
    ensure(
        cx.target.command_value(env).await.c()? == first,
        "identical envelope → original receipt",
    )?;
    ensure(
        cx.events(&ns.root).await? == events,
        "an identical replay recorded something",
    )?;

    let now_ms = cx.target.now().unix_nanos() / 1_000_000;
    let body = serde_json::to_value(submit(kv_set("r", "1"))).map_err(|e| e.to_string())?;
    let hour = 3_600_000_000_000i128;
    let stale = cx.signed_value(&ns.root_key, ns.root_id, Some(ns.id), body.clone(), |v| {
        v["issued_at"] = json!(Timestamp::from_unix_nanos(
            cx.target.now().unix_nanos() - hour
        ));
        v["request_id"] = json!(crate::cases::authority::request_id_at(now_ms - 3_600_000));
    });
    expect_code(
        cx.target.command_value(stale).await,
        ErrorCode::ReplayDetected,
    )
    .map_err(|e| format!("stale command: {e}"))?;

    ns.root.heartbeat(&lease).await.c()?;
    let resigned = ns.root.command(submit(kv_set("r", "1"))).await.c()?;
    ensure(
        resigned.result.id == first.result.id,
        "re-signed retry with the same key → same effect",
    )?;
    expect_code(
        ns.root.command(submit(kv_set("r", "2"))).await,
        ErrorCode::Conflict,
    )
    .map_err(|e| format!("different payload, same key: {e}"))?;

    let old = cx.signed_value(&ns.root_key, ns.root_id, Some(ns.id), body, |v| {
        v["request_id"] = json!(crate::cases::authority::request_id_at(
            now_ms - 8 * 24 * 3_600_000
        ))
    });
    let e = expect_code(
        cx.target.command_value(old).await,
        ErrorCode::ReplayDetected,
    )
    .map_err(|e| format!("request ID beyond the horizon: {e}"))?;
    ensure(
        e.outcome_unknown && !e.retryable,
        "beyond R: outcome_unknown, not retryable",
    )?;

    let pack = ns.root.get_change_pack(p).await.c()?;
    let applied = events_of(cx, &ns.root, "effect.applied").await?.len();
    ensure(
        pack.candidate_effects.len() == 1 && applied == 1,
        format!(
            "no duplicate facts: {} effects, {applied} effect.applied",
            pack.candidate_effects.len()
        ),
    )
}

/// One scenario of L's set, by letter.
async fn l_member(letter: char, cx: &Ctx) -> CaseResult {
    match letter {
        'a' => scenario_a(cx).await,
        'b' => scenario_b(cx).await,
        'e' => scenario_e(cx).await,
        'h' => scenario_h(cx).await,
        'p' => scenario_p(cx).await,
        _ => scenario_r(cx).await,
    }
}

/// Scenario L (rev 2): remote/in-process equivalence. Scenarios A, B, E, H, P and R run on the
/// target and on a fresh in-process reference runtime, each with every client call traced
/// (`target::traced`: receipts, states, generations, event counts, error codes and fields,
/// event kinds and pack states, with identifiers and times removed). Each scenario must pass on
/// both, and the two traces must be identical, call by call. Against a daemon this compares the
/// remote implementation with the in-process reference; in-process it compares two stores.
/// Reuses `transport.semantics`.
pub async fn scenario_l(cx: &Ctx) -> CaseResult {
    use crate::target::{traced, Target, Trace};
    let ext = cx.target.extensions().map(|p| p.to_path_buf());
    let reference = Ctx::new(Target::in_process(ext, false).c()?);
    for letter in ['a', 'b', 'e', 'h', 'p', 'r'] {
        let (on_target, on_reference) = (Trace::default(), Trace::default());
        traced(on_target.clone(), l_member(letter, cx))
            .await
            .map_err(|e| format!("scenario {letter} on the target: {e}"))?;
        traced(on_reference.clone(), l_member(letter, &reference))
            .await
            .map_err(|e| format!("scenario {letter} on the reference: {e}"))?;
        let (t, r) = (
            on_target.lock().map_err(|e| e.to_string())?.clone(),
            on_reference.lock().map_err(|e| e.to_string())?.clone(),
        );
        ensure(
            t.len() > 10,
            format!("scenario {letter}: only {} calls traced", t.len()),
        )?;
        if let Some(i) = (0..t.len().max(r.len())).find(|i| t.get(*i) != r.get(*i)) {
            return Err(format!(
                "scenario {letter} diverges at call {i} of {}/{}: target {} vs reference {}",
                t.len(),
                r.len(),
                t.get(i).map_or("(none)".into(), |v| v.to_string()),
                r.get(i).map_or("(none)".into(), |v| v.to_string()),
            ));
        }
    }
    Ok(())
}
