//! Step 7i: the owner decisions DEV-18 (a)–(i) and DEV-19 as exact-code conformance cases.
//! They run in-process and against a remote daemon; time passes through `advance_past`.

use openaevc::protocol::*;
use openaevc_sdk::{OpenAevcClient, TypedClient};
use serde_json::json;

use crate::ctx::{ensure, expect_code, kv_set, Check, Ctx, Member, Ns};
use crate::CaseResult;

/// Long enough to issue and use under load, short enough to wait out remotely.
const SHORT_MS: u64 = 30_000;

async fn revoke(ns: &Ns, g: GrantId) -> CaseResult {
    ns.root
        .command(Command::RevokeCapabilityGrant {
            grant: g,
            reason: None,
        })
        .await
        .c()
        .map(drop)
}

async fn issue_short(
    cx: &Ctx,
    ns: &Ns,
    m: &Member,
    actions: &[&str],
) -> Result<(GrantId, Timestamp), String> {
    let mut b = cx.grant_body(ns.id, ns.root_id, m.id, actions, None, 2);
    b.expires_at = cx.target.now().plus_millis(SHORT_MS);
    let (id, at) = (b.id, b.expires_at);
    ns.root.issue_grant(b).await.c()?;
    Ok((id, at))
}

async fn create(m: &Member) -> openaevc_sdk::Result<PackId> {
    m.client.create_change_pack(PackSpec::default()).await
}

async fn execution(c: &crate::Client, exe: ExecutionId) -> Result<Execution, String> {
    serde_json::from_value(c.query(Query::GetExecution { execution: exe }).await.c()?)
        .map_err(|e| e.to_string())
}

/// AEVC-CAP-0010 (DEV-18 (a)): expiry before revocation before a generic denial.
pub async fn failure_precedence(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let both = cx.member(&ns).await?; // one revoked chain, one expired chain
    let single = cx.member(&ns).await?; // one chain, expired and revoked
    let revoked = cx.member(&ns).await?; // one revoked chain only
    let none = cx.member(&ns).await?; // lapsed grants for other actions only
    let (r, _) = cx.grant(&ns, both.id, &["changepack.create"]).await?;
    revoke(&ns, r).await?;
    let (_, until) = issue_short(cx, &ns, &both, &["changepack.create"]).await?;
    let (s, _) = issue_short(cx, &ns, &single, &["changepack.create"]).await?;
    revoke(&ns, s).await?;
    let (r2, _) = cx.grant(&ns, revoked.id, &["changepack.create"]).await?;
    revoke(&ns, r2).await?;
    issue_short(cx, &ns, &none, &["baseline.create"]).await?;
    let (o, _) = cx.grant(&ns, none.id, &["policy.register"]).await?;
    revoke(&ns, o).await?;
    cx.target.advance_past(until).await;
    expect_code(create(&both).await, ErrorCode::CapabilityExpired)?;
    expect_code(create(&single).await, ErrorCode::CapabilityExpired)?;
    expect_code(create(&revoked).await, ErrorCode::CapabilityRevoked)?;
    let e = expect_code(create(&none).await, ErrorCode::Forbidden)?;
    ensure(
        e.missing_action.as_deref() == Some("changepack.create"),
        format!("missing_action: {:?}", e.missing_action),
    )
}

/// AEVC-CAP-0012 (DEV-18 (b)) and AEVC-CAP-0005 (DEV-18 (d)).
pub async fn delegation_codes(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let alice = cx.member(&ns).await?;
    let bob = cx.member(&ns).await?;
    let parent = cx.grant_body(
        ns.id,
        ns.root_id,
        alice.id,
        &["grant.issue", "changepack.*"],
        None,
        2,
    );
    let (pid, pexp) = (parent.id, parent.expires_at);
    let pd = ns.root.issue_grant(parent).await.c()?;
    let child = |actions: &[&str], depth: u32| {
        let mut b = cx.grant_body(ns.id, alice.id, bob.id, actions, Some(pd), depth);
        b.expires_at = Timestamp::from_unix_nanos(pexp.unix_nanos() - 60_000_000_000);
        b
    };
    alice
        .client
        .issue_grant(child(&["changepack.create"], 1))
        .await
        .c()?;
    expect_code(
        alice
            .client
            .issue_grant(child(&["baseline.create"], 1))
            .await,
        ErrorCode::Forbidden,
    )?;
    expect_code(
        alice
            .client
            .issue_grant(child(&["changepack.create"], 2))
            .await,
        ErrorCode::Forbidden,
    )?;
    let mut outlives = child(&["changepack.create"], 1);
    outlives.expires_at = pexp.plus_millis(60_000);
    expect_code(
        alice.client.issue_grant(outlives).await,
        ErrorCode::Forbidden,
    )?;
    expect_code(
        alice.client.issue_grant(child(&[], 1)).await,
        ErrorCode::InvalidArgument,
    )?;
    let mut unknown = child(&["changepack.create"], 1);
    unknown
        .constraints
        .insert("org.example.max".into(), json!(1));
    expect_code(
        alice.client.issue_grant(unknown).await,
        ErrorCode::InvalidArgument,
    )?;
    // Repeated revocation.
    revoke(&ns, pid).await?;
    expect_code(
        ns.root
            .command(Command::RevokeCapabilityGrant {
                grant: pid,
                reason: None,
            })
            .await,
        ErrorCode::AlreadyExists,
    )?;
    expect_code(
        bob.client
            .command(Command::RevokeCapabilityGrant {
                grant: pid,
                reason: None,
            })
            .await,
        ErrorCode::Forbidden,
    )
    .map(drop)
}

/// AEVC-CAP-0011 (DEV-18 (c)): the recorded chain is revalidated; another valid chain is
/// never substituted.
pub async fn recorded_chain(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    let m = cx.member(&ns).await?;
    let (ga, da) = cx.grant(&ns, m.id, &["*"]).await?;
    let (gb, db) = cx.grant(&ns, m.id, &["*"]).await?;
    let pack = m.client.create_change_pack(PackSpec::default()).await.c()?;
    let g = cx
        .run_effects(&m.client, pack, vec![kv_set("chain/a", "1")])
        .await?;
    let p = m.client.get_change_pack(pack).await.c()?;
    let recorded = p
        .candidate_effects
        .first()
        .ok_or("no effect")?
        .provenance
        .grants
        .clone();
    let used = if recorded == vec![da] {
        ga
    } else if recorded == vec![db] {
        gb
    } else {
        return Err(format!("recorded chain {recorded:?} is neither grant"));
    };
    revoke(&ns, used).await?;
    let e = expect_code(ns.root.seal(pack, g).await, ErrorCode::CapabilityRevoked)?;
    ensure(
        e.object_ids
            .contains(&p.candidate_effects[0].id.to_string()),
        "the effect is listed",
    )
}

/// AEVC-ACG-0004 (DEV-18 (h)).
pub async fn duplicate_edge(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let a = ns.root.add_work_unit(pack, 1, "org.x.t").await.c()?;
    let b = ns.root.add_work_unit(pack, 2, "org.x.t").await.c()?;
    let edge = |g| Command::AddActiveDependency {
        pack,
        expected_generation: g,
        from: b.into(),
        to: a.into(),
        kind: ActiveEdgeKind::DependsOn,
        annotations: Default::default(),
    };
    ns.root.command(edge(3)).await.c()?;
    expect_code(ns.root.command(edge(4)).await, ErrorCode::AlreadyExists)?;
    let g = ns.root.get_change_pack(pack).await.c()?.generation;
    ensure(g == 4, format!("no new generation: {g}"))
}

/// AEVC-LIFE-0006 (DEV-18 (e), (f)): quarantine fences live work and refuses mutations.
pub async fn quarantine_fence(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    ns.root
        .command(Command::RegisterProvider {
            provider: crate::ctx::provider(ns.root_id, false),
        })
        .await
        .c()?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let wu = ns.root.add_work_unit(pack, 1, "org.x.t").await.c()?;
    let wu2 = ns.root.add_work_unit(pack, 2, "org.x.t").await.c()?;
    let (exe, lease) = ns
        .root
        .start_execution(cx.execution_request(pack, 3, wu, &[]))
        .await
        .c()?;
    ns.root
        .command(Command::QuarantineChangePack {
            pack,
            reason: "incident".into(),
        })
        .await
        .c()?;
    let e = execution(&ns.root, exe).await?;
    ensure(
        e.state == ExecutionState::Cancelled,
        format!("fenced: {:?}", e.state),
    )?;
    expect_code(ns.root.heartbeat(&lease).await, ErrorCode::Quarantined)?;
    expect_code(
        ns.root.complete_execution(&lease).await,
        ErrorCode::Quarantined,
    )?;
    expect_code(
        ns.root.add_work_unit(pack, 3, "org.x.t").await,
        ErrorCode::Quarantined,
    )?;
    expect_code(
        ns.root
            .start_execution(cx.execution_request(pack, 3, wu2, &[]))
            .await,
        ErrorCode::Quarantined,
    )?;
    ns.root
        .command(Command::ReleaseQuarantine { pack })
        .await
        .c()?;
    expect_code(
        ns.root.heartbeat(&lease).await,
        ErrorCode::InvalidTransition,
    )?;
    // A sealed pack under quarantine: no verification, qualification or promotion.
    let sealed = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    ns.root.seal(sealed, 1).await.c()?;
    ns.root
        .command(Command::QuarantineChangePack {
            pack: sealed,
            reason: "incident".into(),
        })
        .await
        .c()?;
    expect_code(
        ns.root.refresh_qualification(sealed, 1).await,
        ErrorCode::Quarantined,
    )?;
    expect_code(ns.root.promote(sealed, 1).await, ErrorCode::Quarantined).map(drop)
}

/// AEVC-LIFE-0006 (DEV-19) and AEVC-LIFE-0005: an authorized abandon of a quarantined pack is
/// terminal; an unauthorized principal cannot abandon it.
pub async fn quarantined_abandon(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let m = cx.member(&ns).await?;
    cx.grant(&ns, m.id, &["namespace.read", "changepack.mutate"])
        .await?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    ns.root
        .command(Command::QuarantineChangePack {
            pack,
            reason: "incident".into(),
        })
        .await
        .c()?;
    let abandon = Command::AbandonChangePack {
        pack,
        expected_generation: 1,
    };
    let e = expect_code(
        m.client.command(abandon.clone()).await,
        ErrorCode::Forbidden,
    )?;
    ensure(
        e.missing_action.as_deref() == Some("changepack.abandon"),
        "missing_action",
    )?;
    let r = ns.root.command(abandon).await.c()?;
    ensure(r.result.state.as_deref() == Some("ABANDONED"), "abandoned")?;
    expect_code(
        ns.root.command(Command::ReleaseQuarantine { pack }).await,
        ErrorCode::InvalidTransition,
    )?;
    expect_code(ns.root.promote(pack, 1).await, ErrorCode::InvalidTransition).map(drop)
}

/// AEVC-EXE-0001/0002 (DEV-18 (i)): scope authorization before any pack-state error.
pub async fn admission_precedence(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    let starter = cx.member(&ns).await?; // execution.start, no kv.write
    let stranger = cx.member(&ns).await?; // no execution.start
    cx.grant(&ns, starter.id, &["execution.start", "namespace.read"])
        .await?;
    cx.grant(&ns, stranger.id, &["namespace.read"]).await?;
    let sealed = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let ws = ns.root.add_work_unit(sealed, 1, "org.x.t").await.c()?;
    ns.root.seal(sealed, 2).await.c()?;
    let quar = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let wq = ns.root.add_work_unit(quar, 1, "org.x.t").await.c()?;
    ns.root
        .command(Command::QuarantineChangePack {
            pack: quar,
            reason: "x".into(),
        })
        .await
        .c()?;
    let kv = ["kv.set"];
    for (p, wu) in [(sealed, ws), (quar, wq)] {
        let e = expect_code(
            starter
                .client
                .start_execution(cx.execution_request(p, 2, wu, &kv))
                .await,
            ErrorCode::Forbidden,
        )?;
        ensure(
            e.missing_action.as_deref() == Some("kv.write"),
            format!("{p}: {:?}", e.missing_action),
        )?;
        let e = expect_code(
            stranger
                .client
                .start_execution(cx.execution_request(p, 2, wu, &kv))
                .await,
            ErrorCode::Forbidden,
        )?;
        ensure(
            e.missing_action.as_deref() == Some("execution.start"),
            format!("{p}: {:?}", e.missing_action),
        )?;
    }
    // Authorized callers then meet the ordered admission checks.
    expect_code(
        ns.root
            .start_execution(cx.execution_request(sealed, 2, ws, &kv))
            .await,
        ErrorCode::InvalidTransition,
    )?;
    expect_code(
        ns.root
            .start_execution(cx.execution_request(quar, 2, wq, &kv))
            .await,
        ErrorCode::Quarantined,
    )
    .map(drop)
}

/// AEVC-EXE-0004/0006 (DEV-18 (g)): a LOST execution is EXECUTION_LOST to its owner even after
/// its authority failed; grant failures apply while it is live; others learn nothing.
pub async fn worker_precedence(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    ns.root
        .command(Command::RegisterProvider {
            provider: crate::ctx::provider(ns.root_id, false),
        })
        .await
        .c()?;
    let actor = cx.member(&ns).await?;
    let other = cx.member(&ns).await?;
    let (g, _) = cx.grant(&ns, actor.id, &["*"]).await?;
    cx.grant(&ns, other.id, &["*"]).await?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let wu = ns.root.add_work_unit(pack, 1, "org.x.t").await.c()?;
    let (exe, lease) = actor
        .client
        .start_execution(cx.execution_request(pack, 2, wu, &[]))
        .await
        .c()?;
    revoke(&ns, g).await?;
    expect_code(
        actor.client.heartbeat(&lease).await,
        ErrorCode::CapabilityRevoked,
    )?;
    expect_code(other.client.heartbeat(&lease).await, ErrorCode::Forbidden)?;
    cx.target.advance_past(lease.expires_at).await;
    // Any command in the Namespace sweeps expired leases.
    let _ = ns.root.create_change_pack(PackSpec::default()).await;
    ensure(
        execution(&ns.root, exe).await?.state == ExecutionState::Lost,
        "lost",
    )?;
    expect_code(
        actor.client.heartbeat(&lease).await,
        ErrorCode::ExecutionLost,
    )?;
    expect_code(
        actor.client.complete_execution(&lease).await,
        ErrorCode::ExecutionLost,
    )?;
    expect_code(other.client.heartbeat(&lease).await, ErrorCode::Forbidden).map(drop)
}

/// AEVC-LIFE-0006 (interpretation 6, owner refinement at step 7j): abandoning an OPEN pack
/// cancels its live executions in the same commit, with reason `fenced by abandonment`; the
/// queries report CANCELLED, no worker command succeeds afterwards, and admitted effects stay.
pub async fn abandon_fence(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let wu1 = ns.root.add_work_unit(pack, 1, "org.x.t").await.c()?;
    let wu2 = ns.root.add_work_unit(pack, 2, "org.x.t").await.c()?;
    let (exe1, lease1) = ns
        .root
        .start_execution(cx.execution_request(pack, 3, wu1, &["kv.set"]))
        .await
        .c()?;
    let (exe2, lease2) = ns
        .root
        .start_execution(cx.execution_request(pack, 3, wu2, &["kv.set"]))
        .await
        .c()?;
    ensure(
        ns.root
            .submit_effect(&lease1, kv_set("af/1", "1"))
            .await
            .c()?,
        "effect admitted before abandonment",
    )?;
    ns.root.heartbeat(&lease2).await.c()?;
    let r = ns
        .root
        .command(Command::AbandonChangePack {
            pack,
            expected_generation: 3,
        })
        .await
        .c()?;
    ensure(r.result.state.as_deref() == Some("ABANDONED"), "abandoned")?;
    for exe in [exe1, exe2] {
        let e = execution(&ns.root, exe).await?;
        ensure(
            e.state == ExecutionState::Cancelled
                && e.failure.as_deref() == Some("fenced by abandonment"),
            format!("fenced: {:?} {:?}", e.state, e.failure),
        )?;
    }
    let listed = |state: ExecutionState| {
        let root = ns.root.clone();
        async move {
            let v = root
                .query(Query::ListExecutions {
                    pack: Some(pack),
                    state: Some(state),
                    work_unit: None,
                    after: None,
                    limit: None,
                })
                .await
                .c()?;
            serde_json::from_value::<Vec<Execution>>(v["executions"].clone())
                .or_else(|_| serde_json::from_value::<Vec<Execution>>(v))
                .map_err(|e| format!("list shape: {e}"))
        }
    };
    ensure(
        listed(ExecutionState::Running).await?.is_empty(),
        "an abandoned pack's execution is listed RUNNING",
    )?;
    ensure(
        listed(ExecutionState::Cancelled).await?.len() == 2,
        "both executions listed CANCELLED",
    )?;
    // One commit: both cancellations, then the abandonment, after the admitted effect.
    let events = cx.events(&ns.root).await?;
    let start = events
        .iter()
        .rposition(|e| e.kind == "effect.applied")
        .ok_or("no effect.applied")?;
    let tail: Vec<&Event> = events[start + 1..]
        .iter()
        .filter(|e| e.kind != "execution.heartbeat" && e.kind != "execution.running")
        .collect();
    let kinds: Vec<&str> = tail.iter().map(|e| e.kind.as_str()).collect();
    ensure(
        kinds
            == [
                "execution.cancelled",
                "execution.cancelled",
                "changepack.abandoned",
            ]
            && tail.iter().all(|e| e.request_id == tail[2].request_id)
            && tail[..2]
                .iter()
                .all(|e| e.body["reason"] == json!("fenced by abandonment")),
        format!("journal after the effect: {kinds:?}"),
    )?;
    for lease in [&lease1, &lease2] {
        expect_code(ns.root.heartbeat(lease).await, ErrorCode::InvalidTransition)?;
        expect_code(
            ns.root.submit_effect(lease, kv_set("af/2", "2")).await,
            ErrorCode::InvalidTransition,
        )?;
        expect_code(
            ns.root.complete_execution(lease).await,
            ErrorCode::InvalidTransition,
        )?;
        expect_code(
            ns.root
                .command(Command::FailExecution {
                    execution: lease.execution,
                    lease: lease.id,
                    reason: "x".into(),
                })
                .await,
            ErrorCode::InvalidTransition,
        )?;
    }
    let p: ChangePack = serde_json::from_value(
        ns.root
            .query(Query::GetChangePack {
                pack,
                generation: None,
            })
            .await
            .c()?,
    )
    .map_err(|e| e.to_string())?;
    ensure(
        p.state == PackState::Abandoned && p.candidate_effects.len() == 1,
        format!(
            "pack {:?} with {} effects",
            p.state,
            p.candidate_effects.len()
        ),
    )
}
