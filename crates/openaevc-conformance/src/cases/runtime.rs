//! RUNTIME profile: lifecycle, Active Change Graph, execution, evidence, verification,
//! evaluation, policy, promotion, revisions, Baselines, composition, events, transport.

use std::collections::BTreeMap;
use std::time::Duration;

use openaevc::protocol::*;
use openaevc_sdk::{OpenAevcClient, TypedClient};
use serde_json::{json, Value};

use crate::ctx::{ensure, expect_code, fresh, kv_set, Check, Ctx, Ns};
use crate::CaseResult;

fn gen_err(r: Result<CommandReceipt, ProtocolError>, expected: u64, actual: u64) -> CaseResult {
    let e = expect_code(r, ErrorCode::StaleGeneration)?;
    ensure(
        e.expected_generation == Some(expected) && e.actual_generation == Some(actual),
        "STALE_GENERATION must report both generations",
    )
}

pub async fn generations(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    ensure(
        ns.root.get_change_pack(pack).await.c()?.generation == 1,
        "creation yields generation 1",
    )?;
    ns.root
        .add_work_unit(pack, 1, "org.openaevc.conformance.task")
        .await
        .c()?;
    gen_err(
        ns.root
            .command(Command::AddWorkUnit {
                pack,
                expected_generation: 1,
                kind: "org.x.t".into(),
                spec: None,
                depends_on: vec![],
            })
            .await,
        1,
        2,
    )?;
    let g1: ChangePack = serde_json::from_value(
        ns.root
            .query(Query::GetChangePack {
                pack,
                generation: Some(1),
            })
            .await
            .c()?,
    )
    .map_err(|e| e.to_string())?;
    ensure(
        g1.work_units.is_empty() && g1.generation == 1,
        "historical generations stay queryable",
    )
}

pub async fn sealing(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let wu = ns.root.add_work_unit(pack, 1, "org.x.t").await.c()?;
    ns.root
        .command(Command::RegisterProvider {
            provider: crate::ctx::provider(ns.root_id, false),
        })
        .await
        .c()?;
    let (exe, _) = ns
        .root
        .start_execution(cx.execution_request(pack, 2, wu, &[]))
        .await
        .c()?;
    expect_code(ns.root.seal(pack, 2).await, ErrorCode::Conflict)?;
    ns.root
        .command(Command::CancelExecution {
            execution: exe,
            reason: None,
        })
        .await
        .c()?;
    let candidate = ns.root.seal(pack, 2).await.c()?;
    let obj = ns.root.get_object(candidate).await.c()?;
    ensure(
        obj.kind() == ObjectKind::Candidate,
        "seal must freeze a candidate object",
    )?;
    expect_code(
        ns.root
            .command(Command::AddWorkUnit {
                pack,
                expected_generation: 2,
                kind: "org.x.t".into(),
                spec: None,
                depends_on: vec![],
            })
            .await,
        ErrorCode::InvalidTransition,
    )
    .map(drop)
}

pub async fn reopen_invalidates(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    let gate: PolicyDocument = serde_json::from_value(json!({"name": "org.openaevc.conformance.gate", "rules": [{"id": "pass", "expr": {"verifier": {"kind": "kv.expect", "status": "PASS"}}}]})).map_err(|e| e.to_string())?;
    ns.root
        .command(Command::RegisterPolicy {
            document: gate,
            mandatory: true,
        })
        .await
        .c()?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let g = cx
        .run_effects(&ns.root, pack, vec![kv_set("a", "1")])
        .await?;
    let cand = ns.root.seal(pack, g).await.c()?;
    ns.root
        .run_verification(pack, g, "kv.expect", json!({"key": "a", "value": "1"}))
        .await
        .c()?;
    ensure(
        ns.root
            .refresh_qualification(pack, g)
            .await
            .c()?
            .result
            .state
            .as_deref()
            == Some("QUALIFIED"),
        "qualifies",
    )?;
    ns.root
        .command(Command::ReopenChangePack {
            pack,
            expected_generation: g,
            baseline_context: None,
        })
        .await
        .c()?;
    let p = ns.root.get_change_pack(pack).await.c()?;
    ensure(
        p.generation == g + 1 && p.state == PackState::Open && p.qualification.is_none(),
        "reopen increments the generation and clears qualification",
    )?;
    ns.root.seal(pack, g + 1).await.c()?;
    ensure(
        ns.root
            .refresh_qualification(pack, g + 1)
            .await
            .c()?
            .result
            .state
            .as_deref()
            == Some("SEALED"),
        "earlier-generation verification must not qualify",
    )?;
    let old = ns.root.command(Command::RegisterEvidence {
        pack,
        generation: g,
        candidate: cand,
        kind: "org.x.e".into(),
        payload: Blob {
            media_type: "text/plain".into(),
            data: b"old".to_vec(),
        },
        schema: None,
        sources: vec![],
        extension: None,
        payload_ref: None,
    });
    expect_code(old.await, ErrorCode::EvidenceInvalid).map(drop)
}

pub async fn terminal(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let (pack, _) = cx.promote_empty(&ns.root).await?;
    for c in [
        Command::ReopenChangePack {
            pack,
            expected_generation: 1,
            baseline_context: None,
        },
        Command::AddWorkUnit {
            pack,
            expected_generation: 1,
            kind: "org.x.t".into(),
            spec: None,
            depends_on: vec![],
        },
        Command::AbandonChangePack {
            pack,
            expected_generation: 1,
        },
        Command::PromoteChangePack {
            pack,
            generation: 1,
        },
    ] {
        let name = c.name();
        expect_code(ns.root.command(c).await, ErrorCode::ImmutableObject)
            .map_err(|e| format!("{name}: {e}"))?;
    }
    let abandoned = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    ns.root
        .command(Command::AbandonChangePack {
            pack: abandoned,
            expected_generation: 1,
        })
        .await
        .c()?;
    expect_code(
        ns.root
            .command(Command::SealChangePack {
                pack: abandoned,
                expected_generation: 1,
            })
            .await,
        ErrorCode::InvalidTransition,
    )?;
    expect_code(
        ns.root
            .command(Command::PromoteChangePack {
                pack: abandoned,
                generation: 1,
            })
            .await,
        ErrorCode::InvalidTransition,
    )
    .map(drop)
}

pub async fn quarantine(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    ns.root.seal(pack, 1).await.c()?;
    ns.root
        .command(Command::QuarantineChangePack {
            pack,
            reason: "conformance".into(),
        })
        .await
        .c()?;
    expect_code(
        ns.root
            .command(Command::ReopenChangePack {
                pack,
                expected_generation: 1,
                baseline_context: None,
            })
            .await,
        ErrorCode::Quarantined,
    )?;
    expect_code(
        ns.root
            .command(Command::PromoteChangePack {
                pack,
                generation: 1,
            })
            .await,
        ErrorCode::Quarantined,
    )?;
    ns.root
        .command(Command::ReleaseQuarantine { pack })
        .await
        .c()?;
    ensure(
        ns.root.get_change_pack(pack).await.c()?.state == PackState::Sealed,
        "release restores the previous state",
    )?;
    let m = cx.member(&ns).await?;
    cx.grant(&ns, m.id, &["changepack.*"]).await?;
    expect_code(
        m.client
            .command(Command::QuarantineChangePack {
                pack,
                reason: "x".into(),
            })
            .await,
        ErrorCode::Forbidden,
    )
    .map(drop)
}

pub async fn requires_qualification(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    expect_code(ns.root.promote(pack, 1).await, ErrorCode::NotQualified)?;
    ns.root.seal(pack, 1).await.c()?;
    expect_code(ns.root.promote(pack, 1).await, ErrorCode::NotQualified).map(drop)
}

pub async fn graph(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let a = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let b = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let wa = ns.root.add_work_unit(a, 1, "org.x.t").await.c()?;
    let wb: WorkUnitId = ns
        .root
        .command(Command::AddWorkUnit {
            pack: b,
            expected_generation: 1,
            kind: "org.x.t".into(),
            spec: None,
            depends_on: vec![NodeRef::from(wa)],
        })
        .await
        .c()?
        .result
        .id
        .and_then(|s| s.parse().ok())
        .ok_or("work unit id")?;
    // Runtime-owned edge kinds are refused; missing nodes and cycles are reported.
    expect_code(
        ns.root
            .command(Command::AddActiveDependency {
                pack: a,
                expected_generation: 2,
                from: wa.into(),
                to: wb.into(),
                kind: ActiveEdgeKind::Produces,
                annotations: BTreeMap::new(),
            })
            .await,
        ErrorCode::InvalidArgument,
    )?;
    expect_code(
        ns.root
            .command(Command::AddActiveDependency {
                pack: a,
                expected_generation: 2,
                from: wa.into(),
                to: NodeRef::from(fresh::<WorkUnitId>()),
                kind: ActiveEdgeKind::DependsOn,
                annotations: BTreeMap::new(),
            })
            .await,
        ErrorCode::DependencyMissing,
    )?;
    let e = expect_code(
        ns.root
            .command(Command::AddActiveDependency {
                pack: a,
                expected_generation: 2,
                from: wa.into(),
                to: wb.into(),
                kind: ActiveEdgeKind::DependsOn,
                annotations: BTreeMap::new(),
            })
            .await,
        ErrorCode::DependencyCycle,
    )?;
    ensure(
        e.cycle.first() == e.cycle.last() && e.cycle.len() >= 3,
        "cycle must be reported first-node-repeated",
    )?;
    // Readiness: wa ready, wb blocked on wa.
    let ready = ns
        .root
        .query(Query::GetReadyWork { pack: None })
        .await
        .c()?;
    ensure(
        ready.as_array().is_some_and(|r| {
            r.iter().any(|w| w["work_unit"] == wa.to_string())
                && !r.iter().any(|w| w["work_unit"] == wb.to_string())
        }),
        "readiness",
    )?;
    let blocked = ns
        .root
        .query(Query::GetBlockedWork { pack: None })
        .await
        .c()?;
    ensure(
        blocked
            .as_array()
            .is_some_and(|r| r.iter().any(|w| w["work_unit"] == wb.to_string())),
        "blocked work must be reported",
    )
}

pub async fn admission(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let wu = ns.root.add_work_unit(pack, 1, "org.x.t").await.c()?;
    // Unknown provider.
    expect_code(
        ns.root
            .start_execution(cx.execution_request(pack, 2, wu, &[]))
            .await,
        ErrorCode::NotFound,
    )?;
    ns.root
        .command(Command::RegisterProvider {
            provider: crate::ctx::provider(ns.root_id, false),
        })
        .await
        .c()?;
    // Stale generation; unknown effect kind.
    expect_code(
        ns.root
            .start_execution(cx.execution_request(pack, 1, wu, &[]))
            .await,
        ErrorCode::StaleGeneration,
    )?;
    expect_code(
        ns.root
            .start_execution(cx.execution_request(pack, 2, wu, &["org.nowhere.effect"]))
            .await,
        ErrorCode::ExtensionIncompatible,
    )?;
    // Idempotency key returns the same execution; a second active attempt conflicts.
    let req = cx.execution_request(pack, 2, wu, &[]);
    let (e1, _) = ns.root.start_execution(req.clone()).await.c()?;
    let (e2, _) = ns.root.start_execution(req).await.c()?;
    ensure(e1 == e2, "idempotency key must return the same execution")?;
    expect_code(
        ns.root
            .start_execution(cx.execution_request(pack, 2, wu, &[]))
            .await,
        ErrorCode::Conflict,
    )?;
    // Not ready.
    let g = ns.root.get_change_pack(pack).await.c()?.generation;
    let blocked: WorkUnitId = ns
        .root
        .command(Command::AddWorkUnit {
            pack,
            expected_generation: g,
            kind: "org.x.t".into(),
            spec: None,
            depends_on: vec![NodeRef::from(wu)],
        })
        .await
        .c()?
        .result
        .id
        .and_then(|s| s.parse().ok())
        .ok_or("id")?;
    ns.root
        .command(Command::CancelExecution {
            execution: e1,
            reason: None,
        })
        .await
        .c()?;
    expect_code(
        ns.root
            .start_execution(cx.execution_request(pack, g + 1, blocked, &[]))
            .await,
        ErrorCode::ExecutionNotReady,
    )
    .map(drop)
}

pub async fn scope_authority(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    let m = cx.member(&ns).await?;
    cx.grant(
        &ns,
        m.id,
        &["changepack.*", "execution.start", "namespace.read"],
    )
    .await?;
    let pack = m.client.create_change_pack(PackSpec::default()).await.c()?;
    let wu = m.client.add_work_unit(pack, 1, "org.x.t").await.c()?;
    let e = expect_code(
        m.client
            .start_execution(cx.execution_request(pack, 2, wu, &["kv.set"]))
            .await,
        ErrorCode::Forbidden,
    )?;
    ensure(
        e.missing_action.as_deref() == Some("kv.write"),
        "admission must require the effect's actions over the scope",
    )?;
    let mut body = cx.grant_body(ns.id, ns.root_id, m.id, &["kv.write"], None, 0);
    body.resources = vec![ResourceSelector {
        kind: "kv.entry".into(),
        locator_prefix: Some("app/".into()),
    }];
    ns.root.issue_grant(body).await.c()?;
    let mut req = cx.execution_request(pack, 2, wu, &["kv.set"]);
    req.allowed_resources = vec![ResourceSelector {
        kind: "kv.entry".into(),
        locator_prefix: Some("app/".into()),
    }];
    let (_, lease) = m.client.start_execution(req).await.c()?;
    ensure(
        m.client
            .submit_effect(&lease, kv_set("app/x", "1"))
            .await
            .c()?,
        "in-scope effect applies",
    )?;
    expect_code(
        m.client.submit_effect(&lease, kv_set("etc/x", "1")).await,
        ErrorCode::Forbidden,
    )?;
    let delete = EffectProposal {
        kind: "kv.delete".into(),
        payload: json!({}),
        ..kv_set("app/x", "")
    };
    expect_code(
        m.client.submit_effect(&lease, delete).await,
        ErrorCode::Forbidden,
    )
    .map(drop)
}

pub async fn worker_rules(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    ns.root
        .command(Command::RegisterProvider {
            provider: crate::ctx::provider(ns.root_id, false),
        })
        .await
        .c()?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let wu = ns.root.add_work_unit(pack, 1, "org.x.t").await.c()?;
    let (_, lease) = ns
        .root
        .start_execution(cx.execution_request(pack, 2, wu, &[]))
        .await
        .c()?;
    let mut wrong = lease.clone();
    wrong.id = fresh();
    expect_code(ns.root.heartbeat(&wrong).await, ErrorCode::Forbidden)?;
    let other = cx.member(&ns).await?;
    cx.grant(&ns, other.id, &["execution.start"]).await?;
    expect_code(other.client.heartbeat(&lease).await, ErrorCode::Forbidden)?;
    ns.root.heartbeat(&lease).await.c()?;
    let e: Execution = serde_json::from_value(
        ns.root
            .query(Query::GetExecution {
                execution: lease.execution,
            })
            .await
            .c()?,
    )
    .map_err(|e| e.to_string())?;
    ensure(
        e.state == ExecutionState::Running,
        "first worker command moves the execution to RUNNING",
    )
}

pub async fn lost(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    ns.root
        .command(Command::RegisterProvider {
            provider: crate::ctx::provider(ns.root_id, false),
        })
        .await
        .c()?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let wu = ns.root.add_work_unit(pack, 1, "org.x.t").await.c()?;
    let (exe, lease) = ns
        .root
        .start_execution(cx.execution_request(pack, 2, wu, &[]))
        .await
        .c()?;
    // Wait past the lease as renewed by the heartbeat, not the admission-time expiry.
    let renewed = ns
        .root
        .heartbeat(&lease)
        .await
        .c()?
        .result
        .lease
        .unwrap_or_else(|| lease.clone());
    cx.target.advance_past(renewed.expires_at).await;
    // Any command in the Namespace sweeps expired leases.
    ns.root.query(Query::GetNamespace {}).await.c()?;
    let _ = ns
        .root
        .command(Command::CreateChangePack {
            spec: PackSpec::default(),
        })
        .await;
    let e: Execution = serde_json::from_value(
        ns.root
            .query(Query::GetExecution { execution: exe })
            .await
            .c()?,
    )
    .map_err(|e| e.to_string())?;
    ensure(
        e.state == ExecutionState::Lost,
        format!(
            "expired lease must make the execution LOST (state {:?})",
            e.state
        ),
    )?;
    expect_code(
        ns.root.complete_execution(&lease).await,
        ErrorCode::ExecutionLost,
    )?;
    expect_code(ns.root.heartbeat(&lease).await, ErrorCode::ExecutionLost)?;
    let mut retry = cx.execution_request(pack, 2, wu, &[]);
    retry.retry_of = Some(exe);
    let (next, _) = ns.root.start_execution(retry).await.c()?;
    let n: Execution = serde_json::from_value(
        ns.root
            .query(Query::GetExecution { execution: next })
            .await
            .c()?,
    )
    .map_err(|e| e.to_string())?;
    ensure(
        n.attempt == 2 && n.retry_of == Some(exe),
        "retry must increment the attempt and link the previous one",
    )?;
    let graph = ns
        .root
        .query(Query::GetActiveChangeGraph { pack: None })
        .await
        .c()?;
    ensure(
        graph["edges"].as_array().is_some_and(|es| {
            es.iter().any(|e| {
                e["kind"] == "DERIVED_FROM"
                    && e["from"] == next.to_string()
                    && e["to"] == exe.to_string()
            })
        }),
        "retry must record a DERIVED_FROM edge",
    )
}

pub async fn effects(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let wu = ns.root.add_work_unit(pack, 1, "org.x.t").await.c()?;
    let (exe, lease) = ns
        .root
        .start_execution(cx.execution_request(pack, 2, wu, &["kv.set"]))
        .await
        .c()?;
    // Workers keep the lease alive; extension invocations can be slow on a loaded target.
    ns.root.heartbeat(&lease).await.c()?;
    let mut bad = kv_set("a", "1");
    bad.preconditions = vec![json!({"equals": "nope"})];
    ensure(
        !ns.root.submit_effect(&lease, bad).await.c()?,
        "a rejected proposal is reported as not applied",
    )?;
    ensure(
        cx.events(&ns.root)
            .await?
            .iter()
            .any(|e| e.kind == "effect.rejected"),
        "rejections are recorded",
    )?;
    ns.root.heartbeat(&lease).await.c()?;
    ensure(
        ns.root.submit_effect(&lease, kv_set("a", "1")).await.c()?,
        "valid effect applies",
    )?;
    ns.root.heartbeat(&lease).await.c()?;
    let obs = ns
        .root
        .command(Command::AppendObservation {
            execution: exe,
            lease: lease.id,
            kind: "org.x.obs".into(),
            payload: Some(json!({"n": 1})),
            blob: None,
            related_resources: vec![],
            related_effects: vec![],
            blob_ref: None,
        })
        .await
        .c()?;
    let p = ns.root.get_change_pack(pack).await.c()?;
    let prov = &p
        .candidate_effects
        .first()
        .ok_or("no applied effect")?
        .provenance;
    ensure(
        prov.execution == exe
            && prov.generation == 2
            && prov.pack == pack
            && prov.extension.is_some()
            && !prov.harness.is_empty()
            && !prov.provider.is_empty(),
        "applied effects carry complete provenance",
    )?;
    let o = ns
        .root
        .get_object(obs.result.digest.ok_or("observation digest")?)
        .await
        .c()?;
    let body: Observation = o.body().c()?;
    ensure(
        body.generation == 2 && body.execution == exe,
        "observations identify the exact generation",
    )?;
    // Structural change during execution invalidates further effects.
    ns.root.heartbeat(&lease).await.c()?;
    ns.root.add_work_unit(pack, 2, "org.x.t").await.c()?;
    expect_code(
        ns.root
            .command(Command::SubmitEffectProposal {
                execution: exe,
                lease: lease.id,
                effect: kv_set("b", "1"),
                idempotency_key: None,
            })
            .await,
        ErrorCode::StaleGeneration,
    )
    .map(drop)
}

pub async fn evidence(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let blob = Blob {
        media_type: "text/plain".into(),
        data: b"conformance".to_vec(),
    };
    let bogus = openaevc::crypto::sha256(b"not-a-candidate");
    expect_code(
        ns.root
            .command(Command::RegisterEvidence {
                pack,
                generation: 1,
                candidate: bogus,
                kind: "org.x.e".into(),
                payload: blob.clone(),
                schema: None,
                sources: vec![],
                extension: None,
                payload_ref: None,
            })
            .await,
        ErrorCode::EvidenceInvalid,
    )?;
    let cand = ns.root.seal(pack, 1).await.c()?;
    expect_code(
        ns.root
            .command(Command::RegisterEvidence {
                pack,
                generation: 1,
                candidate: bogus,
                kind: "org.x.e".into(),
                payload: blob.clone(),
                schema: None,
                sources: vec![],
                extension: None,
                payload_ref: None,
            })
            .await,
        ErrorCode::EvidenceInvalid,
    )?;
    let r = ns
        .root
        .command(Command::RegisterEvidence {
            pack,
            generation: 1,
            candidate: cand,
            kind: "org.x.e".into(),
            payload: blob,
            schema: None,
            sources: vec![],
            extension: None,
            payload_ref: None,
        })
        .await
        .c()?;
    let e: Evidence = ns
        .root
        .get_object(r.result.digest.ok_or("digest")?)
        .await
        .c()?
        .body()
        .c()?;
    ensure(
        e.candidate == cand && e.generation == 1,
        "evidence binds to the sealed candidate",
    )
}

async fn kv_sealed(
    cx: &Ctx,
    ns: &Ns,
    effects: Vec<EffectProposal>,
) -> Result<(PackId, u64), String> {
    cx.setup_kv(ns).await?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let g = cx.run_effects(&ns.root, pack, effects).await?;
    ns.root.seal(pack, g).await.c()?;
    Ok((pack, g))
}

pub async fn verification(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let open = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    expect_code(
        ns.root
            .run_verification(open, 1, "kv.expect", json!({}))
            .await,
        ErrorCode::InvalidTransition,
    )?;
    let (pack, g) = kv_sealed(cx, &ns, vec![kv_set("a", "1")]).await?;
    expect_code(
        ns.root
            .run_verification(pack, g + 5, "kv.expect", json!({}))
            .await,
        ErrorCode::StaleGeneration,
    )?;
    let pass = ns
        .root
        .run_verification(pack, g, "kv.expect", json!({"key": "a", "value": "1"}))
        .await
        .c()?;
    let fail = ns
        .root
        .run_verification(pack, g, "kv.expect", json!({"key": "a", "value": "2"}))
        .await
        .c()?;
    ensure(
        pass.result.digest != fail.result.digest,
        "reruns create new result objects",
    )?;
    let v: VerificationResult = ns
        .root
        .get_object(pass.result.digest.ok_or("digest")?)
        .await
        .c()?
        .body()
        .c()?;
    ensure(
        v.status == VerificationStatus::Pass && v.generation == g,
        "result records status and subject",
    )?;
    let gate: PolicyDocument = serde_json::from_value(json!({"name": "org.openaevc.conformance.vgate", "rules": [{"id": "pass", "expr": {"verifier": {"kind": "kv.expect", "status": "PASS"}}}]})).map_err(|e| e.to_string())?;
    ns.root
        .command(Command::RegisterPolicy {
            document: gate,
            mandatory: true,
        })
        .await
        .c()?;
    ensure(
        ns.root
            .refresh_qualification(pack, g)
            .await
            .c()?
            .result
            .state
            .as_deref()
            == Some("SEALED"),
        "latest FAIL must deny",
    )?;
    ns.root
        .run_verification(pack, g, "kv.expect", json!({"key": "a", "value": "1"}))
        .await
        .c()?;
    ensure(
        ns.root
            .refresh_qualification(pack, g)
            .await
            .c()?
            .result
            .state
            .as_deref()
            == Some("QUALIFIED"),
        "latest PASS qualifies",
    )?;
    ns.root
        .run_verification(pack, g, "kv.expect", json!({"key": "a", "value": "1"}))
        .await
        .c()?;
    ensure(
        ns.root.get_change_pack(pack).await.c()?.state == PackState::Sealed,
        "new results disqualify until refreshed",
    )
}

pub async fn evaluation(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let (pack, g) = kv_sealed(cx, &ns, vec![kv_set("a", "1"), kv_set("b", "2")]).await?;
    let r = ns
        .root
        .run_evaluation(pack, g, "kv.size", json!({"max_keys": 1}))
        .await
        .c()?;
    let e: EvaluationResult = ns
        .root
        .get_object(r.result.digest.ok_or("digest")?)
        .await
        .c()?
        .body()
        .c()?;
    ensure(
        e.verdict == EvaluationVerdict::Deny && e.metrics.get("kv.keys") == Some(&2),
        "evaluation result records verdict and metrics",
    )?;
    let m = cx.member(&ns).await?;
    cx.grant(&ns, m.id, &["evaluation.run", "namespace.read"])
        .await?;
    m.client
        .run_evaluation(pack, g, "kv.size", json!({"max_keys": 9}))
        .await
        .c()?;
    expect_code(m.client.promote(pack, g).await, ErrorCode::Forbidden).map(drop)
}

pub async fn policy(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    for bad in [
        json!({"name": "nonamespace", "rules": [{"id": "r", "expr": {"all": []}}]}),
        json!({"name": "org.x.p", "rules": []}),
        json!({"name": "org.x.p", "rules": [{"id": "r", "expr": {"exists": {"fact": "bare"}}}]}),
    ] {
        let doc: PolicyDocument = serde_json::from_value(bad.clone()).map_err(|e| e.to_string())?;
        expect_code(
            ns.root
                .command(Command::RegisterPolicy {
                    document: doc,
                    mandatory: false,
                })
                .await,
            ErrorCode::InvalidArgument,
        )
        .map_err(|e| format!("{bad}: {e}"))?;
    }
    // Unknown operators do not decode.
    let v = cx.signed_value(&ns.root_key, ns.root_id, Some(ns.id), json!({"type": "RegisterPolicy", "document": {"name": "org.x.p", "rules": [{"id": "r", "expr": {"script": "true"}}]}}), |_| {});
    expect_code(cx.target.command_value(v).await, ErrorCode::InvalidArgument)?;
    // A pack's own policy cannot remove the mandatory gate.
    let never: PolicyDocument = serde_json::from_value(
        json!({"name": "org.x.never", "rules": [{"id": "no", "expr": {"any": []}}]}),
    )
    .map_err(|e| e.to_string())?;
    let always: PolicyDocument = serde_json::from_value(
        json!({"name": "org.x.always", "rules": [{"id": "yes", "expr": {"all": []}}]}),
    )
    .map_err(|e| e.to_string())?;
    ns.root
        .command(Command::RegisterPolicy {
            document: never,
            mandatory: true,
        })
        .await
        .c()?;
    let pd = ns
        .root
        .command(Command::RegisterPolicy {
            document: always,
            mandatory: false,
        })
        .await
        .c()?
        .result
        .digest
        .ok_or("digest")?;
    let pack = ns
        .root
        .create_change_pack(PackSpec {
            required_policies: vec![pd],
            ..Default::default()
        })
        .await
        .c()?;
    ns.root.seal(pack, 1).await.c()?;
    let first = ns.root.refresh_qualification(pack, 1).await.c()?;
    let second = ns.root.refresh_qualification(pack, 1).await.c()?;
    ensure(
        first.result.state.as_deref() == Some("SEALED"),
        "mandatory policies always apply",
    )?;
    let a: PolicyDecision = ns
        .root
        .get_object(first.result.digest.ok_or("digest")?)
        .await
        .c()?
        .body()
        .c()?;
    let b: PolicyDecision = ns
        .root
        .get_object(second.result.digest.ok_or("digest")?)
        .await
        .c()?
        .body()
        .c()?;
    ensure(
        a.outcome == DecisionOutcome::Deny
            && a.outcome == b.outcome
            && a.rules == b.rules
            && a.facts == b.facts,
        "same inputs must give the same decision",
    )?;
    ensure(
        a.policies.len() == 2,
        "decision records every evaluated policy",
    )?;
    // Policy never authorizes: an allowing decision still requires changepack.promote.
    let ns2 = cx.namespace().await?;
    let m = cx.member(&ns2).await?;
    cx.grant(
        &ns2,
        m.id,
        &[
            "changepack.create",
            "changepack.seal",
            "verification.run",
            "namespace.read",
        ],
    )
    .await?;
    let p2 = m.client.create_change_pack(PackSpec::default()).await.c()?;
    m.client.seal(p2, 1).await.c()?;
    ensure(
        m.client
            .refresh_qualification(p2, 1)
            .await
            .c()?
            .result
            .state
            .as_deref()
            == Some("QUALIFIED"),
        "qualifies without gates",
    )?;
    expect_code(m.client.promote(p2, 1).await, ErrorCode::Forbidden).map(drop)
}

pub async fn promotion(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    // Gates are re-checked at promotion.
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    ns.root.seal(pack, 1).await.c()?;
    ns.root.refresh_qualification(pack, 1).await.c()?;
    let dep = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    ns.root
        .command(Command::AddActiveDependency {
            pack: dep,
            expected_generation: 1,
            from: dep.into(),
            to: pack.into(),
            kind: ActiveEdgeKind::DependsOn,
            annotations: BTreeMap::new(),
        })
        .await
        .c()?;
    ns.root.seal(dep, 2).await.c()?;
    ns.root.refresh_qualification(dep, 2).await.c()?;
    expect_code(ns.root.promote(dep, 2).await, ErrorCode::DependencyMissing)?;
    let promoted = ns.root.promote(pack, 1).await.c()?;
    let dep_promoted = ns.root.promote(dep, 2).await.c()?;
    let body: PromotedPack = ns.root.get_object(dep_promoted).await.c()?.body().c()?;
    ensure(
        body.dependencies == vec![promoted],
        "dependencies are recorded by promoted digest",
    )?;
    let gated = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    ns.root.seal(gated, 1).await.c()?;
    ns.root.refresh_qualification(gated, 1).await.c()?;
    let never: PolicyDocument = serde_json::from_value(
        json!({"name": "org.x.late", "rules": [{"id": "no", "expr": {"any": []}}]}),
    )
    .map_err(|e| e.to_string())?;
    ns.root
        .command(Command::RegisterPolicy {
            document: never,
            mandatory: true,
        })
        .await
        .c()?;
    expect_code(ns.root.promote(gated, 1).await, ErrorCode::PolicyDenied)?;
    // Atomic visibility: state, objects and event agree.
    let p = ns.root.get_change_pack(pack).await.c()?;
    let info = p.promotion.ok_or("promotion info")?;
    let record = ns.root.get_object(info.promotion_record).await.c()?;
    ensure(
        record.kind() == ObjectKind::PromotionRecord && info.promoted_pack == promoted,
        "promotion writes record and snapshot together",
    )?;
    ensure(
        cx.events(&ns.root).await?.iter().any(|e| {
            e.kind == "changepack.promoted" && e.body["promoted_pack"] == promoted.to_string()
        }),
        "promotion event",
    )?;
    // The closure is complete.
    let closure = ns
        .root
        .query(Query::GetPackClosure {
            digest: promoted,
            after: None,
            limit: None,
        })
        .await
        .c()?;
    ensure(
        closure["missing"].as_array().is_some_and(Vec::is_empty),
        "promoted pack validates from present immutable objects",
    )
}

pub async fn revisions(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    expect_code(
        ns.root
            .command(Command::CreateRevisionPack {
                relation: RevisionRelation::Reverts,
                targets: vec![],
                spec: PackSpec::default(),
            })
            .await,
        ErrorCode::InvalidArgument,
    )?;
    expect_code(
        ns.root
            .command(Command::CreateRevisionPack {
                relation: RevisionRelation::Reverts,
                targets: vec![openaevc::crypto::sha256(b"x")],
                spec: PackSpec::default(),
            })
            .await,
        ErrorCode::NotFound,
    )?;
    let (_, p0) = cx.promote_kv(&ns.root, "feature", "on").await?;
    let before = ns.root.get_object(p0).await.c()?;
    let r = ns
        .root
        .command(Command::CreateRevisionPack {
            relation: RevisionRelation::Reverts,
            targets: vec![p0],
            spec: PackSpec::default(),
        })
        .await
        .c()?;
    let rpk: PackId = r
        .result
        .id
        .and_then(|s| s.parse().ok())
        .ok_or("revision id")?;
    let delete = EffectProposal {
        kind: "kv.delete".into(),
        payload: json!({}),
        ..kv_set("feature", "")
    };
    let g = cx.run_effects(&ns.root, rpk, vec![delete]).await?;
    let promoted = cx.finish(&ns.root, rpk, g).await?;
    let body: PromotedPack = ns.root.get_object(promoted).await.c()?.body().c()?;
    ensure(
        body.revision
            == Some(RevisionInfo {
                relation: RevisionRelation::Reverts,
                targets: vec![p0],
            }),
        "promoted revision records its relation",
    )?;
    ensure(
        ns.root.get_object(p0).await.c()? == before,
        "targets are never modified",
    )
}

pub async fn baselines(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let (_, a) = cx.promote_empty(&ns.root).await?;
    let (_, b) = cx.promote_empty(&ns.root).await?;
    let (b1, d1) = ns.root.create_baseline(vec![a], vec![]).await.c()?;
    let before = ns
        .root
        .query(Query::GetBaseline { baseline: b1 })
        .await
        .c()?;
    let (_, d2) = ns.root.create_baseline(vec![a, b], vec![]).await.c()?;
    ensure(
        ns.root
            .query(Query::GetBaseline { baseline: b1 })
            .await
            .c()?
            == before,
        "existing Baselines never change",
    )?;
    ensure(d1 != d2, "each Baseline is a new object")?;
    expect_code(
        ns.root
            .create_baseline(vec![openaevc::crypto::sha256(b"none")], vec![])
            .await,
        ErrorCode::NotFound,
    )?;
    let not_promoted = ns
        .root
        .command(Command::CreateChangePack {
            spec: PackSpec::default(),
        })
        .await
        .c()?
        .receipt;
    expect_code(
        ns.root.create_baseline(vec![not_promoted], vec![]).await,
        ErrorCode::InvalidArgument,
    )?;
    let limit: PolicyDocument = serde_json::from_value(json!({"name": "org.x.pair", "rules": [{"id": "two", "expr": {"ge": {"fact": "composition.members", "value": 2}}}]})).map_err(|e| e.to_string())?;
    let pd = ns
        .root
        .command(Command::RegisterPolicy {
            document: limit,
            mandatory: false,
        })
        .await
        .c()?
        .result
        .digest
        .ok_or("digest")?;
    expect_code(
        ns.root
            .command(Command::CreateBaseline {
                members: vec![a],
                edges: vec![],
                policies: vec![pd],
                metadata: BTreeMap::new(),
            })
            .await,
        ErrorCode::PolicyDenied,
    )?;
    let v = ns
        .root
        .query(Query::ValidateBaseline { digest: d2 })
        .await
        .c()?;
    ensure(
        v["valid"] == true,
        format!("ValidateBaseline must re-derive the graph: {v}"),
    )
}

pub async fn composition(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let (_, a) = cx.promote_empty(&ns.root).await?;
    let (_, b) = cx.promote_empty(&ns.root).await?;
    // Dependencies must be members.
    let dep = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let a_pack = ns
        .root
        .get_object(a)
        .await
        .c()?
        .body::<PromotedPack>()
        .c()?
        .pack;
    ns.root
        .command(Command::AddActiveDependency {
            pack: dep,
            expected_generation: 1,
            from: dep.into(),
            to: a_pack.into(),
            kind: ActiveEdgeKind::DependsOn,
            annotations: BTreeMap::new(),
        })
        .await
        .c()?;
    let d = cx.finish(&ns.root, dep, 2).await?;
    expect_code(
        ns.root.create_baseline(vec![d], vec![]).await,
        ErrorCode::DependencyMissing,
    )?;
    // Caller edges: only ordering between members.
    let order = |from, to| CompositionEdge {
        from,
        to,
        kind: CompositionEdgeKind::OrdersAfter,
        relation: None,
    };
    expect_code(
        ns.root.create_baseline(vec![a], vec![order(a, b)]).await,
        ErrorCode::CompositionInvalid,
    )?;
    expect_code(
        ns.root
            .create_baseline(
                vec![a, b],
                vec![CompositionEdge {
                    from: a,
                    to: b,
                    kind: CompositionEdgeKind::ConflictsWith,
                    relation: None,
                }],
            )
            .await,
        ErrorCode::CompositionInvalid,
    )?;
    // Cycles.
    let e = expect_code(
        ns.root
            .create_baseline(vec![a, b], vec![order(a, b), order(b, a)])
            .await,
        ErrorCode::DependencyCycle,
    )?;
    ensure(!e.cycle.is_empty(), "cycle reported")?;
    // Declared conflicts.
    let c = ns
        .root
        .create_change_pack(PackSpec {
            conflicts_with: vec![a],
            ..Default::default()
        })
        .await
        .c()?;
    let dc = cx.finish(&ns.root, c, 1).await?;
    expect_code(
        ns.root.create_baseline(vec![a, dc], vec![]).await,
        ErrorCode::CompositionInvalid,
    )?;
    // Lineage: REVERTS needs its target; two SUPERSEDES of one target are ambiguous.
    let revert = ns
        .root
        .command(Command::CreateRevisionPack {
            relation: RevisionRelation::Reverts,
            targets: vec![b],
            spec: PackSpec::default(),
        })
        .await
        .c()?;
    let rv = cx
        .finish(
            &ns.root,
            revert.result.id.and_then(|s| s.parse().ok()).ok_or("id")?,
            1,
        )
        .await?;
    expect_code(
        ns.root.create_baseline(vec![rv], vec![]).await,
        ErrorCode::CompositionInvalid,
    )?;
    let mut sup = Vec::new();
    for _ in 0..2 {
        let r = ns
            .root
            .command(Command::CreateRevisionPack {
                relation: RevisionRelation::Supersedes,
                targets: vec![b],
                spec: PackSpec::default(),
            })
            .await
            .c()?;
        sup.push(
            cx.finish(
                &ns.root,
                r.result.id.and_then(|s| s.parse().ok()).ok_or("id")?,
                1,
            )
            .await?,
        );
    }
    expect_code(
        ns.root
            .create_baseline(vec![b, sup[0], sup[1]], vec![])
            .await,
        ErrorCode::CompositionInvalid,
    )?;
    let (_, ok) = ns.root.create_baseline(vec![b, sup[0]], vec![]).await.c()?;
    let bl: Baseline = ns.root.get_object(ok).await.c()?.body().c()?;
    ensure(bl.heads == vec![sup[0]], "superseded members are not heads")?;
    // Determinism: same members in another order give the same graph.
    let (_, x) = ns.root.create_baseline(vec![a, b], vec![]).await.c()?;
    let (_, y) = ns.root.create_baseline(vec![b, a], vec![]).await.c()?;
    let (bx, by): (Baseline, Baseline) = (
        ns.root.get_object(x).await.c()?.body().c()?,
        ns.root.get_object(y).await.c()?.body().c()?,
    );
    ensure(
        bx.graph_digest == by.graph_digest && bx.members == by.members && bx.edges == by.edges,
        "canonicalization must be deterministic",
    )
}

pub async fn events(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let before = cx.events(&ns.root).await?.len();
    ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let events = cx.events(&ns.root).await?;
    ensure(events.len() > before, "commands append events")?;
    ensure(
        events
            .iter()
            .enumerate()
            .all(|(i, e)| e.sequence == i as u64 + 1),
        "sequences start at 1 without gaps",
    )?;
    openaevc::core::events::verify_chain(&events, 0, Digest::ZERO)
        .map_err(|e| format!("hash chain: {}", e.message))?;
    // AEVC-EVT-0001: every event of a commit is journaled, in order, and the receipt names
    // exactly that range. A qualifying RefreshQualification commits two events.
    let p = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    ns.root.seal(p, 1).await.c()?;
    let r = ns.root.refresh_qualification(p, 1).await.c()?;
    ensure(
        r.result.state.as_deref() == Some("QUALIFIED"),
        format!(
            "an empty pack under no gate qualifies: {:?}",
            r.result.state
        ),
    )?;
    let kinds: Vec<String> = cx
        .events(&ns.root)
        .await?
        .into_iter()
        .filter(|e| (r.first_seq..=r.last_seq).contains(&e.sequence))
        .map(|e| e.kind)
        .collect();
    ensure(
        kinds == ["qualification.evaluated", "changepack.qualified"],
        format!(
            "the commit's events {}..={} must be exactly qualification.evaluated, changepack.qualified: {kinds:?}",
            r.first_seq, r.last_seq
        ),
    )?;
    // Checkpoints.
    let interval = cx.target.checkpoint_interval();
    let mut n = events.len() as u64;
    while n < interval {
        ns.root.create_change_pack(PackSpec::default()).await.c()?;
        n = cx.events(&ns.root).await?.len() as u64;
    }
    let cp = ns.root.query(Query::GetJournalCheckpoint {}).await.c()?;
    let seq = cp["envelope"]["body"]["sequence"]
        .as_u64()
        .ok_or("checkpoint sequence")?;
    ensure(
        seq % interval == 0
            && !cp["envelope"]["signatures"]
                .as_array()
                .is_none_or(Vec::is_empty),
        "checkpoints are signed at interval multiples",
    )?;
    let all = cx.events(&ns.root).await?;
    let at = all
        .iter()
        .find(|e| e.sequence == seq)
        .ok_or("checkpointed event")?;
    ensure(
        cp["envelope"]["body"]["event_hash"] == at.hash.to_string(),
        "checkpoint commits to the journal hash",
    )?;
    // Subscription resume delivers exactly what follows the cursor.
    let cursor = all.last().map(|e| e.sequence).unwrap_or(0);
    let mut stream = ns
        .root
        .subscribe(EventFilter {
            namespace: ns.id,
            after: cursor,
            kinds: vec![],
            subjects: vec![],
        })
        .await
        .c()?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let next = tokio::time::timeout(Duration::from_secs(20), stream.next())
        .await
        .map_err(|_| "no event delivered")?
        .ok_or("stream ended")?
        .c()?;
    ensure(
        next.sequence == cursor + 1 && next.subjects.contains(&pack.to_string()),
        "resume must deliver the next event",
    )
}

pub async fn transport(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    // Explicit empty optional fields are accepted; the signature covers what was sent.
    let v = cx.signed_value(
        &ns.root_key,
        ns.root_id,
        Some(ns.id),
        json!({"type": "ListEvents", "after": 0, "kinds": []}),
        |_| {},
    );
    cx.target.query_value(v).await.c()?;
    // Payload bytes must match the signed digest.
    let (_, promoted) = cx.promote_empty(&ns.root).await?;
    let bytes = ns.root.get_object(promoted).await.c()?.bytes().to_vec();
    let wrong = openaevc::crypto::sha256(b"other");
    let env = cx.envelope_value(
        &ns.root_key,
        ns.root_id,
        Some(ns.id),
        Command::PutImmutableObject {
            digest: wrong,
            bytes: vec![],
        },
    )?;
    expect_code(
        cx.target.put_object_payload(env, wrong, bytes).await,
        ErrorCode::DigestMismatch,
    )?;
    // Subscriptions filtered by subject resume from the cursor.
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let mut stream = ns
        .root
        .subscribe(EventFilter {
            namespace: ns.id,
            after: 0,
            kinds: vec![],
            subjects: vec![pack.to_string()],
        })
        .await
        .c()?;
    let e = tokio::time::timeout(Duration::from_secs(20), stream.next())
        .await
        .map_err(|_| "timeout")?
        .ok_or("ended")?
        .c()?;
    ensure(e.subjects.contains(&pack.to_string()), "subject filter")?;
    // Remote listeners on non-loopback addresses must use TLS.
    if let crate::target::Target::Remote(r) = &cx.target {
        if let openaevc::transport::client::Endpoint::Tcp(addr) = &r.endpoint {
            let ip: Option<std::net::IpAddr> = addr
                .rsplit_once(':')
                .and_then(|(h, _)| h.trim_matches(['[', ']']).parse().ok());
            ensure(
                ip.is_none_or(|ip| ip.is_loopback()),
                "plaintext TCP is only acceptable on loopback",
            )?;
        }
    }
    Ok(())
}

/// AEVC-EXE-0009: a provider registration belongs to its principal; nobody else may replace it
/// (and so take over driving its executions).
pub async fn provider_ownership(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let owner = cx.member(&ns).await?;
    let other = cx.member(&ns).await?;
    for m in [&owner, &other] {
        cx.grant(&ns, m.id, &["provider.register"]).await?;
    }
    let register = |c: &crate::target::Client, p: PrincipalId| {
        let c = c.clone();
        async move {
            c.command(Command::RegisterProvider {
                provider: crate::ctx::provider(p, false),
            })
            .await
        }
    };
    register(&owner.client, owner.id).await.c()?;
    let e = expect_code(
        register(&other.client, other.id).await,
        ErrorCode::Forbidden,
    )?;
    ensure(
        e.missing_action.as_deref() == Some("provider.register"),
        "hijack refusal names provider.register",
    )?;
    // The owner and a root may update it.
    register(&owner.client, owner.id).await.c()?;
    register(&ns.root, owner.id).await.c().map(drop)
}

/// AEVC-EXE-0010 and AEVC-EXE-0003 (D2): effect idempotency keys and admission replay after a
/// terminal transition.
pub async fn effect_idempotency(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let wu = ns.root.add_work_unit(pack, 1, "org.x.t").await.c()?;
    let req = cx.execution_request(pack, 2, wu, &["kv.set"]);
    let (exe, lease) = ns.root.start_execution(req.clone()).await.c()?;
    ns.root.heartbeat(&lease).await.c()?;
    let submit = |effect: EffectProposal, key: &str| {
        let root = &ns.root;
        let key = key.to_owned();
        async move {
            root.command(Command::SubmitEffectProposal {
                execution: exe,
                lease: lease.id,
                effect,
                idempotency_key: Some(key),
            })
            .await
        }
    };
    let a = submit(kv_set("a", "1"), "k").await.c()?;
    let b = submit(kv_set("a", "1"), "k").await.c()?;
    ensure(
        a.result.id == b.result.id && b.result.state.as_deref() == Some("APPLIED"),
        "the same key and proposal return the committed outcome",
    )?;
    expect_code(submit(kv_set("a", "2"), "k").await, ErrorCode::Conflict)?;
    expect_code(
        submit(kv_set("a", "1"), "").await,
        ErrorCode::InvalidArgument,
    )?;
    ns.root
        .command(Command::CompleteExecution {
            execution: exe,
            lease: lease.id,
        })
        .await
        .c()?;
    let c = submit(kv_set("a", "1"), "k").await.c()?;
    ensure(
        c.result.id == a.result.id,
        "keys replay after the execution is terminal",
    )?;
    let p = ns.root.get_change_pack(pack).await.c()?;
    ensure(
        p.candidate_effects.len() == 1,
        "exactly one effect admitted",
    )?;
    let (again, _) = ns.root.start_execution(req).await.c()?;
    ensure(
        again == exe,
        "an execution key with the same fingerprint replays after completion",
    )
}

/// AEVC-LIFE-0008/0009, AEVC-PRO-0001 (D1, D10): effects carried forward by a reopen keep their
/// admission generation and the pack still promotes; rebinding the pack away from the effect's
/// extension makes seal fail; effects of a failed execution stay and are counted as runtime facts.
pub async fn carry_forward(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let wu = ns.root.add_work_unit(pack, 1, "org.x.t").await.c()?;
    let (exe, lease) = ns
        .root
        .start_execution(cx.execution_request(pack, 2, wu, &["kv.set"]))
        .await
        .c()?;
    ns.root.heartbeat(&lease).await.c()?;
    ensure(
        ns.root.submit_effect(&lease, kv_set("a", "1")).await.c()?,
        "effect applies",
    )?;
    ns.root
        .command(Command::FailExecution {
            execution: exe,
            lease: lease.id,
            reason: "worker crashed".into(),
        })
        .await
        .c()?;
    ns.root.seal(pack, 2).await.c()?;
    let q = ns.root.refresh_qualification(pack, 2).await.c()?;
    let decision: PolicyDecision = ns
        .root
        .get_object(q.result.digest.ok_or("decision")?)
        .await
        .c()?
        .body()
        .c()?;
    ensure(
        decision.facts.get("candidate.effects.total") == Some(&FactValue::Int(1))
            && decision
                .facts
                .get("candidate.effects.unsuccessful_execution")
                == Some(&FactValue::Int(1)),
        format!("failed-execution effects are counted: {:?}", decision.facts),
    )?;
    ns.root
        .command(Command::ReopenChangePack {
            pack,
            expected_generation: 2,
            baseline_context: None,
        })
        .await
        .c()?;
    // Binding the pack to another extension cannot legitimise or keep the old effect.
    ns.root
        .command(Command::UpdateChangePack {
            pack,
            expected_generation: 3,
            intent: None,
            resource_refs: None,
            required_policies: None,
            extension_bindings: Some(vec!["org.x.other".into()]),
            conflicts_with: None,
            metadata: None,
        })
        .await
        .c()?;
    let e = expect_code(ns.root.seal(pack, 4).await, ErrorCode::Conflict)?;
    ensure(!e.object_ids.is_empty(), "the failing effects are listed")?;
    ns.root
        .command(Command::UpdateChangePack {
            pack,
            expected_generation: 4,
            intent: None,
            resource_refs: None,
            required_policies: None,
            extension_bindings: Some(vec![]),
            conflicts_with: None,
            metadata: None,
        })
        .await
        .c()?;
    ns.root.seal(pack, 5).await.c()?;
    let q = ns.root.refresh_qualification(pack, 5).await.c()?;
    ensure(
        q.result.state.as_deref() == Some("QUALIFIED"),
        "the carried-forward pack qualifies",
    )?;
    let promoted = ns.root.promote(pack, 5).await.c()?;
    let body: PromotedPack = ns.root.get_object(promoted).await.c()?.body().c()?;
    let cand: Candidate = ns.root.get_object(body.candidate).await.c()?.body().c()?;
    ensure(
        cand.effects.len() == 1 && cand.effects[0].provenance.generation == 2,
        "carried-forward effects keep their admission generation",
    )?;
    // AEVC-LIFE-0011: the lineage, paged, with the transition that created each generation;
    // the reopened generation names the candidate it invalidated, and history is unchanged by
    // later transitions.
    let page = |after: Option<u64>, limit: u32| {
        let root = &ns.root;
        async move {
            root.query(Query::ListGenerations {
                pack,
                after,
                limit: Some(limit),
            })
            .await
        }
    };
    let first = page(None, 3).await.c()?;
    let rest = page(first["next"].as_u64(), 10).await.c()?;
    let gens: Vec<Value> = first["generations"]
        .as_array()
        .into_iter()
        .chain(rest["generations"].as_array())
        .flatten()
        .cloned()
        .collect();
    let causes: Vec<(u64, &str)> = gens
        .iter()
        .map(|g| {
            (
                g["generation"].as_u64().unwrap_or(0),
                g["cause"].as_str().unwrap_or(""),
            )
        })
        .collect();
    ensure(
        causes
            == vec![
                (1, "CREATED"),
                (2, "STRUCTURAL_CHANGE"),
                (3, "REOPENED"),
                (4, "STRUCTURAL_CHANGE"),
                (5, "STRUCTURAL_CHANGE"),
            ]
            && first["next"] == json!(3)
            && rest["next"].is_null(),
        format!("generation lineage: {causes:?}, next {}", first["next"]),
    )?;
    ensure(
        gens[2]["invalidated_candidate"] == gens[1]["candidate"]
            && !gens[1]["candidate"].is_null()
            && gens[1]["state"] == json!("QUALIFIED")
            && gens[4]["state"] == json!("PROMOTED"),
        format!("reopen names the invalidated candidate; history kept: {gens:?}"),
    )
}

/// AEVC-EVD-0003/0004: the runtime sets evidence `origin` (a client cannot), and policy sees
/// the producing principals and the host-obtained count.
pub async fn evidence_origin(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let (pack, g) = kv_sealed(cx, &ns, vec![kv_set("a", "1")]).await?;
    let cand = ns
        .root
        .get_change_pack(pack)
        .await
        .c()?
        .sealed
        .ok_or("sealed")?
        .candidate;
    let ci = cx.member(&ns).await?;
    cx.grant(&ns, ci.id, &["evidence.append", "namespace.read"])
        .await?;
    let body = |origin: Option<&str>| {
        let mut v = json!({"type": "RegisterEvidence", "pack": pack, "generation": g, "candidate": cand, "kind": "org.x.report", "payload": {"media_type": "text/plain", "data": "b2s"}});
        if let Some(o) = origin {
            v["origin"] = json!(o);
        }
        v
    };
    let forged = cx.signed_value(
        &ci.key,
        ci.id,
        Some(ns.id),
        body(Some("HOST_INVOCATION")),
        |_| {},
    );
    expect_code(
        cx.target.command_value(forged).await,
        ErrorCode::InvalidArgument,
    )?;
    let r = cx
        .target
        .command_value(cx.signed_value(&ci.key, ci.id, Some(ns.id), body(None), |_| {}))
        .await
        .c()?;
    let e: Evidence = ns
        .root
        .get_object(r.result.digest.ok_or("digest")?)
        .await
        .c()?
        .body()
        .c()?;
    ensure(
        e.origin == Some(EvidenceOrigin::Registered) && e.producer == ci.id,
        format!(
            "registered evidence: origin {:?}, producer {}",
            e.origin, e.producer
        ),
    )?;
    // kv.expect attaches a kv.snapshot during the invocation the runtime makes.
    ns.root
        .run_verification(pack, g, "kv.expect", json!({"key": "a", "value": "1"}))
        .await
        .c()?;
    let q = ns.root.refresh_qualification(pack, g).await.c()?;
    let d: PolicyDecision = ns
        .root
        .get_object(q.result.digest.ok_or("decision")?)
        .await
        .c()?
        .body()
        .c()?;
    let f = &d.facts;
    ensure(
        f.get("evidence.org.x.report.producers")
            == Some(&FactValue::Set([ci.id.to_string()].into()))
            && f.get("evidence.org.x.report.host_count") == Some(&FactValue::Int(0))
            && f.get("evidence.kv.snapshot.host_count") == Some(&FactValue::Int(1))
            && f.get("evidence.kv.snapshot.producers")
                == Some(&FactValue::Set([ns.root_id.to_string()].into())),
        format!("producer facts: {f:?}"),
    )?;
    // Policy can require evidence from a specific principal.
    let gate: PolicyDocument = serde_json::from_value(json!({"name": "org.x.ci", "rules": [{"id": "ci", "expr": {"contains": {"fact": "evidence.org.x.report.producers", "value": ci.id}}}]})).map_err(|e| e.to_string())?;
    ns.root
        .command(Command::RegisterPolicy {
            document: gate,
            mandatory: true,
        })
        .await
        .c()?;
    let q = ns.root.refresh_qualification(pack, g).await.c()?;
    ensure(
        q.result.state.as_deref() == Some("QUALIFIED"),
        "a policy naming the CI principal is satisfied by its evidence",
    )
}

/// AEVC-VER-0005/0007 with AEVC-EVD-0003 (ADR 0033 §6): a 0.1 request cannot make the runtime
/// omit a security field so that an object fits 0.1, and omitting one from an uploaded object
/// gains nothing. Evidence and verification results recorded for 0.1 requests carry `origin`
/// and invocation provenance and are stamped 0.2.0; a client's evidence without `origin` counts
/// as no host evidence; a body with a 0.2 security field stamped 0.1.0 is refused.
pub async fn version_security_fields(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let (pack, g) = kv_sealed(cx, &ns, vec![kv_set("a", "1")]).await?;
    let cand = ns
        .root
        .get_change_pack(pack)
        .await
        .c()?
        .sealed
        .ok_or("sealed")?
        .candidate;
    let at_0_1 = |body: Value| {
        cx.signed_value(&ns.root_key, ns.root_id, Some(ns.id), body, |v| {
            v["protocol_version"] = json!("0.1.0")
        })
    };
    let refused_at_0_1 = |what: &'static str, d: Digest| async move {
        let e = expect_code(
            cx.target
                .query_value(at_0_1(json!({"type": "GetObject", "digest": d})))
                .await,
            ErrorCode::ProtocolVersionUnsupported,
        )
        .map_err(|e| format!("{what}: {e}"))?;
        ensure(
            e.message
                .contains("cannot be represented under protocol 0.1.0"),
            format!("{what}: explicit refusal expected: {e}"),
        )
    };
    // The contract-0.2 kv effect records its host-call transcript: a 0.2 candidate.
    let c = ns.root.get_object(cand).await.c()?;
    ensure(
        c.envelope().protocol_version == PROTOCOL_0_2,
        "a candidate with a host-call transcript is stamped 0.2.0",
    )?;
    refused_at_0_1("candidate", cand).await?;
    // Recorded for 0.1 requests, still with their security fields.
    let r = cx
        .target
        .command_value(at_0_1(json!({"type": "RegisterEvidence", "pack": pack, "generation": g, "candidate": cand, "kind": "kv.snapshot", "payload": {"media_type": "text/plain", "data": "b2s"}})))
        .await
        .c()?;
    let ev_digest = r.result.digest.ok_or("evidence digest")?;
    let ev = ns.root.get_object(ev_digest).await.c()?;
    let body: Evidence = ev.body().c()?;
    ensure(
        ev.envelope().protocol_version == PROTOCOL_0_2
            && body.origin == Some(EvidenceOrigin::Registered),
        format!("evidence for a 0.1 request: origin {:?}", body.origin),
    )?;
    refused_at_0_1("evidence", ev_digest).await?;
    let r = cx
        .target
        .command_value(at_0_1(json!({"type": "RunVerification", "pack": pack, "generation": g, "verifier": "kv.expect", "config": {"key": "a", "value": "1"}, "evidence": []})))
        .await
        .c()?;
    let res_digest = r.result.digest.ok_or("result digest")?;
    let res = ns.root.get_object(res_digest).await.c()?;
    ensure(
        res.envelope().protocol_version == PROTOCOL_0_2
            && serde_json::to_value(res.envelope()).map_err(|e| e.to_string())?["body"]
                ["provenance"]["invocation"]
                .is_object(),
        "a verification result for a 0.1 request keeps its invocation provenance",
    )?;
    refused_at_0_1("verification result", res_digest).await?;
    // Uploads that omit or re-stamp a security field.
    // Unsigned copies: a refusal must come from the stamp, not from a broken signature.
    let mut env = serde_json::to_value(ev.envelope()).map_err(|e| e.to_string())?;
    env.as_object_mut().ok_or("envelope")?.remove("signatures");
    env["protocol_version"] = json!("0.1.0");
    let put = |env: &Value| -> Result<Value, String> {
        let bytes = openaevc::canonical::encode(env).map_err(|e| e.to_string())?;
        Ok(at_0_1(
            json!({"type": "PutImmutableObject", "digest": openaevc::crypto::sha256(&bytes), "bytes": b64::encode(&bytes)}),
        ))
    };
    expect_code(
        cx.target.command_value(put(&env)?).await,
        ErrorCode::CanonicalEncodingError,
    )
    .map_err(|e| format!("origin under a 0.1.0 stamp: {e}"))?;
    let mut forged = env.clone();
    forged["body"]["origin"] = json!("HOST_INVOCATION");
    forged["protocol_version"] = json!("0.2.0");
    let _ = cx.target.command_value(put(&forged)?).await;
    let mut bare = env;
    bare["body"]
        .as_object_mut()
        .ok_or("evidence body")?
        .remove("origin");
    let _ = cx.target.command_value(put(&bare)?).await;
    // Neither upload is evidence of the pack, let alone host evidence.
    let q = ns.root.refresh_qualification(pack, g).await.c()?;
    let d: PolicyDecision = ns
        .root
        .get_object(q.result.digest.ok_or("decision")?)
        .await
        .c()?
        .body()
        .c()?;
    let f = &d.facts;
    ensure(
        f.get("evidence.kv.snapshot.host_count") == Some(&FactValue::Int(1))
            && f.get("evidence.kv.snapshot.count") == Some(&FactValue::Int(2)),
        format!("only the runtime-recorded evidence counts: {f:?}"),
    )
}

/// AEVC-EXE-0008: once the pack moves to a new generation, an execution admitted at the earlier
/// one can no longer contribute: its effect fails `STALE_GENERATION` and nothing is applied.
pub async fn generation_fence(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let wu = ns.root.add_work_unit(pack, 1, "org.x.t").await.c()?;
    let (_, lease) = ns
        .root
        .start_execution(cx.execution_request(pack, 2, wu, &["kv.set"]))
        .await
        .c()?;
    ns.root.heartbeat(&lease).await.c()?;
    // A structural change moves the pack to generation 3 while the execution still runs.
    ns.root.add_work_unit(pack, 2, "org.x.t").await.c()?;
    expect_code(
        ns.root.submit_effect(&lease, kv_set("late", "1")).await,
        ErrorCode::StaleGeneration,
    )?;
    ensure(
        ns.root
            .get_change_pack(pack)
            .await
            .c()?
            .candidate_effects
            .is_empty(),
        "an execution of an earlier generation applied an effect",
    )
}

/// AEVC-EXE-0011: keyset pages of `ListExecutions` return every execution exactly once, in ID
/// order, honour the `work_unit` filter, and carry the retry chain; the unpaged v0.1 form is
/// unchanged.
pub async fn attempt_history(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    ns.root
        .command(Command::RegisterProvider {
            provider: crate::ctx::provider(ns.root_id, false),
        })
        .await
        .c()?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let wu1 = ns.root.add_work_unit(pack, 1, "org.x.t").await.c()?;
    let wu2 = ns.root.add_work_unit(pack, 2, "org.x.t").await.c()?;
    let cancel = |e: ExecutionId| Command::CancelExecution {
        execution: e,
        reason: None,
    };
    // wu1: three attempts linked by `retry_of`; wu2: one.
    let mut chain = vec![];
    for i in 0..3 {
        let mut req = cx.execution_request(pack, 3, wu1, &[]);
        req.retry_of = chain.last().copied();
        let (e, _) = ns.root.start_execution(req).await.c()?;
        chain.push(e);
        if i < 2 {
            ns.root.command(cancel(e)).await.c()?;
        }
    }
    let (other, _) = ns
        .root
        .start_execution(cx.execution_request(pack, 3, wu2, &[]))
        .await
        .c()?;
    let page = |work_unit: Option<WorkUnitId>, after: Option<ExecutionId>, limit: u32| {
        let root = ns.root.clone();
        async move {
            let v = root
                .query(Query::ListExecutions {
                    pack: Some(pack),
                    state: None,
                    work_unit,
                    after,
                    limit: Some(limit),
                })
                .await
                .c()?;
            let items: Vec<Execution> = serde_json::from_value(v["executions"].clone())
                .map_err(|e| format!("page shape: {e}"))?;
            let next: Option<ExecutionId> = serde_json::from_value(v["next"].clone())
                .map_err(|e| format!("cursor shape: {e}"))?;
            Ok::<_, String>((items, next))
        }
    };
    let walk = |work_unit: Option<WorkUnitId>, limit: u32| async move {
        let (mut all, mut after, mut pages) = (vec![], None, 0);
        loop {
            let (items, next) = page(work_unit, after, limit).await?;
            ensure(items.len() <= limit as usize, "a page exceeds its limit")?;
            all.extend(items);
            pages += 1;
            ensure(pages < 50, "paging does not terminate")?;
            match next {
                Some(n) => after = Some(n),
                None => return Ok::<_, String>(all),
            }
        }
    };
    let mut expected = chain.clone();
    expected.push(other);
    expected.sort_by_key(|e| e.to_string());
    let all: Vec<ExecutionId> = walk(None, 2).await?.iter().map(|e| e.id).collect();
    ensure(
        all == expected,
        format!("pages must return every execution once in ID order: {all:?} vs {expected:?}"),
    )?;
    let attempts = walk(Some(wu1), 1).await?;
    let mut by_attempt = attempts.clone();
    by_attempt.sort_by_key(|e| e.attempt);
    ensure(
        by_attempt.iter().map(|e| e.id).collect::<Vec<_>>() == chain
            && by_attempt.iter().map(|e| e.attempt).collect::<Vec<_>>() == [1, 2, 3]
            && by_attempt[0].retry_of.is_none()
            && by_attempt[1].retry_of == Some(chain[0])
            && by_attempt[2].retry_of == Some(chain[1]),
        "the work-unit filter returns the attempt chain with retry_of links",
    )?;
    // The v0.1 form: an unpaged array, filtered by work unit.
    let legacy: Vec<Execution> = serde_json::from_value(
        ns.root
            .query(Query::ListExecutions {
                pack: Some(pack),
                state: None,
                work_unit: Some(wu2),
                after: None,
                limit: None,
            })
            .await
            .c()?,
    )
    .map_err(|e| format!("v0.1 shape: {e}"))?;
    ensure(
        legacy.len() == 1 && legacy[0].id == other,
        "the unpaged form returns an array filtered by work unit",
    )?;
    Ok(())
}

/// AEVC-LIFE-0012: `ListChangePacks` equals the authoritative scan whichever source serves
/// it, and a cursor is refused once its listing changed.
pub async fn list_change_packs(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    for _ in 0..3 {
        let p = ns.root.create_change_pack(PackSpec::default()).await.c()?;
        ns.root.seal(p, 1).await.c()?;
    }
    ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let list = |after: Option<String>, auth: bool| {
        let c = ns.root.clone();
        async move {
            c.query(Query::ListChangePacks {
                state: Some(PackState::Sealed),
                after,
                limit: Some(2),
                authoritative: Some(auth),
            })
            .await
        }
    };
    let collect = |auth: bool| async move {
        let mut out = vec![];
        let mut after = None;
        loop {
            let page = list(after, auth).await.c()?;
            for p in page["packs"].as_array().ok_or("packs")? {
                out.push(p["pack"].as_str().ok_or("pack")?.to_owned());
            }
            match page["next"].as_str() {
                Some(n) => after = Some(n.to_owned()),
                None => return Ok::<_, String>(out),
            }
        }
    };
    let served = collect(false).await?;
    let oracle = collect(true).await?;
    ensure(
        served == oracle && served.len() == 3,
        format!("listing {served:?} vs authoritative {oracle:?}"),
    )?;
    let first = list(None, false).await.c()?;
    let cursor = first["next"]
        .as_str()
        .ok_or("a first page of 2 out of 3 has a cursor")?
        .to_owned();
    let p = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    ns.root.seal(p, 1).await.c()?;
    expect_code(list(Some(cursor), false).await, ErrorCode::Conflict)?;
    Ok(())
}

/// AEVC-QRY-0001..0006: checkout-free inspection answers from protocol records, bounded and
/// keyset-paged.
/// AEVC-QRY-0007: operation status from the authoritative records; an unrecorded command is
/// never reported as failed, and a completed execution matches `GetExecution`.
pub async fn operation_status(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    let op =
        |request: Option<RequestId>, execution: Option<ExecutionId>, invocation: Option<String>| {
            Query::GetOperationStatus {
                request,
                caller: None,
                execution,
                invocation,
            }
        };
    let r = ns
        .root
        .command(Command::CreateChangePack {
            spec: PackSpec::default(),
        })
        .await
        .c()?;
    let s = ns
        .root
        .query(op(Some(r.request_id), None, None))
        .await
        .c()?;
    ensure(
        s["status"] == json!("COMPLETED")
            && s["outcome_known"] == json!(true)
            && s["receipt"] == json!(r.receipt)
            && s["command"] == json!("CreateChangePack"),
        format!("committed command: {s}"),
    )?;
    let s = ns.root.query(op(Some(fresh()), None, None)).await.c()?;
    ensure(
        s["status"] == json!("NOT_RECORDED") && s["outcome_known"] == json!(false),
        format!("unrecorded command is not a failure: {s}"),
    )?;
    let pack: PackId = r
        .result
        .id
        .as_deref()
        .ok_or("pack id")?
        .parse()
        .map_err(|_| "id")?;
    cx.run_effects(&ns.root, pack, vec![kv_set("op", "1")])
        .await?;
    let all = ns
        .root
        .query(Query::ListExecutions {
            pack: Some(pack),
            state: None,
            work_unit: None,
            after: None,
            limit: None,
        })
        .await
        .c()?;
    let exe: ExecutionId =
        serde_json::from_value(all[0]["id"].clone()).map_err(|e| e.to_string())?;
    let s = ns.root.query(op(None, Some(exe), None)).await.c()?;
    ensure(
        s["status"] == json!("COMPLETED")
            && s["execution"]["state"] == json!("SUCCEEDED")
            && s["execution"]["effects"] == json!(1),
        format!("completed execution: {s}"),
    )?;
    expect_code(
        ns.root.query(op(None, Some(fresh()), None)).await,
        ErrorCode::NotFound,
    )?;
    expect_code(
        ns.root
            .query(op(None, None, Some("inv_unknown".into())))
            .await,
        ErrorCode::NotFound,
    )?;
    expect_code(
        ns.root.query(op(None, None, None)).await,
        ErrorCode::InvalidArgument,
    )?;
    expect_code(
        ns.root.query(op(Some(fresh()), Some(exe), None)).await,
        ErrorCode::InvalidArgument,
    )?;
    Ok(())
}

/// AEVC-QRY-0008/0009: a bounded journal page walks the journal exactly once against
/// `ListEvents`, says `complete` only at the head, refuses a cursor ahead of the head, and paged
/// answers carry their watermark.
pub async fn bounded_journal(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    for _ in 0..3 {
        ns.root.create_change_pack(PackSpec::default()).await.c()?;
    }
    let oracle = ns
        .root
        .query(Query::ListEvents {
            after: 0,
            limit: None,
            kinds: vec![],
        })
        .await
        .c()?;
    let oracle: Vec<Value> = oracle
        .as_array()
        .ok_or("events")?
        .iter()
        .map(|e| e["sequence"].clone())
        .collect();
    let (mut seen, mut after, mut head) = (vec![], 0u64, 0u64);
    for _ in 0..1000 {
        let p = ns
            .root
            .query(Query::ListEventPage {
                after,
                limit: Some(2),
                kinds: vec![],
            })
            .await
            .c()?;
        let events = p["events"].as_array().ok_or("events")?;
        ensure(events.len() <= 2, "limit bounds the page")?;
        seen.extend(events.iter().map(|e| e["sequence"].clone()));
        after = p["next"].as_u64().ok_or("next")?;
        head = p["head"].as_u64().ok_or("head")?;
        if p["complete"] == json!(true) {
            break;
        }
    }
    // Events committed after the oracle read (none here) would only extend the page walk.
    ensure(
        seen.len() >= oracle.len() && seen[..oracle.len()] == oracle[..],
        format!("each event once, in order: {seen:?} vs {oracle:?}"),
    )?;
    expect_code(
        ns.root
            .query(Query::ListEventPage {
                after: head + 1_000_000,
                limit: None,
                kinds: vec![],
            })
            .await,
        ErrorCode::InvalidArgument,
    )?;
    // EVT-0007: a 0.2 subscription resuming past the head is refused, at open or as the
    // stream's first item.
    let opened = ns
        .root
        .subscribe(EventFilter {
            namespace: ns.id,
            after: head + 1_000_000,
            kinds: vec![],
            subjects: vec![],
        })
        .await;
    let refused = match opened {
        Err(e) => Err(e),
        Ok(mut stream) => {
            match tokio::time::timeout(Duration::from_secs(20), stream.next()).await {
                Ok(Some(item)) => item.map(|_| ()),
                Ok(None) => return Err("subscription past the head ended without an error".into()),
                Err(_) => return Err("subscription past the head was left waiting".into()),
            }
        }
    };
    expect_code(refused, ErrorCode::InvalidArgument)?;
    let page = ns
        .root
        .query(Query::ListBaselines {
            after: None,
            limit: Some(1),
        })
        .await
        .c()?;
    ensure(
        page["source_seq"].as_u64().is_some(),
        format!("paged answers name the journal sequence they observed: {page}"),
    )
}

/// AEVC-QRY-0010: typed citations of an evidence object within its subject pack.
pub async fn evidence_references(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let p = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let cand = ns.root.seal(p, 1).await.c()?;
    let register = |n: u8, sources: Vec<NodeRef>| {
        let root = &ns.root;
        async move {
            root.command(Command::RegisterEvidence {
                pack: p,
                generation: 1,
                candidate: cand,
                kind: "org.example.report".into(),
                payload: Blob {
                    media_type: "text/plain".into(),
                    data: vec![n],
                },
                schema: None,
                sources,
                extension: None,
                payload_ref: None,
            })
            .await
            .c()?
            .result
            .digest
            .ok_or_else(|| "evidence digest".to_string())
        }
    };
    let cited = register(1, vec![]).await?;
    let citing = register(2, vec![NodeRef::Digest(cited)]).await?;
    register(3, vec![]).await?;
    let r = ns
        .root
        .query(Query::ListEvidenceReferences {
            evidence: cited,
            after: None,
            limit: None,
        })
        .await
        .c()?;
    ensure(
        r["references"].as_array().map(Vec::len) == Some(1)
            && r["references"][0]["relation"] == json!("evidence_source")
            && r["references"][0]["digest"] == json!(citing)
            && r["references"][0]["candidate"] == json!(cand)
            && r["complete"] == json!(true)
            && r["scope"] == json!("subject_pack")
            && r["subject"]["pack"] == json!(p),
        format!("one typed citation: {r}"),
    )?;
    expect_code(
        ns.root
            .query(Query::ListEvidenceReferences {
                evidence: cand,
                after: None,
                limit: None,
            })
            .await,
        ErrorCode::InvalidArgument,
    )?;
    Ok(())
}

pub async fn inspection(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let (p1, d1) = cx.promote_empty(&ns.root).await?;
    let (_, d2) = cx.promote_empty(&ns.root).await?;
    let p = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let cand = ns.root.seal(p, 1).await.c()?;
    for i in 0..2 {
        ns.root
            .command(Command::RegisterEvidence {
                pack: p,
                generation: 1,
                candidate: cand,
                kind: "org.example.report".into(),
                payload: Blob {
                    media_type: "text/plain".into(),
                    data: vec![i],
                },
                schema: None,
                sources: vec![],
                extension: None,
                payload_ref: None,
            })
            .await
            .c()?;
    }
    // QRY-0001: one result per page, every evidence exactly once.
    let mut seen = vec![];
    let mut after = None;
    loop {
        let page = ns
            .root
            .query(Query::ListPackResults {
                pack: p,
                result: Some(ResultType::Evidence),
                generation: None,
                after,
                limit: Some(1),
            })
            .await
            .c()?;
        let items = page["results"].as_array().ok_or("results")?;
        ensure(items.len() <= 1, "limit bounds the page")?;
        seen.extend(items.iter().map(|r| r["digest"].clone()));
        match page["next"].as_u64() {
            Some(n) => after = Some(n),
            None => break,
        }
    }
    ensure(
        seen.len() == 2,
        format!("two evidence results, once each: {seen:?}"),
    )?;
    // QRY-0002.
    let s = ns.root.query(Query::GetPackStatus { pack: p }).await.c()?;
    ensure(
        s["state"] == json!("SEALED") && s["blocked"] == json!(true),
        format!("sealed, undecided: {s}"),
    )?;
    let s1 = ns.root.query(Query::GetPackStatus { pack: p1 }).await.c()?;
    ensure(
        s1["blocked"] == json!(false) && s1["decision"]["outcome"] == json!("ALLOW"),
        format!("promoted: {s1}"),
    )?;
    // QRY-0003/0004.
    let (a, _) = ns.root.create_baseline(vec![d1], vec![]).await.c()?;
    let (b, _) = ns.root.create_baseline(vec![d1, d2], vec![]).await.c()?;
    let list = ns
        .root
        .query(Query::ListBaselines {
            after: None,
            limit: Some(10),
        })
        .await
        .c()?;
    ensure(
        list["baselines"].as_array().map(Vec::len) == Some(2),
        format!("two baselines: {list}"),
    )?;
    let cmp = ns.root.query(Query::CompareBaselines { a, b }).await.c()?;
    ensure(
        cmp["only_b"] == json!([d2]) && cmp["common"] == json!([d1]),
        format!("comparison: {cmp}"),
    )?;
    // QRY-0005.
    let ph = ns.root.query(Query::GetProjectionHealth {}).await.c()?;
    ensure(
        ph["projections"][0]["name"] == json!("pack_status"),
        format!("projection health: {ph}"),
    )?;
    // QRY-0006: a three-unit chain, capped at depth 1.
    let q = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let mut chain = vec![];
    for g in 1..=3u64 {
        let r = ns
            .root
            .command(Command::AddWorkUnit {
                pack: q,
                expected_generation: g,
                kind: "org.example.task".into(),
                spec: None,
                depends_on: chain
                    .last()
                    .copied()
                    .map(NodeRef::from)
                    .into_iter()
                    .collect(),
            })
            .await
            .c()?;
        let w: WorkUnitId = r
            .result
            .id
            .as_deref()
            .ok_or("work unit id")?
            .parse()
            .map_err(|_| "id")?;
        chain.push(w);
    }
    let near = ns
        .root
        .query(Query::GetDependencyClosure {
            node: NodeRef::from(chain[2]),
            reverse: false,
            max_depth: Some(1),
            limit: None,
        })
        .await
        .c()?;
    ensure(
        near["nodes"] == json!([chain[1].to_string()]) && near["truncated"] == json!(true),
        format!("depth-capped closure: {near}"),
    )
}

/// MA-04 `promotion.stale_baseline_context` (AEVC-VRF-0007, AEVC-PRO-0001): verification and
/// acceptance bind the exact immutable Baseline context. A rebase between verification and
/// acceptance makes the earlier verification stale (no stale acceptance); an independently
/// created Baseline does not; the default context is explicitly no Baseline.
pub async fn stale_baseline_context(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    let c = &ns.root;
    let baseline = |m: Digest| async move {
        c.command(Command::CreateBaseline {
            members: vec![m],
            edges: vec![],
            policies: vec![],
            metadata: Default::default(),
        })
        .await
        .c()?
        .result
        .digest
        .ok_or_else(|| "baseline digest".to_string())
    };
    let (_, m1) = cx.promote_kv(c, "x", "1").await?;
    let (_, m2) = cx.promote_kv(c, "y", "1").await?;
    let x = baseline(m1).await?;
    let y = baseline(m2).await?;
    let gate: PolicyDocument = serde_json::from_value(json!({"name": "org.openaevc.conformance.context-gate", "rules": [{"id": "pass", "expr": {"verifier": {"kind": "kv.expect", "status": "PASS"}}}]})).map_err(|e| e.to_string())?;
    c.command(Command::RegisterPolicy {
        document: gate,
        mandatory: true,
    })
    .await
    .c()?;
    let body =
        |d: Digest| async move { c.get_object(d).await.c().map(|o| o.envelope().body.clone()) };
    let verified = |pack: PackId, g: u64| async move {
        c.run_verification(pack, g, "kv.expect", json!({"key": "p", "value": "1"}))
            .await
            .c()?
            .result
            .digest
            .ok_or_else(|| "verification digest".to_string())
    };
    let qualified = |pack: PackId, g: u64| async move {
        Ok::<_, String>(c.refresh_qualification(pack, g).await.c()?.result.state)
    };

    // P is built and verified against X.
    let spec = |ctx: BaselineContext| PackSpec {
        baseline_context: Some(ctx),
        ..Default::default()
    };
    let p = c
        .create_change_pack(spec(BaselineContext::Baseline(x)))
        .await
        .c()?;
    let g = cx.run_effects(c, p, vec![kv_set("p", "1")]).await?;
    c.seal(p, g).await.c()?;
    let v = verified(p, g).await?;
    ensure(
        body(v).await?["baseline_context"] == json!({"baseline": x}),
        "the verification result binds Baseline X",
    )?;
    ensure(
        qualified(p, g).await?.as_deref() == Some("QUALIFIED"),
        "P qualifies against X",
    )?;
    // Another agent rebases P onto Y before acceptance.
    c.command(Command::ReopenChangePack {
        pack: p,
        expected_generation: g,
        baseline_context: Some(BaselineContext::Baseline(y)),
    })
    .await
    .c()?;
    let e = c.promote(p, g).await.expect_err("stale acceptance");
    ensure(
        matches!(e.code, ErrorCode::NotQualified | ErrorCode::StaleGeneration),
        format!("promotion of the X-verified generation must fail, got {e}"),
    )?;
    c.seal(p, g + 1).await.c()?;
    ensure(
        qualified(p, g + 1).await?.as_deref() != Some("QUALIFIED"),
        "the verification against X never qualifies the generation rebased onto Y",
    )?;
    let v2 = verified(p, g + 1).await?;
    ensure(
        body(v2).await?["baseline_context"] == json!({"baseline": y}),
        "re-verification binds Baseline Y",
    )?;
    ensure(
        qualified(p, g + 1).await?.as_deref() == Some("QUALIFIED"),
        "P qualifies against Y",
    )?;
    let promoted = c.promote(p, g + 1).await.c()?;
    ensure(
        body(promoted).await?["baseline_context"] == json!({"baseline": y}),
        "the PromotedPack records the exact accepted context",
    )?;

    // Q is verified against X; an independently created Baseline does not stale it.
    let q = c
        .create_change_pack(spec(BaselineContext::Baseline(x)))
        .await
        .c()?;
    let gq = cx.run_effects(c, q, vec![kv_set("p", "1")]).await?;
    c.seal(q, gq).await.c()?;
    verified(q, gq).await?;
    ensure(
        qualified(q, gq).await?.as_deref() == Some("QUALIFIED"),
        "Q qualifies against X",
    )?;
    let z = baseline(m2).await?;
    ensure(z != x, "Z is a distinct Baseline")?;
    let qp = c.promote(q, gq).await.c()?;
    ensure(
        body(qp).await?["baseline_context"] == json!({"baseline": x}),
        "X is still the accepted context of Q",
    )?;

    // The default context is explicitly no Baseline; an unknown Baseline is refused.
    let r = c.create_change_pack(PackSpec::default()).await.c()?;
    ensure(
        c.get_change_pack(r).await.c()?.baseline_context == Some(BaselineContext::None),
        "a 0.2 pack without a named Baseline records explicitly none",
    )?;
    expect_code(
        c.create_change_pack(spec(BaselineContext::Baseline(m1)))
            .await,
        ErrorCode::NotFound,
    )
    .map(drop)
}

/// DEV-17 (AEVC-VRF-0008, AEVC-EXT-0005): a verifier reads only resources targeted by the
/// effects of the exact candidate it verifies. `kv.expect` reads `config.key` through
/// `resource.read`, so it is the probe:
/// - in scope (a set key; a key set then deleted): ordinary PASS;
/// - out of scope: `EXTENSION_FAILED`, never a recorded result (neither a FAIL nor a trusted
///   PASS), so a gated pack does not qualify. That holds although the pack's declared
///   `resource_refs`, the worker's attributes, an observation, a registered evidence input, a
///   dependency on a pack touching the key, and the pack's Baseline context all name it.
///
/// If the host classes the invocation external, it is left `INDETERMINATE` and only an
/// explicit `rerun_of` proceeds (AEVC-EXT-0014).
pub async fn read_scope(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let c = &ns.root;
    cx.setup_kv(&ns).await?;
    let gate: PolicyDocument = serde_json::from_value(json!({"name": "org.openaevc.conformance.scope-gate", "rules": [{"id": "pass", "expr": {"verifier": {"kind": "kv.expect", "status": "PASS"}}}]})).map_err(|e| e.to_string())?;
    // Baseline B and pack D each touch `b`; the pack under test never does.
    let (_, promoted_b) = cx.promote_kv(c, "b", "9").await?;
    let baseline_b = c
        .command(Command::CreateBaseline {
            members: vec![promoted_b],
            edges: vec![],
            policies: vec![],
            metadata: Default::default(),
        })
        .await
        .c()?
        .result
        .digest
        .ok_or("baseline digest")?;
    c.command(Command::RegisterPolicy {
        document: gate,
        mandatory: true,
    })
    .await
    .c()?;
    let d = c.create_change_pack(PackSpec::default()).await.c()?;
    let gd = cx.run_effects(c, d, vec![kv_set("b", "7")]).await?;
    c.seal(d, gd).await.c()?;
    let b_ref = crate::ctx::kv_resource("b");
    let pack = c
        .create_change_pack(PackSpec {
            resource_refs: vec![b_ref.clone()],
            baseline_context: Some(BaselineContext::Baseline(baseline_b)),
            ..PackSpec::default()
        })
        .await
        .c()?;
    let wu = c
        .add_work_unit(pack, 1, "org.openaevc.conformance.task")
        .await
        .c()?;
    c.command(Command::AddActiveDependency {
        pack,
        expected_generation: 2,
        from: pack.into(),
        to: d.into(),
        kind: ActiveEdgeKind::DependsOn,
        annotations: BTreeMap::new(),
    })
    .await
    .c()?;
    let mut req = cx.execution_request(pack, 3, wu, &["kv.set", "kv.delete"]);
    if let Some(w) = req.worker.as_mut() {
        w.attributes
            .insert("org.example.read".into(), "kv.entry:b".into());
    }
    let (exe, lease) = c.start_execution(req).await.c()?;
    c.heartbeat(&lease).await.c()?;
    c.command(Command::AppendObservation {
        execution: exe,
        lease: lease.id,
        kind: "org.example.wants".into(),
        payload: Some(json!({"resource": "kv.entry:b"})),
        blob: None,
        related_resources: vec![b_ref.clone()],
        related_effects: vec![],
        blob_ref: None,
    })
    .await
    .c()?;
    let delete_c = EffectProposal {
        kind: "kv.delete".into(),
        target: crate::ctx::kv_resource("c"),
        payload: json!({}),
        preconditions: vec![],
        outputs: vec![],
    };
    for e in [kv_set("a", "1"), kv_set("c", "2"), delete_c] {
        c.heartbeat(&lease).await.c()?;
        ensure(c.submit_effect(&lease, e).await.c()?, "effect was rejected")?;
    }
    c.heartbeat(&lease).await.c()?;
    c.complete_execution(&lease).await.c()?;
    let g = c.get_change_pack(pack).await.c()?.generation;
    let candidate = c.seal(pack, g).await.c()?;
    let claim = c
        .command(Command::RegisterEvidence {
            pack,
            generation: g,
            candidate,
            kind: "org.example.scope-claim".into(),
            payload: Blob {
                media_type: "application/json".into(),
                data: br#"{"resources":[{"kind":"kv.entry","locator":"b"}]}"#.to_vec(),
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
    let verifications = || async {
        let v = c
            .query(Query::ListPackResults {
                pack,
                result: Some(ResultType::Verification),
                generation: None,
                after: None,
                limit: None,
            })
            .await
            .c()?;
        Ok::<usize, String>(v["results"].as_array().map_or(0, Vec::len))
    };
    let run = |config: Value, evidence: Vec<Digest>, rerun_of: Option<String>| {
        c.command(Command::RunVerification {
            pack,
            generation: g,
            verifier: "kv.expect".into(),
            config: Some(config),
            evidence,
            rerun_of,
        })
    };
    // Out of scope first, on the untouched pack: an `absent` read of `b` would PASS, a value
    // read would FAIL; neither may be recorded.
    let mut pending: Option<String> = None;
    for (config, evidence) in [
        (json!({"key": "b", "absent": true}), vec![claim]),
        (json!({"key": "b", "value": "9"}), vec![]),
    ] {
        let before = cx.events(c).await?.len();
        let r = run(config, evidence, pending.take()).await;
        expect_code(r, ErrorCode::ExtensionFailed)?;
        let after = cx.events(c).await?;
        ensure(
            !after[before..]
                .iter()
                .any(|e| e.kind == "verification.completed"),
            "an out-of-scope read recorded a verification result",
        )?;
        pending = after[before..]
            .iter()
            .find(|e| e.kind == "extension.invocation_indeterminate")
            .and_then(|e| e.body["invocation"].as_str().map(str::to_owned));
        if pending.is_some() {
            expect_code(
                run(json!({"key": "a", "value": "1"}), vec![], None).await,
                ErrorCode::Conflict,
            )?;
        }
    }
    ensure(
        verifications().await? == 0,
        "out-of-scope reads left no result",
    )?;
    ensure(
        c.refresh_qualification(pack, g)
            .await
            .c()?
            .result
            .state
            .as_deref()
            == Some("SEALED"),
        "an out-of-scope read must not qualify the pack",
    )?;
    // In scope: the explicit rerun (when one is pending) and a deleted key both PASS.
    for config in [
        json!({"key": "a", "value": "1"}),
        json!({"key": "c", "absent": true}),
    ] {
        let r = run(config, vec![], pending.take()).await.c()?;
        let v: VerificationResult = c
            .get_object(r.result.digest.ok_or("result digest")?)
            .await
            .c()?
            .body()
            .c()?;
        ensure(
            v.status == VerificationStatus::Pass,
            "an in-scope read gives the ordinary result",
        )?;
    }
    ensure(verifications().await? == 2, "two in-scope results recorded")?;
    ensure(
        c.refresh_qualification(pack, g)
            .await
            .c()?
            .result
            .state
            .as_deref()
            == Some("QUALIFIED"),
        "in-scope PASS qualifies",
    )
}

/// T-11 (forged provenance; AEVC-OBS-0001, AEVC-EXE-0004): provenance is the runtime's, never
/// the submitter's. A proposal carrying its own `provenance` is malformed; another execution's
/// lease, a stolen lease and a kind outside the execution's scope are refused; only the
/// legitimate effect enters the candidate, with the runtime-assigned provenance.
pub async fn foreign_effect(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    let other = cx.member(&ns).await?;
    cx.grant(&ns, other.id, &["*"]).await?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let wu = ns.root.add_work_unit(pack, 1, "org.x.t").await.c()?;
    let wu2 = ns.root.add_work_unit(pack, 2, "org.x.t").await.c()?;
    let (exe, lease) = ns
        .root
        .start_execution(cx.execution_request(pack, 3, wu, &["kv.set"]))
        .await
        .c()?;
    let (exe2, lease2) = other
        .client
        .start_execution(cx.execution_request(pack, 3, wu2, &["kv.set"]))
        .await
        .c()?;
    let submit = |execution, lease, effect| Command::SubmitEffectProposal {
        execution,
        lease,
        effect,
        idempotency_key: None,
    };
    // A proposal with its own provenance (claiming another actor and execution).
    let mut forged =
        serde_json::to_value(submit(exe, lease.id, kv_set("f", "1"))).map_err(|e| e.to_string())?;
    fn effect_object(v: &mut Value) -> Option<&mut serde_json::Map<String, Value>> {
        let Value::Object(m) = v else { return None };
        if m.contains_key("payload") && m.contains_key("target") {
            return Some(m);
        }
        m.values_mut().find_map(effect_object)
    }
    effect_object(&mut forged)
        .ok_or("no effect in the command")?
        .insert(
            "provenance".into(),
            json!({"actor": other.id, "caller": other.id, "execution": exe2, "provider": "forged"}),
        );
    let env = cx.envelope_value(&ns.root_key, ns.root_id, Some(ns.id), forged)?;
    expect_code(
        cx.target.command_value(env).await,
        ErrorCode::InvalidArgument,
    )?;
    // Another execution's lease, and a lease used by a principal that does not own it.
    expect_code(
        ns.root
            .command(submit(exe, lease2.id, kv_set("g", "1")))
            .await,
        ErrorCode::Forbidden,
    )?;
    expect_code(
        other
            .client
            .command(submit(exe, lease.id, kv_set("h", "1")))
            .await,
        ErrorCode::Forbidden,
    )?;
    let mut wrong_kind = kv_set("i", "1");
    wrong_kind.kind = "kv.delete".into();
    expect_code(
        ns.root.command(submit(exe, lease.id, wrong_kind)).await,
        ErrorCode::Forbidden,
    )?;
    ensure(
        ns.root.submit_effect(&lease, kv_set("ok", "1")).await.c()?,
        "legitimate effect",
    )?;
    let p = ns.root.get_change_pack(pack).await.c()?;
    ensure(
        p.candidate_effects.len() == 1,
        format!("{} effects", p.candidate_effects.len()),
    )?;
    let prov = &p.candidate_effects[0].provenance;
    ensure(
        prov.actor == ns.root_id && prov.caller == ns.root_id && prov.execution == exe,
        format!("runtime-assigned provenance: {prov:?}"),
    )?;
    Ok(())
}
