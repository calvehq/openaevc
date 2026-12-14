//! Scenarios N (source-control independence) and O (non-software domain), plan §16.5.

use std::collections::BTreeSet;

use openaevc::protocol::*;
use openaevc_sdk::{OpenAevcClient, TypedClient};
use serde_json::{json, Value};

use crate::ctx::{ensure, exe_name, expect_code, Check, Ctx, Ns};
use crate::target::Client;
use crate::CaseResult;

const INV: &str = "org.example.inventory-ledger";
const INV_EXE: &str = "openaevc-example-inventory-ledger";

fn sku(code: &str) -> ResourceRef {
    ResourceRef {
        kind: "inv.sku".into(),
        locator: code.into(),
        version: None,
        extension: INV.into(),
    }
}

fn adjust(code: &str, field: &str, n: i64, reason: &str) -> EffectProposal {
    EffectProposal {
        kind: "inv.adjust".into(),
        target: sku(code),
        payload: json!({field: n, "reason": reason}),
        preconditions: vec![],
        outputs: vec![],
    }
}

/// Every key and string value of `v`, recursively.
fn walk(v: &Value, keys: &mut BTreeSet<String>, strings: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                keys.insert(k.clone());
                walk(x, keys, strings);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| walk(x, keys, strings)),
        Value::String(s) => strings.push(s.clone()),
        _ => {}
    }
}

/// No source-control or file-system notion in domain data: no such field name, no absolute or
/// relative path, no `.git` anywhere.
fn no_paths_or_git(what: &str, v: &Value) -> CaseResult {
    let (mut keys, mut strings) = (BTreeSet::new(), vec![]);
    walk(v, &mut keys, &mut strings);
    const FORBIDDEN: [&str; 10] = [
        "path",
        "file",
        "filename",
        "commit",
        "branch", // release-check: vocabulary probe (asserts absence)
        "repository",
        "repo",
        "git",
        "checkout",
        "worktree",
    ];
    if let Some(k) = keys.iter().find(|k| FORBIDDEN.contains(&k.as_str())) {
        return Err(format!("{what}: field {k:?}"));
    }
    if let Some(s) = strings.iter().find(|s| {
        s.starts_with('/') || s.starts_with("./") || s.contains(".git") || s.contains('\\')
    }) {
        return Err(format!("{what}: path-like value {s:?}"));
    }
    Ok(())
}

async fn run(
    cx: &Ctx,
    root: &Client,
    who: &Client,
    pack: PackId,
    effects: Vec<EffectProposal>,
) -> Result<(u64, Vec<CommandReceipt>), String> {
    let g = root.get_change_pack(pack).await.c()?.generation;
    let wu = root
        .add_work_unit(pack, g, "org.example.inventory.cycle")
        .await
        .c()?;
    let mut req = cx.execution_request(pack, g + 1, wu, &["inv.adjust"]);
    req.allowed_resources = vec![ResourceSelector {
        kind: "inv.sku".into(),
        locator_prefix: None,
    }];
    let (_, lease) = who.start_execution(req).await.c()?;
    let mut out = vec![];
    for e in effects {
        who.heartbeat(&lease).await.c()?;
        out.push(
            who.command(Command::SubmitEffectProposal {
                execution: lease.execution,
                lease: lease.id,
                effect: e,
                idempotency_key: None,
            })
            .await
            .c()?,
        );
    }
    who.heartbeat(&lease).await.c()?;
    who.complete_execution(&lease).await.c()?;
    Ok((g + 1, out))
}

/// Runs `inv.conservation` as `c`; `reader` (with `namespace.read`) fetches the result.
async fn conserved(
    c: &Client,
    reader: &Client,
    pack: PackId,
    g: u64,
    net: i64,
) -> Result<VerificationResult, String> {
    let d = c
        .run_verification(pack, g, "inv.conservation", json!({"net": net}))
        .await
        .c()?
        .result
        .digest
        .ok_or("verification digest")?;
    serde_json::from_value(
        reader
            .query(Query::GetVerification { digest: d })
            .await
            .c()?["envelope"]["body"]
            .clone(),
    )
    .map_err(|e| e.to_string())
}

/// Scenario O (rev 2): a non-software domain. The `inventory-ledger` example (opaque SKU
/// resources, `inv.adjust` movements and cycle counts, the `inv.conservation` verifier) runs A's
/// flow under a mandatory conservation policy; its facts lie under its declared
/// `fact_namespace`; an adjustment below zero is rejected by the domain; a Baseline of two packs
/// that counted one SKU differently is refused (`COMPOSITION_INVALID`); no domain object carries
/// a file-path or Git field. Reuses B-06.
pub async fn scenario_o(cx: &Ctx) -> CaseResult {
    let dir = cx.extensions()?;
    let name = exe_name(INV_EXE);
    let bytes = std::fs::read(dir.join(&name))
        .map_err(|e| format!("SKIP: {INV_EXE} not installed in the extension directory: {e}"))?;
    let ns: Ns = cx.namespace().await?;
    ns.root
        .register_extension(&name, openaevc::crypto::sha256(&bytes), vec![], true)
        .await
        .c()?;
    ns.root
        .command(Command::RegisterProvider {
            provider: crate::ctx::provider(ns.root_id, false),
        })
        .await
        .c()?;
    let doc: PolicyDocument = serde_json::from_value(json!({
        "name": "org.example.inventory.gate",
        "rules": [{"id": "conserved", "expr": {"verifier": {"kind": "inv.conservation", "status": "PASS"}}}]
    }))
    .map_err(|e| e.to_string())?;
    ns.root
        .command(Command::RegisterPolicy {
            document: doc,
            mandatory: true,
        })
        .await
        .c()?;
    let clerk = cx.member(&ns).await?;
    let p = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let mut body = cx.grant_body(
        ns.id,
        ns.root_id,
        clerk.id,
        &["execution.start", "inv.write", "verification.run"],
        None,
        0,
    );
    body.constraints
        .insert("aevc.packs".into(), json!([p.to_string()]));
    ns.root.issue_grant(body).await.c()?;

    // Receive 10 of SKU A7, move 4 to B2, count B2 at 4; a movement below zero is rejected.
    let (g, receipts) = run(
        cx,
        &ns.root,
        &clerk.client,
        p,
        vec![
            adjust("A7-RED", "delta", 10, "goods received"),
            adjust("A7-RED", "delta", -4, "moved to B2"),
            adjust("B2-RED", "delta", 4, "moved from A7"),
            adjust("B2-RED", "count", 4, "cycle count"),
            adjust("C9-BLUE", "delta", -1, "pick without stock"),
        ],
    )
    .await?;
    let states: Vec<Option<&str>> = receipts.iter().map(|r| r.result.state.as_deref()).collect();
    ensure(
        states
            == [
                Some("APPLIED"),
                Some("APPLIED"),
                Some("APPLIED"),
                Some("APPLIED"),
                Some("REJECTED"),
            ],
        format!("domain validation: {states:?}"),
    )?;
    let cand = ns.root.seal(p, g).await.c()?;
    let r = conserved(&clerk.client, &ns.root, p, g, 10).await?;
    ensure(
        r.status == VerificationStatus::Pass,
        format!("conservation {:?}", r.status),
    )?;
    let want = [
        ("org.example.inventory.net_delta", 10),
        ("org.example.inventory.movements", 3),
        ("org.example.inventory.skus", 2),
        ("org.example.inventory.counted_skus", 1),
    ];
    for (k, v) in want {
        ensure(
            r.facts.get(k) == Some(&FactValue::Int(v)),
            format!("fact {k}: {:?}", r.facts.get(k)),
        )?;
    }
    ensure(
        r.facts
            .keys()
            .all(|k| k.starts_with("org.example.inventory.")),
        format!(
            "facts outside the fact namespace: {:?}",
            r.facts.keys().collect::<Vec<_>>()
        ),
    )?;
    let q = ns.root.refresh_qualification(p, g).await.c()?;
    ensure(
        q.result.state.as_deref() == Some("QUALIFIED"),
        format!("qualification {:?}", q.result.state),
    )?;
    let promoted = ns.root.promote(p, g).await.c()?;

    // A second pack counting B2 differently: each promotes, together they conflict.
    let q2 = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let (g2, _) = run(
        cx,
        &ns.root,
        &ns.root,
        q2,
        vec![adjust("B2-RED", "count", 7, "recount")],
    )
    .await?;
    ns.root.seal(q2, g2).await.c()?;
    ensure(
        conserved(&ns.root, &ns.root, q2, g2, 0).await?.status == VerificationStatus::Pass,
        "a count moves nothing",
    )?;
    ns.root.refresh_qualification(q2, g2).await.c()?;
    let other = ns.root.promote(q2, g2).await.c()?;
    let e = expect_code(
        ns.root.create_baseline(vec![promoted, other], vec![]).await,
        ErrorCode::CompositionInvalid,
    )
    .map_err(|e| format!("conflicting counts composed: {e}"))?;
    ensure(
        e.message.contains("B2-RED") || e.message.contains("count"),
        format!("conflict names the SKU: {}", e.message),
    )?;
    let (_, baseline) = ns.root.create_baseline(vec![promoted], vec![]).await.c()?;

    // No file-path or Git field in any domain object.
    let pack = ns.root.get_change_pack(p).await.c()?;
    no_paths_or_git(
        "candidate effects",
        &serde_json::to_value(&pack.candidate_effects).map_err(|e| e.to_string())?,
    )?;
    for (what, d) in [
        ("candidate", cand),
        ("promoted pack", promoted),
        ("Baseline", baseline),
    ] {
        no_paths_or_git(what, &ns.root.get_object(d).await.c()?.envelope().body)?;
    }
    no_paths_or_git(
        "verification result",
        &serde_json::to_value(&r).map_err(|e| e.to_string())?,
    )?;
    Ok(())
}

/// Scenario N (rev 2): source-control independence. Scenario A's complete flow through the
/// non-Git reference adapter (§11.3: `reference-kv`, immutable versioned keys with compare and
/// selective reads), then a Baseline. Promotion and the Baseline succeed, the Baseline
/// re-validates from its immutable members, and no domain object carries a file-path or Git
/// field. The testkit adds what is not protocol-observable: no `git` on `PATH`, no checkout,
/// no Git dependency in the build graph and no file materialised outside the data root.
/// Reuses B-05.
pub async fn scenario_n(cx: &Ctx) -> CaseResult {
    let a = super::scenarios::a_flow(cx).await?;
    let root = &a.ns.root;
    let (_, baseline) = root.create_baseline(vec![a.promoted], vec![]).await.c()?;
    let v = root
        .query(Query::ValidateBaseline { digest: baseline })
        .await
        .c()?;
    ensure(v["valid"] == json!(true), format!("Baseline valid: {v}"))?;

    let pp: PromotedPack = root.get_object(a.promoted).await.c()?.body().c()?;
    let pack = root.get_change_pack(pp.pack).await.c()?;
    no_paths_or_git(
        "candidate effects",
        &serde_json::to_value(&pack.candidate_effects).map_err(|e| e.to_string())?,
    )?;
    for (what, d) in [
        ("candidate", a.candidate),
        ("verification result", a.verification),
        ("promoted pack", a.promoted),
        ("Baseline", baseline),
    ] {
        no_paths_or_git(what, &root.get_object(d).await.c()?.envelope().body)?;
    }
    Ok(())
}
