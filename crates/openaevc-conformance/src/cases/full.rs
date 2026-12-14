//! FULL profile: restart recovery and object exchange.

use std::collections::BTreeSet;
use std::sync::Arc;

use openaevc::protocol::*;
use openaevc::store::{SqliteOptions, SqliteStore};
use openaevc_sdk::{OpenAevcClient, TypedClient};
use serde_json::json;

use crate::ctx::{ensure, expect_code, Check, Ctx, Ns};
use crate::lifecycle::Lifecycle;
use crate::target::{Identity, Target};
use crate::CaseResult;

/// Promotion, journal and checkpoint consistency any target must show (REC-0003/0004).
async fn observable(cx: &Ctx, ns: &Ns) -> Result<Digest, String> {
    let pack = ns
        .root
        .create_change_pack(PackSpec {
            intent: Some(json!({"org.openaevc.conformance.notes": "x".repeat(20_000)})),
            ..Default::default()
        })
        .await
        .c()?;
    let promoted = cx.finish(&ns.root, pack, 1).await?;
    let p = ns.root.get_change_pack(pack).await.c()?;
    let info = p.promotion.ok_or("promoted pack without promotion info")?;
    ns.root.get_object(info.promotion_record).await.c()?;
    ns.root.get_object(promoted).await.c()?;
    let events = cx.events(&ns.root).await?;
    ensure(
        events.iter().any(|e| e.kind == "changepack.promoted"),
        "promotion without its audit event",
    )?;
    openaevc::core::events::verify_chain(&events, 0, Digest::ZERO)
        .map_err(|e| format!("journal: {}", e.message))?;
    Ok(promoted)
}

/// Runs a blocking lifecycle operation off the async runtime.
async fn lifecycle_op(
    l: &Arc<dyn Lifecycle>,
    f: fn(&dyn Lifecycle) -> Result<(), String>,
) -> Result<(), String> {
    let l = l.clone();
    tokio::task::spawn_blocking(move || f(l.as_ref()))
        .await
        .map_err(|e| e.to_string())?
}

/// Recovery through the transport: the harness really crashes and restarts the implementation on
/// the same data root (AEVC-REC-0001 to AEVC-REC-0004).
async fn remote_recovery(cx: &Ctx, l: Arc<dyn Lifecycle>) -> CaseResult {
    let ns = cx.namespace().await?;
    // 1. Persistent protocol state: a promoted pack (object stored in the CAS), a Baseline, a
    //    running execution holding a lease.
    let promoted = observable(cx, &ns).await?;
    let (_, baseline) = ns.root.create_baseline(vec![promoted], vec![]).await.c()?;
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
    // The heartbeat renews the lease: wait past the renewed expiry, not the admission-time one.
    let renewed = ns
        .root
        .heartbeat(&lease)
        .await
        .c()?
        .result
        .lease
        .unwrap_or_else(|| lease.clone());
    let before = cx.events(&ns.root).await?;
    let promoted_bytes = ns.root.get_object(promoted).await.c()?;

    // 2. Crash; leave a staged write behind; let the lease expire while the daemon is down.
    lifecycle_op(&l, |l| l.stop()).await?;
    let stray = l.data_root().join("tmp").join("conformance-stray");
    std::fs::write(&stray, b"partial").map_err(|e| e.to_string())?;
    let wait = cx.target.now().millis_until(renewed.expires_at).max(0) as u64 + 1_000;
    tokio::time::sleep(std::time::Duration::from_millis(wait)).await;

    // 3. Restart on the same data root.
    lifecycle_op(&l, |l| l.start()).await?;
    ensure(
        !stray.exists(),
        "startup must discard staged temporary writes",
    )?;
    // 4. Namespace and runtime state survive.
    ns.root.query(Query::GetNamespace {}).await.c()?;
    ensure(
        ns.root.get_change_pack(pack).await.c()?.state == PackState::Open,
        "pack state survives restart",
    )?;
    // 5. Immutable objects survive byte for byte and validate.
    ensure(
        ns.root.get_object(promoted).await.c()? == promoted_bytes,
        "promoted object bytes changed across restart",
    )?;
    // 6. The journal is preserved as a prefix and still hash-chains.
    let after = cx.events(&ns.root).await?;
    ensure(
        after.len() >= before.len() && after[..before.len()] == before[..],
        "restart must preserve the journal",
    )?;
    openaevc::core::events::verify_chain(&after, 0, Digest::ZERO)
        .map_err(|e| format!("journal after restart: {}", e.message))?;
    // 7. Promoted objects and Baselines remain valid.
    let v = ns
        .root
        .query(Query::ValidateBaseline { digest: baseline })
        .await
        .c()?;
    ensure(
        v["valid"] == true,
        format!("Baseline invalid after restart: {v}"),
    )?;
    // 8. Lease recovery: the lease expired while down, so the execution is LOST and its late
    //    effects are refused.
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
            "expired lease must be LOST after restart, found {:?}",
            e.state
        ),
    )?;
    expect_code(
        ns.root
            .command(Command::SubmitEffectProposal {
                execution: exe,
                lease: lease.id,
                effect: crate::ctx::kv_set("late", "1"),
                idempotency_key: None,
            })
            .await,
        ErrorCode::ExecutionLost,
    )?;
    // 10. No half-promoted state: every PROMOTED pack has its snapshot, record and event.
    for ev in after.iter().filter(|e| e.kind == "changepack.promoted") {
        for k in ["promoted_pack", "promotion_record"] {
            let d: Digest =
                serde_json::from_value(ev.body[k].clone()).map_err(|e| format!("{k}: {e}"))?;
            ns.root.get_object(d).await.c()?;
        }
    }
    // 9. Tampered authoritative state fails closed and is never repaired.
    lifecycle_op(&l, |l| l.stop()).await?;
    let hex = promoted
        .to_string()
        .trim_start_matches("sha256:")
        .to_owned();
    let cas = l
        .data_root()
        .join("objects/sha256")
        .join(&hex[..2])
        .join(&hex);
    let bytes = std::fs::read(&cas).map_err(|e| format!("promoted object not in the CAS: {e}"))?;
    std::fs::remove_file(&cas).map_err(|e| e.to_string())?;
    ensure(
        lifecycle_op(&l, |l| l.start()).await.is_err(),
        "a data root missing committed bytes must not start",
    )?;
    ensure(!cas.exists(), "corrupt state must not be silently repaired")?;
    std::fs::write(&cas, &bytes).map_err(|e| e.to_string())?;
    lifecycle_op(&l, |l| l.start()).await?;
    ns.root.get_object(promoted).await.c().map(drop)
}

pub async fn recovery(cx: &Ctx) -> CaseResult {
    if cx.target.is_remote() {
        return match cx.target.lifecycle() {
            Some(l) => remote_recovery(cx, l).await,
            None => {
                // The consistency a restart must preserve is still checked, but a restart was not.
                let ns = cx.namespace().await?;
                observable(cx, &ns).await?;
                Err(format!(
                    "{}restart, lease recovery and tamper checks need control of the target's process and data root (no lifecycle controller)",
                    crate::NOT_EXERCISED
                ))
            }
        };
    }
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let id = Identity::generate();
    let open = || -> Result<Ctx, ProtocolError> {
        let store = SqliteStore::open(dir.path(), SqliteOptions::create())?;
        Ok(Ctx::new(Target::with_store(Arc::new(store), &id, None)?))
    };
    let (ns_id, key, root_id, pack, exe, promoted, events) = {
        let cx1 = open().c()?;
        let ns = cx1.namespace().await?;
        let promoted = observable(&cx1, &ns).await?;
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
            .start_execution(cx1.execution_request(pack, 2, wu, &[]))
            .await
            .c()?;
        ns.root.heartbeat(&lease).await.c()?;
        id.clock
            .set(lease.expires_at.unix_nanos() as i64 + 1_000_000);
        let events = cx1.events(&ns.root).await?;
        (
            ns.id,
            ns.root_key.clone(),
            ns.root_id,
            pack,
            exe,
            promoted,
            events,
        )
    };
    // A staged write left by a crash.
    let stray = dir.path().join("tmp").join("conformance-stray");
    std::fs::write(&stray, b"partial").map_err(|e| e.to_string())?;
    {
        let cx2 = open().c()?;
        ensure(
            !stray.exists(),
            "startup must discard staged temporary writes",
        )?;
        let root = cx2.client_for(ns_id, key.clone(), root_id);
        let after = cx2.events(&root).await?;
        ensure(
            after.len() > events.len() && after[..events.len()] == events[..],
            "restart preserves the journal",
        )?;
        ensure(
            after[events.len()..]
                .iter()
                .any(|e| e.kind == "execution.lost"),
            "startup marks expired leases LOST",
        )?;
        let e: Execution = serde_json::from_value(
            root.query(Query::GetExecution { execution: exe })
                .await
                .c()?,
        )
        .map_err(|e| e.to_string())?;
        ensure(
            e.state == ExecutionState::Lost,
            "expired lease must be LOST after restart",
        )?;
        ensure(
            root.get_change_pack(pack).await.c()?.state == PackState::Open,
            "state survives restart",
        )?;
        root.get_object(promoted).await.c()?;
    }
    // Missing committed bytes: fail closed, never repair.
    let hex = promoted
        .to_string()
        .trim_start_matches("sha256:")
        .to_owned();
    let cas = dir.path().join("objects/sha256").join(&hex[..2]).join(&hex);
    let bytes = std::fs::read(&cas).map_err(|e| format!("promoted object not in the CAS: {e}"))?;
    std::fs::remove_file(&cas).map_err(|e| e.to_string())?;
    expect_code(open(), ErrorCode::StorageIntegrityError)?;
    ensure(!cas.exists(), "corrupt state must not be silently repaired")?;
    std::fs::write(&cas, &bytes).map_err(|e| e.to_string())?;
    let cx3 = open().c()?;
    cx3.client_for(ns_id, key, root_id)
        .get_object(promoted)
        .await
        .c()
        .map(drop)
}

fn digests(v: &serde_json::Value) -> Result<Vec<Digest>, String> {
    serde_json::from_value(v.clone()).map_err(|e| e.to_string())
}

pub async fn exchange(cx: &Ctx) -> CaseResult {
    let a = cx.namespace().await?;
    let alice = cx.member(&a).await?;
    cx.grant(&a, alice.id, &["*"]).await?;
    let (_, p0) = cx.promote_empty(&alice.client).await?;
    let (_, p1) = cx.promote_empty(&alice.client).await?;
    let (_, unrelated) = cx.promote_empty(&alice.client).await?;
    let (baseline, bd) = a.root.create_baseline(vec![p0, p1], vec![]).await.c()?;
    let closure = digests(
        &a.root
            .query(Query::GetBaselineClosure {
                baseline,
                after: None,
                limit: None,
            })
            .await
            .c()?["objects"],
    )?;
    let set: BTreeSet<_> = closure.iter().collect();
    ensure(
        set.contains(&bd) && set.contains(&p0) && set.contains(&p1),
        "closure contains the root and its members",
    )?;
    ensure(
        !set.contains(&unrelated),
        "closure contains nothing unreachable from the root",
    )?;

    let b = cx.namespace().await?;
    let missing = digests(
        &b.root
            .query(Query::ComputeMissingObjects {
                digests: closure.clone(),
            })
            .await
            .c()?,
    )?;
    ensure(
        missing.len() == closure.len(),
        "a fresh Namespace sees none of another Namespace's objects",
    )?;
    // Import everything but one non-root object: the root is present, its closure is not.
    let withheld = *missing
        .iter()
        .find(|d| **d != bd)
        .ok_or("closure has only its root")?;
    let put = |d: Digest| {
        let (a, b) = (a.root.clone(), b.root.clone());
        async move {
            let bytes = a.get_object(d).await.c()?.bytes().to_vec();
            b.command(Command::PutImmutableObject { digest: d, bytes })
                .await
                .c()
        }
    };
    for d in missing.iter().filter(|d| **d != withheld) {
        put(*d).await?;
    }
    let partial = b
        .root
        .query(Query::GetObjectClosure {
            digest: bd,
            after: None,
            limit: None,
        })
        .await
        .c()?;
    ensure(
        partial["missing"] == json!([withheld]),
        format!("closure must report the withheld object: {partial}"),
    )?;
    let v = b
        .root
        .query(Query::ValidateBaseline { digest: bd })
        .await
        .c()?;
    ensure(
        v["valid"] == false,
        format!("a Baseline with an incomplete closure must not validate: {v}"),
    )?;
    put(withheld).await?;
    let v = b
        .root
        .query(Query::ValidateBaseline { digest: bd })
        .await
        .c()?;
    ensure(
        v["valid"] == true,
        format!("imported closure validates independently: {v}"),
    )?;
    let obj = b
        .root
        .query(Query::GetObjectClosure {
            digest: bd,
            after: None,
            limit: None,
        })
        .await
        .c()?;
    ensure(obj["missing"] == json!([]), "complete closure")?;

    // Imported grants, principals and manifests confer nothing.
    expect_code(
        b.root
            .query(Query::GetPrincipal {
                principal: alice.id,
            })
            .await,
        ErrorCode::NotFound,
    )?;
    let alice_on_b = cx.client_for(b.id, alice.key.clone(), alice.id);
    expect_code(
        alice_on_b.query(Query::GetNamespace {}).await,
        ErrorCode::Unauthorized,
    )?;
    ensure(
        b.root.query(Query::ListExtensions {}).await.c()? == json!([]),
        "imported manifests register nothing",
    )?;

    // Accepted objects never change: re-import is a no-op, altered bytes are refused.
    let before = b.root.get_object(p0).await.c()?;
    put(p0).await?;
    let mut altered = before.bytes().to_vec();
    if let Some(x) = altered.last_mut() {
        *x ^= 1;
    }
    expect_code(
        b.root
            .command(Command::PutImmutableObject {
                digest: p0,
                bytes: altered,
            })
            .await,
        ErrorCode::DigestMismatch,
    )?;
    ensure(
        b.root.get_object(p0).await.c()? == before,
        "stored objects are immutable",
    )
}

/// AEVC-XCH-0003: imported objects are inert — they never authorize, gate, or become accepted
/// state in the importing Namespace.
pub async fn inert_imports(cx: &Ctx) -> CaseResult {
    let a = cx.namespace().await?;
    let b = cx.namespace().await?;
    let copy = |d: Digest| {
        let (a, b) = (a.root.clone(), b.root.clone());
        async move {
            let bytes = a.get_object(d).await.c()?.bytes().to_vec();
            b.command(Command::PutImmutableObject { digest: d, bytes })
                .await
                .c()
        }
    };
    // A promoted pack (with its whole closure) imported from A is not a member B may accept.
    let (_, promoted) = cx.promote_empty(&a.root).await?;
    let closure = a
        .root
        .query(Query::GetPackClosure {
            digest: promoted,
            after: None,
            limit: None,
        })
        .await
        .c()?;
    for d in serde_json::from_value::<Vec<Digest>>(closure["objects"].clone())
        .map_err(|e| e.to_string())?
    {
        copy(d).await?;
    }
    expect_code(
        b.root.create_baseline(vec![promoted], vec![]).await,
        ErrorCode::InvalidArgument,
    )
    .map_err(|e| format!("imported promoted pack as Baseline member: {e}"))?;

    // A policy registered in A is imported into B; it cannot gate a pack in B.
    let doc: PolicyDocument = serde_json::from_value(json!({"name": "org.openaevc.conformance.inert", "rules": [{"id": "pass", "expr": {"verifier": {"kind": "kv.expect", "status": "PASS"}}}]}))
        .map_err(|e| e.to_string())?;
    let policy = a
        .root
        .command(Command::RegisterPolicy {
            document: doc,
            mandatory: false,
        })
        .await
        .c()?
        .result
        .digest
        .ok_or("policy digest")?;
    copy(policy).await?;
    let spec = PackSpec {
        required_policies: vec![policy],
        ..Default::default()
    };
    expect_code(
        b.root.create_change_pack(spec).await,
        ErrorCode::InvalidArgument,
    )
    .map_err(|e| format!("imported policy as a gate: {e}"))?;

    // A grant signed by B's root but never issued in B, imported as an object, can neither
    // authorize its subject nor serve as a delegation parent.
    let m = cx.member(&b).await?;
    cx.grant(&b, m.id, &["grant.issue"]).await?;
    let body = cx.grant_body(b.id, b.root_id, m.id, &["*"], None, 1);
    let signed = openaevc::authority::sign_grant(body, b.root_key.as_ref()).c()?;
    let env = ObjectEnvelope {
        kind: ObjectKind::CapabilityGrant,
        protocol_version: openaevc::protocol::PROTOCOL_0_1,
        namespace: b.id,
        id: Some(signed.body.id.to_string()),
        created_seq: 1,
        creator: b.root_id,
        body: serde_json::to_value(&signed).map_err(|e| e.to_string())?,
        signatures: vec![],
    };
    let obj = openaevc::core::ImmutableObject::build(env).c()?;
    b.root
        .command(Command::PutImmutableObject {
            digest: obj.digest(),
            bytes: obj.bytes().to_vec(),
        })
        .await
        .c()?;
    expect_code(
        m.client.create_change_pack(PackSpec::default()).await,
        ErrorCode::Forbidden,
    )
    .map_err(|e| format!("imported grant authorized its subject: {e}"))?;
    let child = cx.grant_body(
        b.id,
        m.id,
        m.id,
        &["changepack.create"],
        Some(obj.digest()),
        0,
    );
    expect_code(m.client.issue_grant(child).await, ErrorCode::Forbidden)
        .map_err(|e| format!("imported grant accepted as a parent: {e}"))?;
    expect_code(
        m.client.create_change_pack(PackSpec::default()).await,
        ErrorCode::Forbidden,
    )
    .map(drop)
}

/// A target whose data root this process can stop, tamper with and restart: a private
/// in-process SQLite root, or a remote implementation behind a lifecycle controller whose data
/// root is a reference SQLite root.
pub(super) struct Controlled {
    dir: Option<tempfile::TempDir>,
    /// The outer target's extension directory, kept for the restartable local runtime.
    extensions: Option<std::path::PathBuf>,
    id: Identity,
    life: Option<Arc<dyn Lifecycle>>,
    local: Option<Ctx>,
}

impl Controlled {
    pub(super) fn new(cx: &Ctx, what: &str) -> Result<Self, String> {
        let id = Identity::generate();
        if cx.target.is_remote() {
            let l = cx.target.lifecycle().ok_or_else(|| {
                format!(
                    "{}{what} needs control of the target's process and data root (no lifecycle controller)",
                    crate::NOT_EXERCISED
                )
            })?;
            return Ok(Controlled {
                dir: None,
                extensions: None,
                id,
                life: Some(l),
                local: None,
            });
        }
        let mut c = Controlled {
            dir: Some(tempfile::tempdir().map_err(|e| e.to_string())?),
            extensions: cx.target.extensions().map(|p| p.to_path_buf()),
            id,
            life: None,
            local: None,
        };
        c.open_local().c()?;
        Ok(c)
    }

    pub(super) fn open_local(&mut self) -> Result<(), ProtocolError> {
        let dir = self
            .dir
            .as_ref()
            .map(|d| d.path())
            .unwrap_or(std::path::Path::new(""));
        let store = SqliteStore::open(dir, SqliteOptions::create())?;
        self.local = Some(Ctx::new(Target::with_store(
            Arc::new(store),
            &self.id,
            self.extensions.clone(),
        )?));
        Ok(())
    }

    pub(super) fn ctx<'a>(&'a self, outer: &'a Ctx) -> &'a Ctx {
        self.local.as_ref().unwrap_or(outer)
    }

    pub(super) fn root(&self) -> std::path::PathBuf {
        match (&self.dir, &self.life) {
            (Some(d), _) => d.path().to_path_buf(),
            (None, Some(l)) => l.data_root().to_path_buf(),
            _ => std::path::PathBuf::new(),
        }
    }

    pub(super) async fn stop(&mut self) -> CaseResult {
        match &self.life {
            Some(l) => lifecycle_op(l, |l| l.stop()).await,
            None => {
                self.local = None;
                Ok(())
            }
        }
    }

    /// Restarts; `Err` carries the refusal (the error code for in-process targets).
    pub(super) async fn start(&mut self) -> Result<(), String> {
        match &self.life {
            Some(l) => lifecycle_op(l, |l| l.start()).await,
            None => self.open_local().map_err(|e| e.to_string()),
        }
    }

    /// Starting must be refused because authoritative state was tampered with.
    pub(super) async fn start_refused(&mut self, what: &str) -> CaseResult {
        match self.start().await {
            Ok(()) => Err(format!(
                "{what}: the implementation started on tampered state"
            )),
            Err(e) if self.life.is_some() || e.contains("STORAGE_INTEGRITY_ERROR") => Ok(()),
            Err(e) => Err(format!("{what}: expected STORAGE_INTEGRITY_ERROR, got {e}")),
        }
    }

    pub(super) fn store(&self) -> Result<SqliteStore, String> {
        SqliteStore::open(&self.root(), SqliteOptions::default()).map_err(|e| {
            format!(
                "{}the data root is not a reference SQLite root: {e}",
                crate::NOT_EXERCISED
            )
        })
    }

    pub(super) fn read(&self, kind: &str, key: &str) -> Result<serde_json::Value, String> {
        Ok(
            openaevc::store::Store::get_aggregate(&self.store()?, kind, key)
                .c()?
                .ok_or_else(|| format!("aggregate {kind}/{key} not found"))?
                .body,
        )
    }

    #[cfg(feature = "fault-injection")]
    pub(super) fn tamper(
        &self,
        kind: &str,
        key: &str,
        body: Option<serde_json::Value>,
    ) -> CaseResult {
        self.store()?
            .tamper_aggregate_for_tests(kind, key, body)
            .c()
    }

    #[cfg(not(feature = "fault-injection"))]
    pub(super) fn tamper(
        &self,
        _kind: &str,
        _key: &str,
        _body: Option<serde_json::Value>,
    ) -> CaseResult {
        Err(format!(
            "{}data-root tampering needs a conformance build with the `fault-injection` feature",
            crate::NOT_EXERCISED
        ))
    }
}

/// AEVC-REC-0005 (D11): every commit declares its aggregate writes in the journal; a modified,
/// deleted or injected aggregate row makes startup fail closed, and nothing is repaired.
pub async fn state_integrity(cx: &Ctx) -> CaseResult {
    let mut c = Controlled::new(cx, "aggregate tampering")?;
    let (ns_id, root_key, root_id, pack) = {
        let cx1 = c.ctx(cx);
        let ns = cx1.namespace().await?;
        let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
        let events = cx1.events(&ns.root).await?;
        ensure(
            events
                .first()
                .is_some_and(|e| e.body.get("aevc.genesis").is_some())
                && events
                    .last()
                    .is_some_and(|e| e.body.get("aevc.state_delta").is_some()),
            "the journal carries genesis and per-commit state deltas",
        )?;
        (ns.id, ns.root_key.clone(), ns.root_id, pack)
    };
    c.stop().await?;
    let key = format!("{ns_id}/{pack}");
    let body = c.read("pack", &key)?;
    let mut modified = body.clone();
    modified["state"] = json!("PROMOTED");
    let injected = format!("{ns_id}/injected");
    for (what, k, v) in [
        ("modified row", &key, Some(modified)),
        ("deleted row", &key, None),
        ("injected row", &injected, Some(json!({"x": 1}))),
    ] {
        c.tamper("pack", k, v)?;
        c.start_refused(what).await?;
        if k == &injected {
            c.tamper("pack", k, None)?;
        } else {
            c.tamper("pack", &key, Some(body.clone()))?;
        }
    }
    c.start().await?;
    // Fresh clients: an in-process client would keep the stopped runtime (and its lock) alive.
    let cx1 = c.ctx(cx);
    let client = cx1
        .target
        .client(cx1.target.session(root_key, root_id, Some(ns_id)));
    let p = client.get_change_pack(pack).await.c()?;
    ensure(p.id == pack, "restored state serves again")
}

/// AEVC-CAP-0008 (D6): authority lookups fail closed. In-process, a storage failure on grant
/// lookups (leaf, parent and revocation) yields `INTERNAL`, never authorization or an ordinary
/// denial. On every controllable target, clearing the revocation flag of a revoked grant in the
/// data root is detected: the implementation refuses to start rather than reauthorize.
pub async fn fail_closed_authority(cx: &Ctx) -> CaseResult {
    #[cfg(feature = "fault-injection")]
    if !cx.target.is_remote() {
        storage_failure_fails_closed().await?;
    }
    let mut c = Controlled::new(cx, "authority tampering")?;
    let (ns_id, parent_id, bob_key, bob_id) = {
        let cx1 = c.ctx(cx);
        let ns = cx1.namespace().await?;
        let alice = cx1.member(&ns).await?;
        let bob = cx1.member(&ns).await?;
        let pb = cx1.grant_body(
            ns.id,
            ns.root_id,
            alice.id,
            &["changepack.create", "grant.issue"],
            None,
            1,
        );
        let parent_id = pb.id;
        let parent = ns.root.issue_grant(pb.clone()).await.c()?;
        let mut cb = cx1.grant_body(
            ns.id,
            alice.id,
            bob.id,
            &["changepack.create"],
            Some(parent),
            0,
        );
        cb.expires_at = pb.expires_at;
        cb.not_before = pb.not_before;
        alice.client.issue_grant(cb).await.c()?;
        ns.root
            .command(Command::RevokeCapabilityGrant {
                grant: parent_id,
                reason: None,
            })
            .await
            .c()?;
        expect_code(
            bob.client.create_change_pack(PackSpec::default()).await,
            ErrorCode::CapabilityRevoked,
        )?;
        (ns.id, parent_id, bob.key.clone(), bob.id)
    };
    c.stop().await?;
    let key = format!("{ns_id}/{parent_id}");
    let rec = c.read("grant", &key)?;
    let mut cleared = rec.clone();
    cleared["revoked"] = json!(false);
    c.tamper("grant", &key, Some(cleared))?;
    c.start_refused("cleared revocation flag").await?;
    c.tamper("grant", &key, Some(rec))?;
    c.start().await?;
    let cx1 = c.ctx(cx);
    let bob_client = cx1
        .target
        .client(cx1.target.session(bob_key, bob_id, Some(ns_id)));
    expect_code(
        bob_client.create_change_pack(PackSpec::default()).await,
        ErrorCode::CapabilityRevoked,
    )
    .map(drop)
}

#[cfg(feature = "fault-injection")]
#[cfg(feature = "fault-injection")]
async fn storage_failure_fails_closed() -> CaseResult {
    use openaevc::store::{FaultyStore, MemoryStore};
    let store = Arc::new(FaultyStore::new(Arc::new(MemoryStore::new())));
    let id = Identity::generate();
    let cx = Ctx::new(Target::with_store(store.clone(), &id, None).c()?);
    let ns = cx.namespace().await?;
    let alice = cx.member(&ns).await?;
    let bob = cx.member(&ns).await?;
    let pb = cx.grant_body(
        ns.id,
        ns.root_id,
        alice.id,
        &["changepack.create", "grant.issue"],
        None,
        1,
    );
    let parent_id = pb.id;
    let parent = ns.root.issue_grant(pb.clone()).await.c()?;
    let mut cb = cx.grant_body(
        ns.id,
        alice.id,
        bob.id,
        &["changepack.create"],
        Some(parent),
        0,
    );
    cb.expires_at = pb.expires_at;
    cb.not_before = pb.not_before;
    alice.client.issue_grant(cb).await.c()?;
    for revoked in [false, true] {
        if revoked {
            ns.root
                .command(Command::RevokeCapabilityGrant {
                    grant: parent_id,
                    reason: None,
                })
                .await
                .c()?;
        }
        store.fail_kinds(&["grant"]);
        let r = bob.client.create_change_pack(PackSpec::default()).await;
        store.fail_kinds(&[]);
        expect_code(r, ErrorCode::Internal).map_err(|e| format!("revoked={revoked}: {e}"))?;
    }
    expect_code(
        bob.client.create_change_pack(PackSpec::default()).await,
        ErrorCode::CapabilityRevoked,
    )
    .map(drop)
}

/// AEVC-XCH-0005/0006 (D9): a `blob_manifest` is structurally bounded, and commits only once
/// every chunk is present, sized exactly and the reassembled content re-hashes to
/// `content_digest`; failures record nothing.
pub async fn blob_manifest(cx: &Ctx) -> CaseResult {
    const CS: usize = 65_536;
    let ns = cx.namespace().await?;
    let env = |kind: ObjectKind, body: serde_json::Value| -> Result<(Digest, Vec<u8>), String> {
        let e = ObjectEnvelope {
            kind,
            protocol_version: openaevc::protocol::compat::object_version(kind, &body),
            namespace: ns.id,
            id: None,
            created_seq: 1,
            creator: ns.root_id,
            body,
            signatures: vec![],
        };
        let bytes = openaevc::canonical::to_canonical(&e).map_err(|e| e.to_string())?;
        Ok((openaevc::crypto::sha256(&bytes), bytes))
    };
    let put = |(digest, bytes): (Digest, Vec<u8>)| {
        let c = ns.root.clone();
        async move {
            c.command(Command::PutImmutableObject { digest, bytes })
                .await
        }
    };
    let data: Vec<u8> = (0..CS + 9).map(|i| (i % 253) as u8).collect();
    let blob = |d: &[u8]| {
        env(
            ObjectKind::Blob,
            json!({"media_type": "application/octet-stream", "data": b64::encode(d)}),
        )
    };
    let (c0, c1) = (blob(&data[..CS])?, blob(&data[CS..])?);
    let manifest = |cs: usize, content: Digest| {
        env(
            ObjectKind::BlobManifest,
            json!({"total_length": data.len(), "chunk_size": cs, "chunks": [c0.0, c1.0], "content_digest": content}),
        )
    };
    let good = manifest(CS, openaevc::crypto::sha256(&data))?;
    put(c0.clone()).await.c()?;
    let e = expect_code(put(good.clone()).await, ErrorCode::ContentMissing)?;
    ensure(
        e.object_ids == vec![c1.0.to_string()],
        format!(
            "CONTENT_MISSING must name the missing chunk: {:?}",
            e.object_ids
        ),
    )?;
    put(c1.clone()).await.c()?;
    expect_code(
        put(manifest(1_000, openaevc::crypto::sha256(&data))?).await,
        ErrorCode::InvalidArgument,
    )?;
    expect_code(
        put(manifest(CS, openaevc::crypto::sha256(b"other"))?).await,
        ErrorCode::DigestMismatch,
    )?;
    let has = ns
        .root
        .query(Query::HasObject {
            digests: vec![good.0],
        })
        .await
        .c()?;
    ensure(
        has[good.0.to_string()] == json!(false),
        "a refused manifest records nothing",
    )?;
    put(good.clone()).await.c()?;
    let has = ns
        .root
        .query(Query::HasObject {
            digests: vec![good.0],
        })
        .await
        .c()?;
    ensure(
        has[good.0.to_string()] == json!(true),
        "the complete manifest is indexed",
    )
}

/// AEVC-XCH-0008 (D9): batch import is atomic; chunk lists and closures page.
pub async fn paged_exchange(cx: &Ctx) -> CaseResult {
    const CS: usize = 65_536;
    let ns = cx.namespace().await?;
    let env = |kind: ObjectKind, body: serde_json::Value| -> Result<ObjectUpload, String> {
        let e = ObjectEnvelope {
            kind,
            protocol_version: openaevc::protocol::compat::object_version(kind, &body),
            namespace: ns.id,
            id: None,
            created_seq: 1,
            creator: ns.root_id,
            body,
            signatures: vec![],
        };
        let bytes = openaevc::canonical::to_canonical(&e).map_err(|e| e.to_string())?;
        Ok(ObjectUpload {
            digest: openaevc::crypto::sha256(&bytes),
            bytes,
        })
    };
    let data: Vec<u8> = (0..3 * CS).map(|i| (i % 241) as u8).collect();
    let mut chunks = vec![];
    for part in data.chunks(CS) {
        chunks.push(env(
            ObjectKind::Blob,
            json!({"media_type": "application/octet-stream", "data": b64::encode(part)}),
        )?);
    }
    let digests: Vec<Digest> = chunks.iter().map(|c| c.digest).collect();
    let manifest = env(
        ObjectKind::BlobManifest,
        json!({"total_length": data.len(), "chunk_size": CS, "chunks": digests,
               "content_digest": openaevc::crypto::sha256(&data)}),
    )?;
    // Atomic: a corrupted member fails the batch and nothing is indexed.
    let mut bad = chunks[1].clone();
    bad.digest = openaevc::crypto::sha256(b"other");
    expect_code(
        ns.root
            .command(Command::PutImmutableObjects {
                objects: vec![chunks[0].clone(), bad],
            })
            .await,
        ErrorCode::DigestMismatch,
    )?;
    let has = ns
        .root
        .query(Query::HasObject {
            digests: vec![digests[0]],
        })
        .await
        .c()?;
    ensure(
        has[digests[0].to_string()] == json!(false),
        "a failed batch indexes nothing",
    )?;
    let mut batch = chunks.clone();
    batch.push(manifest.clone());
    ns.root
        .command(Command::PutImmutableObjects { objects: batch })
        .await
        .c()?;
    let page = ns
        .root
        .query(Query::ListManifestChunks {
            manifest: manifest.digest,
            after: None,
            limit: Some(2),
        })
        .await
        .c()?;
    ensure(
        page["chunks"].as_array().map(Vec::len) == Some(2) && page["next"] == json!(1),
        format!("first chunk page: {page}"),
    )?;
    let page = ns
        .root
        .query(Query::ListManifestChunks {
            manifest: manifest.digest,
            after: Some(1),
            limit: Some(2),
        })
        .await
        .c()?;
    ensure(
        page["chunks"][0]["index"] == json!(2) && page["next"].is_null(),
        format!("last chunk page: {page}"),
    )?;
    let mut seen = vec![];
    let mut after = None;
    for _ in 0..10 {
        let p = ns
            .root
            .query(Query::GetObjectClosure {
                digest: manifest.digest,
                after,
                limit: Some(3),
            })
            .await
            .c()?;
        let objs: Vec<Digest> =
            serde_json::from_value(p["objects"].clone()).map_err(|e| e.to_string())?;
        seen.extend(objs);
        match p["next"].as_str() {
            Some(n) => after = Some(n.parse().map_err(|_| "next")?),
            None => break,
        }
    }
    let mut want = digests.clone();
    want.push(manifest.digest);
    want.sort();
    ensure(
        seen == want,
        format!("closure pages must cover the closure once, in order: {seen:?}"),
    )
}

/// AEVC-XCH-0007 (D9): staged chunks stay private until finalize indexes them atomically.
pub async fn staged_upload(cx: &Ctx) -> CaseResult {
    const CS: usize = 65_536;
    let ns = cx.namespace().await?;
    let env = |kind: ObjectKind, body: serde_json::Value| -> Result<ObjectUpload, String> {
        let e = ObjectEnvelope {
            kind,
            protocol_version: openaevc::protocol::compat::object_version(kind, &body),
            namespace: ns.id,
            id: None,
            created_seq: 1,
            creator: ns.root_id,
            body,
            signatures: vec![],
        };
        let bytes = openaevc::canonical::to_canonical(&e).map_err(|e| e.to_string())?;
        Ok(ObjectUpload {
            digest: openaevc::crypto::sha256(&bytes),
            bytes,
        })
    };
    let data: Vec<u8> = (0..2 * CS + 3)
        .map(|i| ((i % 239) as u8) ^ ((i / CS) as u8))
        .collect();
    let mut chunks = vec![];
    for part in data.chunks(CS) {
        chunks.push(env(
            ObjectKind::Blob,
            json!({"media_type": "application/octet-stream", "data": b64::encode(part)}),
        )?);
    }
    let digests: Vec<Digest> = chunks.iter().map(|c| c.digest).collect();
    let manifest = env(
        ObjectKind::BlobManifest,
        json!({"total_length": data.len(), "chunk_size": CS, "chunks": digests,
               "content_digest": openaevc::crypto::sha256(&data)}),
    )?;
    let m = manifest.digest;
    ns.root
        .command(Command::BeginUpload {
            manifest: manifest.clone(),
        })
        .await
        .c()?;
    for (i, ch) in chunks.iter().enumerate().take(2) {
        ns.root
            .command(Command::PutStagedChunk {
                manifest: m,
                index: i as u32,
                bytes: ch.bytes.clone(),
            })
            .await
            .c()?;
    }
    // A well-formed blob of the right length that is not chunk `index` is refused, even where
    // that index is already staged (§16.4 `mutant.staged_chunk_digest_unchecked`).
    for (index, other) in [(0u32, 1usize), (1, 0)] {
        expect_code(
            ns.root
                .command(Command::PutStagedChunk {
                    manifest: m,
                    index,
                    bytes: chunks[other].bytes.clone(),
                })
                .await,
            ErrorCode::DigestMismatch,
        )
        .map_err(|e| format!("chunk {other}'s bytes at index {index}: {e}"))?;
    }
    let has = |d: Digest| {
        let c = ns.root.clone();
        async move {
            c.query(Query::HasObject { digests: vec![d] })
                .await
                .map(|v| v[d.to_string()] == json!(true))
        }
    };
    ensure(
        !has(digests[0]).await.c()?,
        "a staged chunk must not be visible before finalize",
    )?;
    let e = expect_code(
        ns.root
            .command(Command::FinalizeUpload { manifest: m })
            .await,
        ErrorCode::ContentMissing,
    )?;
    ensure(
        e.object_ids == vec![digests[2].to_string()],
        format!(
            "CONTENT_MISSING must name the unstaged chunk: {:?}",
            e.object_ids
        ),
    )?;
    let st = ns
        .root
        .query(Query::GetUpload {
            manifest: m,
            after: None,
            limit: None,
        })
        .await
        .c()?;
    ensure(st["missing"] == json!([2]), format!("missing chunks: {st}"))?;
    ns.root
        .command(Command::PutStagedChunk {
            manifest: m,
            index: 2,
            bytes: chunks[2].bytes.clone(),
        })
        .await
        .c()?;
    ns.root
        .command(Command::FinalizeUpload { manifest: m })
        .await
        .c()?;
    for d in digests.iter().chain([&m]) {
        ensure(
            has(*d).await.c()?,
            format!("{d} must be indexed after finalize"),
        )?;
    }
    Ok(())
}

/// AEVC-XCH-0009 (D9): evidence may reference an indexed manifest; its closure carries the
/// chunks; inline bytes together with a reference are refused.
pub async fn manifest_payloads(cx: &Ctx) -> CaseResult {
    const CS: usize = 65_536;
    let ns = cx.namespace().await?;
    let env = |kind: ObjectKind, body: serde_json::Value| -> Result<ObjectUpload, String> {
        let e = ObjectEnvelope {
            kind,
            protocol_version: openaevc::protocol::compat::object_version(kind, &body),
            namespace: ns.id,
            id: None,
            created_seq: 1,
            creator: ns.root_id,
            body,
            signatures: vec![],
        };
        let bytes = openaevc::canonical::to_canonical(&e).map_err(|e| e.to_string())?;
        Ok(ObjectUpload {
            digest: openaevc::crypto::sha256(&bytes),
            bytes,
        })
    };
    let data: Vec<u8> = (0..2 * CS)
        .map(|i| ((i % 233) as u8) ^ ((i / CS) as u8))
        .collect();
    let mut batch = vec![];
    for part in data.chunks(CS) {
        batch.push(env(
            ObjectKind::Blob,
            json!({"media_type": "application/octet-stream", "data": b64::encode(part)}),
        )?);
    }
    let chunks: Vec<Digest> = batch.iter().map(|c| c.digest).collect();
    let manifest = env(
        ObjectKind::BlobManifest,
        json!({"total_length": data.len(), "chunk_size": CS, "chunks": chunks,
               "content_digest": openaevc::crypto::sha256(&data)}),
    )?;
    let m = manifest.digest;
    batch.push(manifest);
    ns.root
        .command(Command::PutImmutableObjects { objects: batch })
        .await
        .c()?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let cand = ns.root.seal(pack, 1).await.c()?;
    let evidence = |data: Vec<u8>| Command::RegisterEvidence {
        pack,
        generation: 1,
        candidate: cand,
        kind: "org.example.report".into(),
        payload: Blob {
            media_type: "application/x-report".into(),
            data,
        },
        schema: None,
        sources: vec![],
        extension: None,
        payload_ref: Some(m),
    };
    expect_code(
        ns.root.command(evidence(vec![1])).await,
        ErrorCode::InvalidArgument,
    )?;
    let r = ns.root.command(evidence(vec![])).await.c()?;
    let ev = r.result.digest.ok_or("evidence digest")?;
    let closure = ns
        .root
        .query(Query::GetObjectClosure {
            digest: ev,
            after: None,
            limit: None,
        })
        .await
        .c()?;
    let objs: Vec<Digest> =
        serde_json::from_value(closure["objects"].clone()).map_err(|e| e.to_string())?;
    let complete = chunks.iter().all(|d| objs.contains(d)) && objs.contains(&m);
    ensure(
        complete,
        format!("the evidence closure must carry the manifest and its chunks: {closure}"),
    )
}

/// Copies the regular files and directories of a stopped data root (a daemon's root may also
/// hold its Unix socket, which is not data and cannot be copied).
fn copy_dir(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for e in std::fs::read_dir(from)? {
        let (e, t) = {
            let e = e?;
            let t = e.file_type()?;
            (e, t)
        };
        if t.is_dir() {
            copy_dir(&e.path(), &to.join(e.file_name()))?;
        } else if t.is_file() {
            std::fs::copy(e.path(), to.join(e.file_name()))?;
        }
    }
    Ok(())
}

/// AEVC-REC-0006 (D11 migration): a Namespace without genesis is reported unverified; while a
/// migration owns the root the implementation refuses to start; an offline paged genesis brings
/// the Namespace under startup verification, after which tampering with a migrated row is
/// refused like any other.
pub async fn genesis_migration(cx: &Ctx) -> CaseResult {
    let mut c = Controlled::new(cx, "paged genesis migration")?;
    let r = genesis_steps(&mut c).await;
    if r.is_err() {
        // Leave a controlled target running for the cases after this one: drop the owner row
        // this case may have left, then restart.
        if let Ok(s) = c.store() {
            use openaevc::store::{genesis, Store};
            if let Ok(Some(rec)) = s.get_aggregate(genesis::OWNER_KIND, genesis::OWNER_KEY) {
                let _ = s.commit(openaevc::store::WriteBatch {
                    deletes: vec![openaevc::store::AggregateDelete {
                        kind: genesis::OWNER_KIND.into(),
                        key: genesis::OWNER_KEY.into(),
                        expected_version: rec.version,
                    }],
                    ..Default::default()
                });
            }
        }
        let _ = c.start().await;
    }
    r
}

async fn genesis_steps(c: &mut Controlled) -> CaseResult {
    use openaevc::store::{genesis, Store};
    c.stop().await?;
    let cap = 3;
    let ns = {
        let s = c.store()?;
        let ns = openaevc::store::conformance::legacy_namespace(&s, 0x6e6e, 3 * cap + 1).c()?;
        ensure(
            !openaevc::store::has_genesis(&s, &ns).c()?,
            "a journal without genesis is reported as not covered",
        )?;
        ns
    };
    c.start().await?;
    c.stop().await?;
    // A migration owner row (as an interrupted migration leaves it) refuses service.
    {
        let s = c.store()?;
        s.commit(openaevc::store::WriteBatch {
            aggregates: vec![openaevc::store::AggregatePut {
                kind: genesis::OWNER_KIND.into(),
                key: genesis::OWNER_KEY.into(),
                expected_version: 0,
                body: json!({"migration_id": "interrupted", "pid": 1, "host": "conformance",
                             "started_at": Timestamp::from_unix_nanos(0)}),
            }],
            ..Default::default()
        })
        .c()?;
    }
    match c.start().await {
        Ok(()) => return Err("started while a migration owns the data root".into()),
        Err(e) if c.life.is_some() || e.contains("RECOVERY_REQUIRED") => {}
        Err(e) => return Err(format!("expected RECOVERY_REQUIRED, got {e}")),
    }
    let backup = tempfile::tempdir().map_err(|e| e.to_string())?;
    {
        let s = c.store()?;
        s.commit(openaevc::store::WriteBatch {
            deletes: vec![openaevc::store::AggregateDelete {
                kind: genesis::OWNER_KIND.into(),
                key: genesis::OWNER_KEY.into(),
                expected_version: 1,
            }],
            ..Default::default()
        })
        .c()?;
        drop(s);
        copy_dir(&c.root(), backup.path()).map_err(|e| e.to_string())?;
        let s = c.store()?;
        let opts = genesis::Options {
            backup_confirmed: backup.path().to_owned(),
            recorded_heads: genesis::pending(&s).c()?.into_iter().collect(),
            take_over: None,
            page_cap: cap,
            source_schema_version: openaevc::store::SCHEMA_VERSION,
            host: "conformance".into(),
        };
        let clock = openaevc::core::FixedClock::new(1_735_689_600_000_000_000);
        let r = genesis::migrate(&s, &openaevc::core::SequentialIds::new(9), &clock, &opts).c()?;
        let n = r
            .namespaces
            .iter()
            .find(|n| n.namespace == ns)
            .ok_or("the legacy Namespace was migrated")?;
        ensure(
            (n.count, n.pages) == (3 * cap as u64 + 1, 4),
            "genesis pages hold at most page_cap rows each",
        )?;
        ensure(
            openaevc::store::has_genesis(&s, &ns).c()?
                && openaevc::store::verify_state(&s, &ns).c()?.is_empty(),
            "the migrated Namespace verifies from its genesis",
        )?;
    }
    c.start().await?;
    c.stop().await?;
    let key = format!("{ns}/row-000004");
    let body = c.read("work_unit", &key)?;
    c.tamper("work_unit", &key, Some(json!({"n": "tampered"})))?;
    c.start_refused("modified migrated row").await?;
    c.tamper("work_unit", &key, Some(body))?;
    c.start().await
}

/// AEVC-EXT-0019 (plan §13.5): a registration stored under the reserved `aevc.` prefix before
/// v0.2 is retired offline after genesis: it stays listed and resolvable but inactive, records
/// its replacement, and startup verification covers the retirement.
pub async fn reserved_prefix_retirement(cx: &Ctx) -> CaseResult {
    let mut c = Controlled::new(cx, "reserved-prefix retirement")?;
    let r = reserved_steps(cx, &mut c).await;
    if r.is_err() {
        let _ = c.start().await;
    }
    r
}

async fn reserved_steps(cx: &Ctx, c: &mut Controlled) -> CaseResult {
    use openaevc::store::Store;
    const LEGACY: &str = "aevc.conformance-legacy";
    const REPLACEMENT: &str = "org.openaevc.conformance.legacy";
    let (ns_id, root_key, root_id) = {
        let cx1 = c.ctx(cx);
        let ns = cx1.namespace().await?;
        cx1.setup_kv(&ns).await?;
        (ns.id, ns.root_key.clone(), ns.root_id)
    };
    c.stop().await?;
    let backup = tempfile::tempdir().map_err(|e| e.to_string())?;
    {
        // The registration a v0.1 runtime could have stored: reference-kv's record under a
        // reserved ID (journaled with its state delta, as v0.2 requires).
        let s = c.store()?;
        let recs = s.list_aggregates("extension", &format!("{ns_id}/")).c()?;
        let (_, rec) = recs.first().ok_or("reference-kv registration")?;
        let mut legacy = rec.body.clone();
        legacy["manifest"]["id"] = json!(LEGACY);
        openaevc::store::conformance::append_event(
            &s,
            ns_id,
            "conformance.v01_registration",
            json!({}),
            vec![openaevc::store::AggregatePut {
                kind: "extension".into(),
                key: format!("{ns_id}/{LEGACY}"),
                expected_version: 0,
                body: legacy,
            }],
        )
        .c()?;
        let report = openaevc::runtime::reserved::reserved_prefix_report(&s, 10).c()?;
        ensure(
            report["registrations"][0]["extension"] == LEGACY,
            "the report lists the reserved registration",
        )?;
        let opts = openaevc::runtime::reserved::RetireOptions {
            backup_confirmed: backup.path().to_owned(),
            map: [(LEGACY.to_owned(), REPLACEMENT.to_owned())].into(),
        };
        let clock = openaevc::core::FixedClock::new(1_735_689_600_000_000_000);
        let ids = openaevc::core::SequentialIds::new(11);
        let done = openaevc::runtime::reserved::retire_reserved(&s, &ids, &clock, &opts).c()?;
        ensure(
            done.len() == 1 && !done[0].already,
            "one registration retired",
        )?;
        ensure(
            openaevc::store::verify_state(&s, &ns_id).c()?.is_empty(),
            "the retirement is covered by the state commitment",
        )?;
    }
    c.start().await?;
    let cx1 = c.ctx(cx);
    let client = cx1
        .target
        .client(cx1.target.session(root_key, root_id, Some(ns_id)));
    let list = client.query(Query::ListExtensions {}).await.c()?;
    let legacy = list
        .as_array()
        .and_then(|a| a.iter().find(|e| e["id"] == LEGACY))
        .ok_or("the retired registration is still listed")?;
    ensure(
        legacy["active"] == false && legacy["replaced_by"] == REPLACEMENT,
        "the retired registration is inactive and names its replacement",
    )
}

/// AEVC-REC-0007 (DEV-09): every decision streams and re-hashes the chunks of the chunked
/// evidence payloads it relies on, and fails closed on a corrupted chunk at any position. Needs
/// the data root: an in-process SQLite target, or a remote target with a lifecycle controller.
pub async fn chunked_evidence_integrity(cx: &Ctx) -> CaseResult {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let local;
    let (cx, root) = if cx.target.is_remote() {
        let l = cx.target.lifecycle().ok_or_else(|| {
            format!(
                "{}corrupting stored chunks needs the target's data root (no lifecycle controller)",
                crate::NOT_EXERCISED
            )
        })?;
        (cx, l.data_root().to_path_buf())
    } else {
        let store = SqliteStore::open(dir.path(), SqliteOptions::create()).c()?;
        local = Ctx::new(Target::with_store(Arc::new(store), &Identity::generate(), None).c()?);
        (&local, dir.path().to_path_buf())
    };
    const CS: usize = 65_536;
    let ns = cx.namespace().await?;
    let gate: PolicyDocument = serde_json::from_value(json!({"name": "org.openaevc.conformance.needs-report", "rules": [{"id": "report", "expr": {"evidence": {"kind": "org.openaevc.conformance.report"}}}]})).map_err(|e| e.to_string())?;
    let policy = ns
        .root
        .command(Command::RegisterPolicy {
            document: gate,
            mandatory: false,
        })
        .await
        .c()?
        .result
        .digest
        .ok_or("policy digest")?;
    let pack = ns
        .root
        .create_change_pack(PackSpec {
            required_policies: vec![policy],
            ..Default::default()
        })
        .await
        .c()?;
    let cand = ns.root.seal(pack, 1).await.c()?;
    let env = |kind: ObjectKind, body: serde_json::Value| -> Result<ObjectUpload, String> {
        let e = ObjectEnvelope {
            kind,
            protocol_version: openaevc::protocol::compat::object_version(kind, &body),
            namespace: ns.id,
            id: None,
            created_seq: 1,
            creator: ns.root_id,
            body,
            signatures: vec![],
        };
        let bytes = openaevc::canonical::to_canonical(&e).map_err(|e| e.to_string())?;
        Ok(ObjectUpload {
            digest: openaevc::crypto::sha256(&bytes),
            bytes,
        })
    };
    let data: Vec<u8> = (0..3 * CS)
        .map(|i| ((i % 229) as u8) ^ ((i / CS) as u8))
        .collect();
    let mut batch = vec![];
    for part in data.chunks(CS) {
        batch.push(env(
            ObjectKind::Blob,
            json!({"media_type": "application/octet-stream", "data": b64::encode(part)}),
        )?);
    }
    let chunks: Vec<Digest> = batch.iter().map(|c| c.digest).collect();
    let manifest = env(
        ObjectKind::BlobManifest,
        json!({"total_length": data.len(), "chunk_size": CS, "chunks": chunks,
               "content_digest": openaevc::crypto::sha256(&data)}),
    )?;
    let m = manifest.digest;
    batch.push(manifest);
    ns.root
        .command(Command::PutImmutableObjects { objects: batch })
        .await
        .c()?;
    ns.root
        .command(Command::RegisterEvidence {
            pack,
            generation: 1,
            candidate: cand,
            kind: "org.openaevc.conformance.report".into(),
            payload: Blob {
                media_type: "application/x-report".into(),
                data: vec![],
            },
            schema: None,
            sources: vec![],
            extension: None,
            payload_ref: Some(m),
        })
        .await
        .c()?;
    let cas = |d: &Digest| {
        let hex = d.to_string().trim_start_matches("sha256:").to_owned();
        root.join("objects/sha256").join(&hex[..2]).join(&hex)
    };
    let corrupt = |d: &Digest| -> Result<Vec<u8>, String> {
        let f = cas(d);
        let orig = std::fs::read(&f).map_err(|e| format!("chunk {d} not in the CAS: {e}"))?;
        let mut bad = orig.clone();
        let mid = bad.len() / 2;
        bad[mid] ^= 0x33;
        std::fs::write(&f, bad).map_err(|e| e.to_string())?;
        Ok(orig)
    };
    for (pos, c) in chunks.iter().enumerate() {
        let orig = corrupt(c)?;
        expect_code(
            ns.root.refresh_qualification(pack, 1).await,
            ErrorCode::StorageIntegrityError,
        )
        .map_err(|e| format!("qualification with chunk {pos} corrupted: {e}"))?;
        std::fs::write(cas(c), orig).map_err(|e| e.to_string())?;
    }
    let q = ns.root.refresh_qualification(pack, 1).await.c()?;
    ensure(
        q.result.state.as_deref() == Some("QUALIFIED"),
        format!("intact evidence qualifies: {:?}", q.result.state),
    )?;
    let orig = corrupt(&chunks[1])?;
    expect_code(
        ns.root.promote(pack, 1).await,
        ErrorCode::StorageIntegrityError,
    )
    .map_err(|e| format!("promotion re-verifies: {e}"))?;
    std::fs::write(cas(&chunks[1]), orig).map_err(|e| e.to_string())?;
    ns.root.promote(pack, 1).await.c().map(drop)
}
