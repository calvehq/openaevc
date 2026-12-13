//! External resource adapters (`spec/adapters.md`, ADR 0043). The cases act as an external
//! consumer: they drive a contract-conforming adapter (the `adapter` conformance fixture, a
//! versioned key/value tree with no version-control system behind it) through the reference
//! host library, and the target runtime only through the protocol. They prove the generic
//! interfaces are usable by such a consumer; they are not evidence that any real consumer
//! works.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use openaevc::extension::adapter::{
    self, Adapter, AdapterError, Op, PublishOutcome, ReconcileOutcome,
};
use openaevc::extension::host::{self, CallError, Entrypoint, HostCallHandler, HostLimits};
use openaevc::extension::wire::{HostCall, StreamLimits, WireError};
use openaevc::protocol::*;
use openaevc_sdk::{OpenAevcClient, TypedClient};
use serde_json::{json, Value};

use crate::ctx::{ensure, exe_name, expect_code, kv_set, Check, Ctx};
use crate::CaseResult;

const KIND: &str = "org.example.tree";
const REF: &str = "main";
const STATE: &str = "adapter-state.json";

struct NoHostCalls;

impl HostCallHandler for NoHostCalls {
    fn handle(&mut self, _: &HostCall) -> Result<Value, CallError> {
        Err(CallError::Failed(WireError::new(
            "unavailable",
            "no host calls",
        )))
    }
}

/// A private copy of an adapter fixture with its own state file, removed on drop.
struct Fixture {
    _dir: tempfile::TempDir,
    root: PathBuf,
    ep: Entrypoint,
    manifest: ExtensionManifest,
}

impl Fixture {
    fn new(ext: &Path, mode: &str, state: &Value) -> Result<Fixture, String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let name = exe_name(&format!("conformance-fixture-{mode}"));
        let program = dir.path().join(&name);
        std::fs::copy(ext.join(&name), &program)
            .map_err(|e| format!("SKIP: fixture {name} not installed: {e}"))?;
        let root = dir.path().to_path_buf();
        std::fs::write(root.join(STATE), state.to_string()).map_err(|e| e.to_string())?;
        let ep = Entrypoint {
            program,
            args: vec![],
            pinned: None,
        };
        let (manifest, _) =
            host::handshake(&ep, &HostLimits::default()).map_err(|e| format!("{e:?}"))?;
        Ok(Fixture {
            _dir: dir,
            root,
            ep,
            manifest,
        })
    }

    fn state(&self) -> Result<Value, String> {
        let b = std::fs::read(self.root.join(STATE)).map_err(|e| e.to_string())?;
        serde_json::from_slice(&b).map_err(|e| e.to_string())
    }

    fn set(&self, f: impl FnOnce(&mut Value)) -> CaseResult {
        let mut s = self.state()?;
        f(&mut s);
        std::fs::write(self.root.join(STATE), s.to_string()).map_err(|e| e.to_string())
    }

    fn publish_count(&self) -> Result<u64, String> {
        Ok(self.state()?["publish_count"].as_u64().unwrap_or(0))
    }

    fn run<T>(&self, f: impl FnOnce(&mut Adapter<'_>) -> T) -> T {
        let limits = HostLimits::default();
        let mut handler = NoHostCalls;
        let mut a = Adapter {
            ep: &self.ep,
            limits: &limits,
            manifest: &self.manifest,
            granted: vec![],
            handler: &mut handler,
        };
        f(&mut a)
    }
}

/// Runs blocking adapter work off the async executor.
async fn blocking<T: Send + 'static>(
    fx: &Arc<Fixture>,
    f: impl FnOnce(&Fixture) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let fx = fx.clone();
    tokio::task::spawn_blocking(move || f(&fx))
        .await
        .map_err(|e| e.to_string())?
}

fn digest(s: &str) -> Digest {
    openaevc::crypto::sha256(s.as_bytes())
}

fn e(err: AdapterError) -> String {
    format!("{err:?}")
}

fn stream() -> StreamLimits {
    StreamLimits {
        max_chunk: 1024,
        max_total: 1 << 20,
    }
}

/// Two immutable versions of the tree; `main` points at the first.
fn tree() -> (Digest, Digest, Value) {
    let (v1, v2) = (digest("tree-1"), digest("tree-2"));
    let state = json!({
        "refs": {REF: v1},
        "versions": {
            v1.to_string(): {"a.txt": "one", "b.txt": "two"},
            v2.to_string(): {"a.txt": "ONE", "b.txt": "two", "c.txt": "three"},
        },
        "published": {},
        "confidence": "authoritative",
    });
    (v1, v2, state)
}

/// AEVC-ADP-0002/0003/0005: the consumer workflow. Resolve a mutable reference to an
/// immutable version and bind it, compare versions and read one item without materializing
/// either, admit authorized effects, verify, qualify, re-resolve before acceptance and accept
/// the exact bound version. The adapter's claims stay registered claims, and the subject is not
/// visible from another Namespace.
pub async fn consumer_workflow(cx: &Ctx) -> CaseResult {
    let ext = cx.extensions()?;
    let (v1, v2, state) = tree();
    let fx = Arc::new(
        tokio::task::spawn_blocking(move || Fixture::new(&ext, "adapter", &state))
            .await
            .map_err(|e| e.to_string())??,
    );

    let (described, resolved, diff, bytes) = blocking(&fx, move |fx| {
        fx.run(|a| {
            let described = a.describe().map_err(e)?;
            let resolved = a.resolve(KIND, REF).map_err(e)?;
            let diff = a.compare(KIND, REF, v1, v2).map_err(e)?;
            let bytes = a
                .read(KIND, REF, resolved, "a.txt", Some(digest("one")), stream())
                .map_err(e)?;
            Ok((described, resolved, diff, bytes))
        })
    })
    .await?;
    ensure(
        resolved == v1,
        "resolve returns the reference's immutable version",
    )?;
    ensure(
        diff["added"] == json!(["c.txt"])
            && diff["changed"] == json!(["a.txt"])
            && diff["removed"] == json!([]),
        format!("comparison of two versions: {diff}"),
    )?;
    ensure(bytes == b"one", "only the selected item was read")?;

    // Bind the exact subject; admit effects derived from the read; verify; qualify.
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    let subject = ResourceRef {
        kind: KIND.into(),
        locator: REF.into(),
        version: Some(resolved),
        extension: fx.manifest.id.clone(),
    };
    let pack = ns
        .root
        .create_change_pack(PackSpec {
            resource_refs: vec![subject.clone()],
            intent: Some(json!({"org.example.subject": subject})),
            ..Default::default()
        })
        .await
        .c()?;
    let read_digest = openaevc::crypto::sha256(&bytes).to_string();
    let g = cx
        .run_effects(&ns.root, pack, vec![kv_set("subject/a.txt", &read_digest)])
        .await?;
    let cand = ns.root.seal(pack, g).await.c()?;
    ns.root
        .run_verification(
            pack,
            g,
            "kv.expect",
            json!({"key": "subject/a.txt", "value": read_digest}),
        )
        .await
        .c()?;
    // ADP-0002: the adapter's own "authoritative" confidence is registered evidence, a claim.
    let claim = ns
        .root
        .command(Command::RegisterEvidence {
            pack,
            generation: g,
            candidate: cand,
            kind: "org.example.adapter-describe".into(),
            payload: Blob {
                media_type: "application/json".into(),
                data: described.to_string().into_bytes(),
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
    let ev = ns
        .root
        .query(Query::GetEvidence { digest: claim })
        .await
        .c()?;
    ensure(
        ev["envelope"]["body"]["origin"] == json!("REGISTERED"),
        format!("an adapter's claim stays a registered claim: {ev}"),
    )?;
    let q = ns.root.refresh_qualification(pack, g).await.c()?;
    ensure(
        q.result.state.as_deref() == Some("QUALIFIED"),
        format!("qualifies: {:?}", q.result.state),
    )?;

    // ADP-0003: resolve again before acceptance; the moved reference is detected, and what is
    // accepted is the bound immutable version, not whatever the reference now names.
    let now = blocking(&fx, move |fx| {
        fx.set(|s| s["refs"][REF] = json!(v2))?;
        fx.run(|a| a.resolve(KIND, REF)).map_err(e)
    })
    .await?;
    ensure(now == v2, "re-resolution sees the moved reference")?;
    let promoted = ns.root.promote(pack, g).await.c()?;
    let pp = ns
        .root
        .query(Query::GetPromotedPack {
            pack: None,
            digest: Some(promoted),
        })
        .await
        .c()?;
    let body = &pp["envelope"]["body"];
    ensure(
        body["intent"]["org.example.subject"]["version"] == json!(resolved)
            && body["effects"][0]["target"]["locator"] == json!("subject/a.txt"),
        format!("the acceptance record names the bound version and the admitted effect: {body}"),
    )?;
    ensure(
        ns.root.get_change_pack(pack).await.c()?.resource_refs == vec![subject],
        "the pack keeps the exact bound subject",
    )?;

    let other = cx.namespace().await?;
    expect_code(other.root.get_change_pack(pack).await, ErrorCode::NotFound).map(drop)
}

/// AEVC-ADP-0001/0004/0006/0007: the host's trust rules. Declarations conform; an undeclared
/// operation never runs; a content digest the host did not compute is refused; failures are
/// classified; a conditional publication with a stale version publishes nothing; an uncertain
/// publication is unknown, not retried, and settled by reconcile; a resend with the same key is
/// idempotent.
pub async fn host_contract(cx: &Ctx) -> CaseResult {
    let ext = cx.extensions()?;
    let (v1, v2, state) = tree();
    let ro_state = state.clone();
    let ext2 = ext.clone();
    let fx = Arc::new(
        tokio::task::spawn_blocking(move || Fixture::new(&ext, "adapter", &state))
            .await
            .map_err(|e| e.to_string())??,
    );
    let ro = Arc::new(
        tokio::task::spawn_blocking(move || Fixture::new(&ext2, "adapter-readonly", &ro_state))
            .await
            .map_err(|e| e.to_string())??,
    );

    blocking(&fx, move |fx| {
        let ops = adapter::check_manifest(&fx.manifest)?;
        ensure(
            ops.len() == Op::ALL.len(),
            format!("every operation declared: {ops:?}"),
        )?;
        // A declaration at another contract version is not an adapter this host can use.
        let mut other = fx.manifest.clone();
        other
            .operations
            .iter_mut()
            .for_each(|d| d.contract_version = "2".into());
        ensure(
            adapter::check_manifest(&other).is_err(),
            "another contract version is refused",
        )?;

        // ADP-0004: the host computes the content identity.
        fx.set(|s| s["lie_digest"] = json!(true))?;
        let lied = fx.run(|a| a.read(KIND, REF, v1, "a.txt", None, stream()));
        ensure(
            matches!(lied, Err(AdapterError::Untrusted(_))),
            format!("a claimed digest that is not the content's is refused: {lied:?}"),
        )?;
        fx.set(|s| s["lie_digest"] = json!(false))?;
        let wrong = fx.run(|a| a.read(KIND, REF, v1, "a.txt", Some(digest("ONE")), stream()));
        ensure(
            matches!(wrong, Err(AdapterError::Untrusted(_))),
            format!("content other than the expected is refused: {wrong:?}"),
        )?;

        // ADP-0007: failures are classified.
        match fx.run(|a| a.resolve(KIND, "no-such-ref")) {
            Err(AdapterError::Failed(w)) if adapter::FAILURE_CODES.contains(&w.code.as_str()) => {}
            other => {
                return Err(format!(
                    "an unknown reference is a classified failure: {other:?}"
                ))
            }
        }

        // ADP-0006: conditional, idempotent publication.
        let content = digest("new content");
        let r = fx
            .run(|a| a.publish(KIND, REF, v2, content, "k-1"))
            .map_err(e)?;
        ensure(
            r == PublishOutcome::Conflict,
            format!("a stale expected version: {r:?}"),
        )?;
        ensure(fx.publish_count()? == 0, "a conflict publishes nothing")?;
        fx.set(|s| s["crash_after_publish"] = json!(true))?;
        let r = fx
            .run(|a| a.publish(KIND, REF, v1, content, "k-2"))
            .map_err(e)?;
        ensure(
            matches!(r, PublishOutcome::Unknown(_)),
            format!("a lost answer is an unknown outcome: {r:?}"),
        )?;
        ensure(fx.publish_count()? == 1, "published once and not retried")?;
        fx.set(|s| s["crash_after_publish"] = json!(false))?;
        let ReconcileOutcome::Published(v3) =
            fx.run(|a| a.reconcile(KIND, REF, "k-2")).map_err(e)?
        else {
            return Err("reconcile establishes the publication".into());
        };
        let absent = fx.run(|a| a.reconcile(KIND, REF, "k-unused")).map_err(e)?;
        ensure(
            absent == ReconcileOutcome::Absent,
            "an unused key is absent",
        )?;
        let again = fx
            .run(|a| a.publish(KIND, REF, v1, content, "k-2"))
            .map_err(e)?;
        ensure(
            again == PublishOutcome::Published(v3) && fx.publish_count()? == 1,
            format!("an explicit resend with the same key is idempotent: {again:?}"),
        )?;
        Ok(())
    })
    .await?;

    // ADP-0001: an operation the adapter does not declare is refused before anything runs.
    blocking(&ro, move |ro| {
        let refused = ro.run(|a| a.publish(KIND, REF, v1, digest("x"), "k-3"));
        ensure(
            matches!(refused, Err(AdapterError::Unsupported(_))) && ro.publish_count()? == 0,
            format!("an undeclared operation is refused: {refused:?}"),
        )?;
        let refused = ro.run(|a| a.reconcile(KIND, REF, "k-3"));
        ensure(
            matches!(refused, Err(AdapterError::Unsupported(_))),
            format!("an undeclared reconcile is refused: {refused:?}"),
        )
    })
    .await
}
