//! openaevc-inspect behaviour against golden fixtures and live stores/daemons.

use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_openaevc-inspect");

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/canonical")
}

fn run(args: &[&str]) -> (bool, String, String) {
    let o = Command::new(BIN).args(args).output().unwrap();
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn object_fixture(dir: &Path) -> (PathBuf, String, String) {
    let f: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(fixtures().join("objects.json")).unwrap())
            .unwrap();
    let c = &f["valid"][0];
    let hex = c["cbor_hex"].as_str().unwrap();
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let p = dir.join("object.cbor");
    std::fs::write(&p, bytes).unwrap();
    (
        p,
        c["digest"].as_str().unwrap().to_owned(),
        c["kind"].as_str().unwrap().to_owned(),
    )
}

#[test]
fn decode_digest_and_verify_object() {
    let dir = tempfile::tempdir().unwrap();
    let (p, digest, kind) = object_fixture(dir.path());
    let path = p.to_str().unwrap();
    let (ok, out, _) = run(&["decode", path]);
    assert!(ok);
    assert!(out.contains(&format!("\"kind\": \"{kind}\"")), "{out}");
    let (ok, out, _) = run(&["digest", path]);
    assert!(ok && out.trim() == digest, "{out}");
    let (ok, out, _) = run(&["verify-object", path]);
    assert!(
        ok && out.contains("valid") && out.contains(&digest),
        "{out}"
    );
    // Tampered object fails.
    let mut b = std::fs::read(&p).unwrap();
    let n = b.len();
    b[n - 1] ^= 1;
    std::fs::write(&p, b).unwrap();
    let (ok, _, err) = run(&["verify-object", path]);
    assert!(!ok, "{err}");
}

#[test]
fn canonicalize_json() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("v.json");
    std::fs::write(&p, r#"{ "b": 2, "a": [true, "x"], "aa": 1 }"#).unwrap();
    let (ok, out, _) = run(&["canonicalize", p.to_str().unwrap()]);
    assert!(ok);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], r#"{"a":[true,"x"],"b":2,"aa":1}"#);
    assert!(lines[1].starts_with("cbor "));
    assert!(lines[2].starts_with("digest sha256:"));
    std::fs::write(&p, r#"{"x": 1.5}"#).unwrap();
    let (ok, _, err) = run(&["canonicalize", p.to_str().unwrap()]);
    assert!(!ok && err.contains("floating"), "{err}");
}

#[test]
fn schema_lookup() {
    let (ok, out, _) = run(&["schema", "CommandEnvelope"]);
    assert!(ok && out.contains("\"signature\""), "{out}");
    let (ok, out, _) = run(&["schema", "list"]);
    assert!(ok && out.lines().any(|l| l == "PromotedPack"));
    assert!(!run(&["schema", "Nope"]).0);
}

#[test]
fn verify_journal_on_a_data_root() {
    let dir = tempfile::tempdir().unwrap();
    {
        let h = openaevc_testkit::Harness::sqlite(dir.path());
        let root = openaevc_testkit::Identity::generate();
        h.create_namespace(&root);
    }
    let (ok, out, _) = run(&["verify-journal", dir.path().to_str().unwrap()]);
    assert!(ok && out.contains("ok"), "{out}");
}

#[test]
fn compatibility_against_a_live_daemon() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let h = openaevc_testkit::Harness::new();
    let addr = rt.block_on(async {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let (stop, rx) = tokio::sync::watch::channel(false);
        std::mem::forget(stop);
        let app = openaevc::transport::server::router(
            h.rt.clone(),
            Default::default(),
            std::sync::Arc::new(openaevc::transport::server::Health::ready()),
        );
        tokio::spawn(openaevc::transport::server::serve(
            openaevc::transport::server::Listener::Tcp(l),
            app,
            rx,
        ));
        addr
    });
    let (ok, out, err) = run(&["compatibility", &addr]);
    assert!(ok, "{err}");
    // Both sides support 0.1.0..=0.2.0: the highest common version (AEVC-VER-0003).
    assert!(
        out.contains(&format!(
            "negotiated protocol {}",
            openaevc::protocol::PROTOCOL_VERSION
        )),
        "{out}"
    );
    drop(rt);
}

/// AEVC-REC-0006: a v0.1.0 data root (no genesis) is reported unverified, never "ok".
#[test]
fn verify_state_reports_unmigrated_v01_namespaces_as_unverified() {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/data-roots/v0.1.0/populated");
    let dir = tempfile::tempdir().unwrap();
    fn copy(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            if e.path().is_dir() {
                copy(&e.path(), &to.join(e.file_name()));
            } else {
                std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
            }
        }
    }
    copy(&src, dir.path());
    let (ok, out, err) = run(&["verify-state", dir.path().to_str().unwrap()]);
    assert!(!ok, "{out}{err}");
    assert!(out.contains("\"status\":\"unverified\""), "{out}");
    assert!(!out.contains("ok:"), "{out}");
    assert!(err.contains("unverified"), "{err}");
    // Plan §13.5: the read-only reserved-prefix report on the same root (no aevc. registrations).
    let (ok, out, err) = run(&["reserved-prefix-report", dir.path().to_str().unwrap()]);
    assert!(ok, "{err}");
    let r: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(r["registrations"], serde_json::json!([]), "{r}");
    assert_eq!(r["truncated"], false);
}

/// ADR 0030 operator workflow: verify, drop, verify (reports no descriptor), rebuild, verify.
#[test]
fn index_drop_and_rebuild_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    {
        let h = openaevc_testkit::Harness::sqlite(dir.path());
        let root = openaevc_testkit::Identity::generate();
        let ns = h.create_namespace(&root);
        let p = h.create_pack(&root, ns);
        h.seal(&root, ns, p);
        h.create_pack(&root, ns);
    }
    let root = dir.path().to_str().unwrap();
    let (ok, out, err) = run(&["index", "verify", root]);
    assert!(ok, "{out}{err}");
    assert!(run(&["index", "drop", root]).0);
    let (ok, out, _) = run(&["index", "verify", root]);
    assert!(!ok && out.contains("no descriptor"), "{out}");
    assert!(run(&["index", "rebuild", root]).0);
    let (ok, out, err) = run(&["index", "verify", root]);
    assert!(ok, "{out}{err}");
    let (ok, out, _) = run(&["index", "status", root]);
    assert!(ok && out.contains("\"rows\":2"), "{out}");
}

/// Plan §5.3.1: `replay-effect` reproduces a recorded contract-0.2 `apply_effect` from a stopped
/// data root, using the registered artifact path, and refuses without unconfined approval or for an
/// unknown effect.
#[test]
fn replay_effect_reproduces_a_recorded_apply() {
    use openaevc::protocol::*;
    use openaevc_testkit::*;
    let ext = Extensions::install();
    let dir = tempfile::tempdir().unwrap();
    let name = "conformance-fixture-transcript";
    let (ns, pack, effect) = {
        let (h, _store) = Harness::sqlite_with_store(dir.path(), Some(&ext));
        let root = Identity::generate();
        let ns = h.create_namespace(&root);
        let c = h.client(&root, ns);
        c.cmd(Command::RegisterExtension {
            entrypoint: Extensions::entrypoint(name),
            artifact_digest: ext.digest(name),
            approved_host_capabilities: HostCapability::ALL.to_vec(),
            legacy_external_apply: false,
            approve_unconfined: true,
        })
        .unwrap();
        c.cmd(Command::RegisterProvider {
            provider: provider_descriptor(root.id(), false),
        })
        .unwrap();
        let pack = h.create_pack(&root, ns);
        let wu = h.add_work(&root, ns, pack);
        let mut req = h.execution_request(pack, h.pack(&root, ns, pack).generation, wu);
        req.allowed_resources = vec![ResourceSelector {
            kind: "fixture.transcript.item".into(),
            locator_prefix: None,
        }];
        req.allowed_effects = vec!["fixture.transcript.set".into()];
        let r = c.cmd(Command::StartExecution { request: req }).unwrap();
        let exe: ExecutionId = receipt_id(&r);
        let r = c
            .cmd(Command::SubmitEffectProposal {
                execution: exe,
                lease: r.result.lease.unwrap().id,
                effect: EffectProposal {
                    kind: "fixture.transcript.set".into(),
                    target: ResourceRef {
                        kind: "fixture.transcript.item".into(),
                        locator: "a".into(),
                        version: None,
                        extension: "org.openaevc.conformance.transcript".into(),
                    },
                    payload: serde_json::json!({}),
                    preconditions: vec![],
                    outputs: vec![],
                },
                idempotency_key: None,
            })
            .unwrap();
        let effect: EffectId = receipt_id(&r);
        (ns.to_string(), pack.to_string(), effect.to_string())
    };
    let root = dir.path().to_str().unwrap();
    let args = |effect: &str, approve: bool| {
        let mut a = vec![
            "replay-effect",
            root,
            "--namespace",
            &ns,
            "--pack",
            &pack,
            "--effect",
        ];
        a.push(effect);
        if approve {
            a.push("--approve-unconfined");
        }
        run(&a)
    };
    let (ok, out, err) = args(&effect, true);
    assert!(ok && out.contains("match"), "{out}{err}");
    let (ok, _, err) = args(&effect, false);
    assert!(!ok && err.contains("--approve-unconfined"), "{err}");
    let (ok, _, err) = args("eff_agf47zlibzyapaaaaaaaaaaaby", true);
    assert!(!ok && err.contains("not in pack"), "{err}");
}
