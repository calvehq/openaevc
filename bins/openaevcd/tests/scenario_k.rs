//! Scenario K: `openaevcd`, started from a clean data root, passes FULL conformance over the v1
//! transport — including real crash/restart recovery, driven through the harness-owned daemon
//! lifecycle. CI runs this against the release build (`cargo test --release`).
//!
//! Set `OPENAEVC_CONFORMANCE_REPORT_DIR` to keep the JSON and JUnit reports as release evidence.

use std::process::Command;
use std::sync::Arc;

use openaevc::crypto::SigningKey;
use openaevc::protocol::PrincipalId;
use openaevc::transport::client::Endpoint;
use openaevc_conformance::lifecycle::ReferenceDaemon;
use openaevc_conformance::{run, Profile, Target};
use openaevc_testkit::Extensions;

const BIN: &str = env!("CARGO_BIN_EXE_openaevcd");

struct Daemon {
    ext: Extensions,
    _dir: tempfile::TempDir,
    daemon: Arc<ReferenceDaemon>,
    addr: String,
    seed: [u8; 32],
    admin_id: PrincipalId,
}

/// Initializes and launches a daemon with short test intervals.
fn launch() -> Daemon {
    let ext = Extensions::install();
    let dir = tempfile::tempdir().unwrap();
    let (config, admin, data) = (
        dir.path().join("openaevcd.toml"),
        dir.path().join("admin.json"),
        dir.path().join("data"),
    );
    let out = Command::new(BIN)
        .args(["init", "--data-root"])
        .arg(&data)
        .arg("--config-out")
        .arg(&config)
        .arg("--admin-key-out")
        .arg(&admin)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Short intervals so checkpoint and lease-expiry cases finish quickly; extension limits
    // below the misbehaving fixtures' 30 s sleep and 8 MiB output.
    let text: String = std::fs::read_to_string(&config)
        .unwrap()
        .replace("[listen]", "[listen]\ntcp = \"127.0.0.1:0\"")
        .replace(
            "[extensions]\ndirectories = []",
            &format!(
                "[extensions]\ndirectories = [{:?}]",
                ext.dir.path().display().to_string()
            ),
        )
        .lines()
        .map(|l| match l.split(" = ").next() {
            Some("checkpoint_interval") => "checkpoint_interval = 10".to_owned(),
            Some("lease_ms") => "lease_ms = 10000".to_owned(),
            Some("heartbeat_interval_ms") => "heartbeat_interval_ms = 2000".to_owned(),
            Some("tick_interval_ms") => "tick_interval_ms = 200".to_owned(),
            Some("deadline_ms") => "deadline_ms = 10000".to_owned(),
            Some("max_frame_bytes") => "max_frame_bytes = 1048576".to_owned(),
            _ => l.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(&config, text + "\n").unwrap();

    let daemon = Arc::new(ReferenceDaemon::new(BIN.into(), config, data));
    let addr = daemon.launch().unwrap();

    let a: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&admin).unwrap()).unwrap();
    let seed = a["seed"].as_str().unwrap();
    let seed: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&seed[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let admin_id: PrincipalId = a["id"].as_str().unwrap().parse().unwrap();
    Daemon {
        ext,
        _dir: dir,
        daemon,
        addr,
        seed,
        admin_id,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn scenario_k_daemon_passes_full_conformance_remotely() {
    let Daemon {
        ext,
        _dir,
        daemon,
        addr,
        seed,
        admin_id,
    } = launch();
    let target = Target::remote(
        Endpoint::Tcp(addr),
        Arc::new(SigningKey::from_seed(seed)),
        admin_id,
        Some(ext.dir.path().to_path_buf()),
        10,
    )
    .with_lifecycle(daemon.clone());
    let filter = std::env::var("CONFORMANCE_FILTER").ok();
    let report = run(target, Profile::Full, filter.as_deref()).await;
    println!("{}", report.summary());
    if let Some(out) = std::env::var_os("OPENAEVC_CONFORMANCE_REPORT_DIR") {
        let out = std::path::PathBuf::from(out);
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join("scenario-k-full-remote.json"), report.json()).unwrap();
        std::fs::write(out.join("scenario-k-full-remote.xml"), report.junit()).unwrap();
    }
    assert!(report.conformant(), "{}", report.summary());
    assert!(
        filter.is_some()
            || report.cases.iter().any(
                |c| c.id == "full.recovery" && c.status == openaevc_conformance::Status::Passed
            ),
        "the daemon restart recovery case must run and pass"
    );
}

/// Plan §9.4.1: overlapping manifest closures between two runtimes. A second manifest that
/// shares chunks with one already transferred from an embedded runtime to the daemon needs only
/// its new chunks, and both commit on the daemon.
#[tokio::test(flavor = "multi_thread")]
async fn scenario_k_overlapping_manifest_closures_between_two_runtimes() {
    use openaevc::protocol::*;
    use openaevc_sdk::{OpenAevcClient, RemoteClient, Session, TypedClient};
    use openaevc_testkit::{Harness, Identity};
    use serde_json::json;

    let d = launch();
    let admin = RemoteClient::connect(
        Endpoint::Tcp(d.addr.clone()),
        Session::new(Arc::new(SigningKey::from_seed(d.seed)), d.admin_id, None),
    )
    .await
    .unwrap();
    let root = Identity::generate();
    let (ns, roots) = admin
        .create_namespace(vec![root.new_principal()])
        .await
        .unwrap();
    let remote = RemoteClient::connect(
        Endpoint::Tcp(d.addr.clone()),
        Session::new(root.signer(), roots[0], Some(ns)),
    )
    .await
    .unwrap();

    // Source runtime: two manifests over shared chunks plus one distinct chunk each.
    const CS: usize = 65_536;
    let src = Harness::new();
    let sr = Identity::generate();
    let sns = src.create_namespace(&sr);
    let obj = |kind: ObjectKind, body: serde_json::Value| {
        let env = ObjectEnvelope {
            kind,
            protocol_version: openaevc::protocol::compat::object_version(kind, &body),
            namespace: sns,
            id: None,
            created_seq: 1,
            creator: sr.id(),
            body,
            signatures: vec![],
        };
        let bytes = openaevc::canonical::to_canonical(&env).unwrap();
        ObjectUpload {
            digest: openaevc::crypto::sha256(&bytes),
            bytes,
        }
    };
    let chunk = |seed: u8| {
        let data: Vec<u8> = (0..CS).map(|i| ((i % 251) as u8) ^ seed).collect();
        let o = obj(
            ObjectKind::Blob,
            json!({"media_type": "application/octet-stream", "data": b64::encode(&data)}),
        );
        (o, data)
    };
    let (s1, s2, e1, e2) = (chunk(1), chunk(2), chunk(3), chunk(4));
    let manifest = |parts: &[&(ObjectUpload, Vec<u8>)]| {
        let data: Vec<u8> = parts.iter().flat_map(|p| p.1.clone()).collect();
        obj(
            ObjectKind::BlobManifest,
            json!({"total_length": data.len(), "chunk_size": CS,
                   "chunks": parts.iter().map(|p| p.0.digest).collect::<Vec<_>>(),
                   "content_digest": openaevc::crypto::sha256(&data)}),
        )
    };
    let m1 = manifest(&[&s1, &s2, &e1]);
    let m2 = manifest(&[&s1, &s2, &e2]);
    let all = [&s1.0, &s2.0, &e1.0, &e2.0, &m1, &m2];
    src.client(&sr, sns)
        .cmd(Command::PutImmutableObjects {
            objects: all.iter().map(|o| (*o).clone()).collect(),
        })
        .unwrap();

    let mut sent = vec![];
    for root_digest in [m1.digest, m2.digest] {
        let closure: Vec<Digest> = serde_json::from_value(
            src.client(&sr, sns)
                .query(Query::GetObjectClosure {
                    digest: root_digest,
                    after: None,
                    limit: None,
                })
                .unwrap()["objects"]
                .clone(),
        )
        .unwrap();
        let missing: Vec<Digest> = serde_json::from_value(
            remote
                .query(Query::ComputeMissingObjects { digests: closure })
                .await
                .unwrap(),
        )
        .unwrap();
        let objects: Vec<ObjectUpload> = missing
            .iter()
            .map(|d| (*all.iter().find(|o| o.digest == *d).unwrap()).clone())
            .collect();
        sent.push(objects.len());
        remote
            .command(Command::PutImmutableObjects { objects })
            .await
            .unwrap();
    }
    assert_eq!(
        sent,
        vec![4, 2],
        "the second transfer sends only its new chunk and manifest"
    );
    let has = remote
        .query(Query::HasObject {
            digests: vec![m1.digest, m2.digest],
        })
        .await
        .unwrap();
    assert_eq!(has[m1.digest.to_string()], true);
    assert_eq!(has[m2.digest.to_string()], true);
    use openaevc_conformance::lifecycle::Lifecycle;
    let _ = d.daemon.stop();
    drop(d.ext);
}
