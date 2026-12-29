//! MA-19 (plan §16.2): the daemon is killed (SIGKILL) while an external verifier is in the
//! middle of its side effect. After restart the attempt is durable (`invocation_started`, then
//! `INDETERMINATE` from startup recovery), no result exists, nothing re-runs it implicitly, and
//! an explicit `rerun_of` reconciles it.

use std::process::Command as Process;
use std::sync::Arc;
use std::time::{Duration, Instant};

use openaevc::crypto::SigningKey;
use openaevc::protocol::*;
use openaevc::transport::client::Endpoint;
use openaevc_conformance::lifecycle::{Lifecycle, ReferenceDaemon};
use openaevc_sdk::{OpenAevcClient, RemoteClient, Session, TypedClient};
use openaevc_testkit::{Extensions, Identity};
use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_openaevcd");

async fn events(c: &RemoteClient) -> Vec<Value> {
    c.query(Query::ListEvents {
        after: 0,
        limit: None,
        kinds: vec![],
    })
    .await
    .unwrap()
    .as_array()
    .unwrap()
    .clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn ma_19_killed_during_an_external_side_effect() {
    let ext = Extensions::install();
    let dir = tempfile::tempdir().unwrap();
    let (config, admin, data) = (
        dir.path().join("openaevcd.toml"),
        dir.path().join("admin.json"),
        dir.path().join("data"),
    );
    let out = Process::new(BIN)
        .args(["init", "--data-root"])
        .arg(&data)
        .arg("--config-out")
        .arg(&config)
        .arg("--admin-key-out")
        .arg(&admin)
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = std::fs::read_to_string(&config)
        .unwrap()
        .replace("[listen]", "[listen]\ntcp = \"127.0.0.1:0\"")
        .replace(
            "[extensions]\ndirectories = []",
            &format!(
                "[extensions]\ndirectories = [{:?}]",
                ext.dir.path().display().to_string()
            ),
        )
        .replace("deadline_ms = 10000", "deadline_ms = 300000");
    std::fs::write(&config, text).unwrap();
    let daemon = ReferenceDaemon::new(BIN.into(), config, data);
    let addr = daemon.launch().unwrap();
    let a: Value = serde_json::from_str(&std::fs::read_to_string(&admin).unwrap()).unwrap();
    let s = a["seed"].as_str().unwrap();
    let seed: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let admin_id: PrincipalId = a["id"].as_str().unwrap().parse().unwrap();
    let ep = Endpoint::Tcp(addr);
    let ac = RemoteClient::connect(
        ep.clone(),
        Session::new(Arc::new(SigningKey::from_seed(seed)), admin_id, None),
    )
    .await
    .unwrap();
    let root = Identity::generate();
    let (ns, roots) = ac
        .create_namespace(vec![root.new_principal()])
        .await
        .unwrap();
    let session = Session::new(root.signer(), roots[0], Some(ns));
    let c = RemoteClient::connect(ep.clone(), session.clone())
        .await
        .unwrap();
    c.command(Command::RegisterExtension {
        entrypoint: Extensions::entrypoint("conformance-fixture-marker"),
        artifact_digest: ext.digest("conformance-fixture-marker"),
        approved_host_capabilities: HostCapability::ALL.to_vec(),
        legacy_external_apply: false,
        approve_unconfined: true,
    })
    .await
    .unwrap();
    let pack = c.create_change_pack(PackSpec::default()).await.unwrap();
    c.seal(pack, 1).await.unwrap();
    let marker = dir.path().join("side-effect");
    let verify = |config: Value, rerun_of: Option<String>| Command::RunVerification {
        pack,
        generation: 1,
        verifier: "fixture.marker.check".into(),
        config: Some(config),
        evidence: vec![],
        rerun_of,
    };
    let hang = json!({"marker": marker.to_str().unwrap(), "hang_ms": 120_000});
    let running = {
        let c = RemoteClient::connect(ep.clone(), session.clone())
            .await
            .unwrap();
        let cmd = verify(hang.clone(), None);
        tokio::spawn(async move { c.command(cmd).await })
    };
    let until = Instant::now() + Duration::from_secs(60);
    while !marker.exists() {
        assert!(Instant::now() < until, "the side effect never started");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Killed mid-invocation: the client never gets an answer.
    daemon.stop().unwrap();
    assert!(running.await.unwrap().is_err());
    std::fs::remove_file(&marker).unwrap();

    daemon.start().unwrap();
    let c = RemoteClient::connect(ep.clone(), session.clone())
        .await
        .unwrap();
    let ev = events(&c).await;
    let of = |k: &str| ev.iter().filter(|e| e["kind"] == k).collect::<Vec<_>>();
    let started = of("extension.invocation_started");
    let indeterminate = of("extension.invocation_indeterminate");
    assert_eq!((started.len(), indeterminate.len()), (1, 1), "{ev:?}");
    let id = started[0]["body"]["invocation"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(indeterminate[0]["body"]["invocation"], json!(id));
    assert!(of("verification.completed").is_empty());
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        !marker.exists(),
        "nothing re-ran the side effect after restart"
    );
    let e = c.command(verify(hang, None)).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::Conflict, "{e}");
    let r = c
        .command(verify(
            json!({"marker": marker.to_str().unwrap()}),
            Some(id),
        ))
        .await
        .expect("explicit reconciliation");
    assert_eq!(r.result.state.as_deref(), Some("PASS"));
    assert!(marker.exists());
    daemon.stop().unwrap();
}
