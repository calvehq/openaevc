//! MA-13 and MA-14 (plan §16.2): writer ownership of one data root, with real daemon processes.
//!
//! - MA-13: a second local writer process (another daemon, or any process opening the store) is
//!   refused `CONFLICT` while the first runs, and nothing is corrupted.
//! - MA-14: multi-host writers are unsupported. The OS lock (`locks/runtime.lock`) spans
//!   processes of one host only, so the data root also records its owning host
//!   (`locks/owner`). A process presenting another host identity is refused even when it can take
//!   the OS lock, which is what a second host on a filesystem whose locks do not span hosts would
//!   see. Only an explicit take-over, naming the recorded host, moves ownership.
//!
//! Real separate hosts are not exercised here (PENDING_EXTERNAL: two machines sharing a network
//! filesystem); the other host is simulated with `SqliteOptions::host`. Two hosts racing a root
//! with no owner record, on a filesystem whose locks do not span hosts, are not excluded: that
//! configuration is unsupported, and nothing here claims cross-host linearizability.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use openaevc::crypto::SigningKey;
use openaevc::protocol::{ErrorCode, NamespaceId, PrincipalId};
use openaevc::store::{SqliteOptions, SqliteStore, Store};
use openaevc::transport::client::Endpoint;
use openaevc_conformance::lifecycle::{Lifecycle, ReferenceDaemon};
use openaevc_sdk::{RemoteClient, Session, TypedClient};
use openaevc_testkit::Identity;

const BIN: &str = env!("CARGO_BIN_EXE_openaevcd");

struct Root {
    _dir: tempfile::TempDir,
    config: PathBuf,
    data: PathBuf,
    daemon: ReferenceDaemon,
    seed: [u8; 32],
    admin_id: PrincipalId,
}

fn init() -> Root {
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
    assert!(out.status.success());
    let text = std::fs::read_to_string(&config)
        .unwrap()
        .replace("[listen]", "[listen]\ntcp = \"127.0.0.1:0\"");
    std::fs::write(&config, text).unwrap();
    let a: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&admin).unwrap()).unwrap();
    let s = a["seed"].as_str().unwrap();
    let seed: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    Root {
        daemon: ReferenceDaemon::new(BIN.into(), config.clone(), data.clone()),
        _dir: dir,
        config,
        data,
        seed,
        admin_id: a["id"].as_str().unwrap().parse().unwrap(),
    }
}

impl Root {
    /// Starts the daemon and writes one Namespace through it.
    async fn write(&self) -> NamespaceId {
        let addr = self.daemon.launch().unwrap();
        let admin = RemoteClient::connect(
            Endpoint::Tcp(addr),
            Session::new(
                Arc::new(SigningKey::from_seed(self.seed)),
                self.admin_id,
                None,
            ),
        )
        .await
        .unwrap();
        admin
            .create_namespace(vec![Identity::generate().new_principal()])
            .await
            .unwrap()
            .0
    }

    /// A second `openaevcd run` on this root: it must fail; returns its stderr.
    fn second_daemon(&self) -> String {
        let out = Command::new(BIN)
            .args(["run", "--config"])
            .arg(&self.config)
            .output()
            .unwrap();
        assert!(!out.status.success(), "a second writer started");
        String::from_utf8_lossy(&out.stderr).into_owned()
    }
}

fn as_host(
    data: &Path,
    host: &str,
    take_over_from: Option<&str>,
) -> openaevc::store::Result<SqliteStore> {
    SqliteStore::open(
        data,
        SqliteOptions {
            host: Some(host.into()),
            take_over: take_over_from.map(|from| openaevc::store::TakeOver {
                from: from.to_owned(),
                quiescence_confirmed: true,
            }),
            ..SqliteOptions::default()
        },
    )
}

fn owner(data: &Path) -> Option<String> {
    let raw = std::fs::read(data.join("locks/owner")).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    Some(v["host"].as_str().unwrap().to_owned())
}

#[tokio::test(flavor = "multi_thread")]
async fn ma_13_ma_14_one_writer_process_on_one_host() {
    let r = init();
    let n1 = r.write().await;
    let this_host = owner(&r.data).expect("the running daemon records its host");

    // MA-13: a second local writer process, and any other opener, is refused while it runs.
    let err = r.second_daemon();
    assert!(err.contains("in use by another runtime process"), "{err}");
    for host in [this_host.as_str(), "host-b.example"] {
        let e = as_host(&r.data, host, None).unwrap_err();
        assert_eq!(e.code, ErrorCode::Conflict, "{host}: {e}");
        assert!(e.message.contains("in use"), "{e}");
    }

    // A crash leaves the ownership record: this host may reopen, another may not.
    r.daemon.stop().unwrap();
    assert_eq!(owner(&r.data).as_deref(), Some(this_host.as_str()));
    // MA-14: host B can take the OS lock (as on a filesystem whose locks do not span hosts) but
    // is refused explicitly, and the record is unchanged.
    let e = as_host(&r.data, "host-b.example", None).unwrap_err();
    assert_eq!(e.code, ErrorCode::Conflict, "{e}");
    assert!(
        e.message.contains(&format!("owned by host '{this_host}'"))
            && e.message
                .contains("multi-host access to one data root is unsupported"),
        "{e}"
    );
    assert_eq!(owner(&r.data).as_deref(), Some(this_host.as_str()));
    let n2 = r.write().await;
    r.daemon.stop().unwrap();

    // Take-over must name the recorded host exactly.
    for (host, from) in [
        ("host-b.example", "host-c.example"),
        (this_host.as_str(), this_host.as_str()),
    ] {
        let e = as_host(&r.data, host, Some(from)).unwrap_err();
        assert_eq!(
            e.code,
            ErrorCode::InvalidArgument,
            "{host} from {from}: {e}"
        );
    }
    // ADR 0032: without the operator's quiescence confirmation, a take-over is refused.
    let e = SqliteStore::open(
        &r.data,
        SqliteOptions {
            host: Some("host-b.example".into()),
            take_over: Some(openaevc::store::TakeOver {
                from: this_host.clone(),
                quiescence_confirmed: false,
            }),
            ..SqliteOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument, "{e}");
    assert!(e.message.contains("confirm"), "{e}");
    let b = as_host(&r.data, "host-b.example", Some(&this_host)).expect("explicit take-over");
    assert_eq!(owner(&r.data).as_deref(), Some("host-b.example"));
    let err = r.second_daemon();
    assert!(err.contains("in use"), "{err}");
    drop(b);
    // B closed cleanly: ownership released, and this host may start again.
    assert_eq!(owner(&r.data), None);
    let n3 = r.write().await;
    r.daemon.stop().unwrap();
    // While B holds a crashed claim, this host is refused in turn.
    std::fs::write(
        r.data.join("locks/owner"),
        br#"{"host":"host-b.example","pid":1,"opened_at":0}"#,
    )
    .unwrap();
    let err = r.second_daemon();
    assert!(
        err.contains("owned by host 'host-b.example'") && err.contains("unsupported"),
        "{err}"
    );
    drop(as_host(&r.data, &this_host, Some("host-b.example")).unwrap());

    // No corruption: every write is present and the root verifies.
    let store = SqliteStore::open(&r.data, SqliteOptions::default()).unwrap();
    let namespaces = store.namespaces().unwrap();
    for n in [n1, n2, n3] {
        assert!(namespaces.contains(&n), "{n} lost");
    }
    assert!(store.verify_integrity().unwrap().problems.is_empty());
    for n in &namespaces {
        assert!(openaevc::store::verify_state(&store, n).unwrap().is_empty());
    }
}
