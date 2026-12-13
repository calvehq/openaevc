//! Step 7i phase 3: the real daemon crashes at each commit boundary of an external verification
//! (AEVC-EXT-0014) and restarts on the same SQLite root. An external verification commits twice:
//! the invocation's start (STARTED), then its outcome. The boundaries:
//!
//! 1. before the STARTED commit (`OPENAEVCD_TEST_ABORT_AT=before:0`);
//! 2. after STARTED, before the process completes: (a) before it is launched (`after:0`) and
//!    (b) SIGKILL while it runs (a hanging verifier);
//! 3. after the process, before the outcome commit (`before:1`);
//! 4. after the outcome is durable, before the response (`after:1`).
//!
//! The abort hook exists only with the `fault-injection` feature and arms the store's existing
//! failpoints; production commit ordering is unchanged. A launch is observed through the marker
//! verifier's side effect (it touches a file): the file is removed after each phase, so each
//! phase's launch count is 0 or 1, and the journal's `invocation_started` count cross-checks it.

use std::path::PathBuf;
use std::process::Command as Proc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use openaevc::crypto::SigningKey;
use openaevc::protocol::*;
use openaevc::transport::client::Endpoint;
use openaevc_conformance::ctx::Ns;
use openaevc_conformance::lifecycle::{Lifecycle, ReferenceDaemon};
use openaevc_conformance::{Ctx, Target};
use openaevc_sdk::{OpenAevcClient, TypedClient};
use openaevc_testkit::Extensions;
use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_openaevcd");
const ABORT: &str = "OPENAEVCD_TEST_ABORT_AT";

struct Rig {
    _ext: Extensions,
    dir: tempfile::TempDir,
    daemon: Arc<ReferenceDaemon>,
    cx: Arc<Ctx>,
    ns: Ns,
    pack: PackId,
}

impl Rig {
    async fn new() -> Rig {
        let ext = Extensions::install();
        let dir = tempfile::tempdir().unwrap();
        let (config, admin, data) = (
            dir.path().join("openaevcd.toml"),
            dir.path().join("admin.json"),
            dir.path().join("data"),
        );
        let out = Proc::new(BIN)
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
            .replace("deadline_ms = 10000", "deadline_ms = 300000")
            .lines()
            .map(|l| match l.split(" = ").next() {
                // Test config only: restarts must not let real time expire a lease.
                Some("lease_ms") => "lease_ms = 3600000".to_owned(),
                _ => l.to_owned(),
            })
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&config, text + "\n").unwrap();
        let daemon = Arc::new(ReferenceDaemon::new(BIN.into(), config, data));
        let addr = daemon.launch().unwrap();
        let a: Value = serde_json::from_str(&std::fs::read_to_string(&admin).unwrap()).unwrap();
        let s = a["seed"].as_str().unwrap();
        let seed: [u8; 32] = (0..32)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let cx = Arc::new(Ctx::new(
            Target::remote(
                Endpoint::Tcp(addr),
                Arc::new(SigningKey::from_seed(seed)),
                a["id"].as_str().unwrap().parse().unwrap(),
                Some(ext.dir.path().to_path_buf()),
                10,
            )
            .with_lifecycle(daemon.clone()),
        ));
        let ns = cx.namespace().await.unwrap();
        ns.root
            .command(Command::RegisterExtension {
                entrypoint: Extensions::entrypoint("conformance-fixture-marker"),
                artifact_digest: ext.digest("conformance-fixture-marker"),
                approved_host_capabilities: HostCapability::ALL.to_vec(),
                legacy_external_apply: false,
                approve_unconfined: true,
            })
            .await
            .unwrap();
        let pack = ns
            .root
            .create_change_pack(PackSpec::default())
            .await
            .unwrap();
        ns.root.seal(pack, 1).await.unwrap();
        Rig {
            _ext: ext,
            dir,
            daemon,
            cx,
            ns,
            pack,
        }
    }

    fn marker(&self) -> PathBuf {
        self.dir.path().join("side-effect")
    }

    /// Whether the verifier ran since the last call (the marker is consumed).
    fn launched(&self) -> bool {
        std::fs::remove_file(self.marker()).is_ok()
    }

    fn verify(&self, hang: bool, rerun_of: Option<String>) -> Command {
        let mut config = json!({"marker": self.marker().to_str().unwrap()});
        if hang {
            config["hang_ms"] = json!(120_000);
        }
        Command::RunVerification {
            pack: self.pack,
            generation: 1,
            verifier: "fixture.marker.check".into(),
            config: Some(config),
            evidence: vec![],
            rerun_of,
        }
    }

    fn envelope(&self, cmd: Command) -> Value {
        self.cx
            .envelope_value(&self.ns.root_key, self.ns.root_id, Some(self.ns.id), cmd)
            .unwrap()
    }

    async fn send(&self, env: &Value) -> Result<CommandReceipt, ProtocolError> {
        self.cx.target.command_value(env.clone()).await
    }

    /// Restarts the daemon on the same root, armed to abort as `abort` says (or not at all).
    fn restart(&self, abort: Option<&str>) {
        self.daemon.stop().unwrap();
        self.daemon.set_env(ABORT, abort);
        self.daemon.start().unwrap();
    }

    /// Sends `env` to a daemon armed with `abort`; the daemon dies inside the command, so the
    /// client gets no answer. Then restarts it unarmed.
    async fn crash_during(&self, abort: &str, env: &Value) {
        self.restart(Some(abort));
        let first = self.send(env).await;
        assert!(
            first.is_err(),
            "the daemon answered although it was to abort: {first:?}"
        );
        self.restart(None);
    }

    /// (invocations started, INDETERMINATE, authoritative results) in the journal.
    async fn journal(&self) -> (usize, usize, usize) {
        let ev = self
            .ns
            .root
            .query(Query::ListEvents {
                after: 0,
                limit: None,
                kinds: vec![],
            })
            .await
            .unwrap();
        let n = |k: &str| {
            ev.as_array()
                .unwrap()
                .iter()
                .filter(|e| e["kind"] == k)
                .count()
        };
        (
            n("extension.invocation_started"),
            n("extension.invocation_indeterminate"),
            n("verification.completed"),
        )
    }

    /// The single started invocation's ID.
    async fn invocation(&self) -> String {
        let ev = self
            .ns
            .root
            .query(Query::ListEvents {
                after: 0,
                limit: None,
                kinds: vec!["extension.invocation_started".into()],
            })
            .await
            .unwrap();
        ev[0]["body"]["invocation"].as_str().unwrap().to_owned()
    }

    /// Nothing re-runs the verifier on its own after a restart.
    async fn no_automatic_rerun(&self) {
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(!self.launched(), "the verifier re-ran without a command");
    }

    /// The uncertain outcome: the identical envelope and a new plain request are both
    /// CONFLICT (AEVC-EXT-0014) without a launch; only `rerun_of` runs it again, once.
    async fn reconcile(&self, env: &Value) {
        for e in [env.clone(), self.envelope(self.verify(false, None))] {
            let r = self.send(&e).await.unwrap_err();
            assert_eq!(r.code, ErrorCode::Conflict, "{r}");
            assert!(!self.launched(), "a refused request launched the verifier");
        }
        let id = self.invocation().await;
        let rerun = self.envelope(self.verify(false, Some(id)));
        let r = self.send(&rerun).await.expect("explicit reconciliation");
        assert_eq!(r.result.state.as_deref(), Some("PASS"));
        assert!(self.launched(), "rerun_of launches the verifier");
        let again = self.send(&rerun).await.unwrap();
        assert_eq!(
            again.receipt, r.receipt,
            "the rerun's replay returns its receipt"
        );
        assert!(!self.launched(), "the rerun's replay launches nothing");
        assert_eq!(
            self.journal().await,
            (2, 1, 1),
            "one INDETERMINATE, one result"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn boundary_1_before_the_started_commit() {
    let rig = Rig::new().await;
    let env = rig.envelope(rig.verify(false, None));
    rig.crash_during("before:0", &env).await;
    assert_eq!(
        rig.journal().await,
        (0, 0, 0),
        "nothing of the request is durable"
    );
    assert!(!rig.launched(), "the verifier never started");
    rig.no_automatic_rerun().await;
    // The request never committed, so the identical envelope runs it now, once.
    let r = rig
        .send(&env)
        .await
        .expect("the resend runs the verification");
    assert_eq!(r.result.state.as_deref(), Some("PASS"));
    assert!(rig.launched());
    let again = rig.send(&env).await.unwrap();
    assert_eq!(again.receipt, r.receipt);
    assert!(!rig.launched());
    assert_eq!(rig.journal().await, (1, 0, 1));
    rig.daemon.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn boundary_2a_after_started_before_launch() {
    let rig = Rig::new().await;
    let env = rig.envelope(rig.verify(false, None));
    rig.crash_during("after:0", &env).await;
    assert_eq!(
        rig.journal().await,
        (1, 1, 0),
        "STARTED is durable; recovery: INDETERMINATE"
    );
    assert!(!rig.launched(), "the abort came before the launch");
    rig.no_automatic_rerun().await;
    rig.reconcile(&env).await;
    rig.daemon.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn boundary_2b_killed_while_the_process_runs() {
    let rig = Rig::new().await;
    let env = rig.envelope(rig.verify(true, None));
    let running = {
        let (cx, env) = (rig.cx.clone(), env.clone());
        tokio::spawn(async move { cx.target.command_value(env).await })
    };
    let until = Instant::now() + Duration::from_secs(120);
    while !rig.marker().exists() {
        assert!(Instant::now() < until, "the side effect never started");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    rig.daemon.stop().unwrap(); // SIGKILL mid-invocation
    assert!(running.await.unwrap().is_err());
    assert!(rig.launched());
    rig.daemon.start().unwrap();
    assert_eq!(rig.journal().await, (1, 1, 0));
    rig.no_automatic_rerun().await;
    rig.reconcile(&env).await;
    rig.daemon.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn boundary_3_after_the_process_before_the_outcome_commit() {
    let rig = Rig::new().await;
    let env = rig.envelope(rig.verify(false, None));
    rig.crash_during("before:1", &env).await;
    assert!(rig.launched(), "the verifier ran before the abort");
    assert_eq!(
        rig.journal().await,
        (1, 1, 0),
        "no outcome; recovery: INDETERMINATE"
    );
    rig.no_automatic_rerun().await;
    rig.reconcile(&env).await;
    rig.daemon.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn boundary_4_after_the_durable_outcome_before_the_response() {
    let rig = Rig::new().await;
    let env = rig.envelope(rig.verify(false, None));
    rig.crash_during("after:1", &env).await;
    assert!(rig.launched());
    assert_eq!(
        rig.journal().await,
        (1, 0, 1),
        "the outcome is durable, nothing uncertain"
    );
    rig.no_automatic_rerun().await;
    // The client never saw the answer: the identical envelope returns the committed receipt.
    let r = rig
        .send(&env)
        .await
        .expect("replay of the committed request");
    assert_eq!(r.result.state.as_deref(), Some("PASS"));
    let again = rig.send(&env).await.unwrap();
    assert_eq!(again.receipt, r.receipt);
    assert!(!rig.launched(), "replay launches nothing");
    assert_eq!(rig.journal().await, (1, 0, 1));
    rig.daemon.stop().unwrap();
}

/// Interpretation 6 (owner refinement, step 7j): an abandonment that fences live executions is
/// one commit. A crash before it leaves the pack OPEN and the executions live; a crash after it
/// leaves ABANDONED with every execution CANCELLED; the identical resend then returns the
/// durable receipt and adds nothing, and no worker command succeeds.
#[tokio::test(flavor = "multi_thread")]
async fn abandonment_fence_is_one_commit_across_crashes() {
    let rig = Rig::new().await;
    let root = &rig.ns.root;
    root.command(Command::RegisterProvider {
        provider: openaevc_conformance::ctx::provider(rig.ns.root_id, false),
    })
    .await
    .unwrap();
    let pack = root.create_change_pack(PackSpec::default()).await.unwrap();
    let wu1 = root.add_work_unit(pack, 1, "org.x.t").await.unwrap();
    let wu2 = root.add_work_unit(pack, 2, "org.x.t").await.unwrap();
    let mut leases = vec![];
    for wu in [wu1, wu2] {
        let (_, lease) = root
            .start_execution(rig.cx.execution_request(pack, 3, wu, &[]))
            .await
            .unwrap();
        leases.push(lease);
    }
    let state = |exe: ExecutionId| async move {
        let v = root
            .query(Query::GetExecution { execution: exe })
            .await
            .unwrap();
        serde_json::from_value::<Execution>(v).unwrap()
    };
    let count = |kind: &'static str| async move {
        let ev = root
            .query(Query::ListEvents {
                after: 0,
                limit: None,
                kinds: vec![],
            })
            .await
            .unwrap();
        ev.as_array()
            .unwrap()
            .iter()
            .filter(|e| e["kind"] == kind)
            .count()
    };
    let pack_state = || async move {
        let v = root
            .query(Query::GetChangePack {
                pack,
                generation: None,
            })
            .await
            .unwrap();
        serde_json::from_value::<ChangePack>(v).unwrap().state
    };
    let env = rig.envelope(Command::AbandonChangePack {
        pack,
        expected_generation: 3,
    });

    // Before the commit: nothing of the abandonment is durable.
    rig.crash_during("before:0", &env).await;
    assert_eq!(pack_state().await, PackState::Open);
    for l in &leases {
        assert!(!state(l.execution).await.state.is_terminal());
    }
    assert_eq!(count("changepack.abandoned").await, 0);
    assert_eq!(count("execution.cancelled").await, 0);

    // After the commit, before the response: all of it is durable.
    rig.crash_during("after:0", &env).await;
    let fenced = || async {
        assert_eq!(pack_state().await, PackState::Abandoned);
        for l in &leases {
            let e = state(l.execution).await;
            assert_eq!(e.state, ExecutionState::Cancelled);
            assert_eq!(e.failure.as_deref(), Some("fenced by abandonment"));
        }
        assert_eq!(count("changepack.abandoned").await, 1);
        assert_eq!(count("execution.cancelled").await, 2);
    };
    fenced().await;
    let r = rig.send(&env).await.expect("the identical resend");
    assert_eq!(r.result.state.as_deref(), Some("ABANDONED"));
    fenced().await;
    for l in &leases {
        let e = root.heartbeat(l).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidTransition, "{e:?}");
        let e = root
            .submit_effect(l, openaevc_conformance::ctx::kv_set("cb/1", "1"))
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidTransition, "{e:?}");
    }
}
