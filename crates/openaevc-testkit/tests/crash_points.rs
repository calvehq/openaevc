//! Plan §5.7 commit-point table: every authoritative transition, crashed immediately before and
//! immediately after its SQLite commit, then the data root is reopened (startup journal and state
//! verification). Before: nothing of the command is visible and the identical envelope executes
//! once on retry. After: the command is visible and the identical envelope replays its receipt
//! without new events. External verifier invocations follow AEVC-EXT-0014 instead.

use std::sync::Arc;

use openaevc::core::Clock;
use openaevc::protocol::*;
use openaevc::store::{Failpoint, SqliteStore, Store};
use openaevc_testkit::*;
use serde_json::{json, Value};

struct Root<'e> {
    dir: tempfile::TempDir,
    ext: &'e Extensions,
    h: Option<(Harness, Arc<SqliteStore>)>,
}

impl Root<'_> {
    fn h(&self) -> &Harness {
        &self.h.as_ref().unwrap().0
    }
    fn store(&self) -> &SqliteStore {
        &self.h.as_ref().unwrap().1
    }
    /// Simulated crash and restart: drop the runtime and store, reopen, verify state.
    fn restart(&mut self) {
        self.h = None;
        self.h = Some(Harness::sqlite_with_store(self.dir.path(), Some(self.ext)));
        let ns = self.store().namespaces().unwrap();
        for n in ns {
            assert!(
                openaevc::store::verify_state(self.store(), &n)
                    .unwrap()
                    .is_empty(),
                "state verifies after restart"
            );
        }
    }
}

fn events_of(h: &Harness, who: &Identity, ns: NamespaceId, rid: RequestId) -> Vec<Value> {
    h.events(who, ns)
        .into_iter()
        .filter(|e| e["request_id"] == json!(rid))
        .collect()
}

/// Runs `env` through both crash points and returns its receipt.
fn crash_both_ways(
    r: &mut Root<'_>,
    who: &Identity,
    ns: NamespaceId,
    cmd: Command,
    what: &str,
) -> CommandReceipt {
    let env = r.h().client(who, ns).command_envelope(cmd);
    r.store().set_failpoint(Some(Failpoint::BeforeSqliteCommit));
    assert!(
        r.h().rt.execute(env.clone()).is_err(),
        "{what}: before-commit crash fails"
    );
    r.store().set_failpoint(None);
    r.restart();
    assert!(
        events_of(r.h(), who, ns, env.request_id).is_empty(),
        "{what}: nothing visible after a crash before commit"
    );
    r.store().set_failpoint(Some(Failpoint::AfterSqliteCommit));
    assert!(
        r.h().rt.execute(env.clone()).is_err(),
        "{what}: after-commit crash loses the response"
    );
    r.store().set_failpoint(None);
    r.restart();
    let visible = events_of(r.h(), who, ns, env.request_id).len();
    assert!(visible > 0, "{what}: committed before the crash");
    let receipt = r.h().rt.execute(env.clone()).expect("identical retry");
    assert_eq!(
        events_of(r.h(), who, ns, env.request_id).len(),
        visible,
        "{what}: the retry replays, it does not re-execute"
    );
    receipt
}

#[test]
fn every_transition_is_all_or_nothing_across_crashes() {
    let ext = Extensions::install();
    let dir = tempfile::tempdir().unwrap();
    let h = Harness::sqlite_with_store(dir.path(), Some(&ext));
    let mut r = Root {
        dir,
        ext: &ext,
        h: Some(h),
    };
    let root = Identity::generate();
    let ns = r.h().create_namespace(&root);
    r.h().setup_kv(&root, ns, &ext);

    let pack: PackId = receipt_id(&crash_both_ways(
        &mut r,
        &root,
        ns,
        Command::CreateChangePack {
            spec: PackSpec::default(),
        },
        "create pack",
    ));
    let wu: WorkUnitId = receipt_id(&crash_both_ways(
        &mut r,
        &root,
        ns,
        Command::AddWorkUnit {
            pack,
            expected_generation: 1,
            kind: "org.example.task".into(),
            spec: None,
            depends_on: vec![],
        },
        "structural change (generation bump)",
    ));
    let req = r.h().execution_request(pack, 2, wu);
    let start = crash_both_ways(
        &mut r,
        &root,
        ns,
        Command::StartExecution { request: req },
        "execution creation",
    );
    let exe: ExecutionId = receipt_id(&start);
    let lease = start.result.lease.unwrap();
    crash_both_ways(
        &mut r,
        &root,
        ns,
        Command::SubmitEffectProposal {
            execution: exe,
            lease: lease.id,
            effect: kv_set("a", "1"),
            idempotency_key: Some("k".into()),
        },
        "effect admission",
    );
    crash_both_ways(
        &mut r,
        &root,
        ns,
        Command::CompleteExecution {
            execution: exe,
            lease: lease.id,
        },
        "execution completion",
    );
    crash_both_ways(
        &mut r,
        &root,
        ns,
        Command::SealChangePack {
            pack,
            expected_generation: 2,
        },
        "seal",
    );
    let sealed = r.h().pack(&root, ns, pack).sealed.unwrap();
    crash_both_ways(
        &mut r,
        &root,
        ns,
        Command::RegisterEvidence {
            pack,
            generation: sealed.generation,
            candidate: sealed.candidate,
            kind: "org.example.report".into(),
            payload: Blob {
                media_type: "text/plain".into(),
                data: b"report".to_vec(),
            },
            schema: None,
            sources: vec![],
            extension: None,
            payload_ref: None,
        },
        "evidence",
    );
    // Verification: an unconfined (external) verifier is journaled before it runs; a crash of
    // the command's commit leaves it INDETERMINATE and a re-run needs rerun_of (AEVC-EXT-0014).
    let verify = r
        .h()
        .client(&root, ns)
        .command_envelope(Command::RunVerification {
            pack,
            generation: 2,
            verifier: "kv.expect".into(),
            config: Some(json!({"key": "a", "value": "1"})),
            evidence: vec![],
            rerun_of: None,
        });
    r.store()
        .set_failpoint_after(Some(Failpoint::BeforeSqliteCommit), 1);
    assert!(r.h().rt.execute(verify.clone()).is_err());
    r.store().set_failpoint(None);
    r.restart();
    let indeterminate = r
        .h()
        .events(&root, ns)
        .into_iter()
        .find(|e| e["kind"] == "extension.invocation_indeterminate")
        .expect("the crashed invocation is INDETERMINATE after restart");
    assert_eq!(
        r.h().rt.execute(verify).unwrap_err().code,
        ErrorCode::Conflict,
        "no implicit re-run"
    );
    // The explicit re-run, crashed right after its own commit (the second commit: the first is
    // the pre-spawn invocation record): the identical envelope then replays its receipt.
    let rerun = r
        .h()
        .client(&root, ns)
        .command_envelope(Command::RunVerification {
            pack,
            generation: 2,
            verifier: "kv.expect".into(),
            config: Some(json!({"key": "a", "value": "1"})),
            evidence: vec![],
            rerun_of: indeterminate["body"]["invocation"]
                .as_str()
                .map(str::to_owned),
        });
    r.store()
        .set_failpoint_after(Some(Failpoint::AfterSqliteCommit), 1);
    assert!(r.h().rt.execute(rerun.clone()).is_err());
    r.store().set_failpoint(None);
    r.restart();
    let committed = events_of(r.h(), &root, ns, rerun.request_id).len();
    assert!(committed > 0, "the verification committed before the crash");
    let v = r
        .h()
        .rt
        .execute(rerun.clone())
        .expect("identical retry replays");
    assert_eq!(v.result.state.as_deref(), Some("PASS"));
    assert_eq!(
        events_of(r.h(), &root, ns, rerun.request_id).len(),
        committed
    );
    let q = crash_both_ways(
        &mut r,
        &root,
        ns,
        Command::RefreshQualification {
            pack,
            generation: 2,
        },
        "qualification",
    );
    assert_eq!(q.result.state.as_deref(), Some("QUALIFIED"));
    crash_both_ways(
        &mut r,
        &root,
        ns,
        Command::ReopenChangePack {
            pack,
            expected_generation: 2,
            baseline_context: None,
        },
        "reopen",
    );
    r.h().seal(&root, ns, pack);
    r.h().qualify(&root, ns, pack);
    let promoted = crash_both_ways(
        &mut r,
        &root,
        ns,
        Command::PromoteChangePack {
            pack,
            generation: 3,
        },
        "promotion",
    )
    .result
    .digest
    .unwrap();
    crash_both_ways(
        &mut r,
        &root,
        ns,
        Command::CreateBaseline {
            members: vec![promoted],
            edges: vec![],
            policies: vec![],
            metadata: Default::default(),
        },
        "baseline",
    );
    assert_eq!(r.h().pack(&root, ns, pack).state, PackState::Promoted);
}

#[test]
fn a_crashed_lease_sweep_is_redone_at_startup() {
    let ext = Extensions::install();
    let dir = tempfile::tempdir().unwrap();
    let (h, store) = Harness::sqlite_with_store(dir.path(), Some(&ext));
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, &ext);
    let pack = h.create_pack(&root, ns);
    let wu = h.add_work(&root, ns, pack);
    let (exe, _) = h.start(&root, ns, pack, wu);
    h.clock.advance_millis(h.rt.config().lease_ms as i64 * 3);
    store.set_failpoint(Some(Failpoint::BeforeSqliteCommit));
    assert!(h.rt.tick().is_err(), "the sweep's commit crashes");
    store.set_failpoint(None);
    let now = h.clock.now();
    drop(h);
    drop(store);
    // The restarted runtime sweeps at startup; keep the clock past the lease.
    let store =
        Arc::new(SqliteStore::open(dir.path(), openaevc::store::SqliteOptions::create()).unwrap());
    let h = Harness::build(
        store,
        openaevc::core::FixedClock::new(now.unix_nanos() as i64),
        |c| c.extension_dirs = vec![ext.dir.path().to_path_buf()],
    );
    let e: Execution = serde_json::from_value(
        h.client(&root, ns)
            .query(Query::GetExecution { execution: exe })
            .unwrap(),
    )
    .unwrap();
    assert_eq!(e.state, ExecutionState::Lost);
}
