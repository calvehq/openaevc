//! AEVC-REC-0005 (D11) startup state verification: the journal's state deltas must match every
//! aggregate row, from an empty-state genesis; tampering is detected and never repaired.

use std::path::Path;
use std::sync::Arc;

use openaevc::core::FixedClock;
use openaevc::protocol::*;
use openaevc::store::{Failpoint, SqliteOptions, SqliteStore, Store};
use openaevc_testkit::*;
use serde_json::json;

/// Opens a runtime over `root` (no extensions); `Err` is a refused startup.
fn open(root: &Path) -> Result<Harness, ProtocolError> {
    let store = SqliteStore::open(root, SqliteOptions::create())?;
    Harness::try_build(Arc::new(store), FixedClock::new(EPOCH_2025), |_| {})
}

fn offline(root: &Path) -> SqliteStore {
    SqliteStore::open(root, SqliteOptions::default()).expect("open data root")
}

/// A Namespace with a pack, a grant and a policy, then a clean shutdown.
fn populated(root: &Path) -> (Identity, NamespaceId, PackId, GrantId) {
    let h = open(root).expect("open");
    let who = Identity::generate();
    let ns = h.create_namespace(&who);
    let other = h.register_key_principal(&who, ns);
    let g = h.grant(&who, ns, &other, &["changepack.create"]);
    let pack = h.create_pack(&who, ns);
    (who, ns, pack, g)
}

fn refused(root: &Path, what: &str) {
    match open(root) {
        Err(e) => assert_eq!(e.code, ErrorCode::StorageIntegrityError, "{what}: {e}"),
        Ok(_) => panic!("{what}: startup accepted tampered state"),
    }
}

#[test]
fn empty_root_and_new_namespace_genesis() {
    let dir = tempfile::tempdir().unwrap();
    drop(open(dir.path()).expect("an empty root opens"));
    drop(open(dir.path()).expect("and reopens"));
    let (_, ns, _, _) = populated(dir.path());
    let s = offline(dir.path());
    let first = s.read_events(&ns, 0, 1).unwrap().remove(0);
    let genesis = &first.body["aevc.genesis"];
    assert_eq!(genesis["count"], 0);
    assert_eq!(
        genesis["snapshot_root"],
        json!(openaevc::store::snapshot_commitment(std::iter::empty()))
    );
    assert!(openaevc::store::verify_state(&s, &ns).unwrap().is_empty());
    drop(s);
    drop(open(dir.path()).expect("a consistent root reopens"));
}

#[test]
fn modified_deleted_and_injected_rows_are_refused_across_kinds() {
    let dir = tempfile::tempdir().unwrap();
    let (who, ns, pack, g) = populated(dir.path());
    let cases: Vec<(&str, String)> = vec![
        ("pack", format!("{ns}/{pack}")),
        ("grant", format!("{ns}/{g}")),
        ("principal", format!("{ns}/{}", who.id())),
        ("namespace", ns.to_string()),
    ];
    for (kind, key) in cases {
        let body = offline(dir.path())
            .get_aggregate(kind, &key)
            .unwrap()
            .unwrap()
            .body;
        let mut changed = body.clone();
        changed["aevc.tampered"] = json!(true);
        offline(dir.path())
            .tamper_aggregate_for_tests(kind, &key, Some(changed))
            .unwrap();
        let report = openaevc::store::verify_state(&offline(dir.path()), &ns).unwrap();
        assert_eq!(report.len(), 1, "{kind}: {report:?}");
        assert_eq!(
            report[0].problem,
            openaevc::store::StateProblemKind::Modified
        );
        refused(dir.path(), &format!("modified {kind}"));
        offline(dir.path())
            .tamper_aggregate_for_tests(kind, &key, None)
            .unwrap();
        refused(dir.path(), &format!("deleted {kind}"));
        offline(dir.path())
            .tamper_aggregate_for_tests(kind, &key, Some(body))
            .unwrap();
        drop(open(dir.path()).expect("restored"));
    }
    // An injected row of any kind, including a kind the runtime never writes.
    for kind in ["pack", "aevc.unknown"] {
        let key = format!("{ns}/injected");
        offline(dir.path())
            .tamper_aggregate_for_tests(kind, &key, Some(json!({"x": 1})))
            .unwrap();
        let report = openaevc::store::verify_state(&offline(dir.path()), &ns).unwrap();
        assert_eq!(report[0].problem, openaevc::store::StateProblemKind::Extra);
        refused(dir.path(), &format!("injected {kind}"));
        offline(dir.path())
            .tamper_aggregate_for_tests(kind, &key, None)
            .unwrap();
    }
    drop(open(dir.path()).expect("restored"));
}

#[test]
fn corrupted_events_and_checkpoints_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (_, ns, _, _) = populated(dir.path());
    let s = offline(dir.path());
    let head = s.journal_head(&ns).unwrap().unwrap().0;
    let last = s.read_events(&ns, head - 1, 1).unwrap().remove(0);
    // Rewriting a delta (or genesis) breaks the hash chain even if rows are rewritten to match.
    let mut forged = last.body.clone();
    forged["aevc.state_delta"] = json!([]);
    s.tamper_event_body_for_tests(&ns, head, forged).unwrap();
    drop(s);
    refused(dir.path(), "rewritten state delta");
    offline(dir.path())
        .tamper_event_body_for_tests(&ns, head, last.body)
        .unwrap();
    drop(open(dir.path()).expect("restored"));
    let first = offline(dir.path())
        .read_events(&ns, 0, 1)
        .unwrap()
        .remove(0);
    let mut forged = first.body.clone();
    forged["aevc.genesis"]["count"] = json!(5);
    offline(dir.path())
        .tamper_event_body_for_tests(&ns, 1, forged)
        .unwrap();
    refused(dir.path(), "rewritten genesis");
}

#[test]
fn checkpoint_pointer_is_authenticated_by_its_signed_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(dir.path(), SqliteOptions::create()).unwrap();
    let h = Harness::build(Arc::new(store), FixedClock::new(EPOCH_2025), |c| {
        c.checkpoint_interval = 2
    });
    let who = Identity::generate();
    let ns = h.create_namespace(&who);
    for _ in 0..3 {
        h.create_pack(&who, ns);
    }
    drop(h);
    let s = offline(dir.path());
    let key = ns.to_string();
    let rec = s.get_aggregate("checkpoint", &key).unwrap().unwrap().body;
    // Point the checkpoint record at another object: the signed checkpoint no longer verifies.
    let other = s
        .list_index(&ns, Some(ObjectKind::Receipt), None, 1)
        .unwrap()[0]
        .0;
    let mut wrong = rec.clone();
    wrong["digest"] = json!(other);
    s.tamper_aggregate_for_tests("checkpoint", &key, Some(wrong))
        .unwrap();
    drop(s);
    refused(dir.path(), "checkpoint pointer moved");
}

#[test]
fn interrupted_commits_leave_verifiable_all_or_nothing_state() {
    for fp in [
        Failpoint::AfterCasTempWrite,
        Failpoint::AfterCasRename,
        Failpoint::BeforeSqliteCommit,
        Failpoint::AfterSqliteCommit,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (who, ns, pack, _) = populated(dir.path());
        let store = Arc::new(SqliteStore::open(dir.path(), SqliteOptions::create()).unwrap());
        let h = Harness::build(store.clone(), FixedClock::new(EPOCH_2025), |_| {});
        let candidate = h.seal(&who, ns, pack);
        // A 20 KB payload is staged through the CAS, so every failpoint is reached.
        let env = h
            .client(&who, ns)
            .command_envelope(Command::RegisterEvidence {
                pack,
                generation: h.pack(&who, ns, pack).generation,
                candidate,
                kind: "org.example.log".into(),
                payload: Blob {
                    media_type: "text/plain".into(),
                    data: vec![b'x'; 20_000],
                },
                schema: None,
                sources: vec![],
                extension: None,
                payload_ref: None,
            });
        store.set_failpoint(Some(fp));
        let r = h.rt.execute(env.clone());
        store.set_failpoint(None);
        assert!(r.is_err(), "{fp:?} must abort the command");
        drop(h);
        drop(store);
        let h = open(dir.path()).unwrap_or_else(|e| panic!("{fp:?}: reopen refused: {e}"));
        // Committed before the crash: the retry is a replay; otherwise it is the first and only
        // execution. Either way exactly one evidence object is registered.
        h.rt.execute(env).expect("retry");
        let registered = h
            .events(&who, ns)
            .iter()
            .filter(|e| e["kind"] == "evidence.registered")
            .count();
        assert_eq!(registered, 1, "{fp:?}");
        drop(h);
        let s = offline(dir.path());
        assert!(
            openaevc::store::verify_state(&s, &ns).unwrap().is_empty(),
            "{fp:?}"
        );
        assert!(s.verify_integrity().unwrap().ok(), "{fp:?}");
    }
}
