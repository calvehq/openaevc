//! AEVC-REC-0006 (plan §9.1.1, §13.2; M10): paged genesis for Namespaces created before v0.2.
//! Real v0.1.0 roots migrate, verify and operate (Scenario T, migration part); crash at every
//! page boundary resumes only within the same snapshot; same-count value changes, rows changed
//! between pages or during a crash, forged pages and failed preconditions are all refused, and
//! the runtime serves nothing while a migration owns the root.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use openaevc::core::{FixedClock, SequentialIds};
use openaevc::protocol::*;
use openaevc::store::genesis::{self, Options};
use openaevc::store::{
    AggregatePut, Failpoint, SqliteOptions, SqliteStore, Store, WriteBatch, GENESIS_PAGE_CAP,
};
use openaevc_testkit::*;
use serde_json::{json, Value};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/data-roots/v0.1.0")
        .join(name)
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let p = e.path();
        if p.is_dir() {
            copy_dir(&p, &to.join(e.file_name()));
        } else {
            std::fs::copy(&p, to.join(e.file_name())).unwrap();
        }
    }
}

fn offline(root: &Path) -> SqliteStore {
    SqliteStore::open(root, SqliteOptions::default()).expect("open data root")
}

/// A runtime over `root`; `Err` is a refused startup.
fn runtime(root: &Path) -> Result<Harness, ProtocolError> {
    Harness::try_build(Arc::new(offline(root)), FixedClock::new(EPOCH_2025), |_| {})
}

/// A runtime start that must be refused; returns why.
fn refused(root: &Path, what: &str) -> ProtocolError {
    match runtime(root) {
        Ok(_) => panic!("{what}: the runtime started"),
        Err(e) => e,
    }
}

/// Options recording the current heads of every pending Namespace, as an operator would.
fn opts(store: &dyn Store, backup: &Path, cap: usize) -> Options {
    Options {
        backup_confirmed: backup.to_owned(),
        recorded_heads: genesis::pending(store).unwrap().into_iter().collect(),
        take_over: None,
        page_cap: cap,
        source_schema_version: openaevc::store::SCHEMA_VERSION,
        host: "test".into(),
    }
}

fn migrate(store: &dyn Store, o: &Options) -> Result<genesis::Report, ProtocolError> {
    genesis::migrate(
        store,
        &SequentialIds::new(7),
        &FixedClock::new(EPOCH_2025),
        o,
    )
}

fn append(store: &dyn Store, ns: NamespaceId, kind: &str, body: Value, puts: Vec<AggregatePut>) {
    openaevc::store::conformance::append_event(store, ns, kind, body, puts).unwrap();
}

/// A Namespace without genesis holding `rows` covered aggregates (deterministic ID).
fn legacy(store: &dyn Store, rows: usize) -> NamespaceId {
    openaevc::store::conformance::legacy_namespace(store, rows as u64, rows).unwrap()
}

fn verified(store: &dyn Store, ns: NamespaceId) {
    assert!(openaevc::store::has_genesis(store, &ns).unwrap());
    assert_eq!(openaevc::store::verify_state(store, &ns).unwrap(), vec![]);
}

fn genesis_events(store: &dyn Store, ns: NamespaceId) -> Vec<Event> {
    store
        .read_events(&ns, 0, 100_000)
        .unwrap()
        .into_iter()
        .filter(|e| e.kind.starts_with("state.genesis."))
        .collect()
}

#[test]
fn v01_roots_migrate_verify_and_operate() {
    for state in ["populated", "wal"] {
        let dir = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        copy_dir(&fixture(state), dir.path());
        copy_dir(&fixture(state), backup.path());
        let m: Value =
            serde_json::from_slice(&std::fs::read(fixture(state).join("fixture.json")).unwrap())
                .unwrap();
        let ns: NamespaceId = m["namespace"].as_str().unwrap().parse().unwrap();
        let promoted_pack: PackId = m["promoted_pack"].as_str().unwrap().parse().unwrap();
        let promoted: Digest = m["promoted"].as_str().unwrap().parse().unwrap();
        let owner_id =
            Identity::from_seed([0x11; 32]).with_id(m["owner"].as_str().unwrap().parse().unwrap());
        {
            let s = offline(dir.path());
            assert!(!openaevc::store::has_genesis(&s, &ns).unwrap());
            let head_before = s.journal_head(&ns).unwrap().unwrap();
            let r = migrate(&s, &opts(&s, backup.path(), 4)).expect("migration");
            assert_eq!(r.namespaces.len(), 1, "{state}");
            let nr = &r.namespaces[0];
            assert!(nr.count > 4, "the fixture spans several pages: {nr:?}");
            assert_eq!(nr.pages, nr.count.div_ceil(4));
            verified(&s, ns);
            let g = genesis_events(&s, ns);
            assert_eq!(g.len() as u64, nr.pages + 2);
            assert_eq!(
                g[0].previous_hash, head_before.1,
                "begin anchors the source head"
            );
            assert_eq!(g[0].body["source_journal_head"], json!(head_before.1));
            assert!(
                genesis::owner(&s).unwrap().is_none(),
                "the owner is released"
            );
            assert!(genesis::pending(&s).unwrap().is_empty());
        }
        // The runtime verifies the migrated Namespace from its genesis and serves history.
        {
            let h = runtime(dir.path()).expect("startup verifies the migrated root");
            assert!(h.rt.unverified_namespaces().unwrap().is_empty(), "{state}");
            assert_eq!(
                h.pack(&owner_id, ns, promoted_pack).state,
                PackState::Promoted
            );
            h.client(&owner_id, ns)
                .query(Query::GetObject { digest: promoted })
                .expect("v0.1 promoted pack object verifies unchanged");
            h.create_pack(&owner_id, ns);
        }
        // Later tampering of a migrated row is detected at startup.
        {
            let s = offline(dir.path());
            let key = format!("{ns}/{promoted_pack}");
            let mut body = s
                .get_aggregate("pack", &key)
                .unwrap()
                .expect("pack row")
                .body;
            body["aevc.tampered"] = json!(true);
            s.tamper_aggregate_for_tests("pack", &key, Some(body))
                .unwrap();
        }
        let e = refused(dir.path(), "tampering after genesis is refused");
        assert_eq!(e.code, ErrorCode::StorageIntegrityError, "{e}");
    }
}

#[test]
fn large_root_pages_stay_bounded() {
    large_root(&openaevc::store::MemoryStore::new());
    let dir = tempfile::tempdir().unwrap();
    let sqlite = SqliteStore::open(dir.path(), SqliteOptions::create()).unwrap();
    let t = std::time::Instant::now();
    large_root(&sqlite);
    eprintln!("sqlite large root (10 pages + 5 rows): {:?}", t.elapsed());
}

fn large_root(store: &dyn Store) {
    let rows = 10 * GENESIS_PAGE_CAP + 5;
    let ns = legacy(store, rows);
    let backup = tempfile::tempdir().unwrap();
    let r = migrate(store, &opts(store, backup.path(), GENESIS_PAGE_CAP)).unwrap();
    assert_eq!(r.namespaces[0].count, rows as u64);
    assert_eq!(r.namespaces[0].pages, 11);
    for e in genesis_events(store, ns) {
        let bytes = openaevc::canonical::encode(&serde_json::to_value(&e).unwrap()).unwrap();
        assert!(bytes.len() < 1 << 20, "{} is {} bytes", e.kind, bytes.len());
    }
    verified(store, ns);
}

/// Commits of one migration of a fresh root with `pages` pages: owner, begin, pages, end, release.
fn commits(pages: u32) -> u32 {
    pages + 4
}

#[test]
fn crash_at_every_commit_resumes_within_the_same_snapshot() {
    let base = tempfile::tempdir().unwrap();
    let ns = {
        let s = SqliteStore::open(base.path(), SqliteOptions::create()).unwrap();
        legacy(&s, 10)
    };
    let backup = base.path().to_owned();
    for k in 0..commits(4) {
        let dir = tempfile::tempdir().unwrap();
        copy_dir(base.path(), dir.path());
        let s = offline(dir.path());
        let o = opts(&s, &backup, 3);
        s.set_failpoint_after(Some(Failpoint::BeforeSqliteCommit), k);
        migrate(&s, &o).expect_err("injected crash");
        drop(s);
        let owned = k > 0;
        if owned {
            // Nothing is served while the migration owns the root.
            let e = refused(dir.path(), "refused during migration");
            assert_eq!(
                e.code,
                ErrorCode::RecoveryRequired,
                "crash at commit {k}: {e}"
            );
        }
        let s = offline(dir.path());
        let mut o = opts(&s, &backup, 3);
        if owned {
            // A stale owner is never taken over implicitly.
            let e = migrate(&s, &o).unwrap_err();
            assert_eq!(
                e.code,
                ErrorCode::RecoveryRequired,
                "crash at commit {k}: {e}"
            );
            o.take_over = Some(genesis::owner(&s).unwrap().unwrap().migration_id);
        }
        let r = migrate(&s, &o).unwrap_or_else(|e| panic!("resume after commit {k}: {e}"));
        // A crash at the final release leaves every Namespace migrated: only the release remains.
        if let Some(n) = r.namespaces.first() {
            assert_eq!((n.count, n.pages), (10, 4), "crash at commit {k}");
            assert_eq!(n.resumed_after_pages, u64::from(k.saturating_sub(2).min(4)));
        }
        verified(&s, ns);
        let g = genesis_events(&s, ns);
        assert_eq!(
            g.len(),
            6,
            "crash at commit {k}: one begin, four pages, one end"
        );
        drop(s);
        drop(runtime(dir.path()).expect("serves after the resumed migration"));
    }
}

/// Crashes the migration of a fresh copy of `base` after `k` commits; returns the root.
fn crashed(base: &Path, k: u32) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    copy_dir(base, dir.path());
    let s = offline(dir.path());
    let o = opts(&s, base, 3);
    s.set_failpoint_after(Some(Failpoint::BeforeSqliteCommit), k);
    migrate(&s, &o).expect_err("injected crash");
    dir
}

fn take_over(s: &dyn Store, backup: &Path) -> Result<genesis::Report, ProtocolError> {
    let mut o = opts(s, backup, 3);
    o.take_over = Some(genesis::owner(s).unwrap().unwrap().migration_id);
    migrate(s, &o)
}

/// Plan §5.5/M10: a migration that runs out of disk part-way (a real `SQLITE_FULL` after its
/// first pages) is never reported complete, the root is served by nothing while the migration
/// owns it, and once space is back an explicit take-over resumes it to a verified root.
#[test]
fn a_full_disk_mid_migration_is_recoverable() {
    let base = tempfile::tempdir().unwrap();
    let ns = {
        let s = SqliteStore::open(base.path(), SqliteOptions::create()).unwrap();
        legacy(&s, 300)
    };
    let dir = tempfile::tempdir().unwrap();
    copy_dir(base.path(), dir.path());
    let s = offline(dir.path());
    s.cap_db_growth_for_tests(Some(0)).unwrap();
    let e = migrate(&s, &opts(&s, base.path(), 3)).expect_err("the disk fills up");
    assert_eq!(e.code, ErrorCode::Internal, "{e}");
    let written = genesis_events(&s, ns);
    assert!(!written.is_empty(), "the disk filled up mid-migration");
    assert!(
        written.iter().all(|e| e.kind != "state.genesis.end"),
        "no partial migration is reported complete"
    );
    assert!(
        genesis::owner(&s).unwrap().is_some(),
        "the migration owns the root"
    );
    s.cap_db_growth_for_tests(None).unwrap();
    drop(s);
    let e = refused(dir.path(), "refused while the migration owns the root");
    assert_eq!(e.code, ErrorCode::RecoveryRequired, "{e}");
    let s = offline(dir.path());
    let e = migrate(&s, &opts(&s, base.path(), 3)).unwrap_err();
    assert_eq!(
        e.code,
        ErrorCode::RecoveryRequired,
        "no implicit take-over: {e}"
    );
    let r = take_over(&s, base.path()).expect("resumes once space is back");
    assert_eq!(r.namespaces[0].count, 300);
    verified(&s, ns);
    drop(s);
    drop(runtime(dir.path()).expect("serves after the resumed migration"));
}

#[test]
fn changed_rows_are_refused_and_the_backup_restores() {
    let base = tempfile::tempdir().unwrap();
    let ns = {
        let s = SqliteStore::open(base.path(), SqliteOptions::create()).unwrap();
        legacy(&s, 10)
    };
    let row = |j: usize| format!("{ns}/row-{j:06}");
    // After begin and one page (3 commits), the source changes before resumption:
    // a value in a page not yet written (same row count, same journal head) ...
    let dir = crashed(base.path(), 3);
    let s = offline(dir.path());
    s.tamper_aggregate_for_tests("work_unit", &row(8), Some(json!({"n": 999})))
        .unwrap();
    let head = s.journal_head(&ns).unwrap();
    let e = take_over(&s, base.path()).unwrap_err();
    assert_eq!(e.code, ErrorCode::StorageIntegrityError);
    assert!(e.message.contains("restore the confirmed backup"), "{e}");
    // Refused at resumption by the recomputed snapshot root, before any further page.
    assert!(e.message.contains("changed since genesis began"), "{e}");
    assert_eq!(s.journal_head(&ns).unwrap(), head);
    assert!(
        genesis::owner(&s).unwrap().is_some(),
        "still owned: service stays refused"
    );
    drop(s);
    // ... and a row of an already committed page.
    let dir = crashed(base.path(), 3);
    let s = offline(dir.path());
    s.tamper_aggregate_for_tests("work_unit", &row(1), Some(json!({"n": -1})))
        .unwrap();
    assert_eq!(
        take_over(&s, base.path()).unwrap_err().code,
        ErrorCode::StorageIntegrityError
    );
    drop(s);
    // An inserted and a deleted row (count changes) are refused too.
    let dir = crashed(base.path(), 3);
    let s = offline(dir.path());
    s.tamper_aggregate_for_tests("work_unit", &row(9), None)
        .unwrap();
    assert_eq!(
        take_over(&s, base.path()).unwrap_err().code,
        ErrorCode::StorageIntegrityError
    );
    // Restore: copy the confirmed backup back; the migration then completes.
    drop(s);
    let restored = tempfile::tempdir().unwrap();
    copy_dir(base.path(), restored.path());
    let s = offline(restored.path());
    migrate(&s, &opts(&s, base.path(), 3)).expect("migration after restore");
    verified(&s, ns);
}

/// Delegates to a SQLite store and, right after the `at`-th commit, changes one source row:
/// a modification between two page reads of one uninterrupted migration.
struct ChangeBetweenPages {
    inner: SqliteStore,
    at: std::sync::atomic::AtomicU32,
    row: (String, String, Value),
}

macro_rules! delegate {
    ($($f:ident($($a:ident: $t:ty),*) -> $r:ty;)*) => {
        $(fn $f(&self, $($a: $t),*) -> $r { self.inner.$f($($a),*) })*
    };
}

impl Store for ChangeBetweenPages {
    delegate! {
        get_aggregate(kind: &str, key: &str) -> openaevc::store::Result<Option<openaevc::store::AggregateRecord>>;
        list_aggregates(kind: &str, prefix: &str) -> openaevc::store::Result<Vec<(String, openaevc::store::AggregateRecord)>>;
        list_aggregates_page(kind: &str, prefix: &str, after: Option<&str>, limit: usize) -> openaevc::store::Result<Vec<(String, openaevc::store::AggregateRecord)>>;
        get_object(d: &Digest) -> openaevc::store::Result<Option<openaevc::core::ImmutableObject>>;
        has_object(d: &Digest) -> openaevc::store::Result<bool>;
        is_indexed(ns: &NamespaceId, d: &Digest) -> openaevc::store::Result<bool>;
        list_index(ns: &NamespaceId, kind: Option<ObjectKind>, after: Option<Digest>, limit: usize) -> openaevc::store::Result<Vec<(Digest, ObjectKind)>>;
        journal_head(ns: &NamespaceId) -> openaevc::store::Result<Option<(Sequence, Digest)>>;
        read_events(ns: &NamespaceId, after: Sequence, limit: usize) -> openaevc::store::Result<Vec<Event>>;
        get_request(p: &PrincipalId, r: &RequestId) -> openaevc::store::Result<Option<openaevc::store::RequestRecord>>;
        nonce_used(p: &PrincipalId, n: &str) -> openaevc::store::Result<bool>;
        count_requests(p: &PrincipalId) -> openaevc::store::Result<u64>;
        prune_requests(before: Timestamp) -> openaevc::store::Result<usize>;
        latest_snapshot(ns: &NamespaceId) -> openaevc::store::Result<Option<openaevc::store::SnapshotRecord>>;
        namespaces() -> openaevc::store::Result<Vec<NamespaceId>>;
        visit_namespace_aggregates_from(ns: &NamespaceId, after: Option<(&str, &str)>, f: &mut dyn FnMut(String, String, openaevc::store::AggregateRecord) -> openaevc::store::Result<bool>) -> openaevc::store::Result<()>;
        verify_integrity() -> openaevc::store::Result<openaevc::store::IntegrityReport>;
    }
    fn commit(&self, b: WriteBatch) -> openaevc::store::Result<()> {
        self.inner.commit(b)?;
        if self.at.fetch_sub(1, std::sync::atomic::Ordering::SeqCst) == 1 {
            let (kind, key, body) = &self.row;
            self.inner
                .tamper_aggregate_for_tests(kind, key, Some(body.clone()))
                .unwrap();
        }
        Ok(())
    }
}

#[test]
fn a_row_changed_between_pages_is_refused_before_end() {
    let base = tempfile::tempdir().unwrap();
    let ns = {
        let s = SqliteStore::open(base.path(), SqliteOptions::create()).unwrap();
        legacy(&s, 10)
    };
    // Commits: owner (1), begin (2), page 0 (3). Row 7 (page 2, unread) changing after page 0
    // breaks the page commitment, so no end is written. Row 1 (page 0, already written) passes
    // the end check and is caught by the full verification that follows it.
    for (j, label) in [(7usize, "unread page"), (1, "written page")] {
        let dir = tempfile::tempdir().unwrap();
        copy_dir(base.path(), dir.path());
        let s = ChangeBetweenPages {
            inner: offline(dir.path()),
            at: 3.into(),
            row: (
                "work_unit".into(),
                format!("{ns}/row-{j:06}"),
                json!({"n": "changed"}),
            ),
        };
        let o = opts(&s, base.path(), 3);
        let e = migrate(&s, &o).unwrap_err();
        assert_eq!(e.code, ErrorCode::StorageIntegrityError, "{label}: {e}");
        assert!(
            e.message.contains("restore the confirmed backup"),
            "{label}: {e}"
        );
        assert!(
            genesis::owner(&s).unwrap().is_some(),
            "{label}: still owned"
        );
        let ended = genesis_events(&s, ns)
            .iter()
            .any(|e| e.kind == genesis::END);
        if j == 7 {
            assert!(!ended, "{label}: no end is written");
            let e = openaevc::store::verify_state(&s, &ns).unwrap_err();
            assert!(e.message.contains("incomplete"), "{label}: {e}");
        } else {
            assert!(ended, "{label}");
            let p = openaevc::store::verify_state(&s, &ns).unwrap();
            assert_eq!(p.len(), 1, "{label}: {p:?}");
            assert_eq!(p[0].problem, openaevc::store::StateProblemKind::Modified);
        }
        drop(s);
        let e = refused(dir.path(), "refused");
        assert_eq!(e.code, ErrorCode::RecoveryRequired, "{label}: {e}");
    }
}

#[test]
fn preconditions_refuse_and_leave_the_root_untouched() {
    let base = tempfile::tempdir().unwrap();
    let s = SqliteStore::open(base.path(), SqliteOptions::create()).unwrap();
    let ns = legacy(&s, 5);
    let head = s.journal_head(&ns).unwrap();
    let backup = tempfile::tempdir().unwrap();
    let untouched = |s: &dyn Store| {
        assert_eq!(s.journal_head(&ns).unwrap(), head);
        assert!(genesis::owner(s).unwrap().is_none());
    };
    // No readable backup.
    let mut o = opts(&s, Path::new("/nonexistent/backup"), 3);
    assert_eq!(
        migrate(&s, &o).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    untouched(&s);
    // No recorded head, a wrong head, a head for a Namespace that needs no migration.
    o.backup_confirmed = backup.path().to_owned();
    o.recorded_heads.clear();
    assert_eq!(
        migrate(&s, &o).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    o.recorded_heads.insert(ns, Digest::ZERO);
    assert_eq!(
        migrate(&s, &o).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    untouched(&s);
    // A page cap above the bound.
    let mut big = opts(&s, backup.path(), GENESIS_PAGE_CAP + 1);
    assert_eq!(
        migrate(&s, &big).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    big.page_cap = 3;
    // Taking over a migration that does not exist.
    big.take_over = Some("nope".into());
    assert_eq!(
        migrate(&s, &big).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    untouched(&s);
    // A corrupted v0.1 journal: no genesis is written.
    let last = s
        .read_events(&ns, head.unwrap().0 - 1, 1)
        .unwrap()
        .remove(0);
    let mut forged = last.body.clone();
    forged["from"] = json!(12345);
    s.tamper_event_body_for_tests(&ns, last.sequence, forged)
        .unwrap();
    let e = migrate(&s, &opts(&s, backup.path(), 3)).unwrap_err();
    assert_eq!(e.code, ErrorCode::StorageIntegrityError, "{e}");
    untouched(&s);
    // A live owner holds the data-root lock: a second opener is refused.
    let e = SqliteStore::open(base.path(), SqliteOptions::default()).unwrap_err();
    assert_eq!(e.code, ErrorCode::Conflict);
}

#[test]
fn a_recorded_head_for_a_namespace_with_genesis_is_refused() {
    let store = openaevc::store::MemoryStore::new();
    let ns = legacy(&store, 2);
    let backup = tempfile::tempdir().unwrap();
    let mut o = opts(&store, backup.path(), 3);
    migrate(&store, &o).unwrap();
    // Already migrated: recording its head again is an operator error, not a re-migration.
    let head = store.journal_head(&ns).unwrap().unwrap().1;
    o.recorded_heads = BTreeMap::from([(ns, head)]);
    assert_eq!(
        migrate(&store, &o).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    verified(&store, ns);
}

type Forge = Box<dyn Fn(&mut Vec<Value>)>;

#[test]
fn forged_genesis_events_fail_verification() {
    // Each case writes a hash-chained, structurally valid journal whose paged genesis breaks
    // one rule; the verifier must name it.
    let cases: Vec<(&str, Forge)> = vec![
        (
            "duplicate",
            Box::new(|ev: &mut Vec<Value>| {
                let dup = ev[1].clone();
                ev.insert(2, dup);
            }),
        ),
        (
            "out of order",
            Box::new(|ev: &mut Vec<Value>| ev.swap(1, 2)),
        ),
        (
            "expected row count",
            Box::new(|ev: &mut Vec<Value>| {
                ev.last_mut().unwrap()["count"] = json!(99);
            }),
        ),
        (
            "snapshot root",
            Box::new(|ev: &mut Vec<Value>| {
                ev[1]["entries"][0]["digest"] = json!(Digest::ZERO);
            }),
        ),
        (
            "no end",
            Box::new(|ev: &mut Vec<Value>| {
                ev.pop();
            }),
        ),
        (
            "interrupts",
            Box::new(|ev: &mut Vec<Value>| {
                ev.insert(2, json!({"kind": "pack.created"}));
            }),
        ),
        (
            "repeats or reorders",
            Box::new(|ev: &mut Vec<Value>| {
                // Page 1 restarts at page 0's last key, with a correct index and first key.
                let again = ev[1]["entries"][2].clone();
                ev[2]["first_key"] = json!([again["kind"], again["key"]]);
                ev[2]["entries"][0] = again;
            }),
        ),
        (
            "anchored",
            Box::new(|ev: &mut Vec<Value>| {
                ev[0]["source_journal_head"] = json!(Digest::ZERO);
            }),
        ),
    ];
    // A genuine migration provides the event bodies to forge from.
    let genuine = openaevc::store::MemoryStore::new();
    let ns = legacy(&genuine, 7);
    let backup = tempfile::tempdir().unwrap();
    migrate(&genuine, &opts(&genuine, backup.path(), 3)).unwrap();
    let template: Vec<Value> = genesis_events(&genuine, ns)
        .into_iter()
        .map(|e| {
            let mut b = e.body;
            b["kind"] = json!(e.kind);
            b.as_object_mut().unwrap().remove("aevc.state_delta");
            b
        })
        .collect();
    for (want, forge) in cases {
        let store = openaevc::store::MemoryStore::new();
        let ns2 = legacy(&store, 7);
        assert_eq!(ns2, ns, "same deterministic legacy Namespace");
        let mut events = template.clone();
        forge(&mut events);
        for mut b in events {
            let kind = b.as_object_mut().unwrap().remove("kind").unwrap();
            append(&store, ns, kind.as_str().unwrap(), b, vec![]);
        }
        let e = openaevc::store::verify_state(&store, &ns).unwrap_err();
        assert_eq!(e.code, ErrorCode::StorageIntegrityError);
        assert!(e.message.contains(want), "{want}: {e}");
    }
}

/// MA-34: repeated crashes on one data root, across a migration and then across journal
/// checkpoints. The migration is crashed again at every resume (alternately before and after a
/// commit) until it completes; while it owns the root the runtime refuses to start
/// (`RECOVERY_REQUIRED`). It still ends with exactly one begin, four pages and one end. Then a
/// runtime writing a checkpoint every two events is crashed around every commit of twelve
/// consecutive commands; after each restart startup verification (journal, checkpoints,
/// state) passes and nothing is lost or duplicated.
#[test]
fn ma_34_repeated_crashes_across_migration_and_checkpoints_stay_recoverable() {
    let dir = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    let ns = {
        let s = SqliteStore::open(dir.path(), SqliteOptions::create()).unwrap();
        legacy(&s, 10)
    };
    copy_dir(dir.path(), backup.path());
    let mut crashes = 0;
    let mut take_over = None;
    loop {
        let s = offline(dir.path());
        let mut o = opts(&s, backup.path(), 3);
        o.take_over = take_over.clone();
        // Let one commit through, then crash the next one (or right after it).
        let fp = if crashes % 2 == 0 {
            Failpoint::BeforeSqliteCommit
        } else {
            Failpoint::AfterSqliteCommit
        };
        s.set_failpoint_after(Some(fp), 1);
        let r = migrate(&s, &o);
        s.set_failpoint(None);
        match r {
            Ok(_) => break,
            Err(e) => {
                crashes += 1;
                assert!(crashes < 20, "the migration never completed: {e}");
                take_over = genesis::owner(&s).unwrap().map(|o| o.migration_id);
                drop(s);
                if take_over.is_some() {
                    assert_eq!(
                        refused(dir.path(), "owned").code,
                        ErrorCode::RecoveryRequired
                    );
                }
            }
        }
    }
    assert!(
        crashes >= 3,
        "the migration was crashed repeatedly ({crashes})"
    );
    let s = offline(dir.path());
    verified(&s, ns);
    let kinds: Vec<String> = genesis_events(&s, ns).into_iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds.iter().filter(|k| k.ends_with(".begin")).count(),
        1,
        "{kinds:?}"
    );
    assert_eq!(
        kinds.iter().filter(|k| k.ends_with(".page")).count(),
        4,
        "{kinds:?}"
    );
    assert_eq!(
        kinds.iter().filter(|k| k.ends_with(".end")).count(),
        1,
        "{kinds:?}"
    );
    drop(s);

    // Checkpoints: crash around every commit of twelve commands.
    let open = || {
        let store = Arc::new(offline(dir.path()));
        let h = Harness::try_build(store.clone(), FixedClock::new(EPOCH_2025), |c| {
            c.checkpoint_interval = 2
        })
        .expect("startup verification passes");
        (h, store)
    };
    let root = Identity::generate();
    let mine = {
        let (h, _store) = open();
        h.create_namespace(&root)
    };
    let mut created = 0;
    for i in 0..12 {
        let (h, store) = open();
        let env = h
            .client(&root, mine)
            .command_envelope(Command::CreateChangePack {
                spec: PackSpec::default(),
            });
        let fp = if i % 2 == 0 {
            Failpoint::BeforeSqliteCommit
        } else {
            Failpoint::AfterSqliteCommit
        };
        store.set_failpoint(Some(fp));
        assert!(h.rt.execute(env.clone()).is_err());
        store.set_failpoint(None);
        drop(h);
        drop(store);
        let (h, store) = open();
        // The client never saw an answer: it resends the identical envelope.
        h.rt.execute(env).expect("identical retry after restart");
        created += 1;
        for n in store.namespaces().unwrap() {
            assert_eq!(
                openaevc::store::verify_state(store.as_ref(), &n).unwrap(),
                vec![]
            );
        }
        assert!(store.verify_integrity().unwrap().problems.is_empty());
    }
    let (h, _) = open();
    let packs = h
        .events(&root, mine)
        .into_iter()
        .filter(|e| e["kind"] == "changepack.created")
        .count();
    assert_eq!(packs, created, "each command applied exactly once");
    // Interval 2: the crashed commits straddled at least six checkpoint boundaries.
    assert!(h.events(&root, mine).len() >= 12);
}
