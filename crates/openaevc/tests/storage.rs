//! Storage conformance profile against both reference backends, plus SQLite/CAS specifics.

use openaevc::store::conformance::{run_storage_profile, Fixture};
use openaevc::store::{MemoryStore, SqliteOptions, SqliteStore, Store, WriteBatch};

#[test]
fn memory_store_passes_storage_profile() {
    run_storage_profile(&|| Box::new(MemoryStore::new()) as Box<dyn Store>);
}

#[test]
fn sqlite_store_passes_storage_profile() {
    let dirs = std::sync::Mutex::new(Vec::new());
    run_storage_profile(&|| {
        let d = tempfile::tempdir().unwrap();
        let s = SqliteStore::open(
            d.path(),
            SqliteOptions {
                inline_threshold: 600,
                ..SqliteOptions::create()
            },
        )
        .unwrap();
        dirs.lock().unwrap().push(d);
        Box::new(s) as Box<dyn Store>
    });
}

fn open(dir: &std::path::Path) -> SqliteStore {
    SqliteStore::open(
        dir,
        SqliteOptions {
            inline_threshold: 600,
            ..SqliteOptions::create()
        },
    )
    .unwrap()
}

#[test]
fn sqlite_state_survives_restart() {
    let d = tempfile::tempdir().unwrap();
    let fx = Fixture::new();
    {
        let s = open(d.path());
        s.commit(fx.batch_with_events(2)).unwrap();
    }
    let s = open(d.path());
    assert_eq!(s.journal_head(&fx.ns).unwrap().unwrap().0, 2);
    assert!(s.get_object(&fx.large.digest()).unwrap().is_some());
    assert!(s.get_object(&fx.small.digest()).unwrap().is_some());
}

#[test]
fn tampered_cas_object_is_detected() {
    let d = tempfile::tempdir().unwrap();
    let fx = Fixture::new();
    let s = open(d.path());
    s.commit(fx.batch_with_events(1)).unwrap();
    let path = s.cas_path(&fx.large.digest());
    let mut bytes = std::fs::read(&path).unwrap();
    let n = bytes.len();
    bytes[n - 2] ^= 0x01;
    std::fs::write(&path, bytes).unwrap();
    let e = s.get_object(&fx.large.digest()).unwrap_err();
    assert_eq!(e.code, openaevc::protocol::ErrorCode::StorageIntegrityError);
    assert!(!s.verify_integrity().unwrap().ok());
}

#[test]
fn missing_cas_object_fails_reopen_closed() {
    let d = tempfile::tempdir().unwrap();
    let fx = Fixture::new();
    let path = {
        let s = open(d.path());
        s.commit(fx.batch_with_events(1)).unwrap();
        s.cas_path(&fx.large.digest())
    };
    std::fs::remove_file(path).unwrap();
    let e = SqliteStore::open(d.path(), SqliteOptions::create()).unwrap_err();
    assert_eq!(e.code, openaevc::protocol::ErrorCode::StorageIntegrityError);
}

#[test]
fn journal_tampering_in_database_is_detected() {
    let d = tempfile::tempdir().unwrap();
    let fx = Fixture::new();
    {
        let s = open(d.path());
        s.commit(fx.batch_with_events(3)).unwrap();
        s.tamper_event_body_for_tests(&fx.ns, 2, serde_json::json!({"forged": true}))
            .unwrap();
        assert!(!s.verify_integrity().unwrap().ok());
    }
}

#[test]
fn single_writer_lock() {
    let d = tempfile::tempdir().unwrap();
    let _a = open(d.path());
    let e = SqliteStore::open(d.path(), SqliteOptions::create()).unwrap_err();
    assert_eq!(e.code, openaevc::protocol::ErrorCode::Conflict);
}

#[test]
fn refuses_to_create_or_migrate_without_permission() {
    let d = tempfile::tempdir().unwrap();
    let e = SqliteStore::open(d.path(), SqliteOptions::default()).unwrap_err();
    assert_eq!(e.code, openaevc::protocol::ErrorCode::RecoveryRequired);
    drop(open(d.path()));
    SqliteStore::open(d.path(), SqliteOptions::default()).unwrap();
}

#[test]
fn newer_schema_is_refused() {
    let d = tempfile::tempdir().unwrap();
    {
        let s = open(d.path());
        s.set_schema_version_for_tests(999).unwrap();
    }
    let e = SqliteStore::open(d.path(), SqliteOptions::create()).unwrap_err();
    assert_eq!(e.code, openaevc::protocol::ErrorCode::RecoveryRequired);
}

mod crash {
    use super::*;
    use openaevc::store::Failpoint;

    fn crash_at(fp: Failpoint) -> (tempfile::TempDir, Fixture, bool) {
        let d = tempfile::tempdir().unwrap();
        let fx = Fixture::new();
        let s = open(d.path());
        s.commit(fx.batch_with_events(1)).unwrap();
        s.set_failpoint(Some(fp));
        let r = s.commit(fx.second_batch());
        assert!(r.is_err(), "failpoint {fp:?} must abort the commit");
        drop(s);
        (d, fx, fp == Failpoint::AfterSqliteCommit)
    }

    #[test]
    fn every_stage_recovers_to_all_or_nothing() {
        for fp in [
            Failpoint::AfterCasTempWrite,
            Failpoint::AfterCasRename,
            Failpoint::BeforeSqliteCommit,
            Failpoint::AfterSqliteCommit,
        ] {
            let (d, fx, committed) = crash_at(fp);
            let s = open(d.path());
            assert!(s.verify_integrity().unwrap().ok(), "{fp:?}");
            let head = s.journal_head(&fx.ns).unwrap().unwrap().0;
            let obj = s.get_object(&fx.second_large.digest()).unwrap();
            let agg = s.get_aggregate("test", &fx.agg_key).unwrap().unwrap();
            if committed {
                assert_eq!((head, obj.is_some(), agg.version), (2, true, 2), "{fp:?}");
            } else {
                assert_eq!((head, obj.is_some(), agg.version), (1, false, 1), "{fp:?}");
                // No temp files survive recovery.
                assert_eq!(
                    std::fs::read_dir(d.path().join("tmp")).unwrap().count(),
                    0,
                    "{fp:?}"
                );
                // Retrying the same batch now succeeds.
                s.commit(fx.second_batch()).unwrap();
            }
        }
    }
}

#[test]
fn garbage_collection_only_removes_unindexed_objects() {
    let d = tempfile::tempdir().unwrap();
    let fx = Fixture::new();
    let s = open(d.path());
    s.commit(fx.batch_with_events(1)).unwrap();
    s.set_failpoint(Some(openaevc::store::Failpoint::BeforeSqliteCommit));
    let _ = s.commit(fx.second_batch());
    s.set_failpoint(None);
    // The orphan CAS file from the aborted commit is collectable; indexed objects are not.
    let report = s.collect_garbage(std::time::Duration::ZERO).unwrap();
    assert_eq!(report.removed, 1);
    assert!(s.get_object(&fx.large.digest()).unwrap().is_some());
    assert!(s.verify_integrity().unwrap().ok());
    let _ = WriteBatch::default();
}

/// ADR 0038 (plan §16.5 Scenario T): a v0.1.0 root (schema 1) is opened and read as it is; the
/// first commit marks it schema 2 in the same transaction, so the v0.1 binary, which refuses
/// any newer schema, can no longer open it. A failed commit leaves it unmarked; an explicit
/// migration marks it at open.
/// Copies a fixture data root (without its `fixture.json` description).
fn copy_root(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        if e.path().is_dir() {
            copy_root(&e.path(), &to.join(e.file_name()));
        } else if e.file_name() != "fixture.json" {
            std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
}

fn v01_fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/data-roots/v0.1.0")
        .join(name)
}

/// The root's logical state: every row of every table, in key order (all stores closed).
/// Tables are keyed `table` and rows rendered exactly, so equal dumps mean equal content
/// regardless of SQLite page layout, WAL or free pages.
fn logical(root: &std::path::Path) -> std::collections::BTreeMap<String, Vec<String>> {
    let c = rusqlite::Connection::open(root.join("runtime.sqlite3")).unwrap();
    let tables: Vec<String> = c
        .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    tables
        .into_iter()
        .map(|t| {
            let mut stmt = c.prepare(&format!("SELECT * FROM {t}")).unwrap();
            let n = stmt.column_count();
            let mut rows: Vec<String> = stmt
                .query_map([], |r| {
                    Ok((0..n)
                        .map(|i| format!("{:?}", r.get::<_, rusqlite::types::Value>(i).unwrap()))
                        .collect::<Vec<_>>()
                        .join("|"))
                })
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            rows.sort();
            (t, rows)
        })
        .collect()
}

/// SHA-256 of every CAS file, by path.
fn cas(root: &std::path::Path) -> std::collections::BTreeMap<String, openaevc::protocol::Digest> {
    let mut out = std::collections::BTreeMap::new();
    let base = root.join("objects/sha256");
    // The v0.1.0 fixtures store every object inline: a clean checkout has no CAS directory.
    let Ok(shards) = std::fs::read_dir(&base) else {
        return out;
    };
    for shard in shards {
        for f in std::fs::read_dir(shard.unwrap().path()).unwrap() {
            let p = f.unwrap().path();
            out.insert(
                p.strip_prefix(&base).unwrap().display().to_string(),
                openaevc::crypto::sha256(&std::fs::read(&p).unwrap()),
            );
        }
    }
    out
}

fn meta_row(key: &str, value: &str) -> String {
    format!("Text({key:?})|Text({value:?})")
}

/// Every row `before` had is still present, unchanged, `after`, except `meta.schema_version`
/// (the mark itself): v0.1 objects, digests, signatures (inside the stored envelopes) and
/// journal entries are untouched by the mark.
fn assert_preserved(
    before: &std::collections::BTreeMap<String, Vec<String>>,
    after: &std::collections::BTreeMap<String, Vec<String>>,
) {
    for (table, rows) in before {
        for row in rows {
            if table == "meta" && row == &meta_row("schema_version", "1") {
                continue;
            }
            assert!(
                after[table].contains(row),
                "{table} row changed or removed: {row}"
            );
        }
    }
}

/// ADR 0038 on the real `populated` v0.1.0 fixture: read-only opens, a failed commit and a
/// rolled-back (refused) commit leave the root at version 1 with identical logical state and CAS
/// bytes; the first commit marks it 2 atomically and changes no pre-existing row; an explicit
/// migration marks it at open.
/// Read-only opens of every v0.1.0 fixture (including one with an uncheckpointed WAL) leave
/// version 1 and every row unchanged.
#[test]
fn read_only_opens_change_no_row_of_any_v01_fixture() {
    for name in ["empty", "populated", "large", "wal", "d1-stuck"] {
        let d = tempfile::tempdir().unwrap();
        copy_root(&v01_fixture(name), d.path());
        let before = logical(d.path());
        assert!(
            before["meta"].contains(&meta_row("schema_version", "1")),
            "{name}"
        );
        for _ in 0..2 {
            let s = SqliteStore::open(d.path(), SqliteOptions::default()).unwrap();
            assert_eq!(s.schema_version(), 1, "{name}");
        }
        assert_eq!(
            logical(d.path()),
            before,
            "{name}: a read-only open changed a row"
        );
    }
}

#[test]
fn a_v01_root_is_marked_by_its_first_commit_only() {
    let d = tempfile::tempdir().unwrap();
    copy_root(&v01_fixture("populated"), d.path());
    let before = logical(d.path());
    let cas_before = cas(d.path());
    assert!(before["meta"].contains(&meta_row("schema_version", "1")));
    assert!(!before["event_journal"].is_empty() && !before["objects"].is_empty());
    for _ in 0..2 {
        let s = SqliteStore::open(d.path(), SqliteOptions::default()).unwrap();
        assert_eq!(
            s.schema_version(),
            1,
            "read-only opens leave a v0.1 root unmarked"
        );
    }
    assert_eq!(logical(d.path()), before, "read-only opens change no row");
    assert_eq!(cas(d.path()), cas_before);
    let fx = Fixture::new();
    {
        let s = SqliteStore::open(d.path(), SqliteOptions::default()).unwrap();
        s.set_failpoint(Some(openaevc::store::Failpoint::BeforeSqliteCommit));
        s.commit(fx.batch_with_events(1)).unwrap_err();
        assert_eq!(
            s.schema_version(),
            1,
            "a failed commit does not mark the root"
        );
        s.set_failpoint(None);
        // Rolled back by validation: expects an aggregate version and a journal head that
        // do not exist.
        s.commit(fx.second_batch()).unwrap_err();
        assert_eq!(s.schema_version(), 1, "a refused commit does not mark it");
    }
    assert_eq!(logical(d.path()), before, "failed commits change no row");
    {
        let s = SqliteStore::open(d.path(), SqliteOptions::default()).unwrap();
        assert_eq!(s.schema_version(), 1);
        s.commit(fx.batch_with_events(1)).unwrap();
        assert_eq!(s.schema_version(), openaevc::store::SCHEMA_VERSION);
    }
    let after = logical(d.path());
    assert!(after["meta"].contains(&meta_row("schema_version", "2")));
    assert!(after["meta"].contains(&meta_row("format", "openaevc-0.2")));
    assert_preserved(&before, &after);
    let cas_after = cas(d.path());
    for (p, digest) in &cas_before {
        assert_eq!(cas_after.get(p), Some(digest), "CAS file {p} changed");
    }
    let s = SqliteStore::open(d.path(), SqliteOptions::default()).unwrap();
    assert_eq!(s.schema_version(), 2, "the mark is durable");
    drop(s);

    let d = tempfile::tempdir().unwrap();
    copy_root(&v01_fixture("populated"), d.path());
    let s = SqliteStore::open(
        d.path(),
        SqliteOptions {
            migrate: true,
            ..SqliteOptions::default()
        },
    )
    .unwrap();
    assert_eq!(
        s.schema_version(),
        2,
        "an explicit migration marks the root at open"
    );
    drop(s);
    assert_preserved(&before, &logical(d.path()));
}

const ABORT_ROOT: &str = "OPENAEVC_TEST_ABORT_ROOT";
const ABORT_AT: &str = "OPENAEVC_TEST_ABORT_AT";

/// Child half of `an_interrupted_first_commit_marks_only_with_its_write`: does nothing unless
/// the parent set the environment; then opens the root and dies inside the first commit.
#[test]
fn interrupted_commit_child() {
    let (Ok(root), Ok(at)) = (std::env::var(ABORT_ROOT), std::env::var(ABORT_AT)) else {
        return;
    };
    let fp = match at.as_str() {
        "before" => openaevc::store::Failpoint::BeforeSqliteCommit,
        _ => openaevc::store::Failpoint::AfterSqliteCommit,
    };
    let s = SqliteStore::open(std::path::Path::new(&root), SqliteOptions::default()).unwrap();
    assert_eq!(s.schema_version(), 1);
    s.set_failpoint_abort(fp);
    let _ = s.commit(Fixture::new().batch_with_events(1));
    unreachable!("the failpoint aborts the process");
}

/// A process killed inside the first commit (SIGABRT, no rollback code runs): killed before the
/// SQLite commit, the root reopens at version 1 with identical logical state; killed after it,
/// the root is at version 2 and holds the write. The mark is never separated from its write.
#[test]
fn an_interrupted_first_commit_marks_only_with_its_write() {
    for at in ["before", "after"] {
        let d = tempfile::tempdir().unwrap();
        copy_root(&v01_fixture("populated"), d.path());
        let before = logical(d.path());
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "interrupted_commit_child", "--nocapture"])
            .env(ABORT_ROOT, d.path())
            .env(ABORT_AT, at)
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "the child must die inside the commit ({at}): {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let s = SqliteStore::open(d.path(), SqliteOptions::default()).unwrap();
        let journal = before["event_journal"].len();
        let version = s.schema_version();
        drop(s);
        let after = logical(d.path());
        match at {
            "before" => {
                assert_eq!(version, 1, "killed before the SQLite commit: unmarked");
                assert_eq!(after, before, "and unchanged");
            }
            _ => {
                assert_eq!(version, 2, "killed after the SQLite commit: marked");
                assert_eq!(after["event_journal"].len(), journal + 1, "with its write");
                assert_preserved(&before, &after);
            }
        }
    }
}

/// Maintenance that deletes rows (request pruning, garbage collection) marks a v0.1 root in the
/// same transaction, like a commit; maintenance that deletes nothing leaves it untouched.
#[test]
fn maintenance_deletes_mark_a_v01_root_and_no_op_maintenance_does_not() {
    use openaevc::protocol::Timestamp;
    // Request pruning.
    let d = tempfile::tempdir().unwrap();
    copy_root(&v01_fixture("populated"), d.path());
    let before = logical(d.path());
    assert!(
        !before["request_nonce_window"].is_empty(),
        "the fixture has request records"
    );
    {
        let s = SqliteStore::open(d.path(), SqliteOptions::default()).unwrap();
        assert_eq!(s.prune_requests(Timestamp::from_unix_nanos(0)).unwrap(), 0);
        let gc = s.collect_garbage(std::time::Duration::ZERO).unwrap();
        assert_eq!(gc.removed, 0, "the fixture has no garbage");
        assert_eq!(s.schema_version(), 1, "no-op maintenance does not mark");
    }
    assert_eq!(logical(d.path()), before);
    {
        let s = SqliteStore::open(d.path(), SqliteOptions::default()).unwrap();
        let far = Timestamp::from_unix_nanos(i128::from(i64::MAX));
        assert!(s.prune_requests(far).unwrap() > 0);
        assert_eq!(s.schema_version(), 2, "pruning marks");
    }
    let s = SqliteStore::open(d.path(), SqliteOptions::default()).unwrap();
    assert_eq!(s.schema_version(), 2, "durably");
    drop(s);

    // Garbage collection: an unreferenced object row, as an interrupted v0.1 upload leaves.
    let d = tempfile::tempdir().unwrap();
    copy_root(&v01_fixture("populated"), d.path());
    rusqlite::Connection::open(d.path().join("runtime.sqlite3"))
        .unwrap()
        .execute(
            "INSERT INTO objects(digest, kind, size, inline_bytes) VALUES (?1, 'blob', 1, x'00')",
            [format!("sha256:{}", "ab".repeat(32))],
        )
        .unwrap();
    let before = logical(d.path());
    {
        let s = SqliteStore::open(d.path(), SqliteOptions::default()).unwrap();
        assert_eq!(s.schema_version(), 1);
        assert_eq!(
            s.collect_garbage(std::time::Duration::ZERO)
                .unwrap()
                .removed,
            1
        );
        assert_eq!(s.schema_version(), 2, "garbage collection marks");
    }
    let after = logical(d.path());
    assert_eq!(after["objects"].len() + 1, before["objects"].len());
    assert_eq!(after["event_journal"], before["event_journal"]);
}

const PRUNE_ROOT: &str = "OPENAEVC_TEST_PRUNE_ROOT";
const PRUNE_AT: &str = "OPENAEVC_TEST_PRUNE_AT";

/// Child half of `an_interrupted_prune_marks_only_with_its_deletion`: does nothing unless the
/// parent set the environment; then opens the v0.1.0 root and dies inside request pruning.
#[test]
fn interrupted_prune_child() {
    let (Ok(root), Ok(at)) = (std::env::var(PRUNE_ROOT), std::env::var(PRUNE_AT)) else {
        return;
    };
    let fp = match at.as_str() {
        "before" => openaevc::store::Failpoint::BeforePruneCommit,
        _ => openaevc::store::Failpoint::AfterPruneCommit,
    };
    let s = SqliteStore::open(std::path::Path::new(&root), SqliteOptions::default()).unwrap();
    assert_eq!(s.schema_version(), 1);
    s.set_failpoint_abort(fp);
    let far = openaevc::protocol::Timestamp::from_unix_nanos(i128::from(i64::MAX));
    let _ = s.prune_requests(far);
    unreachable!("the failpoint aborts the process");
}

fn prune_in_child(root: &std::path::Path, at: &str) {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "interrupted_prune_child", "--nocapture"])
        .env(PRUNE_ROOT, root)
        .env(PRUNE_AT, at)
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "the child must die inside pruning ({at}): {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Step 7h, T-19: a process killed inside request pruning (SIGABRT, no rollback code runs) on
/// the real `populated` v0.1.0 root. Killed before pruning's SQLite commit, the root reopens at
/// version 1 with identical logical state, even after repeated interrupted attempts, and a
/// later clean prune then deletes every expired record and marks the root. Killed after it, the
/// root is at version 2, the request records are gone, and no other row changed. Integrity
/// verification passes after every restart. The mark is never separated from its deletion.
#[test]
fn an_interrupted_prune_marks_only_with_its_deletion() {
    let reopen = |root: &std::path::Path| {
        let s = SqliteStore::open(root, SqliteOptions::default()).unwrap();
        assert!(
            s.verify_integrity().unwrap().ok(),
            "integrity after restart"
        );
        let v = s.schema_version();
        drop(s);
        v
    };
    for at in ["before", "after"] {
        let d = tempfile::tempdir().unwrap();
        copy_root(&v01_fixture("populated"), d.path());
        let before = logical(d.path());
        let records = before["request_nonce_window"].len();
        assert!(records > 0, "the fixture has request records");
        prune_in_child(d.path(), at);
        let version = reopen(d.path());
        let after = logical(d.path());
        match at {
            "before" => {
                assert_eq!(version, 1, "killed before the commit: unmarked");
                assert_eq!(after, before, "and unchanged");
            }
            _ => {
                assert_eq!(version, 2, "killed after the commit: marked");
                assert!(
                    after["request_nonce_window"].is_empty(),
                    "with its deletion"
                );
                for (table, rows) in &before {
                    if table != "request_nonce_window" && table != "meta" {
                        assert_eq!(&after[table], rows, "{table} unchanged by pruning");
                    }
                }
            }
        }
    }
    // Repeated interrupted attempts, then a clean prune.
    let d = tempfile::tempdir().unwrap();
    copy_root(&v01_fixture("populated"), d.path());
    let before = logical(d.path());
    for _ in 0..3 {
        prune_in_child(d.path(), "before");
        assert_eq!(reopen(d.path()), 1);
        assert_eq!(
            logical(d.path()),
            before,
            "each interrupted attempt left no trace"
        );
    }
    let s = SqliteStore::open(d.path(), SqliteOptions::default()).unwrap();
    let far = openaevc::protocol::Timestamp::from_unix_nanos(i128::from(i64::MAX));
    assert_eq!(
        s.prune_requests(far).unwrap(),
        before["request_nonce_window"].len()
    );
    drop(s);
    assert_eq!(reopen(d.path()), 2);
}
