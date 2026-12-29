//! Scenario T (plan §16.5): compatibility and migration, on data roots written by the frozen
//! v0.1.0 build (`fixtures/data-roots/v0.1.0/`: `empty`, `populated`, `wal`, `large`, `d1-stuck`).
//!
//! Not protocol-observable (the migration is an offline operator step on a data root), so it is
//! not a conformance case. Covered here:
//! - preconditions → confirmed backup → paged genesis → full verification → operate, for the
//!   `large` root (400 packs, many pages) and the `d1-stuck` root, opened by this build's
//!   rusqlite (C31);
//! - every v0.1 event, object and PromotedPack is unchanged: the v0.1 journal is a prefix of the
//!   migrated one, and every promoted object's canonical bytes and digest verify;
//! - the D1 "stuck" pack (v0.1.0 refused to promote it) becomes promotable after
//!   re-qualification;
//! - an interrupted migration of a real root resumes only within the same snapshot, and a
//!   changed source row makes the resume refuse (restore the backup);
//! - a corrupted v0.1 root is refused before genesis and left untouched.
//!
//! The frozen v0.1.0 binary's refusal of the upgraded root is in
//! `bins/openaevcd/tests/compat_v01_clients.rs` (it needs the frozen build).
//! `genesis_migration.rs` and `compat_v01_roots.rs` cover `populated`, `wal` and `empty`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use openaevc::core::{FixedClock, SequentialIds};
use openaevc::protocol::*;
use openaevc::store::genesis::{self, Options};
use openaevc::store::{Failpoint, SqliteOptions, SqliteStore, Store};
use openaevc_testkit::*;
use serde_json::{json, Value};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/data-roots/v0.1.0")
        .join(name)
}

fn manifest(name: &str) -> Value {
    serde_json::from_slice(&std::fs::read(fixture(name).join("fixture.json")).unwrap()).unwrap()
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let p = e.path();
        if p.is_dir() {
            copy_dir(&p, &to.join(e.file_name()));
        } else if e.file_name() != "fixture.json" {
            std::fs::copy(&p, to.join(e.file_name())).unwrap();
        }
    }
}

/// A private copy of fixture `name` and a backup copy.
fn root(name: &str) -> (tempfile::TempDir, tempfile::TempDir) {
    let (dir, backup) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    copy_dir(&fixture(name), dir.path());
    copy_dir(&fixture(name), backup.path());
    (dir, backup)
}

fn offline(root: &Path) -> SqliteStore {
    SqliteStore::open(root, SqliteOptions::default()).expect("open the v0.1 root")
}

fn opts(store: &dyn Store, backup: &Path, cap: usize) -> Options {
    Options {
        backup_confirmed: backup.to_owned(),
        recorded_heads: genesis::pending(store).unwrap().into_iter().collect(),
        take_over: None,
        page_cap: cap,
        // Every fixture is a v0.1.0 root: schema 1.
        source_schema_version: 1,
        host: "scenario-t".into(),
    }
}

fn migrate(store: &dyn Store, o: &Options) -> Result<genesis::Report, ProtocolError> {
    genesis::migrate(
        store,
        &SequentialIds::new(11),
        &FixedClock::new(EPOCH_2025),
        o,
    )
}

fn runtime(root: &Path, ext: Option<&Extensions>) -> Result<Harness, ProtocolError> {
    let dirs: Vec<PathBuf> = ext
        .map(|e| e.dir.path().to_path_buf())
        .into_iter()
        .collect();
    Harness::try_build(
        Arc::new(offline(root)),
        FixedClock::new(EPOCH_2025),
        move |c| {
            c.extension_dirs = dirs;
        },
    )
}

fn owner(m: &Value, seed: u8) -> Identity {
    Identity::from_seed([seed; 32]).with_id(m["owner"].as_str().unwrap().parse().unwrap())
}

/// The v0.1 journal and the canonical bytes of the given objects, read offline.
fn v01_state(s: &dyn Store, ns: NamespaceId, objects: &[Digest]) -> (Vec<Event>, Vec<Vec<u8>>) {
    let events = s.read_events(&ns, 0, 1_000_000).unwrap();
    let bytes = objects
        .iter()
        .map(|d| {
            s.get_object(d)
                .unwrap()
                .expect("v0.1 object present")
                .bytes()
                .to_vec()
        })
        .collect();
    (events, bytes)
}

/// Migrates `dir` in pages of `cap`, then checks the v0.1 history is unchanged and verified.
fn migrate_and_check(dir: &Path, backup: &Path, ns: NamespaceId, objects: &[Digest], cap: usize) {
    let s = offline(dir);
    assert_eq!(s.schema_version(), 1, "a v0.1.0 root, opened as it is");
    assert!(!openaevc::store::has_genesis(&s, &ns).unwrap());
    let (events, bytes) = v01_state(&s, ns, objects);
    let r = migrate(&s, &opts(&s, backup, cap)).expect("migration");
    let n = &r.namespaces[0];
    assert!(n.pages > 1, "several pages: {n:?}");
    assert!(openaevc::store::has_genesis(&s, &ns).unwrap());
    assert!(openaevc::store::verify_state(&s, &ns).unwrap().is_empty());
    let (after, after_bytes) = v01_state(&s, ns, objects);
    assert_eq!(
        &after[..events.len()],
        &events[..],
        "the v0.1 journal is a prefix, unchanged"
    );
    assert!(after[events.len()..]
        .iter()
        .all(|e| e.kind.starts_with("state.genesis.")));
    assert_eq!(after_bytes, bytes, "v0.1 objects unchanged");
    assert!(genesis::owner(&s).unwrap().is_none() && genesis::pending(&s).unwrap().is_empty());
    assert_eq!(
        s.schema_version(),
        openaevc::store::SCHEMA_VERSION,
        "the first v0.2 commit marks the root, so v0.1.0 refuses it"
    );
}

#[test]
fn large_v01_root_migrates_in_pages_verifies_and_operates() {
    let m = manifest("large");
    let ns: NamespaceId = m["namespace"].as_str().unwrap().parse().unwrap();
    let promoted: Vec<(PackId, Digest)> = m["promoted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p["pack"].as_str().unwrap().parse().unwrap(),
                p["digest"].as_str().unwrap().parse().unwrap(),
            )
        })
        .collect();
    assert_eq!(promoted.len(), 200);
    let digests: Vec<Digest> = promoted.iter().map(|(_, d)| *d).collect();
    let (dir, backup) = root("large");
    migrate_and_check(dir.path(), backup.path(), ns, &digests, 64);

    let h = runtime(dir.path(), None).expect("startup verifies the migrated root");
    assert!(h.rt.unverified_namespaces().unwrap().is_empty());
    let o = owner(&m, 0x33);
    let c = h.client(&o, ns);
    for (pack, digest) in &promoted {
        assert_eq!(h.pack(&o, ns, *pack).state, PackState::Promoted);
        let obj = c.query(Query::GetObject { digest: *digest }).unwrap();
        assert_eq!(
            obj["digest"],
            json!(digest),
            "PromotedPack {pack} verifies unchanged"
        );
    }
    // Operate: a new pack through promotion, and a Baseline over a v0.1 PromotedPack.
    let p = h.create_pack(&o, ns);
    h.seal(&o, ns, p);
    h.qualify(&o, ns, p);
    let fresh = h
        .promote(&o, ns, p)
        .expect("a new pack promotes on the migrated root");
    h.create_baseline(&o, ns, vec![digests[0], fresh], vec![])
        .expect("a Baseline over v0.1 and v0.2 PromotedPacks");
}

#[test]
fn the_d1_stuck_pack_becomes_promotable_after_requalification() {
    let m = manifest("d1-stuck");
    assert!(
        m["v010_promote_error"]["code"].is_string(),
        "v0.1.0 refused to promote: {m}"
    );
    let ns: NamespaceId = m["namespace"].as_str().unwrap().parse().unwrap();
    let pack: PackId = m["pack"].as_str().unwrap().parse().unwrap();
    let candidate: Digest = m["candidate"].as_str().unwrap().parse().unwrap();
    let (dir, backup) = root("d1-stuck");
    migrate_and_check(dir.path(), backup.path(), ns, &[candidate], 2);

    let ext = Extensions::install();
    let h = runtime(dir.path(), Some(&ext)).expect("startup verifies the migrated root");
    let o = owner(&m, 0x44);
    let p = h.pack(&o, ns, pack);
    assert_eq!(p.generation, m["pack_generation"].as_u64().unwrap());
    assert!(
        p.candidate_effects
            .iter()
            .any(|e| e.provenance.generation == m["effect_generation"].as_u64().unwrap()),
        "the carried effect keeps its v0.1 generation"
    );
    let q = h.qualify(&o, ns, pack);
    assert_eq!(q.result.state.as_deref(), Some("QUALIFIED"), "{q:?}");
    let promoted = h
        .promote(&o, ns, pack)
        .expect("D1 fixed: the stuck pack promotes after re-qualification");
    let pp = h
        .client(&o, ns)
        .query(Query::GetObject { digest: promoted })
        .unwrap();
    assert_eq!(pp["envelope"]["body"]["candidate"], json!(candidate));
}

#[test]
fn an_interrupted_migration_of_a_real_v01_root_resumes_only_within_its_snapshot() {
    let m = manifest("large");
    let ns: NamespaceId = m["namespace"].as_str().unwrap().parse().unwrap();
    for k in [1u32, 3, 6] {
        let (dir, backup) = root("large");
        {
            let s = offline(dir.path());
            let o = opts(&s, backup.path(), 64);
            s.set_failpoint_after(Some(Failpoint::BeforeSqliteCommit), k);
            migrate(&s, &o).expect_err("injected crash");
        }
        let Err(e) = runtime(dir.path(), None) else {
            panic!("crash after {k}: the runtime served a root mid-migration");
        };
        assert_eq!(e.code, ErrorCode::RecoveryRequired, "crash after {k}: {e}");
        let s = offline(dir.path());
        let mut o = opts(&s, backup.path(), 64);
        o.take_over = Some(genesis::owner(&s).unwrap().unwrap().migration_id);
        let r = migrate(&s, &o).unwrap_or_else(|e| panic!("resume after commit {k}: {e}"));
        assert!(r.namespaces[0].resumed_after_pages <= u64::from(k));
        assert!(openaevc::store::verify_state(&s, &ns).unwrap().is_empty());
        drop(s);
        drop(runtime(dir.path(), None).expect("serves after the resumed migration"));
    }
    // A source row changed while the migration was interrupted: the resume refuses, and the
    // backup is the way back.
    let (dir, backup) = root("large");
    {
        let s = offline(dir.path());
        let o = opts(&s, backup.path(), 64);
        s.set_failpoint_after(Some(Failpoint::BeforeSqliteCommit), 3);
        migrate(&s, &o).expect_err("injected crash");
    }
    let s = offline(dir.path());
    let pack: PackId = m["promoted"][0]["pack"].as_str().unwrap().parse().unwrap();
    let key = format!("{ns}/{pack}");
    let mut body = s.get_aggregate("pack", &key).unwrap().unwrap().body;
    body["aevc.changed"] = json!(true);
    s.tamper_aggregate_for_tests("pack", &key, Some(body))
        .unwrap();
    let mut o = opts(&s, backup.path(), 64);
    o.take_over = Some(genesis::owner(&s).unwrap().unwrap().migration_id);
    let e = migrate(&s, &o).unwrap_err();
    assert!(
        matches!(
            e.code,
            ErrorCode::StorageIntegrityError | ErrorCode::RecoveryRequired
        ),
        "{e}"
    );
    assert!(
        e.message.contains("restore") || e.message.contains("backup"),
        "{e}"
    );
}

#[test]
fn a_corrupted_v01_root_is_refused_before_genesis() {
    let m = manifest("large");
    let ns: NamespaceId = m["namespace"].as_str().unwrap().parse().unwrap();
    let (dir, backup) = root("large");
    let s = offline(dir.path());
    let head = s.journal_head(&ns).unwrap().unwrap();
    let mid = s.read_events(&ns, head.0 / 2, 1).unwrap().remove(0);
    let mut forged = mid.body.clone();
    forged["aevc.forged"] = json!(true);
    s.tamper_event_body_for_tests(&ns, mid.sequence, forged)
        .unwrap();
    let e = migrate(&s, &opts(&s, backup.path(), 64)).unwrap_err();
    assert_eq!(e.code, ErrorCode::StorageIntegrityError, "{e}");
    assert!(!openaevc::store::has_genesis(&s, &ns).unwrap());
    assert!(genesis::owner(&s).unwrap().is_none());
    assert_eq!(
        s.journal_head(&ns).unwrap().unwrap(),
        head,
        "nothing written"
    );
    assert_eq!(
        s.schema_version(),
        1,
        "a refused migration does not mark the root"
    );
}
