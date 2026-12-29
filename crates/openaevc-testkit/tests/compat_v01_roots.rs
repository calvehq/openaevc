//! `compat.v01_sqlite_root` (C31, plan §1.4.8): data roots written by OpenAEVC v0.1.0 with
//! rusqlite 0.37 — empty, populated, and populated with uncheckpointed WAL frames — open under
//! this runtime (rusqlite 0.41.1), verify, serve their history and accept new commands.
//! Fixtures: `fixtures/data-roots/v0.1.0/` (generated at the v0.1.0 tag; see README there).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use openaevc::core::FixedClock;
use openaevc::protocol::*;
use openaevc::store::{SqliteOptions, SqliteStore, Store};
use openaevc_testkit::*;
use serde_json::Value;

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

fn seed(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn open(root: &Path) -> Harness {
    let store = SqliteStore::open(root, SqliteOptions::default()).expect("a v0.1.0 root opens");
    assert!(store.verify_integrity().unwrap().ok());
    Harness::try_build(Arc::new(store), FixedClock::new(EPOCH_2025), |_| {})
        .expect("startup verification accepts the v0.1.0 root")
}

#[test]
fn empty_v01_root_opens() {
    let dir = tempfile::tempdir().unwrap();
    copy_dir(&fixture("empty"), dir.path());
    let h = open(dir.path());
    let who = Identity::generate();
    let ns = h.create_namespace(&who);
    h.create_pack(&who, ns);
}

fn populated(state: &str) {
    let src = fixture(state);
    if state == "wal" {
        let wal = std::fs::metadata(src.join("runtime.sqlite3-wal")).expect("WAL file");
        assert!(wal.len() > 0, "the fixture holds uncheckpointed WAL frames");
    }
    let dir = tempfile::tempdir().unwrap();
    copy_dir(&src, dir.path());
    let m: Value =
        serde_json::from_slice(&std::fs::read(src.join("fixture.json")).unwrap()).unwrap();
    let id = |k: &str| m[k].as_str().unwrap().to_owned();
    let ns: NamespaceId = id("namespace").parse().unwrap();
    let owner = Identity::from_seed(seed(&id("owner_seed"))).with_id(id("owner").parse().unwrap());
    let member =
        Identity::from_seed(seed(&id("member_seed"))).with_id(id("member").parse().unwrap());
    let open_pack: PackId = id("open_pack").parse().unwrap();
    let promoted_pack: PackId = id("promoted_pack").parse().unwrap();
    let promoted: Digest = id("promoted").parse().unwrap();
    {
        let h = open(dir.path());
        // History is served as written.
        assert_eq!(h.pack(&owner, ns, open_pack).state, PackState::Open);
        assert_eq!(h.pack(&owner, ns, promoted_pack).state, PackState::Promoted);
        h.client(&owner, ns)
            .query(Query::GetObject { digest: promoted })
            .expect("promoted pack object");
        // Authority as written: the kept grant works, the revoked one stays revoked.
        h.create_pack(&member, ns);
        let g = h.pack(&member, ns, open_pack).generation;
        let e = h
            .client(&member, ns)
            .cmd(Command::SealChangePack {
                pack: open_pack,
                expected_generation: g,
            })
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::CapabilityRevoked);
        // The legacy Namespace has no genesis: unverified (reported, not failed) until migrated.
        let first = h
            .client(&owner, ns)
            .query(Query::ListEvents {
                after: 0,
                limit: Some(1),
                kinds: vec![],
            })
            .unwrap();
        assert!(first[0]["body"].get("aevc.genesis").is_none());
        assert_eq!(
            h.rt.unverified_namespaces().unwrap(),
            vec![ns],
            "reported, never verified"
        );
        // New Namespaces on the same root are state-verified from their genesis.
        let fresh = Identity::generate();
        let ns2 = h.create_namespace(&fresh);
        h.create_pack(&fresh, ns2);
        assert_eq!(h.rt.unverified_namespaces().unwrap(), vec![ns]);
    }
    // And the root reopens after v0.2 writes.
    let h = open(dir.path());
    assert_eq!(h.pack(&owner, ns, promoted_pack).state, PackState::Promoted);
}

#[test]
fn populated_v01_root_opens_and_serves_history() {
    populated("populated");
}

#[test]
fn v01_root_with_uncheckpointed_wal_opens_and_serves_history() {
    populated("wal");
}

/// The 0.1.2 stored-result fact limit against genuine v0.1.0 data (`oversized-result/`, written
/// by the v0.1.0 runtime and store; the producing extension is a v0.1.0 test fixture with one
/// added mode, see the README there). v0.1.0 stored and qualified a verification result with
/// 1,025 facts (the per-result limit is 1,024). This runtime opens the root and serves its history,
/// refuses to qualify or promote over that result (`FACT_LIMIT_EXCEEDED`), and rewrites nothing:
/// the pack, its stored result and the accepted history keep their canonical identities.
/// (Fault-injected stored results are covered separately in `promotion.rs`.)
#[test]
fn v01_oversized_stored_result_is_refused_and_history_kept() {
    let src = fixture("oversized-result");
    let dir = tempfile::tempdir().unwrap();
    copy_dir(&src, dir.path());
    let m: Value =
        serde_json::from_slice(&std::fs::read(src.join("fixture.json")).unwrap()).unwrap();
    let id = |k: &str| m[k].as_str().unwrap().to_owned();
    let ns: NamespaceId = id("namespace").parse().unwrap();
    let owner = Identity::from_seed(seed(&id("owner_seed"))).with_id(id("owner").parse().unwrap());
    let pack: PackId = id("pack").parse().unwrap();
    let earlier_pack: PackId = id("earlier_pack").parse().unwrap();
    let earlier: Digest = id("earlier_promoted").parse().unwrap();
    let verification: Digest = id("verification").parse().unwrap();
    let object = |h: &Harness, d: Digest| -> Vec<u8> {
        let v = h
            .client(&owner, ns)
            .query(Query::GetObject { digest: d })
            .expect("stored object");
        let bytes = b64::decode(v["canonical"].as_str().unwrap()).unwrap();
        // The canonical bytes still hash to the identity v0.1.0 gave them.
        openaevc::core::ImmutableObject::from_bytes(&bytes, Some(d)).expect("canonical identity");
        bytes
    };
    let (earlier_bytes, verification_bytes);
    {
        let h = open(dir.path());
        let before = h.pack(&owner, ns, pack);
        assert_eq!(before.state, PackState::Qualified, "v0.1.0 qualified it");
        assert_eq!(h.pack(&owner, ns, earlier_pack).state, PackState::Promoted);
        earlier_bytes = object(&h, earlier);
        verification_bytes = object(&h, verification);
        for cmd in [
            Command::RefreshQualification {
                pack,
                generation: before.generation,
            },
            Command::PromoteChangePack {
                pack,
                generation: before.generation,
            },
        ] {
            let e = h.client(&owner, ns).cmd(cmd.clone()).unwrap_err();
            assert_eq!(e.code, ErrorCode::EvidenceInvalid, "{cmd:?}: {e:?}");
            assert!(
                e.message
                    .contains(&format!("FACT_LIMIT_EXCEEDED: {verification}")),
                "{}",
                e.message
            );
            assert_eq!(h.pack(&owner, ns, pack), before, "{cmd:?}");
        }
        assert_eq!(object(&h, earlier), earlier_bytes);
        assert_eq!(object(&h, verification), verification_bytes);
    }
    // The refusals left a root that verifies, reopens and serves the same history.
    let h = open(dir.path());
    assert_eq!(h.pack(&owner, ns, pack).state, PackState::Qualified);
    assert_eq!(h.pack(&owner, ns, earlier_pack).state, PackState::Promoted);
    assert_eq!(object(&h, earlier), earlier_bytes);
    assert_eq!(object(&h, verification), verification_bytes);
}
