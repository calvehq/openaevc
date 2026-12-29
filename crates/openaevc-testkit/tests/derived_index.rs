//! ADR 0030: the derived ChangePack status index. Identical answers to the authoritative
//! scan, snapshot pagination (MA-21), deterministic rebuild and duplicate-safe maintenance
//! (MA-24), deletion and corruption recovery (MA-15, MA-22, Scenario Q), authority never
//! derived from it (INV-024), and page cost independent of the Namespace size.

use openaevc::protocol::*;
use openaevc::store::{AggregateDelete, AggregatePut, Store, WriteBatch};
use openaevc_testkit::*;
use serde_json::{json, Value};

fn list(
    c: &Client<'_>,
    state: Option<PackState>,
    after: Option<String>,
    limit: u32,
    auth: bool,
) -> Result<Value, ProtocolError> {
    c.query(Query::ListChangePacks {
        state,
        after,
        limit: Some(limit),
        authoritative: Some(auth),
    })
}

/// Every pack of one listing, following cursors.
fn all(c: &Client<'_>, state: Option<PackState>, auth: bool) -> (Vec<String>, String) {
    let mut out = vec![];
    let mut after = None;
    let mut index;
    loop {
        let page = list(c, state, after, 3, auth).unwrap();
        index = page["index"].as_str().unwrap().to_owned();
        assert_eq!(page["index_stale"], false, "{page}");
        out.extend(
            page["packs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p["pack"].as_str().unwrap().to_owned()),
        );
        match page["next"].as_str() {
            Some(n) => after = Some(n.to_owned()),
            None => break,
        }
    }
    (out, index)
}

const STATES: [PackState; 4] = [
    PackState::Open,
    PackState::Sealed,
    PackState::Abandoned,
    PackState::Promoted,
];

/// A Namespace with packs in several states.
fn populate(h: &Harness, root: &Identity, ns: NamespaceId) -> Vec<PackId> {
    let c = h.client(root, ns);
    let mut packs = vec![];
    for i in 0..14 {
        let p = h.create_pack(root, ns);
        match i % 4 {
            1 => {
                h.seal(root, ns, p);
            }
            2 => {
                c.cmd(Command::AbandonChangePack {
                    pack: p,
                    expected_generation: 1,
                })
                .unwrap();
            }
            3 => {
                h.seal(root, ns, p);
                c.cmd(Command::ReopenChangePack {
                    pack: p,
                    expected_generation: 1,
                    baseline_context: None,
                })
                .unwrap();
            }
            _ => {}
        }
        packs.push(p);
    }
    h.promote_new(root, ns, vec![]);
    packs
}

#[test]
fn indexed_listings_equal_the_authoritative_scan() {
    let h = Harness::new();
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    populate(&h, &root, ns);
    let c = h.client(&root, ns);
    for s in STATES {
        let (indexed, kind) = all(&c, Some(s), false);
        let (oracle, okind) = all(&c, Some(s), true);
        assert_eq!(kind, "derived");
        assert_eq!(okind, "authoritative");
        assert_eq!(indexed, oracle, "{s:?}");
    }
    assert!(!all(&c, Some(PackState::Promoted), false).0.is_empty());
    // Unfiltered listings are always authoritative.
    let (every, kind) = all(&c, None, false);
    assert_eq!((every.len(), kind.as_str()), (15, "authoritative"));
}

#[test]
fn a_cursor_is_refused_once_the_listing_changed() {
    let h = Harness::new();
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    for _ in 0..4 {
        let p = h.create_pack(&root, ns);
        h.seal(&root, ns, p);
    }
    let c = h.client(&root, ns);
    for auth in [false, true] {
        let first = list(&c, Some(PackState::Sealed), None, 2, auth).unwrap();
        let cursor = first["next"].as_str().unwrap().to_owned();
        // The listing changes between pages: the snapshot no longer holds.
        let p = h.create_pack(&root, ns);
        h.seal(&root, ns, p);
        let e = list(&c, Some(PackState::Sealed), Some(cursor), 2, auth).unwrap_err();
        assert_eq!(e.code, ErrorCode::Conflict, "authoritative={auth}: {e}");
    }
    // Without changes, pages chain with no duplicates or gaps.
    let (paged, _) = all(&c, Some(PackState::Sealed), false);
    let mut sorted = paged.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(paged, sorted);
    assert_eq!(paged.len(), 6);
}

#[test]
fn drop_corrupt_and_rebuild_never_change_answers_or_authority() {
    let dir = tempfile::tempdir().unwrap();
    let root = Identity::generate();
    let (h, store) = Harness::sqlite_with_store(dir.path(), None);
    let ns = h.create_namespace(&root);
    let packs = populate(&h, &root, ns);
    let c = h.client(&root, ns);
    let oracle: Vec<_> = STATES.iter().map(|s| all(&c, Some(*s), true).0).collect();
    let probs = openaevc::runtime::index_verify(&*store, &ns).unwrap();
    assert!(probs.is_empty(), "{probs:?}");

    // Drop: listings fall back to the authoritative scan; maintenance does not resurrect rows.
    openaevc::runtime::index_drop(&*store, &ns).unwrap();
    let p = h.create_pack(&root, ns);
    h.seal(&root, ns, p);
    assert_eq!(all(&c, Some(PackState::Sealed), false).1, "authoritative");
    let rows = |s: &dyn Store| openaevc::runtime::index_status(s, &ns).unwrap()["rows"].clone();
    assert_eq!(rows(&*store), json!(0));

    // Rebuild twice: identical rows and descriptor contents apart from the counter (MA-24).
    openaevc::runtime::index_rebuild(&*store, &ns).unwrap();
    let first: Vec<_> = store
        .list_aggregates("derived.pack_status", &format!("{ns}/"))
        .unwrap();
    openaevc::runtime::index_rebuild(&*store, &ns).unwrap();
    let second: Vec<_> = store
        .list_aggregates("derived.pack_status", &format!("{ns}/"))
        .unwrap();
    let bodies = |v: &[(String, openaevc::store::AggregateRecord)]| {
        v.iter()
            .map(|(k, r)| (k.clone(), r.body.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(bodies(&first), bodies(&second));
    assert!(openaevc::runtime::index_verify(&*store, &ns)
        .unwrap()
        .is_empty());
    for (s, want) in STATES.iter().zip(&oracle) {
        let (got, kind) = all(&c, Some(*s), false);
        assert_eq!(kind, "derived");
        if *s != PackState::Sealed {
            assert_eq!(&got, want, "{s:?}");
        }
    }

    // Corrupt: a forged row claims an OPEN pack is SEALED.
    let open = packs[0];
    let forged = format!("{ns}/SEALED/{open}");
    store
        .commit(WriteBatch {
            aggregates: vec![AggregatePut {
                kind: "derived.pack_status".into(),
                key: forged.clone(),
                expected_version: 0,
                body: json!({"generation": 1}),
            }],
            ..Default::default()
        })
        .unwrap();
    let page = list(&c, Some(PackState::Sealed), None, 100, false).unwrap();
    assert_eq!(
        page["index_stale"], true,
        "the cross-check detects the forged row"
    );
    let listed: Vec<&str> = page["packs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["pack"].as_str().unwrap())
        .collect();
    assert!(
        !listed.contains(&open.to_string().as_str()),
        "a corrupted row never changes an answer"
    );
    assert!(openaevc::runtime::index_verify(&*store, &ns)
        .unwrap()
        .iter()
        .any(|p| p.contains("extra")));
    // Authority is untouched (INV-024): the OPEN pack still seals and promotes normally.
    h.seal(&root, ns, open);
    let q = h.qualify(&root, ns, open);
    assert_eq!(q.result.state.as_deref(), Some("QUALIFIED"));
    h.promote(&root, ns, open)
        .expect("promotion ignores the index");
    // Rebuild repairs the index.
    openaevc::runtime::index_rebuild(&*store, &ns).unwrap();
    assert!(openaevc::runtime::index_verify(&*store, &ns)
        .unwrap()
        .is_empty());
    drop(h);
    drop(store);
    // Derived rows are outside the state commitment: startup verification passes.
    let h = Harness::sqlite(dir.path());
    assert_eq!(
        all(&h.client(&root, ns), Some(PackState::Promoted), false).1,
        "derived"
    );
}

/// A missing row never silently shortens a listing: the descriptor's per-state count exposes it,
/// a fresh listing is answered by the authoritative scan, and a derived cursor is refused.
#[test]
fn a_missing_row_is_detected_not_silently_omitted() {
    let dir = tempfile::tempdir().unwrap();
    let root = Identity::generate();
    let (h, store) = Harness::sqlite_with_store(dir.path(), None);
    let ns = h.create_namespace(&root);
    populate(&h, &root, ns);
    let c = h.client(&root, ns);
    let (oracle, _) = all(&c, Some(PackState::Open), true);
    assert!(oracle.len() > 3, "several pages");
    // A derived cursor issued before the damage.
    let first = list(&c, Some(PackState::Open), None, 2, false).unwrap();
    assert_eq!(first["index"], "derived");
    let cursor = first["next"].as_str().unwrap().to_owned();

    // Remove the row of a pack on a later page, leaving the descriptor and counter unchanged.
    let victim = &oracle[oracle.len() - 1];
    let key = format!("{ns}/OPEN/{victim}");
    let version = store
        .get_aggregate("derived.pack_status", &key)
        .unwrap()
        .unwrap()
        .version;
    store
        .commit(WriteBatch {
            deletes: vec![AggregateDelete {
                kind: "derived.pack_status".into(),
                key,
                expected_version: version,
            }],
            ..Default::default()
        })
        .unwrap();

    let e = list(&c, Some(PackState::Open), Some(cursor), 2, false).unwrap_err();
    assert_eq!(e.code, ErrorCode::Conflict, "{e}");
    let page = list(&c, Some(PackState::Open), None, 100, false).unwrap();
    assert_eq!(page["index"], "authoritative", "{page}");
    assert_eq!(page["index_stale"], true, "{page}");
    let listed: Vec<String> = page["packs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["pack"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(listed, oracle, "the answer is complete");
    // Following the fallback's cursors gives the same complete answer.
    let (paged, kind) = {
        let mut out = vec![];
        let mut after = None;
        loop {
            let page = list(&c, Some(PackState::Open), after, 3, false).unwrap();
            out.extend(
                page["packs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| p["pack"].as_str().unwrap().to_owned()),
            );
            match page["next"].as_str() {
                Some(n) => after = Some(n.to_owned()),
                None => break (out, page["index"].clone()),
            }
        }
    };
    assert_eq!(paged, oracle);
    assert_eq!(kind, "authoritative");
    assert!(openaevc::runtime::index_verify(&*store, &ns)
        .unwrap()
        .iter()
        .any(|p| p.starts_with("missing")));
    // Rebuild repairs it; listings are derived and complete again.
    openaevc::runtime::index_rebuild(&*store, &ns).unwrap();
    assert!(openaevc::runtime::index_verify(&*store, &ns)
        .unwrap()
        .is_empty());
    assert_eq!(
        all(&c, Some(PackState::Open), false),
        (oracle, "derived".to_owned())
    );
}

#[test]
fn an_indexed_page_scans_only_its_page_whatever_the_namespace_size() {
    let h = Harness::new();
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    for _ in 0..2_000 {
        h.create_pack(&root, ns);
    }
    let c = h.client(&root, ns);
    let indexed = list(&c, Some(PackState::Open), None, 10, false).unwrap();
    assert_eq!(indexed["index"], "derived");
    assert_eq!(indexed["scanned"], 10);
    let scan = list(&c, Some(PackState::Open), None, 10, true).unwrap();
    assert_eq!(scan["scanned"], 2_000);
    assert_eq!(indexed["packs"], scan["packs"]);
}

/// A binary of another index algorithm version commits packs without maintaining the index; it
/// marks the index STALE, so a binary of the index's version never serves the rows it missed.
#[test]
fn packs_written_under_another_index_version_mark_it_stale() {
    let dir = tempfile::tempdir().unwrap();
    let root = Identity::generate();
    let (h, store) = Harness::sqlite_with_store(dir.path(), None);
    let ns = h.create_namespace(&root);
    populate(&h, &root, ns);
    let c = h.client(&root, ns);
    let set_version = |v: u64| {
        let key = format!("{ns}/pack_status");
        let row = store.get_aggregate("derived.meta", &key).unwrap().unwrap();
        let mut body = row.body.clone();
        body["algorithm_version"] = json!(v);
        store
            .commit(WriteBatch {
                aggregates: vec![AggregatePut {
                    kind: "derived.meta".into(),
                    key,
                    expected_version: row.version,
                    body,
                }],
                ..Default::default()
            })
            .unwrap();
    };
    set_version(99);
    let added = h.create_pack(&root, ns);
    set_version(2);
    let page = list(&c, Some(PackState::Open), None, 100, false).unwrap();
    // A STALE index is unusable, so the listing is the (complete) authoritative scan.
    assert_eq!(page["index"], "authoritative", "{page}");
    assert!(page["packs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["pack"] == added.to_string()));
}

/// With the counts intact, a row naming a pack of another state is still caught by the check
/// of every row against its pack: an OPEN row swapped for a SEALED pack's row never lists that
/// pack as OPEN.
#[test]
fn a_swapped_row_is_caught_by_its_pack_state() {
    let dir = tempfile::tempdir().unwrap();
    let root = Identity::generate();
    let (h, store) = Harness::sqlite_with_store(dir.path(), None);
    let ns = h.create_namespace(&root);
    populate(&h, &root, ns);
    let c = h.client(&root, ns);
    let (open, _) = all(&c, Some(PackState::Open), true);
    let (sealed, _) = all(&c, Some(PackState::Sealed), true);
    let (gone, swapped) = (&open[0], &sealed[0]);
    let old = format!("{ns}/OPEN/{gone}");
    let version = store
        .get_aggregate("derived.pack_status", &old)
        .unwrap()
        .unwrap()
        .version;
    store
        .commit(WriteBatch {
            aggregates: vec![AggregatePut {
                kind: "derived.pack_status".into(),
                key: format!("{ns}/OPEN/{swapped}"),
                expected_version: 0,
                body: json!({"generation": 1}),
            }],
            deletes: vec![AggregateDelete {
                kind: "derived.pack_status".into(),
                key: old,
                expected_version: version,
            }],
            ..Default::default()
        })
        .unwrap();
    let page = list(&c, Some(PackState::Open), None, 100, false).unwrap();
    let listed: Vec<String> = page["packs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["pack"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(page["index"], "authoritative", "{page}");
    assert_eq!(listed, open, "the answer is the authoritative one");
}
