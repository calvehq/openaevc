//! Query resource budgets (AEVC-QRY-0008, AEVC-QRY-0009): bounded journal pages that never
//! look complete when the scan budget stopped them, cursors ahead of the journal refused, and
//! answers over the response budget refused whole rather than truncated.

use openaevc::protocol::*;
use openaevc_testkit::*;
use serde_json::Value;

fn page(
    h: &Harness,
    who: &Identity,
    ns: NamespaceId,
    after: u64,
    limit: u32,
    kinds: &[&str],
) -> Value {
    h.client(who, ns)
        .query(Query::ListEventPage {
            after,
            limit: Some(limit),
            kinds: kinds.iter().map(|k| k.to_string()).collect(),
        })
        .unwrap()
}

fn all_events(h: &Harness, who: &Identity, ns: NamespaceId) -> Vec<Value> {
    h.events(who, ns)
}

#[test]
fn event_pages_walk_the_journal_exactly_once() {
    let h = Harness::new();
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    for _ in 0..5 {
        h.create_pack(&root, ns);
    }
    let oracle: Vec<u64> = all_events(&h, &root, ns)
        .iter()
        .map(|e| e["sequence"].as_u64().unwrap())
        .collect();
    let (mut seen, mut after) = (vec![], 0);
    loop {
        let p = page(&h, &root, ns, after, 2, &[]);
        let events = p["events"].as_array().unwrap();
        assert!(events.len() <= 2);
        seen.extend(events.iter().map(|e| e["sequence"].as_u64().unwrap()));
        after = p["next"].as_u64().unwrap();
        if p["complete"] == true {
            assert_eq!(p["head"].as_u64(), oracle.last().copied());
            break;
        }
    }
    assert_eq!(seen, oracle, "every event once, in journal order");
    // At the head: complete and empty, the same cursor back.
    let p = page(&h, &root, ns, after, 2, &[]);
    assert_eq!(p["events"].as_array().unwrap().len(), 0);
    assert_eq!(p["complete"], true);
    assert_eq!(p["next"].as_u64(), Some(after));
}

#[test]
fn a_sparse_filter_stopped_by_the_scan_budget_is_not_complete() {
    let h = Harness::with_config(|c| c.max_event_scan = 3);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    for _ in 0..6 {
        h.create_pack(&root, ns);
    }
    let p = h.create_pack(&root, ns);
    h.seal(&root, ns, p);
    let sealed: Vec<u64> = all_events(&h, &root, ns)
        .iter()
        .filter(|e| e["kind"] == "changepack.sealed")
        .map(|e| e["sequence"].as_u64().unwrap())
        .collect();
    assert_eq!(sealed.len(), 1);
    // The first page reads 3 events, finds nothing, and says so: not complete, cursor advanced.
    let first = page(&h, &root, ns, 0, 10, &["changepack.sealed"]);
    assert_eq!(first["events"].as_array().unwrap().len(), 0);
    assert_eq!(first["complete"], false);
    assert_eq!(first["scanned"], 3);
    assert_eq!(first["next"], 3);
    // Following `next` reaches the one sealed event and then completes.
    let (mut found, mut after, mut pages) = (vec![], 0, 0);
    loop {
        let p = page(&h, &root, ns, after, 10, &["changepack.sealed"]);
        pages += 1;
        found.extend(
            p["events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["sequence"].as_u64().unwrap()),
        );
        after = p["next"].as_u64().unwrap();
        if p["complete"] == true {
            break;
        }
        assert!(pages < 100);
    }
    assert_eq!(found, sealed);
    assert!(pages > 1);
}

#[test]
fn a_cursor_ahead_of_the_journal_is_refused() {
    let h = Harness::new();
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let head = all_events(&h, &root, ns).last().unwrap()["sequence"]
        .as_u64()
        .unwrap();
    let e = h
        .client(&root, ns)
        .query(Query::ListEventPage {
            after: head + 1,
            limit: None,
            kinds: vec![],
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument);
    // The v0.1 query keeps its meaning: an empty array.
    let v = h
        .client(&root, ns)
        .query(Query::ListEvents {
            after: head + 1,
            limit: None,
            kinds: vec![],
        })
        .unwrap();
    assert_eq!(v, serde_json::json!([]));
}

#[test]
fn answers_over_the_response_budget_are_refused_whole() {
    let h = Harness::with_config(|c| c.max_query_response_bytes = 4096);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    for _ in 0..20 {
        h.create_pack(&root, ns);
    }
    // The unpaged v0.1 listing no longer fits: refused, never cut short.
    let e = h
        .client(&root, ns)
        .query(Query::ListEvents {
            after: 0,
            limit: None,
            kinds: vec![],
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::ResourceLimit);
    assert!(!e.retryable);
    // A narrower page of the same data fits.
    let p = page(&h, &root, ns, 0, 2, &[]);
    assert_eq!(p["events"].as_array().unwrap().len(), 2);
    // Small answers are unaffected.
    h.client(&root, ns).query(Query::GetNamespace {}).unwrap();
}

#[test]
fn event_pages_need_namespace_read_and_protocol_0_2() {
    let h = Harness::new();
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let stranger = h.register_key_principal(&root, ns);
    let q = Query::ListEventPage {
        after: 0,
        limit: None,
        kinds: vec![],
    };
    assert_eq!(
        h.client(&stranger, ns).query(q.clone()).unwrap_err().code,
        ErrorCode::Forbidden
    );
    let c = h.client(&root, ns);
    let mut env = c.query_envelope(q);
    env.protocol_version = PROTOCOL_0_1;
    let env = c.resign(env);
    assert_eq!(
        h.rt.query(env).unwrap_err().code,
        ErrorCode::ProtocolVersionUnsupported
    );
}

#[test]
fn a_requested_page_is_clamped_to_max_page() {
    let h = Harness::with_config(|c| c.max_page = 3);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    for _ in 0..5 {
        h.create_pack(&root, ns);
    }
    let v = h
        .client(&root, ns)
        .query(Query::ListChangePacks {
            state: None,
            after: None,
            limit: Some(1000),
            authoritative: Some(true),
        })
        .unwrap();
    let packs = v["packs"].as_array().expect("paged answer");
    assert_eq!(packs.len(), 3, "a larger limit is clamped: {v}");
    assert!(v["next"].is_string(), "more remain behind the cursor: {v}");
}
