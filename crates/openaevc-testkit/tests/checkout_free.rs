//! Plan §10 gate: metadata, evidence and acceptance queries answer from protocol records alone,
//! with no checked-out project, and match an authoritative oracle (the journal); result sizes
//! stay bounded (AEVC-QRY-0001..0006).

use std::collections::BTreeSet;

use openaevc::protocol::*;
use openaevc_testkit::*;
use serde_json::{json, Value};

/// Every result digest of `pack` of one type, following `ListPackResults` cursors one at a time.
fn listed(c: &Client<'_>, pack: PackId, t: &str) -> Vec<String> {
    let result: ResultType = serde_json::from_value(json!(t)).unwrap();
    let mut out = vec![];
    let mut after = None;
    loop {
        let page = c
            .query(Query::ListPackResults {
                pack,
                result: Some(result),
                generation: None,
                after,
                limit: Some(1),
            })
            .unwrap();
        let items = page["results"].as_array().unwrap();
        assert!(items.len() <= 1, "limit bounds the page");
        for r in items {
            assert_eq!(r["type"], t);
            out.push(r["digest"].as_str().unwrap().to_owned());
        }
        match page["next"].as_u64() {
            Some(n) => after = Some(n),
            None => return out,
        }
    }
}

/// The oracle: result digests recorded for `pack`, from the journal's event bodies.
fn journal(h: &Harness, root: &Identity, ns: NamespaceId, pack: PackId, kind: &str) -> Vec<String> {
    h.events(root, ns)
        .iter()
        .filter(|e| e["kind"] == kind && e["body"]["pack"] == pack.to_string())
        .filter_map(|e| {
            e["body"]["digest"]
                .as_str()
                .or_else(|| e["body"]["evidence"].as_str())
                .map(str::to_owned)
        })
        .collect()
}

#[test]
fn inspection_queries_match_the_journal_without_a_checkout() {
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, &ext);
    let c = h.client(&root, ns);

    // Pack 1: evidence, then promoted. Pack 2: sealed and unqualified.
    let (p1, d1) = h.promote_new(&root, ns, vec![kv_set("a", "1")]);
    let (_, d3) = h.promote_new(&root, ns, vec![]);
    let p2 = h.create_pack(&root, ns);
    let cand2 = h.seal(&root, ns, p2);
    for i in 0..3 {
        c.cmd(Command::RegisterEvidence {
            pack: p2,
            generation: 1,
            candidate: cand2,
            kind: "org.example.report".into(),
            payload: Blob {
                media_type: "text/plain".into(),
                data: format!("report {i}").into_bytes(),
            },
            schema: None,
            sources: vec![],
            extension: None,
            payload_ref: None,
        })
        .unwrap();
    }

    // ListPackResults equals the journal, per type, one result per page.
    let ev = listed(&c, p2, "evidence");
    let oracle = journal(&h, &root, ns, p2, "evidence.registered");
    assert_eq!(ev.len(), 3);
    assert_eq!(
        ev.iter().collect::<BTreeSet<_>>(),
        oracle.iter().collect::<BTreeSet<_>>()
    );
    let decisions = listed(&c, p1, "decision");
    assert!(!decisions.is_empty(), "the promoted pack was qualified");
    // An unknown filter value is a validation error, never an unfiltered read.
    let bad: Result<Query, _> = serde_json::from_value(
        json!({"type": "ListPackResults", "pack": p2, "result": "everything"}),
    );
    assert!(bad.is_err());

    // GetPackStatus: a sealed pack with no decision is blocked; a promoted one is not.
    let s2 = c.query(Query::GetPackStatus { pack: p2 }).unwrap();
    assert_eq!(s2["state"], "SEALED", "{s2}");
    assert_eq!(s2["blocked"], true);
    assert!(s2["decision"].is_null());
    assert_eq!(s2["candidate"], json!(cand2));
    let s1 = c.query(Query::GetPackStatus { pack: p1 }).unwrap();
    assert_eq!(s1["state"], "PROMOTED");
    assert_eq!(s1["blocked"], false);
    assert_eq!(s1["decision"]["outcome"], "ALLOW", "{s1}");
    assert_eq!(s1["decision"]["current"], true);
    // A denied qualification explains itself by rule, without facts.
    h.kv_gate(&root, ns);
    let q = h.qualify(&root, ns, p2);
    assert_eq!(
        q.result.state.as_deref(),
        Some("SEALED"),
        "the gate denies p2"
    );
    let s2 = c.query(Query::GetPackStatus { pack: p2 }).unwrap();
    assert_eq!(s2["decision"]["outcome"], "DENY", "{s2}");
    let rules: Vec<&str> = s2["decision"]["failed_rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["rule"].as_str().unwrap())
        .collect();
    assert!(rules.contains(&"expect-pass"), "{s2}");
    assert!(s2["decision"].get("facts").is_none());

    // Baselines: list and compare, by immutable identity only.
    let b1 = h.create_baseline(&root, ns, vec![d1], vec![]).unwrap();
    let b2 = h.create_baseline(&root, ns, vec![d1, d3], vec![]).unwrap();
    let id = |r: &CommandReceipt| -> BaselineId { receipt_id(r) };
    let (b1, b2) = (id(&b1), id(&b2));
    let mut seen = vec![];
    let mut after = None;
    loop {
        let page = c
            .query(Query::ListBaselines {
                after,
                limit: Some(1),
            })
            .unwrap();
        for b in page["baselines"].as_array().unwrap() {
            seen.push(b["baseline"].as_str().unwrap().to_owned());
        }
        match page["next"].as_str() {
            Some(n) => after = Some(n.parse().unwrap()),
            None => break,
        }
    }
    let mut want = vec![b1.to_string(), b2.to_string()];
    want.sort();
    assert_eq!(seen, want);
    let cmp = c.query(Query::CompareBaselines { a: b1, b: b2 }).unwrap();
    assert_eq!(cmp["only_a"], json!([]));
    assert_eq!(cmp["only_b"], json!([d3]));
    assert_eq!(cmp["common"], json!([d1]));

    // Projection health: the pack index is usable in a new Namespace.
    let ph = c.query(Query::GetProjectionHealth {}).unwrap();
    assert_eq!(ph["projections"][0]["usable"], true, "{ph}");

    // Every inspection answer is canonical-encodable (no nulls), as the transport requires;
    // a non-canonical answer silently fell back to JSON and broke CBOR clients (Scenario J).
    for q in [
        Query::ListPackResults {
            pack: p2,
            result: None,
            generation: None,
            after: None,
            limit: None,
        },
        Query::GetPackStatus { pack: p2 },
        Query::ListBaselines {
            after: None,
            limit: None,
        },
        Query::CompareBaselines { a: b1, b: b2 },
        Query::GetProjectionHealth {},
        Query::ListChangePacks {
            state: None,
            after: None,
            limit: None,
            authoritative: None,
        },
        Query::ListExecutions {
            pack: None,
            state: None,
            work_unit: None,
            after: None,
            limit: Some(5),
        },
    ] {
        let v = c.query(q.clone()).unwrap();
        openaevc::canonical::encode(&v).unwrap_or_else(|e| panic!("{q:?}: {e}: {v}"));
    }
}

#[test]
fn bounded_traversal_marks_truncation() {
    let h = Harness::new();
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let c = h.client(&root, ns);
    let pack = h.create_pack(&root, ns);
    // A chain of 5 work units, each waiting on the previous one.
    let mut prev: Option<WorkUnitId> = None;
    let mut chain = vec![];
    for g in 1..=5u64 {
        let r = c
            .cmd(Command::AddWorkUnit {
                pack,
                expected_generation: g,
                kind: "org.example.task".into(),
                spec: None,
                depends_on: prev.map(NodeRef::from).into_iter().collect(),
            })
            .unwrap();
        let w: WorkUnitId = receipt_id(&r);
        chain.push(w);
        prev = Some(w);
    }
    let last = NodeRef::from(*chain.last().unwrap());
    let q = |max_depth: Option<u32>, limit: Option<u32>| {
        c.query(Query::GetDependencyClosure {
            node: last.clone(),
            reverse: false,
            max_depth,
            limit,
        })
        .unwrap()
    };
    let full = q(Some(10), None);
    assert_eq!(full["nodes"].as_array().unwrap().len(), 4);
    assert_eq!(full["truncated"], false);
    let near = q(Some(1), None);
    assert_eq!(near["nodes"], json!([chain[3].to_string()]));
    assert_eq!(near["truncated"], true);
    let capped = q(None, Some(2));
    assert_eq!(capped["nodes"].as_array().unwrap().len(), 2);
    assert_eq!(capped["truncated"], true);
    // Without caps, the v0.1 array form is unchanged.
    let v01: Value = q(None, None);
    assert!(v01.is_array());
    let affected = c
        .query(Query::GetAffectedNodes {
            node: NodeRef::from(chain[0]),
            max_depth: Some(2),
            limit: None,
        })
        .unwrap();
    assert_eq!(affected["nodes"].as_array().unwrap().len(), 2);
    assert_eq!(affected["truncated"], true);
}
