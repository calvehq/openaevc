//! AEVC-QRY-0010 `ListEvidenceReferences`: typed citations of an evidence object, compared with
//! an oracle that reads every recorded result object directly.

use openaevc::protocol::*;
use openaevc_testkit::*;
use serde_json::{json, Value};

struct Setup {
    _ext: Extensions,
    h: Harness,
    root: Identity,
    ns: NamespaceId,
    pack: PackId,
    cited: Digest,
    uncited: Digest,
    promoted: Digest,
}

fn evidence(
    h: &Harness,
    who: &Identity,
    ns: NamespaceId,
    pack: PackId,
    n: u8,
    sources: Vec<NodeRef>,
) -> Digest {
    let p = h.pack(who, ns, pack);
    let candidate = p.sealed.as_ref().unwrap().candidate;
    h.client(who, ns)
        .cmd(Command::RegisterEvidence {
            pack,
            generation: p.generation,
            candidate,
            kind: "org.example.report".into(),
            payload: Blob {
                media_type: "text/plain".into(),
                data: vec![n],
            },
            schema: None,
            sources,
            extension: None,
            payload_ref: None,
        })
        .unwrap()
        .result
        .digest
        .unwrap()
}

fn setup() -> Setup {
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, &ext);
    let pack = h.create_pack(&root, ns);
    h.run(
        &root,
        ns,
        pack,
        &mut ScriptedHarness {
            effects: vec![kv_set("k", "v")],
        },
    );
    h.seal(&root, ns, pack);
    let cited = evidence(&h, &root, ns, pack, 1, vec![]);
    let uncited = evidence(&h, &root, ns, pack, 2, vec![]);
    evidence(&h, &root, ns, pack, 3, vec![NodeRef::Digest(cited)]);
    let g = h.pack(&root, ns, pack).generation;
    let c = h.client(&root, ns);
    for inputs in [vec![cited], vec![]] {
        c.cmd(Command::RunVerification {
            pack,
            generation: g,
            verifier: "kv.expect".into(),
            config: Some(json!({"key": "k", "value": "v"})),
            evidence: inputs,
            rerun_of: None,
        })
        .unwrap();
    }
    c.cmd(Command::RunEvaluation {
        pack,
        generation: g,
        evaluator: "kv.size".into(),
        config: Some(json!({"max_keys": 10})),
        inputs: vec![cited],
    })
    .unwrap();
    h.qualify(&root, ns, pack);
    let promoted = h.promote(&root, ns, pack).unwrap();
    Setup {
        _ext: ext,
        h,
        root,
        ns,
        pack,
        cited,
        uncited,
        promoted,
    }
}

fn refs(
    s: &Setup,
    who: &Identity,
    ns: NamespaceId,
    e: Digest,
    after: Option<u64>,
    limit: u32,
) -> Result<Value, ProtocolError> {
    s.h.client(who, ns).query(Query::ListEvidenceReferences {
        evidence: e,
        after,
        limit: Some(limit),
    })
}

/// Oracle: every result of the pack, its object read directly, citations decided from the
/// object body.
fn oracle(s: &Setup, e: Digest) -> Vec<(String, Digest)> {
    let c = s.h.client(&s.root, s.ns);
    let all = c
        .query(Query::ListPackResults {
            pack: s.pack,
            result: None,
            generation: None,
            after: None,
            limit: None,
        })
        .unwrap();
    let mut out = vec![];
    for r in all["results"].as_array().unwrap() {
        let d: Digest = serde_json::from_value(r["digest"].clone()).unwrap();
        if d == e {
            continue;
        }
        let (q, field) = match r["type"].as_str().unwrap() {
            "verification" => (Query::GetVerification { digest: d }, "evidence"),
            "evaluation" => (Query::GetEvaluation { digest: d }, "inputs"),
            "evidence" => (Query::GetEvidence { digest: d }, "sources"),
            _ => continue,
        };
        let body = c.query(q).unwrap()["envelope"]["body"].clone();
        let node = serde_json::to_value(NodeRef::Digest(e)).unwrap();
        let cites = body[field]
            .as_array()
            .is_some_and(|xs| xs.contains(&json!(e)) || xs.contains(&node));
        if cites {
            out.push((r["type"].as_str().unwrap().to_owned(), d));
        }
    }
    out
}

#[test]
fn references_match_the_oracle_across_pages() {
    let s = setup();
    let expected = oracle(&s, s.cited);
    assert_eq!(
        expected.iter().map(|(t, _)| t.as_str()).collect::<Vec<_>>(),
        ["evidence", "verification", "evaluation"],
        "the fixture cites the evidence once of each kind"
    );
    // Results one transaction recorded share a sequence; a page of 1 carries such a group whole
    // (AEVC-QRY-0001/0010), so the bound is the widest group, and the walk still skips nothing.
    let all =
        s.h.client(&s.root, s.ns)
            .query(Query::ListPackResults {
                pack: s.pack,
                result: None,
                generation: None,
                after: None,
                limit: None,
            })
            .unwrap();
    let mut groups = std::collections::BTreeMap::<u64, u64>::new();
    for r in all["results"].as_array().unwrap() {
        *groups.entry(r["sequence"].as_u64().unwrap()).or_default() += 1;
    }
    let widest = groups.values().copied().max().unwrap();
    assert!(
        widest > 1,
        "the fixture records results that share a sequence"
    );
    let (mut got, mut after) = (vec![], None);
    let last = loop {
        let p = refs(&s, &s.root, s.ns, s.cited, after, 1).unwrap();
        assert!(p["scanned"].as_u64().unwrap() <= widest);
        assert_eq!(p["scope"], "subject_pack");
        for r in p["references"].as_array().unwrap() {
            got.push((
                r["type"].as_str().unwrap().to_owned(),
                serde_json::from_value::<Digest>(r["digest"].clone()).unwrap(),
            ));
        }
        match p["next"].as_u64() {
            Some(n) => {
                assert_eq!(p["complete"], false);
                assert!(
                    p.get("promoted_pack").is_none(),
                    "reported with the last page"
                );
                after = Some(n);
            }
            None => break p,
        }
    };
    assert_eq!(got, expected);
    assert_eq!(last["complete"], true);
    assert_eq!(last["promoted_pack"], json!(s.promoted));
    assert_eq!(last["subject"]["pack"], json!(s.pack));
    let relations: Vec<Value> = refs(&s, &s.root, s.ns, s.cited, None, 100).unwrap()["references"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["relation"].clone())
        .collect();
    assert_eq!(
        relations,
        [
            json!("evidence_source"),
            json!("verification_input"),
            json!("evaluation_input")
        ]
    );
}

#[test]
fn uncited_evidence_has_no_references_but_is_still_promoted() {
    let s = setup();
    let p = refs(&s, &s.root, s.ns, s.uncited, None, 100).unwrap();
    assert_eq!(p["references"], json!([]));
    assert_eq!(p["complete"], true);
    assert_eq!(oracle(&s, s.uncited), vec![]);
}

#[test]
fn non_evidence_unknown_invisible_and_unauthorized_are_refused() {
    let s = setup();
    assert_eq!(
        refs(&s, &s.root, s.ns, s.promoted, None, 10)
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );
    let unknown = openaevc::crypto::sha256(b"no such object");
    assert_eq!(
        refs(&s, &s.root, s.ns, unknown, None, 10).unwrap_err().code,
        ErrorCode::NotFound
    );
    let other_root = Identity::generate();
    let other = s.h.create_namespace(&other_root);
    assert_eq!(
        refs(&s, &other_root, other, s.cited, None, 10)
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    let stranger = s.h.register_key_principal(&s.root, s.ns);
    assert_eq!(
        refs(&s, &stranger, s.ns, s.cited, None, 10)
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
}
