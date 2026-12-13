//! Result paging under adversarial transaction groups (AEVC-QRY-0001, AEVC-QRY-0010, D12).
//!
//! One verification run records every evidence object the extension attaches (at most 16) and
//! its result under one journal sequence, the paging key. A page must never split such a group
//! (the `after` cursor would skip the rest), must never carry one past the configured page
//! maximum, and stays inside the response-byte budget (AEVC-QRY-0009).

use openaevc::protocol::*;
use openaevc::runtime::RuntimeConfig;
use openaevc_testkit::*;
use serde_json::{json, Value};

const FLOOD: &str = "fixture.evidence-flood.check";

struct Setup {
    _ext: Extensions,
    h: Harness,
    root: Identity,
    ns: NamespaceId,
    pack: PackId,
    cited: Digest,
}

fn register(s: &Setup, candidate: Digest, n: u8, sources: Vec<NodeRef>) -> Digest {
    let g = s.h.pack(&s.root, s.ns, s.pack).generation;
    s.h.client(&s.root, s.ns)
        .cmd(Command::RegisterEvidence {
            pack: s.pack,
            generation: g,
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

fn flood(s: &Setup, count: u64, evidence: Vec<Digest>) -> Result<CommandReceipt, ProtocolError> {
    let g = s.h.pack(&s.root, s.ns, s.pack).generation;
    s.h.client(&s.root, s.ns).cmd(Command::RunVerification {
        pack: s.pack,
        generation: g,
        verifier: FLOOD.into(),
        config: Some(json!({ "count": count })),
        evidence,
        rerun_of: None,
    })
}

/// Results in this order: two registered evidence objects, a maximal group (16 attached evidence
/// plus the verification citing `cited`), one evidence citing `cited`, a group of 4, one more.
fn setup(f: impl FnOnce(&mut RuntimeConfig)) -> Setup {
    let ext = Extensions::install();
    let dir = ext.dir.path().to_path_buf();
    let h = Harness::with_config(move |c| {
        c.extension_dirs = vec![dir];
        f(c);
    });
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.register_extension(&root, ns, &ext, "conformance-fixture-evidence-flood");
    let pack = h.create_pack(&root, ns);
    let candidate = h.seal(&root, ns, pack);
    let mut s = Setup {
        _ext: ext,
        h,
        root,
        ns,
        pack,
        cited: Digest::ZERO,
    };
    s.cited = register(&s, candidate, 1, vec![]);
    register(&s, candidate, 2, vec![]);
    flood(&s, 16, vec![s.cited]).unwrap();
    register(&s, candidate, 3, vec![NodeRef::Digest(s.cited)]);
    flood(&s, 3, vec![]).unwrap();
    register(&s, candidate, 4, vec![]);
    s
}

fn list(
    s: &Setup,
    who: &Identity,
    after: Option<u64>,
    limit: Option<u32>,
) -> Result<Value, ProtocolError> {
    s.h.client(who, s.ns).query(Query::ListPackResults {
        pack: s.pack,
        result: None,
        generation: None,
        after,
        limit,
    })
}

fn refs(s: &Setup, who: &Identity, after: Option<u64>, limit: u32) -> Result<Value, ProtocolError> {
    s.h.client(who, s.ns).query(Query::ListEvidenceReferences {
        evidence: s.cited,
        after,
        limit: Some(limit),
    })
}

type Item = (String, u64, Value);

fn items(v: &Value, field: &str) -> Vec<Item> {
    v[field]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["type"].as_str().unwrap().to_owned(),
                r["sequence"].as_u64().unwrap(),
                r["digest"].clone(),
            )
        })
        .collect()
}

/// Walks every page the way a client does and checks each page's bound and cursor.
fn walk(
    limit: u32,
    max_page: usize,
    field: &str,
    mut page: impl FnMut(Option<u64>) -> Result<Value, ProtocolError>,
) -> Result<Vec<Item>, ProtocolError> {
    let (mut got, mut after) = (Vec::<Item>::new(), None);
    loop {
        let p = page(after)?;
        let its = items(&p, field);
        let read = p
            .get("scanned")
            .and_then(Value::as_u64)
            .map_or(its.len(), |n| n as usize);
        assert!(read <= max_page, "a page never reads past the page maximum");
        if read > limit as usize {
            // Only a carried same-sequence group may exceed the requested limit.
            assert!(
                its.windows(2).all(|w| w[0].1 == w[1].1),
                "limit {limit}: {its:?}"
            );
        }
        if let (Some(prev), Some(first)) = (after, its.first()) {
            assert!(first.1 > prev, "a page starts after its cursor");
        }
        got.extend(its);
        match p["next"].as_u64() {
            Some(n) => {
                assert!(after.is_none_or(|a| n > a), "the cursor advances");
                after = Some(n);
            }
            None => return Ok(got),
        }
    }
}

#[test]
fn a_maximal_transaction_group_pages_without_loss_or_repeat() {
    let s = setup(|_| {});
    let all = items(&list(&s, &s.root, None, None).unwrap(), "results");
    assert_eq!(all.len(), 2 + 17 + 1 + 4 + 1);
    let mut widest = std::collections::BTreeMap::<u64, usize>::new();
    for (_, seq, _) in &all {
        *widest.entry(*seq).or_default() += 1;
    }
    assert_eq!(
        widest.values().max(),
        Some(&17),
        "16 attachments plus the result"
    );
    let unpaged = items(&refs(&s, &s.root, None, 1000).unwrap(), "references");
    assert_eq!(
        unpaged.iter().map(|i| i.0.as_str()).collect::<Vec<_>>(),
        ["verification", "evidence"]
    );
    for limit in 1..=20 {
        let paged = walk(limit, 1000, "results", |a| {
            list(&s, &s.root, a, Some(limit))
        })
        .unwrap();
        assert_eq!(paged, all, "ListPackResults, limit {limit}");
        let again = walk(limit, 1000, "results", |a| {
            list(&s, &s.root, a, Some(limit))
        })
        .unwrap();
        assert_eq!(again, paged, "deterministic order, limit {limit}");
        let r = walk(limit, 1000, "references", |a| refs(&s, &s.root, a, limit)).unwrap();
        assert_eq!(r, unpaged, "ListEvidenceReferences, limit {limit}");
    }
    // Typed filters page over the same keys.
    let only_evidence: Vec<Item> = all.iter().filter(|i| i.0 == "evidence").cloned().collect();
    let filtered = walk(1, 1000, "results", |a| {
        s.h.client(&s.root, s.ns).query(Query::ListPackResults {
            pack: s.pack,
            result: Some(ResultType::Evidence),
            generation: None,
            after: a,
            limit: Some(1),
        })
    })
    .unwrap();
    assert_eq!(filtered, only_evidence);
}

#[test]
fn the_attachment_cap_bounds_a_group() {
    let s = setup(|_| {});
    let before = items(&list(&s, &s.root, None, None).unwrap(), "results");
    let e = flood(&s, 17, vec![]).unwrap_err();
    assert_eq!(e.code, ErrorCode::ExtensionFailed, "{e:?}");
    let after = items(&list(&s, &s.root, None, None).unwrap(), "results");
    assert_eq!(after, before, "a refused invocation records no result");
}

#[test]
fn a_group_larger_than_the_page_maximum_is_refused_not_split_or_carried() {
    let s = setup(|c| c.max_page = 8);
    // The two results before the group fit; the page stops before the group.
    let first = list(&s, &s.root, None, Some(8)).unwrap();
    assert_eq!(items(&first, "results").len(), 2);
    let next = first["next"].as_u64();
    for e in [
        list(&s, &s.root, next, Some(8)).unwrap_err(),
        list(&s, &s.root, next, None).unwrap_err(),
        refs(&s, &s.root, next, 8).unwrap_err(),
    ] {
        assert_eq!(e.code, ErrorCode::ResourceLimit, "{e:?}");
        assert!(!e.retryable);
    }
    // Every page that is answered stays within the maximum.
    assert!(walk(8, 8, "results", |a| list(&s, &s.root, a, Some(8))).is_err());
}

#[test]
fn a_carried_group_is_inside_the_response_budget_or_refused_whole() {
    // Size of the page carrying the 17-result group, and of a one-result page, at default limits.
    let s = setup(|_| {});
    let first = list(&s, &s.root, None, Some(1)).unwrap();
    let small = serde_json::to_vec(&first).unwrap().len();
    let after = list(&s, &s.root, None, Some(2)).unwrap()["next"].as_u64();
    let group = list(&s, &s.root, after, Some(1)).unwrap();
    assert_eq!(items(&group, "results").len(), 17);
    let large = serde_json::to_vec(&group).unwrap().len();
    assert!(large > 4 * small, "{small} vs {large}");
    let budget = (small + large) / 2;
    let s = setup(move |c| c.max_query_response_bytes = budget);
    list(&s, &s.root, None, Some(1)).unwrap();
    let after = list(&s, &s.root, None, Some(2)).unwrap()["next"].as_u64();
    let e = list(&s, &s.root, after, Some(1)).unwrap_err();
    assert_eq!(e.code, ErrorCode::ResourceLimit, "{e:?}");
    assert!(!e.retryable);
}

#[test]
fn a_cursor_inside_the_pack_reveals_nothing_to_an_unauthorized_caller() {
    let s = setup(|_| {});
    let stranger = s.h.register_key_principal(&s.root, s.ns);
    let after = list(&s, &s.root, None, Some(2)).unwrap()["next"].as_u64();
    assert_eq!(
        list(&s, &stranger, after, Some(1)).unwrap_err().code,
        ErrorCode::Forbidden
    );
    assert_eq!(
        refs(&s, &stranger, after, 1).unwrap_err().code,
        ErrorCode::Forbidden
    );
}

#[test]
fn a_zero_page_maximum_is_refused_at_open() {
    let Err(e) = Harness::try_build(
        std::sync::Arc::new(openaevc::store::MemoryStore::new()),
        openaevc::core::FixedClock::new(EPOCH_2025),
        |c| c.max_page = 0,
    ) else {
        panic!("max_page = 0 is refused");
    };
    assert_eq!(e.code, ErrorCode::InvalidArgument, "{e:?}");
}
