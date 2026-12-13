//! AEVC-AUTH-0008/0009 (D2, D3): per-caller request quota, pruning and receipt queries.

use openaevc::protocol::*;
use openaevc_testkit::*;
use serde_json::Value;

fn create(h: &Harness, who: &Identity, ns: NamespaceId) -> Result<CommandReceipt, ProtocolError> {
    h.client(who, ns).cmd(Command::CreateChangePack {
        spec: PackSpec::default(),
    })
}

#[test]
fn request_quota_refuses_then_recovers_after_pruning() {
    let h = Harness::with_config(|c| c.max_requests_per_caller = 5);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    // Two of root's five records.
    let other = h.register_key_principal(&root, ns);
    h.grant(&root, ns, &other, &["changepack.create"]);
    let env = h
        .client(&root, ns)
        .command_envelope(Command::CreateChangePack {
            spec: PackSpec::default(),
        });
    let first = h.rt.execute(env.clone()).unwrap();
    create(&h, &root, ns).unwrap();
    create(&h, &root, ns).unwrap();
    let e = create(&h, &root, ns).unwrap_err();
    assert_eq!(e.code, ErrorCode::ResourceLimit);
    assert!(e.retryable);
    // A recorded retry adds no record and still returns its receipt.
    assert_eq!(h.rt.execute(env).unwrap().receipt, first.receipt);
    // Other callers have their own quota.
    let e = create(&h, &other, ns);
    assert!(
        e.is_ok(),
        "another caller is not limited by root's records: {e:?}"
    );
    // Records older than the horizon are pruned, freeing the quota.
    h.clock
        .advance_millis(h.rt.config().request_retention_ms as i64 + 600_000);
    h.rt.tick().unwrap();
    create(&h, &root, ns).expect("quota freed by pruning");
}

#[test]
fn receipt_queries_are_scoped_to_the_caller_unless_object_read() {
    let h = Harness::new();
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let alice = h.register_key_principal(&root, ns);
    h.grant(&root, ns, &alice, &["changepack.create", "namespace.read"]);
    let mine: Vec<Digest> = (0..3)
        .map(|_| create(&h, &alice, ns).unwrap().receipt)
        .collect();
    let roots = create(&h, &root, ns).unwrap().receipt;
    let c = h.client(&alice, ns);
    let r = c.query(Query::GetReceipt { digest: mine[0] }).unwrap();
    assert_eq!(r["envelope"]["body"]["caller"], alice.id().to_string());
    assert_eq!(
        c.query(Query::GetReceipt { digest: roots })
            .unwrap_err()
            .code,
        ErrorCode::Forbidden,
        "another caller's receipt needs object.read"
    );
    assert_eq!(
        c.query(Query::ListReceipts {
            caller: None,
            after: None,
            limit: None
        })
        .unwrap_err()
        .code,
        ErrorCode::Forbidden
    );
    // Own receipts, paged.
    let mut seen = Vec::new();
    let mut after = None;
    loop {
        let page = c
            .query(Query::ListReceipts {
                caller: Some(alice.id()),
                after,
                limit: Some(2),
            })
            .unwrap();
        for r in page["receipts"].as_array().unwrap() {
            assert_eq!(r["receipt"]["caller"], alice.id().to_string());
            seen.push(r["digest"].as_str().unwrap().parse::<Digest>().unwrap());
        }
        match &page["next"] {
            Value::Null => break,
            d => after = Some(d.as_str().unwrap().parse().unwrap()),
        }
    }
    seen.sort();
    let mut want = mine.clone();
    want.sort();
    assert_eq!(seen, want);
    // The root may list everything.
    let all = h
        .client(&root, ns)
        .query(Query::ListReceipts {
            caller: None,
            after: None,
            limit: Some(1000),
        })
        .unwrap();
    assert!(all["receipts"].as_array().unwrap().len() >= 4);
}

/// ADR 0020 (approved exception): nonce and request share one row, so a nonce stays unique for
/// the whole retention horizon R, not just the freshness window — strictly stronger than
/// AEVC-AUTH-0008 requires — and is released only when pruning removes the row.
#[test]
fn nonce_stays_unique_for_the_retention_horizon() {
    let h = Harness::new();
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let c = h.client(&root, ns);
    let first = c.command_envelope(Command::CreateChangePack {
        spec: PackSpec::default(),
    });
    h.rt.execute(first.clone()).unwrap();
    // Past the freshness window, well within R: a fresh envelope reusing the nonce is a replay.
    h.clock.advance_millis(3_600_000);
    let mut reuse = c.command_envelope(Command::CreateChangePack {
        spec: PackSpec::default(),
    });
    reuse.nonce = first.nonce.clone();
    let reuse = c.resign(reuse);
    assert_eq!(
        h.rt.execute(reuse).unwrap_err().code,
        ErrorCode::ReplayDetected
    );
    // After R and pruning, the row is gone and the nonce is free again.
    h.clock
        .advance_millis(h.rt.config().request_retention_ms as i64 + 600_000);
    h.rt.tick().unwrap();
    let mut late = c.command_envelope(Command::CreateChangePack {
        spec: PackSpec::default(),
    });
    late.nonce = first.nonce.clone();
    h.rt.execute(c.resign(late))
        .expect("nonce released by pruning");
}
