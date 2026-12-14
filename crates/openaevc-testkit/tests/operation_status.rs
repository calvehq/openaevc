//! AEVC-QRY-0007 `GetOperationStatus`: commands, executions and invocations reported from the
//! authoritative records, with an unknown or unrecorded outcome never shown as a failure or a
//! success. External invocations are covered in `contract_02.rs`.

use openaevc::core::Clock;
use openaevc::protocol::*;
use openaevc_testkit::*;
use serde_json::Value;

fn setup() -> (Extensions, Harness, Identity, NamespaceId) {
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, &ext);
    (ext, h, root, ns)
}

fn status(h: &Harness, who: &Identity, ns: NamespaceId, q: Query) -> Result<Value, ProtocolError> {
    h.client(who, ns).query(q)
}

fn by_request(request: RequestId, caller: Option<PrincipalId>) -> Query {
    Query::GetOperationStatus {
        request: Some(request),
        caller,
        execution: None,
        invocation: None,
    }
}

fn by_execution(execution: ExecutionId) -> Query {
    Query::GetOperationStatus {
        request: None,
        caller: None,
        execution: Some(execution),
        invocation: None,
    }
}

/// A request ID carrying `ms` as its UUIDv7 time.
fn request_at(ms: u64) -> RequestId {
    let mut b = [0x11u8; 16];
    b[..6].copy_from_slice(&ms.to_be_bytes()[2..]);
    b[6] = 0x70;
    b[8] = 0x80;
    RequestId::from_bytes(b).unwrap()
}

#[test]
fn committed_command_reports_its_receipt() {
    let (_ext, h, root, ns) = setup();
    let r = h
        .client(&root, ns)
        .cmd(Command::CreateChangePack {
            spec: PackSpec::default(),
        })
        .unwrap();
    let s = status(&h, &root, ns, by_request(r.request_id, None)).unwrap();
    assert_eq!(s["status"], "COMPLETED");
    assert_eq!(s["outcome_known"], true);
    assert_eq!(s["reconciliation_required"], false);
    assert_eq!(s["receipt"], serde_json::to_value(r.receipt).unwrap());
    assert_eq!(s["command"], "CreateChangePack");
    assert_eq!(
        s["result"]["id"],
        serde_json::to_value(&r.result.id).unwrap()
    );
    assert!(s["source_seq"].as_u64().unwrap() >= r.last_seq);
    // The answer equals the receipt object itself (independent oracle).
    let o = h
        .client(&root, ns)
        .query(Query::GetReceipt { digest: r.receipt })
        .unwrap();
    assert_eq!(o["envelope"]["body"]["first_seq"], s["first_seq"]);
}

#[test]
fn unrecorded_and_pruned_requests_are_unknown_not_failed() {
    let (_ext, h, root, ns) = setup();
    let now_ms = (h.clock.now().unix_nanos() / 1_000_000) as u64;
    let s = status(&h, &root, ns, by_request(request_at(now_ms), None)).unwrap();
    assert_eq!(s["status"], "NOT_RECORDED");
    assert_eq!(s["outcome_known"], false);
    let s = status(&h, &root, ns, by_request(request_at(1), None)).unwrap();
    assert_eq!(s["status"], "UNKNOWN");
    assert_eq!(s["outcome_known"], false);
    // A refused command leaves no record: still NOT_RECORDED, never FAILED.
    // A pack of another Namespace: the seal is refused and nothing is committed.
    let other_root = Identity::generate();
    let other = h.create_namespace(&other_root);
    let unknown_pack = h.create_pack(&other_root, other);
    let env = h
        .client(&root, ns)
        .command_envelope(Command::SealChangePack {
            pack: unknown_pack,
            expected_generation: 1,
        });
    let id = env.request_id;
    assert!(h.rt.execute(env).is_err());
    let s = status(&h, &root, ns, by_request(id, None)).unwrap();
    assert_eq!(s["status"], "NOT_RECORDED");
}

#[test]
fn another_callers_request_needs_object_read() {
    let (_ext, h, root, ns) = setup();
    let r = h
        .client(&root, ns)
        .cmd(Command::CreateChangePack {
            spec: PackSpec::default(),
        })
        .unwrap();
    let reader = h.register_key_principal(&root, ns);
    h.grant(&root, ns, &reader, &["namespace.read"]);
    let e = status(&h, &reader, ns, by_request(r.request_id, Some(root.id()))).unwrap_err();
    assert_eq!(e.code, ErrorCode::Forbidden);
    // Its own (unrecorded) request is readable without object.read.
    let s = status(&h, &reader, ns, by_request(r.request_id, None)).unwrap();
    assert_eq!(s["status"], "NOT_RECORDED");
    h.grant(&root, ns, &reader, &["object.read"]);
    let s = status(&h, &reader, ns, by_request(r.request_id, Some(root.id()))).unwrap();
    assert_eq!(s["status"], "COMPLETED");
    // A receipt of another Namespace is not visible there, even to its root.
    let other_root = Identity::generate();
    let other = h.create_namespace(&other_root);
    let s = status(
        &h,
        &other_root,
        other,
        by_request(r.request_id, Some(root.id())),
    )
    .unwrap();
    assert_eq!(s["status"], "NOT_RECORDED");
}

#[test]
fn malformed_operation_references_are_invalid() {
    let (_ext, h, root, ns) = setup();
    let none = Query::GetOperationStatus {
        request: None,
        caller: None,
        execution: None,
        invocation: None,
    };
    let two = Query::GetOperationStatus {
        request: Some(request_at(1)),
        caller: None,
        execution: None,
        invocation: Some("inv_x".into()),
    };
    let caller_only = Query::GetOperationStatus {
        request: None,
        caller: Some(root.id()),
        execution: None,
        invocation: None,
    };
    for q in [none, two, caller_only] {
        assert_eq!(
            status(&h, &root, ns, q).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
    }
    let unknown = Query::GetOperationStatus {
        request: None,
        caller: None,
        execution: None,
        invocation: Some("inv_unknown".into()),
    };
    assert_eq!(
        status(&h, &root, ns, unknown).unwrap_err().code,
        ErrorCode::NotFound
    );
    let exe: ExecutionId = "exe_agjdus24nvyadaareizuivlgo4".parse().unwrap();
    assert_eq!(
        status(&h, &root, ns, by_execution(exe)).unwrap_err().code,
        ErrorCode::NotFound
    );
}

#[test]
fn execution_states_map_without_conflating_lost_and_failed() {
    let (_ext, h, root, ns) = setup();
    let pack = h.create_pack(&root, ns);
    let wu = h.add_work(&root, ns, pack);
    let (exe, _lease) = h.start(&root, ns, pack, wu);
    let s = status(&h, &root, ns, by_execution(exe)).unwrap();
    assert_eq!(s["status"], "IN_PROGRESS");
    assert_eq!(s["outcome_known"], false);
    let ex: Execution = serde_json::from_value(
        h.client(&root, ns)
            .query(Query::GetExecution { execution: exe })
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        s["execution"]["state"],
        serde_json::to_value(ex.state).unwrap()
    );
    // The lease expires: LOST needs reconciliation and its outcome is not known.
    h.clock.advance_millis(31_000);
    h.rt.tick().unwrap();
    let s = status(&h, &root, ns, by_execution(exe)).unwrap();
    assert_eq!(s["status"], "LOST");
    assert_eq!(s["outcome_known"], false);
    assert_eq!(s["reconciliation_required"], true);
    // A completed execution.
    let done = h.run(
        &root,
        ns,
        pack,
        &mut ScriptedHarness {
            effects: vec![kv_set("k", "1")],
        },
    );
    let s = status(&h, &root, ns, by_execution(done)).unwrap();
    assert_eq!(s["status"], "COMPLETED");
    assert_eq!(s["outcome_known"], true);
    assert_eq!(s["execution"]["effects"], 1);
}

#[test]
fn protocol_0_1_requests_cannot_use_it() {
    let (_ext, h, root, ns) = setup();
    let mut env = h
        .client(&root, ns)
        .query_envelope(by_request(request_at(1), None));
    env.protocol_version = PROTOCOL_0_1;
    let env = h.client(&root, ns).resign(env);
    let e = h.rt.query(env).unwrap_err();
    assert_eq!(e.code, ErrorCode::ProtocolVersionUnsupported);
}
