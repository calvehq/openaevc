//! T1 runner (AEVC-EXT-0016): a WASM artifact runs under the in-process interpreter whatever
//! the host's native runner is, with no filesystem, network or process access beyond granted
//! host calls, bounded by fuel, memory and the deadline, pinned to the exact bytes executed, and
//! never falling back to native execution.

use std::time::{Duration, Instant};

use openaevc::protocol::*;
use openaevc_testkit::*;
use serde_json::{json, Value};

fn harness(ext: &Extensions, deadline_ms: u64) -> (Harness, Identity, NamespaceId) {
    let dir = ext.dir.path().to_path_buf();
    let h = Harness::with_config(move |c| {
        c.extension_dirs = vec![dir];
        c.extension_deadline_ms = deadline_ms;
    });
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    (h, root, ns)
}

fn register(
    h: &Harness,
    root: &Identity,
    ns: NamespaceId,
    ext: &Extensions,
    file: &str,
) -> Result<CommandReceipt, ProtocolError> {
    h.client(root, ns).cmd(Command::RegisterExtension {
        entrypoint: file.into(),
        artifact_digest: openaevc::crypto::sha256(
            &std::fs::read(ext.dir.path().join(file)).unwrap(),
        ),
        approved_host_capabilities: vec![HostCapability::ResourceRead],
        legacy_external_apply: false,
        // Not needed: T1 confines, so no unconfined approval is involved.
        approve_unconfined: false,
    })
}

fn verify(
    h: &Harness,
    root: &Identity,
    ns: NamespaceId,
    pack: PackId,
    behave: &str,
) -> Result<CommandReceipt, ProtocolError> {
    h.verify(
        root,
        ns,
        pack,
        "fixture.wasm.check",
        json!({"behave": behave}),
    )
}

fn sealed(h: &Harness, root: &Identity, ns: NamespaceId) -> PackId {
    let pack = h.create_pack(root, ns);
    h.seal(root, ns, pack);
    pack
}

#[test]
fn wasm_artifact_runs_confined_without_unconfined_approval() {
    let ext = Extensions::install();
    let (h, root, ns) = harness(&ext, 10_000);
    register(&h, &root, ns, &ext, WASM_FIXTURE).expect("a WASM guest registers");
    let pack = sealed(&h, &root, ns);
    let r = verify(&h, &root, ns, pack, "pass").expect("the guest verifies");
    assert_eq!(r.result.state.as_deref(), Some("PASS"));
    let v: Value = h
        .client(&root, ns)
        .query(Query::GetObject {
            digest: r.result.digest.unwrap(),
        })
        .unwrap()["envelope"]["body"]
        .clone();
    let inv = &v["provenance"]["invocation"];
    assert_eq!(inv["runner"], "wasm-wasmi", "{v}");
    assert_eq!(inv["side_effect_class"], "none", "{v}");
    // A side-effect-free (T1, no external capability) verifier is not journaled as external.
    assert!(!h
        .events(&root, ns)
        .iter()
        .any(|e| e["kind"] == "extension.invocation_started"));
}

#[test]
fn ungranted_host_call_fails_closed() {
    let ext = Extensions::install();
    let (h, root, ns) = harness(&ext, 10_000);
    register(&h, &root, ns, &ext, WASM_FIXTURE).unwrap();
    let pack = sealed(&h, &root, ns);
    let e = verify(&h, &root, ns, pack, "process").unwrap_err();
    assert_eq!(e.code, ErrorCode::ExtensionFailed, "{e}");
    assert!(e.message.contains("privileged"), "{e}");
}

#[test]
fn runaway_guest_is_stopped_by_the_deadline_and_memory_cap() {
    let ext = Extensions::install();
    let (h, root, ns) = harness(&ext, 3_000);
    register(&h, &root, ns, &ext, WASM_FIXTURE).unwrap();
    let pack = sealed(&h, &root, ns);
    let t = Instant::now();
    let e = verify(&h, &root, ns, pack, "spin").unwrap_err();
    assert_eq!(e.code, ErrorCode::ExtensionFailed, "{e}");
    assert!(e.message.contains("deadline"), "{e}");
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    let e = verify(&h, &root, ns, pack, "grow").unwrap_err();
    assert_eq!(e.code, ErrorCode::ExtensionFailed, "{e}");
    // The host is unaffected: the next invocation works.
    verify(&h, &root, ns, pack, "pass").expect("host still serves");
}

#[test]
fn apply_effect_runs_in_the_guest_with_a_transcript() {
    let ext = Extensions::install();
    let (h, root, ns) = harness(&ext, 10_000);
    register(&h, &root, ns, &ext, WASM_FIXTURE).unwrap();
    let _ = h.client(&root, ns).cmd(Command::RegisterProvider {
        provider: provider_descriptor(root.id(), false),
    });
    let pack = h.create_pack(&root, ns);
    let wu = h.add_work(&root, ns, pack);
    let g = h.pack(&root, ns, pack).generation;
    let mut req = h.execution_request(pack, g, wu);
    req.allowed_resources = vec![ResourceSelector {
        kind: "fixture.wasm.item".into(),
        locator_prefix: None,
    }];
    req.allowed_effects = vec!["fixture.wasm.set".into()];
    let r = h
        .client(&root, ns)
        .cmd(Command::StartExecution { request: req })
        .unwrap();
    let (exe, lease): (ExecutionId, Lease) = (receipt_id(&r), r.result.lease.unwrap());
    h.client(&root, ns)
        .cmd(Command::SubmitEffectProposal {
            execution: exe,
            lease: lease.id,
            effect: EffectProposal {
                kind: "fixture.wasm.set".into(),
                target: ResourceRef {
                    kind: "fixture.wasm.item".into(),
                    locator: "a".into(),
                    version: None,
                    extension: "org.openaevc.conformance.wasm".into(),
                },
                payload: json!({}),
                preconditions: vec![],
                outputs: vec![],
            },
            idempotency_key: None,
        })
        .expect("apply_effect in the guest");
    let p = h.pack(&root, ns, pack);
    assert!(p.candidate_effects[0]
        .provenance
        .host_call_transcript
        .is_some());
}

#[test]
fn malformed_foreign_or_swapped_modules_never_run_natively() {
    let ext = Extensions::install();
    let (h, root, ns) = harness(&ext, 10_000);
    // Imports WASI `proc_exit`: nothing but the `aevc` imports is linked.
    let mut wasi = b"\0asm\x01\0\0\0\x01\x04\x01\x60\0\0\x02\x24\x01".to_vec();
    wasi.push(22);
    wasi.extend_from_slice(b"wasi_snapshot_preview1");
    wasi.push(9);
    wasi.extend_from_slice(b"proc_exit\0\0");
    std::fs::write(ext.dir.path().join("foreign.wasm"), &wasi).unwrap();
    let e = register(&h, &root, ns, &ext, "foreign.wasm").unwrap_err();
    assert_eq!(e.code, ErrorCode::ExtensionFailed, "{e}");
    assert!(e.message.contains("instantiated"), "{e}");
    // WASM magic followed by garbage: refused, not executed some other way.
    std::fs::write(
        ext.dir.path().join("garbage.wasm"),
        b"\0asm\x01\0\0\0\xff\xff",
    )
    .unwrap();
    let e = register(&h, &root, ns, &ext, "garbage.wasm").unwrap_err();
    assert_eq!(e.code, ErrorCode::ExtensionFailed, "{e}");
    assert!(e.message.contains("invalid WASM module"), "{e}");
    // A module swapped after registration is refused (pinned bytes are the executed bytes).
    let copy = "copy.wasm";
    std::fs::copy(ext.dir.path().join(WASM_FIXTURE), ext.dir.path().join(copy)).unwrap();
    register(&h, &root, ns, &ext, copy).unwrap();
    let mut bytes = std::fs::read(ext.dir.path().join(copy)).unwrap();
    bytes.extend_from_slice(b"\0\x02\x01x"); // a custom section "x": still a valid module
    std::fs::write(ext.dir.path().join(copy), bytes).unwrap();
    let pack = sealed(&h, &root, ns);
    let e = verify(&h, &root, ns, pack, "pass").unwrap_err();
    assert_eq!(e.code, ErrorCode::ExtensionIncompatible, "{e}");
}
