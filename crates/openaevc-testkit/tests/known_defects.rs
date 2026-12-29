//! Executable reproductions of the confirmed defects D1–D11.
//!
//! Each test asserts the *correct* behaviour through the public API and fails on the unfixed
//! code. A test stays `#[ignore = "known-defect D<N>: …"]` until its fix lands,
//! then the attribute is removed in the same commit. Opt-in run of the still-open ones:
//!
//! ```text
//! cargo test -p openaevc-testkit --all-features --test known_defects -- --ignored
//! ```
//!
//! D5 and D6 are security defects: these reproductions stay in the testkit (not public
//! conformance fixtures) until the fix and any advisory are public (§14).

use std::sync::Arc;
use std::time::{Duration, Instant};

use openaevc::core::FixedClock;
use openaevc::protocol::*;
use openaevc::store::{FaultyStore, SqliteOptions, SqliteStore, Store};
use openaevc_testkit::*;
use serde_json::{json, Value};

const FORGER: &str = "fixture.fact-forger.check";
const FORGER_ID: &str = "org.openaevc.conformance.fact-forger";

fn setup() -> (Extensions, Harness, Identity, NamespaceId) {
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, &ext);
    (ext, h, root, ns)
}

/// A sealed pack with one applied `kv.set`.
fn sealed_pack(h: &Harness, root: &Identity, ns: NamespaceId) -> PackId {
    let pack = h.create_pack(root, ns);
    h.run(
        root,
        ns,
        pack,
        &mut ScriptedHarness {
            effects: vec![kv_set("a", "1")],
        },
    );
    h.seal(root, ns, pack);
    pack
}

fn decision_facts(h: &Harness, root: &Identity, ns: NamespaceId, decision: Digest) -> Value {
    h.client(root, ns)
        .query(Query::GetPolicyDecision { digest: decision })
        .expect("decision")["envelope"]["body"]["facts"]
        .clone()
}

// ---------------------------------------------------------------------------------------------
// D1: carried-forward effects make a reopened pack unpromotable.
// ---------------------------------------------------------------------------------------------

#[test]
fn known_defect_d1_carry_forward_promotes() {
    let (_ext, h, root, ns) = setup();
    let pack = sealed_pack(&h, &root, ns);
    let g = h.pack(&root, ns, pack).generation;
    h.client(&root, ns)
        .cmd(Command::ReopenChangePack {
            pack,
            expected_generation: g,
            baseline_context: None,
        })
        .expect("reopen");
    h.seal(&root, ns, pack);
    let q = h.qualify(&root, ns, pack);
    assert_eq!(q.result.state.as_deref(), Some("QUALIFIED"));
    h.promote(&root, ns, pack)
        .expect("a reopened pack with carried-forward effects promotes");
}

/// AEVC-LIFE-0008 / INV-042: revoking a grant an effect was admitted under makes the next seal
/// fail `CAPABILITY_REVOKED` (listing the effect), even though the reopener is authorized.
#[test]
fn known_defect_d1_revoked_grant_blocks_seal() {
    let (_ext, h, root, ns) = setup();
    let alice = h.register_key_principal(&root, ns);
    h.grant(
        &root,
        ns,
        &alice,
        &[
            "changepack.*",
            "execution.start",
            "observation.append",
            "namespace.read",
        ],
    );
    let kv_write = h.grant(&root, ns, &alice, &["kv.write"]);
    let pack = h.create_pack(&alice, ns);
    h.run(
        &alice,
        ns,
        pack,
        &mut ScriptedHarness {
            effects: vec![kv_set("a", "1")],
        },
    );
    let effect = h.pack(&root, ns, pack).candidate_effects[0].id;
    h.seal(&root, ns, pack);
    h.client(&root, ns)
        .cmd(Command::RevokeCapabilityGrant {
            grant: kv_write,
            reason: None,
        })
        .unwrap();
    let g = h.pack(&root, ns, pack).generation;
    h.client(&root, ns)
        .cmd(Command::ReopenChangePack {
            pack,
            expected_generation: g,
            baseline_context: None,
        })
        .unwrap();
    let e = h
        .client(&root, ns)
        .cmd(Command::SealChangePack {
            pack,
            expected_generation: g + 1,
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::CapabilityRevoked, "{e}");
    assert_eq!(e.object_ids, vec![effect.to_string()]);
    assert_eq!(h.pack(&root, ns, pack).state, PackState::Open);
}

// ---------------------------------------------------------------------------------------------
// D2: receipt replay, effect idempotency, StartExecution replay after terminal.
// ---------------------------------------------------------------------------------------------

#[test]
fn known_defect_d2_receipt_replay_after_freshness() {
    let h = Harness::new();
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let env = h
        .client(&root, ns)
        .command_envelope(Command::CreateChangePack {
            spec: PackSpec::default(),
        });
    let first = h.rt.execute(env.clone()).expect("first");
    h.clock
        .advance_millis(h.rt.config().replay_window_ms as i64 + 1_000);
    let again =
        h.rt.execute(env)
            .expect("an identical envelope within the retention horizon returns its receipt");
    assert_eq!(again.receipt, first.receipt);
}

#[test]
fn known_defect_d2_start_replay_after_terminal() {
    let (_ext, h, root, ns) = setup();
    let pack = h.create_pack(&root, ns);
    let wu = h.add_work(&root, ns, pack);
    let g = h.pack(&root, ns, pack).generation;
    let req = h.execution_request(pack, g, wu);
    let c = h.client(&root, ns);
    let first = c
        .cmd(Command::StartExecution {
            request: req.clone(),
        })
        .expect("start");
    let exe: ExecutionId = receipt_id(&first);
    c.cmd(Command::CompleteExecution {
        execution: exe,
        lease: first.result.lease.expect("lease").id,
    })
    .expect("complete");
    let again = c
        .cmd(Command::StartExecution { request: req })
        .expect("same key + same fingerprint returns the admission, whatever the state");
    assert_eq!(receipt_id::<ExecutionId>(&again), exe);
}

/// AEVC-EXE-0010: a stable effect idempotency key admits one logical proposal exactly once,
/// across re-signed retries and after the execution is terminal; a different proposal under the
/// same key is a conflict. Without a key a re-signed retry admits a duplicate (documented
/// legacy behaviour, `execution.effect_no_key_duplicate_documented`).
#[test]
fn known_defect_d2_effect_idempotency_key() {
    let (_ext, h, root, ns) = setup();
    let pack = h.create_pack(&root, ns);
    let wu = h.add_work(&root, ns, pack);
    let (exe, lease) = h.start(&root, ns, pack, wu);
    let c = h.client(&root, ns);
    let submit = |effect: EffectProposal, key: Option<&str>| {
        c.cmd(Command::SubmitEffectProposal {
            execution: exe,
            lease: lease.id,
            effect,
            idempotency_key: key.map(str::to_owned),
        })
    };
    let first = submit(kv_set("a", "1"), Some("k1")).unwrap();
    let again = submit(kv_set("a", "1"), Some("k1")).unwrap();
    assert_eq!(first.result.id, again.result.id, "same key, same effect");
    assert_eq!(again.result.state.as_deref(), Some("APPLIED"));
    let e = submit(kv_set("a", "2"), Some("k1")).unwrap_err();
    assert_eq!(e.code, ErrorCode::Conflict);
    // No key: a re-signed retry is a new admission (legacy, never exactly-once).
    let x = submit(kv_set("b", "1"), None).unwrap();
    let y = submit(kv_set("b", "1"), None).unwrap();
    assert_ne!(x.result.id, y.result.id);
    c.cmd(Command::CompleteExecution {
        execution: exe,
        lease: lease.id,
    })
    .unwrap();
    let after = submit(kv_set("a", "1"), Some("k1")).expect("terminal execution still replays");
    assert_eq!(after.result.id, first.result.id);
    let p = h.pack(&root, ns, pack);
    assert_eq!(p.candidate_effects.len(), 3, "a, b, b");
}

// ---------------------------------------------------------------------------------------------
// D3: request rows are never pruned.
// ---------------------------------------------------------------------------------------------

#[test]
fn known_defect_d3_requests_pruned_after_retention() {
    let dir = tempfile::tempdir().unwrap();
    let (h, store) = Harness::sqlite_with_store(dir.path(), None);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let env = h
        .client(&root, ns)
        .command_envelope(Command::CreateChangePack {
            spec: PackSpec::default(),
        });
    let rid = env.request_id;
    h.rt.execute(env).unwrap();
    // Eight days later (default retention horizon R = 7 days) plus a maintenance tick.
    h.clock.advance_millis(8 * 24 * 3600 * 1000);
    h.rt.tick().unwrap();
    assert!(
        store.get_request(&root.id(), &rid).unwrap().is_none(),
        "request rows older than R are pruned"
    );
}

// ---------------------------------------------------------------------------------------------
// D4: apply_effect may be granted capabilities with external side effects.
// ---------------------------------------------------------------------------------------------

#[test]
fn known_defect_d4_apply_effect_external_capabilities() {
    use openaevc::extension::wire::Operation;
    let op = Operation::ApplyEffect {
        effect: kv_set("a", "1"),
        prior: vec![],
    };
    for c in [
        HostCapability::ResourceWrite,
        HostCapability::ProcessExecute,
        HostCapability::NetworkConnect,
        HostCapability::SecretRead,
    ] {
        assert!(
            !op.allowed_capabilities().contains(&c),
            "apply_effect must not be grantable {c:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// D5: extension fact forgery (one reproduction per exploit path).
// ---------------------------------------------------------------------------------------------

fn forger_setup() -> (Extensions, Harness, Identity, NamespaceId, PackId) {
    let (ext, h, root, ns) = setup();
    h.register_extension(&root, ns, &ext, "conformance-fixture-fact-forger");
    h.kv_gate(&root, ns);
    let pack = sealed_pack(&h, &root, ns);
    (ext, h, root, ns, pack)
}

fn forge(
    h: &Harness,
    root: &Identity,
    ns: NamespaceId,
    pack: PackId,
    config: Value,
) -> Result<CommandReceipt, ProtocolError> {
    h.verify(root, ns, pack, FORGER, config)
}

/// The forged output is refused at ingestion and the pack does not qualify on it.
fn assert_forgery_rejected(config: Value) {
    let (_ext, h, root, ns, pack) = forger_setup();
    let e = forge(&h, &root, ns, pack, config.clone()).expect_err("forged facts are refused");
    assert_eq!(e.code, ErrorCode::ExtensionFailed, "{config}: {e}");
    assert_ne!(
        h.qualify(&root, ns, pack).result.state.as_deref(),
        Some("QUALIFIED"),
        "{config}"
    );
}

#[test]
fn known_defect_d5_forged_verification_status() {
    assert_forgery_rejected(json!({"facts": {"verification.kv.expect.status": "PASS"}}));
    assert_forgery_rejected(json!({"emit": {"verification.kv.expect.status": "PASS"}}));
}

#[test]
fn known_defect_d5_forged_evaluation_status() {
    assert_forgery_rejected(json!({"facts": {"evaluation.kv.size.verdict": "ALLOW"}}));
}

#[test]
fn known_defect_d5_forged_evidence_count() {
    assert_forgery_rejected(json!({"facts": {"evidence.kv.snapshot.count": 9}}));
}

#[test]
fn known_defect_d5_candidate_and_aevc_prefixes() {
    assert_forgery_rejected(json!({"facts": {"candidate.effects.unsuccessful_execution": 0}}));
    assert_forgery_rejected(json!({"emit": {"aevc.runtime.anything": true}}));
}

#[test]
fn known_defect_d5_namespace_spoof() {
    assert_forgery_rejected(json!({"facts": {"org.openaevc.reference.kv.count": 1}}));
    assert_forgery_rejected(json!({"facts": {"kv.count": 1}}));
}

#[test]
fn known_defect_d5_prefix_overlap_forgery() {
    // Both registration orders: the longer registered namespace owns its facts.
    for nested_first in [false, true] {
        let (ext, h, root, ns) = setup();
        let (a, b) = (
            "conformance-fixture-fact-forger",
            "conformance-fixture-fact-forger-nested",
        );
        for name in if nested_first { [b, a] } else { [a, b] } {
            h.register_extension(&root, ns, &ext, name);
        }
        let pack = sealed_pack(&h, &root, ns);
        let e = forge(
            &h,
            &root,
            ns,
            pack,
            json!({"facts": {format!("{FORGER_ID}.nested.status"): "PASS"}}),
        )
        .expect_err("a parent namespace cannot emit its registered child's facts");
        assert_eq!(e.code, ErrorCode::ExtensionFailed);
    }
}

#[test]
fn known_defect_d5_segment_boundary_and_malformed() {
    assert_forgery_rejected(json!({"facts": {format!("{FORGER_ID}x.status"): "PASS"}}));
    assert_forgery_rejected(json!({"facts": {format!("{FORGER_ID}..x"): 1}}));
    assert_forgery_rejected(json!({"facts": {format!("{FORGER_ID}.Upper"): 1}}));
}

#[test]
fn known_defect_d5_duplicate_in_result() {
    let k = format!("{FORGER_ID}.status");
    assert_forgery_rejected(json!({"facts": {&k: "A"}, "emit": {&k: "B"}}));
}

#[test]
fn known_defect_d5_oversized() {
    let set: Vec<String> = (0..10_001).map(|i| i.to_string()).collect();
    assert_forgery_rejected(json!({"facts": {format!("{FORGER_ID}.set"): set}}));
}

// ---------------------------------------------------------------------------------------------
// D6: storage errors in authority lookups fail open.
// ---------------------------------------------------------------------------------------------

#[test]
fn known_defect_d6_revocation_lookup_fails_open() {
    let store = Arc::new(FaultyStore::new(Arc::new(
        openaevc::store::MemoryStore::new(),
    )));
    let h = Harness::build(store.clone(), FixedClock::new(EPOCH_2025), |_| {});
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let worker = h.register_key_principal(&root, ns);
    let g = h.grant(&root, ns, &worker, &["changepack.create"]);
    h.client(&root, ns)
        .cmd(Command::RevokeCapabilityGrant {
            grant: g,
            reason: None,
        })
        .unwrap();
    store.fail_kinds(&["grant"]);
    let r = h.client(&worker, ns).cmd(Command::CreateChangePack {
        spec: PackSpec::default(),
    });
    store.fail_kinds(&[]);
    let e = r.expect_err("a storage error never authorizes a revoked grant");
    assert_eq!(e.code, ErrorCode::Internal, "{e}");
}

/// D6, revocation lookup alone (§16.4 `mutant.authority_fail_open`): the grant listing
/// succeeds and only the revocation record's read fails. A revoked grant must not authorize.
#[test]
fn d6_a_failing_revocation_lookup_never_reads_as_not_revoked() {
    let store = Arc::new(FaultyStore::new(Arc::new(
        openaevc::store::MemoryStore::new(),
    )));
    let h = Harness::build(store.clone(), FixedClock::new(EPOCH_2025), |_| {});
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let worker = h.register_key_principal(&root, ns);
    let g = h.grant(&root, ns, &worker, &["changepack.create"]);
    h.client(&root, ns)
        .cmd(Command::RevokeCapabilityGrant {
            grant: g,
            reason: None,
        })
        .unwrap();
    store.fail_gets(&["grant"]);
    let r = h.client(&worker, ns).cmd(Command::CreateChangePack {
        spec: PackSpec::default(),
    });
    store.fail_gets(&[]);
    let e = r.expect_err("a failed revocation lookup never authorizes a revoked grant");
    assert_eq!(e.code, ErrorCode::Internal, "{e}");
}

/// D6 scope item 9 (plan §7.4.1): a storage failure on the grant lookups of command admission,
/// lease renewal, evidence admission, promotion and extension registration is `INTERNAL` and
/// commits nothing. The caller's grant is valid, so a fail-open lookup would authorize (or deny
/// as an ordinary absence of authority) instead.
#[test]
fn d6_every_authority_path_fails_closed_on_storage_failure() {
    let store = Arc::new(FaultyStore::new(Arc::new(
        openaevc::store::MemoryStore::new(),
    )));
    let h = Harness::build(store.clone(), FixedClock::new(EPOCH_2025), |_| {});
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let worker = h.register_key_principal(&root, ns);
    h.grant(&root, ns, &worker, &["*"]);
    let c = h.client(&worker, ns);
    c.cmd(Command::RegisterProvider {
        provider: provider_descriptor(worker.id(), false),
    })
    .unwrap();
    let pack = h.create_pack(&worker, ns);
    let wu = h.add_work(&worker, ns, pack);
    let g = h.pack(&worker, ns, pack).generation;
    // No effect scope, so no extension is needed.
    let request = |wu| {
        let mut r = h.execution_request(pack, g, wu);
        r.allowed_resources.clear();
        r.allowed_effects.clear();
        r
    };
    let r = c
        .cmd(Command::StartExecution {
            request: request(wu),
        })
        .unwrap();
    let (exe, lease): (ExecutionId, _) = (receipt_id(&r), r.result.lease.unwrap());
    let paths: Vec<(&str, Command)> = vec![
        (
            "admission",
            Command::StartExecution {
                request: request(h.add_work(&worker, ns, pack)),
            },
        ),
        (
            "lease",
            Command::HeartbeatExecution {
                execution: exe,
                lease: lease.id,
                generation: g,
            },
        ),
        (
            "evidence",
            Command::RegisterEvidence {
                pack,
                generation: g,
                candidate: openaevc::crypto::sha256(b"candidate"),
                kind: "org.example.note".into(),
                payload: Blob {
                    media_type: "text/plain".into(),
                    data: b"x".to_vec(),
                },
                schema: None,
                sources: vec![],
                extension: None,
                payload_ref: None,
            },
        ),
        (
            "promotion",
            Command::PromoteChangePack {
                pack,
                generation: g,
            },
        ),
        (
            "registration",
            Command::RegisterExtension {
                entrypoint: "openaevc-ext-reference-kv".into(),
                artifact_digest: openaevc::crypto::sha256(b"artifact"),
                approved_host_capabilities: vec![],
                legacy_external_apply: false,
                approve_unconfined: false,
            },
        ),
    ];
    for (path, cmd) in paths {
        // `compat.v01_envelope_fail_closed`: a v0.1-negotiated request fails closed the same way
        // (or is refused for its version first); it never succeeds.
        for (listing, v01) in [(true, false), (false, false), (true, true), (false, true)] {
            let mut env = c.command_envelope(cmd.clone());
            if v01 {
                env.protocol_version = PROTOCOL_0_1;
                env = c.resign(env);
            }
            let head = store.journal_head(&ns).unwrap();
            if listing {
                store.fail_kinds(&["grant"]);
            } else {
                store.fail_gets(&["grant"]);
            }
            let r = h.rt.execute(env);
            store.fail_kinds(&[]);
            store.fail_gets(&[]);
            let e = r.expect_err(path);
            assert!(
                e.code == ErrorCode::Internal
                    || (v01 && e.code == ErrorCode::ProtocolVersionUnsupported),
                "{path} (listing={listing}, v0.1={v01}): {e}"
            );
            assert_eq!(
                store.journal_head(&ns).unwrap(),
                head,
                "{path}: nothing committed"
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------
// D7: one slow extension call stalls every Namespace.
// ---------------------------------------------------------------------------------------------

#[test]
fn known_defect_d7_query_during_extension_call() {
    let ext = Extensions::install();
    let dir = ext.dir.path().to_path_buf();
    let h = Harness::with_config(move |c| {
        c.extension_dirs = vec![dir];
        c.extension_deadline_ms = 3_000;
    });
    let other_root = Identity::generate();
    let b = h.create_namespace(&other_root);
    let root = Identity::generate();
    let a = h.create_namespace(&root);
    h.register_extension(&root, a, &ext, "conformance-fixture-slow");
    let pack = h.create_pack(&root, a);
    h.seal(&root, a, pack);
    let g = h.pack(&root, a, pack).generation;
    let slow = h
        .client(&root, a)
        .command_envelope(Command::RunVerification {
            pack,
            generation: g,
            verifier: "fixture.slow.check".into(),
            config: None,
            evidence: vec![],
            rerun_of: None,
        });
    let query = h.client(&other_root, b).query_envelope(Query::ListEvents {
        after: 0,
        limit: Some(1),
        kinds: vec![],
    });
    // Step 7h phase 6: phase-level timings (diagnostic only; the assertion is unchanged). A
    // control query before the call, and a second query right after the measured one,
    // separate a cold first query from a wait on the extension call.
    let q = || {
        h.client(&other_root, b).query_envelope(Query::ListEvents {
            after: 0,
            limit: Some(1),
            kinds: vec![],
        })
    };
    let t0 = Instant::now();
    h.rt.query(q()).expect("control query");
    let control = t0.elapsed();
    let origin = Instant::now();
    let rt = h.rt.clone();
    let t = std::thread::spawn(move || {
        let began = origin.elapsed();
        let r = rt.execute(slow);
        (began, origin.elapsed(), r.map(|_| ()).map_err(|e| e.code))
    });
    std::thread::sleep(Duration::from_millis(500));
    let start = Instant::now();
    h.rt.query(query).expect("query in another Namespace");
    let waited = start.elapsed();
    let (q1_at, q1_end) = (start - origin, origin.elapsed());
    let t1 = Instant::now();
    h.rt.query(q()).expect("second query");
    let second = t1.elapsed();
    let (began, ended, outcome) = t.join().unwrap();
    eprintln!(
        "D7 phases (ms from the call's spawn): control query {} ms before; call thread began {}, \
         measured query {}..{} ({} ms), second query {} ms, call ended {} ({outcome:?})",
        control.as_millis(),
        began.as_millis(),
        q1_at.as_millis(),
        q1_end.as_millis(),
        waited.as_millis(),
        second.as_millis(),
        ended.as_millis(),
    );
    assert!(
        waited < Duration::from_secs(1),
        "a query in another Namespace waited {waited:?} for an extension call"
    );
}

// ---------------------------------------------------------------------------------------------
// D8: pack identity never reaches authorization; constraints are refused.
// ---------------------------------------------------------------------------------------------

#[test]

fn known_defect_d8_pack_scoped_grant() {
    let h = Harness::new();
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let worker = h.register_key_principal(&root, ns);
    let a = h.create_pack(&root, ns);
    let b = h.create_pack(&root, ns);
    let mut body = h
        .sign_grant(&root, ns, worker.id(), &["changepack.abandon"], None)
        .body;
    body.constraints
        .insert("aevc.packs".into(), json!([a.to_string()]));
    let grant = openaevc::authority::sign_grant(body, root.key()).unwrap();
    h.client(&root, ns)
        .cmd(Command::IssueCapabilityGrant { grant })
        .expect("a pack-constrained grant is accepted");
    let c = h.client(&worker, ns);
    let e = c
        .cmd(Command::AbandonChangePack {
            pack: b,
            expected_generation: 1,
        })
        .expect_err("the grant does not cover pack b");
    assert_eq!(e.code, ErrorCode::Forbidden);
    c.cmd(Command::AbandonChangePack {
        pack: a,
        expected_generation: 1,
    })
    .expect("the grant covers pack a");
}

// ---------------------------------------------------------------------------------------------
// D9: no large-artifact path.
// ---------------------------------------------------------------------------------------------

#[test]
fn known_defect_d9_blob_manifest_kind() {
    serde_json::from_value::<ObjectKind>(json!("blob_manifest"))
        .expect("blob_manifest is an object kind");
    // Closure queries page (AEVC-XCH-0008).
    let digest = format!("sha256:{}", "0".repeat(64));
    serde_json::from_value::<Query>(
        json!({"type": "GetObjectClosure", "digest": digest, "limit": 10}),
    )
    .expect("closure queries accept a page limit");
}

// ---------------------------------------------------------------------------------------------
// D10: effects from unsuccessful executions are invisible to policy.
// ---------------------------------------------------------------------------------------------

#[test]
fn known_defect_d10_failed_effects_fact() {
    let (_ext, h, root, ns) = setup();
    let pack = h.create_pack(&root, ns);
    let wu = h.add_work(&root, ns, pack);
    let (exe, lease) = h.start(&root, ns, pack, wu);
    let c = h.client(&root, ns);
    c.cmd(Command::SubmitEffectProposal {
        execution: exe,
        lease: lease.id,
        effect: kv_set("a", "1"),
        idempotency_key: None,
    })
    .unwrap();
    c.cmd(Command::FailExecution {
        execution: exe,
        lease: lease.id,
        reason: "worker crashed".into(),
    })
    .unwrap();
    h.seal(&root, ns, pack);
    let decision = h.qualify(&root, ns, pack).result.digest.unwrap();
    let facts = decision_facts(&h, &root, ns, decision);
    assert_eq!(
        facts["candidate.effects.unsuccessful_execution"], 1,
        "{facts}"
    );
    assert_eq!(facts["candidate.effects.total"], 1, "{facts}");
}

// ---------------------------------------------------------------------------------------------
// D11: aggregate rows are not covered by the journal.
// ---------------------------------------------------------------------------------------------

#[test]
fn known_defect_d11_tampered_aggregate_detected() {
    let dir = tempfile::tempdir().unwrap();
    let pack = {
        let (h, _store) = Harness::sqlite_with_store(dir.path(), None);
        let root = Identity::generate();
        let ns = h.create_namespace(&root);
        (ns, h.create_pack(&root, ns))
    };
    let store = SqliteStore::open(dir.path(), SqliteOptions::default()).unwrap();
    let key = format!("{}/{}", pack.0, pack.1);
    let mut rec = store.get_aggregate("pack", &key).unwrap().unwrap().body;
    rec["state"] = json!("PROMOTED");
    store
        .tamper_aggregate_for_tests("pack", &key, Some(rec))
        .unwrap();
    drop(store);
    let store = SqliteStore::open(dir.path(), SqliteOptions::default()).unwrap();
    let e = Harness::try_build(Arc::new(store), FixedClock::new(EPOCH_2025), |_| {})
        .expect_err("startup refuses a tampered aggregate");
    assert_eq!(e.code, ErrorCode::StorageIntegrityError);
}
