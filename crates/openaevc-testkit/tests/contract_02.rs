//! D4 / contract 0.2 (AEVC-EXT-0005, AEVC-EXT-0013–0015, AEVC-POL-0009, AEVC-LIFE-0010):
//! `apply_effect` capability narrowing, host-call transcripts (recording, replay, limits,
//! access control), legacy contract-0.1 rules, external verifier invocations (INDETERMINATE,
//! explicit re-run), host-selected runners and containment, fact namespaces and remediation.

use std::path::Path;

use openaevc::extension::host::{Entrypoint, HostLimits, Runner};
use openaevc::protocol::*;
use openaevc_testkit::*;
use serde_json::{json, Value};

const BWRAP: &str = "/usr/bin/bwrap";

fn harness(ext: &Extensions, f: impl FnOnce(&mut openaevc::runtime::RuntimeConfig)) -> Harness {
    let dir = ext.dir.path().to_path_buf();
    Harness::with_config(move |c| {
        c.extension_dirs = vec![dir];
        f(c)
    })
}

fn register(
    h: &Harness,
    root: &Identity,
    ns: NamespaceId,
    ext: &Extensions,
    name: &str,
    legacy_external_apply: bool,
    approve_unconfined: bool,
) -> Result<CommandReceipt, ProtocolError> {
    h.client(root, ns).cmd(Command::RegisterExtension {
        entrypoint: Extensions::entrypoint(name),
        artifact_digest: ext.digest(name),
        approved_host_capabilities: HostCapability::ALL.to_vec(),
        legacy_external_apply,
        approve_unconfined,
    })
}

fn fixture_effect(mode: &str, key: &str) -> EffectProposal {
    EffectProposal {
        kind: format!("fixture.{mode}.set"),
        target: ResourceRef {
            kind: format!("fixture.{mode}.item"),
            locator: key.into(),
            version: None,
            extension: format!("org.openaevc.conformance.{mode}"),
        },
        payload: json!({}),
        preconditions: vec![],
        outputs: vec![],
    }
}

/// Registers the provider, creates a pack and starts an execution allowed to apply `mode`'s
/// effect kind.
fn start(
    h: &Harness,
    root: &Identity,
    ns: NamespaceId,
    mode: &str,
) -> (PackId, ExecutionId, Lease) {
    let _ = h.client(root, ns).cmd(Command::RegisterProvider {
        provider: provider_descriptor(root.id(), false),
    });
    let pack = h.create_pack(root, ns);
    let wu = h.add_work(root, ns, pack);
    let g = h.pack(root, ns, pack).generation;
    let mut req = h.execution_request(pack, g, wu);
    req.allowed_resources = vec![ResourceSelector {
        kind: format!("fixture.{mode}.item"),
        locator_prefix: None,
    }];
    req.allowed_effects = vec![format!("fixture.{mode}.set")];
    let r = h
        .client(root, ns)
        .cmd(Command::StartExecution { request: req })
        .expect("start");
    (pack, receipt_id(&r), r.result.lease.expect("lease"))
}

fn submit(
    h: &Harness,
    who: &Identity,
    ns: NamespaceId,
    exe: ExecutionId,
    lease: &Lease,
    effect: EffectProposal,
) -> Result<CommandReceipt, ProtocolError> {
    h.client(who, ns).cmd(Command::SubmitEffectProposal {
        execution: exe,
        lease: lease.id,
        effect,
        idempotency_key: None,
    })
}

fn object(h: &Harness, who: &Identity, ns: NamespaceId, d: Digest) -> Result<Value, ProtocolError> {
    h.client(who, ns).query(Query::GetObject { digest: d })
}

fn body<T: serde::de::DeserializeOwned>(v: &Value) -> T {
    serde_json::from_value(v["envelope"]["body"].clone()).expect("object body")
}

#[test]
fn apply_effect_capabilities_exclude_external_side_effects() {
    use openaevc::extension::wire::Operation;
    let op = Operation::ApplyEffect {
        effect: kv_set("a", "1"),
        prior: vec![],
    };
    assert_eq!(
        op.allowed_capabilities(),
        &[
            HostCapability::ResourceRead,
            HostCapability::ClockRead,
            HostCapability::EntropyRead
        ]
    );
}

#[test]
fn transcript_is_recorded_bound_and_replays_deterministically() {
    let ext = Extensions::install();
    let h = harness(&ext, |_| {});
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    register(
        &h,
        &root,
        ns,
        &ext,
        "conformance-fixture-transcript",
        false,
        true,
    )
    .unwrap();
    let (pack, exe, lease) = start(&h, &root, ns, "transcript");
    let effect = fixture_effect("transcript", "a");
    let r = submit(&h, &root, ns, exe, &lease, effect.clone()).unwrap();
    assert_eq!(r.result.state.as_deref(), Some("APPLIED"));
    let applied = h.pack(&root, ns, pack).candidate_effects.remove(0);
    let td = applied
        .provenance
        .host_call_transcript
        .expect("contract-0.2 apply_effect records a transcript");
    let t: HostCallTranscript = body(&object(&h, &root, ns, td).unwrap());
    assert_eq!(
        t.effect_proposal_digest,
        openaevc::crypto::digest_of(&effect).unwrap()
    );
    assert_eq!(t.execution, exe);
    assert_eq!(t.contract_version, CONTRACT_VERSION);
    let calls: Vec<(&str, &str)> = t
        .entries
        .iter()
        .map(|e| (e.call.as_str(), e.confidentiality.as_str()))
        .collect();
    assert_eq!(
        calls,
        [
            ("resource.read", "RESOURCE"),
            ("clock.now", "PUBLIC"),
            ("entropy.random", "NONCE")
        ]
    );
    // Resource content is a separate blob, never inline.
    let content: Digest = t.entries[0].response["content"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let blob: Blob = body(&object(&h, &root, ns, content).unwrap());
    assert_eq!(blob.media_type, "application/json");

    // Replay: same calls, same answers, same outcome.
    let manifest: ExtensionManifest = body(
        &object(
            &h,
            &root,
            ns,
            applied
                .provenance
                .extension
                .as_ref()
                .unwrap()
                .manifest_digest,
        )
        .unwrap(),
    );
    let ep = Entrypoint {
        program: ext.path("conformance-fixture-transcript"),
        args: vec![],
        pinned: None,
    };
    let fetch = |d: &Digest| -> Option<Vec<u8>> {
        object(&h, &root, ns, *d)
            .ok()
            .map(|v| body::<Blob>(&v).data)
    };
    let replay = |t: &HostCallTranscript| {
        openaevc::extension::replay::replay_apply_effect(
            &ep,
            &HostLimits::default(),
            &manifest,
            effect.clone(),
            vec![],
            t,
            &applied.outcome,
            &fetch,
        )
    };
    replay(&t).expect("the authorized full transcript reproduces the outcome");
    // Order mismatch, missing calls and altered answers are nondeterminism.
    let mut swapped = t.clone();
    swapped.entries.swap(1, 2);
    assert!(replay(&swapped).unwrap_err().contains("nondeterministic"));
    let mut short = t.clone();
    short.entries.pop();
    short.entry_count -= 1;
    assert!(replay(&short).unwrap_err().contains("nondeterministic"));
    let mut altered = t.clone();
    altered.entries[2].response = json!({"bytes": "AAAA"});
    assert!(replay(&altered).unwrap_err().contains("nondeterministic"));
}

/// Plan §5.3.1: the offline replayer behind `openaevc-inspect replay-effect` reads the effect,
/// its transcript and manifest from a data root, reproduces the recorded outcome, and reports a
/// recorded outcome that the transcript does not reproduce as nondeterministic.
#[test]
fn offline_replay_reproduces_the_recorded_outcome() {
    use openaevc::runtime::replay::replay_effect;
    use openaevc::store::Store;
    let ext = Extensions::install();
    let dir = tempfile::tempdir().unwrap();
    let (h, store) = Harness::sqlite_with_store(dir.path(), Some(&ext));
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    register(
        &h,
        &root,
        ns,
        &ext,
        "conformance-fixture-transcript",
        false,
        true,
    )
    .unwrap();
    let (pack, exe, lease) = start(&h, &root, ns, "transcript");
    let r = submit(
        &h,
        &root,
        ns,
        exe,
        &lease,
        fixture_effect("transcript", "a"),
    )
    .unwrap();
    let effect: EffectId = receipt_id(&r);
    let program = ext.path("conformance-fixture-transcript");
    let replay = |approve| replay_effect(&*store, &ns, pack, effect, Some(&program), approve);
    replay(true)
        .expect("runs")
        .expect("the transcript reproduces the outcome");
    assert_eq!(
        replay(false).unwrap_err().code,
        ErrorCode::InvalidArgument,
        "a native artifact needs explicit unconfined approval"
    );
    let other: EffectId = h.ids_next();
    assert_eq!(
        replay_effect(&*store, &ns, pack, other, Some(&program), true)
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    // A recorded outcome the transcript does not reproduce.
    let key = format!("{ns}/{pack}");
    let mut p = store.get_aggregate("pack", &key).unwrap().unwrap().body;
    p["candidate_effects"][0]["outcome"] = json!({"forged": true});
    store
        .tamper_aggregate_for_tests("pack", &key, Some(p))
        .unwrap();
    let why = replay(true).expect("runs").unwrap_err();
    assert!(why.contains("nondeterministic"), "{why}");
    // `extension.apply_transcript_header_mismatch`: an effect the transcript header does not
    // name is refused before anything runs.
    let mut p = store.get_aggregate("pack", &key).unwrap().unwrap().body;
    p["candidate_effects"][0]["payload"] = json!({"altered": true});
    store
        .tamper_aggregate_for_tests("pack", &key, Some(p))
        .unwrap();
    assert_eq!(
        replay(true).unwrap_err().code,
        ErrorCode::StorageIntegrityError
    );
}

/// Plan §5.3.1 (`gc.transcript_staged_orphan_swept`, `gc.transcript_reachability`): transcript
/// bytes staged by an admission that crashed before its commit are unreferenced and swept; a
/// committed transcript and its content blob survive GC, before and after promotion.
#[test]
fn transcript_bytes_are_swept_only_when_unreferenced() {
    use openaevc::store::{Failpoint, SqliteOptions, SqliteStore, Store};
    let ext = Extensions::install();
    let dir = tempfile::tempdir().unwrap();
    // Every object goes through CAS staging, none inline in the rolled-back batch.
    let store = std::sync::Arc::new(
        SqliteStore::open(
            dir.path(),
            SqliteOptions {
                inline_threshold: 0,
                ..SqliteOptions::create()
            },
        )
        .unwrap(),
    );
    let h = Harness::build(
        store.clone(),
        openaevc::core::FixedClock::new(EPOCH_2025),
        {
            let d = ext.dir.path().to_path_buf();
            move |c| c.extension_dirs = vec![d]
        },
    );
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    register(
        &h,
        &root,
        ns,
        &ext,
        "conformance-fixture-transcript",
        false,
        true,
    )
    .unwrap();
    let (pack, exe, lease) = start(&h, &root, ns, "transcript");
    let gc = || {
        store
            .collect_garbage(std::time::Duration::ZERO)
            .unwrap()
            .removed
    };
    gc();
    store.set_failpoint(Some(Failpoint::BeforeSqliteCommit));
    submit(
        &h,
        &root,
        ns,
        exe,
        &lease,
        fixture_effect("transcript", "a"),
    )
    .expect_err("crash before commit");
    store.set_failpoint(None);
    assert!(
        gc() >= 2,
        "the staged transcript and its content blob are swept"
    );
    let r = submit(
        &h,
        &root,
        ns,
        exe,
        &lease,
        fixture_effect("transcript", "a"),
    )
    .unwrap();
    let effect: EffectId = receipt_id(&r);
    let fx = h
        .pack(&root, ns, pack)
        .candidate_effects
        .into_iter()
        .find(|e| e.id == effect)
        .unwrap();
    let t = fx.provenance.host_call_transcript.expect("transcript");
    let transcript: HostCallTranscript = body(&object(&h, &root, ns, t).unwrap());
    let blob: Digest = transcript.entries[0].response["content"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let kept = |when: &str| {
        gc();
        for d in [t, blob] {
            assert!(store.has_object(&d).unwrap(), "{when}: {d} survives GC");
        }
    };
    kept("applied");
    h.client(&root, ns)
        .cmd(Command::CompleteExecution {
            execution: exe,
            lease: lease.id,
        })
        .unwrap();
    h.seal(&root, ns, pack);
    h.qualify(&root, ns, pack);
    h.promote(&root, ns, pack).unwrap();
    kept("promoted");
}

#[test]
fn transcript_and_content_need_resource_read_authority() {
    let ext = Extensions::install();
    let h = harness(&ext, |_| {});
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    register(
        &h,
        &root,
        ns,
        &ext,
        "conformance-fixture-transcript",
        false,
        true,
    )
    .unwrap();
    let (pack, exe, lease) = start(&h, &root, ns, "transcript");
    submit(
        &h,
        &root,
        ns,
        exe,
        &lease,
        fixture_effect("transcript", "a"),
    )
    .unwrap();
    let td = h.pack(&root, ns, pack).candidate_effects[0]
        .provenance
        .host_call_transcript
        .unwrap();
    let t: HostCallTranscript = body(&object(&h, &root, ns, td).unwrap());
    let content: Digest = t.entries[0].response["content"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    // object.read alone: neither the transcript nor its content blob is disclosed.
    let alice = h.register_key_principal(&root, ns);
    h.grant(&root, ns, &alice, &["object.read", "namespace.read"]);
    for d in [td, content] {
        let e = object(&h, &alice, ns, d).unwrap_err();
        assert_eq!(e.code, ErrorCode::Forbidden, "{d}");
        assert_eq!(e.missing_action.as_deref(), Some("resource.read"));
    }
    // Referencing a protected object as a payload (AEVC-XCH-0009) is refused for the same
    // reason, before anything about it (such as its kind) is revealed.
    let sealed_pack = h.create_pack(&root, ns);
    let cand = h.seal(&root, ns, sealed_pack);
    h.grant(&root, ns, &alice, &["evidence.append"]);
    for d in [td, content] {
        let e = h
            .client(&alice, ns)
            .cmd(Command::RegisterEvidence {
                pack: sealed_pack,
                generation: 1,
                candidate: cand,
                kind: "org.example.report".into(),
                payload: Blob {
                    media_type: "text/plain".into(),
                    data: vec![],
                },
                schema: None,
                sources: vec![],
                extension: None,
                payload_ref: Some(d),
            })
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::Forbidden, "{d}: {e}");
        assert_eq!(e.missing_action.as_deref(), Some("resource.read"), "{d}");
    }
    // Each denial is journaled (AEVC-AUTH-0007), attributed to alice, and names only the
    // action and code: no digest, content or resource of the protected object.
    let denials: Vec<Value> = h
        .events(&root, ns)
        .into_iter()
        .filter(|e| e["kind"] == "authorization.denied")
        .collect();
    assert_eq!(denials.len(), 4, "{denials:?}");
    for e in &denials {
        assert_eq!(e["actor"], json!(alice.id()), "{e}");
        assert_eq!(e["body"]["action"], "resource.read", "{e}");
        assert_eq!(e["body"]["code"], "FORBIDDEN", "{e}");
        let text = e.to_string();
        for secret in [
            td.to_string(),
            content.to_string(),
            "fixture.transcript".into(),
        ] {
            assert!(!text.contains(&secret), "{secret} leaked: {e}");
        }
    }
    let filtered = h
        .client(&alice, ns)
        .query(Query::GetTranscript { digest: td })
        .unwrap();
    assert_eq!(filtered["entries"][0]["redacted"], true);
    assert!(filtered["entries"][0].get("response").is_none());
    assert_eq!(filtered["entries"][1]["call"], "clock.now");
    assert!(filtered["entries"][1].get("response").is_some());
    // With resource.read over the target, everything is readable and verifies.
    let bob = h.register_key_principal(&root, ns);
    h.grant(&root, ns, &bob, &["object.read", "namespace.read"]);
    let mut g = h.sign_grant(&root, ns, bob.id(), &["resource.read"], None);
    g.body.resources = vec![ResourceSelector {
        kind: "fixture.transcript.item".into(),
        locator_prefix: None,
    }];
    let g = openaevc::authority::sign_grant(g.body, root.key()).unwrap();
    h.client(&root, ns)
        .cmd(Command::IssueCapabilityGrant { grant: g })
        .unwrap();
    let full = object(&h, &bob, ns, td).unwrap();
    let bytes = b64::decode(full["canonical"].as_str().unwrap()).unwrap();
    assert_eq!(
        openaevc::crypto::sha256(&bytes),
        td,
        "an authorized full fetch verifies against the transcript digest"
    );
    object(&h, &bob, ns, content).expect("content readable with resource.read");
}

#[test]
fn transcript_limits_roll_back() {
    let ext = Extensions::install();
    let h = harness(&ext, |_| {});
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    register(
        &h,
        &root,
        ns,
        &ext,
        "conformance-fixture-transcript-greedy",
        false,
        true,
    )
    .unwrap();
    let (pack, exe, lease) = start(&h, &root, ns, "transcript-greedy");
    let e = submit(
        &h,
        &root,
        ns,
        exe,
        &lease,
        fixture_effect("transcript-greedy", "a"),
    )
    .unwrap_err();
    assert_eq!(e.code, ErrorCode::ResourceLimit, "{e}");
    assert!(h.pack(&root, ns, pack).candidate_effects.is_empty());
}

#[test]
fn apply_effect_never_gets_process_execute_without_legacy_approval() {
    let ext = Extensions::install();
    let h = harness(&ext, |_| {});
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    // Contract 0.2: process.execute from apply_effect is denied; the approval is refused.
    let e = register(
        &h,
        &root,
        ns,
        &ext,
        "conformance-fixture-transcript-proc",
        true,
        true,
    )
    .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument);
    register(
        &h,
        &root,
        ns,
        &ext,
        "conformance-fixture-transcript-proc",
        false,
        true,
    )
    .unwrap();
    let (pack, exe, lease) = start(&h, &root, ns, "transcript-proc");
    let e = submit(
        &h,
        &root,
        ns,
        exe,
        &lease,
        fixture_effect("transcript-proc", "a"),
    )
    .unwrap_err();
    assert_eq!(e.code, ErrorCode::ExtensionFailed);
    assert_eq!(e.extension_error.unwrap().code, "denied");
    assert!(h.pack(&root, ns, pack).candidate_effects.is_empty());

    // Contract 0.1 without approval: the same narrowing.
    let root = Identity::generate();
    let ns2 = h.create_namespace(&root);
    register(
        &h,
        &root,
        ns2,
        &ext,
        "conformance-fixture-legacy-0-1",
        false,
        true,
    )
    .unwrap();
    let (_, exe, lease) = start(&h, &root, ns2, "legacy-0-1");
    let e = submit(
        &h,
        &root,
        ns2,
        exe,
        &lease,
        fixture_effect("legacy-0-1", "a"),
    )
    .unwrap_err();
    assert_eq!(e.extension_error.unwrap().code, "denied");

    // Contract 0.1 with explicit approval: allowed, recorded and labelled.
    let root = Identity::generate();
    let ns3 = h.create_namespace(&root);
    let r = register(
        &h,
        &root,
        ns3,
        &ext,
        "conformance-fixture-legacy-0-1",
        true,
        true,
    )
    .unwrap();
    assert!(r.result.digest.is_some());
    let (pack, exe, lease) = start(&h, &root, ns3, "legacy-0-1");
    submit(
        &h,
        &root,
        ns3,
        exe,
        &lease,
        fixture_effect("legacy-0-1", "a"),
    )
    .unwrap();
    let fx = h.pack(&root, ns3, pack).candidate_effects.remove(0);
    assert!(fx.provenance.legacy_external_apply);
    assert!(fx.provenance.host_call_transcript.is_none());
    let registered = h
        .events(&root, ns3)
        .into_iter()
        .find(|e| e["kind"] == "extension.registered")
        .unwrap();
    assert_eq!(registered["body"]["legacy_external_apply"], true);
    assert_eq!(registered["body"]["contract"], "0.1.0");
}

fn sealed(h: &Harness, root: &Identity, ns: NamespaceId) -> PackId {
    let pack = h.create_pack(root, ns);
    h.seal(root, ns, pack);
    pack
}

fn verify(
    h: &Harness,
    root: &Identity,
    ns: NamespaceId,
    pack: PackId,
    verifier: &str,
    config: Value,
    rerun_of: Option<String>,
) -> Result<CommandReceipt, ProtocolError> {
    let g = h.pack(root, ns, pack).generation;
    h.client(root, ns).cmd(Command::RunVerification {
        pack,
        generation: g,
        verifier: verifier.into(),
        config: Some(config),
        evidence: vec![],
        rerun_of,
    })
}

#[test]
fn external_verifier_failure_after_spawn_is_indeterminate_and_never_auto_retried() {
    let ext = Extensions::install();
    let dir = tempfile::tempdir().unwrap();
    let (h, store) = Harness::sqlite_with_store(dir.path(), Some(&ext));
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    register(
        &h,
        &root,
        ns,
        &ext,
        "conformance-fixture-marker",
        false,
        true,
    )
    .unwrap();
    let pack = sealed(&h, &root, ns);
    let marker = dir.path().join("side-effect");
    // The pre-spawn record cannot be committed: nothing runs, nothing is recorded.
    store.set_failpoint(Some(openaevc::store::Failpoint::BeforeSqliteCommit));
    let e = verify(
        &h,
        &root,
        ns,
        pack,
        "fixture.marker.check",
        json!({"marker": marker.to_str().unwrap()}),
        None,
    );
    store.set_failpoint(None);
    assert!(e.is_err());
    assert!(
        !marker.exists(),
        "no process is spawned before its invocation is durable"
    );
    assert!(!h
        .events(&root, ns)
        .iter()
        .any(|e| e["kind"] == "extension.invocation_started"));
    // The extension performs its side effect, then the command fails: INDETERMINATE.
    let config = json!({"marker": marker.to_str().unwrap()});
    let crash = json!({"marker": marker.to_str().unwrap(), "crash": true});
    let e = verify(&h, &root, ns, pack, "fixture.marker.check", crash, None).unwrap_err();
    assert_eq!(e.code, ErrorCode::ExtensionFailed);
    // The external side effect happened; protocol state did not change; the outcome is
    // recorded as INDETERMINATE, never as a result.
    assert!(
        marker.exists(),
        "the extension's side effect survived the rollback"
    );
    let events = h.events(&root, ns);
    let kinds: Vec<&str> = events.iter().filter_map(|e| e["kind"].as_str()).collect();
    assert!(kinds.contains(&"extension.invocation_started"));
    assert!(kinds.contains(&"extension.invocation_indeterminate"));
    assert!(!kinds.contains(&"verification.completed"));
    let id = events
        .iter()
        .find(|e| e["kind"] == "extension.invocation_indeterminate")
        .unwrap()["body"]["invocation"]
        .as_str()
        .unwrap()
        .to_owned();
    // AEVC-QRY-0007: the unknown external outcome is reported as such, never as success,
    // failure or cancellation.
    let op = |inv: &str| {
        h.client(&root, ns)
            .query(Query::GetOperationStatus {
                request: None,
                caller: None,
                execution: None,
                invocation: Some(inv.into()),
            })
            .unwrap()
    };
    let s = op(&id);
    assert_eq!(s["status"], "INDETERMINATE");
    assert_eq!(s["outcome_known"], false);
    assert_eq!(s["reconciliation_required"], true);
    assert_eq!(s["invocation"]["latest_for_subject"], id.as_str());
    // No implicit re-run: an explicit rerun_of naming the indeterminate invocation is required.
    let e = verify(
        &h,
        &root,
        ns,
        pack,
        "fixture.marker.check",
        config.clone(),
        None,
    )
    .unwrap_err();
    assert_eq!(e.code, ErrorCode::Conflict);
    let e = verify(
        &h,
        &root,
        ns,
        pack,
        "fixture.marker.check",
        config.clone(),
        Some("inv_unknown".into()),
    )
    .unwrap_err();
    assert_eq!(e.code, ErrorCode::Conflict);
    let r = verify(
        &h,
        &root,
        ns,
        pack,
        "fixture.marker.check",
        config.clone(),
        Some(id.clone()),
    )
    .unwrap();
    let v: VerificationResult = body(
        &h.client(&root, ns)
            .query(Query::GetVerification {
                digest: r.result.digest.unwrap(),
            })
            .unwrap(),
    );
    let inv = v.provenance.invocation.unwrap();
    assert_eq!(inv.rerun_of.as_deref(), Some(id.as_str()));
    let s = op(&inv.invocation_id);
    assert_eq!(s["status"], "COMPLETED");
    assert_eq!(s["outcome_known"], true);
    assert_eq!(
        s["invocation"]["result"],
        serde_json::to_value(r.result.digest.unwrap()).unwrap()
    );
    assert_eq!(
        s["invocation"]["rerun_history"][0]["invocation"],
        id.as_str()
    );
    assert_eq!(
        s["invocation"]["rerun_history"][0]["state"],
        "INDETERMINATE"
    );
    // The indeterminate record is kept; only the subject's latest invocation moved on.
    let s = op(&id);
    assert_eq!(s["status"], "INDETERMINATE");
    assert_eq!(
        s["invocation"]["latest_for_subject"],
        inv.invocation_id.as_str()
    );
    assert_eq!(inv.side_effect_class, SideEffectClass::External);
    assert_eq!(inv.runner, "unconfined-native");
    assert!(inv
        .granted_capabilities
        .contains(&HostCapability::ProcessExecute));
    // The run succeeds but its command fails at commit: also INDETERMINATE, no result.
    std::fs::remove_file(&marker).unwrap();
    let ns2 = {
        let r2 = Identity::generate();
        let ns2 = h.create_namespace(&r2);
        register(
            &h,
            &r2,
            ns2,
            &ext,
            "conformance-fixture-marker",
            false,
            true,
        )
        .unwrap();
        let pack2 = sealed(&h, &r2, ns2);
        // Skip the pre-spawn record's commit; fail the command's own commit, and keep failing
        // (as a crashed store would), so the INDETERMINATE record cannot be written either.
        store.set_failpoint_after(Some(openaevc::store::Failpoint::BeforeSqliteCommit), 1);
        let e = verify(
            &h,
            &r2,
            ns2,
            pack2,
            "fixture.marker.check",
            config.clone(),
            None,
        );
        store.set_failpoint(None);
        assert!(e.is_err());
        assert!(!h
            .events(&r2, ns2)
            .iter()
            .any(|e| e["kind"] == "extension.invocation_indeterminate"));
        // Startup recovery marks the invocation left STARTED as INDETERMINATE.
        drop(h);
        drop(store);
        let (h2, _) = Harness::sqlite_with_store(dir.path(), Some(&ext));
        let h = h2;
        assert!(
            marker.exists(),
            "the side effect happened before the failed commit"
        );
        let kinds: Vec<String> = h
            .events(&r2, ns2)
            .iter()
            .filter_map(|e| e["kind"].as_str().map(str::to_owned))
            .collect();
        assert!(kinds
            .iter()
            .any(|k| k == "extension.invocation_indeterminate"));
        assert!(!kinds.iter().any(|k| k == "verification.completed"));
        let swept = h
            .events(&r2, ns2)
            .into_iter()
            .find(|e| e["kind"] == "extension.invocation_indeterminate")
            .unwrap();
        assert_eq!(swept["body"]["reason"], "runtime restarted");
        ns2
    };
    let _ = ns2;
}

#[test]
fn runner_policy_fails_closed_without_fallback() {
    let ext = Extensions::install();
    // A Namespace host requiring confinement for verify, on an unconfined runner.
    let h = harness(&ext, |c| c.confinement_required = vec!["verify".into()]);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    register(
        &h,
        &root,
        ns,
        &ext,
        "conformance-fixture-well-behaved",
        false,
        true,
    )
    .unwrap();
    let pack = sealed(&h, &root, ns);
    let e = verify(
        &h,
        &root,
        ns,
        pack,
        "fixture.well-behaved.check",
        json!({}),
        None,
    )
    .unwrap_err();
    assert_eq!(e.code, ErrorCode::SandboxUnavailable);
    // Unconfined execution needs the registration's explicit approval.
    let h = harness(&ext, |_| {});
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    register(
        &h,
        &root,
        ns,
        &ext,
        "conformance-fixture-well-behaved",
        false,
        false,
    )
    .unwrap();
    let pack = sealed(&h, &root, ns);
    let e = verify(
        &h,
        &root,
        ns,
        pack,
        "fixture.well-behaved.check",
        json!({}),
        None,
    )
    .unwrap_err();
    assert_eq!(e.code, ErrorCode::SandboxUnavailable);
    // An update never inherits approval: approved, then re-registered without it, it stops
    // running; both decisions are on the journal.
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let name = "conformance-fixture-well-behaved";
    register(&h, &root, ns, &ext, name, false, true).unwrap();
    let pack = sealed(&h, &root, ns);
    verify(
        &h,
        &root,
        ns,
        pack,
        "fixture.well-behaved.check",
        json!({}),
        None,
    )
    .expect("approved registration runs");
    register(&h, &root, ns, &ext, name, false, false).unwrap();
    let pack = sealed(&h, &root, ns);
    let e = verify(
        &h,
        &root,
        ns,
        pack,
        "fixture.well-behaved.check",
        json!({}),
        None,
    )
    .unwrap_err();
    assert_eq!(e.code, ErrorCode::SandboxUnavailable, "{e}");
    let approvals: Vec<Value> = h
        .events(&root, ns)
        .into_iter()
        .filter(|e| e["kind"] == "extension.registered")
        .map(|e| e["body"]["approve_unconfined"].clone())
        .collect();
    assert_eq!(approvals, vec![json!(true), json!(false)]);
    // A misconfigured confining runner refuses to start, never falls back.
    let dir = ext.dir.path().to_path_buf();
    let store = std::sync::Arc::new(openaevc::store::MemoryStore::new());
    let e = Harness::try_build(
        store,
        openaevc::core::FixedClock::new(EPOCH_2025),
        move |c| {
            c.extension_dirs = vec![dir];
            c.extension_runner = Runner::Bubblewrap {
                program: "/nonexistent/bwrap".into(),
            };
        },
    )
    .unwrap_err();
    assert_eq!(e.code, ErrorCode::SandboxUnavailable);
}

#[test]
fn bubblewrap_runner_confines_and_makes_side_effect_free_verifiers() {
    if !Path::new(BWRAP).exists() {
        eprintln!("NOT_EXERCISED: {BWRAP} is not installed");
        return;
    }
    let ext = Extensions::install();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let facts = |h: &Harness, root: &Identity, ns: NamespaceId, pack: PackId| {
        let r = verify(
            h,
            root,
            ns,
            pack,
            "fixture.escape.check",
            json!({"port": port}),
            None,
        )
        .unwrap();
        let v: VerificationResult = body(
            &h.client(root, ns)
                .query(Query::GetVerification {
                    digest: r.result.digest.unwrap(),
                })
                .unwrap(),
        );
        v
    };
    // Unconfined: the process can write its directory and reach the loopback network.
    let h = harness(&ext, |_| {});
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    register(
        &h,
        &root,
        ns,
        &ext,
        "conformance-fixture-escape",
        false,
        true,
    )
    .unwrap();
    let pack = sealed(&h, &root, ns);
    let open = facts(&h, &root, ns, pack);
    assert_eq!(
        open.facts["org.openaevc.conformance.escape.wrote_dir"],
        FactValue::Bool(true)
    );
    assert_eq!(
        open.facts["org.openaevc.conformance.escape.network"],
        FactValue::Bool(true)
    );
    // Bubblewrap: neither; the run is recorded as side-effect free (no invocation journal).
    let h = harness(&ext, |c| {
        c.extension_runner = Runner::Bubblewrap {
            program: BWRAP.into(),
        };
        c.confinement_required = vec!["verify".into(), "apply_effect".into()];
    });
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    register(
        &h,
        &root,
        ns,
        &ext,
        "conformance-fixture-escape",
        false,
        false,
    )
    .unwrap();
    let pack = sealed(&h, &root, ns);
    let boxed = facts(&h, &root, ns, pack);
    assert_eq!(
        boxed.facts["org.openaevc.conformance.escape.wrote_dir"],
        FactValue::Bool(false)
    );
    assert_eq!(
        boxed.facts["org.openaevc.conformance.escape.network"],
        FactValue::Bool(false)
    );
    let inv = boxed.provenance.invocation.unwrap();
    assert_eq!(inv.runner, "linux-bwrap");
    assert_eq!(inv.side_effect_class, SideEffectClass::None);
    assert!(!h
        .events(&root, ns)
        .iter()
        .any(|e| e["kind"] == "extension.invocation_started"));
    // The reference kv flow works confined (contract-0.2 apply_effect transcripts included).
    h.setup_kv(&root, ns, &ext);
    let (_, _) = h.promote_new(&root, ns, vec![kv_set("a", "1")]);
}

#[test]
fn contract_0_2_fact_namespaces_may_not_overlap() {
    let ext = Extensions::install();
    let h = harness(&ext, |_| {});
    for order in [
        [
            "conformance-fixture-fact-forger",
            "conformance-fixture-fact-ns",
        ],
        [
            "conformance-fixture-fact-ns",
            "conformance-fixture-fact-forger",
        ],
    ] {
        let root = Identity::generate();
        let ns = h.create_namespace(&root);
        register(&h, &root, ns, &ext, order[0], false, true).unwrap();
        let e = register(&h, &root, ns, &ext, order[1], false, true).unwrap_err();
        assert_eq!(e.code, ErrorCode::Conflict, "{order:?}: {e}");
    }
    // The declared namespace (not the ID) owns the extension's facts.
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    register(
        &h,
        &root,
        ns,
        &ext,
        "conformance-fixture-fact-ns",
        false,
        true,
    )
    .unwrap();
    let pack = sealed(&h, &root, ns);
    let r = verify(
        &h,
        &root,
        ns,
        pack,
        "fixture.fact-ns.check",
        json!({}),
        None,
    )
    .unwrap();
    assert_eq!(r.result.state.as_deref(), Some("PASS"));
}

#[test]
fn remediation_status_requires_the_echoed_runtime_subject() {
    let ext = Extensions::install();
    let h = harness(&ext, |_| {});
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, &ext);
    register(
        &h,
        &root,
        ns,
        &ext,
        "conformance-fixture-remediator",
        false,
        true,
    )
    .unwrap();
    let gate: PolicyDocument = serde_json::from_value(json!({
        "name": "org.example.remediation",
        "rules": [{"id": "clean-or-remediated", "expr": {"any": [
            {"eq": {"fact": "candidate.effects.unsuccessful_execution", "value": 0}},
            {"eq": {"fact": "candidate.remediation.fixture.remediator.check.status", "value": "PASS"}}
        ]}}]
    }))
    .unwrap();
    h.client(&root, ns)
        .cmd(Command::RegisterPolicy {
            document: gate,
            mandatory: true,
        })
        .unwrap();
    // A failed execution leaves its effect; a later execution compensates.
    let pack = h.create_pack(&root, ns);
    let wu = h.add_work(&root, ns, pack);
    let (exe, lease) = h.start(&root, ns, pack, wu);
    let c = h.client(&root, ns);
    submit(&h, &root, ns, exe, &lease, kv_set("a", "1")).unwrap();
    c.cmd(Command::FailExecution {
        execution: exe,
        lease: lease.id,
        reason: "crashed".into(),
    })
    .unwrap();
    h.run(
        &root,
        ns,
        pack,
        &mut ScriptedHarness {
            effects: vec![kv_delete("a")],
        },
    );
    h.seal(&root, ns, pack);
    let status = |h: &Harness| -> Option<Value> {
        let d = h.qualify(&root, ns, pack).result.digest.unwrap();
        let f = h
            .client(&root, ns)
            .query(Query::GetPolicyDecision { digest: d })
            .unwrap()["envelope"]["body"]["facts"]
            .clone();
        f.get("candidate.remediation.fixture.remediator.check.status")
            .cloned()
    };
    assert_eq!(status(&h), None, "no remediation yet: denied");
    // An unrelated PASS does not count.
    h.verify(
        &root,
        ns,
        pack,
        "kv.expect",
        json!({"key": "a", "absent": true}),
    )
    .unwrap();
    assert_eq!(status(&h), None);
    // A forged echo does not count.
    verify(
        &h,
        &root,
        ns,
        pack,
        "fixture.remediator.check",
        json!({"echo": "wrong"}),
        None,
    )
    .unwrap();
    assert_eq!(status(&h), None);
    assert_eq!(h.pack(&root, ns, pack).state, PackState::Sealed);
    // The echoed runtime subject does.
    verify(
        &h,
        &root,
        ns,
        pack,
        "fixture.remediator.check",
        json!({"echo": "right"}),
        None,
    )
    .unwrap();
    assert_eq!(status(&h), Some(json!("PASS")));
    assert_eq!(h.pack(&root, ns, pack).state, PackState::Qualified);
    // A reopen makes it historical: the new candidate has no remediation status.
    let g = h.pack(&root, ns, pack).generation;
    h.client(&root, ns)
        .cmd(Command::ReopenChangePack {
            pack,
            expected_generation: g,
            baseline_context: None,
        })
        .unwrap();
    h.seal(&root, ns, pack);
    assert_eq!(status(&h), None);
}

/// ADR 0041 (owner decision 2026-12-13): an absent or INDETERMINATE verification records no
/// status fact. A positive rule (`eq PASS`) is then unsatisfied and the decision is `DENY` with
/// the rule recorded, while `ne FAIL` holds: `ne FAIL` is not proof of PASS (v0.1 semantics,
/// kept). Only a genuine PASS satisfies the positive rule.
#[test]
fn absent_and_indeterminate_verification_satisfy_ne_fail_but_never_eq_pass() {
    let ext = Extensions::install();
    let dir = tempfile::tempdir().unwrap();
    let (h, _store) = Harness::sqlite_with_store(dir.path(), Some(&ext));
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    register(
        &h,
        &root,
        ns,
        &ext,
        "conformance-fixture-marker",
        false,
        true,
    )
    .unwrap();
    const FACT: &str = "verification.fixture.marker.check.status";
    let gate: PolicyDocument = serde_json::from_value(json!({
        "name": "org.example.acceptance",
        "rules": [
            {"id": "passed", "expr": {"eq": {"fact": FACT, "value": "PASS"}}},
            {"id": "not-failed", "expr": {"ne": {"fact": FACT, "value": "FAIL"}}}
        ]
    }))
    .unwrap();
    h.client(&root, ns)
        .cmd(Command::RegisterPolicy {
            document: gate,
            mandatory: true,
        })
        .unwrap();
    let pack = sealed(&h, &root, ns);
    let decide = || -> PolicyDecision {
        let d = h.qualify(&root, ns, pack).result.digest.unwrap();
        serde_json::from_value(
            h.client(&root, ns)
                .query(Query::GetPolicyDecision { digest: d })
                .unwrap()["envelope"]["body"]
                .clone(),
        )
        .unwrap()
    };
    let rule = |d: &PolicyDecision, id: &str| d.rules.iter().find(|r| r.rule == id).unwrap().passed;
    let marker = dir.path().join("side-effect");

    // Absent: the verifier never ran.
    let d = decide();
    assert!(!d.facts.contains_key(FACT));
    assert_eq!(d.outcome, DecisionOutcome::Deny);
    assert!(
        !rule(&d, "passed"),
        "an absent fact never satisfies eq PASS"
    );
    assert!(rule(&d, "not-failed"), "ne FAIL holds on an absent fact");

    // INDETERMINATE: the external invocation's outcome is unknown; no result, no fact.
    let crash = json!({"marker": marker.to_str().unwrap(), "crash": true});
    let e = verify(&h, &root, ns, pack, "fixture.marker.check", crash, None).unwrap_err();
    assert_eq!(e.code, ErrorCode::ExtensionFailed);
    assert!(h
        .events(&root, ns)
        .iter()
        .any(|e| e["kind"] == "extension.invocation_indeterminate"));
    let d = decide();
    assert!(!d.facts.contains_key(FACT));
    assert_eq!(d.outcome, DecisionOutcome::Deny);
    assert!(!rule(&d, "passed"));
    assert!(rule(&d, "not-failed"), "ne FAIL is not proof of PASS");

    // A genuine PASS satisfies both rules.
    let id = h
        .events(&root, ns)
        .iter()
        .find(|e| e["kind"] == "extension.invocation_indeterminate")
        .unwrap()["body"]["invocation"]
        .as_str()
        .unwrap()
        .to_owned();
    let ok = json!({"marker": marker.to_str().unwrap()});
    verify(&h, &root, ns, pack, "fixture.marker.check", ok, Some(id)).unwrap();
    let d = decide();
    assert_eq!(d.facts.get(FACT), Some(&FactValue::Text("PASS".into())));
    assert_eq!(d.outcome, DecisionOutcome::Allow);
    assert!(rule(&d, "passed") && rule(&d, "not-failed"));
}
