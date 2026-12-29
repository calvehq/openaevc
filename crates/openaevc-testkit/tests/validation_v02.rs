//! Independent negative validation of the D1, D5, D6, D8 and D10 fixes through the public API
//! (plan §16, item 5 of the review). Each test targets a path the per-defect reproductions do not.

use openaevc::protocol::*;
use openaevc_testkit::*;
use serde_json::json;

fn setup() -> (Extensions, Harness, Identity, NamespaceId) {
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, &ext);
    (ext, h, root, ns)
}

fn sealed_with(
    h: &Harness,
    root: &Identity,
    ns: NamespaceId,
    effects: Vec<EffectProposal>,
) -> PackId {
    let pack = h.create_pack(root, ns);
    if !effects.is_empty() {
        h.run(root, ns, pack, &mut ScriptedHarness { effects });
    }
    h.seal(root, ns, pack);
    pack
}

/// D5 / AEVC-POL-0008: a fact accepted while its producer owned it is re-attributed when a more
/// specific extension registers later; qualification then refuses rather than letting the old
/// producer speak for the new namespace.
#[test]
fn preexisting_facts_lose_ownership_to_a_later_more_specific_registration() {
    let (ext, h, root, ns) = setup();
    h.register_extension(&root, ns, &ext, "conformance-fixture-fact-forger");
    let pack = sealed_with(&h, &root, ns, vec![]);
    let nested = "org.openaevc.conformance.fact-forger.nested.status";
    h.verify(
        &root,
        ns,
        pack,
        "fixture.fact-forger.check",
        json!({"facts": {nested: "PASS"}}),
    )
    .expect("accepted while fact-forger owns the namespace");
    assert_eq!(
        h.qualify(&root, ns, pack).result.state.as_deref(),
        Some("QUALIFIED")
    );
    h.register_extension(&root, ns, &ext, "conformance-fixture-fact-forger-nested");
    let g = h.pack(&root, ns, pack).generation;
    let e = h
        .client(&root, ns)
        .cmd(Command::RefreshQualification {
            pack,
            generation: g,
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::EvidenceInvalid, "{e}");
    assert!(e.message.contains("FACT_NAMESPACE_OWNER"), "{e}");
    // Promotion re-checks and refuses too.
    assert_ne!(
        h.client(&root, ns)
            .cmd(Command::PromoteChangePack {
                pack,
                generation: g
            })
            .err()
            .map(|e| e.code),
        None
    );
}

/// D5: an output with one bad fact records nothing at all — not the good facts, not evidence.
#[test]
fn a_refused_output_records_nothing() {
    let (ext, h, root, ns) = setup();
    h.register_extension(&root, ns, &ext, "conformance-fixture-fact-forger");
    let pack = sealed_with(&h, &root, ns, vec![]);
    let before = h.events(&root, ns).len();
    let e = h
        .verify(
            &root,
            ns,
            pack,
            "fixture.fact-forger.check",
            json!({"facts": {"org.openaevc.conformance.fact-forger.ok": 1, "evidence.x.count": 3}}),
        )
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::ExtensionFailed);
    // Only the denial-free failure path: no verification, evidence or fact event was appended
    // beyond the external-invocation journal entries.
    let new: Vec<String> = h.events(&root, ns)[before..]
        .iter()
        .filter_map(|e| e["kind"].as_str().map(str::to_owned))
        .collect();
    assert!(
        new.iter().all(|k| k.starts_with("extension.invocation_")),
        "{new:?}"
    );
}

/// D1 / AEVC-LIFE-0001: two writers racing the same expected generation — exactly one wins and
/// the carried effects are neither lost nor duplicated.
#[test]
fn generation_race_has_one_winner_and_keeps_effects() {
    let (_ext, h, root, ns) = setup();
    let pack = sealed_with(&h, &root, ns, vec![kv_set("a", "1")]);
    let g = h.pack(&root, ns, pack).generation;
    let c = h.client(&root, ns);
    let a = c.cmd(Command::ReopenChangePack {
        pack,
        expected_generation: g,
        baseline_context: None,
    });
    let b = c.cmd(Command::ReopenChangePack {
        pack,
        expected_generation: g,
        baseline_context: None,
    });
    assert!(a.is_ok());
    assert_eq!(b.unwrap_err().code, ErrorCode::StaleGeneration);
    let p = h.pack(&root, ns, pack);
    assert_eq!(p.generation, g + 1);
    assert_eq!(p.candidate_effects.len(), 1);
    // An execution admitted at the old generation can no longer add effects.
    let e = c
        .cmd(Command::SealChangePack {
            pack,
            expected_generation: g,
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::StaleGeneration);
}

/// D1: a revoked grant in the *middle* of a delegation chain invalidates carried effects.
#[test]
fn revocation_of_a_delegating_grant_blocks_seal() {
    let (_ext, h, root, ns) = setup();
    let mid = h.register_key_principal(&root, ns);
    let leaf = h.register_key_principal(&root, ns);
    let mut parent = h.sign_grant(
        &root,
        ns,
        mid.id(),
        &[
            "changepack.*",
            "execution.start",
            "observation.append",
            "kv.write",
            "namespace.read",
            "grant.issue",
        ],
        None,
    );
    parent.body.delegation_depth = 1;
    let parent_id = parent.body.id;
    let parent = openaevc::authority::sign_grant(parent.body, root.key()).unwrap();
    let pd = h
        .client(&root, ns)
        .cmd(Command::IssueCapabilityGrant { grant: parent })
        .unwrap()
        .result
        .digest
        .unwrap();
    let mut child = h.sign_grant(
        &mid,
        ns,
        leaf.id(),
        &[
            "changepack.*",
            "execution.start",
            "observation.append",
            "kv.write",
            "namespace.read",
        ],
        Some(pd),
    );
    child.body.delegation_depth = 0;
    let child = openaevc::authority::sign_grant(child.body, mid.key()).unwrap();
    h.client(&mid, ns)
        .cmd(Command::IssueCapabilityGrant { grant: child })
        .unwrap();
    let pack = h.create_pack(&leaf, ns);
    h.run(
        &leaf,
        ns,
        pack,
        &mut ScriptedHarness {
            effects: vec![kv_set("a", "1")],
        },
    );
    h.client(&root, ns)
        .cmd(Command::RevokeCapabilityGrant {
            grant: parent_id,
            reason: None,
        })
        .unwrap();
    let g = h.pack(&root, ns, pack).generation;
    let e = h
        .client(&root, ns)
        .cmd(Command::SealChangePack {
            pack,
            expected_generation: g,
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::CapabilityRevoked);
}

/// D8 / AEVC-CAP-0009: a pack-scoped worker grant covers execution commands only on its pack;
/// a delegated child may narrow but never widen the set.
#[test]
fn pack_scoped_grants_on_execution_commands_and_delegation() {
    let (_ext, h, root, ns) = setup();
    let a = h.create_pack(&root, ns);
    let b = h.create_pack(&root, ns);
    let worker = h.register_key_principal(&root, ns);
    let mut body = h
        .sign_grant(
            &root,
            ns,
            worker.id(),
            &["execution.start", "kv.write"],
            None,
        )
        .body;
    let mut set = vec![a.to_string(), b.to_string()];
    set.sort();
    body.constraints
        .insert("aevc.packs".into(), json!([a.to_string()]));
    let g = openaevc::authority::sign_grant(body, root.key()).unwrap();
    let gd = h
        .client(&root, ns)
        .cmd(Command::IssueCapabilityGrant { grant: g })
        .unwrap()
        .result
        .digest
        .unwrap();
    let wa = h.add_work(&root, ns, a);
    let wb = h.add_work(&root, ns, b);
    let ga = h.pack(&root, ns, a).generation;
    let gb = h.pack(&root, ns, b).generation;
    let c = h.client(&worker, ns);
    let e = c
        .cmd(Command::StartExecution {
            request: h.execution_request(b, gb, wb),
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Forbidden);
    c.cmd(Command::StartExecution {
        request: h.execution_request(a, ga, wa),
    })
    .expect("pack a is in the grant's set");
    // Delegation (grant.issue is not pack-addressed, so it comes from a separate grant): a child
    // naming a pack outside the parent's set is refused; a subset is accepted.
    h.grant(&root, ns, &worker, &["grant.issue"]);
    let other = h.register_key_principal(&root, ns);
    let mut child = h
        .sign_grant(&worker, ns, other.id(), &["execution.start"], Some(gd))
        .body;
    child.delegation_depth = 0;
    child.constraints.insert("aevc.packs".into(), json!(set));
    let child = openaevc::authority::sign_grant(child, worker.key()).unwrap();
    let e = c
        .cmd(Command::IssueCapabilityGrant { grant: child })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Forbidden);
    assert!(e.message.contains("widens"), "{e}");
    let mut narrower = h
        .sign_grant(&worker, ns, other.id(), &["execution.start"], Some(gd))
        .body;
    narrower.delegation_depth = 0;
    narrower
        .constraints
        .insert("aevc.packs".into(), json!([a.to_string()]));
    let narrower = openaevc::authority::sign_grant(narrower, worker.key()).unwrap();
    c.cmd(Command::IssueCapabilityGrant { grant: narrower })
        .expect("a child with the same (or a narrower) pack set is valid");
    // A constrained grant never authorizes a check without a pack.
    assert_eq!(
        c.cmd(Command::CreateChangePack {
            spec: PackSpec::default()
        })
        .unwrap_err()
        .code,
        ErrorCode::Forbidden
    );
}

/// D10 / AEVC-LIFE-0009: cancelled and lost executions count as unsuccessful; their effects stay.
#[test]
fn cancelled_and_lost_executions_count_as_unsuccessful() {
    let (_ext, h, root, ns) = setup();
    let pack = h.create_pack(&root, ns);
    let c = h.client(&root, ns);
    // Cancelled after one effect.
    let wu = h.add_work(&root, ns, pack);
    let (exe, lease) = h.start(&root, ns, pack, wu);
    c.cmd(Command::SubmitEffectProposal {
        execution: exe,
        lease: lease.id,
        effect: kv_set("a", "1"),
        idempotency_key: None,
    })
    .unwrap();
    c.cmd(Command::CancelExecution {
        execution: exe,
        reason: None,
    })
    .unwrap();
    // Lost after one effect.
    let wu = h.add_work(&root, ns, pack);
    let (exe, lease) = h.start(&root, ns, pack, wu);
    c.cmd(Command::SubmitEffectProposal {
        execution: exe,
        lease: lease.id,
        effect: kv_set("b", "1"),
        idempotency_key: None,
    })
    .unwrap();
    h.clock.advance_millis(h.rt.config().lease_ms as i64 * 3);
    h.rt.tick().unwrap();
    // One successful execution.
    h.run(
        &root,
        ns,
        pack,
        &mut ScriptedHarness {
            effects: vec![kv_set("c", "1")],
        },
    );
    h.seal(&root, ns, pack);
    let d = h.qualify(&root, ns, pack).result.digest.unwrap();
    let f = &h
        .client(&root, ns)
        .query(Query::GetPolicyDecision { digest: d })
        .unwrap()["envelope"]["body"]["facts"];
    assert_eq!(f["candidate.effects.total"], 3, "{f}");
    assert_eq!(f["candidate.effects.unsuccessful_execution"], 2, "{f}");
}

/// Plan §6.2.3 (`lifecycle.carry_forward_expired_grant_ok`): a grant that expires *after* an
/// effect's admission does not withdraw it. Expiry is time passing, not revocation: the pack still
/// seals and qualifies, although the worker can no longer act.
#[test]
fn a_grant_expiring_after_admission_keeps_the_effect() {
    let (_ext, h, root, ns) = setup();
    let worker = h.register_key_principal(&root, ns);
    let mut g = h.sign_grant(
        &root,
        ns,
        worker.id(),
        &[
            "changepack.*",
            "execution.start",
            "observation.append",
            "kv.write",
            "namespace.read",
        ],
        None,
    );
    g.body.expires_at = openaevc::core::Clock::now(&h.clock).plus_millis(60_000);
    let g = openaevc::authority::sign_grant(g.body, root.key()).unwrap();
    h.client(&root, ns)
        .cmd(Command::IssueCapabilityGrant { grant: g })
        .unwrap();
    let pack = h.create_pack(&worker, ns);
    h.run(
        &worker,
        ns,
        pack,
        &mut ScriptedHarness {
            effects: vec![kv_set("a", "1")],
        },
    );
    h.clock.advance_millis(120_000);
    let e = h
        .client(&worker, ns)
        .cmd(Command::CreateChangePack {
            spec: PackSpec::default(),
        })
        .unwrap_err();
    assert_eq!(
        e.code,
        ErrorCode::CapabilityExpired,
        "the grant has expired"
    );
    h.seal(&root, ns, pack);
    assert_eq!(
        h.qualify(&root, ns, pack).result.state.as_deref(),
        Some("QUALIFIED")
    );
}

/// Plan §6.2.2 rule 4 (`lifecycle.carry_forward_dependency_change`): editing dependencies after a
/// reopen neither drops nor re-dates a carried effect.
#[test]
fn a_dependency_edit_after_reopen_keeps_carried_effects() {
    let (_ext, h, root, ns) = setup();
    let other = h.create_pack(&root, ns);
    let pack = sealed_with(&h, &root, ns, vec![kv_set("a", "1")]);
    let c = h.client(&root, ns);
    let g = h.pack(&root, ns, pack).generation;
    c.cmd(Command::ReopenChangePack {
        pack,
        expected_generation: g,
        baseline_context: None,
    })
    .unwrap();
    c.cmd(Command::AddActiveDependency {
        pack,
        expected_generation: g + 1,
        from: NodeRef::from(pack),
        to: NodeRef::from(other),
        kind: ActiveEdgeKind::DependsOn,
        annotations: Default::default(),
    })
    .unwrap();
    h.seal(&root, ns, pack);
    let p = h.pack(&root, ns, pack);
    assert_eq!(p.generation, g + 2);
    assert_eq!(p.candidate_effects.len(), 1);
    assert_eq!(
        p.candidate_effects[0].provenance.generation, g,
        "admission generation kept"
    );
}

/// One failed execution's effect, then a successful one, sealed.
fn pack_with_failed_effect(h: &Harness, root: &Identity, ns: NamespaceId) -> PackId {
    let pack = h.create_pack(root, ns);
    let wu = h.add_work(root, ns, pack);
    let (exe, lease) = h.start(root, ns, pack, wu);
    let c = h.client(root, ns);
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
        reason: "crashed".into(),
    })
    .unwrap();
    h.seal(root, ns, pack);
    pack
}

/// Plan §6.2.4 (`lifecycle.failed_effects_policy_denial`): a Namespace policy can gate on
/// `candidate.effects.unsuccessful_execution`; a pack without failed effects passes the gate.
#[test]
fn a_policy_can_deny_failed_execution_effects() {
    let (_ext, h, root, ns) = setup();
    let doc: PolicyDocument = serde_json::from_value(json!({
        "name": "org.example.no-failed-effects",
        "rules": [{"id": "none-failed", "expr": {"eq": {"fact": "candidate.effects.unsuccessful_execution", "value": 0}}}]
    }))
    .unwrap();
    h.client(&root, ns)
        .cmd(Command::RegisterPolicy {
            document: doc,
            mandatory: true,
        })
        .unwrap();
    let failed = pack_with_failed_effect(&h, &root, ns);
    let q = h.qualify(&root, ns, failed);
    assert_ne!(q.result.state.as_deref(), Some("QUALIFIED"));
    let d = h
        .client(&root, ns)
        .query(Query::GetPolicyDecision {
            digest: q.result.digest.unwrap(),
        })
        .unwrap();
    assert_eq!(d["envelope"]["body"]["outcome"], "DENY", "{d}");
    let clean = sealed_with(&h, &root, ns, vec![kv_set("b", "1")]);
    assert_eq!(
        h.qualify(&root, ns, clean).result.state.as_deref(),
        Some("QUALIFIED")
    );
}

/// Plan §6.2.4 recovery path 2 (`lifecycle.clean_recreation`): abandon the pack, create a new one
/// that references it in its intent, and re-submit only the wanted work. The old pack, with its
/// failed effect, stays auditable.
#[test]
fn clean_recreation_keeps_the_old_pack_auditable() {
    let (_ext, h, root, ns) = setup();
    let old = pack_with_failed_effect(&h, &root, ns);
    let g = h.pack(&root, ns, old).generation;
    h.client(&root, ns)
        .cmd(Command::AbandonChangePack {
            pack: old,
            expected_generation: g,
        })
        .unwrap();
    let new: PackId = receipt_id(
        &h.client(&root, ns)
            .cmd(Command::CreateChangePack {
                spec: PackSpec {
                    intent: Some(json!({"org.example.recreates": old.to_string()})),
                    ..PackSpec::default()
                },
            })
            .unwrap(),
    );
    h.run(
        &root,
        ns,
        new,
        &mut ScriptedHarness {
            effects: vec![kv_set("a", "2")],
        },
    );
    h.seal(&root, ns, new);
    assert_eq!(
        h.qualify(&root, ns, new).result.state.as_deref(),
        Some("QUALIFIED")
    );
    let o = h.pack(&root, ns, old);
    assert_eq!(o.state, PackState::Abandoned);
    assert_eq!(
        o.candidate_effects.len(),
        1,
        "the failed effect stays on record"
    );
}
