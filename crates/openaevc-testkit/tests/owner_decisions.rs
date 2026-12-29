//! Step 7i: hand-written expected outcomes for the owner decisions DEV-18 (a)–(i) and DEV-19
//! (gap ledger). Every expectation is written from the decision text and the spec, not read
//! back from the runtime. Each test names the subcase it asserts.

use openaevc::core::Clock;
use openaevc::protocol::*;
use openaevc_testkit::*;
use serde_json::{json, Value};

const YEAR: u64 = 365 * 24 * 3600 * 1000;

fn setup() -> (Extensions, Harness, Identity, NamespaceId) {
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, &ext);
    (ext, h, root, ns)
}

/// A grant from `issuer` to `subject`, valid from now for `life_ms`, with `depth`.
fn body(
    h: &Harness,
    issuer: &Identity,
    ns: NamespaceId,
    subject: PrincipalId,
    actions: &[&str],
    parent: Option<Digest>,
    life_ms: u64,
    depth: u32,
) -> SignedGrant {
    let mut g = h.sign_grant(issuer, ns, subject, actions, parent);
    g.body.expires_at = h.clock.now().plus_millis(life_ms);
    g.body.delegation_depth = depth;
    resign(g, issuer)
}

fn resign(g: SignedGrant, issuer: &Identity) -> SignedGrant {
    openaevc::authority::sign_grant(g.body, issuer.key()).expect("sign")
}

fn issue(
    h: &Harness,
    by: &Identity,
    ns: NamespaceId,
    g: &SignedGrant,
) -> Result<Digest, ProtocolError> {
    h.client(by, ns)
        .cmd(Command::IssueCapabilityGrant { grant: g.clone() })
        .map(|r| r.result.digest.expect("grant digest"))
}

fn revoke(h: &Harness, by: &Identity, ns: NamespaceId, g: GrantId) {
    h.client(by, ns)
        .cmd(Command::RevokeCapabilityGrant {
            grant: g,
            reason: None,
        })
        .expect("revoke");
}

fn code<T: std::fmt::Debug>(r: Result<T, ProtocolError>) -> ErrorCode {
    r.expect_err("expected a refusal").code
}

fn create(h: &Harness, who: &Identity, ns: NamespaceId) -> Result<CommandReceipt, ProtocolError> {
    h.client(who, ns).cmd(Command::CreateChangePack {
        spec: PackSpec::default(),
    })
}

fn kinds(h: &Harness, root: &Identity, ns: NamespaceId) -> Vec<String> {
    h.events(root, ns)
        .iter()
        .filter_map(|e| e["kind"].as_str().map(str::to_owned))
        .collect()
}

fn execution(h: &Harness, who: &Identity, ns: NamespaceId, exe: ExecutionId) -> Execution {
    serde_json::from_value(
        h.client(who, ns)
            .query(Query::GetExecution { execution: exe })
            .expect("get execution"),
    )
    .expect("execution")
}

fn submit(
    h: &Harness,
    who: &Identity,
    ns: NamespaceId,
    exe: ExecutionId,
    lease: &Lease,
    key: &str,
) -> Result<CommandReceipt, ProtocolError> {
    h.client(who, ns).cmd(Command::SubmitEffectProposal {
        execution: exe,
        lease: lease.id,
        effect: kv_set(key, "1"),
        idempotency_key: None,
    })
}

/// Every worker command of `exe`, each otherwise valid.
fn worker_commands(exe: ExecutionId, lease: &Lease) -> Vec<Command> {
    vec![
        Command::HeartbeatExecution {
            execution: exe,
            lease: lease.id,
            generation: lease.generation,
        },
        Command::SubmitEffectProposal {
            execution: exe,
            lease: lease.id,
            effect: kv_set("w/x", "1"),
            idempotency_key: None,
        },
        Command::AppendObservation {
            execution: exe,
            lease: lease.id,
            kind: "org.example.note".into(),
            payload: Some(json!({"t": "x"})),
            blob: None,
            related_resources: vec![],
            related_effects: vec![],
            blob_ref: None,
        },
        Command::CompleteExecution {
            execution: exe,
            lease: lease.id,
        },
        Command::FailExecution {
            execution: exe,
            lease: lease.id,
            reason: "x".into(),
        },
    ]
}

// ---------------------------------------------------------------------------------------------
// DEV-18 (a): expiry takes precedence over revocation; storage failures stay hard failures
// (those are asserted by `known_defects::d6_*` and `authority::tests`, unchanged).

#[test]
fn dev18_a_expired_chain_wins_over_revoked_chain() {
    let (_e, h, root, ns) = setup();
    let alice = h.register_key_principal(&root, ns);
    let revoked = body(
        &h,
        &root,
        ns,
        alice.id(),
        &["changepack.create"],
        None,
        YEAR,
        2,
    );
    let expiring = body(
        &h,
        &root,
        ns,
        alice.id(),
        &["changepack.create"],
        None,
        1_000,
        2,
    );
    issue(&h, &root, ns, &revoked).unwrap();
    issue(&h, &root, ns, &expiring).unwrap();
    revoke(&h, &root, ns, revoked.body.id);
    h.clock.advance_millis(2_000);
    assert_eq!(code(create(&h, &alice, ns)), ErrorCode::CapabilityExpired);
}

#[test]
fn dev18_a_one_chain_both_expired_and_revoked_reports_expiry() {
    let (_e, h, root, ns) = setup();
    let alice = h.register_key_principal(&root, ns);
    let g = body(
        &h,
        &root,
        ns,
        alice.id(),
        &["changepack.create"],
        None,
        1_000,
        2,
    );
    issue(&h, &root, ns, &g).unwrap();
    revoke(&h, &root, ns, g.body.id);
    h.clock.advance_millis(2_000);
    assert_eq!(code(create(&h, &alice, ns)), ErrorCode::CapabilityExpired);
}

#[test]
fn dev18_a_revoked_ancestor_with_live_leaf_and_an_expired_chain() {
    let (_e, h, root, ns) = setup();
    let alice = h.register_key_principal(&root, ns);
    let bob = h.register_key_principal(&root, ns);
    // Chain 1: root → alice (revoked later) → bob. Chain 2: root → bob, expiring.
    let parent = body(
        &h,
        &root,
        ns,
        alice.id(),
        &["grant.issue", "changepack.create"],
        None,
        YEAR,
        2,
    );
    let pd = issue(&h, &root, ns, &parent).unwrap();
    let child = body(
        &h,
        &alice,
        ns,
        bob.id(),
        &["changepack.create"],
        Some(pd),
        YEAR - 60_000,
        1,
    );
    issue(&h, &alice, ns, &child).unwrap();
    revoke(&h, &root, ns, parent.body.id);
    // Only the revoked chain matches: CAPABILITY_REVOKED.
    assert_eq!(code(create(&h, &bob, ns)), ErrorCode::CapabilityRevoked);
    let expiring = body(
        &h,
        &root,
        ns,
        bob.id(),
        &["changepack.create"],
        None,
        1_000,
        2,
    );
    issue(&h, &root, ns, &expiring).unwrap();
    h.clock.advance_millis(2_000);
    // Now one matching chain is revoked and one expired: expiry wins.
    assert_eq!(code(create(&h, &bob, ns)), ErrorCode::CapabilityExpired);
}

#[test]
fn dev18_a_no_otherwise_authorizing_chain_is_forbidden() {
    let (_e, h, root, ns) = setup();
    let alice = h.register_key_principal(&root, ns);
    // Expired and revoked grants for *other* actions never colour the answer.
    let other = body(
        &h,
        &root,
        ns,
        alice.id(),
        &["baseline.create"],
        None,
        1_000,
        2,
    );
    issue(&h, &root, ns, &other).unwrap();
    let other2 = body(
        &h,
        &root,
        ns,
        alice.id(),
        &["policy.register"],
        None,
        YEAR,
        2,
    );
    issue(&h, &root, ns, &other2).unwrap();
    revoke(&h, &root, ns, other2.body.id);
    h.clock.advance_millis(2_000);
    let e = create(&h, &alice, ns).unwrap_err();
    assert_eq!(e.code, ErrorCode::Forbidden);
    assert_eq!(e.missing_action.as_deref(), Some("changepack.create"));
}

#[test]
fn dev18_a_scope_authorization_uses_the_same_precedence() {
    let (_e, h, root, ns) = setup();
    let alice = h.register_key_principal(&root, ns);
    h.grant(&root, ns, &alice, &["execution.start", "namespace.read"]);
    let revoked = body(&h, &root, ns, alice.id(), &["kv.write"], None, YEAR, 2);
    let expiring = body(&h, &root, ns, alice.id(), &["kv.write"], None, 1_000, 2);
    issue(&h, &root, ns, &revoked).unwrap();
    issue(&h, &root, ns, &expiring).unwrap();
    revoke(&h, &root, ns, revoked.body.id);
    let pack = h.create_pack(&root, ns);
    let wu = h.add_work(&root, ns, pack);
    h.clock.advance_millis(2_000);
    let g = h.pack(&root, ns, pack).generation;
    let e = h
        .client(&alice, ns)
        .cmd(Command::StartExecution {
            request: h.execution_request(pack, g, wu),
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::CapabilityExpired, "{e}");
}

// ---------------------------------------------------------------------------------------------
// DEV-18 (b): INVALID_ARGUMENT for malformed grants and unknown constraints; FORBIDDEN for
// well-formed delegations that widen rights, exceed parent lifetime/depth or violate
// issuer/subject authorization.

#[test]
fn dev18_b_invalid_delegations_have_exact_codes() {
    let (_e, h, root, ns) = setup();
    let alice = h.register_key_principal(&root, ns);
    let bob = h.register_key_principal(&root, ns);
    let carol = h.register_key_principal(&root, ns);
    let parent = body(
        &h,
        &root,
        ns,
        alice.id(),
        &["grant.issue", "changepack.*"],
        None,
        YEAR,
        2,
    );
    let pd = issue(&h, &root, ns, &parent).unwrap();
    h.grant(&root, ns, &carol, &["grant.issue"]);
    let child = |actions: &[&str], life: u64, depth: u32| {
        body(&h, &alice, ns, bob.id(), actions, Some(pd), life, depth)
    };
    // Valid child first: the cases below differ from it in one respect each.
    issue(
        &h,
        &alice,
        ns,
        &child(&["changepack.create"], YEAR - 60_000, 1),
    )
    .unwrap();

    let cases: Vec<(&str, SignedGrant, &Identity, ErrorCode)> = vec![
        (
            "widens actions",
            child(&["baseline.create"], YEAR - 60_000, 1),
            &alice,
            ErrorCode::Forbidden,
        ),
        (
            "outlives parent",
            child(&["changepack.create"], YEAR + 60_000, 1),
            &alice,
            ErrorCode::Forbidden,
        ),
        (
            "depth not lower",
            child(&["changepack.create"], YEAR - 60_000, 2),
            &alice,
            ErrorCode::Forbidden,
        ),
        (
            "issuer is not the parent's subject",
            body(
                &h,
                &carol,
                ns,
                bob.id(),
                &["changepack.create"],
                Some(pd),
                YEAR - 60_000,
                1,
            ),
            &carol,
            ErrorCode::Forbidden,
        ),
        (
            "submitted by someone other than the issuer",
            child(&["changepack.create"], YEAR - 60_000, 1),
            &carol,
            ErrorCode::Forbidden,
        ),
        (
            "unknown parent",
            body(
                &h,
                &alice,
                ns,
                bob.id(),
                &["changepack.create"],
                Some(openaevc::crypto::sha256(b"none")),
                YEAR - 60_000,
                1,
            ),
            &alice,
            ErrorCode::Forbidden,
        ),
        (
            "no actions",
            child(&[], YEAR - 60_000, 1),
            &alice,
            ErrorCode::InvalidArgument,
        ),
        (
            "empty validity window",
            {
                let mut g = child(&["changepack.create"], YEAR - 60_000, 1);
                g.body.expires_at = g.body.not_before;
                resign(g, &alice)
            },
            &alice,
            ErrorCode::InvalidArgument,
        ),
        (
            "unknown constraint type",
            {
                let mut g = child(&["changepack.create"], YEAR - 60_000, 1);
                g.body
                    .constraints
                    .insert("org.example.max".into(), json!(1));
                resign(g, &alice)
            },
            &alice,
            ErrorCode::InvalidArgument,
        ),
        (
            "malformed aevc.packs",
            {
                let mut g = child(&["changepack.create"], YEAR - 60_000, 1);
                g.body
                    .constraints
                    .insert("aevc.packs".into(), json!(["not-a-pack"]));
                resign(g, &alice)
            },
            &alice,
            ErrorCode::InvalidArgument,
        ),
    ];
    for (what, g, by, want) in cases {
        assert_eq!(code(issue(&h, by, ns, &g)), want, "{what}");
    }
    // A depth-0 parent cannot delegate at all.
    let flat = body(&h, &root, ns, carol.id(), &["changepack.*"], None, YEAR, 0);
    let fd = issue(&h, &root, ns, &flat).unwrap();
    let g = body(
        &h,
        &carol,
        ns,
        bob.id(),
        &["changepack.create"],
        Some(fd),
        YEAR - 60_000,
        0,
    );
    assert_eq!(
        code(issue(&h, &carol, ns, &g)),
        ErrorCode::Forbidden,
        "depth-0 parent"
    );
    // A revoked or expired parent: the chain rule of (a) applies at issue too (AEVC-CAP-0004
    // validates the whole chain at issue time).
    revoke(&h, &root, ns, parent.body.id);
    assert_eq!(
        code(issue(
            &h,
            &alice,
            ns,
            &child(&["changepack.read"], YEAR - 60_000, 1)
        )),
        ErrorCode::CapabilityRevoked,
        "revoked parent"
    );
}

// ---------------------------------------------------------------------------------------------
// DEV-18 (c): an effect records the exact chain that admitted it; seal revalidates that chain
// and never substitutes another valid one.

#[test]
fn dev18_c_recorded_chain_is_revalidated_without_substitution() {
    let (_e, h, root, ns) = setup();
    let alice = h.register_key_principal(&root, ns);
    let ga = h.sign_grant(&root, ns, alice.id(), &["*"], None);
    let gb = h.sign_grant(&root, ns, alice.id(), &["*"], None);
    let da = issue(&h, &root, ns, &ga).unwrap();
    let db = issue(&h, &root, ns, &gb).unwrap();
    let pack = h.create_pack(&root, ns);
    let wu = h.add_work(&root, ns, pack);
    let (exe, lease) = h.start(&alice, ns, pack, wu);
    submit(&h, &alice, ns, exe, &lease, "c/1").expect("effect");
    let p = h.pack(&root, ns, pack);
    let recorded = &p.candidate_effects[0].provenance.grants;
    assert_eq!(
        recorded.len(),
        1,
        "a root-issued leaf has no parents: {recorded:?}"
    );
    let (used, other) = if recorded[0] == da {
        (ga.body.id, gb.body.id)
    } else {
        assert_eq!(
            recorded[0], db,
            "the recorded chain is one of alice's grants"
        );
        (gb.body.id, ga.body.id)
    };
    h.client(&alice, ns)
        .cmd(Command::CompleteExecution {
            execution: exe,
            lease: lease.id,
        })
        .unwrap();
    revoke(&h, &root, ns, used);
    let e = h
        .client(&root, ns)
        .cmd(Command::SealChangePack {
            pack,
            expected_generation: p.generation,
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::CapabilityRevoked, "{e}");
    assert!(e
        .object_ids
        .contains(&p.candidate_effects[0].id.to_string()));
    // The other chain is still valid and still authorizes alice's new work.
    let pack2 = h.create_pack(&alice, ns);
    let wu2 = h.add_work(&alice, ns, pack2);
    let (exe2, lease2) = h.start(&alice, ns, pack2, wu2);
    submit(&h, &alice, ns, exe2, &lease2, "c/2").expect("effect under the other chain");
    let p2 = h.pack(&root, ns, pack2);
    let d_other = if other == ga.body.id { da } else { db };
    assert_eq!(p2.candidate_effects[0].provenance.grants, vec![d_other]);
}

// ---------------------------------------------------------------------------------------------
// DEV-18 (d): repeated revocation.

#[test]
fn dev18_d_repeated_revocation_is_already_exists_and_replay_returns_the_receipt() {
    let (_e, h, root, ns) = setup();
    let alice = h.register_key_principal(&root, ns);
    let bob = h.register_key_principal(&root, ns);
    let g = h.grant(&root, ns, &alice, &["changepack.create"]);
    let env = h
        .client(&root, ns)
        .command_envelope(Command::RevokeCapabilityGrant {
            grant: g,
            reason: Some("first".into()),
        });
    let first = h.rt.execute(env.clone()).expect("revoke").receipt;
    let before = kinds(&h, &root, ns);
    assert_eq!(
        code(h.client(&root, ns).cmd(Command::RevokeCapabilityGrant {
            grant: g,
            reason: None
        })),
        ErrorCode::AlreadyExists
    );
    assert_eq!(kinds(&h, &root, ns), before, "no state change, no event");
    assert_eq!(
        h.rt.execute(env).expect("replay").receipt,
        first,
        "AEVC-AUTH-0006"
    );
    assert_eq!(kinds(&h, &root, ns), before, "the replay executes nothing");
    // An unauthorized caller learns nothing about the grant's revocation state.
    let e = h
        .client(&bob, ns)
        .cmd(Command::RevokeCapabilityGrant {
            grant: g,
            reason: None,
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Forbidden);
    assert_eq!(e.missing_action.as_deref(), Some("grant.revoke"));
}

// ---------------------------------------------------------------------------------------------
// DEV-18 (e) and (f): quarantine refuses every trust-affecting mutation; quarantining a pack
// with a live execution fences it atomically and it does not resume after release.

#[test]
fn dev18_e_f_quarantine_fences_live_work_and_refuses_mutations() {
    let (_e, h, root, ns) = setup();
    let c = h.client(&root, ns);
    let pack = h.create_pack(&root, ns);
    let wu1 = h.add_work(&root, ns, pack);
    let wu2 = h.add_work(&root, ns, pack);
    let g = h.pack(&root, ns, pack).generation;
    c.cmd(Command::AddActiveDependency {
        pack,
        expected_generation: g,
        from: wu2.into(),
        to: wu1.into(),
        kind: ActiveEdgeKind::DependsOn,
        annotations: Default::default(),
    })
    .unwrap();
    let (exe, lease) = h.start(&root, ns, pack, wu1);
    submit(&h, &root, ns, exe, &lease, "q/1").expect("admitted before quarantine");
    let g = h.pack(&root, ns, pack).generation;
    let quarantine = c.command_envelope(Command::QuarantineChangePack {
        pack,
        reason: "incident".into(),
    });
    let receipt =
        h.rt.execute(quarantine.clone())
            .expect("quarantine")
            .receipt;
    // (f) fenced in the same commit: the live attempt is CANCELLED, its effect stays.
    assert_eq!(
        execution(&h, &root, ns, exe).state,
        ExecutionState::Cancelled
    );
    let k = kinds(&h, &root, ns);
    let tail = &k[k.iter().rposition(|x| x == "effect.applied").unwrap() + 1..];
    let want = ["changepack.quarantined", "execution.cancelled"];
    assert!(
        want.iter()
            .all(|w| tail.iter().filter(|x| x == w).count() == 1),
        "{tail:?}"
    );
    assert_eq!(h.pack(&root, ns, pack).candidate_effects.len(), 1);

    let mut refused = worker_commands(exe, &lease);
    refused.extend([
        Command::CancelExecution {
            execution: exe,
            reason: None,
        },
        Command::UpdateChangePack {
            pack,
            expected_generation: g,
            intent: Some(json!({"x": 1})),
            resource_refs: None,
            required_policies: None,
            extension_bindings: None,
            conflicts_with: None,
            metadata: None,
        },
        Command::AddWorkUnit {
            pack,
            expected_generation: g,
            kind: "org.example.task".into(),
            spec: None,
            depends_on: vec![],
        },
        Command::UpdateWorkUnit {
            pack,
            expected_generation: g,
            work_unit: wu2,
            spec: Some(json!({"y": 2})),
            state: None,
        },
        Command::AddActiveDependency {
            pack,
            expected_generation: g,
            from: wu1.into(),
            to: wu2.into(),
            kind: ActiveEdgeKind::Blocks,
            annotations: Default::default(),
        },
        Command::RemoveActiveDependency {
            pack,
            expected_generation: g,
            from: wu2.into(),
            to: wu1.into(),
            kind: ActiveEdgeKind::DependsOn,
        },
        Command::SealChangePack {
            pack,
            expected_generation: g,
        },
        Command::StartExecution {
            request: h.execution_request(pack, g, wu2),
        },
        Command::QuarantineChangePack {
            pack,
            reason: "again".into(),
        },
    ]);
    for cmd in refused {
        assert_eq!(code(c.cmd(cmd.clone())), ErrorCode::Quarantined, "{cmd:?}");
    }
    // Permitted: queries and the identical replay of the quarantine itself.
    h.pack(&root, ns, pack);
    execution(&h, &root, ns, exe);
    assert_eq!(h.rt.execute(quarantine).expect("replay").receipt, receipt);

    // Release: the fenced attempt does not resume; a new attempt may start.
    c.cmd(Command::ReleaseQuarantine { pack }).unwrap();
    assert_eq!(h.pack(&root, ns, pack).state, PackState::Open);
    for cmd in worker_commands(exe, &lease) {
        assert_eq!(
            code(c.cmd(cmd.clone())),
            ErrorCode::InvalidTransition,
            "{cmd:?}"
        );
    }
    let mut req = h.execution_request(pack, g, wu1);
    req.retry_of = Some(exe);
    c.cmd(Command::StartExecution { request: req })
        .expect("an explicit new attempt after release");
    assert_eq!(h.pack(&root, ns, pack).candidate_effects.len(), 1);
}

#[test]
fn dev18_e_quarantine_refuses_verification_evidence_qualification_and_promotion() {
    let (_e, h, root, ns) = setup();
    let c = h.client(&root, ns);
    let pack = h.create_pack(&root, ns);
    let candidate = h.seal(&root, ns, pack);
    let g = h.pack(&root, ns, pack).generation;
    c.cmd(Command::QuarantineChangePack {
        pack,
        reason: "incident".into(),
    })
    .unwrap();
    for cmd in [
        Command::RegisterEvidence {
            pack,
            generation: g,
            candidate,
            kind: "org.example.approval".into(),
            payload: Blob {
                media_type: "text/plain".into(),
                data: b"ok".to_vec(),
            },
            schema: None,
            sources: vec![],
            extension: None,
            payload_ref: None,
        },
        Command::RunVerification {
            pack,
            generation: g,
            verifier: "kv.expect".into(),
            config: Some(json!({"key": "a", "value": "b"})),
            evidence: vec![],
            rerun_of: None,
        },
        Command::RunEvaluation {
            pack,
            generation: g,
            evaluator: "kv.size".into(),
            config: Some(json!({})),
            inputs: vec![],
        },
        Command::RefreshQualification {
            pack,
            generation: g,
        },
        Command::PromoteChangePack {
            pack,
            generation: g,
        },
        Command::ReopenChangePack {
            pack,
            expected_generation: g,
            baseline_context: None,
        },
    ] {
        assert_eq!(code(c.cmd(cmd.clone())), ErrorCode::Quarantined, "{cmd:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// DEV-18 (g): a legitimate actor's command on an already LOST execution is EXECUTION_LOST even
// when its authority has failed; on a live execution, grant failures apply; an unauthorized
// caller never learns execution state.

#[test]
fn dev18_g_lost_execution_versus_failed_authority() {
    let (_e, h, root, ns) = setup();
    let alice = h.register_key_principal(&root, ns);
    let bob = h.register_key_principal(&root, ns);
    let carol = h.register_key_principal(&root, ns);
    let ga = h.grant(&root, ns, &alice, &["*"]);
    h.grant(&root, ns, &bob, &["*"]);
    let pack = h.create_pack(&root, ns);
    let wu = h.add_work(&root, ns, pack);
    let (exe, lease) = h.start(&alice, ns, pack, wu);
    revoke(&h, &root, ns, ga);
    let a = h.client(&alice, ns);
    // Live: the grant failure is enforced.
    for cmd in worker_commands(exe, &lease) {
        assert_eq!(
            code(a.cmd(cmd.clone())),
            ErrorCode::CapabilityRevoked,
            "live {cmd:?}"
        );
    }
    h.clock.advance_millis(10 * 60 * 1000);
    // LOST: the legitimate actor learns EXECUTION_LOST.
    for cmd in worker_commands(exe, &lease) {
        assert_eq!(
            code(a.cmd(cmd.clone())),
            ErrorCode::ExecutionLost,
            "lost {cmd:?}"
        );
    }
    assert_eq!(execution(&h, &root, ns, exe).state, ExecutionState::Lost);
    // Not the actor or provider: no execution state, whatever the caller's authority.
    for who in [&bob, &carol] {
        for cmd in worker_commands(exe, &lease) {
            assert_eq!(
                code(h.client(who, ns).cmd(cmd.clone())),
                ErrorCode::Forbidden,
                "{cmd:?}"
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------
// DEV-18 (h): a duplicate dependency edge.

#[test]
fn dev18_h_duplicate_dependency_edge_is_already_exists() {
    let (_e, h, root, ns) = setup();
    let c = h.client(&root, ns);
    let pack = h.create_pack(&root, ns);
    let wu1 = h.add_work(&root, ns, pack);
    let wu2 = h.add_work(&root, ns, pack);
    let g = h.pack(&root, ns, pack).generation;
    let edge = |eg| Command::AddActiveDependency {
        pack,
        expected_generation: eg,
        from: wu2.into(),
        to: wu1.into(),
        kind: ActiveEdgeKind::DependsOn,
        annotations: Default::default(),
    };
    let env = c.command_envelope(edge(g));
    let first = h.rt.execute(env.clone()).expect("add edge").receipt;
    let g2 = h.pack(&root, ns, pack).generation;
    let before = kinds(&h, &root, ns);
    assert_eq!(code(c.cmd(edge(g2))), ErrorCode::AlreadyExists);
    assert_eq!(h.pack(&root, ns, pack).generation, g2, "no new generation");
    assert_eq!(kinds(&h, &root, ns), before, "no authoritative event");
    assert_eq!(h.rt.execute(env).expect("replay").receipt, first);
}

// ---------------------------------------------------------------------------------------------
// DEV-18 (i): StartExecution authorizes the pack and resource scope before any state-sensitive
// error; then the ordered admission checks of AEVC-EXE-0001 apply.

#[test]
fn dev18_i_admission_authorizes_before_disclosing_pack_state() {
    let (_e, h, root, ns) = setup();
    let alice = h.register_key_principal(&root, ns); // execution.start, no kv.write
    let bob = h.register_key_principal(&root, ns); // no execution.start
    h.grant(&root, ns, &alice, &["execution.start", "namespace.read"]);
    h.grant(&root, ns, &bob, &["namespace.read"]);
    let c = h.client(&root, ns);
    let mk = || {
        let p = h.create_pack(&root, ns);
        let wu = h.add_work(&root, ns, p);
        (p, wu)
    };
    let (open, wu_o) = mk();
    let (sealed, wu_s) = mk();
    h.seal(&root, ns, sealed);
    let (quar, wu_q) = mk();
    c.cmd(Command::QuarantineChangePack {
        pack: quar,
        reason: "x".into(),
    })
    .unwrap();
    let (aband, wu_a) = mk();
    let ga = h.pack(&root, ns, aband).generation;
    c.cmd(Command::AbandonChangePack {
        pack: aband,
        expected_generation: ga,
    })
    .unwrap();
    let unknown = PackId::Change(h.ids_next());
    let gen_of = |p: PackId| h.pack(&root, ns, p).generation;
    let cases = [
        (open, wu_o, gen_of(open) + 5),
        (sealed, wu_s, gen_of(sealed)),
        (quar, wu_q, gen_of(quar)),
        (aband, wu_a, gen_of(aband)),
        (unknown, wu_o, 1),
    ];
    for (p, wu, g) in cases {
        let req = h.execution_request(p, g, wu);
        let ea = h
            .client(&alice, ns)
            .cmd(Command::StartExecution {
                request: req.clone(),
            })
            .unwrap_err();
        assert_eq!(
            (ea.code, ea.missing_action.as_deref()),
            (ErrorCode::Forbidden, Some("kv.write")),
            "alice {p}"
        );
        let eb = h
            .client(&bob, ns)
            .cmd(Command::StartExecution { request: req })
            .unwrap_err();
        assert_eq!(
            (eb.code, eb.missing_action.as_deref()),
            (ErrorCode::Forbidden, Some("execution.start")),
            "bob {p}"
        );
    }
    // Authorized: the ordered EXE-0001 checks.
    let start = |p: PackId, wu, g| {
        code(c.cmd(Command::StartExecution {
            request: h.execution_request(p, g, wu),
        }))
    };
    assert_eq!(
        start(open, wu_o, gen_of(open) + 5),
        ErrorCode::StaleGeneration
    );
    assert_eq!(
        start(sealed, wu_s, gen_of(sealed)),
        ErrorCode::InvalidTransition
    );
    assert_eq!(start(quar, wu_q, gen_of(quar)), ErrorCode::Quarantined);
    assert_eq!(
        start(aband, wu_a, gen_of(aband)),
        ErrorCode::InvalidTransition
    );
    assert_eq!(start(unknown, wu_o, 1), ErrorCode::NotFound);
}

#[test]
fn dev18_unauthorized_callers_get_one_answer_for_every_pack_state() {
    let (_e, h, root, ns) = setup();
    let bob = h.register_key_principal(&root, ns);
    let carol = h.register_key_principal(&root, ns);
    let c = h.client(&root, ns);
    let other = h.create_pack(&root, ns);
    // carol's grant is constrained to `other`.
    let mut cg = h.sign_grant(&root, ns, carol.id(), &["*"], None);
    cg.body
        .constraints
        .insert("aevc.packs".into(), json!([other.to_string()]));
    issue(&h, &root, ns, &resign(cg, &root)).unwrap();
    let open = h.create_pack(&root, ns);
    let sealed = h.create_pack(&root, ns);
    h.seal(&root, ns, sealed);
    let quar = h.create_pack(&root, ns);
    c.cmd(Command::QuarantineChangePack {
        pack: quar,
        reason: "x".into(),
    })
    .unwrap();
    let aband = h.create_pack(&root, ns);
    c.cmd(Command::AbandonChangePack {
        pack: aband,
        expected_generation: 1,
    })
    .unwrap();
    let unknown = PackId::Change(h.ids_next());
    let commands = |p: PackId| -> Vec<Command> {
        vec![
            Command::AddWorkUnit {
                pack: p,
                expected_generation: 1,
                kind: "org.example.task".into(),
                spec: None,
                depends_on: vec![],
            },
            Command::SealChangePack {
                pack: p,
                expected_generation: 1,
            },
            Command::AbandonChangePack {
                pack: p,
                expected_generation: 1,
            },
            Command::QuarantineChangePack {
                pack: p,
                reason: "x".into(),
            },
            Command::ReleaseQuarantine { pack: p },
            Command::RefreshQualification {
                pack: p,
                generation: 1,
            },
            Command::PromoteChangePack {
                pack: p,
                generation: 1,
            },
        ]
    };
    for who in [&bob, &carol] {
        let answers: Vec<Vec<(ErrorCode, Option<String>)>> = [open, sealed, quar, aband, unknown]
            .iter()
            .map(|p| {
                commands(*p)
                    .into_iter()
                    .map(|cmd| {
                        let e = h.client(who, ns).cmd(cmd).unwrap_err();
                        (e.code, e.missing_action)
                    })
                    .collect()
            })
            .collect();
        for a in &answers {
            assert!(a.iter().all(|(c, _)| *c == ErrorCode::Forbidden), "{a:?}");
            assert_eq!(a, &answers[0], "the answer must not depend on pack state");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// DEV-19: an authorized QUARANTINED → ABANDONED transition is a terminal exception.

fn run_partial(
    h: &Harness,
    root: &Identity,
    ns: NamespaceId,
    pack: PackId,
    variant: &str,
) -> Result<CommandReceipt, ProtocolError> {
    let g = h.pack(root, ns, pack).generation;
    h.client(root, ns).cmd(Command::RunVerification {
        pack,
        generation: g,
        verifier: "fixture.partial.check".into(),
        config: Some(json!({ "variant": variant })),
        evidence: vec![],
        rerun_of: None,
    })
}

fn invocation_events(h: &Harness, root: &Identity, ns: NamespaceId) -> Vec<Value> {
    h.events(root, ns)
        .into_iter()
        .filter(|e| {
            e["kind"]
                .as_str()
                .is_some_and(|k| k.starts_with("extension.invocation_"))
        })
        .collect()
}

#[test]
fn dev19_a_quarantined_pack_is_abandoned_terminally_and_durably() {
    let ext = Extensions::install();
    let dir = tempfile::tempdir().unwrap();
    let (h, store) = Harness::sqlite_with_store(dir.path(), Some(&ext));
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, &ext);
    let c = h.client(&root, ns);
    let pack = h.create_pack(&root, ns);
    let wu = h.add_work(&root, ns, pack);
    let (exe, lease) = h.start(&root, ns, pack, wu);
    submit(&h, &root, ns, exe, &lease, "d/1").unwrap();
    c.cmd(Command::QuarantineChangePack {
        pack,
        reason: "incident".into(),
    })
    .unwrap();
    let g = h.pack(&root, ns, pack).generation;
    let effects = h.pack(&root, ns, pack).candidate_effects;
    // While quarantined, and before any release: mutation, promotion and worker commands
    // are refused.
    for cmd in [
        Command::AddWorkUnit {
            pack,
            expected_generation: g,
            kind: "org.example.task".into(),
            spec: None,
            depends_on: vec![],
        },
        Command::PromoteChangePack {
            pack,
            generation: g,
        },
        Command::HeartbeatExecution {
            execution: exe,
            lease: lease.id,
            generation: g,
        },
    ] {
        assert_eq!(code(c.cmd(cmd.clone())), ErrorCode::Quarantined, "{cmd:?}");
    }
    let abandon = c.command_envelope(Command::AbandonChangePack {
        pack,
        expected_generation: g,
    });
    let receipt =
        h.rt.execute(abandon.clone())
            .expect("abandon without release")
            .receipt;
    let k = kinds(&h, &root, ns);
    assert_eq!(&k[k.len() - 1], "changepack.abandoned");
    assert!(k.contains(&"changepack.quarantined".to_string()));
    let p = h.pack(&root, ns, pack);
    assert_eq!(p.state, PackState::Abandoned);
    assert_eq!(
        p.candidate_effects, effects,
        "effects neither promoted nor rewritten"
    );
    // Irreversible.
    for cmd in [
        Command::ReleaseQuarantine { pack },
        Command::ReopenChangePack {
            pack,
            expected_generation: g,
            baseline_context: None,
        },
        Command::AddWorkUnit {
            pack,
            expected_generation: g,
            kind: "org.example.task".into(),
            spec: None,
            depends_on: vec![],
        },
        Command::QuarantineChangePack {
            pack,
            reason: "again".into(),
        },
        Command::PromoteChangePack {
            pack,
            generation: g,
        },
    ] {
        assert_eq!(
            code(c.cmd(cmd.clone())),
            ErrorCode::InvalidTransition,
            "{cmd:?}"
        );
    }
    // Live work stays fenced.
    for cmd in worker_commands(exe, &lease) {
        assert_eq!(
            code(c.cmd(cmd.clone())),
            ErrorCode::InvalidTransition,
            "{cmd:?}"
        );
    }
    // Restart on the same root: the terminal outcome and the receipt survive.
    let events = h.events(&root, ns).len();
    drop(c);
    drop(h);
    drop(store);
    let (h, _store) = Harness::sqlite_with_store(dir.path(), Some(&ext));
    assert_eq!(h.pack(&root, ns, pack).state, PackState::Abandoned);
    assert_eq!(
        execution(&h, &root, ns, exe).state,
        ExecutionState::Cancelled
    );
    assert_eq!(h.rt.execute(abandon).expect("replay").receipt, receipt);
    assert_eq!(
        h.events(&root, ns).len(),
        events,
        "the replay executes nothing"
    );
}

#[test]
fn dev19_external_invocation_records_survive_abandonment() {
    let (ext, h, root, ns) = setup();
    h.register_extension(&root, ns, &ext, "conformance-fixture-partial");
    let c = h.client(&root, ns);
    let pack = h.create_pack(&root, ns);
    h.seal(&root, ns, pack);
    assert_eq!(
        code(run_partial(&h, &root, ns, pack, "complete-then-crash")),
        ErrorCode::ExtensionFailed
    );
    let records = invocation_events(&h, &root, ns);
    assert!(
        records
            .iter()
            .any(|e| e["kind"] == "extension.invocation_indeterminate"),
        "{records:?}"
    );
    c.cmd(Command::QuarantineChangePack {
        pack,
        reason: "incident".into(),
    })
    .unwrap();
    let g = h.pack(&root, ns, pack).generation;
    c.cmd(Command::AbandonChangePack {
        pack,
        expected_generation: g,
    })
    .unwrap();
    assert_eq!(
        invocation_events(&h, &root, ns),
        records,
        "STARTED/INDETERMINATE kept as recorded"
    );
    // No rerun, explicit or not, on an abandoned pack: nothing new is started.
    let inv = records
        .iter()
        .find(|e| e["kind"] == "extension.invocation_indeterminate")
        .and_then(|e| e["body"]["invocation"].as_str())
        .map(str::to_owned);
    let e = c
        .cmd(Command::RunVerification {
            pack,
            generation: g,
            verifier: "fixture.partial.check".into(),
            config: Some(json!({"variant": "complete-then-exit"})),
            evidence: vec![],
            rerun_of: inv,
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidTransition, "{e}");
    assert_eq!(invocation_events(&h, &root, ns), records);
}

#[test]
fn dev19_only_an_authorized_principal_can_abandon_a_quarantined_pack() {
    let (_e, h, root, ns) = setup();
    let bob = h.register_key_principal(&root, ns);
    let carol = h.register_key_principal(&root, ns);
    let dave = h.register_key_principal(&root, ns);
    h.grant(&root, ns, &bob, &["namespace.read", "changepack.mutate"]);
    let other = h.create_pack(&root, ns);
    let mut cg = h.sign_grant(&root, ns, carol.id(), &["*"], None);
    cg.body
        .constraints
        .insert("aevc.packs".into(), json!([other.to_string()]));
    issue(&h, &root, ns, &resign(cg, &root)).unwrap();
    h.grant(&root, ns, &dave, &["changepack.abandon"]);
    let pack = h.create_pack(&root, ns);
    h.client(&root, ns)
        .cmd(Command::QuarantineChangePack {
            pack,
            reason: "x".into(),
        })
        .unwrap();
    let abandon = Command::AbandonChangePack {
        pack,
        expected_generation: 1,
    };
    for who in [&bob, &carol] {
        let e = h.client(who, ns).cmd(abandon.clone()).unwrap_err();
        assert_eq!(
            (e.code, e.missing_action.as_deref()),
            (ErrorCode::Forbidden, Some("changepack.abandon"))
        );
    }
    // A principal of another Namespace is not authenticated here.
    let foreign_root = Identity::generate();
    let ns2 = h.create_namespace(&foreign_root);
    let _ = ns2;
    assert_eq!(
        code(h.client(&foreign_root, ns).cmd(abandon.clone())),
        ErrorCode::Unauthorized
    );
    assert_eq!(h.pack(&root, ns, pack).state, PackState::Quarantined);
    // The holder of changepack.abandon may.
    h.client(&dave, ns)
        .cmd(abandon)
        .expect("authorized abandon");
    assert_eq!(h.pack(&root, ns, pack).state, PackState::Abandoned);
}

/// Interpretation 6 as refined by the owner at step 7j: an authorized abandon of an OPEN pack
/// cancels every live execution in its own commit (reason `fenced by abandonment`). Afterwards no
/// worker command succeeds, queries report CANCELLED, admitted effects, receipts and invocation
/// history stay, and the outcome survives a restart; the identical replay executes nothing.
#[test]
fn interpretation_6_abandon_fences_live_executions_atomically_and_durably() {
    let ext = Extensions::install();
    let dir = tempfile::tempdir().unwrap();
    let (h, store) = Harness::sqlite_with_store(dir.path(), Some(&ext));
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, &ext);
    let c = h.client(&root, ns);
    let pack = h.create_pack(&root, ns);
    let wu1 = h.add_work(&root, ns, pack);
    let wu2 = h.add_work(&root, ns, pack);
    let (exe1, lease1) = h.start(&root, ns, pack, wu1);
    let (exe2, lease2) = h.start(&root, ns, pack, wu2);
    submit(&h, &root, ns, exe1, &lease1, "ab/1").expect("admitted before");
    let effects = h.pack(&root, ns, pack).candidate_effects;
    assert_eq!(effects.len(), 1);
    let g = h.pack(&root, ns, pack).generation;
    let abandon = c.command_envelope(Command::AbandonChangePack {
        pack,
        expected_generation: g,
    });
    let receipt = h.rt.execute(abandon.clone()).expect("abandon").receipt;

    // One commit: the two cancellations and the abandonment share the request and are the
    // journal's tail.
    let events = h.events(&root, ns);
    let tail = &events[events.len() - 3..];
    let kinds: Vec<&str> = tail.iter().map(|e| e["kind"].as_str().unwrap()).collect();
    assert_eq!(
        kinds,
        [
            "execution.cancelled",
            "execution.cancelled",
            "changepack.abandoned"
        ]
    );
    assert!(tail
        .iter()
        .all(|e| e["request_id"] == tail[2]["request_id"]));
    assert!(tail[..2]
        .iter()
        .all(|e| e["body"]["reason"] == "fenced by abandonment"));

    let fenced = |h: &Harness| {
        for exe in [exe1, exe2] {
            let e = execution(h, &root, ns, exe);
            assert_eq!(e.state, ExecutionState::Cancelled, "{exe}");
            assert_eq!(e.failure.as_deref(), Some("fenced by abandonment"));
        }
        let running = h
            .client(&root, ns)
            .query(Query::ListExecutions {
                pack: Some(pack),
                state: Some(ExecutionState::Running),
                work_unit: None,
                after: None,
                limit: None,
            })
            .expect("list");
        assert!(
            running.as_array().is_some_and(Vec::is_empty)
                || running["executions"].as_array().is_some_and(Vec::is_empty),
            "{running}"
        );
        let p = h.pack(&root, ns, pack);
        assert_eq!(p.state, PackState::Abandoned);
        assert_eq!(p.candidate_effects, effects, "admitted effects kept");
    };
    fenced(&h);
    for (exe, lease) in [(exe1, &lease1), (exe2, &lease2)] {
        for cmd in worker_commands(exe, lease) {
            assert_eq!(
                code(c.cmd(cmd.clone())),
                ErrorCode::InvalidTransition,
                "{cmd:?}"
            );
        }
    }
    // The abandonment's identical replay returns its receipt and executes nothing.
    let n = h.events(&root, ns).len();
    assert_eq!(
        h.rt.execute(abandon.clone()).expect("replay").receipt,
        receipt
    );
    assert_eq!(h.events(&root, ns).len(), n, "the replay executes nothing");

    // Restart on the same root: ABANDONED, both CANCELLED, the receipt; the replay adds nothing.
    drop(c);
    drop(h);
    drop(store);
    let (h, _store) = Harness::sqlite_with_store(dir.path(), Some(&ext));
    fenced(&h);
    assert_eq!(h.rt.execute(abandon).expect("replay").receipt, receipt);
    assert_eq!(h.events(&root, ns).len(), n);
    for cmd in worker_commands(exe2, &lease2) {
        assert_eq!(
            code(h.client(&root, ns).cmd(cmd.clone())),
            ErrorCode::InvalidTransition,
            "after restart: {cmd:?}"
        );
    }
}

/// Interpretation 6: commands are serialized by the Namespace's writer lock, so an effect racing
/// the abandonment either commits first (and is kept, with the execution then CANCELLED) or comes
/// second (and is refused, with no effect). Both orders, deterministically.
#[test]
fn interpretation_6_an_effect_racing_abandonment_commits_before_it_or_not_at_all() {
    let (_e, h, root, ns) = setup();
    let c = h.client(&root, ns);
    for effect_first in [true, false] {
        let pack = h.create_pack(&root, ns);
        let wu = h.add_work(&root, ns, pack);
        let (exe, lease) = h.start(&root, ns, pack, wu);
        let g = h.pack(&root, ns, pack).generation;
        let abandon = Command::AbandonChangePack {
            pack,
            expected_generation: g,
        };
        if effect_first {
            submit(&h, &root, ns, exe, &lease, "race/1").expect("first: admitted");
            c.cmd(abandon).expect("abandon");
            assert_eq!(h.pack(&root, ns, pack).candidate_effects.len(), 1);
        } else {
            c.cmd(abandon).expect("abandon");
            assert_eq!(
                code(submit(&h, &root, ns, exe, &lease, "race/1")),
                ErrorCode::InvalidTransition
            );
            assert!(h.pack(&root, ns, pack).candidate_effects.is_empty());
        }
        assert_eq!(
            execution(&h, &root, ns, exe).state,
            ExecutionState::Cancelled
        );
    }
}

/// Interpretation 6 under real concurrency: a worker submits effects and heartbeats while another
/// thread abandons the pack. Every accepted worker command precedes the abandonment in the
/// journal, every effect accepted is in the pack, and every command after it is refused.
#[test]
fn interpretation_6_concurrent_worker_and_abandonment() {
    let (_e, h, root, ns) = setup();
    let pack = h.create_pack(&root, ns);
    let wu = h.add_work(&root, ns, pack);
    let (exe, lease) = h.start(&root, ns, pack, wu);
    let g = h.pack(&root, ns, pack).generation;
    let (accepted, abandon_seq) = std::thread::scope(|s| {
        let worker = s.spawn(|| {
            let mut accepted = vec![];
            for i in 0..200 {
                let r = if i % 3 == 2 {
                    h.client(&root, ns).cmd(Command::HeartbeatExecution {
                        execution: exe,
                        lease: lease.id,
                        generation: lease.generation,
                    })
                } else {
                    submit(&h, &root, ns, exe, &lease, &format!("cw/{i}"))
                };
                match r {
                    Ok(r) => accepted.push((i % 3 != 2, r.last_seq)),
                    Err(e) => {
                        assert_eq!(e.code, ErrorCode::InvalidTransition, "{e:?}");
                        break;
                    }
                }
            }
            accepted
        });
        std::thread::sleep(std::time::Duration::from_millis(20));
        let r = h
            .client(&root, ns)
            .cmd(Command::AbandonChangePack {
                pack,
                expected_generation: g,
            })
            .expect("abandon");
        (worker.join().unwrap(), r.first_seq)
    });
    assert!(accepted.iter().all(|(_, seq)| *seq < abandon_seq));
    let effects = accepted.iter().filter(|(effect, _)| *effect).count();
    assert_eq!(h.pack(&root, ns, pack).candidate_effects.len(), effects);
    assert_eq!(
        execution(&h, &root, ns, exe).state,
        ExecutionState::Cancelled
    );
    for cmd in worker_commands(exe, &lease) {
        assert_eq!(
            code(h.client(&root, ns).cmd(cmd.clone())),
            ErrorCode::InvalidTransition
        );
    }
}
