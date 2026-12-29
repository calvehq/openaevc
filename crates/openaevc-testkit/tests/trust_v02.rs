//! M4 trust rules not covered by the conformance cases `evidence.origin`,
//! `verification.reregistered_manifest`, `policy.no_clock` and
//! `promotion.stale_evidence_reverified`: imported results and evidence stay inert
//! (AEVC-XCH-0003, ADR 0023 no-elevation), and an attestation expiring as the clock really
//! advances stops qualifying. `verification.wrong_candidate` is `lifecycle.reopen_invalidates`
//! and `evidence.binding`; `verification.invoker_unauthorized` is `authorization_coverage`.

use openaevc::protocol::*;
use openaevc_testkit::*;
use serde_json::json;

fn sealed_kv(h: &Harness, root: &Identity, ns: NamespaceId) -> PackId {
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

/// `evidence.imported_result_inert`: a verification result and its evidence, imported from
/// another Namespace, neither count as facts nor serve as verification inputs.
#[test]
fn imported_results_and_evidence_are_inert() {
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);
    let (ra, rb) = (Identity::generate(), Identity::generate());
    let (a, b) = (h.create_namespace(&ra), h.create_namespace(&rb));
    h.setup_kv(&ra, a, &ext);
    h.setup_kv(&rb, b, &ext);
    let pa = sealed_kv(&h, &ra, a);
    let v = h
        .verify(&ra, a, pa, "kv.expect", json!({"key": "a", "value": "1"}))
        .unwrap();
    let result = v.result.digest.unwrap();
    let r: VerificationResult = serde_json::from_value(
        h.client(&ra, a)
            .query(Query::GetObject { digest: result })
            .unwrap()["envelope"]["body"]
            .clone(),
    )
    .unwrap();
    for d in std::iter::once(result).chain(r.evidence.iter().copied()) {
        let o = h
            .client(&ra, a)
            .query(Query::GetObject { digest: d })
            .unwrap();
        let bytes = b64::decode(o["canonical"].as_str().unwrap()).unwrap();
        h.client(&rb, b)
            .cmd(Command::PutImmutableObject { digest: d, bytes })
            .unwrap();
    }
    let pb = sealed_kv(&h, &rb, b);
    let g = h.pack(&rb, b, pb).generation;
    // Imported evidence is not a verification input...
    let e = h
        .client(&rb, b)
        .cmd(Command::RunVerification {
            pack: pb,
            generation: g,
            verifier: "kv.expect".into(),
            config: Some(json!({"key": "a", "value": "1"})),
            evidence: r.evidence.clone(),
            rerun_of: None,
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::EvidenceInvalid, "{e}");
    // ...and the imported result contributes no fact.
    let d = h.qualify(&rb, b, pb).result.digest.unwrap();
    let f = &h
        .client(&rb, b)
        .query(Query::GetPolicyDecision { digest: d })
        .unwrap()["envelope"]["body"]["facts"];
    assert!(f.get("verification.kv.expect.status").is_none(), "{f}");
    assert!(f.get("evidence.kv.snapshot.count").is_none(), "{f}");
}

/// `promotion.stale_evidence_reverified` with real time: the attestation is valid when first
/// checked; after the clock passes its expiry, the same check fails and the pack can no longer
/// promote on the earlier PASS.
#[test]
fn attestation_expiring_with_the_clock_stops_qualifying() {
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.register_extension(&root, ns, &ext, "conformance-fixture-attestation");
    let doc: PolicyDocument = serde_json::from_value(json!({"name": "org.x.att", "rules": [{"id": "valid", "expr": {"verifier": {"kind": "fixture.attestation.check", "status": "PASS"}}}]})).unwrap();
    h.client(&root, ns)
        .cmd(Command::RegisterPolicy {
            document: doc,
            mandatory: true,
        })
        .unwrap();
    let pack = h.create_pack(&root, ns);
    h.seal(&root, ns, pack);
    let expires = Timestamp::from_unix_nanos(EPOCH_2025 as i128 + 3_600_000_000_000);
    let cfg = json!({"expires_at": expires.to_string()});
    let v = h
        .verify(&root, ns, pack, "fixture.attestation.check", cfg.clone())
        .unwrap();
    assert_eq!(v.result.state.as_deref(), Some("PASS"));
    assert_eq!(
        h.qualify(&root, ns, pack).result.state.as_deref(),
        Some("QUALIFIED")
    );
    h.clock.advance_millis(2 * 3_600_000);
    let v = h
        .verify(&root, ns, pack, "fixture.attestation.check", cfg)
        .unwrap();
    assert_eq!(v.result.state.as_deref(), Some("FAIL"));
    assert_eq!(
        h.promote(&root, ns, pack).unwrap_err().code,
        ErrorCode::NotQualified
    );
    assert_eq!(
        h.qualify(&root, ns, pack).result.state.as_deref(),
        Some("SEALED")
    );
}
