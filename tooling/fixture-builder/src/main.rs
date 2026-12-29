//! `cargo run -p fixture-builder [-- --check]`: writes deterministic golden fixtures to
//! `fixtures/canonical/`. Every SDK's test-suite consumes these files.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use openaevc::core::{
    sign_envelope, signing_digest, IdGeneratorExt, ImmutableObject, SequentialIds,
};
use openaevc::crypto::{Domain, Signer, SigningKey};
use openaevc::protocol::*;
use serde::Serialize;
use serde_json::{json, Value};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn ts(s: &str) -> Timestamp {
    s.parse().unwrap()
}

struct Ctx {
    ids: SequentialIds,
    ns: NamespaceId,
    pri: PrincipalId,
    key: SigningKey,
    runtime_key: SigningKey,
}

impl Ctx {
    fn new() -> Self {
        let ids = SequentialIds::new(7);
        let ns = ids.next();
        let pri = ids.next();
        Ctx {
            ids,
            ns,
            pri,
            key: SigningKey::from_seed([1; 32]),
            runtime_key: SigningKey::from_seed([2; 32]),
        }
    }

    fn env<T: Serialize>(&self, kind: ObjectKind, seq: u64, body: &T) -> ObjectEnvelope {
        let body = serde_json::to_value(body).unwrap();
        ObjectEnvelope {
            kind,
            protocol_version: openaevc::protocol::compat::object_version(kind, &body),
            namespace: self.ns,
            id: None,
            created_seq: seq,
            creator: self.pri,
            body,
            signatures: vec![],
        }
    }
}

fn values() -> Value {
    let valid: Vec<(&str, Value)> = vec![
        ("zero", json!(0)),
        ("uint_23", json!(23)),
        ("uint_24", json!(24)),
        ("uint_255", json!(255)),
        ("uint_256", json!(256)),
        ("uint_65536", json!(65536)),
        ("uint_2_32", json!(4294967296u64)),
        ("max_safe", json!(9007199254740991u64)),
        ("neg_one", json!(-1)),
        ("neg_25", json!(-25)),
        ("min_safe", json!(-9007199254740991i64)),
        ("true", json!(true)),
        ("false", json!(false)),
        ("empty_text", json!("")),
        ("utf8_text", json!("ünïcødé ✓")),
        ("nfd_text_not_normalized", json!("e\u{301}")),
        ("empty_array", json!([])),
        ("empty_map", json!({})),
        ("key_order_length_first", json!({"aa": 1, "b": 2, "a": 3})),
        ("key_order_bytewise", json!({"B": 1, "a": 2, "_": 3})),
        (
            "nested",
            json!({"list": [1, [2, {"x": "y"}]], "map": {"k": false}}),
        ),
        ("long_text_24", json!("abcdefghijklmnopqrstuvwx")),
    ];
    let valid: Vec<Value> = valid
        .into_iter()
        .map(|(name, v)| {
            let b = openaevc::canonical::encode(&v).unwrap();
            json!({"name": name, "json": v, "cbor_hex": hex(&b), "digest": openaevc::crypto::sha256(&b).to_string()})
        })
        .collect();
    let invalid_cbor = json!([
        {"name": "non_shortest_uint", "cbor_hex": "1817"},
        {"name": "non_shortest_length", "cbor_hex": "780161"},
        {"name": "indefinite_array", "cbor_hex": "9f01ff"},
        {"name": "indefinite_map", "cbor_hex": "bf616101ff"},
        {"name": "indefinite_text", "cbor_hex": "7f6161ff"},
        {"name": "unsorted_keys", "cbor_hex": "a2616201616101"},
        {"name": "length_order_violation", "cbor_hex": "a2626161016162 02".replace(' ', "")},
        {"name": "duplicate_keys", "cbor_hex": "a2616101616102"},
        {"name": "half_float", "cbor_hex": "f93c00"},
        {"name": "double_float", "cbor_hex": "fb3ff0000000000000"},
        {"name": "null", "cbor_hex": "f6"},
        {"name": "undefined", "cbor_hex": "f7"},
        {"name": "tag", "cbor_hex": "c074323031332d30332d32315432303a30343a30305a"},
        {"name": "byte_string", "cbor_hex": "4101"},
        {"name": "integer_key", "cbor_hex": "a10101"},
        {"name": "truncated", "cbor_hex": "62c3"},
        {"name": "trailing_bytes", "cbor_hex": "0000"},
        {"name": "invalid_utf8", "cbor_hex": "61ff"},
        {"name": "uint_above_safe", "cbor_hex": "1b0020000000000000"},
        {"name": "nint_below_safe", "cbor_hex": "3b001fffffffffffff"},
        {"name": "empty", "cbor_hex": ""},
    ]);
    let invalid_json = json!([
        {"name": "float", "json": 1.5},
        {"name": "integral_float", "json": 2.0, "requires_float_distinction": true},
        {"name": "null_value", "json": {"a": null}},
        {"name": "uint_above_safe", "json": 9007199254740992u64},
        {"name": "nint_below_safe", "json": -9007199254740992i64},
    ]);
    json!({"protocol_version": PROTOCOL_VERSION, "valid": valid, "invalid_cbor": invalid_cbor, "invalid_json": invalid_json})
}

/// Cross-SDK differential corpus (plan §16.3, T-02): seeded random JSON-model values with their
/// canonical encodings, and mutated encodings labelled valid or invalid by the Rust decoder.
/// Every SDK must agree with each entry byte for byte (encode) and on acceptance and value
/// (decode). The seed is recorded so the corpus can be regenerated and extended.
fn differential() -> Value {
    const SEED: u64 = 0x7e57_d1ff_0000_0001;
    struct R(u64);
    impl R {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }
    const MAX: i64 = 9_007_199_254_740_991;
    const EDGES: &[i64] = &[
        0,
        1,
        23,
        24,
        255,
        256,
        65_535,
        65_536,
        4_294_967_295,
        4_294_967_296,
        MAX,
        -1,
        -24,
        -25,
        -256,
        -257,
        -65_536,
        -65_537,
        -4_294_967_296,
        -4_294_967_297,
        -MAX,
    ];
    const ATOMS: &[&str] = &[
        "",
        "a",
        "b",
        "aa",
        "B",
        "_",
        "é",
        "e\u{301}",
        "✓",
        "😀",
        "\u{0}",
        "\u{7f}",
        "\u{ffff}",
        "line\nbreak",
        "quote\"",
        "\\",
        "日本",
        "z",
    ];
    fn text(r: &mut R) -> String {
        (0..r.below(4))
            .map(|_| ATOMS[r.below(ATOMS.len())])
            .collect()
    }
    fn value(r: &mut R, depth: u32) -> Value {
        match r.below(if depth >= 3 { 4 } else { 7 }) {
            0 => json!(r.below(2) == 0),
            1 => json!(EDGES[r.below(EDGES.len())]),
            2 => json!((r.next() % (2 * MAX as u64 + 1)) as i64 - MAX),
            3 => {
                let n = if r.below(10) == 0 {
                    30 + r.below(300)
                } else {
                    r.below(4)
                };
                json!((0..n)
                    .map(|_| ATOMS[r.below(ATOMS.len())])
                    .collect::<String>())
            }
            4 | 5 => Value::Object(
                (0..r.below(5))
                    .map(|_| (text(r), value(r, depth + 1)))
                    .collect(),
            ),
            _ => Value::Array((0..r.below(5)).map(|_| value(r, depth + 1)).collect()),
        }
    }
    let decode = |b: &[u8]| openaevc::canonical::decode(b).ok();
    let mut r = R(SEED);
    let mut values = vec![];
    let mut encodings = vec![];
    for _ in 0..300 {
        let v = value(&mut r, 0);
        let b = openaevc::canonical::encode(&v).unwrap();
        values.push(json!({"json": v, "cbor_hex": hex(&b)}));
        encodings.push(b);
    }
    let mut decode_cases = vec![];
    let mut push = |op: &str, b: Vec<u8>| {
        let got = decode(&b);
        // Strict decoding: what decodes re-encodes to exactly the input.
        if let Some(v) = &got {
            assert_eq!(openaevc::canonical::encode(v).unwrap(), b, "{op}");
        }
        decode_cases.push(match got {
            Some(v) => json!({"op": op, "cbor_hex": hex(&b), "valid": true, "json": v}),
            None => json!({"op": op, "cbor_hex": hex(&b), "valid": false}),
        });
    };
    for b in &encodings {
        // A strict prefix of one CBOR item is never a complete item.
        push("strict_prefix", b[..r.below(b.len())].to_vec());
        let mut t = b.clone();
        t.push(r.next() as u8);
        push("trailing_byte", t);
        let mut f = b.clone();
        let i = r.below(f.len());
        f[i] ^= 1 << r.below(8);
        push("bit_flip", f);
        let mut x = b.clone();
        let i = r.below(x.len() + 1);
        x.insert(i, r.next() as u8);
        push("byte_insert", x);
    }
    json!({
        "protocol_version": PROTOCOL_VERSION,
        "seed": format!("{SEED:#x}"),
        "about": "Every SDK must encode each `values[].json` to `cbor_hex` exactly, decode it back to `json`, and agree with each `decode[]` entry: valid entries decode to `json` and re-encode to the same bytes; invalid ones are rejected.",
        "values": values,
        "decode": decode_cases,
    })
}

fn objects(cx: &Ctx) -> Value {
    let d = |s: &str| openaevc::crypto::sha256(s.as_bytes());
    let pack = PackId::Change(cx.ids.next());
    let exe: ExecutionId = cx.ids.next();
    let wu: WorkUnitId = cx.ids.next();
    let req: RequestId = cx.ids.next();
    let rti: RuntimeInstanceId = cx.ids.next();
    let t0 = ts("2024-05-01T12:00:00.000000000Z");
    let t1 = ts("2024-05-01T12:00:01.500000000Z");
    let ext = ExtensionRef {
        id: "org.openaevc.reference.kv".into(),
        version: "0.1.0".into(),
        manifest_digest: d("manifest"),
    };
    let resource = ResourceRef {
        kind: "kv.entry".into(),
        locator: "config/limit".into(),
        version: None,
        extension: ext.id.clone(),
    };
    let prov = Provenance {
        actor: cx.pri,
        caller: cx.pri,
        provider: "org.openaevc.testkit.provider".into(),
        worker: Some("worker-1".into()),
        harness: "org.openaevc.testkit.harness".into(),
        extension: Some(ext.clone()),
        grants: vec![d("grant")],
        request_id: req,
        pack,
        generation: 2,
        execution: exe,
        runtime_instance: rti,
        inputs: vec![],
        host_call_transcript: None,
        legacy_external_apply: false,
    };
    let blob = Blob {
        media_type: "application/json".into(),
        data: br#"{"key":"config/limit","value":"42"}"#.to_vec(),
    };
    let grant_body = GrantBody {
        id: cx.ids.next(),
        namespace: cx.ns,
        issuer: cx.pri,
        subject: cx.ids.next(),
        actions: ["changepack.create", "changepack.seal", "kv.*"]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        resources: vec![ResourceSelector {
            kind: "kv.entry".into(),
            locator_prefix: Some("config/".into()),
        }],
        constraints: BTreeMap::new(),
        not_before: t0,
        expires_at: ts("2025-05-01T12:00:00Z"),
        delegation_depth: 1,
        parent: Some(d("parent-grant")),
        nonce: "bm9uY2UtMQ".into(),
    };
    let grant_msg = openaevc::canonical::to_canonical(&grant_body).unwrap();
    let grant = SignedGrant {
        signature: cx.key.sign(Domain::Grant, &grant_msg),
        body: grant_body,
    };
    let policy = PolicyDocument {
        name: "org.example.gates".into(),
        description: Some("Require passing expectation checks.".into()),
        rules: vec![PolicyRule {
            id: "expect-pass".into(),
            expr: Expr::All(vec![
                Expr::Verifier(VerifierCondition {
                    kind: "kv.expect".into(),
                    status: VerificationStatus::Pass,
                }),
                Expr::Not(Box::new(Expr::Evaluator(EvaluatorCondition {
                    kind: "kv.size".into(),
                    verdict: EvaluationVerdict::Deny,
                }))),
            ]),
        }],
    };
    let mut facts = Facts::new();
    facts.insert(
        "verification.kv.expect.status".into(),
        FactValue::Text("PASS".into()),
    );
    facts.insert(
        "kv.keys".into(),
        FactValue::Set(BTreeSet::from(["config/limit".to_string()])),
    );
    facts.insert("kv.count".into(), FactValue::Int(1));
    let effect = AppliedEffect {
        id: cx.ids.next(),
        work_unit: wu,
        kind: "kv.set".into(),
        target: resource.clone(),
        payload: json!({"value": "42"}),
        preconditions: vec![json!({"absent": true})],
        outputs: vec![],
        outcome: json!({"previous": "absent"}),
        provenance: prov.clone(),
    };
    let manifest = ExtensionManifest {
        id: ext.id.clone(),
        version: "0.1.0".into(),
        // The v0.1 golden manifest stays byte-identical: protocol 0.1 and contract 0.1 only.
        protocol: VersionRange::new(PROTOCOL_0_1, PROTOCOL_0_1),
        contract: VersionRange::new(CONTRACT_0_1, CONTRACT_0_1),
        publisher: Some(cx.key.public_key()),
        artifact_digest: d("artifact"),
        resource_kinds: vec![ResourceKindDecl {
            kind: "kv.entry".into(),
            description: None,
        }],
        effect_kinds: vec![EffectKindDecl {
            kind: "kv.set".into(),
            resource_kind: "kv.entry".into(),
            required_actions: vec!["kv.write".into()],
        }],
        verifier_kinds: vec!["kv.expect".into()],
        evaluator_kinds: vec!["kv.size".into()],
        composition_validators: vec!["kv.terminal-values".into()],
        host_capabilities: vec![HostCapability::ResourceRead],
        schemas: BTreeMap::new(),
        execution_modes: vec!["subprocess".into()],
        entrypoint: Entrypoint {
            command: "openaevc-ext-reference-kv".into(),
            args: vec![],
        },
        fact_namespace: None,
        operations: vec![],
        verifier_traits: Default::default(),
    };
    let mut manifest_0_2 = manifest.clone();
    manifest_0_2.contract = VersionRange::new(CONTRACT_0_1, CONTRACT_VERSION);
    manifest_0_2.fact_namespace = Some(ext.id.clone());
    manifest_0_2.verifier_traits = [(
        "kv.expect".to_string(),
        VerifierTraits {
            remediation_capable: true,
            side_effect_class: SideEffectClass::None,
        },
    )]
    .into();
    let transcript = HostCallTranscript {
        effect_proposal_digest: d("proposal"),
        execution: exe,
        invocation_id: "inv_fixture".into(),
        extension_manifest_digest: d("manifest"),
        artifact_digest: d("artifact"),
        contract_version: CONTRACT_VERSION,
        entry_count: 3,
        entries: vec![
            TranscriptEntry {
                seq: 0,
                call: "resource.read".into(),
                request: json!({"resource_ref": resource}),
                response: json!({"content": d("content")}),
                confidentiality: "RESOURCE".into(),
            },
            TranscriptEntry {
                seq: 1,
                call: "clock.now".into(),
                request: json!({}),
                response: json!({"value": "2025-01-01T00:00:00.000000000Z"}),
                confidentiality: "PUBLIC".into(),
            },
            TranscriptEntry {
                seq: 2,
                call: "entropy.random".into(),
                request: json!({"len": 4}),
                response: json!({"bytes": "AAECAw"}),
                confidentiality: "NONCE".into(),
            },
        ],
    };
    let decision = PolicyDecision {
        pack,
        generation: 2,
        candidate: d("candidate"),
        policies: vec![d("policy")],
        facts: facts.clone(),
        outcome: DecisionOutcome::Allow,
        rules: vec![RuleResult {
            policy: d("policy"),
            rule: "expect-pass".into(),
            passed: true,
        }],
        evaluated_at: t1,
        baseline_context: None,
    };
    let run = RunProvenance {
        caller: cx.pri,
        request_id: req,
        runtime_instance: rti,
        invocation: None,
    };
    let record = PromotionRecord {
        id: cx.ids.next(),
        pack,
        generation: 2,
        candidate: d("candidate"),
        policy_decision: d("decision"),
        promoted_by: cx.pri,
        promoted_at: t1,
        request_id: req,
    };
    let promoted = PromotedPack {
        pack,
        generation: 2,
        candidate: d("candidate"),
        effects: vec![EffectSummary {
            kind: "kv.set".into(),
            target: resource.clone(),
        }],
        resources: vec![resource.clone()],
        dependencies: vec![d("dependency")],
        conflicts_with: vec![],
        revision: Some(RevisionInfo {
            relation: RevisionRelation::Amends,
            targets: vec![d("target")],
        }),
        verifications: vec![d("verification")],
        evaluations: vec![d("evaluation")],
        evidence: vec![d("evidence")],
        policy_decisions: vec![d("decision")],
        promotion_record: d("record"),
        extensions: vec![ext.clone()],
        intent: Some(json!({"org.example.summary": "raise limit"})),
        metadata: BTreeMap::new(),
        provenance_root: d("provenance"),
        baseline_context: None,
    };
    let (m0, m1) = (d("member-0"), d("member-1"));
    let baseline = Baseline {
        id: cx.ids.next(),
        members: vec![m0.min(m1), m0.max(m1)],
        edges: vec![CompositionEdge {
            from: m0.max(m1),
            to: m0.min(m1),
            kind: CompositionEdgeKind::Requires,
            relation: None,
        }],
        heads: vec![m0.min(m1), m0.max(m1)],
        policies: vec![d("policy")],
        facts: Facts::new(),
        graph_digest: d("graph"),
        metadata: BTreeMap::new(),
    };
    let receipt = Receipt {
        request_id: req,
        command: "SealChangePack".into(),
        caller: cx.pri,
        envelope_digest: d("envelope"),
        result: CommandResult {
            id: Some(pack.to_string()),
            generation: Some(2),
            state: Some("SEALED".into()),
            ..Default::default()
        },
        first_seq: 10,
        last_seq: 10,
        runtime_instance: rti,
        completed_at: t1,
    };
    let checkpoint = JournalCheckpoint {
        sequence: 100,
        event_hash: d("event-100"),
        runtime_key: cx.runtime_key.public_key(),
        runtime_instance: rti,
        created_at: t1,
    };
    let mut bodies: Vec<(&str, ObjectKind, Value)> = vec![
        (
            "blob",
            ObjectKind::Blob,
            serde_json::to_value(&blob).unwrap(),
        ),
        (
            "capability_grant",
            ObjectKind::CapabilityGrant,
            serde_json::to_value(&grant).unwrap(),
        ),
        (
            "revocation",
            ObjectKind::Revocation,
            serde_json::to_value(Revocation {
                grant: grant.body.id,
                grant_digest: d("grant"),
                revoked_by: cx.pri,
                revoked_at: t1,
                reason: Some("rotated".into()),
            })
            .unwrap(),
        ),
        (
            "policy_document",
            ObjectKind::PolicyDocument,
            serde_json::to_value(&policy).unwrap(),
        ),
        (
            "policy_decision",
            ObjectKind::PolicyDecision,
            serde_json::to_value(&decision).unwrap(),
        ),
        (
            "extension_manifest",
            ObjectKind::ExtensionManifest,
            serde_json::to_value(&manifest).unwrap(),
        ),
        (
            "candidate",
            ObjectKind::Candidate,
            serde_json::to_value(Candidate {
                pack,
                generation: 2,
                effects: vec![effect.clone()],
            })
            .unwrap(),
        ),
        (
            "observation",
            ObjectKind::Observation,
            serde_json::to_value(Observation {
                id: cx.ids.next(),
                execution: exe,
                pack,
                generation: 2,
                work_unit: wu,
                producer: cx.pri,
                observed_at: t0,
                kind: "kv.read".into(),
                payload: Some(json!({"value": "41"})),
                blob: Some(d("blob")),
                related_resources: vec![resource.clone()],
                related_effects: vec![effect.id],
                provenance: prov.clone(),
            })
            .unwrap(),
        ),
        (
            "evidence",
            ObjectKind::Evidence,
            serde_json::to_value(Evidence {
                id: cx.ids.next(),
                kind: "kv.snapshot".into(),
                producer: cx.pri,
                pack,
                generation: 2,
                candidate: d("candidate"),
                payload: d("blob"),
                media_type: "application/json".into(),
                schema: Some(SchemaRef {
                    id: "kv.snapshot".into(),
                    version: "1".into(),
                }),
                sources: vec![NodeRef::from(exe)],
                extension: Some(ext.clone()),
                created_at: t1,
                origin: None,
            })
            .unwrap(),
        ),
        (
            "verification_result",
            ObjectKind::VerificationResult,
            serde_json::to_value(VerificationResult {
                id: cx.ids.next(),
                pack,
                generation: 2,
                candidate: d("candidate"),
                verifier: "kv.expect".into(),
                extension: Some(ext.clone()),
                config: Some(json!({"key": "config/limit", "value": "42"})),
                status: VerificationStatus::Pass,
                evidence: vec![d("evidence")],
                findings: vec![Finding {
                    code: "kv.match".into(),
                    message: "value matches".into(),
                    resource: Some(resource.clone()),
                }],
                facts: facts.clone(),
                started_at: t0,
                finished_at: t1,
                provenance: run.clone(),
                remediation_subject: None,
                baseline_context: None,
            })
            .unwrap(),
        ),
        (
            "evaluation_result",
            ObjectKind::EvaluationResult,
            serde_json::to_value(EvaluationResult {
                id: cx.ids.next(),
                pack,
                generation: 2,
                candidate: d("candidate"),
                evaluator: "kv.size".into(),
                extension: Some(ext.clone()),
                config: Some(json!({"max_keys": 10})),
                verdict: EvaluationVerdict::Allow,
                metrics: BTreeMap::from([("kv.keys".to_string(), 1)]),
                facts: Facts::new(),
                inputs: vec![d("verification")],
                started_at: t0,
                finished_at: t1,
                provenance: run,
                baseline_context: None,
            })
            .unwrap(),
        ),
        (
            "promoted_pack",
            ObjectKind::PromotedPack,
            serde_json::to_value(&promoted).unwrap(),
        ),
        (
            "promotion_record",
            ObjectKind::PromotionRecord,
            serde_json::to_value(&record).unwrap(),
        ),
        (
            "receipt",
            ObjectKind::Receipt,
            serde_json::to_value(&receipt).unwrap(),
        ),
        (
            "baseline",
            ObjectKind::Baseline,
            serde_json::to_value(&baseline).unwrap(),
        ),
        (
            "journal_checkpoint",
            ObjectKind::JournalCheckpoint,
            serde_json::to_value(&checkpoint).unwrap(),
        ),
        // v0.2 additions (appended so v0.1 entries keep their bytes).
        (
            "host_call_transcript",
            ObjectKind::HostCallTranscript,
            serde_json::to_value(&transcript).unwrap(),
        ),
        (
            "extension_manifest_contract_0_2",
            ObjectKind::ExtensionManifest,
            serde_json::to_value(&manifest_0_2).unwrap(),
        ),
        // D9 (AEVC-XCH-0005): two chunks, the last one byte long.
        (
            "blob_manifest",
            ObjectKind::BlobManifest,
            serde_json::to_value(&openaevc::protocol::BlobManifest {
                total_length: 65_537,
                chunk_size: 65_536,
                chunks: vec![d("chunk-0"), d("chunk-1")],
                content_digest: d("content"),
                media_type: Some("application/octet-stream".into()),
            })
            .unwrap(),
        ),
    ];
    // v0.2 forms of v0.1 kinds (AEVC-VER-0005): the v0.1 bodies above plus their 0.2 fields,
    // appended so every earlier entry keeps its bytes.
    let base = |name: &str| bodies.iter().find(|b| b.0 == name).unwrap().2.clone();
    let invocation = serde_json::to_value(InvocationProvenance {
        invocation_id: "inv_fixture".into(),
        contract: CONTRACT_VERSION,
        manifest_digest: d("manifest"),
        artifact_digest: d("artifact"),
        granted_capabilities: vec![HostCapability::ResourceRead],
        side_effect_class: SideEffectClass::None,
        runner: "linux-bwrap".into(),
        attempt: 1,
        rerun_of: None,
        legacy_contract_0_1: false,
    })
    .unwrap();
    let context = serde_json::to_value(BaselineContext::Baseline(d("baseline"))).unwrap();
    let no_context = serde_json::to_value(BaselineContext::None).unwrap();
    let mut evidence_0_2 = base("evidence");
    evidence_0_2["origin"] = json!(EvidenceOrigin::HostInvocation);
    let mut verification_0_2 = base("verification_result");
    verification_0_2["provenance"]["invocation"] = invocation.clone();
    verification_0_2["baseline_context"] = context.clone();
    verification_0_2["remediation_subject"] = json!(d("remediation"));
    let mut evaluation_0_2 = base("evaluation_result");
    evaluation_0_2["provenance"]["invocation"] = invocation;
    evaluation_0_2["baseline_context"] = no_context;
    let mut decision_0_2 = base("policy_decision");
    decision_0_2["baseline_context"] = context.clone();
    let mut promoted_0_2 = base("promoted_pack");
    promoted_0_2["baseline_context"] = context;
    // CAP-0009: a pack-scoped grant (constraints existed in v0.1, so its stamp stays 0.1).
    let mut scoped = grant.body.clone();
    scoped
        .constraints
        .insert("aevc.packs".into(), json!([pack.to_string()]));
    let scoped_msg = openaevc::canonical::to_canonical(&scoped).unwrap();
    let scoped = SignedGrant {
        signature: cx.key.sign(Domain::Grant, &scoped_msg),
        body: scoped,
    };
    bodies.extend([
        ("evidence_0_2_origin", ObjectKind::Evidence, evidence_0_2),
        (
            "verification_result_0_2",
            ObjectKind::VerificationResult,
            verification_0_2,
        ),
        (
            "evaluation_result_0_2",
            ObjectKind::EvaluationResult,
            evaluation_0_2,
        ),
        (
            "policy_decision_0_2",
            ObjectKind::PolicyDecision,
            decision_0_2,
        ),
        ("promoted_pack_0_2", ObjectKind::PromotedPack, promoted_0_2),
        (
            "capability_grant_pack_scoped",
            ObjectKind::CapabilityGrant,
            serde_json::to_value(&scoped).unwrap(),
        ),
    ]);
    let mut valid = Vec::new();
    for (i, (name, kind, body)) in bodies.into_iter().enumerate() {
        let mut env = cx.env(kind, i as u64 + 1, &body);
        if matches!(kind, ObjectKind::Receipt | ObjectKind::JournalCheckpoint) {
            env = sign_envelope(env, &cx.runtime_key).unwrap();
        }
        if kind == ObjectKind::Baseline {
            env.id = Some(baseline.id.to_string());
        }
        valid.push(valid_object(name, env));
    }
    // The same content signed by two keys: a different object (identity covers the signature
    // set) with the same signing digest.
    let blob_env = cx.env(ObjectKind::Blob, 1, &blob);
    let both = sign_envelope(
        sign_envelope(blob_env.clone(), &cx.key).unwrap(),
        &cx.runtime_key,
    )
    .unwrap();
    valid.push(valid_object("blob_two_signatures", both.clone()));
    // Invalid objects.
    let good = ImmutableObject::build(blob_env.clone()).unwrap();
    let raw = |v: Value| hex(&openaevc::canonical::encode(&v).unwrap());
    let mut unknown = serde_json::to_value(&blob_env).unwrap();
    unknown["surprise"] = json!(1);
    let mut body_extra = serde_json::to_value(&blob_env).unwrap();
    body_extra["body"]["x"] = json!(1);
    let mut wrong_kind = serde_json::to_value(&blob_env).unwrap();
    wrong_kind["kind"] = json!("policy_document");
    let mut future = serde_json::to_value(&blob_env).unwrap();
    future["protocol_version"] = json!("9.0.0");
    let mut unknown_kind = serde_json::to_value(&blob_env).unwrap();
    unknown_kind["kind"] = json!("branch");
    let mut short_ts = serde_json::to_value(&blob_env).unwrap();
    short_ts["kind"] = json!("revocation");
    short_ts["body"] = json!({
        "grant": "grt_agjdus24nvyadaareizuivlgo4",
        "grant_digest": format!("sha256:{}", "1".repeat(64)),
        "revoked_by": cx.pri,
        "revoked_at": "2024-05-01T12:00:00.123Z"
    });
    let mut forged = sign_envelope(blob_env.clone(), &cx.runtime_key).unwrap();
    forged.created_seq = 99;
    let mut unsorted = both.clone();
    unsorted.signatures.reverse();
    let mut duplicate = both.clone();
    duplicate
        .signatures
        .insert(0, duplicate.signatures[0].clone());
    // Wrong preimages: the canonical unsigned bytes instead of their SHA-256, and the signing
    // digest in another domain.
    let unsigned_bytes = openaevc::canonical::to_canonical(&blob_env).unwrap();
    let sd = signing_digest(&blob_env).unwrap();
    let with_sig = |sig: Signature| {
        let mut e = blob_env.clone();
        e.signatures = vec![SignatureEntry {
            public_key: cx.key.public_key(),
            signature: sig,
        }];
        raw(serde_json::to_value(&e).unwrap())
    };
    let over_bytes = with_sig(cx.key.sign(Domain::Object, &unsigned_bytes));
    let wrong_domain = with_sig(cx.key.sign(Domain::Request, sd.as_bytes()));
    let invalid = json!([
        {"name": "digest_mismatch", "cbor_hex": hex(good.bytes()), "digest": openaevc::crypto::sha256(b"x").to_string(), "error": "DIGEST_MISMATCH"},
        {"name": "unknown_envelope_field", "cbor_hex": raw(unknown), "error": "CANONICAL_ENCODING_ERROR"},
        {"name": "unknown_body_field", "cbor_hex": raw(body_extra), "error": "INVALID_ARGUMENT"},
        {"name": "body_does_not_match_kind", "cbor_hex": raw(wrong_kind), "error": "INVALID_ARGUMENT"},
        {"name": "non_canonical_timestamp", "cbor_hex": raw(short_ts), "error": "INVALID_ARGUMENT"},
        {"name": "unsupported_protocol_version", "cbor_hex": raw(future), "error": "PROTOCOL_VERSION_UNSUPPORTED"},
        {"name": "unknown_object_kind", "cbor_hex": raw(unknown_kind), "error": "CANONICAL_ENCODING_ERROR"},
        {"name": "forged_signature", "cbor_hex": raw(serde_json::to_value(&forged).unwrap()), "error": "UNAUTHORIZED"},
        {"name": "unsorted_signatures", "cbor_hex": raw(serde_json::to_value(&unsorted).unwrap()), "error": "CANONICAL_ENCODING_ERROR"},
        {"name": "duplicate_signer", "cbor_hex": raw(serde_json::to_value(&duplicate).unwrap()), "error": "CANONICAL_ENCODING_ERROR"},
        {"name": "signature_over_unhashed_bytes", "cbor_hex": over_bytes, "error": "UNAUTHORIZED"},
        {"name": "signature_in_wrong_domain", "cbor_hex": wrong_domain, "error": "UNAUTHORIZED"},
        {"name": "map_length_mismatch", "cbor_hex": format!("a1{}", &hex(good.bytes())[2..]), "error": "CANONICAL_ENCODING_ERROR"},
    ]);
    json!({"protocol_version": PROTOCOL_VERSION, "valid": valid, "invalid": invalid})
}

fn valid_object(name: &str, env: ObjectEnvelope) -> Value {
    let obj = ImmutableObject::build(env).unwrap();
    let refs: Vec<String> = obj
        .references()
        .unwrap()
        .iter()
        .map(|d| d.to_string())
        .collect();
    let mut v = json!({
        "name": name,
        "kind": obj.kind(),
        "json": openaevc::canonical::to_value(obj.envelope()).unwrap(),
        "cbor_hex": hex(obj.bytes()),
        "digest": obj.digest().to_string(),
        "references": refs,
    });
    if !obj.envelope().signatures.is_empty() {
        v["signing_digest"] = json!(signing_digest(obj.envelope()).unwrap());
    }
    v
}

fn signatures(cx: &Ctx) -> Value {
    let key = SigningKey::from_seed([3; 32]);
    // A protocol-0.1 request: its golden bytes and signature predate 0.2 and never change.
    let env = CommandEnvelope {
        protocol_version: openaevc::protocol::PROTOCOL_0_1,
        request_id: cx.ids.next(),
        namespace: Some(cx.ns),
        caller: cx.pri,
        act_as: None,
        nonce: "c2lnbmF0dXJlLWZpeHR1cmU".into(),
        issued_at: ts("2024-05-01T12:00:00.000000000Z"),
        expires_at: None,
        body: Command::SealChangePack {
            pack: PackId::Change(cx.ids.next()),
            expected_generation: 3,
        },
        signature: None,
    };
    let unsigned = serde_json::to_value(&env).unwrap();
    let msg = openaevc::canonical::encode(&unsigned).unwrap();
    let grant = GrantBody {
        id: cx.ids.next(),
        namespace: cx.ns,
        issuer: cx.pri,
        subject: cx.ids.next(),
        actions: BTreeSet::from(["*".to_string()]),
        resources: vec![],
        constraints: BTreeMap::new(),
        not_before: ts("2024-01-01T00:00:00Z"),
        expires_at: ts("2030-01-01T00:00:00Z"),
        delegation_depth: 0,
        parent: None,
        nonce: "Z3JhbnQ".into(),
    };
    let gv = serde_json::to_value(&grant).unwrap();
    let gmsg = openaevc::canonical::encode(&gv).unwrap();
    let object = cx.env(
        ObjectKind::Blob,
        1,
        &Blob {
            media_type: "text/plain".into(),
            data: b"signed".to_vec(),
        },
    );
    let ov = serde_json::to_value(&object).unwrap();
    let od = signing_digest(&object).unwrap();
    json!({
        "description": "Ed25519 over \"OPENAEVC/1 <domain>\\n\" || message. request and grant: message = canonical(unsigned value). object: message = the 32 raw bytes of SHA-256(canonical(envelope without signatures)).",
        "cases": [
            {"name": "command_envelope", "domain": "request", "seed_hex": hex(&[3; 32]), "public_key": key.public_key(),
             "unsigned": unsigned, "message_hex": hex(&msg), "signature": key.sign(Domain::Request, &msg)},
            {"name": "grant", "domain": "grant", "seed_hex": hex(&[3; 32]), "public_key": key.public_key(),
             "unsigned": gv, "message_hex": hex(&gmsg), "signature": key.sign(Domain::Grant, &gmsg)},
            {"name": "object", "domain": "object", "seed_hex": hex(&[3; 32]), "public_key": key.public_key(),
             "unsigned": ov, "signing_digest": od, "message_hex": hex(od.as_bytes()), "signature": key.sign(Domain::Object, od.as_bytes())},
        ],
        "invalid": invalid_signatures(&key, &msg),
    })
}

/// Signatures every verifier must reject (strict Ed25519 and strict base64url, AEVC-ID-0006).
fn invalid_signatures(key: &SigningKey, msg: &[u8]) -> Value {
    let b64 = |b: &[u8]| openaevc::protocol::b64::encode(b);
    let good = key.sign(Domain::Request, msg);
    let pk = key.public_key().to_string();
    // S + L: the same signature with a non-canonical scalar.
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut high = good.as_bytes().to_vec();
    let mut carry = 0u16;
    for i in 0..32 {
        let v = high[32 + i] as u16 + L[i] as u16 + carry;
        high[32 + i] = v as u8;
        carry = v >> 8;
    }
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let mut forged = [0u8; 64];
    forged[0] = 1;
    let good_text = good.to_string();
    json!([
        {"name": "small_order_key_universal_forgery", "domain": "request", "message_hex": hex(msg),
         "public_key": format!("ed25519:{}", b64(&identity)), "signature": b64(&forged)},
        {"name": "non_canonical_s", "domain": "request", "message_hex": hex(msg),
         "public_key": pk, "signature": b64(&high)},
        {"name": "padded_signature", "domain": "request", "message_hex": hex(msg),
         "public_key": pk, "signature": format!("{good_text}==")},
        {"name": "invalid_base64_character", "domain": "request", "message_hex": hex(msg),
         "public_key": pk, "signature": format!("{}!{}", &good_text[..10], &good_text[10..])},
        {"name": "truncated_signature", "domain": "request", "message_hex": hex(msg),
         "public_key": pk, "signature": good_text[..good_text.len() - 2].to_string()},
    ])
}

fn identifiers(cx: &Ctx) -> Value {
    let cpk: ChangePackId = cx.ids.next();
    json!({
        "valid": [cx.ns.to_string(), cx.pri.to_string(), cpk.to_string(), cpk.to_string().to_uppercase().replacen("CPK_", "cpk_", 1),
                  cpk.to_string().to_uppercase(),
                  format!("sha256:{}", "0".repeat(64)), "2024-05-01T12:00:00Z", "2024-05-01T12:00:00.123456789Z"],
        "invalid": ["cpk_", "cpk_agjdus24nvyadaareizuivlgo", "xyz_agjdus24nvyadaareizuivlgo4", "cpk_aaaaaaaaaaaaaaaaaaaaaaaaaa",
                    // Case folding is ASCII-only; no trailing whitespace.
                    format!("c\u{212a}k_{}", &cpk.to_string()[4..]).replace("c\u{212a}k", "cp\u{212a}"), format!("{cpk}\n"),
                    format!("sha256:{}", "A".repeat(64)), format!("md5:{}", "0".repeat(32)), "2024-05-01T12:00:00+01:00", "2024-13-01T00:00:00Z", ""],
    })
}

fn authority(cx: &Ctx) -> Value {
    use openaevc::authority::sign_grant;
    let t = |s: &str| ts(s);
    let key = |n: u8| SigningKey::from_seed([n; 32]);
    let (root_k, alice_k, bob_k, carol_k) = (key(10), key(11), key(12), key(13));
    let root: PrincipalId = cx.ids.next();
    let alice: PrincipalId = cx.ids.next();
    let bob: PrincipalId = cx.ids.next();
    let carol: PrincipalId = cx.ids.next();
    let principal = |id: PrincipalId, k: &SigningKey| json!({"id": id, "kind": "KEY", "public_key": k.public_key()});
    let body = |id: GrantId,
                issuer,
                subject,
                actions: &[&str],
                parent: Option<Digest>,
                depth: u32,
                exp: &str| GrantBody {
        id,
        namespace: cx.ns,
        issuer,
        subject,
        actions: actions.iter().map(|s| s.to_string()).collect(),
        resources: vec![ResourceSelector {
            kind: "kv.*".into(),
            locator_prefix: Some("app/".into()),
        }],
        constraints: BTreeMap::new(),
        not_before: t("2024-01-01T00:00:00Z"),
        expires_at: t(exp),
        delegation_depth: depth,
        parent,
        nonce: "Zml4dHVyZQ".into(),
    };
    // Grants are referenced by the object digest of the `capability_grant` object holding them.
    let seq = std::cell::Cell::new(0u64);
    let object = |g: &SignedGrant| {
        seq.set(seq.get() + 1);
        let env = ObjectEnvelope {
            kind: ObjectKind::CapabilityGrant,
            protocol_version: openaevc::protocol::PROTOCOL_0_1,
            namespace: cx.ns,
            id: Some(g.body.id.to_string()),
            created_seq: seq.get(),
            creator: g.body.issuer,
            body: serde_json::to_value(g).unwrap(),
            signatures: vec![],
        };
        ImmutableObject::build(env).unwrap()
    };
    let entry = |o: &ImmutableObject| json!({"digest": o.digest(), "grant": o.envelope().body, "object_cbor_hex": hex(o.bytes())});
    let g_alice = sign_grant(
        body(
            cx.ids.next(),
            root,
            alice,
            &["changepack.*", "kv.write"],
            None,
            1,
            "2030-01-01T00:00:00Z",
        ),
        &root_k,
    )
    .unwrap();
    let o_alice = object(&g_alice);
    let d_alice = o_alice.digest();
    let g_bob = sign_grant(
        body(
            cx.ids.next(),
            alice,
            bob,
            &["changepack.create"],
            Some(d_alice),
            0,
            "2029-01-01T00:00:00Z",
        ),
        &alice_k,
    )
    .unwrap();
    let o_bob = object(&g_bob);
    let d_bob = o_bob.digest();
    let g_bob_wide = sign_grant(
        body(
            cx.ids.next(),
            alice,
            bob,
            &["baseline.create"],
            Some(d_alice),
            0,
            "2029-01-01T00:00:00Z",
        ),
        &alice_k,
    )
    .unwrap();
    let o_bob_wide = object(&g_bob_wide);
    let g_carol_expired = sign_grant(
        body(
            cx.ids.next(),
            root,
            carol,
            &["changepack.seal"],
            None,
            0,
            "2024-02-01T00:00:00Z",
        ),
        &root_k,
    )
    .unwrap();
    let o_carol = object(&g_carol_expired);
    let mut g_forged = sign_grant(
        body(
            cx.ids.next(),
            root,
            carol,
            &["changepack.create"],
            None,
            0,
            "2030-01-01T00:00:00Z",
        ),
        &carol_k,
    )
    .unwrap();
    g_forged.body.nonce = "Zm9yZ2Vk".into();
    let o_forged = object(&g_forged);
    let res = |loc: &str| json!({"kind": "kv.entry", "locator": loc, "extension": "org.openaevc.reference.kv"});
    json!({
        "description": "Authorization matrix. `expect` is ALLOW or an error code; `chain` lists grant digests leaf first. A grant digest (and every `parent`) is the object digest of the `capability_grant` object holding the signed grant: SHA-256 of `object_cbor_hex`.",
        "now": "2025-01-01T00:00:00.000000000Z",
        "namespace": cx.ns,
        "roots": [root],
        "principals": [principal(root, &root_k), principal(alice, &alice_k), principal(bob, &bob_k), principal(carol, &carol_k)],
        "grants": [
            entry(&o_alice),
            entry(&o_bob),
            entry(&o_bob_wide),
            entry(&o_carol),
            entry(&o_forged),
        ],
        "cases": [
            {"name": "root_implicit", "principal": root, "action": "baseline.create", "expect": "ALLOW", "chain": []},
            {"name": "direct_grant", "principal": alice, "action": "changepack.seal", "resource": res("app/1"), "expect": "ALLOW", "chain": [d_alice]},
            {"name": "scoped_grant_is_not_namespace_wide", "principal": alice, "action": "changepack.seal", "expect": "FORBIDDEN", "chain": []},
            {"name": "resource_outside_selector", "principal": alice, "action": "kv.write", "resource": res("other/1"), "expect": "FORBIDDEN", "chain": []},
            {"name": "delegated", "principal": bob, "action": "changepack.create", "resource": res("app/2"), "expect": "ALLOW", "chain": [d_bob, d_alice]},
            {"name": "delegation_widening", "principal": bob, "action": "baseline.create", "resource": res("app/2"), "expect": "FORBIDDEN", "chain": []},
            {"name": "default_deny", "principal": bob, "action": "changepack.promote", "expect": "FORBIDDEN", "chain": []},
            {"name": "expired", "principal": carol, "action": "changepack.seal", "resource": res("app/3"), "expect": "CAPABILITY_EXPIRED", "chain": []},
        {"name": "forged_signature", "principal": carol, "action": "changepack.create", "resource": res("app/3"), "expect": "FORBIDDEN", "chain": []},
            {"name": "revoked_parent", "principal": bob, "action": "changepack.create", "resource": res("app/2"), "revoked": [g_alice.body.id], "expect": "CAPABILITY_REVOKED", "chain": []},
        ],
    })
}

/// Cross-SDK golden for the chunked-upload helpers (AEVC-XCH-0005): every SDK must build these
/// exact chunk and manifest digests from the content `byte i = (i * 7 + 3) mod 256`, with
/// client-built objects at `created_seq` 0.
fn chunked(cx: &Ctx) -> Value {
    const CS: usize = 65_536;
    let total = 2 * CS + 3;
    let data: Vec<u8> = (0..total).map(|i| ((i * 7 + 3) % 256) as u8).collect();
    let build = |kind: ObjectKind, body: Value| {
        ImmutableObject::build(ObjectEnvelope {
            kind,
            protocol_version: openaevc::protocol::compat::object_version(kind, &body),
            namespace: cx.ns,
            id: None,
            created_seq: 0,
            creator: cx.pri,
            body,
            signatures: vec![],
        })
        .unwrap()
        .digest()
    };
    let chunks: Vec<Digest> = data
        .chunks(CS)
        .map(|d| {
            build(
                ObjectKind::Blob,
                json!({"media_type": "application/octet-stream", "data": openaevc::protocol::b64::encode(d)}),
            )
        })
        .collect();
    let content = openaevc::crypto::sha256(&data);
    let manifest = build(
        ObjectKind::BlobManifest,
        json!({"total_length": total, "chunk_size": CS, "chunks": chunks,
               "content_digest": content, "media_type": "application/x-golden"}),
    );
    json!({
        "description": "content byte i = (i * 7 + 3) mod 256; chunks are blob objects (media type application/octet-stream) and the manifest is a blob_manifest, all with created_seq 0",
        "namespace": cx.ns,
        "creator": cx.pri,
        "total_length": total,
        "chunk_size": CS,
        "media_type": "application/x-golden",
        "chunks": chunks,
        "content_digest": content,
        "manifest": manifest,
    })
}

fn main() {
    let check = std::env::args().any(|a| a == "--check");
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/canonical");
    let cx = Ctx::new();
    let files = [
        ("values.json", values()),
        ("differential.json", differential()),
        ("objects.json", objects(&cx)),
        ("signatures.json", signatures(&cx)),
        ("identifiers.json", identifiers(&cx)),
        ("../authority/matrix.json", authority(&cx)),
        ("chunked.json", chunked(&cx)),
    ];
    let mut stale = false;
    for (name, v) in files {
        let content = serde_json::to_string_pretty(&v).unwrap() + "\n";
        let path = root.join(name);
        if check {
            if std::fs::read_to_string(&path).ok().as_deref() != Some(content.as_str()) {
                eprintln!(
                    "fixtures/canonical/{name} is out of date; run `cargo run -p fixture-builder`"
                );
                stale = true;
            }
        } else {
            std::fs::write(&path, &content).unwrap();
            println!("wrote fixtures/canonical/{name}");
        }
        // Package-local copies so the published conformance crate is self-contained.
        if ["values.json", "objects.json", "signatures.json"].contains(&name) {
            let copy = root
                .join("../../crates/openaevc-conformance/fixtures")
                .join(name);
            if check {
                if std::fs::read_to_string(&copy).ok().as_deref() != Some(content.as_str()) {
                    eprintln!("crates/openaevc-conformance/fixtures/{name} is out of date; run `cargo run -p fixture-builder`");
                    stale = true;
                }
            } else {
                std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
                std::fs::write(&copy, &content).unwrap();
            }
        }
    }
    if stale {
        std::process::exit(1);
    }
}
