//! Boundary acceptance tests B-01–B-04, B-07–B-10 (plan §2.4; threat register T-12, T-24). B-05
//! and B-06 are Scenarios N and O; B-07's out-of-tree shim runs against the daemon
//! (`bins/openaevcd/tests/boundary_daemon.rs`).
//!
//! The reference runtime only, in process: no Calve crate, Git or vendor SDK is a dependency
//! (`b_boundary_dependencies`), and nothing here runs `git`. Workers are generic: a key
//! principal registered as an execution provider with opaque identifiers.

use std::collections::{BTreeMap, BTreeSet};

use openaevc::execution::ExecutionSession as _;
use openaevc::protocol::*;
use openaevc_testkit::*;
use serde_json::{json, Value};

/// Opaque execution metadata: what a worker tells the runtime about itself.
#[derive(Clone)]
struct Meta {
    provider: &'static str,
    harness: &'static str,
    kind: &'static str,
    worker: &'static str,
    attributes: &'static [(&'static str, &'static str)],
}

const OPAQUE: Meta = Meta {
    provider: "org.example.p7f3a",
    harness: "org.example.h41d2",
    kind: "org.example.k0c9e",
    worker: "w-5e1b2a",
    attributes: &[("org.example.a1", "x9q7")],
};

/// A provider whose names look like a vendor's: they must mean nothing to the runtime.
const VENDORISH: Meta = Meta {
    provider: "com.vendor.agent-cli",
    harness: "com.vendor.agent-cli.harness",
    kind: "com.vendor.agent",
    worker: "vendor-session-0001",
    attributes: &[("com.vendor.model", "vendor-model-large")],
};

fn setup() -> (Extensions, Harness, Identity, NamespaceId) {
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.register_extension(&root, ns, &ext, "openaevc-ext-reference-kv");
    (ext, h, root, ns)
}

fn worker(h: &Harness, root: &Identity, ns: NamespaceId, actions: &[&str]) -> Identity {
    let w = h.register_key_principal(root, ns);
    h.grant(root, ns, &w, actions);
    w
}

fn register_provider(h: &Harness, root: &Identity, ns: NamespaceId, who: &Identity, m: &Meta) {
    h.client(root, ns)
        .cmd(Command::RegisterProvider {
            provider: ProviderDescriptor {
                id: m.provider.into(),
                version: "1.0.0".into(),
                worker_kinds: vec![m.kind.into()],
                harnesses: vec![m.harness.into()],
                required_actions: vec![],
                cancellation: false,
                resumable: false,
                heartbeat: true,
                limits: BTreeMap::new(),
                provenance_fields: vec![],
                principal: who.id(),
            },
        })
        .expect("register provider");
}

fn request(
    h: &Harness,
    root: &Identity,
    ns: NamespaceId,
    pack: PackId,
    m: &Meta,
) -> ExecutionRequest {
    let wu = h.add_work(root, ns, pack);
    let g = h.pack(root, ns, pack).generation;
    ExecutionRequest {
        provider: m.provider.into(),
        harness: m.harness.into(),
        worker: Some(WorkerInfo {
            id: m.worker.into(),
            kind: m.kind.into(),
            attributes: m
                .attributes
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect(),
        }),
        ..h.execution_request(pack, g, wu)
    }
}

/// `who` runs `effects` in `pack` as an execution described by `m`; returns the execution.
fn run_as(
    h: &Harness,
    root: &Identity,
    ns: NamespaceId,
    who: &Identity,
    pack: PackId,
    m: &Meta,
    effects: &[EffectProposal],
) -> ExecutionId {
    let r = h
        .client(who, ns)
        .cmd(Command::StartExecution {
            request: request(h, root, ns, pack, m),
        })
        .expect("start execution");
    let exe: ExecutionId = receipt_id(&r);
    let lease = r.result.lease.expect("lease");
    let mut s = ClientSession {
        client: h.client(who, ns),
        execution: exe,
        lease: lease.id,
        generation: lease.generation,
    };
    s.heartbeat().expect("heartbeat");
    for e in effects {
        assert!(
            s.submit_effect(e.clone()).expect("submit"),
            "effect admitted"
        );
    }
    h.client(who, ns)
        .cmd(Command::CompleteExecution {
            execution: exe,
            lease: lease.id,
        })
        .expect("complete");
    exe
}

fn candidate(
    h: &Harness,
    root: &Identity,
    ns: NamespaceId,
    digest: Digest,
) -> (Candidate, Vec<u8>) {
    let v = h
        .client(root, ns)
        .query(Query::GetObject { digest })
        .expect("get candidate");
    let bytes = b64::decode(v["canonical"].as_str().expect("canonical bytes")).expect("base64");
    let obj: ObjectEnvelope = openaevc::canonical::from_canonical(&bytes).expect("envelope");
    (serde_json::from_value(obj.body).expect("candidate"), bytes)
}

/// The typed body of an object returned by a `Get*` query (`{digest, canonical, envelope}`).
fn typed<T: serde::de::DeserializeOwned>(v: Value) -> T {
    serde_json::from_value(v["envelope"]["body"].clone()).expect("typed object body")
}

fn schema_defs() -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/json/openaevc.schema.json");
    let s: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    s["$defs"].clone()
}

fn fields(defs: &Value, name: &str) -> BTreeSet<String> {
    defs[name]["properties"]
        .as_object()
        .unwrap_or_else(|| panic!("{name} has properties"))
        .keys()
        .cloned()
        .collect()
}

fn set(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|x| (*x).to_owned()).collect()
}

/// Names of agent vendors, products and agent protocols that must not appear in the normative
/// schema (plan §2.4, §2.5). "cursor" is left out: the schema uses it for pagination.
const VENDOR_TERMS: &[&str] = &[
    "anthropic",
    "claude",
    "openai",
    "codex",
    "opencode",
    "gemini",
    "copilot",
    "calve",
    "mcp_",
    "acp_",
    "vendor",
];

/// B-01: a generic external worker submits an authorised change; OpenAEVC never learns its
/// vendor. Its provider, harness, worker kind and worker id are opaque strings, recorded as
/// such in effect provenance and nowhere else; no name gives implicit trust; the schema has no
/// vendor-specific field.
#[test]
fn b01_a_generic_external_worker_submits_an_authorised_change() {
    let (_ext, h, root, ns) = setup();
    let w = worker(&h, &root, ns, &["execution.start", "kv.write"]);
    register_provider(&h, &root, ns, &w, &OPAQUE);
    register_provider(&h, &root, ns, &w, &VENDORISH);

    let pack = h.create_pack(&root, ns);
    let effects = [kv_set("k", "v"), kv_set("j", "w")];
    let exe = run_as(&h, &root, ns, &w, pack, &OPAQUE, &effects);
    let digest = h.seal(&root, ns, pack);
    let (cand, bytes) = candidate(&h, &root, ns, digest);
    assert_eq!(cand.effects.len(), 2, "effects admitted");
    for e in &cand.effects {
        let p = &e.provenance;
        assert_eq!(
            (p.provider.as_str(), p.harness.as_str(), p.worker.as_deref()),
            (OPAQUE.provider, OPAQUE.harness, Some(OPAQUE.worker)),
            "recorded verbatim as opaque strings"
        );
        assert_eq!((p.actor, p.caller, p.execution), (w.id(), w.id(), exe));
        let keys: BTreeSet<String> = serde_json::to_value(p)
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        assert!(
            keys.is_subset(&fields(&schema_defs(), "Provenance")),
            "provenance carries only schema fields: {keys:?}"
        );
    }
    // The worker's self-description (kind, attributes) is not copied into the candidate.
    let text = String::from_utf8_lossy(&bytes);
    for opaque in [OPAQUE.kind, OPAQUE.attributes[0].0, OPAQUE.attributes[0].1] {
        assert!(!text.contains(opaque), "{opaque} leaked into the candidate");
    }

    // No implicit trust: vendor-looking names change nothing. Without a grant both are refused
    // with the same code; with one both are admitted.
    let stranger = h.register_key_principal(&root, ns);
    let p2 = h.create_pack(&root, ns);
    let refusals: Vec<ErrorCode> = [&OPAQUE, &VENDORISH]
        .into_iter()
        .map(|m| {
            h.client(&stranger, ns)
                .cmd(Command::StartExecution {
                    request: request(&h, &root, ns, p2, m),
                })
                .expect_err("no grant, no execution")
                .code
        })
        .collect();
    assert_eq!(refusals[0], refusals[1], "identical refusals: {refusals:?}");
    let p3 = h.create_pack(&root, ns);
    run_as(&h, &root, ns, &w, p3, &VENDORISH, &effects);
    assert_eq!(
        candidate(&h, &root, ns, h.seal(&root, ns, p3))
            .0
            .effects
            .len(),
        2
    );

    // The normative schema: the execution-identity types have exactly their generic fields,
    // and no vendor, product or agent-protocol name appears anywhere.
    let defs = schema_defs();
    assert_eq!(
        fields(&defs, "WorkerInfo"),
        set(&["attributes", "id", "kind"])
    );
    assert_eq!(
        fields(&defs, "Provenance"),
        set(&[
            "actor",
            "caller",
            "execution",
            "extension",
            "generation",
            "grants",
            "harness",
            "host_call_transcript",
            "inputs",
            "legacy_external_apply",
            "pack",
            "provider",
            "request_id",
            "runtime_instance",
            "worker",
        ])
    );
    assert_eq!(
        fields(&defs, "ProviderDescriptor"),
        set(&[
            "cancellation",
            "harnesses",
            "heartbeat",
            "id",
            "limits",
            "principal",
            "provenance_fields",
            "required_actions",
            "resumable",
            "version",
            "worker_kinds",
        ])
    );
    let root_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas");
    for f in ["json/openaevc.schema.json", "cddl/openaevc.cddl"] {
        let text = std::fs::read_to_string(root_dir.join(f))
            .unwrap_or_else(|e| panic!("{f}: {e}"))
            .to_lowercase();
        for t in VENDOR_TERMS {
            assert!(!text.contains(t), "{f} mentions {t:?}");
        }
    }
}

/// B-03: a worker's evidence saying "tests passed" stays a class-3 claim (`REGISTERED`,
/// producer = the worker) and can neither qualify nor promote the pack. Qualification succeeds
/// exactly when a verifier the host ran passes on the current generation's candidate: not
/// with the claim alone, not with a failing host result, not with a passing result for an
/// earlier generation.
#[test]
fn b03_an_external_claim_cannot_bypass_verification_or_qualification() {
    let (_ext, h, root, ns) = setup();
    h.kv_gate(&root, ns);
    let w = worker(
        &h,
        &root,
        ns,
        &["execution.start", "kv.write", "evidence.append"],
    );
    register_provider(&h, &root, ns, &w, &OPAQUE);
    let pack = h.create_pack(&root, ns);
    run_as(&h, &root, ns, &w, pack, &OPAQUE, &[kv_set("k", "v")]);
    let cand = h.seal(&root, ns, pack);
    let g = h.pack(&root, ns, pack).generation;

    let claim = |generation, candidate| Command::RegisterEvidence {
        pack,
        generation,
        candidate,
        kind: "org.example.test-report".into(),
        payload: Blob {
            media_type: "application/json".into(),
            data: br#"{"tests":"passed","failed":0,"verifier":"kv.expect","status":"PASS"}"#
                .to_vec(),
        },
        schema: None,
        sources: vec![],
        extension: None,
        payload_ref: None,
    };
    let claim_digest = h
        .client(&w, ns)
        .cmd(claim(g, cand))
        .expect("the worker may register evidence")
        .result
        .digest
        .expect("evidence digest");
    let evidence = |d| -> Evidence {
        typed(
            h.client(&root, ns)
                .query(Query::GetEvidence { digest: d })
                .expect("get evidence"),
        )
    };
    let ev = evidence(claim_digest);
    assert_eq!(ev.origin, Some(EvidenceOrigin::Registered), "class 3");
    assert_eq!(ev.producer, w.id());

    let not_qualified = |why: &str| {
        let q = h.qualify(&root, ns, pack);
        assert_ne!(q.result.state.as_deref(), Some("QUALIFIED"), "{why}");
        let e = h.promote(&root, ns, pack).expect_err(why);
        assert_eq!(e.code, ErrorCode::NotQualified, "{why}: {e}");
    };
    not_qualified("the claim alone");

    // A failing host verification does not qualify either.
    let fail = h
        .verify(
            &root,
            ns,
            pack,
            "kv.expect",
            json!({"key": "k", "value": "other"}),
        )
        .expect("host verifier runs");
    assert_eq!(fail.result.state.as_deref(), Some("FAIL"), "{fail:?}");
    not_qualified("claim plus a failing host result");

    // A passing host verification for this generation, then the pack reopened: the pass is for
    // an earlier candidate and no longer counts; the claim's generation is gone too.
    let pass = h
        .verify(
            &root,
            ns,
            pack,
            "kv.expect",
            json!({"key": "k", "value": "v"}),
        )
        .expect("host verifier runs");
    assert_eq!(pass.result.state.as_deref(), Some("PASS"), "{pass:?}");
    let r: VerificationResult = typed(
        h.client(&root, ns)
            .query(Query::GetVerification {
                digest: pass.result.digest.expect("result digest"),
            })
            .expect("get verification"),
    );
    assert!(
        r.provenance.invocation.is_some(),
        "the host ran the verifier (invocation provenance recorded)"
    );
    h.client(&root, ns)
        .cmd(Command::ReopenChangePack {
            pack,
            expected_generation: g,
            baseline_context: None,
        })
        .expect("reopen");
    let cand2 = h.seal(&root, ns, pack);
    h.client(&w, ns)
        .cmd(claim(g + 1, cand2))
        .expect("a fresh claim for the new candidate");
    not_qualified("a stale host pass plus a current claim");

    let pass2 = h
        .verify(
            &root,
            ns,
            pack,
            "kv.expect",
            json!({"key": "k", "value": "v"}),
        )
        .expect("host verifier runs");
    assert_eq!(pass2.result.state.as_deref(), Some("PASS"));
    let q = h.qualify(&root, ns, pack);
    assert_eq!(q.result.state.as_deref(), Some("QUALIFIED"), "{q:?}");
    h.promote(&root, ns, pack)
        .expect("promotes once a host verifier passed");
    assert_eq!(
        evidence(claim_digest).origin,
        Some(EvidenceOrigin::Registered),
        "the claim is never upgraded"
    );
}

/// Every JSON path at which `a` and `b` differ (objects by key, arrays by index).
fn diff(a: &Value, b: &Value, path: String, out: &mut BTreeSet<String>) {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            for k in x.keys().chain(y.keys()).collect::<BTreeSet<_>>() {
                diff(
                    x.get(k).unwrap_or(&Value::Null),
                    y.get(k).unwrap_or(&Value::Null),
                    format!("{path}/{k}"),
                    out,
                );
            }
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
            for (i, (p, q)) in x.iter().zip(y).enumerate() {
                diff(p, q, format!("{path}/{i}"), out);
            }
        }
        _ if a != b => {
            out.insert(path);
        }
        _ => {}
    }
}

/// B-09: the same effects run under different provider, harness, worker kind, worker id and
/// worker attributes give identical effect payloads, outcomes and verification facts. They
/// differ only in provenance and in the identities derived from it (effect and execution IDs,
/// candidate digests, request IDs, timestamps of the runs).
#[test]
fn b09_agent_metadata_does_not_change_canonical_change_semantics() {
    let (_ext, h, root, ns) = setup();
    let w = worker(&h, &root, ns, &["execution.start", "kv.write"]);
    register_provider(&h, &root, ns, &w, &OPAQUE);
    register_provider(&h, &root, ns, &w, &VENDORISH);
    let effects = [kv_set("k", "v"), kv_set("j", "w"), kv_delete("gone")];

    let mut runs = vec![];
    for m in [&OPAQUE, &VENDORISH] {
        let pack = h.create_pack(&root, ns);
        run_as(&h, &root, ns, &w, pack, m, &effects);
        let digest = h.seal(&root, ns, pack);
        let r = h
            .verify(
                &root,
                ns,
                pack,
                "kv.expect",
                json!({"key": "k", "value": "v"}),
            )
            .expect("verify");
        let result: VerificationResult = typed(
            h.client(&root, ns)
                .query(Query::GetVerification {
                    digest: r.result.digest.expect("result digest"),
                })
                .unwrap(),
        );
        runs.push((digest, candidate(&h, &root, ns, digest).0, result));
    }
    let [(da, ca, va), (db, cb, vb)] = <[_; 2]>::try_from(runs).ok().unwrap();

    assert_ne!(da, db, "different provenance, different candidate identity");
    assert_eq!(ca.effects.len(), cb.effects.len());
    for (a, b) in ca.effects.iter().zip(&cb.effects) {
        assert_eq!(
            (
                &a.kind,
                &a.target,
                &a.payload,
                &a.preconditions,
                &a.outputs,
                &a.outcome
            ),
            (
                &b.kind,
                &b.target,
                &b.payload,
                &b.preconditions,
                &b.outputs,
                &b.outcome
            ),
            "semantic effect content is identical"
        );
        let mut d = BTreeSet::new();
        diff(
            &serde_json::to_value(a).unwrap(),
            &serde_json::to_value(b).unwrap(),
            String::new(),
            &mut d,
        );
        let unexpected: Vec<&String> = d
            .iter()
            .filter(|p| !(p.starts_with("/provenance/") || *p == "/id" || *p == "/work_unit"))
            .collect();
        assert!(
            unexpected.is_empty(),
            "effects differ outside provenance: {unexpected:?}"
        );
        for f in [
            "/provenance/provider",
            "/provenance/harness",
            "/provenance/worker",
        ] {
            assert!(d.contains(f), "{f} records the differing metadata");
        }
    }
    let mut d = BTreeSet::new();
    diff(
        &serde_json::to_value(&ca).unwrap(),
        &serde_json::to_value(&cb).unwrap(),
        String::new(),
        &mut d,
    );
    assert!(
        d.iter().all(|p| p == "/pack"
            || p.starts_with("/effects/") && {
                let rest = p.splitn(4, '/').nth(3).unwrap_or("");
                rest.starts_with("provenance/") || rest == "id" || rest == "work_unit"
            }),
        "candidates differ outside pack identity and provenance: {d:?}"
    );

    assert_eq!(va.status, VerificationStatus::Pass);
    assert_eq!(
        (
            &va.verifier,
            &va.extension,
            &va.config,
            &va.status,
            &va.facts,
            &va.findings
        ),
        (
            &vb.verifier,
            &vb.extension,
            &vb.config,
            &vb.status,
            &vb.facts,
            &vb.findings
        ),
        "verification facts are identical"
    );
    assert_eq!(va.evidence.len(), vb.evidence.len());
    let mut d = BTreeSet::new();
    diff(
        &serde_json::to_value(&va).unwrap(),
        &serde_json::to_value(&vb).unwrap(),
        String::new(),
        &mut d,
    );
    let allowed = [
        "/id",
        "/pack",
        "/candidate",
        "/started_at",
        "/finished_at",
        "/provenance/",
        "/evidence/",
    ];
    let unexpected: Vec<&String> = d
        .iter()
        .filter(|p| !allowed.iter().any(|a| p.starts_with(a)))
        .collect();
    assert!(
        unexpected.is_empty(),
        "verification results differ elsewhere: {unexpected:?}"
    );
}

/// Plan §2.4: the boundary tests run with no Calve crate, Git library or vendor/agent SDK in
/// the build. Checked over the whole workspace's resolved dependency graph.
#[test]
fn b_boundary_dependencies() {
    let lock = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.lock"),
    )
    .unwrap();
    let names: Vec<&str> = lock
        .lines()
        .filter_map(|l| l.strip_prefix("name = \""))
        .map(|l| l.trim_end_matches('"'))
        .collect();
    assert!(names.contains(&"openaevc"), "parsed the lock file");
    let forbidden = |n: &str| {
        n.starts_with("calve")
            || matches!(
                n,
                "git2"
                    | "libgit2-sys"
                    | "gix"
                    | "gitoxide"
                    | "rmcp"
                    | "mcp-sdk"
                    | "async-openai"
                    | "anthropic-sdk"
            )
            || n.starts_with("gix-")
            || n.contains("openai")
            || n.contains("anthropic")
            || n.contains("claude")
    };
    let bad: Vec<&&str> = names.iter().filter(|n| forbidden(n)).collect();
    assert!(bad.is_empty(), "forbidden dependencies: {bad:?}");
}

// ---------------------------------------------------------------------------------------------
// B-02, B-04, B-07, B-08, B-10

fn outcome<T>(r: &Result<T, ProtocolError>) -> String {
    match r {
        Ok(_) => "ok".into(),
        Err(e) => e.code.as_str().to_owned(),
    }
}

/// An effect without the parts that identify who made it (provenance, IDs).
fn semantic(e: &AppliedEffect) -> Value {
    json!({"kind": e.kind, "target": e.target, "payload": e.payload,
           "preconditions": e.preconditions, "outputs": e.outputs, "outcome": e.outcome})
}

/// Everything a workflow observed: each step's outcome, the journal event kinds it produced,
/// and the candidate's effects without provenance or IDs.
#[derive(Debug, PartialEq)]
struct Trace {
    steps: Vec<(&'static str, String)>,
    kinds: Vec<String>,
    effects: Vec<Value>,
}

/// One authorised change, end to end, with refused steps along the way. `client` makes the
/// worker's client (a key principal, or a key principal acting as an actor); `stranger` the
/// same shape without any grant. The worker drives the execution; the root seals, verifies,
/// qualifies and promotes.
#[allow(clippy::too_many_arguments)]
fn workflow<'h>(
    h: &'h Harness,
    root: &Identity,
    ns: NamespaceId,
    client: impl Fn() -> Client<'h>,
    stranger: impl Fn() -> Client<'h>,
    provider: &str,
    harness: &str,
    worker: Option<WorkerInfo>,
) -> Trace {
    let before = h.events(root, ns).len();
    let mut steps = vec![];
    let pack = h.create_pack(root, ns);
    let wu = h.add_work(root, ns, pack);
    let g = h.pack(root, ns, pack).generation;
    let req = |generation: u64| ExecutionRequest {
        provider: provider.into(),
        harness: harness.into(),
        worker: worker.clone(),
        ..h.execution_request(pack, generation, wu)
    };
    let start = |c: Client<'h>, generation| {
        c.cmd(Command::StartExecution {
            request: req(generation),
        })
    };
    steps.push(("start without a grant", outcome(&start(stranger(), g))));
    steps.push((
        "start at a stale generation",
        outcome(&start(client(), g + 7)),
    ));
    let r = start(client(), g).expect("start");
    steps.push(("start", "ok".into()));
    let exe: ExecutionId = receipt_id(&r);
    let lease = r.result.lease.expect("lease");
    let submit = |c: Client<'h>, e: EffectProposal| {
        c.cmd(Command::SubmitEffectProposal {
            execution: exe,
            lease: lease.id,
            effect: e,
            idempotency_key: None,
        })
    };
    steps.push((
        "heartbeat",
        outcome(&client().cmd(Command::HeartbeatExecution {
            execution: exe,
            lease: lease.id,
            generation: lease.generation,
        })),
    ));
    let applied = submit(client(), kv_set("k", "v"));
    steps.push(("submit", outcome(&applied)));
    steps.push((
        "submit's state",
        applied
            .map(|r| r.result.state.unwrap_or_default())
            .unwrap_or_default(),
    ));
    steps.push((
        "submit by a stranger",
        outcome(&submit(stranger(), kv_set("k", "x"))),
    ));
    let mut other_kind = kv_set("k", "v");
    other_kind.kind = "kv.rename".into();
    steps.push((
        "submit a kind outside allowed_effects",
        outcome(&submit(client(), other_kind)),
    ));
    let mut other_resource = kv_set("k", "v");
    other_resource.target.kind = "org.example.other".into();
    steps.push((
        "submit a resource outside allowed_resources",
        outcome(&submit(client(), other_resource)),
    ));
    steps.push((
        "complete",
        outcome(&client().cmd(Command::CompleteExecution {
            execution: exe,
            lease: lease.id,
        })),
    ));
    steps.push((
        "submit after completion",
        outcome(&submit(client(), kv_set("j", "w"))),
    ));
    let cand = h.seal(root, ns, pack);
    let v = h.verify(
        root,
        ns,
        pack,
        "kv.expect",
        json!({"key": "k", "value": "v"}),
    );
    steps.push((
        "verify",
        v.map(|r| r.result.state.unwrap_or_default())
            .unwrap_or_else(|e| e.code.as_str().into()),
    ));
    steps.push((
        "qualify",
        h.qualify(root, ns, pack).result.state.unwrap_or_default(),
    ));
    steps.push(("promote", outcome(&h.promote(root, ns, pack))));
    steps.push(("promote again", outcome(&h.promote(root, ns, pack))));
    let kinds = h.events(root, ns)[before..]
        .iter()
        .map(|e| e["kind"].as_str().unwrap_or_default().to_owned())
        .collect();
    let effects = candidate(h, root, ns, cand)
        .0
        .effects
        .iter()
        .map(semantic)
        .collect();
    Trace {
        steps,
        kinds,
        effects,
    }
}

/// A fresh Namespace with its own root, reference-kv and the kv gate (so qualification needs a
/// host verifier).
fn kv_namespace(h: &Harness, ext: &Extensions) -> (Identity, NamespaceId) {
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.register_extension(&root, ns, ext, "openaevc-ext-reference-kv");
    h.kv_gate(&root, ns);
    (root, ns)
}

const WORKER_ACTIONS: &[&str] = &["execution.start", "kv.write"];

/// B-02: the B-01 workflow done by a human — a KEY principal under a provider of its own, with
/// no worker metadata — has the same state transitions, the same errors and the same canonical
/// effects as when an external worker with opaque worker metadata does it, and as when a key
/// principal acts as an ACTOR principal (the usual agent shape). Authority is the same: without
/// a grant every shape is refused with the same code.
#[test]
fn b02_a_human_key_principal_follows_the_same_workflow() {
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);

    // External worker, as in B-01.
    let (root, ns) = kv_namespace(&h, &ext);
    let w = worker(&h, &root, ns, WORKER_ACTIONS);
    let s = h.register_key_principal(&root, ns);
    register_provider(&h, &root, ns, &w, &OPAQUE);
    let meta = Some(WorkerInfo {
        id: OPAQUE.worker.into(),
        kind: OPAQUE.kind.into(),
        attributes: BTreeMap::new(),
    });
    let worker_trace = workflow(
        &h,
        &root,
        ns,
        || h.client(&w, ns),
        || h.client(&s, ns),
        OPAQUE.provider,
        OPAQUE.harness,
        meta.clone(),
    );

    // A human: KEY principal, its own provider, no worker metadata.
    let (root, ns) = kv_namespace(&h, &ext);
    let human = worker(&h, &root, ns, WORKER_ACTIONS);
    let s = h.register_key_principal(&root, ns);
    let manual = Meta {
        provider: "org.example.manual",
        harness: "org.example.manual.cli",
        kind: "org.example.person",
        worker: "",
        attributes: &[],
    };
    register_provider(&h, &root, ns, &human, &manual);
    let human_trace = workflow(
        &h,
        &root,
        ns,
        || h.client(&human, ns),
        || h.client(&s, ns),
        manual.provider,
        manual.harness,
        None,
    );

    // An agent: a key principal acting as an ACTOR principal that holds the grants.
    let (root, ns) = kv_namespace(&h, &ext);
    let operator = h.register_key_principal(&root, ns);
    let agent = h.register_actor(&root, ns, &operator);
    h.grant(&root, ns, &agent, WORKER_ACTIONS);
    let idle = h.register_actor(&root, ns, &operator);
    register_provider(&h, &root, ns, &operator, &OPAQUE);
    let agent_trace = workflow(
        &h,
        &root,
        ns,
        || h.client(&operator, ns).act_as(agent.id()),
        || h.client(&operator, ns).act_as(idle.id()),
        OPAQUE.provider,
        OPAQUE.harness,
        meta,
    );

    println!("B-02 trace (identical for all three shapes): {worker_trace:#?}");
    assert_eq!(human_trace, worker_trace, "human vs external worker");
    assert_eq!(agent_trace, worker_trace, "actor vs external worker");
    // The trace is meaningful: refusals happened and the change was promoted.
    let step = |n: &str| {
        worker_trace
            .steps
            .iter()
            .find(|s| s.0 == n)
            .unwrap()
            .1
            .clone()
    };
    assert_eq!(step("submit's state"), "APPLIED");
    assert_eq!(step("promote"), "ok");
    for refused in [
        "start without a grant",
        "start at a stale generation",
        "submit by a stranger",
        "submit a kind outside allowed_effects",
        "submit a resource outside allowed_resources",
        "submit after completion",
        "promote again",
    ] {
        assert_ne!(
            step(refused),
            "ok",
            "{refused} must be refused: {worker_trace:?}"
        );
    }
}

/// Every normative field of the v0.2 schema: object properties, enum values and tagged-union
/// variants with their fields, per definition.
fn normative_fields(defs: &Value) -> BTreeMap<String, Vec<String>> {
    fn entries(v: &Value) -> Vec<String> {
        let mut out = vec![];
        if let Some(p) = v["properties"].as_object() {
            out.extend(p.keys().cloned());
        }
        if let Some(e) = v["enum"].as_array() {
            out.extend(
                e.iter()
                    .map(|x| format!("={}", x.as_str().unwrap_or_default())),
            );
        }
        if let Some(c) = v["const"].as_str() {
            out.push(format!("={c}"));
        }
        for key in ["oneOf", "anyOf"] {
            for variant in v[key].as_array().into_iter().flatten() {
                let tag = variant["properties"]["type"]["const"].as_str();
                let inner = entries(variant);
                match tag {
                    Some(t) => out.push(format!("{t}: {}", inner.join(","))),
                    None => out.extend(inner),
                }
            }
        }
        out.sort();
        out
    }
    defs.as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), entries(v)))
        .collect()
}

/// The frozen v0.2 field sets (`fixtures/boundary/v0.2-normative-fields.json`). Regenerate only
/// for a deliberate schema change: `OPENAEVC_UPDATE_BOUNDARY_FIXTURE=1`.
fn assert_schema_matches_frozen_fixture() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/boundary/v0.2-normative-fields.json");
    let now = normative_fields(&schema_defs());
    if std::env::var_os("OPENAEVC_UPDATE_BOUNDARY_FIXTURE").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, serde_json::to_string_pretty(&now).unwrap() + "\n").unwrap();
    }
    let frozen: BTreeMap<String, Vec<String>> =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(frozen.len() > 100, "the fixture lists every definition");
    let mut diffs = vec![];
    for name in frozen.keys().chain(now.keys()).collect::<BTreeSet<_>>() {
        if frozen.get(name) != now.get(name) {
            diffs.push(format!(
                "{name}: frozen {:?} now {:?}",
                frozen.get(name),
                now.get(name)
            ));
        }
    }
    assert!(
        diffs.is_empty(),
        "normative schema changed:\n{}",
        diffs.join("\n")
    );
}

/// B-04: two providers with different harness strings work on **one** pack. Both are admitted;
/// each effect is attributed to the provider, harness, worker and principal that submitted it;
/// neither worker may drive the other's execution; and the schema still has exactly the frozen
/// v0.2 field sets (no provider-specific normative field).
#[test]
fn b04_two_providers_share_one_pack() {
    let (_ext, h, root, ns) = setup();
    let a = worker(&h, &root, ns, WORKER_ACTIONS);
    let b = worker(&h, &root, ns, WORKER_ACTIONS);
    register_provider(&h, &root, ns, &a, &OPAQUE);
    register_provider(&h, &root, ns, &b, &VENDORISH);
    let pack = h.create_pack(&root, ns);
    let ea = run_as(&h, &root, ns, &a, pack, &OPAQUE, &[kv_set("a", "1")]);
    let eb = run_as(&h, &root, ns, &b, pack, &VENDORISH, &[kv_set("b", "2")]);

    // Cross-driving: B cannot submit through an execution A holds.
    let r = h
        .client(&a, ns)
        .cmd(Command::StartExecution {
            request: request(&h, &root, ns, pack, &OPAQUE),
        })
        .expect("start");
    let (exe, lease): (ExecutionId, Lease) = (receipt_id(&r), r.result.lease.unwrap());
    let e = h
        .client(&b, ns)
        .cmd(Command::SubmitEffectProposal {
            execution: exe,
            lease: lease.id,
            effect: kv_set("a", "stolen"),
            idempotency_key: None,
        })
        .expect_err("another provider's worker cannot drive this execution");
    assert_eq!(e.code, ErrorCode::Forbidden, "{e}");
    h.client(&a, ns)
        .cmd(Command::CompleteExecution {
            execution: exe,
            lease: lease.id,
        })
        .unwrap();

    let cand = h.seal(&root, ns, pack);
    let (c, _) = candidate(&h, &root, ns, cand);
    assert_eq!(c.effects.len(), 2, "both providers' effects are admitted");
    for (e, m, who, exe) in [
        (&c.effects[0], &OPAQUE, &a, ea),
        (&c.effects[1], &VENDORISH, &b, eb),
    ] {
        let p = &e.provenance;
        assert_eq!(
            (
                p.provider.as_str(),
                p.harness.as_str(),
                p.worker.as_deref(),
                p.actor,
                p.execution
            ),
            (m.provider, m.harness, Some(m.worker), who.id(), exe),
            "effect on {} is attributed to its own provider",
            e.target.locator
        );
    }
    assert_eq!(
        c.effects
            .iter()
            .map(|e| e.target.locator.as_str())
            .collect::<Vec<_>>(),
        ["a", "b"]
    );
    assert_eq!(
        h.qualify(&root, ns, pack).result.state.as_deref(),
        Some("QUALIFIED")
    );
    h.promote(&root, ns, pack).expect("promote");
    assert_schema_matches_frozen_fixture();
}

/// B-07 (dependency part): the production dependency graphs of the core, the daemon and the Rust
/// SDK contain no MCP or ACP implementation. The out-of-tree shim that needs only the public
/// SDK is `bins/openaevcd/tests/boundary_daemon.rs`.
#[test]
fn b07_core_has_no_mcp_or_acp_dependency() {
    let ws = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    for pkg in ["openaevc", "openaevcd", "openaevc-sdk"] {
        let out = std::process::Command::new(&cargo)
            .current_dir(&ws)
            .args([
                "tree",
                "-p",
                pkg,
                "--locked",
                "--offline",
                "--all-features",
                "-e",
                "normal,build",
                "--prefix",
                "none",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let tree = String::from_utf8(out.stdout).unwrap();
        assert!(tree.lines().count() > 10, "cargo tree listed {pkg}'s graph");
        let bad: Vec<&str> = tree
            .lines()
            .filter(|l| {
                let n = l.split(' ').next().unwrap_or("").to_lowercase();
                n.contains("mcp")
                    || n.contains("model-context")
                    || n.contains("agent-client-protocol")
                    || n == "acp"
                    || n.starts_with("acp-")
                    || n.starts_with("acp_")
            })
            .collect();
        assert!(bad.is_empty(), "{pkg} depends on MCP/ACP: {bad:?}");
    }
}

/// B-08: Strategy A. A host drafts outside OpenAEVC, records each intermediate attempt as an
/// observation of the execution (inline, and as a blob), then admits the final effects once.
/// The candidate is exactly the admitted effects, in order — semantically identical to a pack
/// that admitted the same effects with no drafts. Observations (even ones claiming PASS or
/// carrying fact-shaped keys, or named like an evidence fact) and worker attributes never
/// become policy facts and never qualify the pack; only a host-run verifier does.
#[test]
fn b08_strategy_a_drafts_never_change_the_candidate_or_become_facts() {
    let (_ext, h, root, ns) = setup();
    h.kv_gate(&root, ns);
    let w = worker(
        &h,
        &root,
        ns,
        &["execution.start", "kv.write", "observation.append"],
    );
    let mut m = OPAQUE.clone();
    m.attributes = &[("org.example.status", "PASS")];
    register_provider(&h, &root, ns, &w, &m);
    let finals = [kv_set("k", "v"), kv_set("j", "w")];
    const MARK: &str = "draft-marker-7d1c";

    let pack = h.create_pack(&root, ns);
    let r = h
        .client(&w, ns)
        .cmd(Command::StartExecution {
            request: request(&h, &root, ns, pack, &m),
        })
        .unwrap();
    let (exe, lease): (ExecutionId, Lease) = (receipt_id(&r), r.result.lease.unwrap());
    let observe = |kind: &str, payload: Option<Value>, blob: Option<Blob>| {
        h.client(&w, ns).cmd(Command::AppendObservation {
            execution: exe,
            lease: lease.id,
            kind: kind.into(),
            payload,
            blob,
            related_resources: vec![kv_resource("k")],
            related_effects: vec![],
            blob_ref: None,
        })
    };
    for attempt in 1..=3 {
        observe(
            "org.example.draft-attempt",
            Some(json!({"marker": MARK, "attempt": attempt,
                "effects": [{"kind": "kv.set", "key": "k", "value": format!("draft-{attempt}")}],
                "verifier": "kv.expect", "status": "PASS",
                "facts": {"candidate.effects.total": 99, "verification.kv.expect.status": "PASS"}})),
            None,
        )
        .expect("an inline draft observation");
    }
    observe(
        "evidence.kv.expect",
        Some(json!({"marker": MARK, "status": "PASS"})),
        None,
    )
    .expect("a namespaced observation kind, even an evidence-shaped one, is accepted");
    observe(
        "org.example.draft-workspace",
        None,
        Some(Blob {
            media_type: "application/octet-stream".into(),
            data: [MARK.as_bytes(), &vec![b'x'; 100 * 1024]].concat(),
        }),
    )
    .expect("a large draft goes in a blob");
    let mut ids = vec![];
    for e in &finals {
        let r = h
            .client(&w, ns)
            .cmd(Command::SubmitEffectProposal {
                execution: exe,
                lease: lease.id,
                effect: e.clone(),
                idempotency_key: None,
            })
            .unwrap();
        assert_eq!(r.result.state.as_deref(), Some("APPLIED"));
        ids.push(r.result.id.unwrap());
    }
    h.client(&w, ns)
        .cmd(Command::CompleteExecution {
            execution: exe,
            lease: lease.id,
        })
        .unwrap();
    let digest = h.seal(&root, ns, pack);
    let (c, bytes) = candidate(&h, &root, ns, digest);
    assert_eq!(
        openaevc::crypto::sha256(&bytes),
        digest,
        "the candidate digest is its bytes'"
    );
    assert_eq!(
        c.effects
            .iter()
            .map(|e| e.id.to_string())
            .collect::<Vec<_>>(),
        ids,
        "the candidate is exactly the admitted effects, in order"
    );
    assert_eq!(
        h.pack(&root, ns, pack).candidate_effects,
        c.effects,
        "and the pack's record agrees"
    );
    assert!(
        !String::from_utf8_lossy(&bytes).contains(MARK)
            && !String::from_utf8_lossy(&bytes).contains("draft-"),
        "no draft content in the candidate"
    );

    // Control: the same final effects with no drafts.
    let control = h.create_pack(&root, ns);
    run_as(&h, &root, ns, &w, control, &m, &finals);
    let (cc, _) = candidate(&h, &root, ns, h.seal(&root, ns, control));
    assert_eq!(
        c.effects.iter().map(semantic).collect::<Vec<_>>(),
        cc.effects.iter().map(semantic).collect::<Vec<_>>(),
        "drafts change nothing in the candidate's effects"
    );

    // Qualification: drafts and attributes are not facts.
    let decision = |pack| -> PolicyDecision {
        let q = h.qualify(&root, ns, pack);
        typed(
            h.client(&root, ns)
                .query(Query::GetPolicyDecision {
                    digest: q.result.digest.expect("decision digest"),
                })
                .unwrap(),
        )
    };
    let check = |d: &PolicyDecision| {
        assert_eq!(
            d.facts.get("candidate.effects.total"),
            Some(&FactValue::Int(2)),
            "the runtime counts the admitted effects, not a draft's claim"
        );
        for (k, v) in &d.facts {
            let text = format!("{k}={v:?}");
            assert!(
                !text.contains("draft")
                    && !text.contains(MARK)
                    && !k.starts_with("evidence.kv.expect")
                    && !k.contains("org.example.status"),
                "observation- or attribute-derived fact: {text}"
            );
        }
    };
    let d = decision(pack);
    assert_ne!(
        d.outcome,
        DecisionOutcome::Allow,
        "drafts claiming PASS do not qualify"
    );
    check(&d);
    let e = h.promote(&root, ns, pack).expect_err("not qualified");
    assert_eq!(e.code, ErrorCode::NotQualified);
    h.verify(
        &root,
        ns,
        pack,
        "kv.expect",
        json!({"key": "k", "value": "v"}),
    )
    .unwrap();
    let d = decision(pack);
    assert_eq!(
        d.outcome,
        DecisionOutcome::Allow,
        "a host-run verifier qualifies it"
    );
    check(&d);
    h.promote(&root, ns, pack).expect("promote");
}

/// B-10: a third harness, unknown to every part of OpenAEVC, does every supported operation —
/// register, start, heartbeat, observe, submit, complete, seal, verify, qualify, promote — with
/// no spec, schema, SDK or conformance change: its name appears nowhere in those trees, and the
/// schema still matches the frozen v0.2 field sets.
#[test]
fn b10_an_unknown_harness_needs_no_normative_change() {
    const UNKNOWN: Meta = Meta {
        provider: "net.b10-unheard.provider",
        harness: "net.b10-unheard.harness",
        kind: "net.b10-unheard.worker",
        worker: "b10-worker-1",
        attributes: &[("net.b10-unheard.attr", "1")],
    };
    let (_ext, h, root, ns) = setup();
    h.kv_gate(&root, ns);
    let w = worker(
        &h,
        &root,
        ns,
        &["execution.start", "kv.write", "observation.append"],
    );
    register_provider(&h, &root, ns, &w, &UNKNOWN);
    let pack = h.create_pack(&root, ns);
    let r = h
        .client(&w, ns)
        .cmd(Command::StartExecution {
            request: request(&h, &root, ns, pack, &UNKNOWN),
        })
        .unwrap();
    let (exe, lease): (ExecutionId, Lease) = (receipt_id(&r), r.result.lease.unwrap());
    let mut s = ClientSession {
        client: h.client(&w, ns),
        execution: exe,
        lease: lease.id,
        generation: lease.generation,
    };
    s.heartbeat().unwrap();
    s.observe("net.b10-unheard.note", json!({"n": 1})).unwrap();
    assert!(s.submit_effect(kv_set("k", "v")).unwrap());
    h.client(&w, ns)
        .cmd(Command::CompleteExecution {
            execution: exe,
            lease: lease.id,
        })
        .unwrap();
    let digest = h.seal(&root, ns, pack);
    assert_eq!(
        candidate(&h, &root, ns, digest).0.effects[0]
            .provenance
            .harness,
        UNKNOWN.harness
    );
    h.verify(
        &root,
        ns,
        pack,
        "kv.expect",
        json!({"key": "k", "value": "v"}),
    )
    .unwrap();
    assert_eq!(
        h.qualify(&root, ns, pack).result.state.as_deref(),
        Some("QUALIFIED")
    );
    h.promote(&root, ns, pack).unwrap();

    // Nothing normative knows the name.
    let ws = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    fn scan(dir: &std::path::Path, needle: &str, hits: &mut Vec<String>) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if p.is_dir() {
                if !matches!(
                    name.as_str(),
                    "target" | "node_modules" | "dist" | ".venv" | "__pycache__"
                ) {
                    scan(&p, needle, hits);
                }
            } else if std::fs::read(&p).is_ok_and(|b| String::from_utf8_lossy(&b).contains(needle))
            {
                hits.push(p.display().to_string());
            }
        }
    }
    let mut hits = vec![];
    for d in [
        "spec",
        "schemas",
        "sdk",
        "crates/openaevc",
        "crates/openaevc-conformance",
        "bins",
    ] {
        scan(&ws.join(d), "b10-unheard", &mut hits);
    }
    assert!(hits.is_empty(), "the unknown harness is named in: {hits:?}");
    assert_schema_matches_frozen_fixture();
}
