//! D9: evidence and observation payloads larger than one request, referenced through an
//! indexed `blob_manifest` (AEVC-XCH-0009).

use openaevc::protocol::*;
use openaevc_testkit::*;
use serde_json::{json, Value};

const CS: usize = 65_536;

fn raw(ns: NamespaceId, who: &Identity, kind: ObjectKind, body: Value) -> ObjectUpload {
    let env = ObjectEnvelope {
        kind,
        protocol_version: openaevc::protocol::compat::object_version(kind, &body),
        namespace: ns,
        id: None,
        created_seq: 1,
        creator: who.id(),
        body,
        signatures: vec![],
    };
    let bytes = openaevc::canonical::to_canonical(&env).unwrap();
    ObjectUpload {
        digest: openaevc::crypto::sha256(&bytes),
        bytes,
    }
}

/// Imports a 3-chunk content and its manifest; returns (manifest digest, chunk digests).
fn large_content(h: &Harness, who: &Identity, ns: NamespaceId) -> (Digest, Vec<Digest>) {
    let data: Vec<u8> = (0..3 * CS)
        .map(|i| ((i % 247) as u8) ^ ((i / CS) as u8))
        .collect();
    let mut batch: Vec<ObjectUpload> = data
        .chunks(CS)
        .map(|d| {
            raw(
                ns,
                who,
                ObjectKind::Blob,
                json!({"media_type": "application/octet-stream", "data": b64::encode(d)}),
            )
        })
        .collect();
    let chunks: Vec<Digest> = batch.iter().map(|c| c.digest).collect();
    let m = raw(
        ns,
        who,
        ObjectKind::BlobManifest,
        json!({"total_length": data.len(), "chunk_size": CS, "chunks": chunks,
               "content_digest": openaevc::crypto::sha256(&data)}),
    );
    let digest = m.digest;
    batch.push(m);
    h.client(who, ns)
        .cmd(Command::PutImmutableObjects { objects: batch })
        .unwrap();
    (digest, chunks)
}

fn register(
    c: &Client<'_>,
    pack: PackId,
    cand: Digest,
    data: Vec<u8>,
    payload_ref: Option<Digest>,
) -> Result<CommandReceipt, ProtocolError> {
    c.cmd(Command::RegisterEvidence {
        pack,
        generation: 1,
        candidate: cand,
        kind: "org.example.report".into(),
        payload: Blob {
            media_type: "application/x-report".into(),
            data,
        },
        schema: None,
        sources: vec![],
        extension: None,
        payload_ref,
    })
}

#[test]
fn evidence_can_reference_a_manifest_and_verifiers_get_its_descriptor() {
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.register_extension(&root, ns, &ext, "conformance-fixture-evidence-echo");
    let c = h.client(&root, ns);
    let (m, chunks) = large_content(&h, &root, ns);
    let pack = h.create_pack(&root, ns);
    let cand = h.seal(&root, ns, pack);

    let r = register(&c, pack, cand, vec![], Some(m)).expect("manifest-backed evidence");
    let ev = r.result.digest.unwrap();
    let got = c.query(Query::GetEvidence { digest: ev }).unwrap();
    let body = &got["envelope"]["body"];
    assert_eq!(body["payload"], json!(m), "{got}");
    assert_eq!(body["media_type"], json!("application/x-report"));
    // The evidence closure carries the manifest and every chunk.
    let closure = c
        .query(Query::GetObjectClosure {
            digest: ev,
            after: None,
            limit: None,
        })
        .unwrap();
    let objs: Vec<Digest> = serde_json::from_value(closure["objects"].clone()).unwrap();
    for d in chunks.iter().chain([&m]) {
        assert!(objs.contains(d), "closure lacks {d}");
    }
    // A verifier receives the manifest's canonical bytes under the manifest media type.
    let manifest_len = b64::decode(
        c.query(Query::GetObject { digest: m }).unwrap()["canonical"]
            .as_str()
            .unwrap(),
    )
    .unwrap()
    .len();
    let g = h.pack(&root, ns, pack).generation;
    let v = c
        .cmd(Command::RunVerification {
            pack,
            generation: g,
            verifier: "fixture.evidence-echo.check".into(),
            config: None,
            evidence: vec![ev],
            rerun_of: None,
        })
        .unwrap();
    let res = c
        .query(Query::GetVerification {
            digest: v.result.digest.unwrap(),
        })
        .unwrap();
    assert_eq!(
        res["envelope"]["body"]["findings"][0]["message"],
        json!(format!("{BLOB_MANIFEST_MEDIA_TYPE} {manifest_len}")),
        "{res}"
    );
}

#[test]
fn payload_references_are_checked() {
    let h = Harness::new();
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let c = h.client(&root, ns);
    let (m, _) = large_content(&h, &root, ns);
    let pack = h.create_pack(&root, ns);
    let cand = h.seal(&root, ns, pack);
    let code = |r: Result<CommandReceipt, ProtocolError>| r.unwrap_err().code;
    // Inline data and a reference together.
    assert_eq!(
        code(register(&c, pack, cand, vec![1], Some(m))),
        ErrorCode::InvalidArgument
    );
    // An absent object.
    let absent = openaevc::crypto::sha256(b"absent");
    assert_eq!(
        code(register(&c, pack, cand, vec![], Some(absent))),
        ErrorCode::NotFound
    );
    // An object that is not a blob or manifest.
    assert_eq!(
        code(register(&c, pack, cand, vec![], Some(cand))),
        ErrorCode::InvalidArgument
    );
    // Referencing content requires being able to read it.
    let alice = h.register_key_principal(&root, ns);
    h.grant(&root, ns, &alice, &["evidence.append"]);
    let e = register(&h.client(&alice, ns), pack, cand, vec![], Some(m)).unwrap_err();
    assert_eq!(e.code, ErrorCode::Forbidden, "{e}");
    assert_eq!(e.missing_action.as_deref(), Some("object.read"));
}

#[test]
fn observations_can_reference_a_manifest() {
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, &ext);
    let (m, _) = large_content(&h, &root, ns);
    let pack = h.create_pack(&root, ns);
    let wu = h.add_work(&root, ns, pack);
    let (exe, lease) = h.start(&root, ns, pack, wu);
    let c = h.client(&root, ns);
    let observe = |blob: Option<Blob>, blob_ref: Option<Digest>| {
        c.cmd(Command::AppendObservation {
            execution: exe,
            lease: lease.id,
            kind: "org.example.log".into(),
            payload: None,
            blob,
            related_resources: vec![],
            related_effects: vec![],
            blob_ref,
        })
    };
    observe(None, Some(m)).expect("manifest-backed observation");
    let both = observe(
        Some(Blob {
            media_type: "text/plain".into(),
            data: b"x".to_vec(),
        }),
        Some(m),
    );
    assert_eq!(both.unwrap_err().code, ErrorCode::InvalidArgument);
    let ev = h.events(&root, ns);
    let appended = ev
        .iter()
        .filter(|e| e["kind"] == "observation.appended")
        .count();
    assert_eq!(appended, 1);
}
