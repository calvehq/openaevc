//! D9: private chunk staging (AEVC-XCH-0007, ADR 0025 amendment A). Staged bytes are unindexed
//! and unreadable until finalization; sessions are owned, quota-bounded, idempotent, expire,
//! survive restarts, and protect their bytes from garbage collection while live.

use openaevc::protocol::*;
use openaevc_testkit::*;
use serde_json::{json, Value};

const CS: usize = 65_536;

struct Upload {
    manifest: ObjectUpload,
    chunks: Vec<(Digest, Vec<u8>)>,
}

fn raw(ns: NamespaceId, who: &Identity, kind: ObjectKind, body: Value) -> (Digest, Vec<u8>) {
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
    (openaevc::crypto::sha256(&bytes), bytes)
}

fn upload(ns: NamespaceId, who: &Identity, n: usize, seed: u8) -> Upload {
    let data: Vec<u8> = (0..n)
        .map(|i| ((i % 251) as u8) ^ ((i / CS) as u8).wrapping_mul(31) ^ seed)
        .collect();
    let chunks: Vec<_> = data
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
    let digests: Vec<Digest> = chunks.iter().map(|c| c.0).collect();
    let (digest, bytes) = raw(
        ns,
        who,
        ObjectKind::BlobManifest,
        json!({"total_length": n, "chunk_size": CS, "chunks": digests,
               "content_digest": openaevc::crypto::sha256(&data)}),
    );
    Upload {
        manifest: ObjectUpload { digest, bytes },
        chunks,
    }
}

fn begin(c: &Client<'_>, u: &Upload) -> Result<CommandReceipt, ProtocolError> {
    c.cmd(Command::BeginUpload {
        manifest: u.manifest.clone(),
    })
}

fn stage(c: &Client<'_>, u: &Upload, i: usize) -> Result<CommandReceipt, ProtocolError> {
    c.cmd(Command::PutStagedChunk {
        manifest: u.manifest.digest,
        index: i as u32,
        bytes: u.chunks[i].1.clone(),
    })
}

fn finalize(c: &Client<'_>, u: &Upload) -> Result<CommandReceipt, ProtocolError> {
    c.cmd(Command::FinalizeUpload {
        manifest: u.manifest.digest,
    })
}

fn status(c: &Client<'_>, u: &Upload) -> Result<Value, ProtocolError> {
    c.query(Query::GetUpload {
        manifest: u.manifest.digest,
        after: None,
        limit: None,
    })
}

fn has(c: &Client<'_>, d: Digest) -> bool {
    c.query(Query::HasObject { digests: vec![d] }).unwrap()[d.to_string()] == true
}

fn setup() -> (Harness, Identity, NamespaceId) {
    let h = Harness::new();
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    (h, root, ns)
}

#[test]
fn staged_chunks_are_private_until_finalize_indexes_them_atomically() {
    let (h, root, ns) = setup();
    let c = h.client(&root, ns);
    let u = upload(ns, &root, 3 * CS + 7, 3);
    // Chunk 0 is already indexed: it is not reserved again and needs no staging.
    c.cmd(Command::PutImmutableObject {
        digest: u.chunks[0].0,
        bytes: u.chunks[0].1.clone(),
    })
    .unwrap();
    let r = begin(&c, &u).unwrap();
    assert_eq!(r.result.state.as_deref(), Some("STAGING"));
    let s = status(&c, &u).unwrap();
    assert_eq!(s["missing"], json!([1, 2, 3]));
    assert_eq!(s["reserved"], json!(2 * CS + 7));
    stage(&c, &u, 1).unwrap();
    stage(&c, &u, 1).expect("re-staging a chunk is a no-op");
    stage(&c, &u, 2).unwrap();
    assert_eq!(status(&c, &u).unwrap()["received"], json!(2));
    // Staged bytes are not readable or visible as present.
    assert!(!has(&c, u.chunks[1].0));
    let e = c
        .query(Query::GetObject {
            digest: u.chunks[1].0,
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::NotFound);
    // Incomplete: CONTENT_MISSING names the unstaged chunk, and the session survives.
    let e = finalize(&c, &u).unwrap_err();
    assert_eq!(e.code, ErrorCode::ContentMissing, "{e}");
    assert_eq!(e.object_ids, vec![u.chunks[3].0.to_string()]);
    assert_eq!(status(&c, &u).unwrap()["missing"], json!([3]));
    stage(&c, &u, 3).unwrap();
    let r = finalize(&c, &u).unwrap();
    assert_eq!(r.result.state.as_deref(), Some("FINALIZED"));
    for ch in &u.chunks {
        assert!(has(&c, ch.0));
    }
    assert!(has(&c, u.manifest.digest));
    finalize(&c, &u).expect("finalizing again is a no-op");
    assert_eq!(
        begin(&c, &u).unwrap().result.state.as_deref(),
        Some("FINALIZED")
    );
    assert_eq!(
        status(&c, &u).unwrap_err().code,
        ErrorCode::NotFound,
        "session ended"
    );
}

#[test]
fn sessions_are_owned_quota_bounded_and_abortable() {
    let h = Harness::with_config(|c| c.max_staged_bytes_per_principal = 3 * CS as u64);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let alice = h.register_key_principal(&root, ns);
    h.grant(&root, ns, &alice, &["object.exchange", "object.read"]);
    let (c, a) = (h.client(&root, ns), h.client(&alice, ns));
    let u = upload(ns, &root, 2 * CS, 5);
    begin(&c, &u).unwrap();
    assert_eq!(
        begin(&c, &u).unwrap().result.state.as_deref(),
        Some("STAGING")
    );
    // Another principal can neither take over nor touch the session.
    assert_eq!(begin(&a, &u).unwrap_err().code, ErrorCode::Conflict);
    assert_eq!(stage(&a, &u, 0).unwrap_err().code, ErrorCode::Forbidden);
    assert_eq!(finalize(&a, &u).unwrap_err().code, ErrorCode::Forbidden);
    // Quota: 2 chunks reserved, a second 2-chunk session exceeds 3 chunks.
    let v = upload(ns, &root, 2 * CS, 9);
    let e = begin(&c, &v).unwrap_err();
    assert_eq!(e.code, ErrorCode::ResourceLimit, "{e}");
    // Alice has her own quota.
    begin(&a, &v).expect("quota is per principal");
    // Abort frees the reservation; the staged bytes stay unreadable.
    stage(&c, &u, 0).unwrap();
    c.cmd(Command::AbortUpload {
        manifest: u.manifest.digest,
    })
    .unwrap();
    assert_eq!(status(&c, &u).unwrap_err().code, ErrorCode::NotFound);
    assert_eq!(finalize(&c, &u).unwrap_err().code, ErrorCode::NotFound);
    assert!(!has(&c, u.chunks[0].0));
    let w = upload(ns, &root, 2 * CS, 11);
    begin(&c, &w).expect("the aborted reservation was released");
    // A wrong chunk for an index is refused by digest.
    let e = c
        .cmd(Command::PutStagedChunk {
            manifest: w.manifest.digest,
            index: 0,
            bytes: w.chunks[1].1.clone(),
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::DigestMismatch);
}

#[test]
fn expired_sessions_are_refused_then_swept() {
    let h = Harness::with_config(|c| c.staging_window_ms = 60_000);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let c = h.client(&root, ns);
    let u = upload(ns, &root, 2 * CS, 7);
    begin(&c, &u).unwrap();
    stage(&c, &u, 0).unwrap();
    h.clock.advance_millis(30_000);
    stage(&c, &u, 1).expect("activity extends the session");
    h.clock.advance_millis(61_000);
    assert_eq!(
        finalize(&c, &u).unwrap_err().code,
        ErrorCode::Conflict,
        "expired"
    );
    h.rt.tick().unwrap();
    assert!(h
        .events(&root, ns)
        .iter()
        .any(|e| e["kind"] == "upload.expired"));
    assert_eq!(status(&c, &u).unwrap_err().code, ErrorCode::NotFound);
    // The reservation was released and a new session starts cleanly.
    assert_eq!(
        begin(&c, &u).unwrap().result.state.as_deref(),
        Some("STAGING")
    );
}

#[test]
fn sessions_survive_restart_and_staging_is_invisible_to_other_namespaces() {
    let dir = tempfile::tempdir().unwrap();
    let root = Identity::generate();
    let other = Identity::generate();
    let (ns, ns2, u) = {
        let h = Harness::sqlite(dir.path());
        let ns = h.create_namespace(&root);
        let ns2 = h.create_namespace(&other);
        let u = upload(ns, &root, 3 * CS, 13);
        let c = h.client(&root, ns);
        begin(&c, &u).unwrap();
        stage(&c, &u, 0).unwrap();
        stage(&c, &u, 1).unwrap();
        let o = h.client(&other, ns2);
        assert!(!has(&o, u.chunks[0].0), "not visible in another Namespace");
        assert_eq!(status(&o, &u).unwrap_err().code, ErrorCode::NotFound);
        (ns, ns2, u)
    };
    // Reopen: startup verification (journal and state replay, including deletes) passes.
    let h = Harness::sqlite(dir.path());
    let c = h.client(&root, ns);
    let s = status(&c, &u).unwrap();
    assert_eq!(s["received"], json!(2));
    assert_eq!(s["missing"], json!([2]));
    stage(&c, &u, 2).unwrap();
    finalize(&c, &u).unwrap();
    drop(h);
    let h = Harness::sqlite(dir.path());
    assert!(has(&h.client(&root, ns), u.manifest.digest));
    assert!(!has(&h.client(&other, ns2), u.manifest.digest));
}

#[test]
fn live_sessions_protect_staged_bytes_from_garbage_collection() {
    let dir = tempfile::tempdir().unwrap();
    let (h, store) = Harness::sqlite_with_store(dir.path(), None);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let c = h.client(&root, ns);
    let u = upload(ns, &root, 2 * CS, 17);
    let v = upload(ns, &root, 2 * CS, 19);
    begin(&c, &u).unwrap();
    stage(&c, &u, 0).unwrap();
    begin(&c, &v).unwrap();
    stage(&c, &v, 0).unwrap();
    store.collect_garbage(std::time::Duration::ZERO).unwrap();
    use openaevc::store::Store;
    for d in [u.chunks[0].0, u.manifest.digest, v.chunks[0].0] {
        assert!(store.has_object(&d).unwrap(), "live session protects {d}");
    }
    stage(&c, &u, 1).unwrap();
    finalize(&c, &u).expect("bytes kept through GC are finalized");
    c.cmd(Command::AbortUpload {
        manifest: v.manifest.digest,
    })
    .unwrap();
    store.collect_garbage(std::time::Duration::ZERO).unwrap();
    assert!(
        !store.has_object(&v.chunks[0].0).unwrap(),
        "aborted bytes are collected"
    );
    assert!(!store.has_object(&v.manifest.digest).unwrap());
    assert!(
        store.has_object(&u.chunks[0].0).unwrap(),
        "finalized bytes are indexed"
    );
}
