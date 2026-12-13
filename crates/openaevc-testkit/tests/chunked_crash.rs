//! D9 `exchange.chunked*`: a crash in the middle of a staged upload, then restart, resume,
//! expiry sweep and garbage collection (AEVC-XCH-0007, ADR 0025 amendment A).

use openaevc::protocol::*;
use openaevc::store::{Failpoint, Store};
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

#[test]
fn a_crash_mid_upload_leaves_a_resumable_session_that_later_expires_and_is_collected() {
    let dir = tempfile::tempdir().unwrap();
    let root = Identity::generate();
    let data: Vec<u8> = (0..3 * CS)
        .map(|i| ((i % 241) as u8) ^ ((i / CS) as u8))
        .collect();
    let (ns, manifest, chunks) = {
        let (h, store) = Harness::sqlite_with_store(dir.path(), None);
        let ns = h.create_namespace(&root);
        let chunks: Vec<ObjectUpload> = data
            .chunks(CS)
            .map(|d| {
                raw(
                    ns,
                    &root,
                    ObjectKind::Blob,
                    json!({"media_type": "application/octet-stream", "data": b64::encode(d)}),
                )
            })
            .collect();
        let digests: Vec<Digest> = chunks.iter().map(|c| c.digest).collect();
        let manifest = raw(
            ns,
            &root,
            ObjectKind::BlobManifest,
            json!({"total_length": data.len(), "chunk_size": CS, "chunks": digests,
                   "content_digest": openaevc::crypto::sha256(&data)}),
        );
        let c = h.client(&root, ns);
        c.cmd(Command::BeginUpload {
            manifest: manifest.clone(),
        })
        .unwrap();
        c.cmd(Command::PutStagedChunk {
            manifest: manifest.digest,
            index: 0,
            bytes: chunks[0].bytes.clone(),
        })
        .unwrap();
        // The process "crashes" while committing chunk 1: nothing of it is recorded.
        store.set_failpoint(Some(Failpoint::BeforeSqliteCommit));
        assert!(c
            .cmd(Command::PutStagedChunk {
                manifest: manifest.digest,
                index: 1,
                bytes: chunks[1].bytes.clone(),
            })
            .is_err());
        (ns, manifest, chunks)
    };
    // Restart: startup verification passes and the session resumes where it was durable.
    let h = Harness::sqlite(dir.path());
    let c = h.client(&root, ns);
    let status = |c: &Client<'_>| {
        c.query(Query::GetUpload {
            manifest: manifest.digest,
            after: None,
            limit: None,
        })
    };
    let s = status(&c).unwrap();
    assert_eq!(s["received"], json!(1), "{s}");
    assert_eq!(s["missing"], json!([1, 2]));
    c.cmd(Command::PutStagedChunk {
        manifest: manifest.digest,
        index: 1,
        bytes: chunks[1].bytes.clone(),
    })
    .unwrap();
    // Abandoned: the window passes, the sweep ends the session, GC reclaims the bytes.
    h.clock.advance_millis(24 * 3600 * 1000 + 1);
    h.rt.tick().unwrap();
    assert_eq!(status(&c).unwrap_err().code, ErrorCode::NotFound);
    drop(h);
    let (h, store) = Harness::sqlite_with_store(dir.path(), None);
    store.collect_garbage(std::time::Duration::ZERO).unwrap();
    for d in [chunks[0].digest, chunks[1].digest, manifest.digest] {
        assert!(
            !store.has_object(&d).unwrap(),
            "{d} is collected after expiry"
        );
    }
    assert!(store.verify_integrity().unwrap().ok());
    drop(h);
}
