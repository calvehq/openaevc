//! M1 size checks with the real canonical encoder (plan §9.4.1 C27, §9.1.1 page_cap):
//! the largest `blob_manifest` (AEVC-XCH-0005) fits the 16 MiB request and frame limits, and a
//! full `state.genesis.page` at maximum aggregate kind/key length (AEVC-REC-0006) stays under
//! 1 MiB. Prints the measured sizes.

use openaevc::core::{sign_envelope, IdGeneratorExt, SequentialIds};
use openaevc::crypto::SigningKey;
use openaevc::protocol::*;
use openaevc::store::{GENESIS_PAGE_CAP, MAX_AGGREGATE_KEY_LEN, MAX_AGGREGATE_KIND_LEN};
use serde_json::{json, Value};

const MIB: usize = 1024 * 1024;

fn digest(i: usize) -> String {
    openaevc::crypto::sha256(&i.to_be_bytes()).to_string()
}

/// Canonical bytes of a signed envelope of kind `kind` carrying `body`.
fn signed_size(kind: &str, body: Value) -> usize {
    let ids = SequentialIds::new(7);
    let env = ObjectEnvelope {
        kind: ObjectKind::Blob,
        protocol_version: openaevc::protocol::PROTOCOL_0_1,
        namespace: ids.next(),
        id: None,
        created_seq: (1 << 53) - 1,
        creator: ids.next(),
        body,
        signatures: vec![],
    };
    let env = sign_envelope(env, &SigningKey::from_seed([1; 32])).unwrap();
    let mut v = openaevc::canonical::to_value(&env).unwrap();
    v["kind"] = json!(kind);
    openaevc::canonical::encode(&v).unwrap().len()
}

fn manifest(chunks: usize) -> Value {
    let chunk_size: u64 = 4_194_304;
    json!({
        "total_length": chunk_size * chunks as u64,
        "chunk_size": chunk_size,
        "chunks": (0..chunks).map(digest).collect::<Vec<_>>(),
        "content_digest": digest(usize::MAX),
        "media_type": "application/octet-stream",
    })
}

#[test]
fn largest_blob_manifest_fits_request_and_frame_limits() {
    let max = signed_size("blob_manifest", manifest(65_536));
    let over = signed_size("blob_manifest", manifest(65_537));
    let b64 = max.div_ceil(3) * 4;
    println!(
        "blob_manifest canonical bytes at 65536 chunks: {max} ({:.3} MiB)",
        max as f64 / MIB as f64
    );
    println!("blob_manifest canonical bytes at 65537 chunks: {over}");
    println!(
        "blob_manifest base64url (inline JSON) at 65536 chunks: {b64} ({:.3} MiB)",
        b64 as f64 / MIB as f64
    );
    assert_eq!(over - max, 73, "one text-form digest is 73 canonical bytes");
    assert!(max < 16 * MIB && b64 < 16 * MIB);
}

#[test]
fn full_genesis_page_at_maximum_key_length_stays_under_one_mib() {
    let kind = "k".repeat(MAX_AGGREGATE_KIND_LEN);
    let entries: Vec<Value> = (0..GENESIS_PAGE_CAP)
        .map(|i| {
            let mut key = format!("{i:08}");
            key.push_str(&"x".repeat(MAX_AGGREGATE_KEY_LEN - key.len()));
            json!([kind, key, digest(i)])
        })
        .collect();
    let first = entries[0][1].clone();
    let last = entries[GENESIS_PAGE_CAP - 1][1].clone();
    let body = json!({
        "state.genesis.page": {
            "migration_id": "mig_0190a0c0-0000-7000-8000-000000000000",
            "index": (1u64 << 53) - 1,
            "first_key": [kind, first],
            "last_key": [kind, last],
            "entries": entries,
        }
    });
    let n = openaevc::canonical::encode(&body).unwrap().len();
    // The event envelope (IDs, hashes, kind, timestamps) adds well under 1 KiB.
    println!(
        "state.genesis.page body at page_cap={GENESIS_PAGE_CAP}, kind {MAX_AGGREGATE_KIND_LEN} B, key {MAX_AGGREGATE_KEY_LEN} B: {n} bytes ({:.3} MiB)",
        n as f64 / MIB as f64
    );
    assert!(n + 1024 < MIB);
}
