//! D9 step 1: `blob_manifest` structure, bounds and admission (AEVC-XCH-0005/0006, INV-053,
//! ADR 0025, plan §9.4.1 `exchange.chunked*`).

use openaevc::core::ImmutableObject;
use openaevc::protocol::*;
use openaevc_testkit::*;
use serde_json::{json, Value};

const CS: usize = 65_536;

fn envelope(ns: NamespaceId, who: &Identity, kind: ObjectKind, body: Value) -> ObjectEnvelope {
    ObjectEnvelope {
        kind,
        protocol_version: openaevc::protocol::compat::object_version(kind, &body),
        namespace: ns,
        id: None,
        created_seq: 1,
        creator: who.id(),
        body,
        signatures: vec![],
    }
}

/// Canonical bytes and digest, without client-side validation (so invalid bodies reach the
/// runtime).
fn raw(env: &ObjectEnvelope) -> (Digest, Vec<u8>) {
    let bytes = openaevc::canonical::to_canonical(env).unwrap();
    (openaevc::crypto::sha256(&bytes), bytes)
}

fn blob(ns: NamespaceId, who: &Identity, data: &[u8]) -> (Digest, Vec<u8>) {
    raw(&envelope(
        ns,
        who,
        ObjectKind::Blob,
        json!({"media_type": "application/octet-stream", "data": b64::encode(data)}),
    ))
}

fn manifest(
    ns: NamespaceId,
    who: &Identity,
    total_length: u64,
    chunk_size: usize,
    chunks: &[Digest],
    content: Digest,
) -> (Digest, Vec<u8>) {
    raw(&envelope(
        ns,
        who,
        ObjectKind::BlobManifest,
        json!({
            "total_length": total_length,
            "chunk_size": chunk_size,
            "chunks": chunks,
            "content_digest": content,
        }),
    ))
}

fn put(
    c: &Client<'_>,
    (digest, bytes): &(Digest, Vec<u8>),
) -> Result<CommandReceipt, ProtocolError> {
    c.cmd(Command::PutImmutableObject {
        digest: *digest,
        bytes: bytes.clone(),
    })
}

fn content(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 % 251) as u8).collect()
}

fn setup() -> (Harness, Identity, NamespaceId) {
    let h = Harness::new();
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    (h, root, ns)
}

#[test]
fn a_manifest_commits_only_when_every_chunk_is_present_and_the_content_matches() {
    let (h, root, ns) = setup();
    let c = h.client(&root, ns);
    let data = content(3 * CS + 17);
    let chunks: Vec<_> = data.chunks(CS).map(|d| blob(ns, &root, d)).collect();
    let digests: Vec<Digest> = chunks.iter().map(|c| c.0).collect();
    let m = manifest(
        ns,
        &root,
        data.len() as u64,
        CS,
        &digests,
        openaevc::crypto::sha256(&data),
    );

    // Missing chunks: CONTENT_MISSING naming exactly those, nothing recorded.
    put(&c, &chunks[0]).unwrap();
    put(&c, &chunks[2]).unwrap();
    let e = put(&c, &m).unwrap_err();
    assert_eq!(e.code, ErrorCode::ContentMissing, "{e}");
    assert!(e.retryable);
    let mut named = e.object_ids.clone();
    named.sort();
    let mut want = vec![digests[1].to_string(), digests[3].to_string()];
    want.sort();
    assert_eq!(named, want);
    let has = c.query(Query::HasObject { digests: vec![m.0] }).unwrap();
    assert_eq!(has[m.0.to_string()], false, "nothing recorded");

    // Resume: send what ComputeMissingObjects reports, then the manifest commits.
    let missing: Vec<Digest> = serde_json::from_value(
        c.query(Query::ComputeMissingObjects {
            digests: digests.clone(),
        })
        .unwrap(),
    )
    .unwrap();
    assert_eq!(missing.len(), 2);
    for ch in chunks.iter().filter(|ch| missing.contains(&ch.0)) {
        put(&c, ch).unwrap();
    }
    put(&c, &m).expect("complete manifest commits");
    put(&c, &m).expect("re-import is a no-op");
    // The manifest's closure is its chunks.
    let closure = c
        .query(Query::GetObjectClosure {
            digest: m.0,
            after: None,
            limit: None,
        })
        .unwrap();
    let mut objs: Vec<Digest> = serde_json::from_value(closure["objects"].clone()).unwrap();
    objs.sort();
    let mut expect = digests.clone();
    expect.push(m.0);
    expect.sort();
    assert_eq!(objs, expect, "{closure}");
}

#[test]
fn reordered_mis_sized_or_wrong_kind_chunks_are_refused() {
    let (h, root, ns) = setup();
    let c = h.client(&root, ns);
    let data = content(2 * CS + 5);
    let chunks: Vec<_> = data.chunks(CS).map(|d| blob(ns, &root, d)).collect();
    for ch in &chunks {
        put(&c, ch).unwrap();
    }
    let d: Vec<Digest> = chunks.iter().map(|c| c.0).collect();
    let total = data.len() as u64;
    let sum = openaevc::crypto::sha256(&data);

    // Reordered list: the reassembled content no longer matches.
    let e = put(
        &c,
        &manifest(ns, &root, total, CS, &[d[1], d[0], d[2]], sum),
    )
    .unwrap_err();
    assert_eq!(e.code, ErrorCode::DigestMismatch, "{e}");

    // Same bytes split at the wrong boundaries: content digest matches, structure does not.
    let (a, b) = data.split_at(CS - 1);
    let (b, rest) = b.split_at(CS + 1);
    let odd = [
        blob(ns, &root, a),
        blob(ns, &root, b),
        blob(ns, &root, rest),
    ];
    for ch in &odd {
        put(&c, ch).unwrap();
    }
    let od: Vec<Digest> = odd.iter().map(|c| c.0).collect();
    let e = put(&c, &manifest(ns, &root, total, CS, &od, sum)).unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument, "{e}");
    assert!(e.message.contains("chunk 0"), "{e}");

    // A last chunk shorter than total_length implies.
    let e = put(&c, &manifest(ns, &root, total + 1, CS, &d, sum)).unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument, "{e}");
    assert!(e.message.contains("chunk 2"), "{e}");

    // A chunk that is not a blob.
    let pack = h.create_pack(&root, ns);
    let cand = h.seal(&root, ns, pack);
    let e = put(
        &c,
        &manifest(ns, &root, total, CS, &[d[0], cand, d[2]], sum),
    )
    .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument, "{e}");

    // Nothing above was recorded.
    let events = h.events(&root, ns);
    let manifests = events
        .iter()
        .filter(|e| e["kind"] == "object.imported" && e["body"]["kind"] == "blob_manifest")
        .count();
    assert_eq!(manifests, 0);
}

#[test]
fn repeated_chunk_content_is_listed_more_than_once() {
    let (h, root, ns) = setup();
    let c = h.client(&root, ns);
    let a = vec![1u8; CS];
    let tail = vec![2u8; 3];
    let (ba, bt) = (blob(ns, &root, &a), blob(ns, &root, &tail));
    put(&c, &ba).unwrap();
    put(&c, &bt).unwrap();
    let data = [a.clone(), a, tail].concat();
    put(
        &c,
        &manifest(
            ns,
            &root,
            data.len() as u64,
            CS,
            &[ba.0, ba.0, bt.0],
            openaevc::crypto::sha256(&data),
        ),
    )
    .expect("repeated chunk digests are valid");
}

#[test]
fn structural_bounds_and_the_configured_maximum_are_checked_before_any_chunk_lookup() {
    let h = Harness::with_config(|c| c.max_blob_total_length = 100_000);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let c = h.client(&root, ns);
    let x = openaevc::crypto::sha256(b"absent chunk");
    let invalid = |total: u64, cs: usize, n: usize| {
        let e = put(&c, &manifest(ns, &root, total, cs, &vec![x; n], x)).unwrap_err();
        assert_eq!(
            e.code,
            ErrorCode::InvalidArgument,
            "total {total} cs {cs} n {n}: {e}"
        );
    };
    // chunk_size bounds: 64 KiB − 1 and 4 MiB + 1 refused; 64 KiB and 4 MiB pass the structure
    // check (then fail on the configured maximum or on the missing chunk).
    invalid(65_535, 65_535, 1);
    invalid(4_194_305, 4_194_305, 1);
    // Chunk count: none, a count that disagrees with total_length, and zero bytes.
    invalid(10, CS, 0);
    invalid(CS as u64 + 1, CS, 1);
    invalid(0, CS, 1);
    // A claimed size far beyond anything storable is refused by structure, not by allocation.
    invalid(1 << 52, CS, 1);
    // 65 537 chunks: over the count limit.
    invalid(65_537 * CS as u64, CS, 65_537);
    // Configured maximum (here 100 000 bytes): structurally valid, refused before lookup.
    let e = put(&c, &manifest(ns, &root, 2 * CS as u64, CS, &[x, x], x)).unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument, "{e}");
    assert!(e.message.contains("maximum"), "{e}");
    // Within the maximum, the missing chunk is what fails.
    let e = put(&c, &manifest(ns, &root, 70_000, CS, &[x, x], x)).unwrap_err();
    assert_eq!(e.code, ErrorCode::ContentMissing, "{e}");
    assert_eq!(
        e.object_ids,
        vec![x.to_string()],
        "a repeated digest is named once"
    );
}

#[test]
fn the_largest_manifest_fits_the_request_limit_and_passes_the_structure_check() {
    // 65 536 chunks at 64 KiB = 4 GiB: structurally valid; refused only because chunks are
    // absent (the runtime's default maximum is 4 GiB).
    let (h, root, ns) = setup();
    let c = h.client(&root, ns);
    let x = openaevc::crypto::sha256(b"absent chunk");
    let m = manifest(ns, &root, 65_536 * CS as u64, CS, &vec![x; 65_536], x);
    assert!(m.1.len() < 16 << 20, "{} bytes", m.1.len());
    let e = put(&c, &m).unwrap_err();
    assert_eq!(e.code, ErrorCode::ContentMissing, "{e}");
    let built = ImmutableObject::from_bytes(&m.1, Some(m.0)).unwrap();
    assert_eq!(built.references().unwrap(), vec![x]);
}

/// Assembling content requires being able to read it: a principal holding `object.exchange`
/// but not `object.read` learns nothing about chunks (presence, kind, length or content) from
/// a manifest import.
#[test]
fn a_manifest_import_requires_object_read() {
    let (h, root, ns) = setup();
    let alice = h.register_key_principal(&root, ns);
    h.grant(&root, ns, &alice, &["object.exchange"]);
    let a = h.client(&alice, ns);
    let data = content(CS + 3);
    let chunks: Vec<_> = data.chunks(CS).map(|d| blob(ns, &root, d)).collect();
    put(&a, &chunks[0]).expect("object.exchange imports a blob");
    let d: Vec<Digest> = chunks.iter().map(|c| c.0).collect();
    let m = manifest(
        ns,
        &root,
        data.len() as u64,
        CS,
        &d,
        openaevc::crypto::sha256(&data),
    );
    let e = put(&a, &m).unwrap_err();
    assert_eq!(e.code, ErrorCode::Forbidden, "{e}");
    assert_eq!(e.missing_action.as_deref(), Some("object.read"));
    assert!(e.object_ids.is_empty(), "no chunk is named: {e:?}");
    h.grant(&root, ns, &alice, &["object.read"]);
    assert_eq!(put(&a, &m).unwrap_err().code, ErrorCode::ContentMissing);
}

fn upload(o: &(Digest, Vec<u8>)) -> ObjectUpload {
    ObjectUpload {
        digest: o.0,
        bytes: o.1.clone(),
    }
}

/// AEVC-XCH-0008: a batch is atomic, a manifest may use chunks from its own batch, and a
/// manifest's chunk list pages by index.
#[test]
fn a_batch_imports_chunks_and_their_manifest_atomically_and_chunks_page_by_index() {
    let (h, root, ns) = setup();
    let c = h.client(&root, ns);
    let data = content(4 * CS + 1);
    let chunks: Vec<_> = data.chunks(CS).map(|d| blob(ns, &root, d)).collect();
    let d: Vec<Digest> = chunks.iter().map(|c| c.0).collect();
    let m = manifest(
        ns,
        &root,
        data.len() as u64,
        CS,
        &d,
        openaevc::crypto::sha256(&data),
    );

    // A bad member fails the whole batch, naming it; nothing is indexed.
    let mut bad = upload(&chunks[0]);
    bad.digest = openaevc::crypto::sha256(b"not these bytes");
    let e = c
        .cmd(Command::PutImmutableObjects {
            objects: vec![upload(&chunks[1]), bad.clone()],
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::DigestMismatch, "{e}");
    assert_eq!(e.object_ids, vec![bad.digest.to_string()]);
    let has = c
        .query(Query::HasObject {
            digests: vec![d[1]],
        })
        .unwrap();
    assert_eq!(has[d[1].to_string()], false, "atomic: nothing indexed");

    // Manifest first in the request: chunks are still staged before it.
    let mut batch = vec![upload(&m)];
    batch.extend(chunks.iter().map(upload));
    let r = c
        .cmd(Command::PutImmutableObjects { objects: batch })
        .expect("chunks and manifest in one batch");
    assert_eq!(r.result.digests.len(), chunks.len() + 1);
    assert_eq!(
        r.result.digests.last(),
        Some(&m.0),
        "manifests after their chunks"
    );

    // Chunk list, two at a time: 0-1, 2-3, 4.
    let mut seen = vec![];
    let mut after = None;
    loop {
        let page = c
            .query(Query::ListManifestChunks {
                manifest: m.0,
                after,
                limit: Some(2),
            })
            .unwrap();
        for ch in page["chunks"].as_array().unwrap() {
            seen.push((
                ch["index"].as_u64().unwrap(),
                ch["digest"].as_str().unwrap().to_owned(),
            ));
            let want = if ch["index"] == 4 { 1 } else { CS as u64 };
            assert_eq!(ch["length"].as_u64(), Some(want));
        }
        match page["next"].as_u64() {
            Some(n) => after = Some(n as u32),
            None => break,
        }
    }
    let want: Vec<_> = d
        .iter()
        .enumerate()
        .map(|(i, x)| (i as u64, x.to_string()))
        .collect();
    assert_eq!(seen, want);

    // Limits: empty and oversized batches are refused.
    let e = c
        .cmd(Command::PutImmutableObjects { objects: vec![] })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument);
}

/// AEVC-XCH-0008: a paged closure lists every digest exactly once, in order, under `objects`
/// or `missing`; without `after`/`limit` the v0.1 form is unchanged.
#[test]
fn closure_pages_cover_the_closure_exactly_once() {
    let (h, root, ns) = setup();
    let c = h.client(&root, ns);
    let data = content(5 * CS);
    let chunks: Vec<_> = data.chunks(CS).map(|d| blob(ns, &root, d)).collect();
    let d: Vec<Digest> = chunks.iter().map(|c| c.0).collect();
    let m = manifest(
        ns,
        &root,
        data.len() as u64,
        CS,
        &d,
        openaevc::crypto::sha256(&data),
    );
    let mut batch: Vec<_> = chunks.iter().map(upload).collect();
    batch.push(upload(&m));
    c.cmd(Command::PutImmutableObjects { objects: batch })
        .unwrap();

    let whole = c
        .query(Query::GetObjectClosure {
            digest: m.0,
            after: None,
            limit: None,
        })
        .unwrap();
    assert!(whole.get("next").is_none(), "v0.1 form: {whole}");
    let mut want: Vec<Digest> = serde_json::from_value(whole["objects"].clone()).unwrap();
    want.sort();

    let mut got = vec![];
    let mut after = None;
    loop {
        let page = c
            .query(Query::GetObjectClosure {
                digest: m.0,
                after,
                limit: Some(2),
            })
            .unwrap();
        let objs: Vec<Digest> = serde_json::from_value(page["objects"].clone()).unwrap();
        assert!(objs.len() <= 2);
        got.extend(objs);
        match page["next"].as_str() {
            Some(n) => after = Some(n.parse().unwrap()),
            None => break,
        }
    }
    assert_eq!(got, want, "every digest once, ascending");

    // An absent root: one page, listed as missing.
    let x = openaevc::crypto::sha256(b"absent");
    let page = c
        .query(Query::GetObjectClosure {
            digest: x,
            after: None,
            limit: Some(10),
        })
        .unwrap();
    assert_eq!(page["missing"], json!([x]));
    assert_eq!(page["objects"], json!([]));
    assert!(page["next"].is_null());
}

/// A batch's new manifests share one `max_blob_total_length` budget, so a single request
/// cannot demand more reassembly work than one maximal manifest.
#[test]
fn a_batch_shares_one_reassembly_budget() {
    let h = Harness::with_config(|c| c.max_blob_total_length = 3 * CS as u64);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let c = h.client(&root, ns);
    let data = content(2 * CS);
    let chunks: Vec<_> = data.chunks(CS).map(|d| blob(ns, &root, d)).collect();
    let d: Vec<Digest> = chunks.iter().map(|c| c.0).collect();
    let sum = openaevc::crypto::sha256(&data);
    // Two distinct manifests (different media types) over the same 2-chunk content: each is
    // within the maximum (2 chunks), together they exceed it (4 > 3 chunks).
    let with_media = |media: &str| {
        raw(&envelope(
            ns,
            &root,
            ObjectKind::BlobManifest,
            json!({"total_length": data.len(), "chunk_size": CS, "chunks": d,
                   "content_digest": sum, "media_type": media}),
        ))
    };
    let (m1, m2) = (with_media("a/x"), with_media("b/y"));
    let mut batch: Vec<_> = chunks.iter().map(upload).collect();
    batch.extend([upload(&m1), upload(&m2)]);
    let e = c
        .cmd(Command::PutImmutableObjects {
            objects: batch.clone(),
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument, "{e}");
    assert!(e.message.contains("one request may admit"), "{e}");
    // One at a time, each fits.
    batch.pop();
    c.cmd(Command::PutImmutableObjects { objects: batch })
        .unwrap();
    put(&c, &m2).unwrap();
}

/// Overlapping manifest closures between two runtimes: a second manifest sharing chunks with
/// one already transferred needs only its new chunks (`ComputeMissingObjects`), and both
/// commit on the receiving side (plan §9.4.1 test list).
#[test]
fn overlapping_closures_transfer_only_what_is_missing() {
    let (a, ra, na) = setup();
    let (b, rb, nb) = setup();
    let ca = a.client(&ra, na);
    let cb = b.client(&rb, nb);
    let shared = content(2 * CS);
    // Distinct bytes: `content` restarts its pattern, so its first chunk would dedupe.
    let extra: Vec<u8> = content(CS + 9).iter().map(|b| b ^ 0x55).collect();
    let s_chunks: Vec<_> = shared.chunks(CS).map(|d| blob(na, &ra, d)).collect();
    let e_chunks: Vec<_> = extra.chunks(CS).map(|d| blob(na, &ra, d)).collect();
    let digests = |v: &[(Digest, Vec<u8>)]| v.iter().map(|c| c.0).collect::<Vec<_>>();
    let m1_data = shared.clone();
    let m1 = manifest(
        na,
        &ra,
        m1_data.len() as u64,
        CS,
        &digests(&s_chunks),
        openaevc::crypto::sha256(&m1_data),
    );
    let m2_data = [shared.clone(), extra.clone()].concat();
    let m2_chunks: Vec<Digest> = digests(&s_chunks)
        .into_iter()
        .chain(digests(&e_chunks))
        .collect();
    let m2 = manifest(
        na,
        &ra,
        m2_data.len() as u64,
        CS,
        &m2_chunks,
        openaevc::crypto::sha256(&m2_data),
    );
    for o in s_chunks.iter().chain(&e_chunks).chain([&m1, &m2]) {
        put(&ca, o).unwrap();
    }
    let all: Vec<&(Digest, Vec<u8>)> = s_chunks.iter().chain(&e_chunks).chain([&m1, &m2]).collect();
    let sync = |root: Digest| -> usize {
        let closure: Vec<Digest> = serde_json::from_value(
            ca.query(Query::GetObjectClosure {
                digest: root,
                after: None,
                limit: None,
            })
            .unwrap()["objects"]
                .clone(),
        )
        .unwrap();
        let missing: Vec<Digest> = serde_json::from_value(
            cb.query(Query::ComputeMissingObjects { digests: closure })
                .unwrap(),
        )
        .unwrap();
        let objects: Vec<ObjectUpload> = missing
            .iter()
            .map(|d| upload(all.iter().find(|o| o.0 == *d).unwrap()))
            .collect();
        let n = objects.len();
        cb.cmd(Command::PutImmutableObjects { objects }).unwrap();
        n
    };
    assert_eq!(sync(m1.0), 3, "first: two chunks and the manifest");
    assert_eq!(
        sync(m2.0),
        3,
        "second: only its two new chunks and its manifest"
    );
    for d in [m1.0, m2.0] {
        let has = cb.query(Query::HasObject { digests: vec![d] }).unwrap();
        assert_eq!(has[d.to_string()], true);
    }
}
