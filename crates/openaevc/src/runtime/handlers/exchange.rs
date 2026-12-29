//! Object exchange (spec/object-exchange.md): verified import of immutable objects by digest.

use crate::core::ImmutableObject;
use crate::protocol::{
    err, Blob, BlobManifest, CommandResult, Digest, ErrorCode, ObjectKind, ProtocolError,
};
use serde_json::json;
use sha2::Digest as _;

use crate::runtime::tx::Tx;
use crate::runtime::{authz, check_protected, Ctx, Result};

/// Imports canonical object bytes. The digest is checked first, then canonical form, envelope
/// schema, body schema and signatures; only then is the object indexed. Importing never
/// registers principals, grants or extensions: imported authority is inert data.
pub(crate) fn put(
    tx: &mut Tx<'_>,
    ctx: &Ctx,
    digest: Digest,
    bytes: Vec<u8>,
) -> Result<CommandResult> {
    authz(tx, ctx, "object.exchange", None)?;
    let obj = ImmutableObject::from_bytes(&bytes, Some(digest))?;
    let already = tx.rt.store.is_indexed(&tx.ns, &digest)?;
    let kind = obj.kind();
    if !already {
        if kind == ObjectKind::BlobManifest {
            admit_manifest(tx, ctx, &obj)?;
        }
        tx.add_object(obj);
    }
    tx.emit(
        "object.imported",
        json!({"digest": digest, "kind": kind, "already_present": already}),
        vec![digest.to_string()],
    );
    Ok(CommandResult {
        digest: Some(digest),
        ..Default::default()
    })
}

/// Members of one `PutImmutableObjects` batch (each also counts toward the request size).
pub(crate) const MAX_BATCH_OBJECTS: usize = 4096;

/// AEVC-XCH-0008: imports a batch atomically. Every member is verified exactly like a single
/// import (AEVC-XCH-0002) and a failing member fails the whole batch, naming it. Non-manifest
/// members are staged first, so a manifest may use chunks from the same batch.
pub(crate) fn put_batch(
    tx: &mut Tx<'_>,
    ctx: &Ctx,
    objects: Vec<crate::protocol::ObjectUpload>,
) -> Result<CommandResult> {
    authz(tx, ctx, "object.exchange", None)?;
    if objects.is_empty() || objects.len() > MAX_BATCH_OBJECTS {
        return Err(err::invalid(format!(
            "a batch holds 1..={MAX_BATCH_OBJECTS} objects, not {}",
            objects.len()
        )));
    }
    let mut seen = std::collections::HashSet::new();
    let mut decoded = Vec::new();
    for o in objects {
        let obj = ImmutableObject::from_bytes(&o.bytes, Some(o.digest))
            .map_err(|e| e.with_object(o.digest))?;
        if seen.insert(obj.digest()) {
            decoded.push(obj);
        }
    }
    let (manifests, others): (Vec<_>, Vec<_>) = decoded
        .into_iter()
        .partition(|o| o.kind() == ObjectKind::BlobManifest);
    // One request never demands more reassembly work than one maximal manifest: the
    // not-yet-indexed manifests of a batch share the `max_blob_total_length` budget.
    let mut budget: u64 = 0;
    for m in &manifests {
        if !tx.rt.store.is_indexed(&tx.ns, &m.digest())? {
            let body: BlobManifest = m.body()?;
            budget = budget.saturating_add(body.total_length);
        }
    }
    let max = tx.rt.config.max_blob_total_length;
    if budget > max {
        return Err(err::invalid(format!(
            "the batch's new manifests total {budget} bytes of content; one request may admit at most {max}"
        )));
    }
    let mut digests = Vec::new();
    for obj in others.into_iter().chain(manifests) {
        let digest = obj.digest();
        let kind = obj.kind();
        let already = tx.rt.store.is_indexed(&tx.ns, &digest)?;
        if !already {
            if kind == ObjectKind::BlobManifest {
                admit_manifest(tx, ctx, &obj).map_err(|e| e.with_object(digest))?;
            }
            tx.add_object(obj);
        }
        tx.emit(
            "object.imported",
            json!({"digest": digest, "kind": kind, "already_present": already}),
            vec![digest.to_string()],
        );
        digests.push(digest);
    }
    Ok(CommandResult {
        digests,
        ..Default::default()
    })
}

/// Missing chunk digests named in a `CONTENT_MISSING` error; the message gives the full count.
const MAX_NAMED_MISSING: usize = 256;

/// INV-053, AEVC-XCH-0006: a manifest commits only when every chunk is a `blob` present in the
/// Namespace, each has its exact length, and the reassembled bytes re-hash to
/// `content_digest`.
///
/// - Assembling content requires being able to read it: `object.read`, plus the resource
///   authority of any protected chunk, is checked before anything about a chunk (presence,
///   kind, length) is revealed.
/// - Work is bounded by `total_length` (at most `max_blob_total_length`). Chunks are read and
///   hashed one at a time (memory O(`chunk_size`)), and a chunk listed several times in a row
///   is read and verified once. The store re-verifies each chunk's digest as it reads it.
/// - The reassembly runs with the runtime lock released (class `none`: no side effect), so
///   queries and other Namespaces proceed. This Namespace's writers wait for it.
pub(crate) fn admit_manifest(tx: &Tx<'_>, ctx: &Ctx, obj: &ImmutableObject) -> Result<()> {
    let m: BlobManifest = obj.body()?;
    let max = tx.rt.config.max_blob_total_length;
    if m.total_length > max {
        return Err(err::invalid(format!(
            "blob_manifest total_length {} exceeds this runtime's maximum {max}",
            m.total_length
        )));
    }
    authz(tx, ctx, "object.read", None)?;
    // Presence first, so a client learns every missing chunk in one round trip.
    let mut seen = std::collections::HashSet::new();
    let mut missing = Vec::new();
    for d in &m.chunks {
        if seen.insert(*d) {
            if tx.load_object(d)?.is_none() {
                missing.push(*d);
            } else {
                check_protected(tx, ctx, d)?;
            }
        }
    }
    if !missing.is_empty() {
        let mut e = ProtocolError::new(
            ErrorCode::ContentMissing,
            format!(
                "{} distinct chunk(s) of the manifest are not present in the Namespace; upload them and retry",
                missing.len()
            ),
        );
        for d in missing.iter().take(MAX_NAMED_MISSING) {
            e = e.with_object(d);
        }
        return Err(e);
    }
    let content = tx.unlocked(crate::protocol::SideEffectClass::None, || {
        reassemble(&m, |d| {
            Ok(tx.require_object::<Blob>(d, ObjectKind::Blob)?.1)
        })
    })??;
    if content != m.content_digest {
        return Err(ProtocolError::new(
            ErrorCode::DigestMismatch,
            "the reassembled content does not hash to the manifest's content_digest",
        ));
    }
    Ok(())
}

/// Streams the chunks of `m` through `load`, one in memory at a time (a chunk listed several
/// times in a row is loaded once), checks each chunk's exact length, and returns the SHA-256 of
/// the reassembled content. Shared by manifest admission and the pre-decision integrity pass.
pub(crate) fn reassemble(
    m: &BlobManifest,
    mut load: impl FnMut(&Digest) -> Result<Blob>,
) -> Result<Digest> {
    let mut hash = sha2::Sha256::new();
    let mut last: Option<(Digest, Vec<u8>)> = None;
    for (i, d) in m.chunks.iter().enumerate() {
        if last.as_ref().map(|(ld, _)| ld) != Some(d) {
            last = Some((*d, load(d)?.data));
        }
        let data = &last.as_ref().expect("set above").1;
        let want = m.chunk_len(i);
        if data.len() as u64 != want {
            return Err(err::invalid(format!(
                "chunk {i} ({d}) is {} bytes; the manifest requires {want}",
                data.len()
            ))
            .with_object(d));
        }
        hash.update(data);
    }
    Ok(Digest::sha256(hash.finalize().into()))
}

/// AEVC-XCH-0009: a payload given by reference. Inline data must then be empty; the caller must
/// be able to read the object (`object.read` and any protected-object authority); it must be an
/// indexed `blob` or `blob_manifest`.
pub(crate) fn content_ref(tx: &Tx<'_>, ctx: &Ctx, d: &Digest, inline_data: bool) -> Result<()> {
    if inline_data {
        return Err(err::invalid(
            "a payload given by reference must not also carry inline data",
        ));
    }
    authz(tx, ctx, "object.read", None)?;
    // Protected-object authority first: nothing about the object (kind) is revealed without it.
    check_protected(tx, ctx, d)?;
    let obj = tx
        .load_object(d)?
        .ok_or_else(|| err::not_found(format!("payload object {d} not found")).with_object(d))?;
    if !matches!(obj.kind(), ObjectKind::Blob | ObjectKind::BlobManifest) {
        return Err(err::invalid(format!(
            "payload object {d} is a {}, not a blob or blob_manifest",
            obj.kind().as_str()
        ))
        .with_object(d));
    }
    Ok(())
}

/// What a verifier receives for an evidence payload: a `blob`'s media type and bytes, or, for
/// a `blob_manifest`, the manifest's canonical bytes under
/// [`crate::protocol::BLOB_MANIFEST_MEDIA_TYPE`] (descriptor and digests, not the content).
pub(crate) fn verifier_payload(tx: &Tx<'_>, d: &Digest) -> Result<(String, Vec<u8>)> {
    let obj = tx
        .load_object(d)?
        .ok_or_else(|| err::not_found(format!("payload object {d} not found")).with_object(d))?;
    match obj.kind() {
        ObjectKind::Blob => {
            let b: Blob = obj.body()?;
            Ok((b.media_type, b.data))
        }
        ObjectKind::BlobManifest => Ok((
            crate::protocol::BLOB_MANIFEST_MEDIA_TYPE.into(),
            obj.bytes().to_vec(),
        )),
        k => Err(err::invalid(format!("payload object {d} is a {}", k.as_str())).with_object(d)),
    }
}
