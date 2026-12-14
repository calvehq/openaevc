//! Large content as `blob` chunks plus a `blob_manifest` (AEVC-XCH-0005..0009), bounded memory.
//! Upload reads the source twice (hash pass, then staging) through `read_at`, holding at most
//! one chunk; download fetches the manifest by its digest and verifies every chunk and the
//! content digest against it, streaming to a writer.

use openaevc::core::ImmutableObject;
use openaevc::protocol::*;
use sha2::Digest as _;

use crate::{OpenAevcClient, Result};

/// Client-built objects carry this sequence so every SDK builds identical bytes
/// (cross-SDK golden: `fixtures/canonical/chunked.json`).
pub const CREATED_SEQ: u64 = 0;
pub const DEFAULT_CHUNK_SIZE: usize = 1 << 20;

fn object(
    ns: NamespaceId,
    creator: PrincipalId,
    kind: ObjectKind,
    body: serde_json::Value,
) -> Result<ImmutableObject> {
    ImmutableObject::build(ObjectEnvelope {
        kind,
        protocol_version: openaevc::protocol::compat::object_version(kind, &body),
        namespace: ns,
        id: None,
        created_seq: CREATED_SEQ,
        creator,
        body,
        signatures: vec![],
    })
}

/// One chunk as a canonical `blob` object.
pub fn blob_object(ns: NamespaceId, creator: PrincipalId, data: &[u8]) -> Result<ImmutableObject> {
    object(
        ns,
        creator,
        ObjectKind::Blob,
        serde_json::json!({"media_type": "application/octet-stream", "data": b64::encode(data)}),
    )
}

/// First pass: the manifest object and its chunk digests. `read_at(offset, len)` returns
/// exactly those bytes of the source.
pub fn plan(
    ns: NamespaceId,
    creator: PrincipalId,
    mut read_at: impl FnMut(u64, usize) -> std::io::Result<Vec<u8>>,
    total: u64,
    chunk_size: usize,
    media_type: Option<&str>,
) -> Result<(ImmutableObject, Vec<Digest>)> {
    if total == 0 {
        return Err(err::invalid("content must be at least one byte"));
    }
    let mut content = sha2::Sha256::new();
    let mut chunks = Vec::new();
    let mut off = 0u64;
    while off < total {
        let part = read_at(off, (chunk_size as u64).min(total - off) as usize)
            .map_err(|e| err::invalid(format!("reading the source: {e}")))?;
        content.update(&part);
        chunks.push(blob_object(ns, creator, &part)?.digest());
        off += chunk_size as u64;
    }
    let mut body = serde_json::json!({
        "total_length": total,
        "chunk_size": chunk_size,
        "chunks": chunks,
        "content_digest": Digest::sha256(content.finalize().into()),
    });
    if let Some(m) = media_type {
        body["media_type"] = m.into();
    }
    Ok((object(ns, creator, ObjectKind::BlobManifest, body)?, chunks))
}

/// Stages and finalizes content through a private staging session (resumable: only chunks
/// `GetUpload` reports missing are sent). Returns the manifest digest.
pub async fn upload<C: OpenAevcClient>(
    c: &C,
    mut read_at: impl FnMut(u64, usize) -> std::io::Result<Vec<u8>>,
    total: u64,
    chunk_size: usize,
    media_type: Option<&str>,
) -> Result<Digest> {
    let s = c.session();
    let ns = s
        .namespace()
        .ok_or_else(|| err::invalid("the session has no Namespace"))?;
    let creator = s.principal();
    let (manifest, _) = plan(ns, creator, &mut read_at, total, chunk_size, media_type)?;
    let digest = manifest.digest();
    let begun = c
        .command(Command::BeginUpload {
            manifest: ObjectUpload {
                digest,
                bytes: manifest.bytes().to_vec(),
            },
        })
        .await?;
    if begun.result.state.as_deref() == Some("FINALIZED") {
        return Ok(digest);
    }
    let mut after = None;
    loop {
        let page = c
            .query(Query::GetUpload {
                manifest: digest,
                after,
                limit: None,
            })
            .await?;
        let missing: Vec<u32> = serde_json::from_value(page["missing"].clone())
            .map_err(|e| err::internal(format!("GetUpload: {e}")))?;
        let count = total.div_ceil(chunk_size as u64);
        for i in missing {
            if u64::from(i) >= count {
                return Err(err::invalid(format!(
                    "the runtime reported an invalid chunk index {i}"
                )));
            }
            let off = u64::from(i) * chunk_size as u64;
            let part = read_at(off, (chunk_size as u64).min(total - off) as usize)
                .map_err(|e| err::invalid(format!("reading the source: {e}")))?;
            let chunk = blob_object(ns, creator, &part)?;
            c.command(Command::PutStagedChunk {
                manifest: digest,
                index: i,
                bytes: chunk.bytes().to_vec(),
            })
            .await?;
        }
        match page["next"].as_u64() {
            Some(n) => after = Some(n as u32),
            None => break,
        }
    }
    c.command(Command::FinalizeUpload { manifest: digest })
        .await?;
    Ok(digest)
}

/// Writes the content of `manifest` to `out`. Trusts nothing the server reports: the manifest is
/// fetched by its digest and every chunk, length and the content digest are checked against it.
pub async fn download<C: OpenAevcClient>(
    c: &C,
    manifest: Digest,
    out: &mut impl std::io::Write,
) -> Result<Digest> {
    let obj = c.get_object(manifest).await?; // verified against its digest
    if obj.kind() != ObjectKind::BlobManifest {
        return Err(err::invalid(format!("{manifest} is not a blob_manifest")));
    }
    let m: BlobManifest = obj.body()?;
    m.validate()?;
    let mut content = sha2::Sha256::new();
    for (i, d) in m.chunks.iter().enumerate() {
        let chunk = c.get_object(*d).await?;
        let blob: Blob = chunk.body()?;
        if chunk.kind() != ObjectKind::Blob || blob.data.len() as u64 != m.chunk_len(i) {
            return Err(err::integrity(format!(
                "chunk {i} is not the blob the manifest lists"
            )));
        }
        content.update(&blob.data);
        out.write_all(&blob.data)
            .map_err(|e| err::internal(format!("writing the content: {e}")))?;
    }
    let got = Digest::sha256(content.finalize().into());
    if got != m.content_digest {
        return Err(ProtocolError::new(
            ErrorCode::DigestMismatch,
            "downloaded content does not match the manifest's content_digest",
        ));
    }
    Ok(got)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_manifest_matches_the_cross_sdk_golden() {
        let g: serde_json::Value =
            serde_json::from_str(include_str!("../../../fixtures/canonical/chunked.json")).unwrap();
        let total = g["total_length"].as_u64().unwrap();
        let data: Vec<u8> = (0..total).map(|i| ((i * 7 + 3) % 256) as u8).collect();
        let (m, chunks) = plan(
            g["namespace"].as_str().unwrap().parse().unwrap(),
            g["creator"].as_str().unwrap().parse().unwrap(),
            |o, n| Ok(data[o as usize..o as usize + n].to_vec()),
            total,
            g["chunk_size"].as_u64().unwrap() as usize,
            g["media_type"].as_str(),
        )
        .unwrap();
        let want: Vec<Digest> = serde_json::from_value(g["chunks"].clone()).unwrap();
        assert_eq!(chunks, want);
        assert_eq!(m.digest().to_string(), g["manifest"]);
    }
}
