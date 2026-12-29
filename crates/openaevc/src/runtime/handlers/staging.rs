//! Private chunk staging for large content (D9; AEVC-XCH-0007; ADR 0025 amendment A).
//!
//! A session is keyed by `(Namespace, manifest digest)` and owned by the principal that began
//! it. Staged bytes are stored but **not indexed**, so no query can read them and no other
//! Namespace sees them, until `FinalizeUpload` admits the manifest (INV-053) and indexes the
//! staged chunks and the manifest in one commit. Sessions end by finalize, abort or expiry;
//! garbage collection then reclaims bytes nothing references (live session rows protect them:
//! their keys end in the protected digest).

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::core::ImmutableObject;
use crate::protocol::{
    err, BlobManifest, CommandResult, Digest, ErrorCode, ObjectKind, ObjectUpload, PrincipalId,
    ProtocolError, Timestamp,
};
use crate::runtime::tx::Tx;
use crate::runtime::{authz, Ctx, Result, Shared};

use super::exchange::admit_manifest;

/// Session row, key `{ns}/{manifest}`.
pub(crate) const STAGED_UPLOAD: &str = "staged_upload";
/// One staged chunk, key `{ns}/{manifest}/{index:05}/{chunk digest}`.
pub(crate) const STAGED_CHUNK: &str = "staged_chunk";
/// Bytes reserved by a principal's sessions, key `{ns}/{principal}`.
pub(crate) const STAGING_USAGE: &str = "staging_usage";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StagedUpload {
    pub owner: PrincipalId,
    pub chunk_count: u32,
    /// Bytes of the chunks that were not indexed at begin (counted against the quota).
    pub reserved: u64,
    pub received: u32,
    pub expires_at: Timestamp,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Usage {
    bytes: u64,
}

fn session_key(tx: &Tx<'_>, manifest: &Digest) -> String {
    format!("{}/{manifest}", tx.ns)
}

fn chunk_prefix(tx: &Tx<'_>, manifest: &Digest) -> String {
    format!("{}/{manifest}/", tx.ns)
}

fn chunk_key(tx: &Tx<'_>, manifest: &Digest, index: usize, digest: &Digest) -> String {
    format!("{}/{manifest}/{index:05}/{digest}", tx.ns)
}

fn usage_key(tx: &Tx<'_>, who: &PrincipalId) -> String {
    format!("{}/{who}", tx.ns)
}

/// Assembling content requires reading it (as for `PutImmutableObject` of a manifest).
fn authorize(tx: &Tx<'_>, ctx: &Ctx) -> Result<()> {
    authz(tx, ctx, "object.exchange", None)?;
    authz(tx, ctx, "object.read", None).map(drop)
}

fn manifest_body(obj: &ImmutableObject) -> Result<BlobManifest> {
    if obj.kind() != ObjectKind::BlobManifest {
        return Err(err::invalid(format!(
            "object {} is a {}, not a blob_manifest",
            obj.digest(),
            obj.kind().as_str()
        )));
    }
    obj.body()
}

/// The live session of `manifest`, owned by the caller.
/// Versions are recorded by the later `put`/`delete` of the same row.
fn owned_session(tx: &Tx<'_>, ctx: &Ctx, manifest: &Digest) -> Result<StagedUpload> {
    let key = session_key(tx, manifest);
    let s: StagedUpload = tx.peek(STAGED_UPLOAD, &key)?.ok_or_else(|| {
        err::not_found(format!("no staging session for {manifest}")).with_object(manifest)
    })?;
    if s.owner != ctx.principal {
        return Err(err::forbidden(format!(
            "the staging session for {manifest} belongs to another principal"
        ))
        .with_object(manifest));
    }
    if s.expires_at <= tx.now {
        return Err(err::conflict(format!(
            "the staging session for {manifest} expired; begin again"
        ))
        .with_object(manifest));
    }
    Ok(s)
}

fn stored_manifest(tx: &Tx<'_>, manifest: &Digest) -> Result<(ImmutableObject, BlobManifest)> {
    let obj = tx
        .rt
        .store
        .get_object(manifest)?
        .ok_or_else(|| err::integrity(format!("staged manifest {manifest} is missing")))?;
    let m = manifest_body(&obj)?;
    Ok((obj, m))
}

fn adjust_usage(tx: &mut Tx<'_>, who: &PrincipalId, add: u64, sub: u64) -> Result<u64> {
    let key = usage_key(tx, who);
    let mut u: Usage = tx.get(STAGING_USAGE, &key)?.unwrap_or_default();
    u.bytes = u.bytes.saturating_add(add).saturating_sub(sub);
    if u.bytes == 0 {
        if tx.get::<Usage>(STAGING_USAGE, &key)?.is_some() {
            tx.delete(STAGING_USAGE, &key)?;
        }
    } else {
        tx.put(STAGING_USAGE, &key, &u)?;
    }
    Ok(u.bytes)
}

/// Removes a session's rows and releases its reservation (finalize, abort, expiry).
fn end_session(
    tx: &mut Tx<'_>,
    manifest: &Digest,
    s: &StagedUpload,
) -> Result<Vec<(String, String)>> {
    let rows: Vec<(String, String)> = tx
        .peek_list::<Value>(STAGED_CHUNK, &chunk_prefix(tx, manifest))?
        .into_iter()
        .map(|(k, v)| (k, v.as_str().unwrap_or_default().to_owned()))
        .collect();
    for (k, _) in &rows {
        tx.delete(STAGED_CHUNK, k)?;
    }
    let key = session_key(tx, manifest);
    tx.delete(STAGED_UPLOAD, &key)?;
    adjust_usage(tx, &s.owner, 0, s.reserved)?;
    Ok(rows)
}

pub(crate) fn begin(tx: &mut Tx<'_>, ctx: &Ctx, manifest: ObjectUpload) -> Result<CommandResult> {
    authorize(tx, ctx)?;
    let obj = ImmutableObject::from_bytes(&manifest.bytes, Some(manifest.digest))?;
    let m = manifest_body(&obj)?;
    let max = tx.rt.config.max_blob_total_length;
    if m.total_length > max {
        return Err(err::invalid(format!(
            "blob_manifest total_length {} exceeds this runtime's maximum {max}",
            m.total_length
        )));
    }
    let digest = obj.digest();
    let state = |tx: &mut Tx<'_>, s: &str, resumed: bool| {
        if resumed {
            // Every command leaves an audit event, idempotent no-ops included.
            tx.emit(
                "upload.begun",
                json!({"manifest": digest, "state": s, "resumed": true}),
                vec![digest.to_string()],
            );
        }
        CommandResult {
            digest: Some(digest),
            state: Some(s.into()),
            ..Default::default()
        }
    };
    if tx.rt.store.is_indexed(&tx.ns, &digest)? {
        return Ok(state(tx, "FINALIZED", true));
    }
    let key = session_key(tx, &digest);
    if let Some(s) = tx.get::<StagedUpload>(STAGED_UPLOAD, &key)? {
        if s.owner != ctx.principal {
            return Err(
                err::conflict(format!("another principal is already staging {digest}"))
                    .with_object(digest),
            );
        }
        if s.expires_at > tx.now {
            return Ok(state(tx, "STAGING", true));
        }
        // An expired session the sweep has not removed yet: start over.
        end_session(tx, &digest, &s)?;
    }
    let mut seen = HashSet::new();
    let mut reserved = 0u64;
    for (i, d) in m.chunks.iter().enumerate() {
        if seen.insert(*d) && !tx.rt.store.is_indexed(&tx.ns, d)? {
            reserved += m.chunk_len(i);
        }
    }
    let quota = tx.rt.config.max_staged_bytes_per_principal;
    let used = adjust_usage(tx, &ctx.principal, reserved, 0)?;
    if used > quota {
        return Err(ProtocolError::new(
            ErrorCode::ResourceLimit,
            format!(
                "staging {digest} needs {reserved} bytes; this principal's staging quota is {quota} bytes ({} in use)",
                used - reserved
            ),
        ));
    }
    tx.add_unindexed_object(obj);
    let s = StagedUpload {
        owner: ctx.principal,
        chunk_count: m.chunks.len() as u32,
        reserved,
        received: 0,
        expires_at: tx.now.plus_millis(tx.rt.config.staging_window_ms),
    };
    tx.put(STAGED_UPLOAD, &key, &s)?;
    tx.emit(
        "upload.begun",
        json!({"manifest": digest, "chunks": s.chunk_count, "reserved": reserved, "expires_at": s.expires_at}),
        vec![digest.to_string()],
    );
    Ok(state(tx, "STAGING", false))
}

pub(crate) fn put_chunk(
    tx: &mut Tx<'_>,
    ctx: &Ctx,
    manifest: Digest,
    index: u32,
    bytes: Vec<u8>,
) -> Result<CommandResult> {
    authorize(tx, ctx)?;
    let mut s = owned_session(tx, ctx, &manifest)?;
    let (_, m) = stored_manifest(tx, &manifest)?;
    let i = index as usize;
    let want = *m.chunks.get(i).ok_or_else(|| {
        err::invalid(format!(
            "chunk index {index} is outside 0..{}",
            m.chunks.len()
        ))
    })?;
    let obj = ImmutableObject::from_bytes(&bytes, Some(want))?;
    if obj.kind() != ObjectKind::Blob {
        return Err(err::invalid(format!("chunk {index} must be a blob")).with_object(want));
    }
    // The body was validated as a Blob; its length without decoding the data again.
    let len = obj.envelope().body["data"]
        .as_str()
        .map_or(0, crate::protocol::b64::decoded_len) as u64;
    if len != m.chunk_len(i) {
        return Err(err::invalid(format!(
            "chunk {index} is {len} bytes; the manifest requires {}",
            m.chunk_len(i)
        ))
        .with_object(want));
    }
    let key = chunk_key(tx, &manifest, i, &want);
    let result = CommandResult {
        digest: Some(want),
        ..Default::default()
    };
    if tx.get::<Value>(STAGED_CHUNK, &key)?.is_some() || tx.rt.store.is_indexed(&tx.ns, &want)? {
        tx.emit(
            "upload.chunk_staged",
            json!({"manifest": manifest, "index": index, "chunk": want, "already_present": true}),
            vec![manifest.to_string()],
        );
        return Ok(result);
    }
    if !tx.rt.store.has_object(&want)? {
        tx.add_unindexed_object(obj);
    }
    tx.put(STAGED_CHUNK, &key, &want.to_string())?;
    s.received += 1;
    s.expires_at = tx.now.plus_millis(tx.rt.config.staging_window_ms);
    let skey = session_key(tx, &manifest);
    tx.put(STAGED_UPLOAD, &skey, &s)?;
    tx.emit(
        "upload.chunk_staged",
        json!({"manifest": manifest, "index": index, "chunk": want}),
        vec![manifest.to_string()],
    );
    Ok(result)
}

pub(crate) fn finalize(tx: &mut Tx<'_>, ctx: &Ctx, manifest: Digest) -> Result<CommandResult> {
    authorize(tx, ctx)?;
    let done = CommandResult {
        digest: Some(manifest),
        state: Some("FINALIZED".into()),
        ..Default::default()
    };
    if tx.rt.store.is_indexed(&tx.ns, &manifest)? {
        tx.emit(
            "upload.finalized",
            json!({"manifest": manifest, "already_finalized": true}),
            vec![manifest.to_string()],
        );
        return Ok(done);
    }
    let s = owned_session(tx, ctx, &manifest)?;
    let (obj, _) = stored_manifest(tx, &manifest)?;
    let staged = end_session(tx, &manifest, &s)?;
    // Staged chunks join the Namespace index in this commit, so admission sees them.
    let staged: BTreeMap<String, ()> = staged.into_iter().map(|(_, d)| (d, ())).collect();
    for d in staged.keys() {
        let d: Digest = d
            .parse()
            .map_err(|_| err::integrity("malformed staged chunk row"))?;
        tx.index_existing(d, ObjectKind::Blob);
    }
    admit_manifest(tx, ctx, &obj)?;
    tx.index_existing(manifest, ObjectKind::BlobManifest);
    tx.emit(
        "upload.finalized",
        json!({"manifest": manifest, "chunks_indexed": staged.len()}),
        vec![manifest.to_string()],
    );
    tx.emit(
        "object.imported",
        json!({"digest": manifest, "kind": ObjectKind::BlobManifest, "already_present": false}),
        vec![manifest.to_string()],
    );
    Ok(done)
}

pub(crate) fn abort(tx: &mut Tx<'_>, ctx: &Ctx, manifest: Digest) -> Result<CommandResult> {
    authorize(tx, ctx)?;
    let key = session_key(tx, &manifest);
    let s: StagedUpload = tx.get(STAGED_UPLOAD, &key)?.ok_or_else(|| {
        err::not_found(format!("no staging session for {manifest}")).with_object(manifest)
    })?;
    if s.owner != ctx.principal {
        return Err(err::forbidden(format!(
            "the staging session for {manifest} belongs to another principal"
        ))
        .with_object(manifest));
    }
    end_session(tx, &manifest, &s)?;
    tx.emit(
        "upload.aborted",
        json!({"manifest": manifest}),
        vec![manifest.to_string()],
    );
    Ok(CommandResult {
        digest: Some(manifest),
        state: Some("ABORTED".into()),
        ..Default::default()
    })
}

/// `GetUpload`: the caller's session and one page of missing chunk indices.
pub(crate) fn status(
    tx: &Tx<'_>,
    ctx: &Ctx,
    manifest: Digest,
    after: Option<u32>,
    limit: Option<u32>,
) -> Result<Value> {
    authorize(tx, ctx)?;
    let s = owned_session(tx, ctx, &manifest)?;
    let (_, m) = stored_manifest(tx, &manifest)?;
    let staged: HashSet<usize> = tx
        .peek_list::<Value>(STAGED_CHUNK, &chunk_prefix(tx, &manifest))?
        .into_iter()
        .filter_map(|(k, _)| k.rsplit('/').nth(1).and_then(|i| i.parse().ok()))
        .collect();
    let limit = limit
        .unwrap_or(tx.rt.config.max_page)
        .clamp(1, tx.rt.config.max_page) as usize;
    let mut missing = Vec::new();
    let mut next = None;
    let start = after.map_or(0, |a| a as usize + 1);
    for i in start..m.chunks.len() {
        if staged.contains(&i) || tx.rt.store.is_indexed(&tx.ns, &m.chunks[i])? {
            continue;
        }
        if missing.len() == limit {
            next = missing.last().copied();
            break;
        }
        missing.push(i);
    }
    Ok(json!({
        "manifest": manifest,
        "owner": s.owner,
        "chunk_count": s.chunk_count,
        "received": s.received,
        "reserved": s.reserved,
        "expires_at": s.expires_at,
        "missing": missing,
        "next": next,
    }))
}

/// Maintenance: ends every expired session of `ns` (the caller holds its writer lock).
pub(crate) fn sweep(rt: &Shared, ns: crate::protocol::NamespaceId) -> Result<()> {
    let mut tx = Tx::new(rt, ns, rt.runtime_principal)?;
    let expired: Vec<(String, StagedUpload)> = tx
        .peek_list::<StagedUpload>(STAGED_UPLOAD, &format!("{ns}/"))?
        .into_iter()
        .filter(|(_, s)| s.expires_at <= tx.now)
        .collect();
    if expired.is_empty() {
        return Ok(());
    }
    for (key, s) in expired {
        let manifest: Digest = key
            .rsplit('/')
            .next()
            .and_then(|d| d.parse().ok())
            .ok_or_else(|| err::integrity("malformed staging session key"))?;
        end_session(&mut tx, &manifest, &s)?;
        tx.emit(
            "upload.expired",
            json!({"manifest": manifest}),
            vec![manifest.to_string()],
        );
    }
    let events = tx.finish_events()?;
    let batch = tx.into_batch(events)?;
    rt.store.commit(batch)?;
    rt.notify.send_modify(|v| *v += 1);
    Ok(())
}
