//! Read-only queries. Every query is authorized (`namespace.read`, or `object.read` for object
//! access) through the same admission path as commands.

use crate::core::ImmutableObject;
use crate::protocol::{b64, err, JournalCheckpoint, Namespace, Principal, Query};
use serde_json::{json, Value};

use crate::protocol::{AnyId, ChangePack, NodeRef, PackId, PackState};

use crate::runtime::handlers;
use crate::runtime::records::{self, CheckpointRecord, GrantRecord};
use crate::runtime::tx::Tx;
use crate::runtime::view::NsView;
use crate::runtime::{authz, Ctx, Result};

fn to_json<T: serde::Serialize>(v: &T) -> Result<Value> {
    serde_json::to_value(v).map_err(|e| err::internal(format!("encode: {e}")))
}

/// JSON form of an immutable object as returned by queries.
pub(crate) fn object_json(o: &ImmutableObject) -> Result<Value> {
    Ok(
        json!({"digest": o.digest(), "envelope": to_json(o.envelope())?, "canonical": b64::encode(o.bytes())}),
    )
}

pub(crate) fn dispatch(tx: &Tx<'_>, ctx: &Ctx, q: Query) -> Result<Value> {
    use Query::*;
    let read = |tx: &Tx<'_>| authz(tx, ctx, "namespace.read", None).map(drop);
    let object_read = |tx: &Tx<'_>| authz(tx, ctx, "object.read", None).map(drop);
    match q {
        GetRuntimeInfo {} => {
            read(tx)?;
            Ok(json!({
                "runtime_instance": tx.rt.instance,
                "protocol": crate::protocol::SUPPORTED_PROTOCOL,
                "contract": crate::protocol::SUPPORTED_CONTRACT,
                "implementation": {"name": "openaevc-runtime", "version": env!("CARGO_PKG_VERSION")},
                "runtime_key": tx.rt.signer.public_key(),
                "replay_window_ms": tx.rt.config.replay_window_ms,
            }))
        }
        GetNamespace {} => {
            read(tx)?;
            let n: Namespace = tx
                .peek(records::NAMESPACE, &tx.ns.to_string())?
                .ok_or_else(|| err::not_found("namespace"))?;
            to_json(&n)
        }
        GetPrincipal { principal } => {
            read(tx)?;
            let p: Principal = tx
                .peek(records::PRINCIPAL, &records::key(&tx.ns, principal))?
                .ok_or_else(|| err::not_found(format!("principal {principal} not found")))?;
            to_json(&p)
        }
        GetGrant { grant } => {
            read(tx)?;
            let g: GrantRecord = tx
                .peek(records::GRANT, &records::key(&tx.ns, grant))?
                .ok_or_else(|| err::not_found(format!("grant {grant} not found")))?;
            Ok(json!({"digest": g.digest, "grant": g.grant, "revoked": g.revoked}))
        }
        Authorize {
            principal,
            action,
            resource,
        } => {
            read(tx)?;
            let view = NsView {
                tx,
                roots: ctx.roots.clone(),
            };
            let req = crate::authority::Request {
                principal,
                action: &action,
                resource: resource.as_ref(),
                pack: None,
            };
            Ok(match crate::authority::authorize(&view, tx.now, &req) {
                Ok(a) => json!({"allowed": true, "root": a.root, "grants": a.grants}),
                Err(e) => json!({"allowed": false, "error": to_json(&e)?}),
            })
        }
        ListEvents {
            after,
            limit,
            kinds,
        } => {
            read(tx)?;
            let limit = limit
                .unwrap_or(tx.rt.config.max_page)
                .min(tx.rt.config.max_page) as usize;
            let mut out = Vec::new();
            let mut cursor = after;
            while out.len() < limit {
                let batch = tx.rt.store.read_events(&tx.ns, cursor, limit)?;
                let Some(last) = batch.last() else { break };
                cursor = last.sequence;
                out.extend(
                    batch
                        .into_iter()
                        .filter(|e| kinds.is_empty() || kinds.contains(&e.kind)),
                );
            }
            out.truncate(limit);
            to_json(&out)
        }
        ListEvidenceReferences {
            evidence,
            after,
            limit,
        } => {
            read(tx)?;
            crate::runtime::inspect::evidence_references(tx, evidence, after, limit)
        }
        ListEventPage {
            after,
            limit,
            kinds,
        } => {
            read(tx)?;
            crate::runtime::inspect::event_page(tx, after, limit, &kinds)
        }
        GetObject { digest } => {
            object_read(tx)?;
            crate::runtime::check_protected(tx, ctx, &digest)?;
            let o = tx.load_object(&digest)?.ok_or_else(|| {
                err::not_found(format!("object {digest} not found")).with_object(digest)
            })?;
            object_json(&o)
        }
        HasObject { digests } => {
            object_read(tx)?;
            let mut m = serde_json::Map::new();
            for d in digests {
                m.insert(
                    d.to_string(),
                    Value::Bool(tx.rt.store.is_indexed(&tx.ns, &d)?),
                );
            }
            Ok(Value::Object(m))
        }
        GetJournalCheckpoint {} => {
            read(tx)?;
            let rec: CheckpointRecord = tx
                .peek(records::CHECKPOINT, &tx.ns.to_string())?
                .ok_or_else(|| err::not_found("no journal checkpoint has been written yet"))?;
            let o = tx
                .load_object(&rec.digest)?
                .ok_or_else(|| err::integrity("checkpoint object missing"))?;
            let _: JournalCheckpoint = o.body()?;
            object_json(&o)
        }
        GetChangePack { pack, generation } | GetRevisionPack { pack, generation } => {
            read(tx)?;
            let p: Option<ChangePack> = match generation {
                Some(g) => tx.peek(
                    records::PACK_GENERATION,
                    &records::generation_key(&tx.ns, pack, g),
                )?,
                None => tx.peek(records::PACK, &records::key(&tx.ns, pack))?,
            };
            to_json(&p.ok_or_else(|| {
                err::not_found(format!("pack {pack} not found")).with_object(pack)
            })?)
        }
        ListGenerations { pack, after, limit } => {
            read(tx)?;
            let history: Vec<(String, ChangePack)> = tx.peek_list(
                records::PACK_GENERATION,
                &format!("{}{pack}/", records::prefix(&tx.ns)),
            )?;
            if history.is_empty() {
                return Err(err::not_found(format!("pack {pack} not found")).with_object(pack));
            }
            let limit = limit
                .unwrap_or(tx.rt.config.max_page)
                .min(tx.rt.config.max_page) as usize;
            let mut out = Vec::new();
            let mut prev: Option<&ChangePack> = None;
            for (_, g) in &history {
                // The transition that created g, from the final state of g - 1: only reopen
                // leaves SEALED/QUALIFIED; structural changes require OPEN.
                let cause = match prev {
                    None => "CREATED",
                    Some(p) if matches!(p.state, PackState::Sealed | PackState::Qualified) => {
                        "REOPENED"
                    }
                    Some(_) => "STRUCTURAL_CHANGE",
                };
                let invalidated = prev
                    .filter(|_| cause == "REOPENED")
                    .and_then(|p| p.sealed.as_ref().map(|s| s.candidate));
                if after.is_none_or(|a| g.generation > a) && out.len() < limit {
                    out.push(json!({
                        "generation": g.generation,
                        "cause": cause,
                        "state": g.state,
                        "effects": g.candidate_effects.len(),
                        "candidate": g.sealed.as_ref().map(|s| s.candidate),
                        "invalidated_candidate": invalidated,
                        "updated_at": g.updated_at,
                    }));
                }
                prev = Some(g);
            }
            let next = out
                .last()
                .and_then(|l| l["generation"].as_u64())
                .filter(|&l| history.last().is_some_and(|(_, g)| g.generation > l));
            Ok(json!({"generations": out, "next": next, "source_seq": tx.head_seq()}))
        }
        GetActiveChangeGraph { pack } => {
            read(tx)?;
            graph_json(tx, pack)
        }
        GetNode { node } => {
            read(tx)?;
            node_json(tx, &node)
        }
        GetDependencyClosure {
            node,
            reverse,
            max_depth,
            limit,
        } => {
            read(tx)?;
            let waits = handlers::wait_edges(&handlers::edges(tx)?);
            if max_depth.is_some() || limit.is_some() {
                let (nodes, truncated) = bounded(tx, &waits, &node, reverse, max_depth, limit);
                return Ok(json!({"nodes": nodes, "truncated": truncated}));
            }
            to_json(&crate::core::graph::closure(&waits, &node, reverse))
        }
        GetAffectedNodes {
            node,
            max_depth,
            limit,
        } => {
            read(tx)?;
            let waits = handlers::wait_edges(&handlers::edges(tx)?);
            if max_depth.is_some() || limit.is_some() {
                // Bounded form: the node's own dependents, breadth-first within the caps.
                let (nodes, truncated) = bounded(tx, &waits, &node, true, max_depth, limit);
                return Ok(json!({"nodes": nodes, "truncated": truncated}));
            }
            let mut out = crate::core::graph::closure(&waits, &node, true);
            // Downstream of a pack also includes everything waiting on its work units.
            if let Some(pack) = pack_of_node(&node) {
                if let Some(p) =
                    tx.peek::<ChangePack>(records::PACK, &records::key(&tx.ns, pack))?
                {
                    for w in &p.work_units {
                        out.extend(crate::core::graph::closure(
                            &waits,
                            &NodeRef::from(w.id),
                            true,
                        ));
                    }
                }
            }
            out.sort();
            out.dedup();
            to_json(&out)
        }
        GetReadyWork { pack } => {
            read(tx)?;
            to_json(&handlers::work_status(tx, pack, true)?)
        }
        GetBlockedWork { pack } => {
            read(tx)?;
            to_json(&handlers::work_status(tx, pack, false)?)
        }
        ListExtensions {} => {
            read(tx)?;
            let recs = tx.peek_list::<records::ExtensionRecord>(
                records::EXTENSION,
                &records::prefix(&tx.ns),
            )?;
            Ok(Value::Array(
                recs.into_iter()
                    .map(|(_, r)| json!({"id": r.manifest.id, "version": r.manifest.version, "manifest": r.manifest_digest, "active": r.active, "replaced_by": r.retired_reserved, "granted_host_capabilities": r.approved, "unsupported_host_capabilities": handlers::extensions::unsupported_capabilities(&r.manifest)}))
                    .collect(),
            ))
        }
        GetExecution { execution } => {
            read(tx)?;
            let e: Option<crate::protocol::Execution> =
                tx.peek(records::EXECUTION, &records::key(&tx.ns, execution))?;
            to_json(&e.ok_or_else(|| {
                err::not_found(format!("execution {execution} not found")).with_object(execution)
            })?)
        }
        ListExecutions {
            pack,
            state,
            work_unit,
            after,
            limit,
        } => {
            read(tx)?;
            let keep = |e: &crate::protocol::Execution| {
                pack.is_none_or(|p| p == e.pack)
                    && state.is_none_or(|s| s == e.state)
                    && work_unit.is_none_or(|w| w == e.work_unit)
            };
            if after.is_none() && limit.is_none() {
                // v0.1 form: the whole (filtered) list as an array.
                let all = tx.peek_list::<crate::protocol::Execution>(
                    records::EXECUTION,
                    &records::prefix(&tx.ns),
                )?;
                let out: Vec<_> = all.into_iter().map(|(_, e)| e).filter(keep).collect();
                return to_json(&out);
            }
            // AEVC-EXE-0011: a page scans at most `limit` executions in ID order; `next` is
            // the last scanned ID while the scan filled the page.
            let limit = limit
                .unwrap_or(tx.rt.config.max_page)
                .clamp(1, tx.rt.config.max_page) as usize;
            let after_key = after.map(|a| records::key(&tx.ns, a));
            let page = tx.rt.store.list_aggregates_page(
                records::EXECUTION,
                &records::prefix(&tx.ns),
                after_key.as_deref(),
                limit,
            )?;
            let next = (page.len() == limit)
                .then(|| page.last().map(|(k, _)| k.clone()))
                .flatten()
                .and_then(|k| k.rsplit('/').next().map(str::to_owned));
            let mut out = Vec::new();
            for (_, r) in page {
                let e: crate::protocol::Execution = r.decode()?;
                if keep(&e) {
                    out.push(e);
                }
            }
            Ok(json!({"executions": out, "next": next, "source_seq": tx.head_seq()}))
        }
        GetEvidence { digest } => {
            typed_object(tx, ctx, digest, crate::protocol::ObjectKind::Evidence)
        }
        GetVerification { digest } => typed_object(
            tx,
            ctx,
            digest,
            crate::protocol::ObjectKind::VerificationResult,
        ),
        GetEvaluation { digest } => typed_object(
            tx,
            ctx,
            digest,
            crate::protocol::ObjectKind::EvaluationResult,
        ),
        GetPolicyDecision { digest } => {
            typed_object(tx, ctx, digest, crate::protocol::ObjectKind::PolicyDecision)
        }
        GetPromotedPack { pack, digest } => {
            let d = match (pack, digest) {
                (_, Some(d)) => d,
                (Some(pack), None) => {
                    read(tx)?;
                    let p: ChangePack = tx
                        .peek(records::PACK, &records::key(&tx.ns, pack))?
                        .ok_or_else(|| err::not_found(format!("pack {pack} not found")))?;
                    p.promotion
                        .ok_or_else(|| err::not_found(format!("pack {pack} is not promoted")))?
                        .promoted_pack
                }
                (None, None) => {
                    return Err(err::invalid("GetPromotedPack needs a pack or a digest"))
                }
            };
            typed_object(tx, ctx, d, crate::protocol::ObjectKind::PromotedPack)
        }
        GetBaseline { baseline } => {
            read(tx)?;
            let d = handlers::baseline::digest_of_id(tx, baseline)?;
            typed_object(tx, ctx, d, crate::protocol::ObjectKind::Baseline)
        }
        ValidateBaseline { digest } => {
            authz(tx, ctx, "object.read", None)?;
            handlers::baseline::validate(tx, digest)
        }
        GetObjectClosure {
            digest,
            after,
            limit,
        } => {
            object_read(tx)?;
            closure_page(tx, digest, after, limit)
        }
        GetPackClosure {
            digest,
            after,
            limit,
        } => {
            object_read(tx)?;
            let _: (_, crate::protocol::PromotedPack) =
                tx.require_object(&digest, crate::protocol::ObjectKind::PromotedPack)?;
            closure_page(tx, digest, after, limit)
        }
        ListPackResults {
            pack,
            result,
            generation,
            after,
            limit,
        } => {
            read(tx)?;
            crate::runtime::inspect::list_results(tx, pack, result, generation, after, limit)
        }
        GetPackStatus { pack } => {
            read(tx)?;
            crate::runtime::inspect::status(tx, pack)
        }
        ListBaselines { after, limit } => {
            read(tx)?;
            crate::runtime::inspect::list_baselines(tx, after, limit)
        }
        CompareBaselines { a, b } => {
            read(tx)?;
            crate::runtime::inspect::compare_baselines(tx, a, b)
        }
        GetProjectionHealth {} => {
            read(tx)?;
            crate::runtime::inspect::projection_health(tx)
        }
        GetOperationStatus {
            request,
            caller,
            execution,
            invocation,
        } => {
            read(tx)?;
            if caller.is_some() && request.is_none() {
                return Err(crate::protocol::err::invalid(
                    "caller is only meaningful with request",
                ));
            }
            let caller = caller.unwrap_or(ctx.caller);
            if request.is_some() && caller != ctx.caller {
                object_read(tx)?;
            }
            crate::runtime::inspect::operation_status(
                tx,
                request.map(|r| (caller, r)),
                execution,
                invocation,
            )
        }
        ListChangePacks {
            state,
            after,
            limit,
            authoritative,
        } => {
            read(tx)?;
            crate::runtime::derived::list(tx, state, after, limit, authoritative.unwrap_or(false))
        }
        GetUpload {
            manifest,
            after,
            limit,
        } => handlers::staging::status(tx, ctx, manifest, after, limit),
        ListManifestChunks {
            manifest,
            after,
            limit,
        } => {
            object_read(tx)?;
            crate::runtime::check_protected(tx, ctx, &manifest)?;
            let (_, m): (_, crate::protocol::BlobManifest) =
                tx.require_object(&manifest, crate::protocol::ObjectKind::BlobManifest)?;
            let limit = limit
                .unwrap_or(tx.rt.config.max_page)
                .clamp(1, tx.rt.config.max_page) as usize;
            let start = after.map_or(0, |a| a as usize + 1).min(m.chunks.len());
            let end = (start + limit).min(m.chunks.len());
            let chunks: Vec<Value> = (start..end)
                .map(|i| json!({"index": i, "digest": m.chunks[i], "length": m.chunk_len(i)}))
                .collect();
            let next = (end < m.chunks.len()).then(|| end as u32 - 1);
            Ok(json!({
                "manifest": manifest,
                "total_length": m.total_length,
                "chunk_size": m.chunk_size,
                "content_digest": m.content_digest,
                "chunks": chunks,
                "next": next,
            }))
        }
        GetBaselineClosure {
            baseline,
            after,
            limit,
        } => {
            object_read(tx)?;
            let d = handlers::baseline::digest_of_id(tx, baseline)?;
            closure_page(tx, d, after, limit)
        }
        ComputeMissingObjects { digests } => {
            object_read(tx)?;
            let mut missing = Vec::new();
            for d in digests {
                if !tx.rt.store.is_indexed(&tx.ns, &d)? && !missing.contains(&d) {
                    missing.push(d);
                }
            }
            missing.sort();
            to_json(&missing)
        }
        GetTranscript { digest } => {
            object_read(tx)?;
            let (_, t): (_, crate::protocol::HostCallTranscript) =
                tx.require_object(&digest, crate::protocol::ObjectKind::HostCallTranscript)?;
            // Filtered view: entries revealing a resource the caller may not read are redacted.
            // This projection does not hash to `digest`; only the full object does.
            let entries: Vec<Value> = t
                .entries
                .iter()
                .map(|e| {
                    let visible = e.confidentiality != "RESOURCE"
                        || serde_json::from_value::<crate::protocol::ResourceRef>(
                            e.request["resource_ref"].clone(),
                        )
                        .ok()
                        .is_some_and(|r| authz(tx, ctx, "resource.read", Some(&r)).is_ok());
                    if visible {
                        serde_json::to_value(e).unwrap_or(Value::Null)
                    } else {
                        json!({"seq": e.seq, "call": e.call, "redacted": true})
                    }
                })
                .collect();
            Ok(json!({
                "transcript": digest,
                "effect_proposal_digest": t.effect_proposal_digest,
                "execution": t.execution,
                "invocation_id": t.invocation_id,
                "extension_manifest_digest": t.extension_manifest_digest,
                "artifact_digest": t.artifact_digest,
                "contract_version": t.contract_version,
                "entry_count": t.entry_count,
                "entries": entries,
            }))
        }
        GetReceipt { digest } => {
            read(tx)?;
            let (o, r): (_, crate::protocol::Receipt) =
                tx.require_object(&digest, crate::protocol::ObjectKind::Receipt)?;
            if r.caller != ctx.caller {
                object_read(tx)?;
            }
            object_json(&o)
        }
        ListReceipts {
            caller,
            after,
            limit,
        } => {
            read(tx)?;
            if caller != Some(ctx.caller) {
                object_read(tx)?;
            }
            let limit = limit
                .unwrap_or(tx.rt.config.max_page)
                .min(tx.rt.config.max_page) as usize;
            let page = tx.rt.store.list_index(
                &tx.ns,
                Some(crate::protocol::ObjectKind::Receipt),
                after,
                limit,
            )?;
            let next = (page.len() == limit)
                .then(|| page.last().map(|(d, _)| *d))
                .flatten();
            let mut receipts = Vec::new();
            for (d, _) in &page {
                let (_, r): (_, crate::protocol::Receipt) =
                    tx.require_object(d, crate::protocol::ObjectKind::Receipt)?;
                if caller.is_none_or(|c| c == r.caller) {
                    receipts.push(json!({"digest": d, "receipt": r}));
                }
            }
            Ok(json!({"receipts": receipts, "next": next, "source_seq": tx.head_seq()}))
        }
        ListObjectDigests { kind, after, limit } => {
            object_read(tx)?;
            let limit = limit
                .unwrap_or(tx.rt.config.max_page)
                .min(tx.rt.config.max_page) as usize;
            let page = tx.rt.store.list_index(&tx.ns, kind, after, limit)?;
            let next = (page.len() == limit)
                .then(|| page.last().map(|(d, _)| *d))
                .flatten();
            let objects: Vec<Value> = page
                .iter()
                .map(|(d, k)| json!({"digest": d, "kind": k}))
                .collect();
            Ok(json!({"objects": objects, "next": next, "source_seq": tx.head_seq()}))
        }
    }
}

/// AEVC-QRY-0006: capped traversal (depth defaults to unbounded, nodes to `max_page`).
fn bounded(
    tx: &Tx<'_>,
    waits: &[(NodeRef, NodeRef)],
    node: &NodeRef,
    reverse: bool,
    max_depth: Option<u32>,
    limit: Option<u32>,
) -> (Vec<NodeRef>, bool) {
    let max_nodes = limit
        .unwrap_or(tx.rt.config.max_page)
        .clamp(1, tx.rt.config.max_page) as usize;
    let depth = max_depth.map_or(usize::MAX, |d| d.max(1) as usize);
    crate::core::graph::closure_bounded(waits, node, reverse, depth, max_nodes)
}

pub(crate) fn pack_of_node(n: &NodeRef) -> Option<PackId> {
    match n {
        NodeRef::Id(AnyId::ChangePackId(id)) => Some(PackId::Change(*id)),
        NodeRef::Id(AnyId::RevisionPackId(id)) => Some(PackId::Revision(*id)),
        _ => None,
    }
}

fn pack_node(p: &ChangePack) -> Value {
    json!({"node": p.id, "type": "pack", "state": p.state, "generation": p.generation})
}

fn graph_json(tx: &Tx<'_>, only: Option<PackId>) -> Result<Value> {
    let packs = handlers::all_packs(tx)?;
    let mut nodes = Vec::new();
    let mut members: Vec<String> = Vec::new();
    for p in packs.values().filter(|p| only.is_none_or(|o| o == p.id)) {
        nodes.push(pack_node(p));
        members.push(p.id.to_string());
        for w in &p.work_units {
            nodes.push(json!({"node": w.id, "type": "work_unit", "pack": p.id, "state": w.state, "kind": w.kind}));
            members.push(w.id.to_string());
        }
    }
    let edges: Vec<_> = handlers::edges(tx)?
        .into_iter()
        .filter(|e| {
            only.is_none()
                || members.contains(&e.from.to_string())
                || members.contains(&e.to.to_string())
        })
        .collect();
    Ok(json!({"nodes": nodes, "edges": to_json(&edges)?}))
}

fn node_json(tx: &Tx<'_>, n: &NodeRef) -> Result<Value> {
    let missing = || err::not_found(format!("node {n} not found")).with_object(n);
    if let Some(pack) = pack_of_node(n) {
        let p: ChangePack = tx
            .peek(records::PACK, &records::key(&tx.ns, pack))?
            .ok_or_else(missing)?;
        return Ok(pack_node(&p));
    }
    if let NodeRef::Id(AnyId::WorkUnitId(w)) = n {
        let pack = handlers::owner(tx, n)?.ok_or_else(missing)?;
        let p: ChangePack = tx
            .peek(records::PACK, &records::key(&tx.ns, pack))?
            .ok_or_else(missing)?;
        let unit = p
            .work_units
            .iter()
            .find(|u| &u.id == w)
            .ok_or_else(missing)?;
        return Ok(
            json!({"node": w, "type": "work_unit", "pack": pack, "state": unit.state, "kind": unit.kind, "spec": unit.spec}),
        );
    }
    if let NodeRef::Digest(d) = n {
        let o = tx.load_object(d)?.ok_or_else(missing)?;
        return Ok(json!({"node": d, "type": o.kind()}));
    }
    Err(missing())
}

fn typed_object(
    tx: &Tx<'_>,
    ctx: &Ctx,
    digest: crate::protocol::Digest,
    kind: crate::protocol::ObjectKind,
) -> Result<Value> {
    authz(tx, ctx, "namespace.read", None)?;
    let o = tx
        .load_object(&digest)?
        .ok_or_else(|| err::not_found(format!("object {digest} not found")).with_object(digest))?;
    if o.kind() != kind {
        return Err(
            err::not_found(format!("{digest} is not a {}", kind.as_str())).with_object(digest),
        );
    }
    object_json(&o)
}

/// Transitive closure of references from `root`; digests not visible here are listed as missing.
/// AEVC-XCH-0008: without `after`/`limit` the v0.1 unpaged closure; otherwise one page of the
/// closure's digests in ascending order, each listed under `objects` or `missing`, and
/// `next` while more remain. The closure is recomputed per page (memory O(closure digests)).
/// It is complete across pages when nothing is missing: a missing object's own references
/// are unknown until it is imported.
fn closure_page(
    tx: &Tx<'_>,
    root: crate::protocol::Digest,
    after: Option<crate::protocol::Digest>,
    limit: Option<u32>,
) -> Result<Value> {
    if after.is_none() && limit.is_none() {
        return closure_json(tx, root);
    }
    let full = closure_json(tx, root)?;
    let digests = |k: &str| -> Result<Vec<crate::protocol::Digest>> {
        serde_json::from_value(full[k].clone()).map_err(|e| err::internal(e.to_string()))
    };
    let missing: std::collections::BTreeSet<_> = digests("missing")?.into_iter().collect();
    let mut all = digests("objects")?;
    all.extend(missing.iter().copied());
    all.sort();
    all.dedup();
    let limit = limit
        .unwrap_or(tx.rt.config.max_page)
        .clamp(1, tx.rt.config.max_page) as usize;
    let rest: Vec<_> = all
        .into_iter()
        .filter(|d| after.is_none_or(|a| *d > a))
        .collect();
    let page = &rest[..limit.min(rest.len())];
    let next = (rest.len() > page.len())
        .then(|| page.last().copied())
        .flatten();
    let (gone, present): (Vec<crate::protocol::Digest>, Vec<crate::protocol::Digest>) =
        page.iter().copied().partition(|d| missing.contains(d));
    Ok(
        json!({"root": root, "objects": present, "missing": gone, "next": next, "source_seq": tx.head_seq()}),
    )
}

fn closure_json(tx: &Tx<'_>, root: crate::protocol::Digest) -> Result<Value> {
    use std::cell::RefCell;
    let missing = RefCell::new(Vec::new());
    let objects = crate::composition::closure(&[root], |d| match tx.load_object(d)? {
        Some(o) => o.references(),
        None => {
            missing.borrow_mut().push(*d);
            Ok(vec![])
        }
    })?;
    let missing = missing.into_inner();
    let present: Vec<_> = objects
        .into_iter()
        .filter(|d| !missing.contains(d))
        .collect();
    Ok(json!({"root": root, "objects": present, "missing": missing}))
}
