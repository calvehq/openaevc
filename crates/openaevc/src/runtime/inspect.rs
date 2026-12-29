//! Checkout-free inspection (plan §10; AEVC-QRY-0001..0005): bounded, keyset-paged reads of
//! immutable facts and authoritative state. Nothing here materializes a domain project, and
//! every answer comes from authoritative records (the derived index only via `ListChangePacks`).

use std::collections::BTreeSet;

use serde_json::{json, Value};

use crate::protocol::{
    err, Baseline, BaselineId, ChangePack, NodeRef, PackId, PackState, PolicyDecision, ResultType,
};
use crate::runtime::tx::Tx;
use crate::runtime::{handlers, records, Result};
use crate::verification::{PackResults, ResultRef};

fn clamp(tx: &Tx<'_>, limit: Option<u32>) -> usize {
    limit
        .unwrap_or(tx.rt.config.max_page)
        .clamp(1, tx.rt.config.max_page) as usize
}

fn pack(tx: &Tx<'_>, id: PackId) -> Result<ChangePack> {
    tx.peek(records::PACK, &records::key(&tx.ns, id))?
        .ok_or_else(|| err::not_found(format!("pack {id} not found")).with_object(id))
}

fn results(tx: &Tx<'_>, id: PackId) -> Result<PackResults> {
    Ok(tx
        .peek(records::PACK_RESULTS, &records::key(&tx.ns, id))?
        .unwrap_or_default())
}

/// One keyset page of `rest` (in sequence order) under `limit`: its length and `next`.
/// Results recorded by one transaction share a sequence, and the cursor is a sequence, so a page
/// never ends inside such a group: it stops before it, or carries a group larger than `limit` whole.
fn seq_page<T>(rest: &[T], limit: usize, seq: impl Fn(&T) -> u64) -> (usize, Option<u64>) {
    let mut end = limit.min(rest.len());
    if end > 0 && end < rest.len() && seq(&rest[end - 1]) == seq(&rest[end]) {
        let s = seq(&rest[end]);
        end = match rest[..end].iter().rposition(|x| seq(x) != s) {
            Some(i) => i + 1,
            None => rest.iter().position(|x| seq(x) != s).unwrap_or(rest.len()),
        };
    }
    (end, (end < rest.len()).then(|| seq(&rest[end - 1])))
}

/// `seq_page` within the configured page maximum, the hard bound on what one page reads: a
/// same-sequence group larger than `max_page` is refused whole, never split or carried past it.
fn result_page(
    tx: &Tx<'_>,
    rest: &[(ResultType, ResultRef)],
    limit: usize,
) -> Result<(usize, Option<u64>)> {
    let (end, next) = seq_page(rest, limit, |(_, r)| r.sequence);
    let cap = tx.rt.config.max_page as usize;
    if end > cap {
        let mut e = crate::protocol::ProtocolError::new(
            crate::protocol::ErrorCode::ResourceLimit,
            format!(
                "{end} results recorded by one transaction exceed the {cap}-result page maximum"
            ),
        );
        e.retryable = false;
        return Err(e);
    }
    Ok((end, next))
}

/// Every recorded result of a pack, typed, in creation order.
fn typed(r: PackResults) -> Vec<(ResultType, ResultRef)> {
    let mut all: Vec<(ResultType, ResultRef)> = r
        .evidence
        .into_iter()
        .map(|x| (ResultType::Evidence, x))
        .chain(
            r.verifications
                .into_iter()
                .map(|x| (ResultType::Verification, x)),
        )
        .chain(
            r.evaluations
                .into_iter()
                .map(|x| (ResultType::Evaluation, x)),
        )
        .chain(r.decisions.into_iter().map(|x| (ResultType::Decision, x)))
        .collect();
    all.sort_by_key(|(_, x)| (x.sequence, x.digest));
    all
}

/// AEVC-QRY-0001 `ListPackResults`.
pub(crate) fn list_results(
    tx: &Tx<'_>,
    id: PackId,
    kind: Option<ResultType>,
    generation: Option<u64>,
    after: Option<u64>,
    limit: Option<u32>,
) -> Result<Value> {
    pack(tx, id)?;
    let limit = clamp(tx, limit);
    let rest: Vec<(ResultType, ResultRef)> = typed(results(tx, id)?)
        .into_iter()
        .filter(|(t, r)| {
            kind.is_none_or(|k| k == *t)
                && generation.is_none_or(|g| g == r.generation)
                && after.is_none_or(|a| r.sequence > a)
        })
        .collect();
    let (end, next) = result_page(tx, &rest, limit)?;
    let page = &rest[..end];
    let items: Vec<Value> = page
        .iter()
        .map(|(t, r)| {
            let mut v = serde_json::to_value(r).unwrap_or(Value::Null);
            v["type"] = json!(t);
            v
        })
        .collect();
    Ok(json!({"pack": id, "results": items, "next": next, "source_seq": tx.head_seq()}))
}

/// AEVC-QRY-0002 `GetPackStatus`: a policy-safe explanation of where a pack stands.
pub(crate) fn status(tx: &Tx<'_>, id: PackId) -> Result<Value> {
    let p = pack(tx, id)?;
    let all = typed(results(tx, id)?);
    let candidate = p.sealed.as_ref().map(|s| s.candidate);
    let current =
        |r: &ResultRef| r.generation == p.generation && candidate.is_none_or(|c| c == r.candidate);
    let latest = |t: ResultType| all.iter().rev().find(|(x, _)| *x == t).map(|(_, r)| r);
    let decision = latest(ResultType::Decision);
    let mut reasons = vec![];
    if let Some(d) = decision {
        if let Some(o) = tx.load_object(&d.digest)? {
            let pd: PolicyDecision = o.body()?;
            reasons = pd
                .rules
                .iter()
                .filter(|r| !r.passed)
                .map(|r| json!({"policy": r.policy, "rule": r.rule}))
                .collect();
        }
    }
    let stale: usize = all.iter().filter(|(_, r)| !current(r)).count();
    let waits = handlers::wait_edges(&handlers::edges(tx)?);
    let (direct, _) =
        crate::core::graph::closure_bounded(&waits, &NodeRef::from(id), false, 1, 256);
    let mut waits_on = vec![];
    for n in direct {
        let state = crate::runtime::queries::pack_of_node(&n)
            .map(|pid| pack(tx, pid).map(|q| q.state))
            .transpose()?;
        if state != Some(PackState::Promoted) {
            waits_on.push(json!({"node": n, "state": state}));
        }
    }
    let blocked = matches!(p.state, PackState::Sealed)
        && decision.is_none_or(|d| !current(d) || d.outcome != "ALLOW");
    Ok(json!({
        "pack": id,
        "state": p.state,
        "generation": p.generation,
        "candidate": candidate,
        "decision": decision.map(|d| json!({
            "digest": d.digest, "outcome": d.outcome, "generation": d.generation,
            "current": current(d), "failed_rules": reasons,
        })),
        "stale_results": stale,
        "waits_on": waits_on,
        "blocked": blocked,
        "source_seq": tx.head_seq(),
    }))
}

/// AEVC-QRY-0003 `ListBaselines`.
pub(crate) fn list_baselines(
    tx: &Tx<'_>,
    after: Option<BaselineId>,
    limit: Option<u32>,
) -> Result<Value> {
    let limit = clamp(tx, limit);
    let prefix = records::prefix(&tx.ns);
    let after_key = after.map(|a| records::key(&tx.ns, a));
    let page = tx.rt.store.list_aggregates_page(
        records::BASELINE,
        &prefix,
        after_key.as_deref(),
        limit,
    )?;
    let next = (page.len() == limit)
        .then(|| page.last())
        .flatten()
        .and_then(|(k, _)| k.rsplit('/').next().map(str::to_owned));
    let items: Vec<Value> = page
        .iter()
        .map(|(k, r)| json!({"baseline": k.rsplit('/').next(), "digest": r.body}))
        .collect();
    Ok(json!({"baselines": items, "next": next, "source_seq": tx.head_seq()}))
}

fn baseline(tx: &Tx<'_>, id: BaselineId) -> Result<Baseline> {
    let d = handlers::baseline::digest_of_id(tx, id)?;
    let o = tx
        .load_object(&d)?
        .ok_or_else(|| err::not_found(format!("baseline {id} not found")).with_object(id))?;
    o.body()
}

/// AEVC-QRY-0004 `CompareBaselines`: member and head differences, by PromotedPack digest.
pub(crate) fn compare_baselines(tx: &Tx<'_>, a: BaselineId, b: BaselineId) -> Result<Value> {
    let (x, y) = (baseline(tx, a)?, baseline(tx, b)?);
    let diff = |l: &[crate::protocol::Digest], r: &[crate::protocol::Digest]| {
        let (l, r): (BTreeSet<_>, BTreeSet<_>) = (l.iter().collect(), r.iter().collect());
        (
            l.difference(&r).copied().copied().collect::<Vec<_>>(),
            r.difference(&l).copied().copied().collect::<Vec<_>>(),
            l.intersection(&r).copied().copied().collect::<Vec<_>>(),
        )
    };
    let (only_a, only_b, common) = diff(&x.members, &y.members);
    let (heads_only_a, heads_only_b, _) = diff(&x.heads, &y.heads);
    Ok(json!({
        "a": a, "b": b,
        "only_a": only_a, "only_b": only_b, "common": common,
        "heads_only_a": heads_only_a, "heads_only_b": heads_only_b,
    }))
}

/// AEVC-QRY-0005 `GetProjectionHealth`: each derived index's descriptor and usability.
pub(crate) fn projection_health(tx: &Tx<'_>) -> Result<Value> {
    let d: Option<crate::runtime::derived::Descriptor> = tx.peek(
        crate::runtime::derived::META,
        &crate::runtime::derived::meta_key(&tx.ns),
    )?;
    let usable = d.as_ref().is_some_and(|d| {
        d.status == "CURRENT" && d.algorithm_version == crate::runtime::derived::ALGORITHM_VERSION
    });
    Ok(json!({"projections": [{
        "name": "pack_status",
        "descriptor": d,
        "usable": usable,
        "fallback": if usable { Value::Null } else { json!("authoritative scan") },
    }]}))
}

/// AEVC-QRY-0007 `GetOperationStatus`: one operation's position, read from the records that
/// already decide it (request records and receipts, execution aggregates, invocation records).
/// No query-only state exists. A missing command record is never reported as a failure.
pub(crate) fn operation_status(
    tx: &Tx<'_>,
    request: Option<(crate::protocol::PrincipalId, crate::protocol::RequestId)>,
    execution: Option<crate::protocol::ExecutionId>,
    invocation: Option<String>,
) -> Result<Value> {
    let named = usize::from(request.is_some())
        + usize::from(execution.is_some())
        + usize::from(invocation.is_some());
    if named != 1 {
        return Err(err::invalid(
            "GetOperationStatus names exactly one of request, execution or invocation",
        ));
    }
    let source_seq = tx.head_seq();
    if let Some((caller, request_id)) = request {
        let operation = json!({"request": request_id, "caller": caller});
        let receipt = match tx.rt.store.get_request(&caller, &request_id)? {
            Some(rec) => match rec.receipt {
                // Visible only when the receipt belongs to this Namespace.
                Some(d) => tx
                    .load_object(&d)?
                    .map(|o| o.body::<crate::protocol::Receipt>().map(|r| (d, r)))
                    .transpose()?,
                None => None,
            },
            None => None,
        };
        if let Some((d, r)) = receipt {
            return Ok(json!({
                "operation": operation, "status": "COMPLETED", "outcome_known": true,
                "reconciliation_required": false, "receipt": d, "command": r.command,
                "result": r.result, "first_seq": r.first_seq, "last_seq": r.last_seq,
                "completed_at": r.completed_at, "source_seq": source_seq,
            }));
        }
        let now_ms = tx.now.unix_nanos() / 1_000_000;
        let horizon = now_ms - i128::from(tx.rt.config.request_retention_ms);
        let pruned = i128::from(crate::runtime::request_id_millis(&request_id)) < horizon;
        let (status, detail) = if pruned {
            ("UNKNOWN", "the request is older than the retention horizon: its record may have been pruned, and replay cannot establish its outcome")
        } else {
            ("NOT_RECORDED", "no committed record in this Namespace as of source_seq: a command still being processed may yet commit, and a refused command records none; resend the identical signed envelope to learn its outcome")
        };
        return Ok(json!({
            "operation": operation, "status": status, "outcome_known": false,
            "reconciliation_required": false, "detail": detail, "source_seq": source_seq,
        }));
    }
    if let Some(id) = execution {
        use crate::protocol::ExecutionState as S;
        let e: crate::protocol::Execution = tx
            .peek(records::EXECUTION, &records::key(&tx.ns, id))?
            .ok_or_else(|| err::not_found(format!("execution {id} not found")).with_object(id))?;
        let (status, known, reconcile) = match e.state {
            S::Pending | S::Admitted | S::Starting | S::Running => ("IN_PROGRESS", false, false),
            S::Succeeded => ("COMPLETED", true, false),
            S::Failed => ("FAILED", true, false),
            S::Cancelled => ("CANCELLED", true, false),
            // Admitted effects stand; work the worker did not record is unknown.
            S::Lost => ("LOST", false, true),
        };
        return Ok(json!({
            "operation": {"execution": id}, "status": status, "outcome_known": known,
            "reconciliation_required": reconcile,
            "execution": {
                "state": e.state, "pack": e.pack, "generation": e.generation,
                "work_unit": e.work_unit, "attempt": e.attempt, "retry_of": e.retry_of,
                "request_id": e.request_id, "failure": e.failure, "effects": e.effects.len(),
                "finished_at": e.finished_at,
            },
            "source_seq": source_seq,
        }));
    }
    let id = invocation.unwrap_or_default();
    let load = |id: &str| -> Result<Option<records::InvocationRecord>> {
        tx.peek(records::INVOCATION, &records::key(&tx.ns, id))
    };
    let rec = load(&id)?
        .ok_or_else(|| err::not_found(format!("invocation {id} not found")).with_object(&id))?;
    let (status, known, reconcile) = match rec.state.as_str() {
        "COMPLETED" => ("COMPLETED", true, false),
        // Started and never completed: external side effects may or may not have happened.
        "INDETERMINATE" => ("INDETERMINATE", false, true),
        _ => ("IN_PROGRESS", false, false),
    };
    let latest: Option<String> = tx.peek(
        records::INVOCATION_LATEST,
        &records::invocation_latest_key(&tx.ns, rec.pack, rec.generation, &rec.verifier),
    )?;
    // The rerun chain back from this invocation (bounded; each link is a durable record).
    let mut history = vec![];
    let mut prev = rec.rerun_of.clone();
    while let Some(p) = prev.filter(|_| history.len() < 64) {
        let r = load(&p)?;
        history.push(json!({"invocation": p, "state": r.as_ref().map(|r| r.state.clone())}));
        prev = r.and_then(|r| r.rerun_of);
    }
    Ok(json!({
        "operation": {"invocation": id}, "status": status, "outcome_known": known,
        "reconciliation_required": reconcile,
        "invocation": {
            "state": rec.state, "pack": rec.pack, "generation": rec.generation,
            "verifier": rec.verifier, "started_at": rec.started_at, "rerun_of": rec.rerun_of,
            "result": rec.result, "latest_for_subject": latest, "rerun_history": history,
        },
        "source_seq": source_seq,
    }))
}

/// AEVC-QRY-0008 `ListEventPage`: a bounded journal page. The snapshot is the journal head when
/// the read began; events committed later are left for the next page. A cursor ahead of the
/// head (for example after a restore from an older backup) is refused rather than answered as
/// "caught up".
pub(crate) fn event_page(
    tx: &Tx<'_>,
    after: crate::protocol::Sequence,
    limit: Option<u32>,
    kinds: &[String],
) -> Result<Value> {
    let head = tx.head_seq();
    if after > head {
        return Err(err::invalid(format!(
            "cursor {after} is ahead of the journal head {head}: the journal this cursor came from is not the one served here"
        )));
    }
    let limit = clamp(tx, limit);
    let budget = tx.rt.config.max_event_scan.max(1) as usize;
    let (mut out, mut cursor, mut scanned) = (Vec::new(), after, 0usize);
    while out.len() < limit && scanned < budget && cursor < head {
        let want = (budget - scanned).min(limit);
        let batch = tx.rt.store.read_events(&tx.ns, cursor, want)?;
        let Some(last) = batch.last() else { break };
        let last = last.sequence;
        for e in batch.into_iter().filter(|e| e.sequence <= head) {
            scanned += 1;
            cursor = e.sequence;
            if kinds.is_empty() || kinds.contains(&e.kind) {
                out.push(e);
                if out.len() == limit {
                    break;
                }
            }
        }
        if last >= head {
            break;
        }
    }
    Ok(json!({
        "events": out, "next": cursor, "head": head, "complete": cursor >= head,
        "scanned": scanned,
    }))
}

/// AEVC-QRY-0010 `ListEvidenceReferences`. Evidence binds to one pack (AEVC-EVD-0001), and
/// verification and evaluation inputs must be recorded for that pack, so every typed citation
/// by a result is in the subject pack's result index. Each candidate citation is confirmed from
/// the immutable result object, never from text or a derived index.
pub(crate) fn evidence_references(
    tx: &Tx<'_>,
    evidence: crate::protocol::Digest,
    after: Option<u64>,
    limit: Option<u32>,
) -> Result<Value> {
    use crate::protocol::{
        EvaluationResult, Evidence, ObjectKind, PromotedPack, VerificationResult,
    };
    let (_, e): (_, Evidence) = tx.require_object(&evidence, ObjectKind::Evidence)?;
    let p = pack(tx, e.pack)?;
    let limit = clamp(tx, limit);
    let rest: Vec<(ResultType, ResultRef)> = typed(results(tx, e.pack)?)
        .into_iter()
        .filter(|(_, r)| r.digest != evidence && after.is_none_or(|a| r.sequence > a))
        .collect();
    let (end, next) = result_page(tx, &rest, limit)?;
    let page = &rest[..end];
    let mut references = vec![];
    for (t, r) in page {
        let o = tx
            .load_object(&r.digest)?
            .ok_or_else(|| err::integrity(format!("recorded result {} is missing", r.digest)))?;
        let relation = match t {
            ResultType::Verification => o
                .body::<VerificationResult>()?
                .evidence
                .contains(&evidence)
                .then_some("verification_input"),
            ResultType::Evaluation => o
                .body::<EvaluationResult>()?
                .inputs
                .contains(&evidence)
                .then_some("evaluation_input"),
            ResultType::Evidence => o
                .body::<Evidence>()?
                .sources
                .contains(&NodeRef::Digest(evidence))
                .then_some("evidence_source"),
            ResultType::Decision => None,
        };
        if let Some(relation) = relation {
            references.push(json!({
                "relation": relation, "type": t, "digest": r.digest, "kind": r.kind,
                "generation": r.generation, "candidate": r.candidate, "sequence": r.sequence,
                "outcome": r.outcome,
            }));
        }
    }
    // The promoted pack lists the evidence it was accepted on; reported with the last page.
    let mut promoted = None;
    if next.is_none() {
        if let Some(info) = &p.promotion {
            let (_, pp): (_, PromotedPack) =
                tx.require_object(&info.promoted_pack, ObjectKind::PromotedPack)?;
            promoted = pp
                .evidence
                .contains(&evidence)
                .then_some(info.promoted_pack);
        }
    }
    Ok(json!({
        "evidence": evidence,
        "subject": {"pack": e.pack, "generation": e.generation, "candidate": e.candidate},
        "scope": "subject_pack",
        "references": references,
        "promoted_pack": promoted,
        "next": next,
        "complete": next.is_none(),
        "scanned": page.len(),
        "source_seq": tx.head_seq(),
    }))
}

#[cfg(test)]
mod tests {
    use super::seq_page;

    /// Walks `seqs` page by page the way a client does (`after` = the previous `next`).
    fn walk(seqs: &[u64], limit: usize) -> Vec<u64> {
        let (mut got, mut after) = (vec![], None);
        loop {
            let rest: Vec<u64> = seqs
                .iter()
                .copied()
                .filter(|s| after.is_none_or(|a| *s > a))
                .collect();
            let (end, next) = seq_page(&rest, limit, |s| *s);
            assert!(end > 0 || rest.is_empty(), "a page always makes progress");
            got.extend_from_slice(&rest[..end]);
            match next {
                Some(n) => after = Some(n),
                None => return got,
            }
        }
    }

    #[test]
    fn a_page_never_splits_results_of_one_sequence() {
        // One transaction records several results under the same sequence.
        let seqs = [3, 3, 5, 7, 7, 7, 9];
        for limit in 1..=8 {
            assert_eq!(walk(&seqs, limit), seqs, "limit {limit}");
        }
        assert_eq!(
            seq_page(&seqs, 4, |s| *s),
            (3, Some(5)),
            "backs off to the group start"
        );
        assert_eq!(
            seq_page(&seqs, 1, |s| *s),
            (2, Some(3)),
            "carries a group larger than limit"
        );
        assert_eq!(seq_page(&seqs, 7, |s| *s), (7, None));
    }
}
