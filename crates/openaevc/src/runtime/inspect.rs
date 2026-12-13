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
    let page = &rest[..limit.min(rest.len())];
    let next = (rest.len() > page.len())
        .then(|| page.last().map(|(_, r)| r.sequence))
        .flatten();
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
