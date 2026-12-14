//! Evidence, verification and evaluation bookkeeping (spec/evidence.md, verification.md,
//! evaluation.md).
//!
//! Results are bound to one `(generation, candidate)` subject. Only results bound to the pack's
//! current sealed subject contribute facts; everything else is historical. For verifications
//! and evaluations the latest result of each kind wins (a rerun creates a new immutable result).
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use crate::core::names;
use crate::protocol::{Digest, ErrorCode, FactValue, Facts, ProtocolError};
use serde::{Deserialize, Serialize};

/// Facts one invocation may produce (output plus `fact.emit`).
pub(crate) const MAX_FACTS: usize = 1024;
/// Members of one set-valued fact.
const MAX_FACT_SET: usize = 10_000;

pub(crate) fn fact_set_too_large(value: &FactValue) -> bool {
    matches!(value, FactValue::Set(members) if members.len() > MAX_FACT_SET)
}

/// Index entry for an evidence, verification, evaluation or decision object of a pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultRef {
    pub digest: Digest,
    pub kind: String,
    pub generation: u64,
    pub candidate: Digest,
    /// Creation order within the pack (namespace event sequence).
    pub sequence: u64,
    /// Status (`PASS`...), verdict (`ALLOW`...) or decision outcome; empty for evidence.
    pub outcome: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub facts: Facts,
    /// Extension that produced a verification/evaluation result (fact attribution,
    /// AEVC-POL-0008). Absent on v0.1 records: the runtime resolves it from the result object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer: Option<String>,
    /// *(v0.2)* Evidence only: the producing principal and the runtime-derived origin. Absent
    /// on v0.1 records: the runtime resolves the principal from the object, and a missing
    /// origin counts as `REGISTERED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<crate::protocol::PrincipalId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<crate::protocol::EvidenceOrigin>,
    /// *(v0.2, AEVC-VRF-0007)* The Baseline context of the subject the result is bound to;
    /// absent on v0.1 records and for packs created by a protocol-0.1 request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_context: Option<crate::protocol::BaselineContext>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackResults {
    pub evidence: Vec<ResultRef>,
    pub verifications: Vec<ResultRef>,
    pub evaluations: Vec<ResultRef>,
    pub decisions: Vec<ResultRef>,
}

/// The sealed generation/candidate results must be bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subject {
    pub generation: u64,
    pub candidate: Digest,
    /// *(v0.2, AEVC-VRF-0007)* The exact Baseline context; `None` for a v0.1 subject.
    pub baseline_context: Option<crate::protocol::BaselineContext>,
}

/// A result counts only for the exact subject it was produced for: generation, candidate and
/// Baseline context (AEVC-VRF-0002, AEVC-VRF-0007).
pub fn bound(r: &ResultRef, s: &Subject) -> bool {
    r.generation == s.generation
        && r.candidate == s.candidate
        && r.baseline_context == s.baseline_context
}

/// `EVIDENCE_INVALID` unless `(generation, candidate)` is exactly the subject.
pub fn check_binding(generation: u64, candidate: Digest, s: &Subject) -> Result<(), ProtocolError> {
    if generation != s.generation || candidate != s.candidate {
        return Err(ProtocolError::new(
            ErrorCode::EvidenceInvalid,
            format!("bound to generation {generation} / {candidate}, but the sealed candidate is generation {} / {}", s.generation, s.candidate),
        ));
    }
    Ok(())
}

/// Latest bound result per kind, ordered by kind.
pub fn latest_per_kind<'a>(list: &'a [ResultRef], s: &Subject) -> Vec<&'a ResultRef> {
    let mut best: BTreeMap<&str, &ResultRef> = BTreeMap::new();
    for r in list.iter().filter(|r| bound(r, s)) {
        match best.get(r.kind.as_str()) {
            Some(b) if b.sequence >= r.sequence => {}
            _ => {
                best.insert(&r.kind, r);
            }
        }
    }
    best.into_values().collect()
}

/// Normalized policy facts plus the extension facts that were refused while assembling them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Normalized {
    pub facts: Facts,
    /// Ownership and collision errors identify the fact. Size errors identify the result digest.
    pub problems: Vec<String>,
}

/// Normalized policy facts for the subject (AEVC-POL-0007, AEVC-POL-0008).
///
/// Extension facts of the latest bound result per kind are re-attributed against `registry`
/// (`(fact namespace, extension ID)` of every registered extension): a fact must not be runtime-reserved and its
/// longest segment-boundary owner must be the result's producer. A fact produced by two results
/// is a collision. Oversized results contribute neither facts nor outcomes and are reported by
/// digest. Refused facts are dropped and reported, never resolved last-write-wins.
/// Runtime facts (evidence counts, verification statuses, evaluation verdicts) are inserted
/// last and cannot be displaced.
pub fn normalize(results: &PackResults, s: &Subject, registry: &[(String, String)]) -> Normalized {
    let mut out = Normalized::default();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut collided = BTreeSet::new();
    let mut oversized = BTreeSet::new();
    let produced = latest_per_kind(&results.verifications, s)
        .into_iter()
        .chain(latest_per_kind(&results.evaluations, s));
    for (i, r) in produced.enumerate() {
        if r.facts.len() > MAX_FACTS || r.facts.values().any(fact_set_too_large) {
            oversized.insert(r.digest);
            out.problems
                .push(format!("FACT_LIMIT_EXCEEDED: {}", r.digest));
            continue;
        }
        for (k, v) in &r.facts {
            let owner = names::fact_owner(registry.iter().map(|(n, _)| n.as_str()), k)
                .and_then(|ns| registry.iter().find(|(n, _)| n == ns))
                .map(|(_, id)| id.as_str());
            if names::is_reserved_fact(k) || r.producer.is_none() || owner != r.producer.as_deref()
            {
                out.problems.push(format!("FACT_NAMESPACE_OWNER: {k}"));
                continue;
            }
            match seen.get(k) {
                Some(&j) if j != i => {
                    collided.insert(k.clone());
                }
                _ => {
                    seen.insert(k.clone(), i);
                    out.facts.insert(k.clone(), v.clone());
                }
            }
        }
    }
    for k in collided {
        out.facts.remove(&k);
        out.problems.push(format!("FACT_COLLISION: {k}"));
    }
    let mut counts: BTreeMap<&str, (i64, i64, BTreeSet<String>)> = BTreeMap::new();
    for e in results.evidence.iter().filter(|e| bound(e, s)) {
        let c = counts.entry(e.kind.as_str()).or_default();
        c.0 += 1;
        c.1 += i64::from(e.origin == Some(crate::protocol::EvidenceOrigin::HostInvocation));
        c.2.extend(e.principal.map(|p| p.to_string()));
    }
    for (k, (n, host, producers)) in counts {
        out.facts
            .insert(crate::policy::evidence_fact(k), FactValue::Int(n));
        out.facts.insert(
            crate::policy::evidence_host_count_fact(k),
            FactValue::Int(host),
        );
        out.facts.insert(
            crate::policy::evidence_producers_fact(k),
            FactValue::Set(producers),
        );
    }
    for v in latest_per_kind(&results.verifications, s)
        .into_iter()
        .filter(|r| !oversized.contains(&r.digest))
    {
        out.facts.insert(
            crate::policy::verification_fact(&v.kind),
            FactValue::Text(v.outcome.clone()),
        );
    }
    for v in latest_per_kind(&results.evaluations, s)
        .into_iter()
        .filter(|r| !oversized.contains(&r.digest))
    {
        out.facts.insert(
            crate::policy::evaluation_fact(&v.kind),
            FactValue::Text(v.outcome.clone()),
        );
    }
    out
}

/// The 0.1.1/0.1.2 entry point, kept as a thin wrapper over [`normalize`] (one implementation:
/// the same limits, reserved names, ownership and collision rules).
///
/// `registry` lists extension IDs (in 0.1 an extension's fact namespace is its ID). Producers
/// are always taken from the stored results, never from `producers`: the map can only withdraw
/// attribution. A used result with facts and no map entry is unattributed, as in 0.1 (its facts
/// are refused, its outcome kept). A map entry the stored result does not confirm (a different
/// or an unrecorded producer) is also refused and reported as `FACT_PRODUCER_MISMATCH: <digest>`.
#[deprecated(
    since = "0.2.0",
    note = "use `normalize(results, subject, registry)`; producers come from the stored results"
)]
pub fn normalize_owned(
    results: &PackResults,
    s: &Subject,
    registry: &[String],
    producers: &BTreeMap<Digest, String>,
) -> Normalized {
    let used: BTreeSet<Digest> = latest_per_kind(&results.verifications, s)
        .into_iter()
        .chain(latest_per_kind(&results.evaluations, s))
        .map(|r| r.digest)
        .collect();
    let mut checked = results.clone();
    let mut mismatched = Vec::new();
    for r in checked
        .verifications
        .iter_mut()
        .chain(checked.evaluations.iter_mut())
        .filter(|r| used.contains(&r.digest))
    {
        if r.facts.is_empty() {
            continue;
        }
        match (producers.get(&r.digest), &r.producer) {
            (Some(claimed), Some(recorded)) if claimed == recorded => {}
            // No claim: unattributed, as in 0.1.
            (None, _) => r.producer = None,
            // A claim the stored result does not confirm (conflicting or unverifiable).
            (Some(_), _) => {
                mismatched.push(r.digest);
                r.producer = None;
            }
        }
    }
    let registry: Vec<(String, String)> =
        registry.iter().map(|id| (id.clone(), id.clone())).collect();
    let mut out = normalize(&checked, s, &registry);
    out.problems.extend(
        mismatched
            .into_iter()
            .map(|d| format!("FACT_PRODUCER_MISMATCH: {d}")),
    );
    out
}

/// Result objects a qualification decision rests on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inputs {
    pub verifications: Vec<Digest>,
    pub evaluations: Vec<Digest>,
    pub evidence: Vec<Digest>,
}

pub fn inputs(results: &PackResults, s: &Subject) -> Inputs {
    Inputs {
        verifications: latest_per_kind(&results.verifications, s)
            .into_iter()
            .map(|r| r.digest)
            .collect(),
        evaluations: latest_per_kind(&results.evaluations, s)
            .into_iter()
            .map(|r| r.digest)
            .collect(),
        evidence: results
            .evidence
            .iter()
            .filter(|e| bound(e, s))
            .map(|e| e.digest)
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(n: u8) -> Digest {
        Digest::sha256([n; 32])
    }

    fn r(kind: &str, generation: u64, candidate: u8, seq: u64, outcome: &str) -> ResultRef {
        ResultRef {
            digest: d(seq as u8 + 100),
            kind: kind.into(),
            generation,
            candidate: d(candidate),
            sequence: seq,
            outcome: outcome.into(),
            facts: Facts::new(),
            producer: Some("org.example.kv".into()),
            principal: None,
            origin: None,
            baseline_context: None,
        }
    }

    #[test]
    fn binding_requires_exact_generation_and_candidate() {
        let s = Subject {
            generation: 2,
            candidate: d(1),
            baseline_context: None,
        };
        assert!(bound(&r("k.v", 2, 1, 1, "PASS"), &s));
        assert!(!bound(&r("k.v", 1, 1, 1, "PASS"), &s));
        assert!(!bound(&r("k.v", 2, 9, 1, "PASS"), &s));
        // AEVC-VRF-0007: another Baseline context, or none versus an explicit one, never binds.
        let x = crate::protocol::BaselineContext::Baseline(d(7));
        let sx = Subject {
            baseline_context: Some(x),
            ..s
        };
        let mut rx = r("k.v", 2, 1, 1, "PASS");
        rx.baseline_context = Some(x);
        assert!(bound(&rx, &sx));
        assert!(!bound(&r("k.v", 2, 1, 1, "PASS"), &sx));
        rx.baseline_context = Some(crate::protocol::BaselineContext::None);
        assert!(!bound(&rx, &sx));
        rx.baseline_context = Some(crate::protocol::BaselineContext::Baseline(d(8)));
        assert!(!bound(&rx, &sx));
        assert_eq!(
            check_binding(1, d(1), &s).unwrap_err().code,
            ErrorCode::EvidenceInvalid
        );
    }

    #[test]
    fn facts_use_latest_bound_result_per_kind() {
        let s = Subject {
            generation: 2,
            candidate: d(1),
            baseline_context: None,
        };
        let mut later = r("kv.expect", 2, 1, 5, "PASS");
        later
            .facts
            .insert("org.example.kv.count".into(), FactValue::Int(3));
        let results = PackResults {
            evidence: vec![
                r("kv.snapshot", 2, 1, 1, ""),
                r("kv.snapshot", 2, 1, 2, ""),
                r("kv.snapshot", 1, 1, 0, ""),
            ],
            verifications: vec![
                r("kv.expect", 2, 1, 3, "FAIL"),
                later,
                r("kv.expect", 1, 1, 9, "FAIL"),
                r("kv.other", 1, 1, 1, "PASS"),
            ],
            evaluations: vec![r("kv.size", 2, 1, 4, "ALLOW")],
            decisions: vec![],
        };
        let n = normalize(
            &results,
            &s,
            &[("org.example.kv".into(), "org.example.kv".into())],
        );
        assert!(n.problems.is_empty(), "{:?}", n.problems);
        let f = n.facts;
        assert_eq!(
            f[&crate::policy::verification_fact("kv.expect")],
            FactValue::Text("PASS".into())
        );
        assert!(
            !f.contains_key(&crate::policy::verification_fact("kv.other")),
            "other generation ignored"
        );
        assert_eq!(
            f[&crate::policy::evaluation_fact("kv.size")],
            FactValue::Text("ALLOW".into())
        );
        assert_eq!(
            f[&crate::policy::evidence_fact("kv.snapshot")],
            FactValue::Int(2)
        );
        assert_eq!(f["org.example.kv.count"], FactValue::Int(3));
        let used = inputs(&results, &s);
        assert_eq!(used.verifications.len(), 1);
        assert_eq!(used.evidence.len(), 2);
    }

    /// AEVC-POL-0007/0008: stored facts that are reserved, misattributed or produced twice are
    /// dropped and reported; runtime facts always win.
    /// 0.1.2 security fix: stored results over the extension fact limits are refused by digest
    /// until a fresh result replaces them; history is kept.
    #[test]
    fn normalization_rejects_oversized_results_until_replaced() {
        let subject = Subject {
            generation: 1,
            candidate: d(1),
            baseline_context: None,
        };
        let owner = "org.example.kv".to_string();
        let registry = [(owner.clone(), owner.clone())];
        let verification_status = crate::policy::verification_fact("kv.expect");
        let evaluation_status = crate::policy::evaluation_fact("kv.size");
        let mut verification = r("kv.expect", 1, 1, 2, "PASS");
        verification.facts = (0..MAX_FACTS)
            .map(|i| (format!("{owner}.item{i}"), FactValue::Bool(true)))
            .collect();
        let mut evaluation = r("kv.size", 1, 1, 3, "ALLOW");
        let set_key = format!("{owner}.members");
        let mut members: BTreeSet<_> = (0..MAX_FACT_SET).map(|i| i.to_string()).collect();
        evaluation
            .facts
            .insert(set_key.clone(), FactValue::Set(members.clone()));
        let mut results = PackResults {
            verifications: vec![r("kv.expect", 1, 1, 1, "FAIL"), verification],
            evaluations: vec![evaluation],
            ..Default::default()
        };

        let admitted = normalize(&results, &subject, &registry);
        assert!(admitted.problems.is_empty());
        assert_eq!(admitted.facts.len(), MAX_FACTS + 3);
        assert_eq!(
            admitted.facts[&verification_status],
            FactValue::Text("PASS".into())
        );
        assert_eq!(
            admitted.facts[&evaluation_status],
            FactValue::Text("ALLOW".into())
        );

        results.verifications[1]
            .facts
            .insert(format!("{owner}.extra"), FactValue::Bool(true));
        members.insert("extra".into());
        results.evaluations[0]
            .facts
            .insert(set_key, FactValue::Set(members));
        let refused = normalize(&results, &subject, &registry);
        assert_eq!(
            refused.problems,
            [
                format!("FACT_LIMIT_EXCEEDED: {}", results.verifications[1].digest),
                format!("FACT_LIMIT_EXCEEDED: {}", results.evaluations[0].digest),
            ]
        );
        assert!(refused.facts.is_empty());

        let mut replacement = r("kv.expect", 1, 1, 4, "PASS");
        let replacement_key = format!("{owner}.checked");
        replacement
            .facts
            .insert(replacement_key.clone(), FactValue::Bool(true));
        results.verifications.push(replacement);
        results.evaluations.push(r("kv.size", 1, 1, 5, "ALLOW"));
        let admitted = normalize(&results, &subject, &registry);
        assert!(admitted.problems.is_empty());
        assert_eq!(admitted.facts.len(), 3);
        assert_eq!(admitted.facts[&replacement_key], FactValue::Bool(true));
    }

    #[test]
    fn normalization_refuses_forged_and_colliding_facts() {
        let s = Subject {
            generation: 1,
            candidate: d(1),
            baseline_context: None,
        };
        let reg: Vec<(String, String)> = ["org.a", "org.a.sec", "org.b"]
            .iter()
            .map(|x| (x.to_string(), x.to_string()))
            .collect();
        let mut a = r("org.a.check", 1, 1, 1, "FAIL");
        a.producer = Some("org.a".into());
        for k in [
            "verification.org.b.check.status",
            "evidence.x.count",
            "org.a.sec.status",
            "org.a.shared",
        ] {
            a.facts.insert(k.into(), FactValue::Text("PASS".into()));
        }
        let mut a2 = r("org.a.other", 1, 1, 2, "PASS");
        a2.producer = Some("org.a".into());
        a2.facts.insert("org.a.shared".into(), FactValue::Int(1));
        let mut b = r("org.b.check", 1, 1, 3, "FAIL");
        b.producer = Some("org.b".into());
        let mut legacy = r("org.c.check", 1, 1, 4, "PASS");
        legacy.producer = None;
        legacy.facts.insert("org.c.x".into(), FactValue::Int(1));
        let results = PackResults {
            evidence: vec![],
            verifications: vec![a, a2, b, legacy],
            evaluations: vec![],
            decisions: vec![],
        };
        let n = normalize(&results, &s, &reg);
        let f = &n.facts;
        assert_eq!(
            f["verification.org.b.check.status"],
            FactValue::Text("FAIL".into())
        );
        assert!(!f.contains_key("evidence.x.count"));
        assert!(!f.contains_key("org.a.sec.status"));
        assert!(!f.contains_key("org.a.shared"), "two kinds collided");
        assert!(!f.contains_key("org.c.x"), "unattributed");
        for p in [
            "FACT_NAMESPACE_OWNER: verification.org.b.check.status",
            "FACT_NAMESPACE_OWNER: evidence.x.count",
            "FACT_NAMESPACE_OWNER: org.a.sec.status",
            "FACT_NAMESPACE_OWNER: org.c.x",
            "FACT_COLLISION: org.a.shared",
        ] {
            assert!(n.problems.iter().any(|x| x == p), "{p}: {:?}", n.problems);
        }
    }
}

/// The 0.1.1/0.1.2 `normalize_owned` tests, run against the compatibility wrapper. Bodies are
/// 0.1.x's; each result also carries the producer v0.2 records for it.
#[cfg(test)]
#[allow(deprecated)]
mod legacy_tests {
    use super::*;

    fn d(n: u8) -> Digest {
        Digest::sha256([n; 32])
    }

    fn r(kind: &str, seq: u64, outcome: &str, producer: Option<&str>) -> ResultRef {
        ResultRef {
            digest: d(seq as u8 + 100),
            kind: kind.into(),
            generation: 1,
            candidate: d(1),
            sequence: seq,
            outcome: outcome.into(),
            facts: Facts::new(),
            producer: producer.map(Into::into),
            principal: None,
            origin: None,
            baseline_context: None,
        }
    }

    fn subject() -> Subject {
        Subject {
            generation: 1,
            candidate: d(1),
            baseline_context: None,
        }
    }

    /// 0.1.1 `normalization_refuses_forged_and_colliding_facts`, through the wrapper. (Its last
    /// part exercised the one-argument `normalize`, which 0.2 removed.)
    #[test]
    fn v011_forged_and_colliding_facts() {
        let s = subject();
        let reg: Vec<String> = vec!["org.a".into(), "org.a.sec".into(), "org.b".into()];
        let mut a = r("org.a.check", 1, "FAIL", Some("org.a"));
        for k in [
            "verification.org.b.check.status",
            "evidence.x.count",
            "org.a.sec.status",
            "org.a.shared",
        ] {
            a.facts.insert(k.into(), FactValue::Text("PASS".into()));
        }
        let mut a2 = r("org.a.other", 2, "PASS", Some("org.a"));
        a2.facts.insert("org.a.shared".into(), FactValue::Int(1));
        let b = r("org.b.check", 3, "FAIL", Some("org.b"));
        let mut legacy = r("org.c.check", 4, "PASS", None);
        legacy.facts.insert("org.c.x".into(), FactValue::Int(1));
        let producers: BTreeMap<Digest, String> = [
            (a.digest, "org.a".to_string()),
            (a2.digest, "org.a".to_string()),
            (b.digest, "org.b".to_string()),
        ]
        .into();
        let results = PackResults {
            evidence: vec![],
            verifications: vec![a, a2, b, legacy],
            evaluations: vec![],
            decisions: vec![],
        };
        let n = normalize_owned(&results, &s, &reg, &producers);
        let f = &n.facts;
        assert_eq!(
            f["verification.org.b.check.status"],
            FactValue::Text("FAIL".into())
        );
        assert!(!f.contains_key("evidence.x.count"));
        assert!(!f.contains_key("org.a.sec.status"));
        assert!(!f.contains_key("org.a.shared"));
        assert!(!f.contains_key("org.c.x"));
        assert_eq!(n.problems.len(), 5, "{:?}", n.problems);
        // One implementation: with agreeing producers the wrapper is exactly `normalize`.
        let native: Vec<(String, String)> = reg.iter().map(|x| (x.clone(), x.clone())).collect();
        assert_eq!(n, normalize(&results, &s, &native));
    }

    /// 0.1.2 `normalization_rejects_oversized_results_until_replaced`, through the wrapper: the
    /// fact limits cannot be bypassed by the legacy entry point.
    #[test]
    fn v012_oversized_results_until_replaced() {
        let subject = subject();
        let owner = "org.example.kv".to_string();
        let registry = [owner.clone()];
        let verification_status = crate::policy::verification_fact("kv.expect");
        let evaluation_status = crate::policy::evaluation_fact("kv.size");
        let mut verification = r("kv.expect", 2, "PASS", Some(&owner));
        verification.facts = (0..MAX_FACTS)
            .map(|i| (format!("{owner}.item{i}"), FactValue::Bool(true)))
            .collect();
        let mut evaluation = r("kv.size", 3, "ALLOW", Some(&owner));
        let set_key = format!("{owner}.members");
        let mut members: BTreeSet<_> = (0..MAX_FACT_SET).map(|i| i.to_string()).collect();
        evaluation
            .facts
            .insert(set_key.clone(), FactValue::Set(members.clone()));
        let mut producers = BTreeMap::from([
            (verification.digest, owner.clone()),
            (evaluation.digest, owner.clone()),
        ]);
        let mut results = PackResults {
            verifications: vec![r("kv.expect", 1, "FAIL", Some(&owner)), verification],
            evaluations: vec![evaluation],
            ..Default::default()
        };

        let admitted = normalize_owned(&results, &subject, &registry, &producers);
        assert!(admitted.problems.is_empty());
        assert_eq!(admitted.facts.len(), MAX_FACTS + 3);
        assert_eq!(
            admitted.facts[&verification_status],
            FactValue::Text("PASS".into())
        );
        assert_eq!(
            admitted.facts[&evaluation_status],
            FactValue::Text("ALLOW".into())
        );

        results.verifications[1]
            .facts
            .insert(format!("{owner}.extra"), FactValue::Bool(true));
        members.insert("extra".into());
        results.evaluations[0]
            .facts
            .insert(set_key, FactValue::Set(members));
        let refused = normalize_owned(&results, &subject, &registry, &producers);
        assert_eq!(
            refused.problems,
            [
                format!("FACT_LIMIT_EXCEEDED: {}", results.verifications[1].digest),
                format!("FACT_LIMIT_EXCEEDED: {}", results.evaluations[0].digest),
            ]
        );
        assert!(refused.facts.is_empty());

        let mut replacement = r("kv.expect", 4, "PASS", Some(&owner));
        let replacement_key = format!("{owner}.checked");
        replacement
            .facts
            .insert(replacement_key.clone(), FactValue::Bool(true));
        producers.insert(replacement.digest, owner.clone());
        results.verifications.push(replacement);
        results
            .evaluations
            .push(r("kv.size", 5, "ALLOW", Some(&owner)));
        let admitted = normalize_owned(&results, &subject, &registry, &producers);
        assert!(admitted.problems.is_empty());
        assert_eq!(admitted.facts.len(), 3);
        assert_eq!(admitted.facts[&replacement_key], FactValue::Bool(true));
    }

    /// Malicious legacy input: the caller's map can never attribute facts the stored results do
    /// not attribute (0.1.x trusted the map).
    #[test]
    fn caller_producer_map_cannot_attribute_facts() {
        let s = subject();
        let reg: Vec<String> = vec!["org.a".into(), "org.b".into()];
        // Recorded as org.a, emits org.b's fact; the map claims org.b.
        let mut forged = r("org.a.check", 1, "PASS", Some("org.a"));
        forged
            .facts
            .insert("org.b.ok".into(), FactValue::Bool(true));
        // No recorded producer; the map claims org.b.
        let mut orphan = r("org.x.check", 2, "PASS", None);
        orphan
            .facts
            .insert("org.b.other".into(), FactValue::Bool(true));
        let producers = BTreeMap::from([
            (forged.digest, "org.b".to_string()),
            (orphan.digest, "org.b".to_string()),
        ]);
        let results = PackResults {
            verifications: vec![forged.clone(), orphan.clone()],
            ..Default::default()
        };
        let n = normalize_owned(&results, &s, &reg, &producers);
        assert!(!n.facts.contains_key("org.b.ok"));
        assert!(!n.facts.contains_key("org.b.other"));
        for p in [
            format!("FACT_PRODUCER_MISMATCH: {}", forged.digest),
            format!("FACT_PRODUCER_MISMATCH: {}", orphan.digest),
            "FACT_NAMESPACE_OWNER: org.b.ok".to_string(),
            "FACT_NAMESPACE_OWNER: org.b.other".to_string(),
        ] {
            assert!(n.problems.contains(&p), "{p} in {:?}", n.problems);
        }
        // Outcomes are runtime facts and stay.
        assert_eq!(
            n.facts[&crate::policy::verification_fact("org.a.check")],
            FactValue::Text("PASS".into())
        );
    }
}
