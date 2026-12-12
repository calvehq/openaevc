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
}

pub fn bound(r: &ResultRef, s: &Subject) -> bool {
    r.generation == s.generation && r.candidate == s.candidate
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

/// Normalized policy facts for the subject (0.1.1 security fix).
///
/// Extension facts of the latest bound result per kind are attributed to the result's producer
/// (`producers`: result digest -> extension ID) and checked against `registry` (the Namespace's
/// registered extension IDs): a fact must not be runtime-reserved and its longest
/// segment-boundary owner must be its producer. A fact produced by two results is a collision.
/// Oversized results contribute neither facts nor outcomes and are reported by digest.
/// Refused facts are dropped and reported, never resolved last-write-wins. Runtime facts are
/// inserted last and cannot be displaced.
pub fn normalize_owned(
    results: &PackResults,
    s: &Subject,
    registry: &[String],
    producers: &BTreeMap<Digest, String>,
) -> Normalized {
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
        let producer = producers.get(&r.digest).map(String::as_str);
        for (k, v) in &r.facts {
            let owner = names::fact_owner(registry.iter().map(String::as_str), k);
            if names::is_reserved_fact(k) || producer.is_none() || owner != producer {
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
    insert_runtime_facts(&mut out.facts, results, s, &oversized);
    out
}

fn insert_runtime_facts(
    f: &mut Facts,
    results: &PackResults,
    s: &Subject,
    oversized: &BTreeSet<Digest>,
) {
    let mut counts: BTreeMap<&str, i64> = BTreeMap::new();
    for e in results.evidence.iter().filter(|e| bound(e, s)) {
        *counts.entry(e.kind.as_str()).or_default() += 1;
    }
    for (k, n) in counts {
        f.insert(crate::policy::evidence_fact(k), FactValue::Int(n));
    }
    for v in latest_per_kind(&results.verifications, s)
        .into_iter()
        .filter(|r| !oversized.contains(&r.digest))
    {
        f.insert(
            crate::policy::verification_fact(&v.kind),
            FactValue::Text(v.outcome.clone()),
        );
    }
    for v in latest_per_kind(&results.evaluations, s)
        .into_iter()
        .filter(|r| !oversized.contains(&r.digest))
    {
        f.insert(
            crate::policy::evaluation_fact(&v.kind),
            FactValue::Text(v.outcome.clone()),
        );
    }
}

/// Normalized policy facts for the subject, without producer attribution.
///
/// Kept for API compatibility. Since 0.1.1 it never lets an extension fact displace a runtime
/// fact (reserved prefixes are dropped, runtime facts are inserted last) and drops facts that two
/// results produce; it cannot check producer ownership, so the runtime uses
/// [`normalize_owned`].
#[deprecated(
    since = "0.1.1",
    note = "use normalize_owned, which checks fact ownership"
)]
pub fn normalize(results: &PackResults, s: &Subject) -> Facts {
    let mut f = Facts::new();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut collided = BTreeSet::new();
    let produced = latest_per_kind(&results.verifications, s)
        .into_iter()
        .chain(latest_per_kind(&results.evaluations, s));
    for (i, r) in produced.enumerate() {
        for (k, v) in r.facts.iter().filter(|(k, _)| !names::is_reserved_fact(k)) {
            match seen.get(k) {
                Some(&j) if j != i => {
                    collided.insert(k.clone());
                }
                _ => {
                    seen.insert(k.clone(), i);
                    f.insert(k.clone(), v.clone());
                }
            }
        }
    }
    for k in collided {
        f.remove(&k);
    }
    insert_runtime_facts(&mut f, results, s, &BTreeSet::new());
    f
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
        }
    }

    #[test]
    fn binding_requires_exact_generation_and_candidate() {
        let s = Subject {
            generation: 2,
            candidate: d(1),
        };
        assert!(bound(&r("k.v", 2, 1, 1, "PASS"), &s));
        assert!(!bound(&r("k.v", 1, 1, 1, "PASS"), &s));
        assert!(!bound(&r("k.v", 2, 9, 1, "PASS"), &s));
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
        };
        let mut later = r("kv.expect", 2, 1, 5, "PASS");
        later
            .facts
            .insert("org.example.kv.count".into(), FactValue::Int(3));
        let producers: BTreeMap<Digest, String> =
            [(later.digest, "org.example.kv".to_string())].into();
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
        let n = normalize_owned(&results, &s, &["org.example.kv".into()], &producers);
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

    #[test]
    fn normalization_rejects_oversized_results_until_replaced() {
        let subject = Subject {
            generation: 1,
            candidate: d(1),
        };
        let owner = "org.example.kv".to_string();
        let registry = [owner.clone()];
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
        let mut producers = BTreeMap::from([
            (verification.digest, owner.clone()),
            (evaluation.digest, owner.clone()),
        ]);
        let mut results = PackResults {
            verifications: vec![r("kv.expect", 1, 1, 1, "FAIL"), verification],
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

        let mut replacement = r("kv.expect", 1, 1, 4, "PASS");
        let replacement_key = format!("{owner}.checked");
        replacement
            .facts
            .insert(replacement_key.clone(), FactValue::Bool(true));
        producers.insert(replacement.digest, owner);
        results.verifications.push(replacement);
        results.evaluations.push(r("kv.size", 1, 1, 5, "ALLOW"));
        let admitted = normalize_owned(&results, &subject, &registry, &producers);
        assert!(admitted.problems.is_empty());
        assert_eq!(admitted.facts.len(), 3);
        assert_eq!(admitted.facts[&replacement_key], FactValue::Bool(true));
    }

    /// 0.1.1 security fix: stored facts that are reserved, misattributed or produced twice are
    /// dropped and reported; runtime facts always win.
    #[test]
    fn normalization_refuses_forged_and_colliding_facts() {
        let s = Subject {
            generation: 1,
            candidate: d(1),
        };
        let reg: Vec<String> = vec!["org.a".into(), "org.a.sec".into(), "org.b".into()];
        let mut a = r("org.a.check", 1, 1, 1, "FAIL");
        for k in [
            "verification.org.b.check.status",
            "evidence.x.count",
            "org.a.sec.status",
            "org.a.shared",
        ] {
            a.facts.insert(k.into(), FactValue::Text("PASS".into()));
        }
        let mut a2 = r("org.a.other", 1, 1, 2, "PASS");
        a2.facts.insert("org.a.shared".into(), FactValue::Int(1));
        let b = r("org.b.check", 1, 1, 3, "FAIL");
        let mut legacy = r("org.c.check", 1, 1, 4, "PASS");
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
        #[allow(deprecated)]
        let legacy_f = normalize(&results, &s);
        assert_eq!(
            legacy_f["verification.org.b.check.status"],
            FactValue::Text("FAIL".into())
        );
        assert!(!legacy_f.contains_key("evidence.x.count"));
        assert!(!legacy_f.contains_key("org.a.shared"));
    }
}
