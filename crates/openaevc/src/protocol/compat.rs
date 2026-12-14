//! What protocol 0.2 adds to protocol-0.1 types, and the rules that follow (spec/versioning.md
//! AEVC-VER-0005..0007, ADR 0033).
//!
//! - An immutable object's `protocol_version` is decided by its content: `0.2.0` exactly when
//!   its kind is new in 0.2 or its body uses a field that 0.2 added; otherwise `0.1.0`. A
//!   0.1-representable object therefore has the same bytes, digest and signatures whichever
//!   party built it, and no content has two valid stamps.
//! - A request negotiated at 0.1 may not use a command, query or field added in 0.2, and its
//!   response never carries an object stamped above 0.1.
//!
//! The tables are checked against the frozen v0.1.0 schema (`schemas/json/v0.1/`) by
//! `tests/compat_tables.rs`.

use serde_json::Value;

use crate::protocol::{ObjectKind, ProtocolVersion, PROTOCOL_0_1, PROTOCOL_0_2};

/// Object kinds introduced by protocol 0.2.
pub const OBJECT_KINDS_0_2: &[ObjectKind] =
    &[ObjectKind::BlobManifest, ObjectKind::HostCallTranscript];

/// Fields 0.2 added to the bodies of 0.1 kinds, as paths from the body (`*`: every array item).
pub const OBJECT_FIELDS_0_2: &[(ObjectKind, &[&str])] = &[
    (
        ObjectKind::Candidate,
        &["effects", "*", "provenance", "host_call_transcript"],
    ),
    (
        ObjectKind::Candidate,
        &["effects", "*", "provenance", "legacy_external_apply"],
    ),
    (ObjectKind::EvaluationResult, &["baseline_context"]),
    (ObjectKind::EvaluationResult, &["provenance", "invocation"]),
    (ObjectKind::Evidence, &["origin"]),
    (ObjectKind::ExtensionManifest, &["fact_namespace"]),
    (ObjectKind::ExtensionManifest, &["operations"]),
    (ObjectKind::ExtensionManifest, &["verifier_traits"]),
    (
        ObjectKind::Observation,
        &["provenance", "host_call_transcript"],
    ),
    (
        ObjectKind::Observation,
        &["provenance", "legacy_external_apply"],
    ),
    (ObjectKind::PolicyDecision, &["baseline_context"]),
    (ObjectKind::PromotedPack, &["baseline_context"]),
    (ObjectKind::VerificationResult, &["baseline_context"]),
    (
        ObjectKind::VerificationResult,
        &["provenance", "invocation"],
    ),
    (ObjectKind::VerificationResult, &["remediation_subject"]),
];

/// Commands introduced by protocol 0.2.
pub const COMMANDS_0_2: &[&str] = &[
    "AbortUpload",
    "BeginUpload",
    "FinalizeUpload",
    "PutImmutableObjects",
    "PutStagedChunk",
];

/// Fields 0.2 added to 0.1 commands (dotted paths into nested types; `*`: every array item).
pub const COMMAND_FIELDS_0_2: &[(&str, &str)] = &[
    ("AppendObservation", "blob_ref"),
    ("CreateChangePack", "spec.baseline_context"),
    ("CreateRevisionPack", "spec.baseline_context"),
    ("RegisterEvidence", "payload_ref"),
    ("RegisterExtension", "approve_unconfined"),
    ("RegisterExtension", "legacy_external_apply"),
    ("ReopenChangePack", "baseline_context"),
    ("RunVerification", "rerun_of"),
    ("SubmitEffectProposal", "idempotency_key"),
];

/// Queries introduced by protocol 0.2.
pub const QUERIES_0_2: &[&str] = &[
    "CompareBaselines",
    "GetOperationStatus",
    "GetPackStatus",
    "GetProjectionHealth",
    "GetReceipt",
    "GetTranscript",
    "GetUpload",
    "ListBaselines",
    "ListChangePacks",
    "ListEventPage",
    "ListEvidenceReferences",
    "ListGenerations",
    "ListManifestChunks",
    "ListPackResults",
    "ListReceipts",
];

/// Fields 0.2 added to 0.1 queries.
pub const QUERY_FIELDS_0_2: &[(&str, &str)] = &[
    ("GetAffectedNodes", "limit"),
    ("GetAffectedNodes", "max_depth"),
    ("GetBaselineClosure", "after"),
    ("GetBaselineClosure", "limit"),
    ("GetDependencyClosure", "limit"),
    ("GetDependencyClosure", "max_depth"),
    ("GetObjectClosure", "after"),
    ("GetObjectClosure", "limit"),
    ("GetPackClosure", "after"),
    ("GetPackClosure", "limit"),
    ("ListExecutions", "after"),
    ("ListExecutions", "limit"),
    ("ListExecutions", "work_unit"),
];

fn present(v: &Value, path: &[&str]) -> bool {
    match path.split_first() {
        None => !v.is_null(),
        Some((&"*", rest)) => v
            .as_array()
            .is_some_and(|items| items.iter().any(|i| present(i, rest))),
        Some((key, rest)) => v.get(key).is_some_and(|x| present(x, rest)),
    }
}

/// Why an object of `kind` with `body` needs protocol 0.2, if it does.
pub fn object_feature_0_2(kind: ObjectKind, body: &Value) -> Option<String> {
    if OBJECT_KINDS_0_2.contains(&kind) {
        return Some(format!("kind {}", kind.as_str()));
    }
    OBJECT_FIELDS_0_2
        .iter()
        .find(|(k, path)| *k == kind && present(body, path))
        .map(|(k, path)| format!("field {} of {}", path.join("."), k.as_str()))
}

/// The one valid `protocol_version` of an object with this content (AEVC-VER-0005).
pub fn object_version(kind: ObjectKind, body: &Value) -> ProtocolVersion {
    if object_feature_0_2(kind, body).is_some() {
        PROTOCOL_0_2
    } else {
        PROTOCOL_0_1
    }
}

fn request_feature_0_2(
    request: &Value,
    variants: &[&str],
    fields: &[(&str, &str)],
    what: &str,
) -> Option<String> {
    let t = request.get("type")?.as_str()?;
    if variants.contains(&t) {
        return Some(format!("{what} {t}"));
    }
    fields
        .iter()
        .find(|(v, f)| *v == t && present(request, &f.split('.').collect::<Vec<_>>()))
        .map(|(v, f)| format!("field {f} of {what} {v}"))
}

/// Why a command (its JSON form) needs protocol 0.2, if it does.
pub fn command_feature_0_2(command: &Value) -> Option<String> {
    request_feature_0_2(command, COMMANDS_0_2, COMMAND_FIELDS_0_2, "command")
}

/// Why a query (its JSON form) needs protocol 0.2, if it does.
pub fn query_feature_0_2(query: &Value) -> Option<String> {
    request_feature_0_2(query, QUERIES_0_2, QUERY_FIELDS_0_2, "query")
}

/// The first immutable object in a query result stamped above `version`, as
/// `(digest, stamp)`. Objects appear in results as `{digest, envelope, canonical}`.
pub fn object_above(result: &Value, version: ProtocolVersion) -> Option<(String, String)> {
    match result {
        Value::Array(items) => items.iter().find_map(|i| object_above(i, version)),
        Value::Object(m) => {
            let stamp = m
                .get("envelope")
                .and_then(|e| e.get("protocol_version"))
                .and_then(Value::as_str);
            if let Some(s) = stamp {
                if s.parse::<ProtocolVersion>().map_or(true, |p| p > version) {
                    let digest = m.get("digest").and_then(Value::as_str).unwrap_or("?");
                    return Some((digest.to_owned(), s.to_owned()));
                }
            }
            m.values().find_map(|v| object_above(v, version))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn content_decides_the_stamp() {
        let ev = json!({"subject": "x", "payload": "y"});
        assert_eq!(object_version(ObjectKind::Evidence, &ev), PROTOCOL_0_1);
        let mut v2 = ev.clone();
        v2["origin"] = json!("CLIENT");
        assert_eq!(object_version(ObjectKind::Evidence, &v2), PROTOCOL_0_2);
        let cand = json!({"effects": [{"provenance": {}}, {"provenance": {"legacy_external_apply": true}}]});
        assert_eq!(object_version(ObjectKind::Candidate, &cand), PROTOCOL_0_2);
        assert_eq!(
            object_version(
                ObjectKind::Candidate,
                &json!({"effects": [{"provenance": {}}]})
            ),
            PROTOCOL_0_1
        );
        assert_eq!(
            object_version(ObjectKind::BlobManifest, &json!({})),
            PROTOCOL_0_2
        );
    }

    #[test]
    fn requests_name_their_0_2_feature() {
        assert_eq!(
            command_feature_0_2(&json!({"type": "RunVerification", "rerun_of": "inv"})).as_deref(),
            Some("field rerun_of of command RunVerification")
        );
        assert_eq!(
            command_feature_0_2(&json!({"type": "RunVerification"})),
            None
        );
        assert_eq!(
            query_feature_0_2(&json!({"type": "ListPackResults"})).as_deref(),
            Some("query ListPackResults")
        );
    }

    #[test]
    fn finds_objects_stamped_above_the_request_version() {
        let r = json!({"objects": [
            {"digest": "a", "envelope": {"protocol_version": "0.1.0"}},
            {"digest": "b", "envelope": {"protocol_version": "0.2.0"}}
        ]});
        assert_eq!(
            object_above(&r, PROTOCOL_0_1),
            Some(("b".into(), "0.2.0".into()))
        );
        assert_eq!(object_above(&r, PROTOCOL_0_2), None);
    }
}
