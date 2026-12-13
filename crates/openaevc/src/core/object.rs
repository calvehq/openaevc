//! Immutable object envelopes: building, signing, strict decoding and closure references
//! (spec/object-model.md).

use std::sync::Arc;

use crate::crypto::{Domain, Signer};
use crate::protocol::{
    err, Baseline, Candidate, Digest, ErrorCode, EvaluationResult, Evidence, ExtensionManifest,
    JournalCheckpoint, ObjectEnvelope, ObjectKind, Observation, PolicyDecision, PolicyDocument,
    PromotedPack, PromotionRecord, ProtocolError, Receipt, Revocation, SignedGrant,
    VerificationResult, SUPPORTED_PROTOCOL,
};
use serde::de::DeserializeOwned;
use serde::Serialize;

/// A validated immutable object: its envelope, exact canonical bytes and digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImmutableObject {
    envelope: ObjectEnvelope,
    bytes: Arc<[u8]>,
    digest: Digest,
}

/// Digest that object signatures cover: SHA-256 of the canonical envelope with `signatures`
/// omitted. Each signature is over the 32 raw digest bytes in the `object` domain, so adding or
/// removing a signature never changes what the other signatures cover (spec/object-model.md).
pub fn signing_digest(env: &ObjectEnvelope) -> Result<Digest, ProtocolError> {
    let mut unsigned = env.clone();
    unsigned.signatures.clear();
    crate::crypto::digest_of(&unsigned)
}

/// Adds `signer`'s signature over the envelope's signing digest, replacing any earlier
/// signature by the same key (at most one signature per key, AEVC-OBJ-0006).
pub fn sign_envelope(
    mut env: ObjectEnvelope,
    signer: &dyn Signer,
) -> Result<ObjectEnvelope, ProtocolError> {
    let d = signing_digest(&env)?;
    let entry = crate::crypto::sign_entry(signer, Domain::Object, d.as_bytes());
    env.signatures.retain(|s| s.public_key != entry.public_key);
    env.signatures.push(entry);
    env.signatures.sort();
    Ok(env)
}

fn strict<T: Serialize + DeserializeOwned>(v: &serde_json::Value) -> Result<T, ProtocolError> {
    crate::canonical::from_value(v.clone())
        .map_err(|e| ProtocolError::new(ErrorCode::InvalidArgument, format!("object body: {e}")))
}

/// `strict::<Blob>` without copying the data, which for a chunk is megabytes. A Blob has
/// exactly two required fields, so the strict round trip holds exactly when the body has the
/// keys `media_type` and `data` and nothing else, both are strings, and `data` decodes. The
/// unpadded base64url decoder accepts only the canonical spelling, so decoding is the
/// round-trip check. `data` is decoded slice by slice into a fixed buffer.
fn blob_body(v: &serde_json::Value) -> Result<(), ProtocolError> {
    use base64::Engine;
    use serde_json::Value;
    let bad = |m: &str| ProtocolError::new(ErrorCode::InvalidArgument, format!("object body: {m}"));
    let o = v
        .as_object()
        .ok_or_else(|| bad("a blob body is an object"))?;
    let (Some(Value::String(_)), Some(Value::String(data)), 2) =
        (o.get("media_type"), o.get("data"), o.len())
    else {
        return Err(bad(
            "a blob body has exactly the string fields media_type and data",
        ));
    };
    // 64 KiB of text per slice: a multiple of 4, so every slice but the last decodes alone.
    let mut buf = [0u8; 49_152];
    for part in data.as_bytes().chunks(65_536) {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode_slice(part, &mut buf)
            .map_err(|e| bad(&format!("data: {e}")))?;
    }
    Ok(())
}

/// Validates an envelope body against the schema of its kind.
pub fn validate_body(kind: ObjectKind, body: &serde_json::Value) -> Result<(), ProtocolError> {
    match kind {
        ObjectKind::Blob => blob_body(body),
        ObjectKind::CapabilityGrant => strict::<SignedGrant>(body).map(drop),
        ObjectKind::Revocation => strict::<Revocation>(body).map(drop),
        ObjectKind::PolicyDocument => strict::<PolicyDocument>(body).map(drop),
        ObjectKind::PolicyDecision => strict::<PolicyDecision>(body).map(drop),
        ObjectKind::ExtensionManifest => strict::<ExtensionManifest>(body).map(drop),
        ObjectKind::Candidate => strict::<Candidate>(body).map(drop),
        ObjectKind::Observation => strict::<Observation>(body).map(drop),
        ObjectKind::Evidence => strict::<Evidence>(body).map(drop),
        ObjectKind::VerificationResult => strict::<VerificationResult>(body).map(drop),
        ObjectKind::EvaluationResult => strict::<EvaluationResult>(body).map(drop),
        ObjectKind::PromotedPack => strict::<PromotedPack>(body).map(drop),
        ObjectKind::PromotionRecord => strict::<PromotionRecord>(body).map(drop),
        ObjectKind::Receipt => strict::<Receipt>(body).map(drop),
        ObjectKind::Baseline => strict::<Baseline>(body).map(drop),
        ObjectKind::JournalCheckpoint => strict::<JournalCheckpoint>(body).map(drop),
        ObjectKind::HostCallTranscript => {
            strict::<crate::protocol::HostCallTranscript>(body)?.validate()
        }
        ObjectKind::BlobManifest => strict::<crate::protocol::BlobManifest>(body)?.validate(),
    }
}

impl ImmutableObject {
    /// Validates and canonically encodes an envelope.
    pub fn build(envelope: ObjectEnvelope) -> Result<Self, ProtocolError> {
        Self::validate(&envelope)?;
        let bytes: Arc<[u8]> = crate::canonical::to_canonical(&envelope)?.into();
        let digest = crate::crypto::sha256(&bytes);
        Ok(Self {
            envelope,
            bytes,
            digest,
        })
    }

    /// Strictly decodes canonical bytes. When `expected` is given the digest must match
    /// (`DIGEST_MISMATCH`), before any other interpretation of the bytes.
    pub fn from_bytes(bytes: &[u8], expected: Option<Digest>) -> Result<Self, ProtocolError> {
        let digest = crate::crypto::sha256(bytes);
        if let Some(exp) = expected {
            if exp != digest {
                return Err(ProtocolError::new(
                    ErrorCode::DigestMismatch,
                    format!("bytes hash to {digest}, expected {exp}"),
                ));
            }
        }
        let envelope: ObjectEnvelope = crate::canonical::from_canonical(bytes)?;
        Self::validate(&envelope)?;
        Ok(Self {
            envelope,
            bytes: bytes.into(),
            digest,
        })
    }

    fn validate(env: &ObjectEnvelope) -> Result<(), ProtocolError> {
        if !SUPPORTED_PROTOCOL.contains(env.protocol_version) {
            return Err(ProtocolError::new(
                ErrorCode::ProtocolVersionUnsupported,
                format!(
                    "object protocol version {} is not supported",
                    env.protocol_version
                ),
            ));
        }
        validate_body(env.kind, &env.body)?;
        // One valid stamp per content (AEVC-VER-0005): a 0.1 stamp cannot carry 0.2 content, and
        // 0.1 content cannot gain a second identity under a 0.2 stamp.
        let required = crate::protocol::compat::object_version(env.kind, &env.body);
        if env.protocol_version != required {
            let why = crate::protocol::compat::object_feature_0_2(env.kind, &env.body).map_or_else(
                || "it uses only protocol 0.1 content".to_owned(),
                |f| format!("it uses {f}"),
            );
            return Err(err::encoding(format!(
                "a {} object must be stamped protocol {required}, not {}: {why}",
                env.kind.as_str(),
                env.protocol_version
            )));
        }
        if !env
            .signatures
            .windows(2)
            .all(|w| w[0].public_key < w[1].public_key)
        {
            return Err(err::encoding(
                "object signatures must be sorted by public key, one per key",
            ));
        }
        if !env.signatures.is_empty() {
            let d = signing_digest(env)?;
            for s in &env.signatures {
                crate::crypto::verify_entry(s, Domain::Object, d.as_bytes())?;
            }
        }
        Ok(())
    }

    pub fn envelope(&self) -> &ObjectEnvelope {
        &self.envelope
    }

    pub fn kind(&self) -> ObjectKind {
        self.envelope.kind
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn digest(&self) -> Digest {
        self.digest
    }

    /// Typed body.
    pub fn body<T: Serialize + DeserializeOwned>(&self) -> Result<T, ProtocolError> {
        strict(&self.envelope.body)
    }

    /// Digests of immutable objects this object requires for validation (its direct closure
    /// edges), deduplicated and sorted.
    pub fn references(&self) -> Result<Vec<Digest>, ProtocolError> {
        let mut out: Vec<Digest> = match self.kind() {
            ObjectKind::Blob
            | ObjectKind::PolicyDocument
            | ObjectKind::ExtensionManifest
            | ObjectKind::Receipt
            | ObjectKind::JournalCheckpoint => vec![],
            ObjectKind::BlobManifest => self.body::<crate::protocol::BlobManifest>()?.chunks,
            ObjectKind::HostCallTranscript => self
                .body::<crate::protocol::HostCallTranscript>()?
                .content_refs()
                .into_iter()
                .map(|(_, d)| d)
                .collect(),
            ObjectKind::CapabilityGrant => self
                .body::<SignedGrant>()?
                .body
                .parent
                .into_iter()
                .collect(),
            ObjectKind::Revocation => vec![self.body::<Revocation>()?.grant_digest],
            ObjectKind::PolicyDecision => self.body::<PolicyDecision>()?.policies,
            ObjectKind::Candidate => {
                let c: Candidate = self.body()?;
                c.effects
                    .iter()
                    .flat_map(|e| {
                        let p = &e.provenance;
                        p.grants
                            .iter()
                            .chain(&p.inputs)
                            .copied()
                            .chain(p.extension.as_ref().map(|x| x.manifest_digest))
                            .chain(p.host_call_transcript)
                    })
                    .collect()
            }
            ObjectKind::Observation => {
                let o: Observation = self.body()?;
                let p = o.provenance;
                o.blob
                    .into_iter()
                    .chain(p.grants)
                    .chain(p.inputs)
                    .chain(p.extension.map(|x| x.manifest_digest))
                    .collect()
            }
            ObjectKind::Evidence => {
                let e: Evidence = self.body()?;
                std::iter::once(e.payload)
                    .chain(e.extension.map(|x| x.manifest_digest))
                    .collect()
            }
            ObjectKind::VerificationResult => {
                let v: VerificationResult = self.body()?;
                v.evidence
                    .into_iter()
                    .chain(v.extension.map(|x| x.manifest_digest))
                    .collect()
            }
            ObjectKind::EvaluationResult => {
                let v: EvaluationResult = self.body()?;
                v.inputs
                    .into_iter()
                    .chain(v.extension.map(|x| x.manifest_digest))
                    .collect()
            }
            ObjectKind::PromotionRecord => vec![self.body::<PromotionRecord>()?.policy_decision],
            ObjectKind::PromotedPack => {
                let p: PromotedPack = self.body()?;
                let mut v = vec![p.candidate, p.promotion_record];
                v.extend(p.dependencies);
                v.extend(p.revision.map(|r| r.targets).unwrap_or_default());
                v.extend(p.verifications);
                v.extend(p.evaluations);
                v.extend(p.evidence);
                v.extend(p.policy_decisions);
                v.extend(p.extensions.into_iter().map(|x| x.manifest_digest));
                v
            }
            ObjectKind::Baseline => {
                let b: Baseline = self.body()?;
                b.members.into_iter().chain(b.policies).collect()
            }
        };
        out.sort();
        out.dedup();
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SigningKey;
    use crate::protocol::{ErrorCode, ObjectKind};
    use serde_json::json;

    proptest::proptest! {
        /// The copy-free Blob check accepts exactly what the strict typed round trip accepts.
        #[test]
        fn blob_body_agrees_with_the_strict_round_trip(
            data in proptest::collection::vec(proptest::num::u8::ANY, 0..200_000),
            cut in 0usize..8,
            tail in "[A-Za-z0-9_=+/ -]{0,3}",
            extra in proptest::bool::ANY,
            media in proptest::bool::ANY,
        ) {
            let mut text = crate::protocol::b64::encode(&data);
            text.truncate(text.len().saturating_sub(cut));
            text.push_str(&tail);
            let mut body = json!({"data": text});
            if media {
                body["media_type"] = json!("application/octet-stream");
            }
            if extra {
                body["size"] = json!(1);
            }
            proptest::prop_assert_eq!(
                blob_body(&body).is_ok(),
                strict::<crate::protocol::Blob>(&body).is_ok(),
                "{}", body
            );
        }
    }

    fn env(kind: ObjectKind, body: serde_json::Value) -> ObjectEnvelope {
        ObjectEnvelope {
            kind,
            protocol_version: crate::protocol::compat::object_version(kind, &body),
            namespace: "ns_agjdus24nvyadaareizuivlgo4".parse().unwrap(),
            id: None,
            created_seq: 1,
            creator: "pri_agjdus24nvyadaareizuivlgo4".parse().unwrap(),
            body,
            signatures: vec![],
        }
    }

    fn blob() -> ObjectEnvelope {
        env(
            ObjectKind::Blob,
            json!({"media_type": "text/plain", "data": "aGk"}),
        )
    }

    #[test]
    fn digest_is_sha256_of_canonical_bytes() {
        let o = ImmutableObject::build(blob()).unwrap();
        assert_eq!(o.digest(), crate::crypto::sha256(o.bytes()));
        let again = ImmutableObject::from_bytes(o.bytes(), Some(o.digest())).unwrap();
        assert_eq!(again.envelope(), o.envelope());
    }

    #[test]
    fn from_bytes_rejects_digest_mismatch() {
        let o = ImmutableObject::build(blob()).unwrap();
        let wrong = crate::crypto::sha256(b"other");
        assert_eq!(
            ImmutableObject::from_bytes(o.bytes(), Some(wrong))
                .unwrap_err()
                .code,
            ErrorCode::DigestMismatch
        );
    }

    #[test]
    fn body_must_match_kind_schema() {
        let bad = env(ObjectKind::Blob, json!({"media_type": "text/plain"}));
        assert_eq!(
            ImmutableObject::build(bad).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
        let extra = env(
            ObjectKind::Blob,
            json!({"media_type": "a", "data": "aGk", "x": 1}),
        );
        assert!(ImmutableObject::build(extra).is_err());
    }

    #[test]
    fn the_stamp_is_decided_by_content() {
        let mut e = blob();
        e.protocol_version = crate::protocol::PROTOCOL_0_2;
        let err = ImmutableObject::build(e).unwrap_err();
        assert_eq!(err.code, ErrorCode::CanonicalEncodingError, "{err}");
        assert!(
            err.message.contains("must be stamped protocol 0.1.0"),
            "{err}"
        );
        let manifest = json!({"total_length": 1, "chunk_size": 65_536, "chunks": [crate::crypto::sha256(b"x")], "content_digest": crate::crypto::sha256(b"x")});
        let mut m = env(ObjectKind::BlobManifest, manifest);
        assert_eq!(m.protocol_version, crate::protocol::PROTOCOL_0_2);
        m.protocol_version = crate::protocol::PROTOCOL_0_1;
        let err = ImmutableObject::build(m).unwrap_err();
        assert!(err.message.contains("kind blob_manifest"), "{err}");
    }

    #[test]
    fn unsupported_protocol_version_rejected() {
        let mut e = blob();
        e.protocol_version = crate::protocol::ProtocolVersion::new(9, 0, 0);
        assert_eq!(
            ImmutableObject::build(e).unwrap_err().code,
            ErrorCode::ProtocolVersionUnsupported
        );
    }

    #[test]
    fn signatures_cover_signing_digest_and_are_verified() {
        let key = SigningKey::generate();
        let signed = sign_envelope(blob(), &key).unwrap();
        let o = ImmutableObject::build(signed.clone()).unwrap();
        assert_eq!(o.envelope().signatures.len(), 1);
        assert_eq!(
            signing_digest(o.envelope()).unwrap(),
            signing_digest(&blob()).unwrap()
        );
        // Tamper: signature from another envelope.
        let mut forged = signed;
        forged.created_seq = 2;
        assert_eq!(
            ImmutableObject::build(forged).unwrap_err().code,
            ErrorCode::Unauthorized
        );
    }

    #[test]
    fn signature_set_changes_object_identity_but_not_signing_digest() {
        let (a, b) = (
            SigningKey::from_seed([1; 32]),
            SigningKey::from_seed([2; 32]),
        );
        let one = ImmutableObject::build(sign_envelope(blob(), &a).unwrap()).unwrap();
        let ab = sign_envelope(sign_envelope(blob(), &a).unwrap(), &b).unwrap();
        let ba = sign_envelope(sign_envelope(blob(), &b).unwrap(), &a).unwrap();
        // Signing order does not matter: the list is canonical.
        assert_eq!(ab, ba);
        let two = ImmutableObject::build(ab.clone()).unwrap();
        assert_ne!(one.digest(), two.digest());
        assert_eq!(
            signing_digest(one.envelope()).unwrap(),
            signing_digest(two.envelope()).unwrap()
        );
        // Re-signing with the same key is idempotent.
        assert_eq!(sign_envelope(ab.clone(), &a).unwrap(), ab);
        // Unsorted or duplicate-key lists are not canonical.
        let mut unsorted = ab.clone();
        unsorted.signatures.reverse();
        assert_eq!(
            ImmutableObject::build(unsorted).unwrap_err().code,
            ErrorCode::CanonicalEncodingError
        );
        let mut dup = ab;
        let mut again = dup.signatures[0].clone();
        again.signature = crate::crypto::sign_entry(&a, Domain::Object, b"other").signature;
        dup.signatures.insert(1, again);
        dup.signatures.sort();
        assert_eq!(
            ImmutableObject::build(dup).unwrap_err().code,
            ErrorCode::CanonicalEncodingError
        );
    }

    #[test]
    fn tampered_bytes_fail_closed() {
        let o = ImmutableObject::build(blob()).unwrap();
        let mut b = o.bytes().to_vec();
        let last = b.len() - 1;
        b[last] ^= 1;
        assert!(ImmutableObject::from_bytes(&b, None).is_err());
    }

    #[test]
    fn references_follow_kind() {
        let d = crate::crypto::sha256(b"x");
        let rec = env(
            ObjectKind::PromotionRecord,
            json!({
                "id": "pro_agjdus24nvyadaareizuivlgo4",
                "pack": "cpk_agjdus24nvyadaareizuivlgo4",
                "generation": 1,
                "candidate": d.to_string(),
                "policy_decision": d.to_string(),
                "promoted_by": "pri_agjdus24nvyadaareizuivlgo4",
                "promoted_at": "2024-01-01T00:00:00.000000000Z",
                "request_id": "req_agjdus24nvyadaareizuivlgo4"
            }),
        );
        let o = ImmutableObject::build(rec).unwrap();
        assert_eq!(o.references().unwrap(), vec![d]);
        assert!(ImmutableObject::build(blob())
            .unwrap()
            .references()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn typed_body_accessor() {
        let o = ImmutableObject::build(blob()).unwrap();
        let b: crate::protocol::Blob = o.body().unwrap();
        assert_eq!(b.data, b"hi");
    }
}
