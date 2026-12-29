//! CORE profile: canonical encoding, identity, digests, signatures, errors, versions — all
//! observed through the public API.

use openaevc::protocol::*;
use openaevc_sdk::{OpenAevcClient, TypedClient};
use serde_json::{json, Value};

use crate::ctx::{ensure, expect_code, fixtures, unhex, Check, Ctx};
use crate::CaseResult;

async fn import(
    cx: &Ctx,
    ns: &crate::ctx::Ns,
    digest: Digest,
    bytes: Vec<u8>,
) -> Result<CommandReceipt, ProtocolError> {
    let env = cx
        .envelope_value(
            &ns.root_key,
            ns.root_id,
            Some(ns.id),
            Command::PutImmutableObject {
                digest,
                bytes: vec![],
            },
        )
        .map_err(err::internal)?;
    cx.target.put_object_payload(env, digest, bytes).await
}

pub async fn objects_round_trip(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let f = fixtures("objects")?;
    for c in f["valid"].as_array().ok_or("fixtures")? {
        let bytes = unhex(c["cbor_hex"].as_str().ok_or("hex")?);
        let digest: Digest = c["digest"]
            .as_str()
            .ok_or("digest")?
            .parse()
            .map_err(|_| "digest")?;
        ensure(openaevc::crypto::sha256(&bytes) == digest, "fixture digest")?;
        if c["kind"] == "blob_manifest" {
            // Its golden chunks are not uploaded: the target must decode the manifest and
            // then refuse it for exactly those chunks, recording nothing (AEVC-XCH-0006).
            let e = expect_code(
                import(cx, &ns, digest, bytes).await,
                ErrorCode::ContentMissing,
            )?;
            let mut named = e.object_ids.clone();
            named.sort();
            let mut chunks: Vec<String> =
                serde_json::from_value(c["json"]["body"]["chunks"].clone())
                    .map_err(|e| e.to_string())?;
            chunks.sort();
            chunks.dedup();
            ensure(
                named == chunks,
                format!("{}: CONTENT_MISSING must name the chunks", c["name"]),
            )?;
            continue;
        }
        import(cx, &ns, digest, bytes.clone()).await.c()?;
        let back = ns.root.get_object(digest).await.c()?;
        ensure(
            back.bytes() == bytes.as_slice(),
            format!("{}: object bytes changed", c["name"]),
        )?;
        // Re-import of a present object is a no-op.
        import(cx, &ns, digest, bytes).await.c()?;
    }
    let events = cx.events(&ns.root).await?;
    ensure(
        events
            .iter()
            .any(|e| e.kind == "object.imported" && e.body["already_present"] == true),
        "re-import must be recorded as a no-op",
    )
}

pub async fn objects_invalid_rejected(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let f = fixtures("objects")?;
    for c in f["invalid"].as_array().ok_or("fixtures")? {
        let bytes = unhex(c["cbor_hex"].as_str().ok_or("hex")?);
        let digest = match c.get("digest").and_then(Value::as_str) {
            Some(d) => d.parse().map_err(|_| "digest")?,
            None => openaevc::crypto::sha256(&bytes),
        };
        let want: ErrorCode =
            serde_json::from_value(c["error"].clone()).map_err(|e| e.to_string())?;
        expect_code(import(cx, &ns, digest, bytes).await, want)
            .map_err(|e| format!("{}: {e}", c["name"]))?;
    }
    // Every non-canonical encoding of the golden set is refused by the target's decoder.
    for c in fixtures("values")?["invalid_cbor"]
        .as_array()
        .ok_or("fixtures")?
    {
        let bytes = unhex(c["cbor_hex"].as_str().ok_or("hex")?);
        expect_code(
            import(cx, &ns, openaevc::crypto::sha256(&bytes), bytes).await,
            ErrorCode::CanonicalEncodingError,
        )
        .map_err(|e| format!("invalid CBOR {}: {e}", c["name"]))?;
    }
    Ok(())
}

/// Object identity covers the signature set; every signature covers the same signing digest.
pub async fn signature_identity(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let f = fixtures("objects")?;
    let two = f["valid"]
        .as_array()
        .ok_or("fixtures")?
        .iter()
        .find(|c| c["name"] == "blob_two_signatures")
        .ok_or("blob_two_signatures fixture")?;
    let mut unsigned = two["json"].clone();
    let sigs = unsigned
        .as_object_mut()
        .ok_or("object")?
        .remove("signatures")
        .and_then(|s| s.as_array().cloned())
        .ok_or("signatures")?;
    let enc = |v: &Value| openaevc::canonical::encode(v).map_err(|e| e.to_string());
    ensure(
        openaevc::crypto::sha256(&enc(&unsigned)?).to_string() == two["signing_digest"],
        "signing digest is SHA-256 of the envelope without signatures",
    )?;
    // Every subset of a valid signature set is a valid, distinct object.
    let mut one = unsigned.clone();
    one["signatures"] = json!([sigs[0]]);
    let mut seen = std::collections::BTreeSet::new();
    for v in [unsigned.clone(), one, two["json"].clone()] {
        let bytes = enc(&v)?;
        let digest = openaevc::crypto::sha256(&bytes);
        import(cx, &ns, digest, bytes.clone()).await.c()?;
        let back = ns.root.get_object(digest).await.c()?;
        ensure(back.bytes() == bytes.as_slice(), "object bytes changed")?;
        ensure(
            seen.insert(digest),
            "signature sets must yield distinct object digests",
        )?;
    }
    // Signing order has no effect: only the canonical (sorted) order is accepted.
    let mut reversed = two["json"].clone();
    reversed["signatures"] = json!(sigs.iter().rev().collect::<Vec<_>>());
    let bytes = enc(&reversed)?;
    expect_code(
        import(cx, &ns, openaevc::crypto::sha256(&bytes), bytes).await,
        ErrorCode::CanonicalEncodingError,
    )
    .map(drop)
}

pub async fn envelope_data_model(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let cases = [
        json!({"type": "CreateChangePack", "spec": {"metadata": {"org.x.n": 1.5}}}),
        json!({"type": "CreateChangePack", "spec": {"intent": null}}),
        json!({"type": "CreateChangePack", "spec": {"metadata": {"org.x.n": 9007199254740992u64}}}),
    ];
    for body in cases {
        let v = cx.signed_value(&ns.root_key, ns.root_id, Some(ns.id), body.clone(), |_| {});
        let e = cx.target.command_value(v).await;
        match e {
            Err(e)
                if matches!(
                    e.code,
                    ErrorCode::CanonicalEncodingError | ErrorCode::InvalidArgument
                ) => {}
            other => return Err(format!("{body}: expected rejection, got {other:?}")),
        }
    }
    Ok(())
}

pub async fn key_order(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let v = cx.signed_value(
        &ns.root_key,
        ns.root_id,
        Some(ns.id),
        json!({"type": "CreateChangePack", "spec": {}}),
        |_| {},
    );
    // Re-order keys; the canonical encoding (and so the signature) is unaffected.
    let mut reversed = serde_json::Map::new();
    for (k, val) in v.as_object().ok_or("object")?.iter().rev() {
        reversed.insert(k.clone(), val.clone());
    }
    cx.target
        .command_value(Value::Object(reversed))
        .await
        .c()
        .map(drop)
}

pub async fn text_byte_exact(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let (nfc, nfd) = ("\u{e9}", "e\u{301}");
    let spec = PackSpec {
        metadata: [
            ("org.x.nfc".to_string(), json!(nfc)),
            ("org.x.nfd".to_string(), json!(nfd)),
        ]
        .into_iter()
        .collect(),
        ..Default::default()
    };
    let pack = ns.root.create_change_pack(spec).await.c()?;
    let p = ns.root.get_change_pack(pack).await.c()?;
    ensure(
        p.metadata["org.x.nfc"] == json!(nfc) && p.metadata["org.x.nfd"] == json!(nfd),
        "text must not be normalized",
    )
}

pub async fn identifiers(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let upper = pack.to_string().to_uppercase().replacen("CPK_", "cpk_", 1);
    let v = cx.signed_value(
        &ns.root_key,
        ns.root_id,
        Some(ns.id),
        json!({"type": "GetChangePack", "pack": upper}),
        |_| {},
    );
    let got = cx.target.query_value(v).await.c()?;
    ensure(
        got["id"] == json!(pack.to_string()),
        "identifiers must be accepted case-insensitively and emitted lowercase",
    )?;
    for bad in [
        "cpk_short",
        "xyz_agjdus24nvyadaareizuivlgo4",
        "cpk_aaaaaaaaaaaaaaaaaaaaaaaaaa",
    ] {
        let v = cx.signed_value(
            &ns.root_key,
            ns.root_id,
            Some(ns.id),
            json!({"type": "GetChangePack", "pack": bad}),
            |_| {},
        );
        expect_code(cx.target.query_value(v).await, ErrorCode::InvalidArgument)
            .map_err(|e| format!("{bad}: {e}"))?;
    }
    Ok(())
}

pub async fn signatures(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let body = json!({"type": "GetNamespace"});
    // Wrong domain.
    let mut v = cx.signed_value(&ns.root_key, ns.root_id, Some(ns.id), body.clone(), |_| {});
    let mut unsigned = v.clone();
    unsigned
        .as_object_mut()
        .ok_or("object")?
        .remove("signature");
    use openaevc::crypto::Signer;
    let msg = openaevc::canonical::encode(&unsigned).map_err(|e| e.to_string())?;
    v["signature"] = json!(ns
        .root_key
        .sign(openaevc::crypto::Domain::Grant, &msg)
        .to_string());
    expect_code(cx.target.query_value(v).await, ErrorCode::Unauthorized)?;
    // Malformed signature.
    let mut v = cx.signed_value(&ns.root_key, ns.root_id, Some(ns.id), body.clone(), |_| {});
    v["signature"] = json!("AAAA");
    let r = cx.target.query_value(v).await;
    ensure(
        matches!(&r, Err(e) if matches!(e.code, ErrorCode::Unauthorized | ErrorCode::InvalidArgument)),
        format!("malformed signature accepted: {r:?}"),
    )?;
    // Non-canonical S (S + L) of an otherwise valid signature: strict verification refuses it.
    let v = cx.signed_value(&ns.root_key, ns.root_id, Some(ns.id), body.clone(), |_| {});
    let sig: openaevc::protocol::Signature = v["signature"]
        .as_str()
        .ok_or("signature")?
        .parse()
        .map_err(|_| "signature")?;
    let l: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut high = *sig.as_bytes();
    let mut carry = 0u16;
    for i in 0..32 {
        let x = high[32 + i] as u16 + l[i] as u16 + carry;
        high[32 + i] = x as u8;
        carry = x >> 8;
    }
    let mut v = v;
    v["signature"] = json!(openaevc::protocol::b64::encode(&high));
    expect_code(cx.target.query_value(v).await, ErrorCode::Unauthorized)?;
    // A principal registered with a small-order key must never authenticate with the
    // universal forgery (R = identity, S = 0).
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let weak = ns
        .root
        .register_principal(NewPrincipal {
            kind: PrincipalKind::Key,
            public_key: Some(PublicKey::from_bytes(identity)),
            linked_to: None,
            attributes: Default::default(),
        })
        .await;
    if let Ok(weak) = weak {
        let mut forged = [0u8; 64];
        forged[0] = 1;
        let mut v = cx.signed_value(&ns.root_key, weak, Some(ns.id), body.clone(), |_| {});
        v["signature"] = json!(openaevc::protocol::b64::encode(&forged));
        expect_code(cx.target.query_value(v).await, ErrorCode::Unauthorized)?;
    }
    // Another key.
    let other = openaevc::crypto::SigningKey::generate();
    let v = cx.signed_value(&other, ns.root_id, Some(ns.id), body, |_| {});
    expect_code(cx.target.query_value(v).await, ErrorCode::Unauthorized).map(drop)
}

pub async fn errors(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let m = cx.member(&ns).await?;
    let e = expect_code(
        m.client.create_change_pack(PackSpec::default()).await,
        ErrorCode::Forbidden,
    )?;
    ensure(
        e.category == ErrorCategory::Authority && !e.retryable,
        "error category/retryability",
    )?;
    ensure(
        e.missing_action.as_deref() == Some("changepack.create"),
        "missing_action must name the action",
    )?;
    // A failed command leaves no state behind.
    let before = cx.events(&ns.root).await?.len();
    let bogus = openaevc::crypto::sha256(b"conformance-missing");
    expect_code(
        ns.root.create_baseline(vec![bogus], vec![]).await,
        ErrorCode::NotFound,
    )?;
    ensure(
        cx.events(&ns.root).await?.len() == before,
        "failed command must not append events",
    )?;
    // Diagnostics must not leak storage internals or key material.
    let seed_hex: String = ns
        .root_key
        .seed()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let probes = [
        ns.root
            .command(Command::RegisterExtension {
                entrypoint: "missing".into(),
                artifact_digest: bogus,
                approved_host_capabilities: vec![],
                legacy_external_apply: false,
                approve_unconfined: true,
            })
            .await
            .err(),
        ns.root.get_object(bogus).await.err(),
        Some(e),
    ];
    for p in probes.into_iter().flatten() {
        let m = p.message.to_lowercase();
        ensure(
            !m.contains("select ")
                && !m.contains("sqlite")
                && !m.contains(&seed_hex)
                && !m.contains("/tmp/"),
            format!("error leaks internals: {}", p.message),
        )?;
    }
    Ok(())
}

pub async fn versioning(cx: &Ctx) -> CaseResult {
    let info = cx.target.info().await.c()?;
    ensure(
        info.protocol.contains(PROTOCOL_VERSION) && info.contract.contains(CONTRACT_VERSION),
        "info must list supported ranges",
    )?;
    ensure(
        SUPPORTED_PROTOCOL.negotiate(&info.protocol) == Some(PROTOCOL_VERSION),
        "negotiation must select the highest common version",
    )?;
    let ns = cx.namespace().await?;
    let v = cx.signed_value(
        &ns.root_key,
        ns.root_id,
        Some(ns.id),
        json!({"type": "GetNamespace"}),
        |v| v["protocol_version"] = json!("9.0.0"),
    );
    expect_code(
        cx.target.query_value(v).await,
        ErrorCode::ProtocolVersionUnsupported,
    )
    .map(drop)
}

pub async fn ordering(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let r = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    ns.root.get_change_pack(r).await.c()?;
    let events = cx.events(&ns.root).await?;
    ensure(
        events
            .windows(2)
            .all(|w| w[1].sequence == w[0].sequence + 1),
        "sequences must be gap-free and increasing",
    )?;
    let receipt = ns
        .root
        .command(Command::CreateChangePack {
            spec: PackSpec::default(),
        })
        .await
        .c()?;
    let obj = ns.root.get_object(receipt.receipt).await.c()?;
    let body: Receipt = obj.body().c()?;
    let text = body.completed_at.to_string();
    ensure(
        text.len() == 30 && text.ends_with('Z'),
        format!("object timestamps must use nine fraction digits: {text}"),
    )
}

/// AEVC-VER-0006/0007: a request sent at protocol 0.1 is served with 0.1 meaning. A 0.2
/// command, query or field is refused, and so is a result that would carry an object stamped
/// 0.2; a 0.1 object is returned unchanged.
pub async fn version_0_1_requests(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let at_0_1 = |body: Value| {
        cx.signed_value(&ns.root_key, ns.root_id, Some(ns.id), body, |v| {
            v["protocol_version"] = json!("0.1.0")
        })
    };
    // A 0.1 request is accepted.
    cx.target
        .query_value(at_0_1(json!({"type": "GetNamespace"})))
        .await
        .c()?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let cand = ns.root.seal(pack, 1).await.c()?;
    // 0.2 query, 0.2 field of a 0.1 query, 0.2 field of a 0.1 command.
    for (what, body, command) in [
        (
            "0.2 query",
            json!({"type": "GetPackStatus", "pack": pack}),
            false,
        ),
        (
            "0.2 field",
            json!({"type": "ListExecutions", "limit": 1}),
            false,
        ),
        (
            "0.2 command field",
            json!({"type": "RunVerification", "pack": pack, "generation": 1, "verifier": "org.x.v", "evidence": [], "rerun_of": "inv"}),
            true,
        ),
    ] {
        let r = if command {
            cx.target.command_value(at_0_1(body)).await.map(drop)
        } else {
            cx.target.query_value(at_0_1(body)).await.map(drop)
        };
        expect_code(r, ErrorCode::ProtocolVersionUnsupported)
            .map_err(|e| format!("{what}: {e}"))?;
    }
    // A 0.1 object comes back unchanged.
    let o = cx
        .target
        .query_value(at_0_1(json!({"type": "GetObject", "digest": cand})))
        .await
        .c()?;
    ensure(
        o["envelope"]["protocol_version"] == json!("0.1.0"),
        format!("the candidate is a 0.1 object: {o}"),
    )?;
    // Evidence carries the runtime-derived `origin` (0.2): never served at 0.1.
    let ev = ns
        .root
        .command(Command::RegisterEvidence {
            pack,
            generation: 1,
            candidate: cand,
            kind: "org.x.e".into(),
            payload: Blob {
                media_type: "text/plain".into(),
                data: b"v".to_vec(),
            },
            schema: None,
            sources: vec![],
            extension: None,
            payload_ref: None,
        })
        .await
        .c()?
        .result
        .digest
        .ok_or("evidence digest")?;
    let e = expect_code(
        cx.target
            .query_value(at_0_1(json!({"type": "GetObject", "digest": ev})))
            .await,
        ErrorCode::ProtocolVersionUnsupported,
    )?;
    ensure(
        e.message
            .contains("cannot be represented under protocol 0.1.0"),
        format!("explicit refusal expected: {e}"),
    )?;
    // At 0.2 the same object is served, stamped 0.2.
    let o = ns.root.get_object(ev).await.c()?;
    ensure(
        o.envelope().protocol_version == PROTOCOL_0_2,
        "evidence with origin is stamped 0.2.0",
    )
}

/// AEVC-VER-0005: an object's stamp is decided by its content. A 0.1 object stamped 0.2 (a
/// second identity for the same content) and a 0.2 kind stamped 0.1 are both refused.
pub async fn version_stamp(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let blob = json!({"media_type": "text/plain", "data": "aGk"});
    for (kind, body, stamp) in [
        ("blob", blob.clone(), "0.2.0"),
        (
            "blob_manifest",
            json!({"total_length": 1, "chunk_size": 65536, "chunks": [openaevc::crypto::sha256(b"x")], "content_digest": openaevc::crypto::sha256(b"x")}),
            "0.1.0",
        ),
    ] {
        let env = json!({"kind": kind, "protocol_version": stamp, "namespace": ns.id, "created_seq": 0, "creator": ns.root_id, "body": body});
        let bytes = openaevc::canonical::encode(&env).map_err(|e| e.to_string())?;
        let digest = openaevc::crypto::sha256(&bytes);
        let v = cx.signed_value(
            &ns.root_key,
            ns.root_id,
            Some(ns.id),
            json!({"type": "PutImmutableObject", "digest": digest, "bytes": b64::encode(&bytes)}),
            |_| {},
        );
        let e = expect_code(
            cx.target.command_value(v).await,
            ErrorCode::CanonicalEncodingError,
        )
        .map_err(|e| format!("{kind} stamped {stamp}: {e}"))?;
        ensure(
            e.message.contains("must be stamped protocol"),
            format!("{kind}: {e}"),
        )?;
    }
    Ok(())
}
