//! Malformed observations (plan §16.3; threat register T-17): property tests over
//! `AppendObservation` on a live execution. Inputs are generated valid and invalid alike: kinds
//! that are not namespaced or are shaped like reserved facts, payloads with nulls, floats,
//! deep nesting or sizes around the 64 KiB inline cap, blobs around the 8 MiB cap, a blob and a
//! blob reference together, neither, references to unknown effects and objects.
//!
//! Properties, for every input:
//! - the runtime answers success or a client error, never `INTERNAL`;
//! - acceptance matches an oracle written from spec/observations.md (namespaced kind; exactly
//!   one of payload / blob / blob_ref present ... see `expect`), so neither side is lenient;
//! - a refusal changes nothing: same journal head, no observation recorded;
//! - an acceptance appends exactly one `observation.appended` event, and the candidate's
//!   effects are never changed by any observation.
//!
//! proptest shrinks a failure to a minimal input and persists its seed under
//! `tests/observation_properties.proptest-regressions`.

use openaevc::protocol::*;
use openaevc_testkit::*;
use proptest::prelude::*;
use serde_json::{json, Value};

/// What the client sends.
#[derive(Debug, Clone)]
struct Input {
    kind: String,
    payload: Option<Value>,
    blob: Option<usize>,
    blob_ref: Option<Digest>,
    related_effects: usize,
}

fn kind() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("org.example.note".to_owned()),
        Just("evidence.kv.expect".to_owned()),
        Just("candidate.effects.total".to_owned()),
        Just("notnamespaced".to_owned()),
        Just("".to_owned()),
        Just("Org.Example.UPPER".to_owned()),
        Just("org..double".to_owned()),
        Just("org.example/path".to_owned()),
        "[a-z]{1,8}\\.[a-z]{1,8}(\\.[a-z0-9-]{1,8})?",
        // Random text without `/`: spec/namespace.md does not define path-segment characters.
        "[^/]{0,12}",
    ]
}

fn json_leaf() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        (-1e6f64..1e6).prop_map(|f| json!(f)),
        "\\PC{0,20}".prop_map(Value::from),
    ]
}

fn payload() -> impl Strategy<Value = Option<Value>> {
    let tree = json_leaf().prop_recursive(4, 32, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::btree_map("[a-z.]{0,10}", inner, 0..6)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    });
    prop_oneof![
        Just(None),
        tree.prop_map(Some),
        // Around the 64 KiB inline cap (canonical size).
        (65_400usize..65_600).prop_map(|n| Some(json!({"t": "x".repeat(n)}))),
        // Deep nesting.
        (50usize..300).prop_map(|d| Some((0..d).fold(json!(1), |v, _| json!([v])))),
    ]
}

fn input() -> impl Strategy<Value = Input> {
    (
        kind(),
        payload(),
        prop_oneof![
            4 => Just(None),
            1 => (0usize..2048).prop_map(Some),
            1 => (8 * 1024 * 1024 - 2..8 * 1024 * 1024 + 2usize).prop_map(Some),
        ],
        prop_oneof![3 => Just(None), 1 => Just(Some(openaevc::crypto::sha256(b"absent")))],
        0usize..3,
    )
        .prop_map(|(kind, payload, blob, blob_ref, related_effects)| Input {
            kind,
            payload,
            blob,
            blob_ref,
            related_effects,
        })
}

/// spec/namespace.md, written independently of the runtime's validator: two or more
/// dot-separated segments of `[a-z0-9]` with inner `-` or `_`, then optional `/` path segments,
/// at most 128 bytes.
fn namespaced(name: &str) -> bool {
    let head = name.split('/').next().unwrap_or("");
    let seg = |s: &str| {
        let b = s.as_bytes();
        !b.is_empty()
            && b.first()
                .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            && b.last()
                .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_')
    };
    !name.is_empty()
        && name.len() <= 128
        && head.split('.').count() >= 2
        && head.split('.').all(seg)
        && name.split('/').skip(1).all(|p| !p.is_empty())
}

/// The oracle, from spec/observations.md and the documented caps: `Ok` = must be accepted,
/// `Err(why)` = must be refused (any client error). The canonical codec decides only whether a
/// payload has a canonical encoding and its size; the codec itself is checked by the golden and
/// differential fixtures in every SDK.
fn expect(i: &Input) -> Result<(), &'static str> {
    if !namespaced(&i.kind) {
        return Err("kind is not namespaced");
    }
    if i.payload.is_none() && i.blob.is_none() && i.blob_ref.is_none() {
        return Err("no payload, blob or blob_ref");
    }
    if i.blob.is_some() && i.blob_ref.is_some() {
        return Err("both a blob and a blob_ref");
    }
    if let Some(p) = &i.payload {
        match openaevc::canonical::to_canonical(p) {
            Err(_) => {
                return Err(
                    "payload has no canonical encoding (null, float, unsafe integer, depth)",
                )
            }
            Ok(b) if b.len() > 64 * 1024 => return Err("inline payload over 64 KiB"),
            Ok(_) => {}
        }
    }
    if i.blob.is_some_and(|n| n > 8 * 1024 * 1024) {
        return Err("blob over 8 MiB");
    }
    if i.blob_ref.is_some() {
        return Err("blob_ref names no object in the Namespace");
    }
    if i.related_effects > 0 {
        return Err("related effect that does not exist");
    }
    Ok(())
}

#[test]
fn malformed_observations_are_refused_without_effect_and_valid_ones_recorded_once() {
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, &ext);
    let pack = h.create_pack(&root, ns);
    let wu = h.add_work(&root, ns, pack);
    let (exe, lease) = h.start(&root, ns, pack, wu);
    h.client(&root, ns)
        .cmd(Command::SubmitEffectProposal {
            execution: exe,
            lease: lease.id,
            effect: kv_set("k", "v"),
            idempotency_key: None,
        })
        .unwrap();
    let effects_before = h.pack(&root, ns, pack).candidate_effects;
    let accepted = std::cell::Cell::new(0usize);
    let refused = std::cell::Cell::new(0usize);
    let cfg = ProptestConfig {
        cases: std::env::var("AEVC_PROPTEST_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(160),
        ..ProptestConfig::default()
    };
    proptest!(cfg, |(i in input())| {
        let before = h.events(&root, ns);
        let cmd = |payload: Option<Value>| Command::AppendObservation {
            execution: exe,
            lease: lease.id,
            kind: i.kind.clone(),
            payload,
            blob: i.blob.map(|n| Blob { media_type: "application/octet-stream".into(), data: vec![7; n] }),
            related_resources: vec![],
            related_effects: (0..i.related_effects).map(|_| h.ids_next()).collect(),
            blob_ref: i.blob_ref,
        };
        let canonical = i.payload.as_ref().is_none_or(|p| openaevc::canonical::to_canonical(p).is_ok());
        let r = if canonical {
            h.client(&root, ns).cmd(cmd(i.payload.clone()))
        } else {
            // No canonical encoding, so no client can sign it (proptest found the testkit client
            // panicking here). A JSON transport client can still send it: send the envelope
            // value raw, as the HTTP transport hands it to the runtime.
            let env = h.client(&root, ns).command_envelope(cmd(Some(json!({}))));
            let mut v = serde_json::to_value(&env).unwrap();
            v["body"]["payload"] = i.payload.clone().unwrap();
            h.rt.execute_value(v)
        };
        let after = h.events(&root, ns);
        match (&r, expect(&i)) {
            (Ok(_), Ok(())) => {
                accepted.set(accepted.get() + 1);
                prop_assert_eq!(after.len(), before.len() + 1);
                prop_assert_eq!(after.last().unwrap()["kind"].as_str(), Some("observation.appended"));
            }
            (Err(e), Err(_)) => {
                refused.set(refused.get() + 1);
                prop_assert!(e.code != ErrorCode::Internal, "INTERNAL for {:?}: {}", i, e);
                prop_assert_eq!(after.len(), before.len(), "a refusal must journal nothing");
            }
            (Ok(_), Err(why)) => prop_assert!(false, "accepted, but the oracle refuses ({}): {:?}", why, i),
            (Err(e), Ok(())) => prop_assert!(false, "refused {} but the oracle accepts: {:?}", e, i),
        }
        prop_assert_eq!(&h.pack(&root, ns, pack).candidate_effects, &effects_before);
    });
    let (accepted, refused) = (accepted.get(), refused.get());
    println!("observations: {accepted} accepted, {refused} refused");
    assert!(accepted > 0 && refused > 0, "both outcomes exercised");
}
