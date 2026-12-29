//! Coverage-guided fuzzing of `AppendObservation` at the runtime boundary (plan §16.3; threat
//! register T-17). One in-memory runtime with a live execution is set up once. Each input then
//! goes through two paths:
//!
//! 1. **Raw transport body.** The bytes are decoded as the HTTP transport would: JSON, or
//!    canonical CBOR when they decode as such. The resulting value is handed to the runtime
//!    unsigned or with a garbage signature: malformed structures, conflicting or unknown fields,
//!    deep nesting, oversized claims.
//! 2. **Structured, correctly signed observation.** The bytes choose the kind, payload, inline
//!    blob size, blob reference and related effects, so validation beyond authentication is
//!    reached.
//!
//! Properties: no panic; the runtime never answers `INTERNAL`; a refused command journals
//! nothing; an accepted one journals exactly one `observation.appended`.
#![no_main]

use std::sync::{Mutex, OnceLock};

use libfuzzer_sys::fuzz_target;
use openaevc::protocol::*;
use openaevc_testkit::*;
use serde_json::{json, Value};

struct Fx {
    /// The highest journal sequence seen so far.
    seen: std::cell::Cell<u64>,
    h: Harness,
    root: Identity,
    ns: NamespaceId,
    exe: ExecutionId,
    lease: LeaseId,
}

fn fx() -> &'static Mutex<Fx> {
    static FX: OnceLock<Mutex<Fx>> = OnceLock::new();
    FX.get_or_init(|| {
        let h = Harness::new();
        let root = Identity::generate();
        let ns = h.create_namespace(&root);
        h.client(&root, ns)
            .cmd(Command::RegisterProvider {
                provider: provider_descriptor(root.id(), false),
            })
            .expect("provider");
        let pack = h.create_pack(&root, ns);
        let wu = h.add_work(&root, ns, pack);
        let g = h.pack(&root, ns, pack).generation;
        let r = h
            .client(&root, ns)
            .cmd(Command::StartExecution {
                request: ExecutionRequest {
                    allowed_effects: vec![],
                    allowed_resources: vec![],
                    timeout_ms: 3_600_000,
                    ..h.execution_request(pack, g, wu)
                },
            })
            .expect("start");
        let exe = receipt_id(&r);
        let l = r.result.lease.expect("lease");
        let lease = l.id;
        // Move the execution to RUNNING first: the first worker command after admission also
        // journals `execution.running`, which run 1 of this target counted against the
        // observation (a fixture bug, not a runtime one).
        h.client(&root, ns)
            .cmd(Command::HeartbeatExecution {
                execution: exe,
                lease,
                generation: l.generation,
            })
            .expect("heartbeat");
        Mutex::new(Fx {
            seen: std::cell::Cell::new(0),
            h,
            root,
            ns,
            exe,
            lease,
        })
    })
}

/// The journal head's sequence, read from the newest events only (listing the whole journal
/// on every input made run 2 of this target slow: 6,601 runs in 900 s).
fn journal_len(f: &Fx) -> usize {
    let mut after = 0u64;
    loop {
        let page = f
            .h
            .client(&f.root, f.ns)
            .query(Query::ListEvents { after: after.max(f.seen.get()), limit: Some(500), kinds: vec![] })
            .expect("list events");
        let events = page.as_array().cloned().unwrap_or_default();
        match events.last().and_then(|e| e["sequence"].as_u64()) {
            Some(s) => {
                after = s;
                f.seen.set(s);
            }
            None => return f.seen.get() as usize,
        }
    }
}

fn check(f: &Fx, before: usize, r: Result<CommandReceipt, ProtocolError>) {
    let after = journal_len(f);
    match r {
        Ok(_) => assert_eq!(after, before + 1, "an accepted observation journals one event"),
        Err(e) => {
            assert_ne!(e.code, ErrorCode::Internal, "INTERNAL: {e}");
            assert_eq!(after, before, "a refusal journals nothing: {e}");
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let f = fx().lock().unwrap();
    // 1. Raw transport body.
    let raw = openaevc::canonical::decode(data)
        .ok()
        .or_else(|| serde_json::from_slice::<Value>(data).ok());
    if let Some(mut v) = raw {
        if let Some(o) = v.as_object_mut() {
            o.entry("signature").or_insert(json!({"public_key": "ed25519:AAAA", "signature": "AAAA"}));
        }
        let before = journal_len(&f);
        check(&f, before, f.h.rt.execute_value(v));
    }
    // 2. Structured, signed observation.
    let text = String::from_utf8_lossy(data);
    let mut parts = text.splitn(3, '\u{1}');
    let kind = parts.next().unwrap_or("").chars().take(200).collect::<String>();
    let payload = parts.next().and_then(|p| serde_json::from_str::<Value>(p).ok());
    let tail = parts.next().unwrap_or("").as_bytes();
    let blob = tail.first().map(|b| *b as usize * 1031).filter(|_| tail.len() > 1 && tail[1] & 1 == 1);
    let blob_ref = tail.get(2).filter(|b| **b & 3 == 0).map(|b| openaevc::crypto::sha256(&[*b]));
    let related = tail.get(3).map_or(0, |b| (*b % 3) as usize);
    let cmd = Command::AppendObservation {
        execution: f.exe,
        lease: f.lease,
        kind,
        payload: payload.clone(),
        blob: blob.map(|n| Blob { media_type: "application/octet-stream".into(), data: vec![7; n] }),
        related_resources: vec![],
        related_effects: (0..related).map(|_| f.h.ids_next()).collect(),
        blob_ref,
    };
    let before = journal_len(&f);
    let canonical = payload.as_ref().is_none_or(|p| openaevc::canonical::to_canonical(p).is_ok());
    let r = if canonical {
        f.h.client(&f.root, f.ns).cmd(cmd)
    } else {
        // No canonical encoding: no client can sign it; hand the value over as the transport would.
        let env = f.h.client(&f.root, f.ns).command_envelope(Command::AppendObservation {
            execution: f.exe,
            lease: f.lease,
            kind: "org.example.placeholder".into(),
            payload: Some(json!({})),
            blob: None,
            related_resources: vec![],
            related_effects: vec![],
            blob_ref: None,
        });
        let mut v = serde_json::to_value(&env).unwrap();
        v["body"]["payload"] = payload.unwrap();
        f.h.rt.execute_value(v)
    };
    check(&f, before, r);
});
