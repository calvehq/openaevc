//! `bounded_stream` profile and declared-operation invocation (AEVC-EXT-0017/0018, ADR 0028),
//! against the `stream` conformance fixture through the reference host library.

use std::time::{Duration, Instant};

use openaevc::extension::host::{
    self, CallError, Entrypoint, HostCallHandler, HostError, HostLimits, OperationResult,
    StreamSink,
};
use openaevc::extension::wire::{HostCall, StreamLimits, WireError};
use openaevc::protocol::*;
use openaevc_testkit::*;
use serde_json::{json, Value};

const NS: &str = "org.openaevc.conformance";
const DUMP: (&str, &str, &str) = (NS, "stream.dump", "1");
const PLAIN: (&str, &str, &str) = (NS, "stream.plain", "1");

struct DenyAll;

impl HostCallHandler for DenyAll {
    fn handle(&mut self, _: &HostCall) -> Result<Value, CallError> {
        Err(CallError::Failed(WireError::new("unavailable", "none")))
    }
}

struct Fx {
    _ext: Extensions,
    ep: Entrypoint,
    manifest: ExtensionManifest,
    limits: HostLimits,
}

fn fixture() -> Fx {
    let ext = Extensions::install();
    let ep = Entrypoint {
        program: ext.path("conformance-fixture-stream"),
        args: vec![],
        pinned: None,
    };
    let limits = HostLimits {
        deadline: Duration::from_secs(20),
        ..HostLimits::default()
    };
    let (manifest, _) = host::handshake(&ep, &limits).expect("handshake");
    Fx {
        _ext: ext,
        ep,
        manifest,
        limits,
    }
}

fn dump(
    fx: &Fx,
    input: Value,
    max_chunk: u32,
    max_total: u64,
    sink: &mut dyn std::io::Write,
) -> Result<OperationResult, HostError> {
    host::invoke_operation(
        &fx.ep,
        &fx.limits,
        &fx.manifest,
        DUMP,
        input,
        vec![],
        &mut DenyAll,
        Some(StreamSink {
            limits: StreamLimits {
                max_chunk,
                max_total,
            },
            sink,
        }),
    )
}

fn protocol_error(r: Result<OperationResult, HostError>) -> String {
    match r {
        Err(HostError::Protocol(m)) => m,
        other => panic!("expected a protocol violation, got {other:?}"),
    }
}

#[test]
fn a_valid_stream_reaches_the_sink_in_order_and_its_digest_ignores_chunking() {
    let fx = fixture();
    let n = 300_000 + 17;
    let expected: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
    let mut digests = vec![];
    for max_chunk in [65_536u32, 4_000] {
        let mut sink = Vec::new();
        let r = dump(
            &fx,
            json!({"behave": "ok", "bytes": n}),
            max_chunk,
            8 << 20,
            &mut sink,
        )
        .expect("stream");
        assert_eq!(sink, expected);
        let s = r.stream.expect("summary");
        assert_eq!(s.total_length, n as u64);
        assert_eq!(s.chunks, (n as u64).div_ceil(max_chunk as u64));
        assert_eq!(r.output, json!({"bytes": n}));
        digests.push(s.digest);
    }
    assert_eq!(digests[0], digests[1]);
    assert_eq!(digests[0], openaevc::crypto::sha256(&expected));
}

#[test]
fn order_size_and_digest_violations_fail_closed() {
    let fx = fixture();
    for (behave, needle) in [
        ("gap", "out of order"),
        ("dup", "out of order"),
        ("oversize", "outside 1..="),
        ("bad-digest", "does not match"),
    ] {
        let m = protocol_error(dump(
            &fx,
            json!({"behave": behave}),
            1024,
            1 << 20,
            &mut Vec::new(),
        ));
        assert!(m.contains(needle), "{behave}: {m}");
    }
    // A chunk on a non-streaming operation.
    let m = protocol_error(host::invoke_operation(
        &fx.ep,
        &fx.limits,
        &fx.manifest,
        PLAIN,
        json!({"behave": "chunk"}),
        vec![],
        &mut DenyAll,
        None,
    ));
    assert!(m.contains("non-streaming"), "{m}");
}

#[test]
fn endless_and_flooding_streams_stop_at_the_quota() {
    // The host-side quota and cancellation path: `flood` bypasses the SDK; the cancellation ack
    // itself is covered by `a_failing_sink_cancels_the_stream_with_an_ack`.
    let fx = fixture();
    // An SDK-built extension enforces the announced quota itself and fails closed.
    match dump(
        &fx,
        json!({"behave": "endless"}),
        1024,
        64 * 1024,
        &mut Vec::new(),
    ) {
        Err(HostError::Extension(e)) => assert_eq!(e.code, "quota", "{e:?}"),
        other => panic!("expected the extension's quota error, got {other:?}"),
    }
    // Ignores acks: the bounded frame queue keeps host memory flat; the quota ends it promptly.
    let t = Instant::now();
    let mut sink = Vec::new();
    let m = protocol_error(dump(
        &fx,
        json!({"behave": "flood"}),
        4096,
        256 * 1024,
        &mut sink,
    ));
    assert!(m.contains("quota"), "{m}");
    assert!(sink.len() <= 256 * 1024);
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
}

struct FailAfter(usize);

impl std::io::Write for FailAfter {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if self.0 < b.len() {
            return Err(std::io::ErrorKind::StorageFull.into());
        }
        self.0 -= b.len();
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_failing_sink_cancels_the_stream_with_an_ack() {
    let fx = fixture();
    let r = dump(
        &fx,
        json!({"behave": "ok", "bytes": 100_000}),
        1000,
        1 << 20,
        &mut FailAfter(5_000),
    );
    match r {
        Err(HostError::Aborted(m)) => assert!(m.contains("cancellation acknowledged"), "{m}"),
        other => panic!("expected an abort, got {other:?}"),
    }
}

#[test]
fn undeclared_or_mismatched_invocations_are_refused_before_spawning() {
    let fx = fixture();
    let call = |op: (&str, &str, &str), granted: Vec<HostCapability>, sink: bool| {
        let mut buf = Vec::new();
        host::invoke_operation(
            &fx.ep,
            &fx.limits,
            &fx.manifest,
            op,
            json!({}),
            granted,
            &mut DenyAll,
            sink.then_some(StreamSink {
                limits: StreamLimits {
                    max_chunk: 1024,
                    max_total: 1 << 20,
                },
                sink: &mut buf,
            }),
        )
    };
    for (op, granted, sink) in [
        ((NS, "stream.dump", "2"), vec![], true), // undeclared version
        (
            ("org.openaevc", "conformance.stream.dump", "1"),
            vec![],
            true,
        ), // no prefix inference
        (DUMP, vec![HostCapability::ResourceRead], true), // not required by the descriptor
        (DUMP, vec![], false),                    // streaming op without a sink
        (PLAIN, vec![], true),                    // sink for a non-streaming op
    ] {
        let r = call(op, granted, sink);
        assert!(
            matches!(r, Err(HostError::Incompatible(_))),
            "{op:?}: {r:?}"
        );
    }
}

#[test]
fn registration_accepts_mandatory_operations_only_where_offered() {
    let ext = Extensions::install();
    let bytes = std::fs::read(ext.path("conformance-fixture-stream")).unwrap();
    let register = |offered: Vec<String>| {
        let dir = ext.dir.path().to_path_buf();
        let h = Harness::with_config(move |c| {
            c.extension_dirs = vec![dir];
            c.offered_operations = offered;
        });
        let root = Identity::generate();
        let ns = h.create_namespace(&root);
        h.client(&root, ns).cmd(Command::RegisterExtension {
            entrypoint: Extensions::entrypoint("conformance-fixture-stream"),
            artifact_digest: openaevc::crypto::sha256(&bytes),
            approved_host_capabilities: vec![],
            legacy_external_apply: false,
            approve_unconfined: true,
        })
    };
    let e = register(vec![]).unwrap_err();
    assert_eq!(e.code, ErrorCode::ExtensionIncompatible, "{e}");
    let e = register(vec![format!("{NS}/stream.dump@1")]).unwrap_err();
    assert_eq!(e.code, ErrorCode::ExtensionIncompatible, "{e}");
    register(vec![
        format!("{NS}/stream.dump@1"),
        format!("{NS}/stream.plain@1"),
    ])
    .expect("both mandatory operations offered");
}

/// ADR 0028 (accepted within its implemented bounds): the runtime advertises no streaming mode
/// or operation, a manifest can name no profile beyond `none` and `bounded_stream`, and nothing a
/// stream carries becomes authoritative: the bytes reach only the caller's sink, and the
/// runtime that registered the extension records nothing for the stream.
#[test]
fn streams_are_not_authoritative_and_no_other_mode_is_advertised() {
    let fx = fixture();
    let dir = fx._ext.dir.path().to_path_buf();
    let h = Harness::with_config(move |c| {
        c.extension_dirs = vec![dir];
        c.offered_operations = vec![
            format!("{NS}/stream.dump@1"),
            format!("{NS}/stream.plain@1"),
        ];
    });
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let c = h.client(&root, ns);
    let info = c.query(Query::GetRuntimeInfo {}).unwrap();
    let mut keys: Vec<&str> = info
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "contract",
            "implementation",
            "protocol",
            "replay_window_ms",
            "runtime_instance",
            "runtime_key"
        ],
        "runtime info advertises no streaming or operation capability"
    );
    for (profile, known) in [
        ("none", true),
        ("bounded_stream", true),
        ("bidirectional", false),
        ("host_to_extension", false),
        ("unbounded", false),
    ] {
        assert_eq!(
            serde_json::from_value::<StreamingProfile>(json!(profile)).is_ok(),
            known,
            "{profile}"
        );
    }
    c.cmd(Command::RegisterExtension {
        entrypoint: Extensions::entrypoint("conformance-fixture-stream"),
        artifact_digest: fx.manifest.artifact_digest,
        approved_host_capabilities: vec![],
        legacy_external_apply: false,
        approve_unconfined: true,
    })
    .unwrap();
    let events = h.events(&root, ns).len();
    let mut sink = Vec::new();
    let n = 70_000;
    dump(
        &fx,
        json!({"behave": "ok", "bytes": n}),
        65_536,
        1 << 20,
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.len(), n);
    assert_eq!(
        h.events(&root, ns).len(),
        events,
        "the stream recorded nothing"
    );
    let e = c
        .query(Query::GetObject {
            digest: openaevc::crypto::sha256(&sink),
        })
        .unwrap_err();
    assert_eq!(
        e.code,
        ErrorCode::NotFound,
        "streamed bytes are not an object: {e}"
    );
}
