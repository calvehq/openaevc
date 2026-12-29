//! Native-runner resource quotas (AEVC-EXT-0015): the host applies address-space, CPU-time and
//! file-size limits to native extension processes through `prlimit`; an over-limit extension
//! fails closed and the host keeps serving; quotas configured without `prlimit` stop the runtime
//! from starting (no silent loss of the limit).

use std::time::{Duration, Instant};

use openaevc::extension::host::NativeQuota;
use openaevc::protocol::*;
use openaevc_testkit::*;
use serde_json::json;

const PRLIMIT: &str = "/usr/bin/prlimit";

fn quota(prlimit: &str) -> NativeQuota {
    NativeQuota {
        prlimit: prlimit.into(),
        address_space_bytes: 1024 * 1024 * 1024,
        cpu_seconds: 2,
        file_size_bytes: 1024 * 1024,
    }
}

/// Enforcement is util-linux `prlimit`, the reference runtime's only quota mechanism (a host MAY
/// configure quotas, AEVC-EXT-0015). Elsewhere the portable contract is the refusal below.
#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "platform: quotas are enforced through util-linux prlimit (Linux); the portable refusal is quota_without_prlimit_refuses_to_start"
)]
fn over_limit_native_extensions_fail_closed() {
    assert!(
        std::path::Path::new(PRLIMIT).is_file(),
        "NOT_EXERCISED: util-linux prlimit is required for this test"
    );
    let ext = Extensions::install();
    let dir = ext.dir.path().to_path_buf();
    let h = Harness::with_config(move |c| {
        c.extension_dirs = vec![dir];
        c.extension_deadline_ms = 30_000;
        c.extension_quota = Some(quota(PRLIMIT));
    });
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    for m in ["hog", "burn", "well-behaved"] {
        h.register_extension(&root, ns, &ext, &format!("conformance-fixture-{m}"));
    }
    let pack = h.create_pack(&root, ns);
    h.seal(&root, ns, pack);
    // 2 GiB against a 1 GiB address-space limit: the allocation fails and the process dies.
    let e = h
        .verify(&root, ns, pack, "fixture.hog.check", json!({}))
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::ExtensionFailed, "{e}");
    // A CPU spinner is killed by its 2 s CPU limit, long before the 30 s wall-clock deadline.
    let t = Instant::now();
    let e = h
        .verify(&root, ns, pack, "fixture.burn.check", json!({}))
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::ExtensionFailed, "{e}");
    assert!(
        !e.message.contains("deadline"),
        "killed by the CPU limit: {e}"
    );
    assert!(t.elapsed() < Duration::from_secs(25), "{:?}", t.elapsed());
    // Within limits everything works.
    h.verify(&root, ns, pack, "fixture.well-behaved.check", json!({}))
        .expect("a well-behaved extension runs under the quota");
}

#[test]
fn quota_without_prlimit_refuses_to_start() {
    let store = std::sync::Arc::new(openaevc::store::MemoryStore::new());
    let e = Harness::try_build(store, openaevc::core::FixedClock::new(EPOCH_2025), |c| {
        c.extension_quota = Some(quota("/nonexistent/prlimit"))
    })
    .unwrap_err();
    assert_eq!(e.code, ErrorCode::SandboxUnavailable);
}
