//! AEVC-EXT-0021 / ADR 0037: a pinned native artifact runs only from a host-private copy of
//! bytes the host has just verified, and the extension does not re-hash itself at startup.
//! Startup (spawn until `hello`) and the protocol exchange have separate budgets.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use openaevc::extension::host::{self, Entrypoint, HostError, HostLimits};
use openaevc::protocol::{Command, Digest, ErrorCode, HostCapability};
use openaevc_testkit::{Extensions, Harness, Identity};
use serde_json::json;

const WELL: &str = "conformance-fixture-well-behaved";
const KV: &str = "openaevc-ext-reference-kv";
const NULL: &str = "openaevc-ext-reference-null";

fn exe(name: &str) -> String {
    format!("{name}{}", std::env::consts::EXE_SUFFIX)
}

fn digest(p: &Path) -> Digest {
    openaevc::crypto::sha256(&std::fs::read(p).unwrap())
}

/// Replaces `dst` atomically with a hard link to `src` (the way an operator deploys a binary).
fn swap_in(src: &Path, dst: &Path) {
    let tmp = dst.with_extension(format!("swap{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    std::fs::hard_link(src, &tmp).unwrap();
    std::fs::rename(&tmp, dst).unwrap();
}

fn pinned(program: PathBuf) -> Entrypoint {
    let pinned = Some(digest(&program));
    Entrypoint {
        program,
        args: vec![],
        pinned,
    }
}

#[test]
fn a_replaced_or_rewritten_artifact_is_refused_before_anything_runs() {
    let ext = Extensions::install();
    // A directory of its own: this test rewrites the binary, never the shared build output.
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join(exe(WELL));
    std::fs::copy(ext.path(&exe(WELL)), &program).unwrap();
    std::fs::copy(ext.path(&exe(NULL)), dir.path().join("other")).unwrap();
    std::fs::copy(&program, dir.path().join("original")).unwrap();
    let d = dir.path().to_path_buf();
    let h = Harness::with_config(move |c| c.extension_dirs = vec![d]);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.client(&root, ns)
        .cmd(Command::RegisterExtension {
            entrypoint: exe(WELL),
            artifact_digest: digest(&program),
            approved_host_capabilities: HostCapability::ALL.to_vec(),
            legacy_external_apply: false,
            approve_unconfined: true,
        })
        .unwrap();
    let verify = || {
        let pack = h.create_pack(&root, ns);
        h.seal(&root, ns, pack);
        h.verify(&root, ns, pack, "fixture.well-behaved.check", json!({}))
    };
    verify().expect("the registered bytes run");
    let refused = |what: &str| {
        let e = verify().expect_err(what);
        assert_eq!(e.code, ErrorCode::ExtensionIncompatible, "{what}: {e:?}");
    };
    // Replaced by another executable (rename over the registered path).
    swap_in(&dir.path().join("other"), &program);
    refused("a replaced artifact");
    // Restored: the registered bytes run again.
    swap_in(&dir.path().join("original"), &program);
    verify().expect("restored bytes run");
    // Rewritten in place.
    std::fs::OpenOptions::new()
        .append(true)
        .open(&program)
        .and_then(|mut f| std::io::Write::write_all(&mut f, b"\0"))
        .unwrap();
    refused("an artifact rewritten in place");
    // Removed.
    std::fs::remove_file(&program).unwrap();
    refused("a missing artifact");
}

#[test]
fn a_concurrent_swap_never_runs_bytes_other_than_the_verified_ones() {
    let ext = Extensions::install();
    let dir = tempfile::tempdir().unwrap();
    let (good, bad) = (dir.path().join("good"), dir.path().join("bad"));
    std::fs::copy(ext.path(&exe(KV)), &good).unwrap();
    std::fs::copy(ext.path(&exe(NULL)), &bad).unwrap();
    let program = dir.path().join(exe(KV));
    swap_in(&good, &program);
    let ep = pinned(program.clone());
    let stop = Arc::new(AtomicBool::new(false));
    let swaps = Arc::new(AtomicUsize::new(0));
    let swapper = {
        let (stop, swaps, program) = (stop.clone(), swaps.clone(), program.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                for src in [&bad, &good] {
                    swap_in(src, &program);
                    swaps.fetch_add(1, Ordering::Relaxed);
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        })
    };
    let limits = HostLimits::default();
    let (mut ran, mut refused) = (0, 0);
    for _ in 0..30 {
        match host::handshake(&ep, &limits) {
            Ok((m, _)) => {
                assert_eq!(
                    m.id, "org.openaevc.reference.kv",
                    "only the pinned bytes run"
                );
                assert_eq!(Some(m.artifact_digest), ep.pinned);
                ran += 1;
            }
            Err(HostError::Incompatible(_)) => refused += 1,
            Err(e) => panic!("unexpected failure: {e:?}"),
        }
    }
    stop.store(true, Ordering::Relaxed);
    swapper.join().unwrap();
    println!(
        "{ran} ran, {refused} refused, {} swaps",
        swaps.load(Ordering::Relaxed)
    );
    assert_eq!(ran + refused, 30);
}

#[test]
fn startup_and_the_protocol_exchange_have_separate_budgets() {
    let ext = Extensions::install();
    let ep = |mode: &str| pinned(ext.path(&exe(&format!("conformance-fixture-{mode}"))));
    let limits = |startup_ms, deadline_ms| HostLimits {
        startup: Duration::from_millis(startup_ms),
        deadline: Duration::from_millis(deadline_ms),
        ..HostLimits::default()
    };
    // `slow-handshake` takes 2 s before its hello.
    let t = Instant::now();
    assert_eq!(
        host::handshake(&ep("slow-handshake"), &limits(500, 60_000)).unwrap_err(),
        HostError::StartupDeadline
    );
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    // A slow start is not charged to the protocol budget.
    let (m, _) = host::handshake(&ep("slow-handshake"), &limits(30_000, 1_000)).unwrap();
    assert_eq!(Some(m.artifact_digest), ep("slow-handshake").pinned);
    // Never says hello: killed at the startup budget, whatever the protocol deadline.
    let t = Instant::now();
    assert_eq!(
        host::handshake(&ep("silent"), &limits(1_000, 60_000)).unwrap_err(),
        HostError::StartupDeadline
    );
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    // A malformed hello fails at once as a protocol violation, not at a budget.
    let t = Instant::now();
    assert!(matches!(
        host::handshake(&ep("bad-hello"), &limits(30_000, 30_000)).unwrap_err(),
        HostError::Protocol(_)
    ));
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    // The startup expiry has its own extension error code.
    let e = HostError::StartupDeadline.into_protocol("x");
    assert_eq!(e.code, ErrorCode::ExtensionFailed);
    assert_eq!(e.extension_error.unwrap().code, "startup_deadline");
}

#[test]
fn the_extension_reports_the_host_verified_digest() {
    let ext = Extensions::install();
    for name in [KV, NULL, WELL] {
        let ep = pinned(ext.path(&exe(name)));
        let (m, _) = host::handshake(&ep, &HostLimits::default()).unwrap();
        assert_eq!(Some(m.artifact_digest), ep.pinned, "{name}");
    }
}

fn invocation_events(h: &Harness, root: &Identity, ns: openaevc::protocol::NamespaceId) -> usize {
    h.events(root, ns)
        .iter()
        .filter(|e| {
            e["kind"]
                .as_str()
                .is_some_and(|k| k.starts_with("extension.invocation_"))
        })
        .count()
}

/// ADR 0037 (step 7d): host-side preflight runs before an `external` invocation is journaled.
/// A changed artifact (`EXTENSION_INCOMPATIBLE`) or a preflight past its budget
/// (`RESOURCE_LIMIT`, `preflight_deadline`) is refused with no `extension.invocation_started`
/// and never becomes INDETERMINATE (AEVC-EXT-0014); with the artifact restored and the budget
/// back, the same verification runs and is journaled.
#[test]
fn a_refused_preflight_is_never_an_external_invocation() {
    use openaevc::core::FixedClock;
    use openaevc::store::MemoryStore;
    use openaevc_testkit::{kv_set, ScriptedHarness, EPOCH_2025};
    let ext = Extensions::install();
    let store: Arc<dyn openaevc::store::Store> = Arc::new(MemoryStore::new());
    let dir = ext.dir.path().to_path_buf();
    let open = |preflight_ms: u64| {
        let dir = dir.clone();
        Harness::build(store.clone(), FixedClock::new(EPOCH_2025), move |c| {
            c.extension_dirs = vec![dir];
            c.extension_preflight_ms = preflight_ms;
        })
    };
    let h = open(120_000);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, &ext);
    let pack = h.create_pack(&root, ns);
    h.run(
        &root,
        ns,
        pack,
        &mut ScriptedHarness {
            effects: vec![kv_set("k", "v")],
        },
    );
    h.seal(&root, ns, pack);
    let check = json!({"key": "k", "value": "v"});

    // The registered artifact replaced by other bytes.
    let kv = ext.path(KV);
    let saved = ext.dir.path().join("kv-saved");
    std::fs::hard_link(&kv, &saved).unwrap();
    swap_in(&ext.path(&exe(NULL)), &kv);
    let e = h
        .verify(&root, ns, pack, "kv.expect", check.clone())
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::ExtensionIncompatible, "{e}");
    assert_eq!(invocation_events(&h, &root, ns), 0, "nothing was journaled");
    swap_in(&saved, &kv);
    drop(h);

    // The preflight budget exhausted before verification completes.
    let h = open(0);
    let e = h
        .verify(&root, ns, pack, "kv.expect", check.clone())
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::ResourceLimit, "{e}");
    assert_eq!(e.extension_error.unwrap().code, "preflight_deadline");
    assert_eq!(invocation_events(&h, &root, ns), 0, "nothing was journaled");
    drop(h);

    let h = open(120_000);
    h.verify(&root, ns, pack, "kv.expect", check).unwrap();
    let kinds: Vec<String> = h
        .events(&root, ns)
        .iter()
        .filter_map(|e| e["kind"].as_str().map(str::to_owned))
        .filter(|k| k.starts_with("extension.invocation_"))
        .collect();
    assert_eq!(kinds, ["extension.invocation_started"]);
}

/// Simultaneous registrations of one artifact under a verification gate of one slot and a queue
/// of two: every caller either registers or is refused with `RESOURCE_LIMIT`
/// (`verification_busy`) before anything runs; nothing else happens, and one copy is written.
#[test]
fn simultaneous_registrations_are_bounded_and_write_one_copy() {
    use openaevc::extension::artifact::{ExecCache, VerifyLimits};
    let ext = Extensions::install();
    let program = ext.path(&exe(KV));
    let cache = Arc::new(ExecCache::with_limits(VerifyLimits {
        concurrency: 1,
        queue: 2,
    }));
    let limits = HostLimits {
        exec_cache: cache.clone(),
        ..HostLimits::default()
    };
    let ep = pinned(program.clone());
    let n = 12;
    let outcomes: Vec<_> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..n)
            .map(|_| s.spawn(|| host::handshake(&ep, &limits).map(|_| ())))
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let ok = outcomes.iter().filter(|r| r.is_ok()).count();
    let busy: Vec<_> = outcomes.iter().filter_map(|r| r.as_ref().err()).collect();
    for e in &busy {
        assert!(matches!(e, HostError::Exhausted(_)), "{e:?}");
        let p = (*e).clone().into_protocol("x");
        assert_eq!(p.code, ErrorCode::ResourceLimit);
        assert_eq!(p.extension_error.unwrap().code, "verification_busy");
    }
    let s = cache.stats();
    println!("{ok} registered, {} refused busy; {s:?}", busy.len());
    assert!(ok >= 1);
    assert_eq!(ok + busy.len(), n);
    assert_eq!(s.refused_busy as usize, busy.len());
    assert_eq!(s.copies_written, 1, "concurrent first uses write one copy");
}

/// A FIFO (or any non-regular file) in a registered artifact's place is refused at once: opening
/// it never blocks verification outside its deadline (ADR 0037 step 7d).
#[cfg(target_os = "linux")]
#[test]
fn a_fifo_in_the_artifacts_place_is_refused_without_blocking() {
    let ext = Extensions::install();
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join(exe(WELL));
    std::fs::copy(ext.path(&exe(WELL)), &program).unwrap();
    let ep = pinned(program.clone());
    host::handshake(&ep, &HostLimits::default()).unwrap();
    std::fs::remove_file(&program).unwrap();
    let st = std::process::Command::new("mkfifo")
        .arg(&program)
        .status()
        .unwrap();
    assert!(st.success());
    let t = Instant::now();
    let e = host::handshake(&ep, &HostLimits::default()).unwrap_err();
    assert!(matches!(e, HostError::Incompatible(_)), "{e:?}");
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
}
