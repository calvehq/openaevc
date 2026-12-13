//! D7 (ADR 0026, AEVC-EVT-0006, plan §6.4.1): the runtime lock is released while an extension
//! process runs. Queries and other Namespaces proceed; commands of the same Namespace wait;
//! a Namespace change behind the writer lock is fenced (INV-049); queues are bounded.

use std::path::Path;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use openaevc::core::FixedClock;
use openaevc::protocol::*;
use openaevc::runtime::RuntimeConfig;
use openaevc::store::MemoryStore;
use openaevc_testkit::*;
use serde_json::{json, Value};

const SLOW: &str = "fixture.slow.check";
const BWRAP: &str = "/usr/bin/bwrap";

fn config(ext: &Extensions) -> impl Fn(&mut RuntimeConfig) + Clone {
    let dir = ext.dir.path().to_path_buf();
    move |c: &mut RuntimeConfig| c.extension_dirs = vec![dir.clone()]
}

/// A Namespace with the slow fixture registered and a sealed pack.
fn setup(h: &Harness, ext: &Extensions) -> (Identity, NamespaceId, PackId) {
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.register_extension(&root, ns, ext, "conformance-fixture-slow");
    let pack = h.create_pack(&root, ns);
    h.seal(&root, ns, pack);
    (root, ns, pack)
}

/// Starts a verification that holds its extension call open for `ms`.
fn start_slow(
    h: &Harness,
    root: &Identity,
    ns: NamespaceId,
    pack: PackId,
    ms: u64,
) -> JoinHandle<Result<CommandReceipt, ProtocolError>> {
    let env = h
        .client(root, ns)
        .command_envelope(Command::RunVerification {
            pack,
            generation: h.pack(root, ns, pack).generation,
            verifier: SLOW.into(),
            config: Some(json!({ "sleep_ms": ms })),
            evidence: vec![],
            rerun_of: None,
        });
    let rt = h.rt.clone();
    std::thread::spawn(move || rt.execute(env))
}

fn timed<T>(f: impl FnOnce() -> T) -> (T, Duration) {
    let t = Instant::now();
    let r = f();
    (r, t.elapsed())
}

fn kinds(h: &Harness, root: &Identity, ns: NamespaceId) -> Vec<(u64, String, Value)> {
    h.events(root, ns)
        .into_iter()
        .map(|e| {
            (
                e["sequence"].as_u64().unwrap(),
                e["kind"].as_str().unwrap().to_owned(),
                e["body"].clone(),
            )
        })
        .collect()
}

fn seq_of(events: &[(u64, String, Value)], kind: &str) -> Vec<u64> {
    events
        .iter()
        .filter(|(_, k, _)| k == kind)
        .map(|(s, _, _)| *s)
        .collect()
}

/// `concurrency.query_during_extension_call` at library level, and the D7 benchmark's
/// condition: before the call returns, queries (any Namespace) and another Namespace's
/// command complete without waiting for it.
#[test]
fn queries_and_other_namespaces_proceed_during_an_extension_call() {
    let ext = Extensions::install();
    let h = Harness::with_config(config(&ext));
    let other = Identity::generate();
    let b = h.create_namespace(&other);
    let (root, a, pack) = setup(&h, &ext);
    let call = start_slow(&h, &root, a, pack, 3_000);
    std::thread::sleep(Duration::from_millis(500));
    let bound = Duration::from_millis(750);
    let (r, waited) = timed(|| {
        h.client(&other, b).query(Query::ListEvents {
            after: 0,
            limit: Some(1),
            kinds: vec![],
        })
    });
    r.expect("query in another Namespace");
    assert!(waited < bound, "other-Namespace query waited {waited:?}");
    let (r, waited) = timed(|| {
        h.client(&root, a).query(Query::GetChangePack {
            pack,
            generation: None,
        })
    });
    r.expect("query in the same Namespace");
    assert!(waited < bound, "same-Namespace query waited {waited:?}");
    let (_, waited) = timed(|| h.create_pack(&other, b));
    assert!(waited < bound, "other-Namespace command waited {waited:?}");
    assert!(
        !call.is_finished(),
        "the extension call must still be running, or nothing overlapped"
    );
    call.join().unwrap().expect("the verification commits");
    assert_eq!(
        seq_of(&kinds(&h, &root, a), "verification.completed").len(),
        1
    );
    assert_eq!(h.rt.metrics().fence_conflicts(), 0);
}

/// Fencing by serialization: a generation change or an unregistration issued during the call
/// waits for it, and the verification commits against the state it read (journal order).
#[test]
fn same_namespace_commands_wait_for_the_extension_call_and_commit_after_it() {
    let ext = Extensions::install();
    let h = Harness::with_config(config(&ext));
    let (root, ns, pack) = setup(&h, &ext);
    let g = h.pack(&root, ns, pack).generation;

    let call = start_slow(&h, &root, ns, pack, 2_000);
    std::thread::sleep(Duration::from_millis(400));
    let (r, waited) = timed(|| {
        h.client(&root, ns).cmd(Command::ReopenChangePack {
            pack,
            expected_generation: g,
            baseline_context: None,
        })
    });
    r.expect("reopen after the verification");
    // The reopen waited for the call's commit. The call's thread may still be returning its
    // receipt when the reopen returns (the commit released the lock first), so the order is
    // asserted on the journal, not on thread state (2026-11-30).
    assert!(waited > Duration::from_millis(1_000), "{waited:?}");
    call.join().unwrap().expect("verification of generation g");
    let ev = kinds(&h, &root, ns);
    let (done, reopened) = (
        seq_of(&ev, "verification.completed"),
        seq_of(&ev, "changepack.reopened"),
    );
    assert_eq!(done.len(), 1);
    assert!(done[0] < reopened[0], "{ev:?}");
    let body = &ev
        .iter()
        .find(|(_, k, _)| k == "verification.completed")
        .unwrap()
        .2;
    assert_eq!(body["generation"].as_u64(), Some(g), "{body}");

    // A registration change issued during the call waits too.
    let pack2 = h.create_pack(&root, ns);
    h.seal(&root, ns, pack2);
    let call = start_slow(&h, &root, ns, pack2, 2_000);
    std::thread::sleep(Duration::from_millis(400));
    h.client(&root, ns)
        .cmd(Command::UnregisterExtension {
            extension: "org.openaevc.conformance.slow".into(),
        })
        .expect("unregister after the verification");
    call.join()
        .unwrap()
        .expect("the verification ran against the registration it read");
    let ev = kinds(&h, &root, ns);
    let (done, unregistered) = (
        seq_of(&ev, "verification.completed"),
        seq_of(&ev, "extension.unregistered"),
    );
    assert_eq!((done.len(), unregistered.len()), (2, 1), "{ev:?}");
    assert!(
        done[1] < unregistered[0],
        "the unregistration committed after the call: {ev:?}"
    );
    let e = start_slow(&h, &root, ns, pack2, 10)
        .join()
        .unwrap()
        .unwrap_err();
    assert_ne!(e.code, ErrorCode::Conflict, "{e}");
    assert_eq!(h.rt.metrics().fence_conflicts(), 0);
}

/// Two runtimes over one store model a writer that bypasses the Namespace lock (multi-writer
/// deployments are unsupported; this exercises the fence itself). An external-class run is
/// discarded and marked INDETERMINATE, never re-run.
#[test]
fn a_namespace_change_behind_the_writer_lock_discards_an_external_result() {
    let ext = Extensions::install();
    let store = Arc::new(MemoryStore::new());
    let clock = FixedClock::new(EPOCH_2025);
    let h = Harness::build(store.clone(), clock.clone(), config(&ext));
    let intruder = Harness::build(store, clock, config(&ext));
    let (root, ns, pack) = setup(&h, &ext);
    let call = start_slow(&h, &root, ns, pack, 2_000);
    // Intrude while the external process runs: after its invocation was journaled (the
    // preceding artifact preflight is not an external run; a change during it re-runs the
    // command instead, ADR 0037 step 7d).
    let t0 = std::time::Instant::now();
    while seq_of(&kinds(&h, &root, ns), "extension.invocation_started").is_empty() {
        assert!(
            t0.elapsed() < Duration::from_secs(120),
            "the invocation never started"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    intruder.create_pack(&root, ns);
    let e = call.join().unwrap().unwrap_err();
    assert_eq!(e.code, ErrorCode::Conflict, "{e}");
    assert!(e.message.contains("discarded"), "{e}");
    let ev = kinds(&h, &root, ns);
    assert!(seq_of(&ev, "verification.completed").is_empty(), "{ev:?}");
    assert_eq!(
        seq_of(&ev, "extension.invocation_started").len(),
        1,
        "never re-run"
    );
    let ind = ev
        .iter()
        .find(|(_, k, _)| k == "extension.invocation_indeterminate")
        .expect("INDETERMINATE");
    assert_eq!(ind.2["reason"], "fencing conflict");
    assert_eq!(h.rt.metrics().fence_conflicts(), 1);
}

/// An unconfined process (here the registration handshake) is never re-run after a fencing
/// conflict, because it may have had an external side effect (AEVC-EXT-0014). Only verifier
/// runs are journalled as invocations, so the retry decision follows each unlocked section's
/// side-effect class rather than the invocation journal.
#[test]
fn an_unconfined_handshake_is_not_retried_after_a_fencing_conflict() {
    let ext = Extensions::install();
    let store = Arc::new(MemoryStore::new());
    let clock = FixedClock::new(EPOCH_2025);
    let h = Harness::build(store.clone(), clock.clone(), config(&ext));
    let intruder = Harness::build(store, clock, config(&ext));
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let name = "conformance-fixture-slow-handshake";
    let env = h
        .client(&root, ns)
        .command_envelope(Command::RegisterExtension {
            entrypoint: Extensions::entrypoint(name),
            artifact_digest: ext.digest(name),
            approved_host_capabilities: vec![],
            legacy_external_apply: false,
            approve_unconfined: true,
        });
    let rt = h.rt.clone();
    let call = std::thread::spawn(move || rt.execute(env));
    std::thread::sleep(Duration::from_millis(700));
    intruder.create_pack(&root, ns);
    let e = call.join().unwrap().unwrap_err();
    assert_eq!(e.code, ErrorCode::Conflict, "{e}");
    assert_eq!(h.rt.metrics().fence_conflicts(), 1, "not re-run");
    assert!(seq_of(&kinds(&h, &root, ns), "extension.registered").is_empty());
}

/// A class-`none` (confined) run is retried once on a fencing conflict, then fails with
/// `CONFLICT`, committing nothing.
#[test]
fn a_confined_result_is_retried_once_then_conflicts() {
    if !Path::new(BWRAP).exists() {
        eprintln!("NOT_EXERCISED: {BWRAP} is not installed");
        return;
    }
    let ext = Extensions::install();
    let store = Arc::new(MemoryStore::new());
    let clock = FixedClock::new(EPOCH_2025);
    let base = config(&ext);
    let confined = move |c: &mut RuntimeConfig| {
        base(c);
        c.extension_runner = openaevc::extension::host::Runner::Bubblewrap {
            program: BWRAP.into(),
        };
    };
    let h = Harness::build(store.clone(), clock.clone(), confined.clone());
    let intruder = Harness::build(store, clock, confined);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.client(&root, ns)
        .cmd(Command::RegisterExtension {
            entrypoint: Extensions::entrypoint("conformance-fixture-slow"),
            artifact_digest: ext.digest("conformance-fixture-slow"),
            approved_host_capabilities: vec![],
            legacy_external_apply: false,
            approve_unconfined: false,
        })
        .expect("confined registration");
    let sealed = || {
        let p = h.create_pack(&root, ns);
        h.seal(&root, ns, p);
        p
    };

    // One interference: the retry commits.
    let call = start_slow(&h, &root, ns, sealed(), 2_500);
    std::thread::sleep(Duration::from_millis(1_000));
    intruder.create_pack(&root, ns);
    call.join().unwrap().expect("the retry commits");
    assert_eq!(h.rt.metrics().fence_conflicts(), 1);
    let completed = seq_of(&kinds(&h, &root, ns), "verification.completed").len();
    assert_eq!(completed, 1);

    // Interference during both attempts: CONFLICT, nothing committed.
    let call = start_slow(&h, &root, ns, sealed(), 2_500);
    while !call.is_finished() {
        std::thread::sleep(Duration::from_millis(300));
        intruder.create_pack(&root, ns);
    }
    let e = call.join().unwrap().unwrap_err();
    assert_eq!(e.code, ErrorCode::Conflict, "{e}");
    assert_eq!(h.rt.metrics().fence_conflicts(), 3);
    assert_eq!(
        seq_of(&kinds(&h, &root, ns), "verification.completed").len(),
        completed
    );
}

/// Backpressure: beyond `max_namespace_queue` waiting commands, a command of that Namespace
/// fails at once with `RESOURCE_LIMIT`; other Namespaces are unaffected.
#[test]
fn a_full_namespace_queue_refuses_with_resource_limit() {
    let ext = Extensions::install();
    let base = config(&ext);
    let h = Harness::with_config(move |c| {
        base(c);
        c.max_namespace_queue = 1;
    });
    let other = Identity::generate();
    let b = h.create_namespace(&other);
    let (root, ns, pack) = setup(&h, &ext);
    let alice = h.register_key_principal(&root, ns);
    let done = h
        .client(&root, ns)
        .command_envelope(Command::CreateChangePack {
            spec: PackSpec::default(),
        });
    let first = h.rt.execute(done.clone()).expect("a completed command");
    let call = start_slow(&h, &root, ns, pack, 2_000);
    std::thread::sleep(Duration::from_millis(400));
    let env = h
        .client(&root, ns)
        .command_envelope(Command::CreateChangePack {
            spec: PackSpec::default(),
        });
    let rt = h.rt.clone();
    let waiter = std::thread::spawn(move || rt.execute(env));
    std::thread::sleep(Duration::from_millis(300));
    let (r, waited) = timed(|| {
        h.client(&root, ns).cmd(Command::CreateChangePack {
            spec: PackSpec::default(),
        })
    });
    let e = r.unwrap_err();
    assert_eq!(e.code, ErrorCode::ResourceLimit, "{e}");
    assert!(waited < Duration::from_millis(500), "{waited:?}");
    // A retry of a completed command gets its durable receipt without queueing.
    let (r, waited) = timed(|| h.rt.execute(done.clone()));
    assert_eq!(r.expect("replayed receipt").receipt, first.receipt);
    assert!(waited < Duration::from_millis(500), "{waited:?}");
    // Processed denials are still journalled when the command queue is full: they wait for
    // their turn outside the command bound, and each is durable before its FORBIDDEN.
    let deny = || {
        let q = h.client(&alice, ns).query_envelope(Query::GetNamespace {});
        let rt = h.rt.clone();
        std::thread::spawn(move || rt.query(q))
    };
    let denied = [deny(), deny()];
    h.create_pack(&other, b);
    assert!(!call.is_finished());
    call.join().unwrap().expect("verification");
    waiter
        .join()
        .unwrap()
        .expect("the queued command runs after it");
    for d in denied {
        let e = d.join().unwrap().unwrap_err();
        assert_eq!(e.code, ErrorCode::Forbidden, "{e}");
    }
    assert_eq!(
        denials(&h, &root, ns, &alice),
        2,
        "both denials are journalled"
    );
    assert_eq!(h.rt.metrics().overload_rejections(), 0);
}

/// `authorization.denied` events whose actor is `who`.
fn denials(h: &Harness, root: &Identity, ns: NamespaceId, who: &Identity) -> usize {
    h.events(root, ns)
        .iter()
        .filter(|e| e["kind"] == "authorization.denied" && e["actor"] == who.id().to_string())
        .count()
}

/// A denial flood while the writer lock is busy: every processed denial waits and is
/// journalled before its FORBIDDEN (AEVC-AUTH-0007), and another principal is not crowded out.
#[test]
fn a_denial_flood_is_journalled_in_full_before_any_response() {
    let ext = Extensions::install();
    let h = Harness::with_config(config(&ext));
    let (root, ns, pack) = setup(&h, &ext);
    let alice = h.register_key_principal(&root, ns);
    let bob = h.register_key_principal(&root, ns);
    let call = start_slow(&h, &root, ns, pack, 3_000);
    std::thread::sleep(Duration::from_millis(400));
    let deny = |who: &Identity| {
        let q = h.client(who, ns).query_envelope(Query::GetNamespace {});
        let rt = h.rt.clone();
        std::thread::spawn(move || rt.query(q))
    };
    let flood: Vec<_> = (0..6).map(|_| deny(&alice)).collect();
    std::thread::sleep(Duration::from_millis(200));
    let other = deny(&bob);
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        !call.is_finished(),
        "the flood must arrive while the call runs"
    );
    assert!(
        flood.iter().all(|t| !t.is_finished()),
        "no FORBIDDEN before its denial is journalled"
    );
    call.join().unwrap().expect("verification");
    for d in flood.into_iter().chain([other]) {
        let e = d.join().unwrap().unwrap_err();
        assert_eq!(e.code, ErrorCode::Forbidden, "{e}");
    }
    assert_eq!(denials(&h, &root, ns, &alice), 6);
    assert_eq!(denials(&h, &root, ns, &bob), 1);
    assert_eq!(h.rt.metrics().overload_rejections(), 0);
}

/// Overload is refused before processing: past `max_inflight_per_principal` a caller's next
/// request gets RESOURCE_LIMIT whether it would have been allowed or denied (no oracle), and
/// nothing is journalled for it; only volatile telemetry counts it.
#[test]
fn overload_refusal_happens_before_authorization_and_records_nothing() {
    let ext = Extensions::install();
    let base = config(&ext);
    let h = Harness::with_config(move |c| {
        base(c);
        c.max_inflight_per_principal = 1;
    });
    let (root, ns, pack) = setup(&h, &ext);
    let alice = h.register_key_principal(&root, ns);
    let call = start_slow(&h, &root, ns, pack, 2_000);
    std::thread::sleep(Duration::from_millis(400));
    // Alice's first denied query is in flight, waiting to journal its denial.
    let q = h.client(&alice, ns).query_envelope(Query::GetNamespace {});
    let rt = h.rt.clone();
    let first = std::thread::spawn(move || rt.query(q));
    std::thread::sleep(Duration::from_millis(300));
    // Root's authorized query and alice's denied one are refused alike.
    for who in [&root, &alice] {
        let e = h.client(who, ns).query(Query::GetNamespace {}).unwrap_err();
        assert_eq!(e.code, ErrorCode::ResourceLimit, "{e}");
        assert!(e.message.contains("not processed"), "{e}");
    }
    assert_eq!(h.rt.metrics().overload_rejections(), 2);
    call.join().unwrap().expect("verification");
    assert_eq!(
        first.join().unwrap().unwrap_err().code,
        ErrorCode::Forbidden
    );
    assert_eq!(
        denials(&h, &root, ns, &alice),
        1,
        "the refused request recorded nothing"
    );
}

/// A FORBIDDEN response implies a durable denial: it survives a restart, and if the denial
/// cannot be written the caller gets that storage error instead of FORBIDDEN.
#[test]
fn a_denial_is_durable_before_forbidden_is_returned() {
    let dir = tempfile::tempdir().unwrap();
    let root = Identity::generate();
    let (alice, ns) = {
        let (h, store) = Harness::sqlite_with_store(dir.path(), None);
        let ns = h.create_namespace(&root);
        let alice = h.register_key_principal(&root, ns);
        store.set_failpoint(Some(openaevc::store::Failpoint::BeforeSqliteCommit));
        let e = h
            .client(&alice, ns)
            .query(Query::GetNamespace {})
            .unwrap_err();
        assert_ne!(
            e.code,
            ErrorCode::Forbidden,
            "no FORBIDDEN without its record: {e}"
        );
        store.set_failpoint(None);
        assert_eq!(denials(&h, &root, ns, &alice), 0);
        let e = h
            .client(&alice, ns)
            .query(Query::GetNamespace {})
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::Forbidden);
        (alice, ns)
    };
    // Reopen the data root, as after a crash: the denial is there.
    let h = Harness::sqlite(dir.path());
    assert_eq!(denials(&h, &root, ns, &alice), 1);
}

/// ADR 0037 step 7d: the artifact preflight runs unlocked, before an external invocation is
/// journaled. A change of the Namespace during it reaches the command's fence (it is not absorbed
/// when the invocation is journaled): the command is re-run once, the invocation is journaled
/// once and nothing becomes INDETERMINATE, because nothing external had run.
#[test]
fn a_namespace_change_during_artifact_verification_reruns_the_command() {
    use std::io::Write;
    let ext = Extensions::install();
    // A padded copy of the slow fixture (same mode, by its name): verifying 256 MiB lasts long
    // enough to intrude while it runs.
    let dir = tempfile::tempdir().unwrap();
    let exe = dir
        .path()
        .join(Extensions::entrypoint("conformance-fixture-slow"));
    std::fs::copy(ext.path("conformance-fixture-slow"), &exe).unwrap();
    {
        let mut f = std::fs::OpenOptions::new().append(true).open(&exe).unwrap();
        let block = vec![0u8; 1 << 20];
        for _ in 0..256 {
            f.write_all(&block).unwrap();
        }
    }
    let digest = openaevc::crypto::sha256(&std::fs::read(&exe).unwrap());
    let store = Arc::new(MemoryStore::new());
    let clock = FixedClock::new(EPOCH_2025);
    let d = dir.path().to_path_buf();
    let cfg = move |c: &mut RuntimeConfig| c.extension_dirs = vec![d.clone()];
    let h = Harness::build(store.clone(), clock.clone(), cfg.clone());
    let intruder = Harness::build(store, clock, cfg);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.client(&root, ns)
        .cmd(Command::RegisterExtension {
            entrypoint: Extensions::entrypoint("conformance-fixture-slow"),
            artifact_digest: digest,
            approved_host_capabilities: vec![],
            legacy_external_apply: false,
            approve_unconfined: true,
        })
        .unwrap();
    let pack = h.create_pack(&root, ns);
    h.seal(&root, ns, pack);
    let call = start_slow(&h, &root, ns, pack, 10);
    let t0 = Instant::now();
    while h.rt.artifact_verification().active == 0 {
        assert!(
            t0.elapsed() < Duration::from_secs(120),
            "the preflight never started"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    intruder.create_pack(&root, ns);
    call.join()
        .unwrap()
        .expect("the command is re-run after the fence conflict");
    let ev = kinds(&h, &root, ns);
    assert_eq!(
        seq_of(&ev, "extension.invocation_started").len(),
        1,
        "{ev:?}"
    );
    assert!(
        seq_of(&ev, "extension.invocation_indeterminate").is_empty(),
        "{ev:?}"
    );
    assert_eq!(seq_of(&ev, "verification.completed").len(), 1, "{ev:?}");
    assert_eq!(h.rt.metrics().fence_conflicts(), 1);
}
