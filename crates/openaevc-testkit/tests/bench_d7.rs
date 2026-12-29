//! D7 measurement (ADR 0026, plan §6.4.1): how long a query and a command in *another*
//! Namespace wait while an extension call holds the runtime. Opt-in, release mode:
//!
//! ```text
//! BENCH_OUT=<file.jsonl> cargo test --release -p openaevc-testkit --all-features \
//!     --test bench_d7 -- --ignored --nocapture
//! ```
//!
//! The `slow` fixture never answers, so each extension call lasts exactly the configured
//! extension deadline D. For D in {1 s, 3 s} the other Namespace's operations start 200 ms into
//! the call; the baseline is the same operations with no extension call in flight.

use std::time::{Duration, Instant};

use openaevc::protocol::*;
use openaevc_testkit::*;

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1e3
}

#[test]
#[ignore = "benchmark: run explicitly in release mode"]
fn d7_stall_of_other_namespaces() {
    let mut out = Vec::new();
    for deadline_ms in [1_000u64, 3_000] {
        let ext = Extensions::install();
        let dir = ext.dir.path().to_path_buf();
        let h = Harness::with_config(move |c| {
            c.extension_dirs = vec![dir];
            c.extension_deadline_ms = deadline_ms;
        });
        // One identity per Namespace: `create_namespace` binds the identity to that Namespace's
        // root principal.
        let other_root = Identity::generate();
        let b = h.create_namespace(&other_root);
        let root = Identity::generate();
        let a = h.create_namespace(&root);
        h.register_extension(&root, a, &ext, "conformance-fixture-slow");
        let pack = h.create_pack(&root, a);
        h.seal(&root, a, pack);
        let other = |h: &Harness| {
            let q = h.client(&other_root, b).query_envelope(Query::ListEvents {
                after: 0,
                limit: Some(1),
                kinds: vec![],
            });
            let c = h
                .client(&other_root, b)
                .command_envelope(Command::CreateChangePack {
                    spec: PackSpec::default(),
                });
            // Issued together, each timed on its own thread.
            std::thread::scope(|s| {
                let q = s.spawn(|| {
                    let t = Instant::now();
                    h.rt.query(q).unwrap();
                    t.elapsed()
                });
                let c = s.spawn(|| {
                    let t = Instant::now();
                    h.rt.execute(c).unwrap();
                    t.elapsed()
                });
                (q.join().unwrap(), c.join().unwrap())
            })
        };
        let (bq, bc) = other(&h);
        let slow = h
            .client(&root, a)
            .command_envelope(Command::RunVerification {
                pack,
                generation: 1,
                verifier: "fixture.slow.check".into(),
                config: None,
                evidence: vec![],
                rerun_of: None,
            });
        let (q, c) = std::thread::scope(|s| {
            let call = s.spawn(|| h.rt.execute(slow));
            std::thread::sleep(Duration::from_millis(200));
            let r = other(&h);
            let _ = call.join();
            r
        });
        let line = format!(
            "{{\"extension_call_ms\":{deadline_ms},\"baseline_query_ms\":{:.1},\"baseline_command_ms\":{:.1},\"query_during_call_ms\":{:.1},\"command_during_call_ms\":{:.1}}}",
            ms(bq),
            ms(bc),
            ms(q),
            ms(c)
        );
        println!("{line}");
        out.push(line);
    }
    if let Ok(path) = std::env::var("BENCH_OUT") {
        std::fs::write(path, out.join("\n") + "\n").unwrap();
    }
}
