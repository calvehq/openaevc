//! Startup verification cost at scale (owner requirement before any checkpoint optimization;
//! plan §9.1.1 C24 / R-06). Opt-in, release mode:
//!
//! ```text
//! BENCH_SCALES=1000,10000,100000 BENCH_OUT=<file.jsonl> [BENCH_KEEP=<dir>] \
//!   cargo test --release -p openaevc-testkit --all-features --test bench_startup -- --ignored --nocapture
//! ```
//!
//! Per scale N: one Namespace with N ChangePacks created through signed commands. The data root
//! is populated with `synchronous=NORMAL` (population speed only; it does not change what is
//! stored), then reopened 3 times with the default options: each open runs the full startup
//! (journal and checkpoint verification, state verification from genesis where present, lease
//! sweep). Reports open time, journal events, aggregate rows and data-root size. Uses only APIs
//! present at `master`, so the same file measures both. With `BENCH_KEEP`, roots are kept under
//! that directory for an external peak-memory measurement (`/usr/bin/time -v openaevc-inspect
//! verify-state <root>`). With `BENCH_KEEP` and `BENCH_REUSE=1`, a kept root is reopened without
//! being populated again (`populate_s` is then reported as 0).

use std::sync::Arc;
use std::time::{Duration, Instant};

use openaevc::core::FixedClock;
use openaevc::protocol::*;
use openaevc::store::{Durability, SqliteOptions, SqliteStore, Store};
use openaevc_testkit::*;

fn dir_size(p: &std::path::Path) -> u64 {
    std::fs::read_dir(p)
        .map(|rd| {
            rd.flatten()
                .map(|e| {
                    let m = e.metadata().unwrap();
                    if m.is_dir() {
                        dir_size(&e.path())
                    } else {
                        m.len()
                    }
                })
                .sum()
        })
        .unwrap_or(0)
}

#[test]
#[ignore = "benchmark: run explicitly in release mode"]
fn startup_verification_at_scale() {
    let scales: Vec<usize> = std::env::var("BENCH_SCALES")
        .unwrap_or_else(|_| "1000,10000,100000".into())
        .split(',')
        .map(|s| s.trim().parse().unwrap())
        .collect();
    let keep = std::env::var("BENCH_KEEP")
        .ok()
        .map(std::path::PathBuf::from);
    let reuse = keep.is_some() && std::env::var("BENCH_REUSE").is_ok_and(|v| v == "1");
    let mut out = Vec::new();
    for n in scales {
        let tmp = tempfile::tempdir().unwrap();
        let root_dir = match &keep {
            Some(k) => {
                let d = k.join(format!("packs-{n}"));
                if !reuse {
                    let _ = std::fs::remove_dir_all(&d);
                    std::fs::create_dir_all(&d).unwrap();
                }
                d
            }
            None => tmp.path().to_path_buf(),
        };
        let who = Identity::generate();
        let populate = Instant::now();
        let ns = if reuse {
            let store = SqliteStore::open(&root_dir, SqliteOptions::default()).unwrap();
            let ns = store.namespaces().unwrap();
            assert_eq!(ns.len(), 1, "a kept root holds one Namespace");
            ns[0]
        } else {
            let opts = SqliteOptions {
                durability: Durability::Normal,
                ..SqliteOptions::create()
            };
            let store = Arc::new(SqliteStore::open(&root_dir, opts).unwrap());
            let h = Harness::build(store, FixedClock::new(EPOCH_2025), |_| {});
            let ns = h.create_namespace(&who);
            let c = h.client(&who, ns);
            for _ in 0..n {
                c.cmd(Command::CreateChangePack {
                    spec: PackSpec::default(),
                })
                .unwrap();
            }
            ns
        };
        let populate = if reuse {
            Duration::ZERO
        } else {
            populate.elapsed()
        };
        let mut opens: Vec<Duration> = Vec::new();
        let mut events = 0usize;
        for _ in 0..3 {
            let t = Instant::now();
            let store = Arc::new(SqliteStore::open(&root_dir, SqliteOptions::default()).unwrap());
            let h = Harness::build(store.clone(), FixedClock::new(EPOCH_2025), |_| {});
            opens.push(t.elapsed());
            events = store
                .journal_head(&ns)
                .unwrap()
                .map(|(s, _)| s as usize)
                .unwrap_or(0);
            drop(h);
        }
        opens.sort();
        let line = format!(
            "{{\"packs\":{n},\"events\":{events},\"populate_s\":{:.1},\"open_ms_min\":{:.1},\"open_ms_median\":{:.1},\"open_ms_max\":{:.1},\"root_bytes\":{}}}",
            populate.as_secs_f64(),
            opens[0].as_secs_f64() * 1e3,
            opens[1].as_secs_f64() * 1e3,
            opens[2].as_secs_f64() * 1e3,
            dir_size(&root_dir)
        );
        println!("{line}");
        out.push(line);
    }
    if let Ok(path) = std::env::var("BENCH_OUT") {
        std::fs::write(path, out.join("\n") + "\n").unwrap();
    }
}
