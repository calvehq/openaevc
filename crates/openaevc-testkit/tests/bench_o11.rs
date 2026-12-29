//! O11 baseline profiling (plan §18.2.1). Opt-in, release mode:
//!
//! ```text
//! BENCH_OUT=<file.jsonl> cargo test --release -p openaevc-testkit --all-features \
//!     --test bench_o11 -- --ignored --nocapture
//! ```
//!
//! Uses only APIs present at `master` and later, so the same file measures both. SQLite data
//! root, `Durability::Full`, fixed clock. Per scale N (packs already present): p50/p95/p99 of
//! `CreateChangePack`, `SealChangePack` (empty pack), `GetChangePack`, `ListEvents` (100), the
//! runtime start-up time over the populated root (journal + state verification) and the mean
//! canonical receipt size.

use std::time::{Duration, Instant};

use openaevc::protocol::*;
use openaevc_testkit::*;

fn pct(mut v: Vec<Duration>, p: f64) -> f64 {
    v.sort();
    let i = ((v.len() as f64 - 1.0) * p).round() as usize;
    v[i].as_secs_f64() * 1e3
}

fn stats(name: &str, n: usize, v: Vec<Duration>) -> String {
    format!(
        "{{\"op\":\"{name}\",\"packs\":{n},\"samples\":{},\"p50_ms\":{:.3},\"p95_ms\":{:.3},\"p99_ms\":{:.3}}}",
        v.len(),
        pct(v.clone(), 0.50),
        pct(v.clone(), 0.95),
        pct(v, 0.99)
    )
}

#[test]
#[ignore = "benchmark: run explicitly in release mode"]
fn o11_baseline() {
    let scales: Vec<usize> = std::env::var("BENCH_SCALES")
        .unwrap_or_else(|_| "1,100,1000".into())
        .split(',')
        .map(|s| s.trim().parse().unwrap())
        .collect();
    let samples = 30;
    let mut out = Vec::new();
    for &n in &scales {
        let dir = tempfile::tempdir().unwrap();
        let root = Identity::generate();
        let (ns, packs) = {
            let h = Harness::sqlite(dir.path());
            let ns = h.create_namespace(&root);
            let packs: Vec<PackId> = (0..n).map(|_| h.create_pack(&root, ns)).collect();
            let c = h.client(&root, ns);
            let mut create = Vec::new();
            let mut seal = Vec::new();
            let mut get = Vec::new();
            let mut events = Vec::new();
            let mut receipt_bytes = 0usize;
            for i in 0..samples {
                let t = Instant::now();
                let r = c
                    .cmd(Command::CreateChangePack {
                        spec: PackSpec::default(),
                    })
                    .unwrap();
                create.push(t.elapsed());
                let o = c.query(Query::GetObject { digest: r.receipt }).unwrap();
                receipt_bytes += o["canonical"].as_str().unwrap().len() * 3 / 4;
                let p: PackId = receipt_id(&r);
                let t = Instant::now();
                c.cmd(Command::SealChangePack {
                    pack: p,
                    expected_generation: 1,
                })
                .unwrap();
                seal.push(t.elapsed());
                let target = packs.get(i % n.max(1)).copied().unwrap_or(p);
                let t = Instant::now();
                c.query(Query::GetChangePack {
                    pack: target,
                    generation: None,
                })
                .unwrap();
                get.push(t.elapsed());
                let t = Instant::now();
                c.query(Query::ListEvents {
                    after: 0,
                    limit: Some(100),
                    kinds: vec![],
                })
                .unwrap();
                events.push(t.elapsed());
            }
            out.push(stats("create_change_pack", n, create));
            out.push(stats("seal_change_pack", n, seal));
            out.push(stats("get_change_pack", n, get));
            out.push(stats("list_events_100", n, events));
            out.push(format!(
                "{{\"op\":\"receipt_size\",\"packs\":{n},\"mean_bytes\":{}}}",
                receipt_bytes / samples
            ));
            (ns, packs)
        };
        let _ = (ns, packs);
        // Start-up over the populated root: journal and state verification are O(events + rows).
        let mut startup = Vec::new();
        for _ in 0..5 {
            let t = Instant::now();
            let h = Harness::sqlite(dir.path());
            startup.push(t.elapsed());
            drop(h);
        }
        out.push(stats("startup", n, startup));
    }
    let text = out.join("\n") + "\n";
    print!("{text}");
    if let Ok(path) = std::env::var("BENCH_OUT") {
        std::fs::write(path, text).unwrap();
    }
}
