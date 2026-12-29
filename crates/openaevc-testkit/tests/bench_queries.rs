//! ADR 0029 decision 6 and gate M6: the latency of an indexed first page and of a ChangePack status
//! read, at scale. Opt-in, release mode:
//!
//! ```text
//! BENCH_SCALES=10000,100000 BENCH_OUT=<file.jsonl> \
//!   cargo test --release -p openaevc-testkit --all-features --test bench_queries -- --ignored --nocapture
//! ```
//!
//! Per scale N: one Namespace with N ChangePacks created through signed commands, every fourth
//! one sealed. Population uses `synchronous=NORMAL`, for population speed only. The root is then
//! reopened with the default options.
//!
//! Each query is a real signed query through the runtime: authentication, authorization and,
//! for a derived page, the per-row cross-check. Methodology (ADR 0029 decision 2): 20 warm-up
//! queries per kind are discarded, then 3 runs of 50 samples each, with p50/p95/p99 per run and
//! the median of the runs. Queries:
//! - `ListChangePacks{state: OPEN, limit: 50}` and `{state: SEALED, limit: 50}`: the first page,
//!   which must be served by the derived index;
//! - `GetChangePack` of a pack picked pseudo-randomly from the whole range.
//!
//! The 100 ms first-page and 150 ms status-read p95 targets are provisional (decision 6). Each
//! line reports them as `within_provisional_target`; nothing here asserts them.

use std::sync::Arc;
use std::time::{Duration, Instant};

use openaevc::core::FixedClock;
use openaevc::protocol::*;
use openaevc::store::{Durability, SqliteOptions, SqliteStore};
use openaevc_testkit::*;

const WARMUP: usize = 20;
const RUNS: usize = 3;
const SAMPLES: usize = 50;

fn pct(v: &mut [Duration], p: f64) -> f64 {
    v.sort();
    v[((v.len() as f64 * p).ceil() as usize).clamp(1, v.len()) - 1].as_secs_f64() * 1e3
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

/// Peak resident memory of this process so far, in KiB (Linux `VmHWM`; `None` elsewhere).
fn peak_rss_kib() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))?
        .trim()
        .trim_end_matches(" kB")
        .parse()
        .ok()
}

#[test]
#[ignore = "benchmark: run explicitly in release mode"]
fn first_page_and_status_read_at_scale() {
    let scales: Vec<usize> = std::env::var("BENCH_SCALES")
        .unwrap_or_else(|_| "10000,100000".into())
        .split(',')
        .map(|s| s.trim().parse().unwrap())
        .collect();
    let mut out = Vec::new();
    for n in scales {
        let dir = tempfile::tempdir().unwrap();
        let who = Identity::generate();
        let populate = Instant::now();
        let (ns, packs) = {
            let opts = SqliteOptions {
                durability: Durability::Normal,
                ..SqliteOptions::create()
            };
            let store = Arc::new(SqliteStore::open(dir.path(), opts).unwrap());
            let h = Harness::build(store, FixedClock::new(EPOCH_2025), |_| {});
            let ns = h.create_namespace(&who);
            let c = h.client(&who, ns);
            let mut packs = Vec::with_capacity(n);
            for i in 0..n {
                let pack: PackId = receipt_id(
                    &c.cmd(Command::CreateChangePack {
                        spec: PackSpec::default(),
                    })
                    .unwrap(),
                );
                if i % 4 == 0 {
                    c.cmd(Command::SealChangePack {
                        pack,
                        expected_generation: 1,
                    })
                    .unwrap();
                }
                packs.push(pack);
            }
            (ns, packs)
        };
        let populate = populate.elapsed();

        let store = Arc::new(SqliteStore::open(dir.path(), SqliteOptions::default()).unwrap());
        let h = Harness::build(store, FixedClock::new(EPOCH_2025), |_| {});
        let c = h.client(&who, ns);
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64 ^ n as u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let run = |q: &mut dyn FnMut() -> Query, check: &dyn Fn(&serde_json::Value)| {
            for _ in 0..WARMUP {
                check(&c.query(q()).unwrap());
            }
            let mut runs = Vec::new();
            for _ in 0..RUNS {
                let mut v = Vec::with_capacity(SAMPLES);
                for _ in 0..SAMPLES {
                    let q = q();
                    let t = Instant::now();
                    let r = c.query(q).unwrap();
                    v.push(t.elapsed());
                    check(&r);
                }
                runs.push([pct(&mut v, 0.50), pct(&mut v, 0.95), pct(&mut v, 0.99)]);
            }
            runs
        };
        let derived = |r: &serde_json::Value| {
            assert_eq!(r["index"], "derived", "{r}");
            assert_eq!(r["index_stale"], false, "{r}");
            assert_eq!(r["packs"].as_array().unwrap().len(), 50, "{r}");
        };
        let page = |state| {
            move || Query::ListChangePacks {
                state: Some(state),
                after: None,
                limit: Some(50),
                authoritative: None,
            }
        };
        let open = run(&mut page(PackState::Open), &derived);
        let sealed = run(&mut page(PackState::Sealed), &derived);
        let status = run(
            &mut || Query::GetChangePack {
                pack: packs[(next() % n as u64) as usize],
                generation: None,
            },
            &|r| assert!(r["state"].is_string(), "{r}"),
        );
        let summary = |name: &str, runs: &[[f64; 3]], target_ms: f64| {
            let p95 = median(runs.iter().map(|r| r[1]).collect());
            format!(
                "\"{name}\":{{\"runs_p50_p95_p99_ms\":{runs:?},\"median_p50_ms\":{:.3},\"median_p95_ms\":{p95:.3},\"median_p99_ms\":{:.3},\"provisional_target_p95_ms\":{target_ms},\"within_provisional_target\":{}}}",
                median(runs.iter().map(|r| r[0]).collect()),
                median(runs.iter().map(|r| r[2]).collect()),
                p95 <= target_ms
            )
        };
        let line = format!(
            "{{\"packs\":{n},\"sealed\":{},\"populate_s\":{:.1},\"warmup\":{WARMUP},\"runs\":{RUNS},\"samples\":{SAMPLES},{},{},{},\"peak_rss_kib\":{}}}",
            n.div_ceil(4),
            populate.as_secs_f64(),
            summary("first_page_open", &open, 100.0),
            summary("first_page_sealed", &sealed, 100.0),
            summary("status_read", &status, 150.0),
            peak_rss_kib().map_or("null".into(), |k| k.to_string()),
        );
        println!("{line}");
        out.push(line);
    }
    if let Ok(path) = std::env::var("BENCH_OUT") {
        std::fs::write(path, out.join("\n") + "\n").unwrap();
    }
}
