//! O11 measurements for the performance ADR (plan §18.2.1, PADR-15) beyond `bench_o11`.
//! Opt-in, release mode:
//!
//! ```text
//! BENCH_OUT=<file.jsonl> cargo test --release -p openaevc-testkit --all-features \
//!     --test bench_o11_ext -- --ignored --nocapture --test-threads 1
//! ```
//!
//! - `command.*`: whole-command latency on the in-memory store, which excludes fsync. That is
//!   the CPU cost of envelope decode, signature verification, the authority check and the
//!   handler. `CreateChangePack` runs as the Namespace root (no chain) and as a principal holding
//!   a delegated grant (authority-chain walk).
//! - `crypto.*` / `canonical.*`: Ed25519 sign/verify of a request-sized message; canonical
//!   encoding and SHA-256 against object size.
//! - `effect.admission`: one `kv_set` effect through the reference-kv extension
//!   (`validate_effect` + `apply_effect`, two process spawns). It is the difference between a
//!   run with one effect and a run with none, measured on the in-memory store.
//! - `events.bytes_per_command`, `requests.rows_per_10k`, `requests.sqlite_bytes_per_10k`
//!   (D3 growth): canonical event bytes per command, request rows retained after 10 000
//!   commands, and SQLite data-root growth over those commands (`Durability::Normal`, so the
//!   growth is not dominated by fsync waits; bytes do not depend on durability).
//!
//! `samples` is ≥ 30 per distribution (§18.2.1). Results are single runs on the recorded host.

use std::time::{Duration, Instant};

use openaevc::crypto::{Domain, Signer};
use openaevc::protocol::*;
use openaevc::store::{SqliteOptions, SqliteStore, Store};
use openaevc_testkit::*;
use serde_json::{json, Value};

fn pct(v: &mut [Duration], p: f64) -> f64 {
    v.sort();
    let i = ((v.len() as f64 - 1.0) * p).round() as usize;
    v[i].as_secs_f64() * 1e3
}

fn stats(op: &str, extra: &str, mut v: Vec<Duration>) -> String {
    format!(
        "{{\"op\":\"{op}\"{extra},\"samples\":{},\"p50_ms\":{:.4},\"p95_ms\":{:.4},\"p99_ms\":{:.4}}}",
        v.len(),
        pct(&mut v, 0.50),
        pct(&mut v, 0.95),
        pct(&mut v, 0.99)
    )
}

fn time<T>(f: impl FnOnce() -> T) -> Duration {
    let t = Instant::now();
    std::hint::black_box(f());
    t.elapsed()
}

fn dir_bytes(p: &std::path::Path) -> u64 {
    std::fs::read_dir(p)
        .unwrap()
        .filter_map(|e| e.ok()?.metadata().ok())
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .sum()
}

#[test]
#[ignore = "benchmark: run explicitly in release mode"]
fn o11_extended() {
    let samples = 200;
    let mut out = Vec::new();

    // Command overhead on the in-memory store.
    {
        let h = Harness::new();
        let root = Identity::generate();
        let ns = h.create_namespace(&root);
        let alice = h.register_key_principal(&root, ns);
        h.grant(&root, ns, &alice, &["changepack.create"]);
        let c = h.client(&root, ns);
        let a = h.client(&alice, ns);
        let spec = || Command::CreateChangePack {
            spec: PackSpec::default(),
        };
        let (mut root_create, mut granted_create, mut seal, mut get) =
            (vec![], vec![], vec![], vec![]);
        for _ in 0..samples {
            let mut p = None;
            root_create.push(time(|| p = Some(c.cmd(spec()).unwrap())));
            let p: PackId = receipt_id(&p.unwrap());
            granted_create.push(time(|| a.cmd(spec()).unwrap()));
            seal.push(time(|| {
                c.cmd(Command::SealChangePack {
                    pack: p,
                    expected_generation: 1,
                })
                .unwrap()
            }));
            get.push(time(|| {
                c.query(Query::GetChangePack {
                    pack: p,
                    generation: None,
                })
                .unwrap()
            }));
        }
        let mem = ",\"store\":\"memory\"";
        out.push(stats("command.create_change_pack.root", mem, root_create));
        out.push(stats(
            "command.create_change_pack.granted",
            mem,
            granted_create,
        ));
        out.push(stats("command.seal_change_pack", mem, seal));
        out.push(stats("query.get_change_pack", mem, get));

        // Event bytes per command over everything above (3 commands per sample).
        let events = h.events(&root, ns);
        let bytes: usize = events
            .iter()
            .map(|e| openaevc::canonical::encode(e).unwrap().len())
            .sum();
        out.push(format!(
            "{{\"op\":\"events.bytes_per_command\",\"events\":{},\"commands\":{},\"mean_bytes\":{}}}",
            events.len(),
            samples * 3,
            bytes / (samples * 3)
        ));
    }

    // Signature and encoding costs.
    {
        let key = openaevc::crypto::SigningKey::generate();
        let pk = key.public_key();
        let msg = vec![7u8; 1024];
        let (mut sign, mut verify) = (vec![], vec![]);
        for _ in 0..samples {
            let mut s = None;
            sign.push(time(|| s = Some(key.sign(Domain::Request, &msg))));
            let s = s.unwrap();
            verify.push(time(|| {
                openaevc::crypto::verify(&pk, Domain::Request, &msg, &s).unwrap()
            }));
        }
        out.push(stats("crypto.ed25519_sign", ",\"bytes\":1024", sign));
        out.push(stats(
            "crypto.ed25519_verify_strict",
            ",\"bytes\":1024",
            verify,
        ));
        for size in [1usize << 10, 64 << 10, 1 << 20] {
            let v: Value = json!({"kind": "bench", "data": "x".repeat(size)});
            let (mut enc, mut hash) = (vec![], vec![]);
            for _ in 0..samples.min(60) {
                let mut bytes = None;
                enc.push(time(|| {
                    bytes = Some(openaevc::canonical::encode(&v).unwrap())
                }));
                let b = bytes.unwrap();
                hash.push(time(|| openaevc::crypto::sha256(&b)));
            }
            let extra = format!(",\"bytes\":{size}");
            out.push(stats("canonical.encode", &extra, enc));
            out.push(stats("crypto.sha256", &extra, hash));
        }
    }

    // Effect admission through the reference-kv extension.
    {
        let ext = Extensions::install();
        let h = Harness::with_extensions(&ext);
        let root = Identity::generate();
        let ns = h.create_namespace(&root);
        h.setup_kv(&root, ns, &ext);
        let (mut with, mut without) = (vec![], vec![]);
        for i in 0..40 {
            let p = h.create_pack(&root, ns);
            without.push(time(|| {
                h.run(&root, ns, p, &mut ScriptedHarness { effects: vec![] })
            }));
            let p = h.create_pack(&root, ns);
            let effects = vec![kv_set(&format!("k{i}"), "v")];
            with.push(time(|| {
                h.run(&root, ns, p, &mut ScriptedHarness { effects })
            }));
        }
        let (w, wo) = (pct(&mut with.clone(), 0.5), pct(&mut without.clone(), 0.5));
        out.push(stats("run.with_one_effect", ",\"store\":\"memory\"", with));
        out.push(stats(
            "run.without_effects",
            ",\"store\":\"memory\"",
            without,
        ));
        out.push(format!(
            "{{\"op\":\"effect.admission\",\"p50_ms\":{:.3},\"method\":\"p50(run with one kv_set) - p50(run without)\"}}",
            w - wo
        ));
    }

    // D3 request-row growth per 10 000 commands.
    {
        let dir = tempfile::tempdir().unwrap();
        let mut opts = SqliteOptions::create();
        opts.durability = openaevc::store::Durability::Normal;
        let store = std::sync::Arc::new(SqliteStore::open(dir.path(), opts).unwrap());
        let h = Harness::build(
            store.clone(),
            openaevc::core::FixedClock::new(EPOCH_2025),
            |c| c.max_requests_per_caller = 1_000_000,
        );
        let root = Identity::generate();
        let ns = h.create_namespace(&root);
        let c = h.client(&root, ns);
        let before_rows = store.count_requests(&root.id()).unwrap();
        let before_bytes = dir_bytes(dir.path());
        let t = Instant::now();
        for _ in 0..10_000 {
            c.cmd(Command::CreateChangePack {
                spec: PackSpec::default(),
            })
            .unwrap();
        }
        let elapsed = t.elapsed().as_secs_f64();
        let rows = store.count_requests(&root.id()).unwrap() - before_rows;
        let bytes = dir_bytes(dir.path()) - before_bytes;
        out.push(format!(
            "{{\"op\":\"requests.rows_per_10k\",\"rows\":{rows},\"command\":\"CreateChangePack\"}}"
        ));
        out.push(format!(
            "{{\"op\":\"requests.sqlite_bytes_per_10k\",\"bytes\":{bytes},\"note\":\"whole data root (packs, events, receipts, request rows) incl. WAL\",\"elapsed_s\":{elapsed:.1}}}"
        ));
    }

    let text = out.join("\n") + "\n";
    print!("{text}");
    if let Ok(path) = std::env::var("BENCH_OUT") {
        std::fs::write(path, text).unwrap();
    }
}
