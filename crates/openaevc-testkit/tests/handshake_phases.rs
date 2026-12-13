//! Opt-in measurement for the extension-handshake deadline flake: per-phase handshake timings of the reference-kv executable, idle and under
//! induced I/O pressure, for two paths:
//!
//! * `unpinned`: the pre-ADR-0037 startup, where the extension hashes its own executable before
//!   `hello` (kept as the regression workload of the 33/40 failure);
//! * `pinned`: the host verifies the artifact, runs a host-private copy and passes the digest
//!   (AEVC-EXT-0021), so the extension does not read itself.
//!
//! It asserts nothing about timing; it prints the distributions. Failures are counted per budget.
//!
//! `cargo test -p openaevc-testkit --all-features --test handshake_phases -- --ignored --nocapture`
//! (`AEVC_HANDSHAKES=<n>`, default 40 per condition; `AEVC_EVICT=1` evicts the registered
//! executable from the page cache before each handshake, with `posix_fadvise(DONTNEED)` via
//! Python, to model a cold cache without root; `AEVC_EXT_PROGRAM=<path>` measures another build
//! of the extension, for example a release build). The budgets are the defaults (10 s startup,
//! 10 s protocol); the pre-ADR-0037 host had one 10 s deadline covering both.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use openaevc::extension::host::{self, Entrypoint, HandshakeTimings, HostLimits};
use openaevc_testkit::Extensions;

fn psi() -> String {
    std::fs::read_to_string("/proc/pressure/io")
        .ok()
        .and_then(|s| s.lines().next().map(str::to_owned))
        .unwrap_or_else(|| "n/a".into())
}

fn summary(name: &str, xs: &mut [Duration]) -> String {
    if xs.is_empty() {
        return format!("{name}: none");
    }
    xs.sort();
    let p = |q: f64| xs[((xs.len() - 1) as f64 * q).round() as usize].as_millis();
    format!(
        "{name}: p50 {}ms p95 {}ms max {}ms",
        p(0.5),
        p(0.95),
        p(1.0)
    )
}

fn run(label: &str, ep: &Entrypoint, n: usize) {
    let limits = HostLimits::default();
    let label = format!(
        "{label} [{}]",
        if ep.pinned.is_some() {
            "pinned: verified copy, digest passed"
        } else {
            "unpinned: extension self-hashes"
        }
    );
    let before = psi();
    let (mut spawned, mut hello, mut validated, mut closed) = (vec![], vec![], vec![], vec![]);
    let mut failures = vec![];
    let evict = std::env::var("AEVC_EVICT").is_ok_and(|v| v == "1");
    for i in 0..n {
        if evict {
            let st = std::process::Command::new("python3")
                .args(["-c", "import os,sys;fd=os.open(sys.argv[1],os.O_RDONLY);os.posix_fadvise(fd,0,0,os.POSIX_FADV_DONTNEED)"])
                .arg(&ep.program)
                .status()
                .unwrap();
            assert!(st.success());
        }

        let (r, t): (_, HandshakeTimings) = host::handshake_timed(ep, &limits);
        spawned.extend(t.spawned);
        hello.extend(t.hello.zip(t.spawned).map(|(h, s)| h - s));
        validated.extend(t.validated.zip(t.hello).map(|(v, h)| v - h));
        closed.extend(t.closed.zip(t.validated.or(t.hello)).map(|(c, v)| c - v));
        if let Err(e) = r {
            failures.push(format!("#{i}: {e:?} [{t}]"));
        }
    }
    println!(
        "== {label}{}: {n} handshakes;",
        if evict { " (cold cache)" } else { "" }
    );
    println!("   PSI before: {before}; after: {}", psi());
    println!(
        "   {}",
        summary("spawn (start -> exec returned)", &mut spawned)
    );
    println!(
        "   {}",
        summary("startup (exec -> hello frame)", &mut hello)
    );
    println!(
        "   {}",
        summary("validation (hello -> validated)", &mut validated)
    );
    println!("   {}", summary("close (-> reaped)", &mut closed));
    println!("   failures: {}", failures.len());
    for f in failures {
        println!("   {f}");
    }
}

#[test]
#[ignore = "measurement; run explicitly with --ignored --nocapture"]
fn handshake_phase_timings_idle_and_under_io_pressure() {
    let n: usize = std::env::var("AEVC_HANDSHAKES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(40);
    let ext = Extensions::install();
    let program = std::env::var_os("AEVC_EXT_PROGRAM")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| ext.path("openaevc-ext-reference-kv"));
    println!("artifact: {}", program.display());
    let digest = openaevc::crypto::sha256(&std::fs::read(&program).unwrap());
    let unpinned = Entrypoint {
        program: program.clone(),
        args: vec![],
        pinned: None,
    };
    let pinned = Entrypoint {
        pinned: Some(digest),
        ..unpinned.clone()
    };
    for ep in [&unpinned, &pinned] {
        run("idle", ep, n);
    }
    // Induced I/O pressure: writers that fill and fsync files continuously.
    let stop = Arc::new(AtomicBool::new(false));
    let dir = tempfile::tempdir().unwrap();
    let writers: Vec<_> = (0..4)
        .map(|w| {
            let (stop, path) = (stop.clone(), dir.path().join(format!("pressure-{w}")));
            std::thread::spawn(move || {
                let block = vec![0x5au8; 1 << 20];
                while !stop.load(Ordering::Relaxed) {
                    let mut f = std::fs::File::create(&path).unwrap();
                    for _ in 0..64 {
                        f.write_all(&block).unwrap();
                    }
                    f.sync_all().unwrap();
                }
            })
        })
        .collect();
    std::thread::sleep(Duration::from_secs(3));
    for ep in [&unpinned, &pinned] {
        run("I/O pressure (4 writers, 64 MiB + fsync each)", ep, n);
    }
    stop.store(true, Ordering::Relaxed);
    writers.into_iter().for_each(|w| w.join().unwrap());
}
