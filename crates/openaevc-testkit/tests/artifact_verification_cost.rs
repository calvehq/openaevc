//! Opt-in measurement of host-side artifact verification (AEVC-EXT-0008/0021, ADR 0037): the
//! time and the bytes read and written by `ExecCache::verified` per invocation, for the debug
//! and release builds of reference-kv, on a first use, on repeated warm uses, on repeated uses
//! with the page cache evicted, and evicted under induced I/O pressure. Asserts nothing about
//! timing; it prints the distributions.
//!
//! `cargo test -p openaevc-testkit --all-features --test artifact_verification_cost -- --ignored --nocapture`
//! (`AEVC_VERIFIES=<n>`, default 20; `AEVC_EXT_PROGRAMS=<path>:<path>` overrides the artifacts.)

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use openaevc::extension::artifact::ExecCache;
use openaevc::protocol::Digest;

/// The call under measurement.
fn verify(cache: &ExecCache, src: &Path, pinned: Digest) -> PathBuf {
    cache
        .verified(src, pinned, Instant::now() + Duration::from_secs(3600))
        .expect("verified")
}

/// `(rchar, wchar)` of this process: bytes passed to read(2) and write(2), page cache or not.
fn io() -> (u64, u64) {
    let s = std::fs::read_to_string("/proc/self/io").unwrap_or_default();
    let f = |k: &str| {
        s.lines()
            .find_map(|l| l.strip_prefix(k))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0)
    };
    (f("rchar:"), f("wchar:"))
}

fn psi() -> String {
    std::fs::read_to_string("/proc/pressure/io")
        .ok()
        .and_then(|s| s.lines().next().map(str::to_owned))
        .unwrap_or_else(|| "n/a".into())
}

fn evict(p: &Path) {
    let st = std::process::Command::new("python3")
        .args(["-c", "import os,sys;fd=os.open(sys.argv[1],os.O_RDONLY);os.posix_fadvise(fd,0,0,os.POSIX_FADV_DONTNEED)"])
        .arg(p)
        .status()
        .unwrap();
    assert!(st.success());
}

#[derive(Default)]
struct Sample {
    times: Vec<Duration>,
    read: Vec<u64>,
    written: Vec<u64>,
}

impl Sample {
    fn print(mut self, label: &str, size: u64, io_writes_polluted: bool) {
        self.times.sort();
        let p = |q: f64| self.times[((self.times.len() - 1) as f64 * q).round() as usize];
        let mean = |v: &[u64]| v.iter().sum::<u64>() as f64 / v.len().max(1) as f64;
        println!(
            "   {label}: n={} p50 {}ms p95 {}ms max {}ms; read/verify {:.2}x artifact; written/verify {}",
            self.times.len(),
            p(0.5).as_millis(),
            p(0.95).as_millis(),
            p(1.0).as_millis(),
            mean(&self.read) / size as f64,
            if io_writes_polluted {
                "n/a (pressure writers share the process)".to_owned()
            } else {
                format!("{:.2}x artifact", mean(&self.written) / size as f64)
            }
        );
    }
}

fn measure(program: &Path, n: usize, cold: bool, fresh: bool, settled: bool) -> Sample {
    let pinned = openaevc::crypto::sha256(&std::fs::read(program).unwrap());
    let mut cache = ExecCache::new();
    if !fresh {
        // The first use, which writes the copy, is measured separately.
        verify(&cache, program, pinned);
    }
    if settled {
        // Steady state: a re-hash that starts more than 2 s after the copy was written settles
        // it (ADR 0037 step 7d); before step 7d this changes nothing.
        std::thread::sleep(Duration::from_millis(2_500));
        verify(&cache, program, pinned);
    }
    let mut s = Sample::default();
    let mut copy = None::<PathBuf>;
    for _ in 0..n {
        if fresh {
            cache = ExecCache::new();
        }
        if cold {
            evict(program);
            // A fresh cache removed the previous copy with its directory.
            if let Some(c) = copy.as_ref().filter(|_| !fresh) {
                evict(c);
            }
        }
        let (r0, w0) = io();
        let t = Instant::now();
        let c = verify(&cache, program, pinned);
        s.times.push(t.elapsed());
        let (r1, w1) = io();
        s.read.push(r1 - r0);
        s.written.push(w1 - w0);
        copy = Some(c);
    }
    s
}

#[test]
#[ignore = "measurement; run explicitly with --ignored --nocapture"]
fn artifact_verification_cost_per_invocation() {
    let n: usize = std::env::var("AEVC_VERIFIES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20);
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target");
    let programs: Vec<PathBuf> = match std::env::var("AEVC_EXT_PROGRAMS") {
        Ok(v) => v.split(':').map(PathBuf::from).collect(),
        Err(_) => ["debug", "release"]
            .iter()
            .map(|p| root.join(p).join("openaevc-ext-reference-kv"))
            .filter(|p| p.exists())
            .collect(),
    };
    for program in &programs {
        let size = std::fs::metadata(program).unwrap().len();
        println!("== {} ({size} bytes); PSI {}", program.display(), psi());
        measure(program, n, false, true, false).print("first use (new cache), warm", size, false);
        measure(program, n, false, false, false).print(
            "repeated use within 2 s of the copy, warm",
            size,
            false,
        );
        measure(program, n, false, false, true).print(
            "repeated use, settled copy, warm",
            size,
            false,
        );
        measure(program, n, true, false, true).print(
            "repeated use, settled copy, cold",
            size,
            false,
        );
    }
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
    let m = (n / 2).max(1);
    for program in &programs {
        let size = std::fs::metadata(program).unwrap().len();
        println!(
            "== I/O pressure (4 writers, 64 MiB + fsync each): {}; PSI {}",
            program.display(),
            psi()
        );
        measure(program, m, true, false, true).print(
            "repeated use, settled copy, cold",
            size,
            true,
        );
        measure(program, m, true, true, false).print("first use, cold", size, true);
        println!("   PSI after: {}", psi());
    }
    stop.store(true, Ordering::Relaxed);
    writers.into_iter().for_each(|w| w.join().unwrap());
}
