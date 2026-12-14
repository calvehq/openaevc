//! Scenario K (rev 2): large artifact exchange between two runtimes.
//!
//! Size: `OPENAEVC_SCENARIO_K_BYTES` (default 24 MiB, the FULL-profile run). The plan's 300 MiB
//! workload is the explicit profile `OPENAEVC_SCENARIO_K_BYTES=314572800`
//! (`scenarios::k::large_300_mib`, run with `--ignored`); a run without it has not exercised
//! that profile.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use openaevc::protocol::*;
use openaevc_sdk::{chunked, OpenAevcClient, TypedClient};
use serde_json::json;

use crate::ctx::{ensure, expect_code, Check, Ctx};
use crate::target::{Client, Target};
use crate::CaseResult;

const BIG_CHUNK: usize = 4 << 20;
const SMALL_CHUNK: usize = 64 << 10;
const MIB: u64 = 1 << 20;
/// Peak RSS growth of the serving process allowed during the exchange, whatever the size.
const RSS_BOUND: u64 = 160 * MIB;

/// Deterministic content: `seed` selects the stream; every MiB differs.
fn content(seed: u8, off: u64, len: usize) -> Vec<u8> {
    (off..off + len as u64)
        .map(|x| ((x.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8) ^ seed ^ ((x >> 20) as u8))
        .collect()
}

/// Current resident memory of `pid` in bytes (Linux RSS, macOS resident size, Windows working
/// set; `openaevc-procinfo`). `None` if unreadable, never zero.
fn vm_rss(pid: u32) -> Option<u64> {
    openaevc_procinfo::resident_bytes(pid)
}

/// The process serving the target: this one in-process; for a daemon, the process its
/// lifecycle controller runs, or (Linux, other controllers) the process holding files open in
/// its data root.
fn serving_pid(cx: &Ctx) -> Option<u32> {
    if !cx.target.is_remote() {
        return Some(std::process::id());
    }
    let l = cx.target.lifecycle()?;
    if let Some(pid) = l.pid() {
        return Some(pid);
    }
    let root = std::fs::canonicalize(l.data_root()).ok()?;
    for e in std::fs::read_dir("/proc").ok()?.flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(e.path().join("fd")) else {
            continue;
        };
        if fds
            .flatten()
            .any(|f| std::fs::read_link(f.path()).is_ok_and(|p| p.starts_with(&root)))
        {
            return Some(pid);
        }
    }
    None
}

/// Samples the RSS of `pid` every 20 ms until dropped; `peak()` is the highest sample. Every
/// sample must be readable: one failed reading makes the whole measurement unusable, so a lost
/// sample can never pass as zero growth.
struct RssSampler {
    stop: Arc<AtomicBool>,
    peak: Arc<AtomicU64>,
    samples: Arc<AtomicU64>,
    failures: Arc<AtomicU64>,
    pid: u32,
    base: u64,
    /// macOS physical footprint at the baseline (diagnostic only).
    footprint: Option<u64>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl RssSampler {
    fn start(pid: u32) -> Option<Self> {
        let base = vm_rss(pid)?;
        let stop = Arc::new(AtomicBool::new(false));
        let peak = Arc::new(AtomicU64::new(base));
        let (samples, failures) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
        let (s, p, n, f) = (
            stop.clone(),
            peak.clone(),
            samples.clone(),
            failures.clone(),
        );
        let thread = std::thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                Self::sample(pid, &p, &n, &f);
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        });
        Some(RssSampler {
            stop,
            peak,
            samples,
            failures,
            pid,
            base,
            footprint: openaevc_procinfo::footprint_bytes(pid),
            thread: Some(thread),
        })
    }

    fn sample(pid: u32, peak: &AtomicU64, samples: &AtomicU64, failures: &AtomicU64) {
        match vm_rss(pid) {
            Some(r) => {
                peak.fetch_max(r, Ordering::Relaxed);
                samples.fetch_add(1, Ordering::Relaxed);
            }
            None => {
                failures.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// `Ok(growth in bytes)`, or `Err` when any sample failed or none was taken after the
    /// baseline. Both carry the base, peak and sample counts for the report.
    fn growth(mut self) -> Result<(u64, String), String> {
        // One final reading, so the exchange's end state is always sampled.
        Self::sample(self.pid, &self.peak, &self.samples, &self.failures);
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let (peak, n, f) = (
            self.peak.load(Ordering::Relaxed),
            self.samples.load(Ordering::Relaxed),
            self.failures.load(Ordering::Relaxed),
        );
        let mut diag = format!(
            "base {} B, peak {peak} B, {n} samples, {f} failed",
            self.base
        );
        if let (Some(a), Some(b)) = (self.footprint, openaevc_procinfo::footprint_bytes(self.pid)) {
            diag.push_str(&format!("; footprint base {a} B, end {b} B"));
        }
        if f > 0 || n == 0 {
            return Err(diag);
        }
        Ok((peak.saturating_sub(self.base), diag))
    }
}

async fn all_pages(c: &Client, q: impl Fn(Option<Digest>) -> Query) -> Result<Vec<Digest>, String> {
    let mut out = vec![];
    let mut after = None;
    loop {
        let page = c.query(q(after)).await.c()?;
        let objs: Vec<Digest> =
            serde_json::from_value(page["objects"].clone()).map_err(|e| e.to_string())?;
        out.extend(objs);
        match page["next"].as_str() {
            Some(n) => after = Some(n.parse().map_err(|e| format!("next: {e:?}"))?),
            None => return Ok(out),
        }
    }
}

/// Diagnostics: with `OPENAEVC_SCENARIO_K_TRACE=<file>`, appends `unix_ms event` lines that mark
/// request boundaries, to line up with the daemon's `OPENAEVC_MALLOC_TRACE` samples.
fn trace(event: std::fmt::Arguments<'_>) {
    use std::io::Write;
    let Some(path) = std::env::var_os("OPENAEVC_SCENARIO_K_TRACE") else {
        return;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(f, "{now} {event}");
    }
}

/// What one transfer sent.
#[derive(Debug, Default, PartialEq, Eq)]
struct Sent {
    chunks: BTreeSet<Digest>,
    objects: usize,
}

/// Copies the closure `digests` from `src` to `dst`: only what `ComputeMissingObjects` reports
/// missing is sent; a missing manifest goes through a staging session on the receiver, sending
/// exactly the chunks it reports missing (fetched one at a time from the source).
async fn transfer(src: &Client, dst: &Client, digests: Vec<Digest>) -> Result<Sent, String> {
    let missing: Vec<Digest> = serde_json::from_value(
        dst.query(Query::ComputeMissingObjects { digests })
            .await
            .c()?,
    )
    .map_err(|e| e.to_string())?;
    let mut sent = Sent::default();
    let mut rest = vec![];
    for d in &missing {
        let obj = src.get_object(*d).await.c()?;
        match obj.kind() {
            ObjectKind::Blob => {} // sent through its manifest's staging session
            ObjectKind::BlobManifest => {
                let m: BlobManifest = obj.body().c()?;
                dst.command(Command::BeginUpload {
                    manifest: ObjectUpload {
                        digest: *d,
                        bytes: obj.bytes().to_vec(),
                    },
                })
                .await
                .c()?;
                let mut after = None;
                loop {
                    let page = dst
                        .query(Query::GetUpload {
                            manifest: *d,
                            after,
                            limit: None,
                        })
                        .await
                        .c()?;
                    let idx: Vec<u32> = serde_json::from_value(page["missing"].clone())
                        .map_err(|e| e.to_string())?;
                    for i in idx {
                        let chunk = m.chunks[i as usize];
                        let bytes = src.get_object(chunk).await.c()?.bytes().to_vec();
                        trace(format_args!("chunk.begin {i} {}", bytes.len()));
                        dst.command(Command::PutStagedChunk {
                            manifest: *d,
                            index: i,
                            bytes,
                        })
                        .await
                        .c()?;
                        trace(format_args!("chunk.end {i}"));
                        ensure(
                            sent.chunks.insert(chunk),
                            format!("chunk {chunk} sent twice"),
                        )?;
                    }
                    match page["next"].as_u64() {
                        Some(n) => after = Some(n as u32),
                        None => break,
                    }
                }
                trace(format_args!("finalize.begin {d}"));
                dst.command(Command::FinalizeUpload { manifest: *d })
                    .await
                    .c()?;
                trace(format_args!("finalize.end {d}"));
                sent.objects += 1;
            }
            _ => rest.push((*d, obj.bytes().to_vec())),
        }
    }
    // Other objects reference each other: admit them as their references arrive.
    while !rest.is_empty() {
        let before = rest.len();
        let mut later = vec![];
        for (digest, bytes) in rest {
            match dst
                .command(Command::PutImmutableObject {
                    digest,
                    bytes: bytes.clone(),
                })
                .await
            {
                Ok(_) => sent.objects += 1,
                Err(e) if e.code == ErrorCode::ContentMissing => later.push((digest, bytes)),
                Err(e) => return Err(format!("import {digest}: {} {}", e.code, e.message)),
            }
        }
        ensure(later.len() < before, "the closure does not resolve")?;
        rest = later;
    }
    Ok(sent)
}

pub async fn scenario_k(cx: &Ctx) -> CaseResult {
    let total: u64 = std::env::var("OPENAEVC_SCENARIO_K_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(24 * MIB);
    let pid = serving_pid(cx).ok_or_else(|| {
        format!(
            "{}the serving process's memory needs a lifecycle controller (remote target)",
            crate::NOT_EXERCISED
        )
    })?;
    // The sending runtime: its own in-process reference runtime over SQLite.
    let src_cx =
        Ctx::new(Target::in_process(cx.target.extensions().map(|p| p.to_path_buf()), true).c()?);
    let a = src_cx.namespace().await?;
    let b = cx.namespace().await?;
    let big_chunks = total.div_ceil(BIG_CHUNK as u64);
    let half = (big_chunks / 2) * BIG_CHUNK as u64;
    let small = (total / 16).max(SMALL_CHUNK as u64 + 17);
    // X (4 MiB chunks), Y sharing X's first half of chunks, W (64 KiB chunks).
    let x = chunked::upload(&a.root, |o, n| Ok(content(1, o, n)), total, BIG_CHUNK, None)
        .await
        .c()?;
    let y = chunked::upload(
        &a.root,
        |o, n| {
            Ok(if o < half {
                content(1, o, n)
            } else {
                content(2, o, n)
            })
        },
        total,
        BIG_CHUNK,
        None,
    )
    .await
    .c()?;
    let w = chunked::upload(
        &a.root,
        |o, n| Ok(content(3, o, n)),
        small,
        SMALL_CHUNK,
        None,
    )
    .await
    .c()?;
    let mx: BlobManifest = a.root.get_object(x).await.c()?.body().c()?;
    let my: BlobManifest = a.root.get_object(y).await.c()?.body().c()?;
    let mw: BlobManifest = a.root.get_object(w).await.c()?.body().c()?;
    // A promoted pack whose evidence references X and W, in a Baseline.
    let pack = a.root.create_change_pack(PackSpec::default()).await.c()?;
    let cand = a.root.seal(pack, 1).await.c()?;
    for (m, kind) in [
        (x, "org.openaevc.scenario.artifact"),
        (w, "org.openaevc.scenario.small-artifact"),
    ] {
        a.root
            .command(Command::RegisterEvidence {
                pack,
                generation: 1,
                candidate: cand,
                kind: kind.into(),
                payload: Blob {
                    media_type: "application/octet-stream".into(),
                    data: vec![],
                },
                schema: None,
                sources: vec![],
                extension: None,
                payload_ref: Some(m),
            })
            .await
            .c()?;
    }
    let q = a.root.refresh_qualification(pack, 1).await.c()?;
    ensure(
        q.result.state.as_deref() == Some("QUALIFIED"),
        "source pack qualifies",
    )?;
    let promoted = a.root.promote(pack, 1).await.c()?;
    let (baseline_id, baseline) = a.root.create_baseline(vec![promoted], vec![]).await.c()?;

    let rss = RssSampler::start(pid);
    trace(format_args!("phase.y {total}"));
    // Y first, whole.
    let ry = transfer(
        &a.root,
        &b.root,
        all_pages(&a.root, |after| Query::GetObjectClosure {
            digest: y,
            after,
            limit: None,
        })
        .await?,
    )
    .await?;
    ensure(
        ry.chunks == my.chunks.iter().copied().collect(),
        format!("Y: {} chunks sent of {}", ry.chunks.len(), my.chunks.len()),
    )?;
    // Then the Baseline's closure: only what the receiver lacks.
    let closure = all_pages(&a.root, |after| Query::GetBaselineClosure {
        baseline: baseline_id,
        after,
        limit: None,
    })
    .await?;
    ensure(
        closure.contains(&x)
            && closure.contains(&w)
            && mx.chunks.iter().all(|c| closure.contains(c)),
        "the Baseline closure carries the manifests and their chunks",
    )?;
    trace(format_args!("phase.closure"));
    let rb = transfer(&a.root, &b.root, closure.clone()).await?;
    let have: BTreeSet<Digest> = my.chunks.iter().copied().collect();
    let expected: BTreeSet<Digest> = mx
        .chunks
        .iter()
        .chain(&mw.chunks)
        .copied()
        .filter(|c| !have.contains(c))
        .collect();
    ensure(
        rb.chunks == expected,
        format!(
            "only missing chunks are transferred: sent {}, expected {} ({} shared with Y)",
            rb.chunks.len(),
            expected.len(),
            mx.chunks.len() - mx.chunks.iter().filter(|c| !have.contains(c)).count()
        ),
    )?;
    trace(format_args!("phase.again"));
    let again = transfer(&a.root, &b.root, closure).await?;
    ensure(
        again == Sent::default(),
        "a repeated transfer sends nothing",
    )?;
    let v = b
        .root
        .query(Query::ValidateBaseline { digest: baseline })
        .await
        .c()?;
    ensure(
        v["valid"] == json!(true),
        format!("ValidateBaseline on the receiver: {v}"),
    )?;
    // The receiver serves X whole; the SDK checks every chunk and the content digest.
    trace(format_args!("phase.download"));
    let mut sink = Counting(0);
    let got = chunked::download(&b.root, x, &mut sink).await.c()?;
    ensure(
        got == mx.content_digest && sink.0 == total,
        "content_digest verified end to end",
    )?;
    trace(format_args!("phase.end"));
    let measured = rss.map(RssSampler::growth);
    println!(
        "scenario.k: {total} bytes ({} + {} chunks); sent {} + {} chunks; serving pid {pid} RSS growth {:?} MiB ({})",
        mx.chunks.len(),
        mw.chunks.len(),
        ry.chunks.len(),
        rb.chunks.len(),
        measured.as_ref().and_then(|m| m.as_ref().ok()).map(|(g, _)| g / MIB),
        match &measured {
            Some(Ok((_, d)) | Err(d)) => d.as_str(),
            None => "baseline unreadable",
        }
    );
    let growth = match measured {
        Some(Ok((g, _))) => Some(g),
        Some(Err(d)) => {
            return Err(format!(
                "{}RSS of pid {pid}: a sample failed ({d})",
                crate::NOT_EXERCISED
            ))
        }
        None => None,
    };
    let memory_store = matches!(&cx.target, crate::target::Target::InProcess(t) if t.memory_store);
    match growth {
        // The in-memory store keeps every admitted byte in this process by design; the bound
        // is asserted on stores with a data root (SQLite in-process, the daemon).
        Some(_) if memory_store => {
            println!("scenario.k: RSS bound not asserted on the memory store")
        }
        Some(g) => ensure(g < RSS_BOUND, format!("RSS grew by {} MiB", g / MIB))?,
        None => {
            return Err(format!(
                "{}RSS of pid {pid} not readable",
                crate::NOT_EXERCISED
            ))
        }
    }

    // Negative: a corrupt chunk, and a reordered chunk list.
    let z = chunked::plan(
        b.id,
        b.root_id,
        |o, n| Ok(content(4, o, n)),
        2 * SMALL_CHUNK as u64,
        SMALL_CHUNK,
        None,
    )
    .c()?;
    b.root
        .command(Command::BeginUpload {
            manifest: ObjectUpload {
                digest: z.0.digest(),
                bytes: z.0.bytes().to_vec(),
            },
        })
        .await
        .c()?;
    let wrong = chunked::blob_object(
        b.id,
        b.root_id,
        &content(4, SMALL_CHUNK as u64, SMALL_CHUNK),
    )
    .c()?;
    expect_code(
        b.root
            .command(Command::PutStagedChunk {
                manifest: z.0.digest(),
                index: 0,
                bytes: wrong.bytes().to_vec(),
            })
            .await,
        ErrorCode::DigestMismatch,
    )
    .map_err(|e| format!("corrupt chunk: {e}"))?;
    let mut swapped = mx.clone();
    swapped.chunks.swap(0, 1);
    let env = ObjectEnvelope {
        kind: ObjectKind::BlobManifest,
        protocol_version: openaevc::protocol::compat::object_version(
            ObjectKind::BlobManifest,
            &serde_json::to_value(&swapped).map_err(|e| e.to_string())?,
        ),
        namespace: a.id,
        id: None,
        created_seq: chunked::CREATED_SEQ,
        creator: a.root_id,
        body: serde_json::to_value(&swapped).map_err(|e| e.to_string())?,
        signatures: vec![],
    };
    let bad = openaevc::core::ImmutableObject::build(env).c()?;
    if mx.chunks.len() >= 2 && mx.chunks[0] != mx.chunks[1] {
        expect_code(
            b.root
                .command(Command::PutImmutableObject {
                    digest: bad.digest(),
                    bytes: bad.bytes().to_vec(),
                })
                .await,
            ErrorCode::DigestMismatch,
        )
        .map_err(|e| format!("reordered chunk list: {e}"))?;
    }
    Ok(())
}

/// A writer that only counts (the SDK's download hashes and checks the content itself).
struct Counting(u64);

impl std::io::Write for Counting {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0 += b.len() as u64;
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
