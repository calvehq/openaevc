//! Verified execution of native extension artifacts (AEVC-EXT-0008, AEVC-EXT-0021, ADR 0037).
//!
//! The host never executes a pinned native artifact from its registered path. On first use it
//! reads the registered file once, hashing exactly the bytes it writes into a copy held in a
//! directory that only the host's own user can write (directory 0700, file 0500 on Unix), and
//! executes that copy. Replacing or rewriting the registered file after the check cannot change
//! what runs: there is no hash-then-exec window on a path anyone else controls.
//!
//! Every later invocation re-hashes the registered file (AEVC-EXT-0008: a changed artifact is
//! refused), but not the copy once its byte identity is guaranteed: the copy is re-hashed until
//! a hash has read it after its last change, and from then on is used while its file identity
//! (device, inode, size, mode, modification and status-change times) is unchanged. The kernel
//! updates the status-change time on every write, permission change and rename, and no process
//! without the privilege to set the system clock can set it back, so an unchanged identity means
//! unchanged bytes, within the same boundary that protects the data root (the host user's file
//! permissions). On a platform without status-change times (not Unix) the copy is re-hashed
//! before every use. The stat identity of the *registered* file is never used: it lies in a
//! directory others may write, possibly on a filesystem whose metadata they control.
//!
//! Verification is host work before the extension's startup budget, bounded on its own: at most
//! `concurrency` verifications run at once, at most `queue` wait (beyond, `RESOURCE_LIMIT`), and
//! waiting plus hashing must finish by the invocation's preflight deadline (`RESOURCE_LIMIT`,
//! extension error code `preflight_deadline`). Both are refusals before anything runs.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime};

use sha2::Digest as _;

use crate::extension::host::HostError;
use crate::protocol::Digest;

/// Environment variable carrying the host-verified artifact digest to a native extension
/// (the native counterpart of the WASM import `aevc.artifact_digest`). An extension echoes it in
/// its manifest instead of re-hashing its own executable; the host still compares the manifest
/// against the digest it verified itself, so the value establishes nothing on its own.
pub const ARTIFACT_DIGEST_ENV: &str = "AEVC_ARTIFACT_DIGEST";

const PREFIX: &str = "openaevc-exec-";
const BUF: usize = 64 * 1024;
/// A copy's identity is trusted only once a hash started reading it at least this long after its
/// last status change, covering coarse filesystem timestamps (a change within one tick of the
/// recorded time would otherwise leave it unchanged).
const SETTLE: Duration = Duration::from_secs(2);

/// Bounds of host-side verification per runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyLimits {
    /// Verifications hashing at the same time.
    pub concurrency: usize,
    /// Verifications allowed to wait for a slot; one more is refused with `RESOURCE_LIMIT`.
    pub queue: usize,
}

impl Default for VerifyLimits {
    fn default() -> Self {
        VerifyLimits {
            concurrency: 2,
            queue: 64,
        }
    }
}

/// Counters of the work done, for measurements and tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VerifyStats {
    /// Bytes of registered artifacts hashed (AEVC-EXT-0008).
    pub source_bytes: u64,
    /// Bytes of retained copies re-hashed.
    pub copy_bytes: u64,
    /// Copies written.
    pub copies_written: u64,
    /// Uses of a retained copy whose identity was guaranteed, without re-hashing it.
    pub identity_reuses: u64,
    /// Retained copies found changed and replaced.
    pub copies_replaced: u64,
    /// Verifications refused because the queue was full.
    pub refused_busy: u64,
    /// Verifications that ran past their preflight deadline.
    pub preflight_expired: u64,
    /// Verifications hashing now, and waiting for a slot now.
    pub active: u64,
    pub waiting: u64,
}

#[derive(Default)]
struct Counters {
    source_bytes: AtomicU64,
    copy_bytes: AtomicU64,
    copies_written: AtomicU64,
    identity_reuses: AtomicU64,
    copies_replaced: AtomicU64,
    refused_busy: AtomicU64,
    preflight_expired: AtomicU64,
}

/// File identity of a retained copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Identity {
    dev: u64,
    ino: u64,
    len: u64,
    mode: u32,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

#[cfg(unix)]
fn identity(path: &Path) -> io::Result<Option<Identity>> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::symlink_metadata(path)?;
    if !m.file_type().is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(Identity {
        dev: m.dev(),
        ino: m.ino(),
        len: m.len(),
        mode: m.mode(),
        mtime: (m.mtime(), m.mtime_nsec()),
        ctime: (m.ctime(), m.ctime_nsec()),
    }))
}

#[cfg(not(unix))]
fn identity(path: &Path) -> io::Result<Option<Identity>> {
    if !fs::symlink_metadata(path)?.file_type().is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(None)
}

#[cfg(unix)]
fn changed_at(i: &Identity) -> SystemTime {
    let (s, ns) = i.ctime;
    let base = if s >= 0 {
        SystemTime::UNIX_EPOCH + Duration::from_secs(s as u64)
    } else {
        SystemTime::UNIX_EPOCH - Duration::from_secs(s.unsigned_abs())
    };
    base + Duration::from_nanos(ns.max(0) as u64)
}

#[cfg(not(unix))]
fn changed_at(_: &Identity) -> SystemTime {
    SystemTime::now()
}

#[derive(Debug, Clone)]
struct Retained {
    path: PathBuf,
    identity: Option<Identity>,
    /// A hash read the copy after its last change: `identity` alone now proves its bytes.
    settled: bool,
}

/// The retained copy of one artifact under one name, behind its own lock.
type Slot = Arc<Mutex<Option<Retained>>>;

#[derive(Default)]
struct Gate {
    state: Mutex<(usize, usize)>,
    free: Condvar,
}

struct Permit<'a>(&'a Gate);

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        if let Ok(mut s) = self.0.state.lock() {
            s.0 -= 1;
        }
        self.0.free.notify_one();
    }
}

enum Fail {
    Io(io::Error),
    Expired,
}

impl From<io::Error> for Fail {
    fn from(e: io::Error) -> Self {
        Fail::Io(e)
    }
}

/// A host-private directory of verified artifact copies, created on first use and removed when
/// dropped. One per runtime: a copy is written once per artifact; see the module documentation.
pub struct ExecCache {
    dir: Mutex<Option<PathBuf>>,
    limits: VerifyLimits,
    gate: Gate,
    /// One lock per pinned digest and file name (the name is kept: an extension may select its
    /// behaviour by it): concurrent first uses of an artifact write one copy.
    slots: Mutex<HashMap<(Digest, std::ffi::OsString), Slot>>,
    counters: Counters,
    settle: Duration,
}

impl std::fmt::Debug for ExecCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecCache")
            .field("limits", &self.limits)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl Default for ExecCache {
    fn default() -> Self {
        Self::with_limits(VerifyLimits::default())
    }
}

fn changed() -> HostError {
    HostError::Incompatible("extension artifact does not match its pinned digest".into())
}

fn unavailable(e: io::Error) -> HostError {
    HostError::Incompatible(format!("extension artifact is unavailable: {}", e.kind()))
}

fn private_dir(path: &Path) -> io::Result<()> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut b = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(path)
}

fn rand_hex() -> String {
    crate::crypto::random_bytes(8)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Opens a regular file for reading, refusing anything else (a FIFO or device in an artifact's
/// place would otherwise block the open outside every deadline). On Linux the open itself is
/// non-blocking, so even a FIFO swapped in after a check cannot stall it.
pub(crate) fn open_regular(path: &Path) -> io::Result<File> {
    #[cfg(not(target_os = "linux"))]
    if !fs::metadata(path)?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut o = fs::OpenOptions::new();
    o.read(true);
    #[cfg(target_os = "linux")]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut o, 0o4000); // O_NONBLOCK
    let f = o.open(path)?;
    if !f.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(f)
}

/// SHA-256 of a file, streamed (one 64 KiB buffer in memory).
pub fn file_digest(path: &Path) -> io::Result<Digest> {
    match hash(open_regular(path)?, None, None, &AtomicU64::new(0)) {
        Ok(d) => Ok(d),
        Err(Fail::Io(e)) => Err(e),
        Err(Fail::Expired) => unreachable!("no deadline"),
    }
}

/// Hashes `from` to its end, writing every hashed byte to `to` if given. Checks the deadline
/// between reads, so a slow read is abandoned at the next one (preflight cancellation).
fn hash(
    mut from: File,
    mut to: Option<&mut File>,
    deadline: Option<Instant>,
    counted: &AtomicU64,
) -> Result<Digest, Fail> {
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; BUF];
    loop {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(Fail::Expired);
        }
        let n = from.read(&mut buf)?;
        if n == 0 {
            return Ok(Digest::sha256(h.finalize().into()));
        }
        counted.fetch_add(n as u64, Ordering::Relaxed);
        h.update(&buf[..n]);
        if let Some(to) = to.as_deref_mut() {
            to.write_all(&buf[..n])?;
        }
    }
}

/// Removes this user's directories of dead host processes (a host that crashed cannot remove its
/// own). Symbolic links and other users' entries are left alone.
#[cfg(target_os = "linux")]
fn sweep_stale(base: &Path, own: &Path) {
    use std::os::unix::fs::MetadataExt;
    let (Ok(entries), Ok(me)) = (fs::read_dir(base), fs::symlink_metadata(own)) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(pid) = name
            .strip_prefix(PREFIX)
            .and_then(|r| r.split('-').next())
            .and_then(|p| p.parse::<u32>().ok())
        else {
            continue;
        };
        let mine = fs::symlink_metadata(e.path())
            .is_ok_and(|m| m.file_type().is_dir() && m.uid() == me.uid());
        if mine && pid != std::process::id() && !Path::new(&format!("/proc/{pid}")).exists() {
            let _ = fs::remove_dir_all(e.path());
        }
    }
}

impl ExecCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_limits(limits: VerifyLimits) -> Self {
        ExecCache {
            dir: Mutex::new(None),
            limits: VerifyLimits {
                concurrency: limits.concurrency.max(1),
                queue: limits.queue,
            },
            gate: Gate::default(),
            slots: Mutex::new(HashMap::new()),
            counters: Counters::default(),
            settle: SETTLE,
        }
    }

    pub fn stats(&self) -> VerifyStats {
        let c = &self.counters;
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        VerifyStats {
            source_bytes: g(&c.source_bytes),
            copy_bytes: g(&c.copy_bytes),
            copies_written: g(&c.copies_written),
            identity_reuses: g(&c.identity_reuses),
            copies_replaced: g(&c.copies_replaced),
            refused_busy: g(&c.refused_busy),
            preflight_expired: g(&c.preflight_expired),
            active: self.gate.state.lock().map_or(0, |s| s.0 as u64),
            waiting: self.gate.state.lock().map_or(0, |s| s.1 as u64),
        }
    }

    fn expired(&self) -> HostError {
        self.counters
            .preflight_expired
            .fetch_add(1, Ordering::Relaxed);
        HostError::PreflightDeadline
    }

    fn fail(&self, f: Fail) -> HostError {
        match f {
            Fail::Io(e) => unavailable(e),
            Fail::Expired => self.expired(),
        }
    }

    /// A verification slot, waiting at most until `deadline`; refused at once when `queue`
    /// verifications already wait.
    pub(crate) fn permit(&self, deadline: Instant) -> Result<impl Drop + '_, HostError> {
        let poisoned = || HostError::Spawn("verification gate poisoned".into());
        let mut s = self.gate.state.lock().map_err(|_| poisoned())?;
        if s.0 >= self.limits.concurrency {
            if s.1 >= self.limits.queue {
                self.counters.refused_busy.fetch_add(1, Ordering::Relaxed);
                return Err(HostError::Exhausted(format!(
                    "{} artifact verifications are running and {} waiting",
                    s.0, s.1
                )));
            }
            s.1 += 1;
            while s.0 >= self.limits.concurrency {
                let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                    s.1 -= 1;
                    return Err(self.expired());
                };
                s = self
                    .gate
                    .free
                    .wait_timeout(s, left)
                    .map_err(|_| poisoned())?
                    .0;
            }
            s.1 -= 1;
        }
        s.0 += 1;
        Ok(Permit(&self.gate))
    }

    fn dir(&self) -> Result<PathBuf, HostError> {
        let mut g = self
            .dir
            .lock()
            .map_err(|_| HostError::Spawn("execution directory lock poisoned".into()))?;
        if let Some(d) = g.as_ref() {
            return Ok(d.clone());
        }
        let base = std::env::temp_dir();
        let d = loop {
            let p = base.join(format!("{PREFIX}{}-{}", std::process::id(), rand_hex()));
            match private_dir(&p) {
                Ok(()) => break p,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(HostError::Spawn(format!(
                        "cannot create the private execution directory: {}",
                        e.kind()
                    )))
                }
            }
        };
        #[cfg(target_os = "linux")]
        sweep_stale(&base, &d);
        *g = Some(d.clone());
        Ok(d)
    }

    fn slot(&self, pinned: Digest, name: &std::ffi::OsStr) -> Result<Slot, HostError> {
        let mut m = self
            .slots
            .lock()
            .map_err(|_| HostError::Spawn("execution cache lock poisoned".into()))?;
        Ok(m.entry((pinned, name.to_owned())).or_default().clone())
    }

    /// The path of a host-private copy of `src` whose bytes hash to `pinned`, after re-verifying
    /// `src` itself (AEVC-EXT-0008). Refuses with `Incompatible` when `src` is missing,
    /// unreadable or does not hash to `pinned` (also when it changes while being copied); with
    /// `Exhausted` when the verification queue is full; with `PreflightDeadline` when waiting and
    /// hashing do not finish by `deadline`. Nothing runs in any of these cases.
    pub fn verified(
        &self,
        src: &Path,
        pinned: Digest,
        deadline: Instant,
    ) -> Result<PathBuf, HostError> {
        let name = src
            .file_name()
            .ok_or_else(|| HostError::Spawn("extension artifact has no file name".into()))?
            .to_owned();
        let _permit = self.permit(deadline)?;
        let slot = self.slot(pinned, &name)?;
        let mut g = slot
            .lock()
            .map_err(|_| HostError::Spawn("execution cache lock poisoned".into()))?;
        if let Some(r) = g.as_mut() {
            if self.intact(r, pinned, deadline)? {
                let path = r.path.clone();
                drop(g);
                let d = open_regular(src)
                    .map_err(Fail::Io)
                    .and_then(|f| hash(f, None, Some(deadline), &self.counters.source_bytes))
                    .map_err(|f| self.fail(f))?;
                return if d == pinned {
                    Ok(path)
                } else {
                    Err(changed())
                };
            }
            self.counters
                .copies_replaced
                .fetch_add(1, Ordering::Relaxed);
            let _ = fs::remove_file(&r.path);
            *g = None;
        }
        let r = self.place(src, &name, pinned, deadline)?;
        let path = r.path.clone();
        *g = Some(r);
        Ok(path)
    }

    /// Whether a retained copy still holds the pinned bytes: by its identity once settled,
    /// otherwise by re-hashing it (which settles it when the read began long enough after its
    /// last change).
    fn intact(
        &self,
        r: &mut Retained,
        pinned: Digest,
        deadline: Instant,
    ) -> Result<bool, HostError> {
        let Ok(now) = identity(&r.path) else {
            return Ok(false);
        };
        if r.identity.is_some() && now != r.identity {
            return Ok(false);
        }
        if r.settled {
            self.counters
                .identity_reuses
                .fetch_add(1, Ordering::Relaxed);
            return Ok(true);
        }
        let began = SystemTime::now();
        let d = match open_regular(&r.path) {
            Ok(f) => hash(f, None, Some(deadline), &self.counters.copy_bytes),
            Err(_) => return Ok(false),
        };
        let d = match d {
            Ok(d) => d,
            Err(Fail::Expired) => return Err(self.expired()),
            Err(Fail::Io(_)) => return Ok(false),
        };
        if d != pinned || identity(&r.path).ok() != Some(now) {
            return Ok(false);
        }
        r.settled = now.is_some_and(|i| changed_at(&i) + self.settle <= began);
        Ok(true)
    }

    /// First use: one read of `src` both verifies it and writes the copy.
    fn place(
        &self,
        src: &Path,
        name: &std::ffi::OsStr,
        pinned: Digest,
        deadline: Instant,
    ) -> Result<Retained, HostError> {
        let from = open_regular(src).map_err(unavailable)?;
        let slot = self.dir()?.join(pinned.hex());
        match private_dir(&slot) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(HostError::Spawn(format!(
                    "execution directory: {}",
                    e.kind()
                )))
            }
        }
        let target = slot.join(name);
        let tmp = slot.join(format!(".tmp-{}", rand_hex()));
        let mut o = fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o700);
        let mut to = o
            .open(&tmp)
            .map_err(|e| HostError::Spawn(format!("execution copy: {}", e.kind())))?;
        // No fsync: the copy is ephemeral and never outlives the host's own directory.
        let got = hash(
            from,
            Some(&mut to),
            Some(deadline),
            &self.counters.source_bytes,
        );
        drop(to);
        let got = match got {
            Ok(d) if d == pinned => d,
            other => {
                let _ = fs::remove_file(&tmp);
                return Err(other.map_or_else(|f| self.fail(f), |_| changed()));
            }
        };
        debug_assert_eq!(got, pinned);
        let mut perm = fs::metadata(&tmp)
            .map_err(|e| HostError::Spawn(e.kind().to_string()))?
            .permissions();
        #[cfg(unix)]
        std::os::unix::fs::PermissionsExt::set_mode(&mut perm, 0o500);
        #[cfg(not(unix))]
        perm.set_readonly(true);
        if fs::set_permissions(&tmp, perm)
            .and_then(|()| fs::rename(&tmp, &target))
            .is_err()
        {
            let _ = fs::remove_file(&tmp);
            // Windows cannot replace a copy that is running; accept it only if it verifies.
            if file_digest(&target).ok() != Some(pinned) {
                return Err(HostError::Spawn(
                    "cannot place the verified artifact copy".into(),
                ));
            }
        }
        self.counters.copies_written.fetch_add(1, Ordering::Relaxed);
        Ok(Retained {
            identity: identity(&target).ok().flatten(),
            path: target,
            // Written in this read; settled by the first re-hash that starts after `SETTLE`.
            settled: false,
        })
    }
}

impl Drop for ExecCache {
    fn drop(&mut self) {
        if let Ok(Some(d)) = self.dir.get_mut().map(Option::take) {
            let _ = fs::remove_dir_all(d);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exe(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let p = dir.join(name);
        fs::write(&p, bytes).unwrap();
        p
    }

    fn later() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    fn tempdir() -> PathBuf {
        let t = std::env::temp_dir().join(format!("aevc-art-{}", rand_hex()));
        fs::create_dir(&t).unwrap();
        t
    }

    #[test]
    fn the_copy_holds_the_pinned_bytes_whatever_happens_to_the_source_afterwards() {
        let t = tempdir();
        let src = exe(&t, "ext", b"original");
        let pinned = crate::crypto::sha256(b"original");
        let cache = ExecCache::new();
        let copy = cache.verified(&src, pinned, later()).unwrap();
        assert_ne!(copy, src);
        assert_eq!(copy.file_name(), src.file_name(), "the file name is kept");
        // Replaced after the check: the verified copy is unaffected; the next use refuses.
        fs::write(&src, b"swapped").unwrap();
        assert_eq!(fs::read(&copy).unwrap(), b"original");
        assert!(matches!(
            cache.verified(&src, pinned, later()),
            Err(HostError::Incompatible(_))
        ));
        // Restored: the cached copy is re-verified before reuse; a tampered copy is replaced.
        fs::write(&src, b"original").unwrap();
        #[cfg(unix)]
        fs::set_permissions(&copy, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        #[cfg(not(unix))]
        {
            // The copy is read-only; a tamperer must clear that first, as on Unix.
            let mut p = fs::metadata(&copy).unwrap().permissions();
            p.set_readonly(false);
            fs::set_permissions(&copy, p).unwrap();
        }
        fs::write(&copy, b"tampered").unwrap();
        let again = cache.verified(&src, pinned, later()).unwrap();
        assert_eq!(fs::read(&again).unwrap(), b"original");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&again), 0o500);
            assert_eq!(mode(again.parent().unwrap().parent().unwrap()), 0o700);
        }
        let dir = cache.dir().unwrap();
        drop(cache);
        assert!(
            !dir.exists(),
            "the private directory is removed with the cache"
        );
        assert!(matches!(
            ExecCache::new().verified(&t.join("missing"), pinned, later()),
            Err(HostError::Incompatible(_))
        ));
        fs::remove_dir_all(t).unwrap();
    }

    /// The first use reads the source once; the copy is re-hashed until a hash read it after its
    /// last change, then reused by identity; any change of the copy (content, mode, a rename
    /// over it, a symlink in its place) is detected and the copy replaced. The source is re-hashed
    /// on every use.
    #[test]
    fn a_settled_copy_is_reused_by_identity_and_any_change_to_it_is_detected() {
        let t = tempdir();
        let bytes = vec![7u8; 300_000];
        let src = exe(&t, "ext", &bytes);
        let pinned = crate::crypto::sha256(&bytes);
        let n = bytes.len() as u64;
        let mut cache = ExecCache::new();
        cache.settle = Duration::from_millis(20);
        let copy = cache.verified(&src, pinned, later()).unwrap();
        let s = cache.stats();
        assert_eq!((s.source_bytes, s.copy_bytes, s.copies_written), (n, 0, 1));
        // Too recent to settle: re-hashed, not settled.
        cache.settle = Duration::from_secs(3600);
        cache.verified(&src, pinned, later()).unwrap();
        assert_eq!(cache.stats().copy_bytes, n);
        cache.settle = Duration::from_millis(20);
        std::thread::sleep(Duration::from_millis(60));
        cache.verified(&src, pinned, later()).unwrap(); // settles
        assert_eq!(cache.stats().copy_bytes, 2 * n);
        for _ in 0..3 {
            assert_eq!(cache.verified(&src, pinned, later()).unwrap(), copy);
        }
        let s = cache.stats();
        // Without a file identity (not Unix) a copy never settles: every use re-hashes it.
        let (copy_reads, reuses) = if cfg!(unix) { (2, 3) } else { (5, 0) };
        assert_eq!(
            s.copy_bytes,
            copy_reads * n,
            "a settled copy is not re-read"
        );
        assert_eq!(s.identity_reuses, reuses);
        assert_eq!(s.source_bytes, 6 * n, "the source is re-hashed every time");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let tamper: [&dyn Fn(&Path); 4] = [
                // Same-size rewrite (the owner must make it writable first).
                &|p| {
                    fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
                    let mut b = fs::read(p).unwrap();
                    b[100] ^= 1;
                    fs::write(p, b).unwrap();
                },
                // Mode change only.
                &|p| fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap(),
                // Another file renamed over it.
                &|p| {
                    let o = p.with_extension("other");
                    fs::write(&o, vec![7u8; 300_000]).unwrap();
                    fs::rename(&o, p).unwrap();
                },
                // A symbolic link in its place, to a file with the pinned bytes.
                &|p| {
                    let o = p.parent().unwrap().parent().unwrap().join("elsewhere");
                    fs::write(&o, vec![7u8; 300_000]).unwrap();
                    fs::remove_file(p).unwrap();
                    std::os::unix::fs::symlink(&o, p).unwrap();
                },
            ];
            for (i, f) in tamper.iter().enumerate() {
                std::thread::sleep(Duration::from_millis(60));
                cache.verified(&src, pinned, later()).unwrap(); // settled again
                let replaced = cache.stats().copies_replaced;
                f(&copy);
                let again = cache.verified(&src, pinned, later()).unwrap();
                assert_eq!(
                    cache.stats().copies_replaced,
                    replaced + 1,
                    "change #{i} detected"
                );
                let m = fs::symlink_metadata(&again).unwrap();
                assert!(m.file_type().is_file(), "#{i}");
                assert_eq!(m.permissions().mode() & 0o777, 0o500, "#{i}");
                assert_eq!(fs::read(&again).unwrap(), bytes, "#{i}");
            }
        }
        drop(cache);
        fs::remove_dir_all(t).unwrap();
    }

    /// Two registered names with the same bytes (one binary selecting its behaviour by its name)
    /// each run from a copy under their own name.
    #[test]
    fn one_digest_under_two_names_keeps_both_names() {
        let t = tempdir();
        let a = exe(&t, "mode-a", b"same");
        let b = exe(&t, "mode-b", b"same");
        let pinned = crate::crypto::sha256(b"same");
        let cache = ExecCache::new();
        for _ in 0..2 {
            let ca = cache.verified(&a, pinned, later()).unwrap();
            let cb = cache.verified(&b, pinned, later()).unwrap();
            assert_eq!(ca.file_name().unwrap(), "mode-a");
            assert_eq!(cb.file_name().unwrap(), "mode-b");
        }
        assert_eq!(cache.stats().copies_written, 2);
        drop(cache);
        fs::remove_dir_all(t).unwrap();
    }

    #[test]
    fn verification_is_bounded_by_its_deadline_and_its_queue() {
        let t = tempdir();
        let bytes = vec![1u8; 4 << 20];
        let src = exe(&t, "ext", &bytes);
        let pinned = crate::crypto::sha256(&bytes);
        // An expired deadline: refused, nothing placed, no temporary file left.
        let cache = ExecCache::new();
        let e = cache.verified(&src, pinned, Instant::now()).unwrap_err();
        assert_eq!(e, HostError::PreflightDeadline);
        assert_eq!(cache.stats().preflight_expired, 1);
        let slot = cache.dir().unwrap().join(pinned.hex());
        let left: Vec<_> = fs::read_dir(&slot)
            .map(|d| d.flatten().map(|e| e.file_name()).collect())
            .unwrap_or_default();
        assert!(left.is_empty(), "{left:?}");

        // One slot, a queue of one: the third concurrent verification is refused at once, and
        // a waiter whose deadline passes is refused with the preflight deadline.
        let cache = ExecCache::with_limits(VerifyLimits {
            concurrency: 1,
            queue: 1,
        });
        let held = cache.permit(later()).unwrap();
        std::thread::scope(|s| {
            let waiter = s.spawn(|| {
                cache
                    .permit(Instant::now() + Duration::from_millis(300))
                    .map(|_| ())
            });
            while cache.gate.state.lock().unwrap().1 == 0 {
                std::thread::yield_now();
            }
            assert!(matches!(
                cache.verified(&src, pinned, later()),
                Err(HostError::Exhausted(_))
            ));
            assert_eq!(waiter.join().unwrap(), Err(HostError::PreflightDeadline));
        });
        drop(held);
        assert_eq!(*cache.gate.state.lock().unwrap(), (0, 0));
        cache.verified(&src, pinned, later()).unwrap();
        let s = cache.stats();
        assert_eq!((s.refused_busy, s.preflight_expired), (1, 1));
        drop(cache);
        fs::remove_dir_all(t).unwrap();
    }
}
