//! Reference extension host (spec/extensions.md §Process contract).
//!
//! Each invocation starts the extension — a process with a cleared environment, or a WASM guest
//! under the T1 runner (`extension::wasm`) — performs the handshake, sends one `invoke`,
//! services host calls, and waits for the result. The host
//! enforces a deadline for the whole exchange, a maximum frame size, a host-call budget and
//! per-invocation capability grants; any violation kills the process and fails closed.
//! Extensions never receive storage paths, database handles or runtime credentials.

use std::io::{BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::protocol::{
    err, Digest, ErrorCode, ExtensionErrorInfo, ExtensionManifest, HostCapability, ProtocolError,
    ProtocolVersion, SUPPORTED_CONTRACT, SUPPORTED_PROTOCOL,
};
use serde_json::Value;

use crate::extension::wire::{
    read_frame, write_frame, ExtensionMessage, FrameError, HostCall, HostMessage, Operation,
    StreamLimits, WireError,
};

#[derive(Debug, Clone)]
pub struct HostLimits {
    pub max_frame: usize,
    /// Budget of the protocol exchange, from the extension's `hello` frame until it completes
    /// (handshake validation, the operation, host calls, `shutdown` and exit).
    pub deadline: Duration,
    /// Budget of process startup, from spawning until the extension's `hello` frame arrives.
    /// Separate from `deadline`, so a slow start cannot consume the operation's time and an
    /// operation cannot borrow startup time (ADR 0037).
    pub startup: Duration,
    /// Budget of host-side preflight, before startup: waiting for a verification slot and
    /// verifying the artifact (AEVC-EXT-0008/0021). Expiry refuses the invocation before anything
    /// runs, with `RESOURCE_LIMIT` (extension error code `preflight_deadline`).
    pub preflight: Duration,
    /// Where pinned native artifacts are copied and verified before they run (AEVC-EXT-0021).
    pub exec_cache: Arc<crate::extension::artifact::ExecCache>,
    pub max_host_calls: u32,
    pub max_stderr: usize,
    /// Host-selected runner for native artifacts (AEVC-EXT-0015). WASM artifacts always use
    /// [`Runner::Wasm`] (AEVC-EXT-0016).
    pub runner: Runner,
    /// Limits of the T1 WASM runner.
    pub wasm: WasmLimits,
    /// OS resource limits for native extension processes (T2/T3), applied through `prlimit`.
    pub native_quota: Option<NativeQuota>,
}

/// OS resource limits for a native extension process and its descendants, applied with
/// util-linux `prlimit` before the runner starts (AEVC-EXT-0015). Address space bounds memory,
/// CPU time bounds compute independently of the wall-clock deadline, file size bounds writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeQuota {
    pub prlimit: PathBuf,
    pub address_space_bytes: u64,
    pub cpu_seconds: u64,
    pub file_size_bytes: u64,
}

impl Default for HostLimits {
    fn default() -> Self {
        HostLimits {
            max_frame: 4 * 1024 * 1024,
            deadline: Duration::from_secs(10),
            startup: Duration::from_secs(10),
            preflight: Duration::from_secs(120),
            exec_cache: Arc::default(),
            max_host_calls: 1024,
            max_stderr: 64 * 1024,
            runner: Runner::Unconfined,
            wasm: WasmLimits::default(),
            native_quota: None,
        }
    }
}

/// Resource limits of one WASM guest (AEVC-EXT-0016).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmLimits {
    /// Fuel per slice; the host checks cancellation and the deadline between slices.
    pub fuel_slice: u64,
    /// Total fuel of one session: a CPU budget, distinct from the wall-clock deadline.
    pub max_fuel: u64,
    /// Maximum linear memory in bytes.
    pub max_memory: usize,
    /// Largest single `aevc.read` / `aevc.write` transfer.
    pub max_transfer: usize,
}

impl Default for WasmLimits {
    fn default() -> Self {
        WasmLimits {
            fuel_slice: 5_000_000,
            max_fuel: 20_000_000_000,
            max_memory: 64 * 1024 * 1024,
            max_transfer: 16 * 1024 * 1024 + 4,
        }
    }
}

/// A WASM module (`\0asm` magic).
pub fn is_wasm(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\0asm")
}

/// The runner an artifact actually runs under: [`Runner::Wasm`] for a WASM module whatever the
/// host's native runner is, otherwise the host's native runner. Decided from the artifact's
/// bytes, never from its manifest.
pub fn effective_runner(native: &Runner, program: &std::path::Path) -> Runner {
    let mut head = [0u8; 4];
    // Never blocks: a FIFO or device in the artifact's place is not a regular file.
    let wasm = crate::extension::artifact::open_regular(program)
        .and_then(|mut f| f.read_exact(&mut head))
        .is_ok()
        && is_wasm(&head);
    if wasm {
        Runner::Wasm
    } else {
        native.clone()
    }
}

/// How extension processes are started (AEVC-EXT-0015). The host selects the runner; an
/// extension never can. There is no fallback: a runner that cannot start fails the invocation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Runner {
    /// A plain child process with a cleared environment (tier T3). The OS lets it do anything
    /// the host user can: it is never described as sandboxed.
    #[default]
    Unconfined,
    /// Linux bubblewrap (tier T2): new user, PID, IPC, UTS, cgroup and network namespaces (no
    /// network), read-only system directories and extension directory, private `/tmp`, nothing
    /// else of the host filesystem, killed with the host.
    Bubblewrap { program: PathBuf },
    /// WASM guest under an in-process interpreter (tier T1, AEVC-EXT-0016): no filesystem,
    /// network, process or clock access except through granted host calls; fuel- and
    /// memory-limited. Selected by the artifact's format, not configurable for native code.
    Wasm,
}

impl Runner {
    pub fn name(&self) -> &'static str {
        match self {
            Runner::Unconfined => "unconfined-native",
            Runner::Bubblewrap { .. } => "linux-bwrap",
            Runner::Wasm => "wasm-wasmi",
        }
    }

    /// The runner confines the process (no network, no host filesystem writes).
    pub fn confines(&self) -> bool {
        !matches!(self, Runner::Unconfined)
    }

    /// `exe` is the file to execute: the verified copy of a pinned artifact, or the
    /// registered path when nothing is pinned.
    fn command(&self, ep: &Entrypoint, exe: &std::path::Path) -> Command {
        match self {
            Runner::Unconfined => {
                let mut cmd = Command::new(exe);
                cmd.args(&ep.args);
                if let Some(dir) = ep.program.parent() {
                    cmd.current_dir(dir);
                }
                cmd
            }
            Runner::Bubblewrap { program } => {
                let mut cmd = Command::new(program);
                cmd.args([
                    "--unshare-all",
                    "--die-with-parent",
                    "--new-session",
                    "--dev",
                    "/dev",
                    "--proc",
                    "/proc",
                    "--tmpfs",
                    "/tmp",
                ]);
                for dir in ["/usr", "/lib", "/lib64", "/lib32", "/bin", "/sbin"] {
                    cmd.args(["--ro-bind-try", dir, dir]);
                }
                for f in ["/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d"] {
                    cmd.args(["--ro-bind-try", f, f]);
                }
                if let Some(dir) = ep.program.parent() {
                    cmd.arg("--ro-bind").arg(dir).arg(dir);
                    cmd.arg("--chdir").arg(dir);
                }
                // The verified copy is mounted over the registered path, so inside the sandbox
                // the extension runs at its usual location but from the verified bytes.
                if exe != ep.program {
                    cmd.arg("--ro-bind").arg(exe).arg(&ep.program);
                }
                cmd.arg("--").arg(&ep.program).args(&ep.args);
                cmd
            }
            // Never reached: WASM artifacts are started by `Session::spawn` in-process.
            Runner::Wasm => Command::new("/nonexistent/wasm-runner"),
        }
    }
}

/// Host capabilities this host implements a host call for. `resource.write`,
/// `network.connect` and `secret.read` are valid manifest declarations, but the reference host
/// offers no host call for them, so it never grants them (AEVC-EXT-0009). The capabilities
/// govern only these OpenAEVC-mediated calls, not what the OS lets the process do.
pub const SUPPORTED_HOST_CAPABILITIES: &[HostCapability] = &[
    HostCapability::ResourceRead,
    HostCapability::ProcessExecute,
    HostCapability::ClockRead,
    HostCapability::EntropyRead,
];

/// Resolved executable and arguments.
#[derive(Debug, Clone)]
pub struct Entrypoint {
    pub program: PathBuf,
    pub args: Vec<String>,
    /// The pinned artifact digest. A WASM artifact is hashed and executed from the same bytes
    /// (AEVC-EXT-0016); a native artifact runs from a verified host-private copy and receives
    /// the digest in `AEVC_ARTIFACT_DIGEST` (AEVC-EXT-0021). A mismatch is refused before
    /// anything runs, with no window in between.
    pub pinned: Option<Digest>,
}

/// Outcome of servicing one host call.
#[derive(Debug)]
pub enum CallError {
    /// Recoverable failure reported back to the extension.
    Failed(WireError),
    /// Privilege violation: the invocation is terminated and fails closed.
    Denied(String),
}

pub trait HostCallHandler {
    fn handle(&mut self, call: &HostCall) -> Result<Value, CallError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostError {
    Spawn(String),
    /// The runner the artifact needs is not available on this host (no fallback).
    Unavailable(String),
    Incompatible(String),
    Protocol(String),
    Deadline,
    /// The extension did not send its `hello` within the startup budget.
    StartupDeadline,
    /// Host-side preflight (waiting for and verifying the artifact) did not finish within its
    /// budget. Nothing ran.
    PreflightDeadline,
    /// The host refused to queue another artifact verification. Nothing ran.
    Exhausted(String),
    Denied(String),
    Extension(WireError),
    /// The host's own side failed (for example the caller's stream sink); not the extension's
    /// fault, and nothing from the invocation counts.
    Aborted(String),
    /// A result arrived, but the exchange did not complete: more output followed, or the
    /// extension did not exit successfully within the deadline after `shutdown`. The result is
    /// discarded (AEVC-EXT-0020).
    Incomplete(String),
}

impl HostError {
    pub fn into_protocol(self, extension_id: &str) -> ProtocolError {
        let (code, message, ext_code) = match self {
            HostError::Spawn(m) => (
                ErrorCode::ExtensionFailed,
                format!("extension could not be started: {m}"),
                "spawn",
            ),
            HostError::Unavailable(m) => (ErrorCode::SandboxUnavailable, m, "runner_unavailable"),
            HostError::Incompatible(m) => (ErrorCode::ExtensionIncompatible, m, "incompatible"),
            HostError::Protocol(m) => (
                ErrorCode::ExtensionFailed,
                format!("extension protocol violation: {m}"),
                "protocol",
            ),
            HostError::Deadline => (
                ErrorCode::ExtensionFailed,
                "extension exceeded its deadline".into(),
                "deadline",
            ),
            HostError::StartupDeadline => (
                ErrorCode::ExtensionFailed,
                "extension did not start (send hello) within its startup budget".into(),
                "startup_deadline",
            ),
            HostError::PreflightDeadline => (
                ErrorCode::ResourceLimit,
                "the host could not verify the extension artifact within its preflight budget; \
                 nothing ran"
                    .into(),
                "preflight_deadline",
            ),
            HostError::Exhausted(m) => (
                ErrorCode::ResourceLimit,
                format!("artifact verification is at capacity; nothing ran: {m}"),
                "verification_busy",
            ),
            HostError::Denied(m) => (
                ErrorCode::ExtensionFailed,
                format!("extension attempted a privileged operation it was not granted: {m}"),
                "denied",
            ),
            HostError::Incomplete(m) => (
                ErrorCode::ExtensionFailed,
                format!("extension did not complete its invocation: {m}"),
                "incomplete",
            ),
            HostError::Aborted(m) => (
                ErrorCode::Internal,
                format!("invocation aborted by the host: {m}"),
                "aborted",
            ),
            HostError::Extension(w) => {
                let info = ExtensionErrorInfo {
                    extension_id: extension_id.into(),
                    code: w.code.clone(),
                    message: w.message.clone(),
                };
                return ProtocolError::new(
                    ErrorCode::ExtensionFailed,
                    format!("extension {extension_id} reported {}", w.code),
                )
                .with_extension_error(info);
            }
        };
        ProtocolError::new(code, message.clone()).with_extension_error(ExtensionErrorInfo {
            extension_id: extension_id.into(),
            code: ext_code.into(),
            message,
        })
    }
}

// Messages are short-lived; boxing the manifest-carrying variant buys nothing.
#[allow(clippy::large_enum_variant)]
enum Incoming {
    Msg(ExtensionMessage),
    Bad(String),
    Eof,
}

/// How long output readers may keep draining after the process is gone. A descendant that
/// inherited the pipe can hold it open indefinitely; the host never waits on it beyond this.
const DRAIN_GRACE: Duration = Duration::from_millis(200);

/// Reads a child stream on its own thread into a bounded buffer. `finish` returns what was
/// read, waiting at most `grace` for end-of-stream, so a stream held open by a surviving
/// descendant can never block the host.
struct Collector {
    buf: Arc<Mutex<Vec<u8>>>,
    done: Receiver<()>,
}

impl Collector {
    fn spawn(r: Option<impl Read + Send + 'static>, max: usize) -> Self {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let (tx, done) = mpsc::channel();
        let shared = buf.clone();
        thread::spawn(move || {
            if let Some(mut r) = r {
                let mut chunk = [0u8; 4096];
                while let Ok(n) = r.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    if let Ok(mut b) = shared.lock() {
                        let room = max.saturating_sub(b.len());
                        b.extend_from_slice(&chunk[..n.min(room)]);
                    }
                }
            }
            let _ = tx.send(());
        });
        Collector { buf, done }
    }

    fn finish(self, grace: Duration) -> Vec<u8> {
        let _ = self.done.recv_timeout(grace);
        self.buf.lock().map(|b| b.clone()).unwrap_or_default()
    }
}

/// What runs the extension: a child process, or a WASM guest thread.
enum Proc {
    Native(Child),
    #[cfg(feature = "wasm")]
    Wasm(crate::extension::wasm::Guest),
}

/// `Read` over the byte chunks a WASM guest writes; disconnect is end of stream.
#[cfg(feature = "wasm")]
struct ChanReader {
    rx: Receiver<Vec<u8>>,
    buf: Vec<u8>,
    pos: usize,
}

#[cfg(feature = "wasm")]
impl Read for ChanReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.pos == self.buf.len() {
            match self.rx.recv() {
                Ok(chunk) => {
                    self.buf = chunk;
                    self.pos = 0;
                }
                Err(_) => return Ok(0),
            }
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Parsed frames the host buffers ahead of processing. Bounded, so an extension that outpaces
/// the host (for example by ignoring stream acks) blocks on its own output instead of growing
/// host memory (ADR 0028).
pub(crate) const FRAME_QUEUE: usize = 4;

/// Parses extension frames from `r` on a dedicated thread.
fn frame_reader(r: impl Read + Send + 'static, max: usize) -> Receiver<Incoming> {
    let (tx, rx) = mpsc::sync_channel(FRAME_QUEUE);
    thread::spawn(move || {
        let mut r = BufReader::new(r);
        loop {
            let item = match read_frame::<ExtensionMessage, _>(&mut r, max) {
                Ok(Some(m)) => Incoming::Msg(m),
                Ok(None) => Incoming::Eof,
                Err(FrameError::TooLarge(n)) => {
                    Incoming::Bad(format!("frame of {n} bytes exceeds the {max}-byte limit"))
                }
                Err(e) => Incoming::Bad(e.to_string()),
            };
            let stop = !matches!(item, Incoming::Msg(_));
            if tx.send(item).is_err() || stop {
                return;
            }
        }
    });
    rx
}

struct Session {
    proc: Proc,
    /// Frames for the extension's stdin, written by a dedicated thread: an extension that stops
    /// reading can fill the pipe, but only that thread blocks, never the host (AEVC-EXT-0006).
    stdin: Sender<Vec<u8>>,
    rx: Receiver<Incoming>,
    /// Start of the current phase: spawning until `hello`, then the protocol exchange.
    started: Instant,
    /// Still waiting for `hello`: the startup budget applies, not the deadline.
    starting: bool,
    limits: HostLimits,
    stderr: Option<Collector>,
}

/// Wraps a native runner command in `prlimit` when the host configured quotas.
fn with_quota(cmd: Command, quota: Option<&NativeQuota>) -> Command {
    let Some(q) = quota else {
        return cmd;
    };
    let mut wrapped = Command::new(&q.prlimit);
    wrapped
        .arg(format!("--as={}", q.address_space_bytes))
        .arg(format!("--cpu={}", q.cpu_seconds))
        .arg(format!("--fsize={}", q.file_size_bytes))
        .arg("--core=0")
        .arg("--")
        .arg(cmd.get_program())
        .args(cmd.get_args());
    if let Some(dir) = cmd.get_current_dir() {
        wrapped.current_dir(dir);
    }
    wrapped
}

/// An artifact verified for one invocation (AEVC-EXT-0008, AEVC-EXT-0016, AEVC-EXT-0021): a
/// native artifact's host-private copy or a WASM module's bytes. Preparing touches nothing the
/// extension can observe, so a caller that must journal an `external` invocation before it
/// starts (AEVC-EXT-0014) prepares first: a refusal here is not an external invocation.
#[derive(Debug)]
pub struct Prepared {
    ep: Entrypoint,
    exe: Exe,
}

#[derive(Debug)]
enum Exe {
    Native(PathBuf),
    Wasm(Vec<u8>),
}

/// Verifies an artifact for one invocation within `limits.preflight`. Refusals: `Incompatible`
/// (missing, unreadable or changed artifact), `Exhausted` (verification queue full),
/// `PreflightDeadline`. Nothing runs in any case.
pub fn prepare(ep: &Entrypoint, limits: &HostLimits) -> Result<Prepared, HostError> {
    let deadline = Instant::now() + limits.preflight;
    let exe = if effective_runner(&limits.runner, &ep.program) == Runner::Wasm {
        let _permit = limits.exec_cache.permit(deadline)?;
        let mut bytes = Vec::new();
        crate::extension::artifact::open_regular(&ep.program)
            .and_then(|mut f| f.read_to_end(&mut bytes))
            .map_err(|e| HostError::Spawn(e.kind().to_string()))?;
        if ep
            .pinned
            .is_some_and(|p| crate::crypto::sha256(&bytes) != p)
        {
            return Err(HostError::Incompatible(
                "extension artifact changed since registration".into(),
            ));
        }
        Exe::Wasm(bytes)
    } else {
        // A pinned artifact runs only from a host-private copy of the bytes just verified
        // (AEVC-EXT-0021); the verification is host work, before the startup budget starts.
        Exe::Native(match ep.pinned {
            Some(pinned) => limits.exec_cache.verified(&ep.program, pinned, deadline)?,
            None => ep.program.clone(),
        })
    };
    Ok(Prepared {
        ep: ep.clone(),
        exe,
    })
}

impl Prepared {
    /// The runner these verified bytes run under: what is executed, not what an earlier read
    /// of the path showed.
    pub fn runner(&self, native: &Runner) -> Runner {
        match self.exe {
            Exe::Wasm(_) => Runner::Wasm,
            Exe::Native(_) => native.clone(),
        }
    }
}

impl Session {
    fn spawn(ep: &Entrypoint, limits: &HostLimits) -> Result<Self, HostError> {
        Self::start(prepare(ep, limits)?, limits)
    }

    fn start(p: Prepared, limits: &HostLimits) -> Result<Self, HostError> {
        let (ep, exe) = match p.exe {
            Exe::Wasm(bytes) => return Self::start_wasm(bytes, limits),
            Exe::Native(exe) => (p.ep, exe),
        };
        let mut cmd = with_quota(
            limits.runner.command(&ep, &exe),
            limits.native_quota.as_ref(),
        );
        cmd.env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(path) = std::env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        if let Some(pinned) = ep.pinned {
            cmd.env(
                crate::extension::artifact::ARTIFACT_DIGEST_ENV,
                pinned.to_string(),
            );
        }
        let started = Instant::now();
        let mut child = loop {
            match cmd.spawn() {
                // A copy just written can be briefly busy while a child forked concurrently by
                // another thread still holds its write descriptor before exec.
                Err(e)
                    if e.kind() == std::io::ErrorKind::ExecutableFileBusy
                        && started.elapsed() < limits.startup =>
                {
                    thread::sleep(Duration::from_millis(5))
                }
                r => break r.map_err(|e| HostError::Spawn(e.kind().to_string()))?,
            }
        };
        let mut pipe = child
            .stdin
            .take()
            .ok_or_else(|| HostError::Spawn("no stdin".into()))?;
        let (stdin, frames) = mpsc::channel::<Vec<u8>>();
        thread::spawn(move || {
            for frame in frames {
                if pipe.write_all(&frame).and_then(|()| pipe.flush()).is_err() {
                    return;
                }
            }
        });
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| HostError::Spawn("no stdout".into()))?;
        let stderr = child.stderr.take();
        let rx = frame_reader(stdout, limits.max_frame);
        let stderr = Some(Collector::spawn(stderr, limits.max_stderr));
        Ok(Session {
            proc: Proc::Native(child),
            stdin,
            rx,
            started,
            starting: true,
            limits: limits.clone(),
            stderr,
        })
    }

    /// T1: starts a guest from the exact bytes [`prepare`] verified. Without the `wasm` feature
    /// the runner is unavailable: no fallback.
    fn start_wasm(bytes: Vec<u8>, limits: &HostLimits) -> Result<Self, HostError> {
        #[cfg(feature = "wasm")]
        {
            let started = Instant::now();
            let (stdin, out, guest) = crate::extension::wasm::start(
                &bytes,
                &limits.wasm,
                started + limits.startup + limits.deadline,
            )
            .map_err(HostError::Spawn)?;
            let reader = ChanReader {
                rx: out,
                buf: Vec::new(),
                pos: 0,
            };
            Ok(Session {
                proc: Proc::Wasm(guest),
                stdin,
                rx: frame_reader(reader, limits.max_frame),
                started,
                starting: true,
                limits: limits.clone(),
                stderr: None,
            })
        }
        #[cfg(not(feature = "wasm"))]
        {
            let _ = (bytes, limits);
            Err(HostError::Unavailable(
                "the artifact is a WASM module and this host was built without the WASM runner"
                    .into(),
            ))
        }
    }

    fn send(&mut self, msg: &HostMessage) -> Result<(), HostError> {
        let mut frame = Vec::new();
        write_frame(&mut frame, msg)
            .map_err(|e| HostError::Protocol(format!("encode failed: {}", e.kind())))?;
        self.stdin
            .send(frame)
            .map_err(|_| HostError::Protocol("extension closed its input".into()))
    }

    fn recv(&mut self) -> Result<ExtensionMessage, HostError> {
        let (budget, expired) = if self.starting {
            (self.limits.startup, HostError::StartupDeadline)
        } else {
            (self.limits.deadline, HostError::Deadline)
        };
        let remaining = budget
            .checked_sub(self.started.elapsed())
            .ok_or(expired.clone())?;
        match self.rx.recv_timeout(remaining) {
            Ok(Incoming::Msg(m)) => {
                if self.starting {
                    // Startup ends with the first frame; the protocol budget starts now.
                    self.starting = false;
                    self.started = Instant::now();
                }
                Ok(m)
            }
            Ok(Incoming::Bad(m)) => Err(HostError::Protocol(m)),
            Ok(Incoming::Eof) | Err(RecvTimeoutError::Disconnected) => {
                Err(HostError::Protocol("extension closed its output".into()))
            }
            Err(RecvTimeoutError::Timeout) => Err(expired),
        }
    }

    fn remaining_ms(&self) -> u64 {
        self.limits
            .deadline
            .saturating_sub(self.started.elapsed())
            .as_millis() as u64
    }

    fn handshake(&mut self) -> Result<(ExtensionManifest, ProtocolVersion), HostError> {
        self.handshake_observed(|| {})
    }

    /// The handshake; `on_hello` runs when the extension's first frame arrives.
    fn handshake_observed(
        &mut self,
        on_hello: impl FnOnce(),
    ) -> Result<(ExtensionManifest, ProtocolVersion), HostError> {
        self.send(&HostMessage::Hello {
            protocol: SUPPORTED_PROTOCOL,
            contract: SUPPORTED_CONTRACT,
        })?;
        let first = self.recv()?;
        on_hello();
        match first {
            ExtensionMessage::Hello {
                manifest,
                protocol,
                contract,
            } => {
                let version = SUPPORTED_PROTOCOL.negotiate(&protocol).ok_or_else(|| {
                    HostError::Incompatible(format!(
                        "no common protocol version (extension supports {}..={})",
                        protocol.min, protocol.max
                    ))
                })?;
                SUPPORTED_CONTRACT.negotiate(&contract).ok_or_else(|| {
                    HostError::Incompatible(format!(
                        "no common contract version (extension supports {}..={})",
                        contract.min, contract.max
                    ))
                })?;
                if manifest.protocol != protocol || manifest.contract != contract {
                    return Err(HostError::Incompatible(
                        "handshake ranges differ from the manifest".into(),
                    ));
                }
                Ok((manifest, version))
            }
            _ => Err(HostError::Protocol("expected hello".into())),
        }
    }

    /// After the operation's `result`: the exchange completes only when the extension, sent
    /// `shutdown`, writes nothing more and exits successfully, all within the deadline
    /// (AEVC-EXT-0020). Ends the session either way.
    fn complete(mut self) -> (Result<(), HostError>, Vec<u8>) {
        let r = self.await_exit();
        (r, self.close(false))
    }

    fn await_exit(&mut self) -> Result<(), HostError> {
        let trailing = |i: Incoming| match i {
            Incoming::Msg(_) => Err(HostError::Incomplete("output after the result".into())),
            Incoming::Bad(m) => Err(HostError::Incomplete(format!(
                "malformed output after the result: {m}"
            ))),
            Incoming::Eof => Ok(()),
        };
        let _ = self.send(&HostMessage::Shutdown {});
        let deadline = self.started + self.limits.deadline;
        let success = loop {
            if let Ok(i) = self.rx.try_recv() {
                trailing(i)?;
            }
            if let Some(ok) = self.exited() {
                break ok;
            }
            if Instant::now() >= deadline {
                return Err(HostError::Incomplete(
                    "the extension did not exit before the deadline".into(),
                ));
            }
            thread::sleep(Duration::from_millis(2));
        };
        if let Err(status) = success {
            return Err(HostError::Incomplete(format!(
                "the extension exited abnormally ({status})"
            )));
        }
        // Output already written before the exit; a descendant holding the pipe open can delay
        // end-of-stream, but cannot make the host wait beyond the grace.
        match self.rx.recv_timeout(DRAIN_GRACE) {
            Ok(i) => trailing(i),
            Err(_) => Ok(()),
        }
    }

    /// `None` while running; then `Ok` for a successful exit, or the abnormal status.
    fn exited(&mut self) -> Option<Result<(), String>> {
        match &mut self.proc {
            Proc::Native(child) => match child.try_wait() {
                Ok(Some(st)) if st.success() => Some(Ok(())),
                Ok(Some(st)) => Some(Err(st.to_string())),
                Ok(None) => None,
                Err(e) => Some(Err(format!("wait failed: {}", e.kind()))),
            },
            #[cfg(feature = "wasm")]
            Proc::Wasm(guest) => guest.exited().map(|ok| {
                ok.then_some(())
                    .ok_or_else(|| "aevc_main did not return normally".to_owned())
            }),
        }
    }

    /// Ends the session; kills the process if it does not exit promptly.
    fn close(mut self, graceful: bool) -> Vec<u8> {
        if graceful {
            let _ = self.send(&HostMessage::Shutdown {});
        }
        match &mut self.proc {
            Proc::Native(child) => {
                if graceful {
                    let until = Instant::now() + Duration::from_millis(500);
                    while Instant::now() < until {
                        if let Ok(Some(_)) = child.try_wait() {
                            break;
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
            }
            // The guest stops at its next host call or fuel slice; its thread owns nothing
            // the host needs back.
            #[cfg(feature = "wasm")]
            Proc::Wasm(guest) => guest.cancel(),
        }
        self.stderr
            .take()
            .map(|c| c.finish(DRAIN_GRACE))
            .unwrap_or_default()
    }
}

/// Performs only the handshake, returning the manifest and negotiated protocol version.
pub fn handshake(
    ep: &Entrypoint,
    limits: &HostLimits,
) -> Result<(ExtensionManifest, ProtocolVersion), HostError> {
    handshake_timed(ep, limits).0
}

/// Elapsed time from the start of a handshake to the end of each phase; a phase that did not
/// complete is `None`. Diagnostics for deadline failures.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HandshakeTimings {
    /// The process (or WASM guest) was started: `fork`/`exec` returned. For a pinned native
    /// artifact this includes the host's verification and copy (AEVC-EXT-0021).
    pub spawned: Option<Duration>,
    /// The extension's `hello` frame arrived (its startup, including loading its binary).
    pub hello: Option<Duration>,
    /// The manifest and ranges were validated.
    pub validated: Option<Duration>,
    /// The session was closed and the process reaped.
    pub closed: Option<Duration>,
    /// The protocol deadline the exchange ran under.
    pub deadline: Duration,
    /// The startup budget (spawn until `hello`).
    pub startup: Duration,
}

impl std::fmt::Display for HandshakeTimings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ms = |d: Option<Duration>| d.map_or("-".to_owned(), |d| format!("{}ms", d.as_millis()));
        write!(
            f,
            "spawned {} hello {} validated {} closed {} (startup {}ms, deadline {}ms)",
            ms(self.spawned),
            ms(self.hello),
            ms(self.validated),
            ms(self.closed),
            self.startup.as_millis(),
            self.deadline.as_millis()
        )
    }
}

/// [`handshake`] with the time each phase took.
pub fn handshake_timed(
    ep: &Entrypoint,
    limits: &HostLimits,
) -> (
    Result<(ExtensionManifest, ProtocolVersion), HostError>,
    HandshakeTimings,
) {
    let t0 = Instant::now();
    let mut t = HandshakeTimings {
        deadline: limits.deadline,
        startup: limits.startup,
        ..Default::default()
    };
    let mut s = match Session::spawn(ep, limits) {
        Ok(s) => s,
        Err(e) => return (Err(e), t),
    };
    t.spawned = Some(t0.elapsed());
    let r = s.handshake_observed(|| t.hello = Some(t0.elapsed()));
    if r.is_ok() {
        t.validated = Some(t0.elapsed());
    }
    s.close(r.is_ok());
    t.closed = Some(t0.elapsed());
    (r, t)
}

/// A result counts only once the exchange completed (AEVC-EXT-0020); a failed exchange ends at
/// once. Returns the outcome and the collected stderr.
fn conclude<T>(s: Session, r: Result<T, HostError>) -> (Result<T, HostError>, Vec<u8>) {
    match r {
        Ok(v) => {
            let (done, stderr) = s.complete();
            (done.map(|()| v), stderr)
        }
        Err(e) => (Err(e), s.close(false)),
    }
}

/// Result of one invocation plus diagnostics.
#[derive(Debug, Clone)]
pub struct InvocationResult {
    pub output: Value,
    pub stderr: Vec<u8>,
}

/// Runs one operation on a fresh extension process.
pub fn invoke(
    ep: &Entrypoint,
    limits: &HostLimits,
    expected_manifest: &ExtensionManifest,
    operation: Operation,
    granted: Vec<HostCapability>,
    handler: &mut dyn HostCallHandler,
) -> Result<InvocationResult, HostError> {
    invoke_prepared(
        prepare(ep, limits)?,
        limits,
        expected_manifest,
        operation,
        granted,
        handler,
    )
}

/// [`invoke`] of an artifact already [`prepare`]d.
pub fn invoke_prepared(
    prepared: Prepared,
    limits: &HostLimits,
    expected_manifest: &ExtensionManifest,
    operation: Operation,
    granted: Vec<HostCapability>,
    handler: &mut dyn HostCallHandler,
) -> Result<InvocationResult, HostError> {
    let mut s = Session::start(prepared, limits)?;
    let r = run(&mut s, expected_manifest, operation, granted, handler, None);
    let (r, stderr) = conclude(s, r);
    r.map(|(output, _)| InvocationResult { output, stderr })
}

/// A validated `bounded_stream` output: what the caller's sink received, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamSummary {
    pub chunks: u64,
    pub total_length: u64,
    /// SHA-256 of the concatenated chunks (independent of chunk boundaries).
    pub digest: Digest,
}

/// Result of an extension-defined operation.
#[derive(Debug, Clone)]
pub struct OperationResult {
    pub output: Value,
    /// Present exactly when the descriptor is `bounded_stream`.
    pub stream: Option<StreamSummary>,
    pub stderr: Vec<u8>,
}

/// The output stream of a `bounded_stream` operation: bounds and the caller's sink.
pub struct StreamSink<'a> {
    pub limits: StreamLimits,
    pub sink: &'a mut dyn Write,
}

impl std::fmt::Debug for StreamSink<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamSink")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// Invokes an extension-defined operation that the registered manifest declares
/// (AEVC-EXT-0017/0018, ADR 0028). Refused before anything starts when the triple is not
/// declared, when `granted` exceeds the descriptor's required capabilities, or when a sink is
/// given for a non-streaming descriptor or missing for a streaming one.
///
/// Stream bytes reach `stream.sink` only as they arrive; they are complete and authentic only
/// if this returns `Ok`. On any error the caller MUST discard what the sink received.
#[allow(clippy::too_many_arguments)]
pub fn invoke_operation(
    ep: &Entrypoint,
    limits: &HostLimits,
    expected_manifest: &ExtensionManifest,
    (namespace, name, contract_version): (&str, &str, &str),
    input: Value,
    granted: Vec<HostCapability>,
    handler: &mut dyn HostCallHandler,
    stream: Option<StreamSink<'_>>,
) -> Result<OperationResult, HostError> {
    let id = format!("{namespace}/{name}@{contract_version}");
    let d = expected_manifest
        .operations
        .iter()
        .find(|d| {
            d.namespace == namespace && d.name == name && d.contract_version == contract_version
        })
        .ok_or_else(|| HostError::Incompatible(format!("operation {id} is not declared")))?;
    if let Some(c) = granted
        .iter()
        .find(|c| !d.required_host_capabilities.contains(c))
    {
        return Err(HostError::Incompatible(format!(
            "operation {id} does not require {c:?}; it cannot be granted"
        )));
    }
    let streaming = d.streaming == crate::protocol::StreamingProfile::BoundedStream;
    if streaming != stream.is_some() {
        return Err(HostError::Incompatible(format!(
            "operation {id}: a stream sink must be given exactly for a bounded_stream operation"
        )));
    }
    if let Some(st) = &stream {
        // A chunk travels base64url-encoded inside one frame.
        let fits = (st.limits.max_chunk as usize).div_ceil(3) * 4 + 1024 <= limits.max_frame;
        if st.limits.max_chunk == 0 || st.limits.max_total == 0 || !fits {
            return Err(HostError::Incompatible(format!(
                "operation {id}: stream limits must be positive and a chunk must fit one frame"
            )));
        }
    }
    let op = Operation::Call {
        namespace: namespace.into(),
        name: name.into(),
        contract_version: contract_version.into(),
        input,
    };
    let mut s = Session::spawn(ep, limits)?;
    let r = run(&mut s, expected_manifest, op, granted, handler, stream);
    let (r, stderr) = conclude(s, r);
    r.map(|(output, stream)| OperationResult {
        output,
        stream,
        stderr,
    })
}

/// Receiving side of one `bounded_stream` (ADR 0028).
struct StreamState<'a> {
    out: StreamSink<'a>,
    next: u64,
    total: u64,
    hash: sha2::Sha256,
    ended: Option<StreamSummary>,
}

/// Sends `cancel` and waits briefly for the extension's cancellation ack
/// (`error {id, code: "cancelled"}`); the caller then terminates the session either way.
fn cancel(s: &mut Session, id: u64) -> &'static str {
    if s.send(&HostMessage::Cancel { id }).is_err() {
        return "cancellation not delivered";
    }
    let until = Instant::now() + Duration::from_millis(500);
    while let Some(left) = until.checked_duration_since(Instant::now()) {
        match s.rx.recv_timeout(left) {
            Ok(Incoming::Msg(ExtensionMessage::Error { id: rid, error }))
                if rid == id && error.code == "cancelled" =>
            {
                return "cancellation acknowledged";
            }
            Ok(Incoming::Msg(_)) => {}
            _ => break,
        }
    }
    "cancellation not acknowledged"
}

fn run(
    s: &mut Session,
    expected: &ExtensionManifest,
    operation: Operation,
    granted: Vec<HostCapability>,
    handler: &mut dyn HostCallHandler,
    stream: Option<StreamSink<'_>>,
) -> Result<(Value, Option<StreamSummary>), HostError> {
    use sha2::Digest as _;
    let (manifest, _) = s.handshake()?;
    if &manifest != expected {
        return Err(HostError::Incompatible(
            "extension manifest changed since registration".into(),
        ));
    }
    let id = 1;
    let deadline_ms = s.remaining_ms();
    let mut stream = stream.map(|out| StreamState {
        out,
        next: 0,
        total: 0,
        hash: sha2::Sha256::new(),
        ended: None,
    });
    s.send(&HostMessage::Invoke {
        id,
        deadline_ms,
        granted: granted.clone(),
        operation,
        stream: stream.as_ref().map(|st| st.out.limits),
    })?;
    let mut calls = 0u32;
    loop {
        match s.recv()? {
            ExtensionMessage::Result { id: rid, output } if rid == id => {
                return match stream {
                    None => Ok((output, None)),
                    Some(StreamState {
                        ended: Some(sum), ..
                    }) => Ok((output, Some(sum))),
                    Some(_) => Err(HostError::Protocol("result before stream end".into())),
                };
            }
            ExtensionMessage::StreamChunk { id: rid, seq, data } if rid == id => {
                let st = stream.as_mut().ok_or_else(|| {
                    HostError::Protocol("stream chunk for a non-streaming operation".into())
                })?;
                if st.ended.is_some() {
                    return Err(HostError::Protocol("stream chunk after stream end".into()));
                }
                if seq != st.next {
                    return Err(HostError::Protocol(format!(
                        "stream chunk {seq} out of order (expected {})",
                        st.next
                    )));
                }
                let bytes = {
                    use base64::Engine as _;
                    base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .decode(&data)
                        .map_err(|_| HostError::Protocol("stream chunk is not base64url".into()))?
                };
                if bytes.is_empty() || bytes.len() > st.out.limits.max_chunk as usize {
                    return Err(HostError::Protocol(format!(
                        "stream chunk of {} bytes is outside 1..={}",
                        bytes.len(),
                        st.out.limits.max_chunk
                    )));
                }
                if st.total + bytes.len() as u64 > st.out.limits.max_total {
                    let how = cancel(s, id);
                    return Err(HostError::Protocol(format!(
                        "stream exceeds its {}-byte quota ({how})",
                        st.out.limits.max_total
                    )));
                }
                if let Err(e) = st.out.sink.write_all(&bytes) {
                    let how = cancel(s, id);
                    return Err(HostError::Aborted(format!(
                        "stream sink failed: {} ({how})",
                        e.kind()
                    )));
                }
                st.hash.update(&bytes);
                st.total += bytes.len() as u64;
                st.next += 1;
                s.send(&HostMessage::StreamAck { id, seq })?;
            }
            ExtensionMessage::StreamEnd {
                id: rid,
                chunks,
                total_length,
                digest,
            } if rid == id => {
                let st = stream.as_mut().ok_or_else(|| {
                    HostError::Protocol("stream end for a non-streaming operation".into())
                })?;
                if st.ended.is_some() {
                    return Err(HostError::Protocol("duplicate stream end".into()));
                }
                let actual = Digest::sha256(st.hash.clone().finalize().into());
                if chunks != st.next || total_length != st.total || digest != actual {
                    return Err(HostError::Protocol(
                        "stream end does not match the chunks received (count, length or digest)"
                            .into(),
                    ));
                }
                st.ended = Some(StreamSummary {
                    chunks,
                    total_length,
                    digest,
                });
            }
            ExtensionMessage::Error { id: rid, error } if rid == id => {
                return Err(HostError::Extension(error))
            }
            ExtensionMessage::HostCall {
                invocation,
                call,
                request,
            } if invocation == id => {
                calls += 1;
                if calls > s.limits.max_host_calls {
                    return Err(HostError::Protocol("host call budget exhausted".into()));
                }
                if let Some(cap) = request.required_capability() {
                    if !granted.contains(&cap) {
                        return Err(HostError::Denied(format!("{cap:?}")));
                    }
                }
                let reply = match handler.handle(&request) {
                    Ok(v) => HostMessage::HostResult {
                        invocation,
                        call,
                        ok: Some(v),
                        error: None,
                    },
                    Err(CallError::Failed(e)) => HostMessage::HostResult {
                        invocation,
                        call,
                        ok: None,
                        error: Some(e),
                    },
                    Err(CallError::Denied(why)) => return Err(HostError::Denied(why)),
                };
                s.send(&reply)?;
            }
            _ => return Err(HostError::Protocol("unexpected message".into())),
        }
    }
}

/// Runs a program for a `process.execute` host call: no shell, cleared environment, bounded
/// output, killed at the timeout. Output held open by a surviving descendant is truncated, not
/// waited for.
pub fn run_process(
    program: &str,
    args: &[String],
    timeout: Duration,
    max_output: usize,
) -> Result<Value, WireError> {
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| WireError::new("spawn_failed", e.kind().to_string()))?;
    let out = Collector::spawn(child.stdout.take(), max_output);
    let errs = Collector::spawn(child.stderr.take(), max_output);
    let start = Instant::now();
    let status = loop {
        if let Some(st) = child
            .try_wait()
            .map_err(|e| WireError::new("wait_failed", e.kind().to_string()))?
        {
            break Some(st);
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(5));
    };
    let stdout = out.finish(DRAIN_GRACE);
    let stderr = errs.finish(DRAIN_GRACE);
    let Some(status) = status else {
        return Err(WireError::new("timeout", "process exceeded its timeout"));
    };
    Ok(serde_json::json!({
        "exit_code": status.code().unwrap_or(-1),
        "stdout": crate::protocol::b64::encode(&stdout),
        "stderr": crate::protocol::b64::encode(&stderr),
    }))
}

/// SHA-256 of an extension artifact on disk.
pub fn artifact_digest(path: &std::path::Path) -> Result<crate::protocol::Digest, ProtocolError> {
    crate::extension::artifact::file_digest(path)
        .map_err(|_| err::not_found("extension artifact not readable"))
}
