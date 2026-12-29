//! Controlled lifecycle of a target under test. This is conformance test infrastructure, not part
//! of the OpenAEVC protocol: it lets FULL recovery cases restart an implementation and inspect its
//! data root. Remote targets without a lifecycle report those cases as `NOT_EXERCISED`.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub trait Lifecycle: Send + Sync {
    /// Stops the implementation abruptly: from its point of view, a crash.
    fn stop(&self) -> Result<(), String>;
    /// Starts it again on the same data root and endpoint and waits until it serves. `Err`
    /// explains why it did not come up (for example, a fail-closed integrity check).
    fn start(&self) -> Result<(), String>;
    /// The data root the implementation persists to (owned by the test).
    fn data_root(&self) -> &Path;
    /// The OS process serving the target while it runs, for measurements such as Scenario K's
    /// memory bound. `None`: not known.
    fn pid(&self) -> Option<u32> {
        None
    }
}

/// The reference daemon `openaevcd run --config <config>`, launched and owned by the harness.
/// The first start pins the TCP address it bound into the configuration, so restarts serve on
/// the same endpoint.
#[derive(Debug)]
pub struct ReferenceDaemon {
    program: PathBuf,
    config: PathBuf,
    data_root: PathBuf,
    child: Mutex<Option<Child>>,
    addr: Mutex<Option<String>>,
    /// Extra environment for later launches (test hooks such as `OPENAEVCD_TEST_ABORT_AT`).
    env: Mutex<Vec<(String, String)>>,
}

impl ReferenceDaemon {
    pub fn new(program: PathBuf, config: PathBuf, data_root: PathBuf) -> Self {
        ReferenceDaemon {
            program,
            config,
            data_root,
            child: Mutex::new(None),
            addr: Mutex::new(None),
            env: Mutex::new(vec![]),
        }
    }

    /// Sets (`Some`) or clears (`None`) an environment variable for the next launches.
    pub fn set_env(&self, key: &str, value: Option<&str>) {
        if let Ok(mut env) = self.env.lock() {
            env.retain(|(k, _)| k != key);
            env.extend(value.map(|v| (key.to_owned(), v.to_owned())));
        }
    }

    /// Starts the daemon and returns the TCP address it listens on.
    pub fn launch(&self) -> Result<String, String> {
        let logs = log_dir();
        let env = self.env.lock().map_err(|_| "lock")?.clone();
        let mut child = Command::new(&self.program)
            .envs(env)
            .args(["run", "--config"])
            .arg(&self.config)
            .stdout(Stdio::piped())
            .stderr(if logs.is_some() {
                Stdio::piped()
            } else {
                Stdio::inherit()
            })
            .spawn()
            .map_err(|e| format!("cannot start {}: {e}", self.program.display()))?;
        let launch = LAUNCHES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let started = Instant::now();
        record(format_args!("launch {launch} pid {}", child.id()));
        let stdout = child.stdout.take().ok_or("daemon has no stdout")?;
        let mut stdout_log = logs.as_ref().and_then(|d| log_file(d, launch, "stdout"));
        if let (Some(d), Some(err)) = (&logs, child.stderr.take()) {
            let mut f = log_file(d, launch, "stderr");
            std::thread::spawn(move || {
                for line in BufReader::new(err).lines().map_while(Result::ok) {
                    stamp(&mut f, &line);
                }
            });
        }
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut sent = false;
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                stamp(&mut stdout_log, &line);
                if let (false, Some(addr)) = (sent, line.split("listening tcp ").nth(1)) {
                    let _ = tx.send(addr.trim().to_owned());
                    sent = true;
                }
            }
        });
        let deadline = Instant::now() + Duration::from_secs(60);
        let addr = loop {
            if let Ok(a) = rx.recv_timeout(Duration::from_millis(50)) {
                break a;
            }
            if let Ok(Some(status)) = child.try_wait() {
                record(format_args!(
                    "launch {launch} exited during startup ({status})"
                ));
                return Err(format!("daemon exited during startup ({status})"));
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let status = child.wait();
                record(format_args!(
                    "launch {launch} not serving after 60 s; killed ({status:?})"
                ));
                return Err("daemon did not start within 60 s".into());
            }
        };
        record(format_args!(
            "launch {launch} serving {addr} after {} ms",
            started.elapsed().as_millis()
        ));
        *self.child.lock().map_err(|_| "lock")? = Some(child);
        let mut pinned = self.addr.lock().map_err(|_| "lock")?;
        if pinned.is_none() {
            let text = std::fs::read_to_string(&self.config).map_err(|e| e.to_string())?;
            let text = text.replace("tcp = \"127.0.0.1:0\"", &format!("tcp = {addr:?}"));
            std::fs::write(&self.config, text).map_err(|e| e.to_string())?;
            *pinned = Some(addr.clone());
        }
        Ok(addr)
    }
}

impl Lifecycle for ReferenceDaemon {
    fn stop(&self) -> Result<(), String> {
        if let Some(mut c) = self.child.lock().map_err(|_| "lock")?.take() {
            // An exit before this stop (a crash nobody asked for) shows as an earlier status.
            let before = c.try_wait();
            let _ = c.kill();
            let status = c.wait();
            record(format_args!(
                "stop pid {}: exited before stop {before:?}; after kill {status:?}",
                c.id()
            ));
        }
        Ok(())
    }

    fn start(&self) -> Result<(), String> {
        self.launch().map(drop)
    }

    fn pid(&self) -> Option<u32> {
        self.child.lock().ok()?.as_ref().map(Child::id)
    }

    fn data_root(&self) -> &Path {
        &self.data_root
    }
}

/// Evidence capture (opt-in): with `OPENAEVC_DAEMON_LOG_DIR` set, each launch's stdout and
/// stderr are kept, line by line with a Unix-millisecond stamp, in `daemon-<n>.stdout|stderr`,
/// and launches, readiness, stops and exit statuses in `lifecycle.log`.
fn log_dir() -> Option<PathBuf> {
    std::env::var_os("OPENAEVC_DAEMON_LOG_DIR").map(PathBuf::from)
}

static LAUNCHES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn log_file(dir: &Path, launch: u64, stream: &str) -> Option<std::fs::File> {
    std::fs::create_dir_all(dir).ok()?;
    let name = format!("daemon-{}-{launch}.{stream}", std::process::id());
    std::fs::File::create(dir.join(name)).ok()
}

fn stamp(f: &mut Option<std::fs::File>, line: &str) {
    use std::io::Write;
    if let Some(f) = f {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let _ = writeln!(f, "{now} {line}");
    }
}

fn record(event: std::fmt::Arguments<'_>) {
    if let Some(d) = log_dir() {
        if std::fs::create_dir_all(&d).is_ok() {
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(d.join("lifecycle.log"))
                .ok();
            stamp(&mut f, &format!("[{}] {event}", std::process::id()));
        }
    }
}

impl Drop for ReferenceDaemon {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
