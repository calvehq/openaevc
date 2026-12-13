//! MA-28 (plan §16.2, §17.2 targets 6–7, §17.3 row "v0.1 SDK against v0.2 daemon"): the
//! historical v0.1.0 clients, built from the `v0.1.0` release tag and never modified, against the
//! v0.2 daemon built from this tree.
//!
//! The frozen tree is extracted with `git archive v0.1.0` into `target/compat-v0.1.0/src`
//! (checked against the tag's commit) and built there from its own `Cargo.lock` and
//! `rust-toolchain.toml`. Clients exercised:
//!
//! - the v0.1.0 Rust conformance runner (v0.1 Rust SDK), FULL profile, remote target with
//!   restart control, using the v0.1.0 extension artifacts;
//! - the v0.1.0 Python, TypeScript and Go SDK end-to-end flows, unchanged;
//! - `compat/v01_python_matrix.py`, a driver that imports the frozen v0.1.0 Python SDK for
//!   negotiation, version rejection, unsupported host capabilities, errors and object identity.
//!
//! A missing language toolchain or bubblewrap fails the test unless
//! `OPENAEVC_ALLOW_MISSING_TOOLCHAINS=1` (the Scenario J convention).

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use openaevc_testkit::Extensions;

const BIN: &str = env!("CARGO_BIN_EXE_openaevcd");
/// The commit the `v0.1.0` tag names; the extraction is refused if the tag moved.
const V010_COMMIT: &str = "5720d3ec15bee6c49630b2cec5a21afd357dedf8";
/// The v0.1.x release tags whose frozen daemons are checked for downgrade refusal, with the
/// commits they must name.
const RELEASES: &[(&str, &str)] = &[
    ("v0.1.0", V010_COMMIT),
    ("v0.1.1", "944a9fb9debc90c58a509c1c08730cfcf8147014"),
    ("v0.1.2", "a71d35d3ae39786ae99f57d7c51fcb0fade27acc"),
];
/// v0.1.0's own `scripts/install-conformance-extensions.sh` mode list (unchanged in v0.1.1
/// and v0.1.2).
const V010_FIXTURE_MODES: &[&str] = &[
    "well-behaved",
    "undeclared-resource",
    "undeclared-process",
    "oversized",
    "invalid-frame",
    "wrong-digest",
    "slow",
    "incompatible",
    "crash",
    "probe",
    "detached-child",
    "no-read",
    "wants-unsupported",
    "kind-thief",
    "upgrade",
];

/// The two tests each run daemons and whole client suites; running them at once on a loaded
/// host only adds lease and deadline pressure.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn allow_missing() -> bool {
    std::env::var("OPENAEVC_ALLOW_MISSING_TOOLCHAINS").as_deref() == Ok("1")
}

fn ok(cmd: &mut Command, what: &str) -> String {
    let out = cmd.output().unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(
        out.status.success(),
        "{what}: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The frozen v0.1.0 tree: `(src, bin dir)`, extracted and built once per test process.
fn frozen() -> &'static (PathBuf, PathBuf) {
    static F: OnceLock<(PathBuf, PathBuf)> = OnceLock::new();
    F.get_or_init(|| frozen_at("v0.1.0", V010_COMMIT))
}

/// The frozen tree of release `tag`, which must name `commit`: `(src, bin dir)`. Extracted once
/// (a marker records the commit) and built from its own lockfile and toolchain file.
fn frozen_at(tag: &str, commit: &str) -> (PathBuf, PathBuf) {
    let root = repo();
    let dir = root.join(format!("target/compat-{tag}"));
    let src = dir.join("src");
    let marker = src.join(".openaevc-frozen-commit");
    if std::fs::read_to_string(&marker).ok().as_deref() != Some(commit) {
        let named = ok(
            Command::new("git")
                .current_dir(&root)
                .args(["rev-parse", &format!("{tag}^{{commit}}")]),
            "git rev-parse",
        );
        assert_eq!(named.trim(), commit, "the {tag} tag moved");
        let _ = std::fs::remove_dir_all(&src);
        std::fs::create_dir_all(&src).unwrap();
        let tar = dir.join(format!("{tag}.tar"));
        ok(
            Command::new("git")
                .current_dir(&root)
                .args(["archive", "--output"])
                .arg(&tar)
                .arg(tag),
            "git archive",
        );
        ok(
            Command::new("tar").arg("-xf").arg(&tar).arg("-C").arg(&src),
            "extract the frozen tree",
        );
        std::fs::write(&marker, commit).unwrap();
    }
    // Its own lockfile and toolchain file; nothing from this workspace leaks in.
    let mut build = Command::new("cargo");
    build
        .current_dir(&src)
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env("CARGO_TARGET_DIR", dir.join("target"))
        .args([
            "build",
            "-q",
            "--locked",
            "-p",
            "openaevc-conformance-cli",
            "-p",
            "openaevc-ext-reference-kv",
            "-p",
            "openaevc-ext-reference-null",
            "-p",
            "openaevc-ext-conformance-fixtures",
        ]);
    ok(&mut build, &format!("build the frozen {tag} clients"));
    (src, dir.join("target/debug"))
}

fn bubblewrap() -> Option<PathBuf> {
    let p = PathBuf::from("/usr/bin/bwrap");
    let works = cfg!(target_os = "linux")
        && Command::new(&p)
            .args(["--unshare-all", "--ro-bind", "/", "/", "true"])
            .status()
            .is_ok_and(|s| s.success());
    works.then_some(p)
}

struct Daemon {
    child: Child,
    addr: String,
    admin: PathBuf,
    _dir: tempfile::TempDir,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `openaevcd init` plus edits; returns `(dir, config, admin, data)`.
fn configure(
    ext_dir: &Path,
    bwrap: Option<&Path>,
) -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let (config, admin, data) = (
        dir.path().join("openaevcd.toml"),
        dir.path().join("admin.json"),
        dir.path().join("data"),
    );
    ok(
        Command::new(BIN)
            .args(["init", "--data-root"])
            .arg(&data)
            .arg("--config-out")
            .arg(&config)
            .arg("--admin-key-out")
            .arg(&admin),
        "openaevcd init",
    );
    let runner = bwrap.map_or(String::new(), |b| {
        format!("\nbubblewrap = {:?}", b.display().to_string())
    });
    let text: String = std::fs::read_to_string(&config)
        .unwrap()
        .replace("[listen]", "[listen]\ntcp = \"127.0.0.1:0\"")
        .replace(
            "[extensions]\ndirectories = []",
            &format!(
                "[extensions]\ndirectories = [{:?}]{runner}",
                ext_dir.display().to_string()
            ),
        )
        .lines()
        .map(|l| match l.split(" = ").next() {
            Some("checkpoint_interval") => "checkpoint_interval = 10".to_owned(),
            Some("tick_interval_ms") => "tick_interval_ms = 200".to_owned(),
            Some("deadline_ms") => "deadline_ms = 10000".to_owned(),
            Some("max_frame_bytes") => "max_frame_bytes = 1048576".to_owned(),
            _ => l.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(&config, text + "\n").unwrap();
    (dir, config, admin, data)
}

fn start(ext_dir: &Path, bwrap: Option<&Path>) -> Daemon {
    let (dir, config, admin, _) = configure(ext_dir, bwrap);
    let mut child = Command::new(BIN)
        .args(["run", "--config"])
        .arg(&config)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        let Some(Ok(line)) = lines.next() else { break };
        if let Some(addr) = line.split("listening tcp ").nth(1) {
            std::thread::spawn(move || for _ in lines {});
            return Daemon {
                child,
                addr: addr.trim().to_owned(),
                admin,
                _dir: dir,
            };
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("daemon did not start");
}

fn find(tool: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let home = PathBuf::from(std::env::var("HOME").unwrap_or_default());
    std::env::split_paths(&path)
        .chain([home.join(".local/go/bin"), "/usr/local/go/bin".into()])
        .map(|d| d.join(tool))
        .find(|p| p.is_file())
}

/// Runs each frozen v0.1.0 SDK flow; returns `(language, succeeded, stdout + stderr)`.
fn frozen_sdks(
    d: &Daemon,
    ext: &Extensions,
    missing: &mut Vec<&'static str>,
) -> Vec<(&'static str, bool, String)> {
    let (src, _) = frozen();
    let env = [
        ("OPENAEVC_ENDPOINT", d.addr.clone()),
        ("OPENAEVC_ADMIN_KEY", d.admin.display().to_string()),
        (
            "OPENAEVC_KV_ENTRYPOINT",
            Extensions::entrypoint("openaevc-ext-reference-kv"),
        ),
        (
            "OPENAEVC_KV_DIGEST",
            ext.digest("openaevc-ext-reference-kv").to_string(),
        ),
    ];
    let mut runs: Vec<(&'static str, Option<Command>)> = vec![];
    runs.push((
        "python",
        find("python3").map(|py| {
            let mut c = Command::new(py);
            c.current_dir(src.join("sdk/python")).arg("tests/e2e.py");
            c
        }),
    ));
    runs.push((
        "typescript",
        find("node").map(|node| {
            let mut c = Command::new(node);
            c.current_dir(src.join("sdk/typescript")).args([
                "--experimental-strip-types",
                "--no-warnings",
                "test/e2e.ts",
            ]);
            c
        }),
    ));
    runs.push((
        "go",
        find("go").map(|go| {
            let mut c = Command::new(go);
            c.current_dir(src.join("sdk/go"))
                .args(["test", "-v", "-count=1", "-run", "TestE2E", "./..."]);
            c
        }),
    ));
    let mut out = vec![];
    for (name, cmd) in runs {
        let Some(mut cmd) = cmd else {
            missing.push(name);
            continue;
        };
        for (k, v) in &env {
            cmd.env(k, v);
        }
        let o = cmd.output().unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        // `go test` passes when the test skips: require the test itself to have passed.
        let passed = o.status.success() && (name != "go" || text.contains("--- PASS: TestE2E"));
        out.push((name, passed, text));
    }
    out
}

/// The frozen SDKs on an unconfined host (explicit `SANDBOX_UNAVAILABLE`: a v0.1 registration
/// cannot carry `approve_unconfined`, COMPATIBILITY.md "Unconfined approval") and on a
/// bubblewrap-confined host (each v0.1 flow, unchanged, succeeds or ends at the documented
/// explicit refusal to serve a protocol-0.2 object). Then the frozen-SDK driver, which must
/// pass in full.
#[test]
fn ma_28_frozen_v01_sdks_against_the_v02_daemon() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let ext = Extensions::install();
    let mut missing = vec![];
    let d = start(ext.dir.path(), None);
    for (name, passed, text) in frozen_sdks(&d, &ext, &mut missing) {
        assert!(!passed, "{name}: unconfined v0.1 registration ran:\n{text}");
        assert!(
            text.contains("SANDBOX_UNAVAILABLE")
                && text.contains("was not approved to run unconfined on this host"),
            "{name}: expected the explicit refusal:\n{text}"
        );
    }
    drop(d);
    let Some(bwrap) = bubblewrap() else {
        assert!(
            allow_missing(),
            "bubblewrap is needed for the confined half of MA-28"
        );
        return;
    };
    // The frozen v0.1.0 reference-null artifact (contract 0.1), for the complete v0.1 workflow.
    let (_, bin) = frozen();
    let null = "frozen-v010-reference-null";
    std::fs::copy(
        bin.join("openaevc-ext-reference-null"),
        ext.dir.path().join(null),
    )
    .unwrap();
    let null_digest = openaevc::crypto::sha256(&std::fs::read(ext.dir.path().join(null)).unwrap());
    let d = start(ext.dir.path(), Some(&bwrap));
    for (name, passed, text) in frozen_sdks(&d, &ext, &mut missing) {
        // Expected exception (COMPATIBILITY.md, ADR 0033): the flows' effects come from the
        // contract-0.2 reference-kv, whose effects record `provenance.host_call_transcript`
        // (D4), so the sealed candidate is a protocol 0.2.0 object. Reading it back at 0.1 is
        // refused explicitly; that read ends the frozen flow. Anything else must pass.
        let refused = text.contains("PROTOCOL_VERSION_UNSUPPORTED")
            && text.contains("cannot be represented under protocol 0.1.0");
        println!(
            "MA-28 {name}: {}",
            if passed {
                "frozen flow passed"
            } else if refused {
                "expected 0.2-object refusal"
            } else {
                "UNEXPECTED"
            }
        );
        assert!(
            passed || refused,
            "{name}: frozen v0.1 flow failed on a confined v0.2 host:\n{text}"
        );
    }
    match find("python3") {
        Some(py) => {
            let (src, _) = frozen();
            let o = Command::new(&py)
                .arg(repo().join("bins/openaevcd/tests/compat/v01_python_matrix.py"))
                .env("OPENAEVC_V010_PYTHON_SDK", src.join("sdk/python"))
                .env("OPENAEVC_ENDPOINT", &d.addr)
                .env("OPENAEVC_ADMIN_KEY", &d.admin)
                .env(
                    "OPENAEVC_KV_ENTRYPOINT",
                    Extensions::entrypoint("openaevc-ext-reference-kv"),
                )
                .env(
                    "OPENAEVC_KV_DIGEST",
                    ext.digest("openaevc-ext-reference-kv").to_string(),
                )
                .env(
                    "OPENAEVC_WANTS_UNSUPPORTED_ENTRYPOINT",
                    Extensions::entrypoint("conformance-fixture-wants-unsupported"),
                )
                .env(
                    "OPENAEVC_WANTS_UNSUPPORTED_DIGEST",
                    ext.digest("conformance-fixture-wants-unsupported")
                        .to_string(),
                )
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&o.stdout);
            println!("{text}");
            assert!(
                o.status.success() && text.contains("v0.1 python matrix ok"),
                "{text}\n{}",
                String::from_utf8_lossy(&o.stderr)
            );
            // The complete frozen-client workflow with only v0.1-compatible artifacts, then the
            // explicit refusal of a contract-0.2 artifact's candidate (ADR 0033).
            let o = Command::new(&py)
                .arg(repo().join("bins/openaevcd/tests/compat/v01_python_workflow.py"))
                .env("OPENAEVC_V010_PYTHON_SDK", src.join("sdk/python"))
                .env("OPENAEVC_ENDPOINT", &d.addr)
                .env("OPENAEVC_ADMIN_KEY", &d.admin)
                .env("OPENAEVC_NULL_ENTRYPOINT", null)
                .env("OPENAEVC_NULL_DIGEST", null_digest.to_string())
                .env(
                    "OPENAEVC_KV_ENTRYPOINT",
                    Extensions::entrypoint("openaevc-ext-reference-kv"),
                )
                .env(
                    "OPENAEVC_KV_DIGEST",
                    ext.digest("openaevc-ext-reference-kv").to_string(),
                )
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&o.stdout);
            println!("{text}");
            assert!(
                o.status.success() && text.contains("v0.1 python workflow ok"),
                "{text}\n{}",
                String::from_utf8_lossy(&o.stderr)
            );
        }
        None => missing.push("python3"),
    }
    assert!(
        missing.is_empty() || allow_missing(),
        "missing toolchains: {missing:?}"
    );
}

/// Cases of the frozen v0.1.0 suite whose v0.1 outcome a v0.2 daemon deliberately or knowingly
/// does not reproduce, with the text its failure must contain and the reason. Every other case
/// must pass. If one of these starts passing, or fails differently, this test fails so the
/// classification is revisited.
const EXPECTED_DIFFERENCES: &[(&str, &str, &str)] = &[
    (
        "lifecycle.reopen_invalidates",
        "inadmissible fact: kv.count is outside the extension's namespace",
        "D5 hardening: the v0.1.0 reference-kv artifact emits `kv.count` (COMPATIBILITY.md, Extensions)",
    ),
    (
        "verification.results",
        "inadmissible fact: kv.count is outside the extension's namespace",
        "D5 hardening, as above",
    ),
    (
        "extension.environment",
        "inadmissible fact: fixture.probe.cwd is outside the extension's namespace",
        "D5 hardening: the v0.1.0 probe fixture emits `fixture.probe.cwd`",
    ),
    (
        "evidence.binding",
        "cannot be represented under protocol 0.1.0",
        "AEVC-VER-0005/0007 (DEV-07 resolved): evidence carries the runtime-derived `origin` (ADR 0023 trust class), so it is a protocol 0.2.0 object; the daemon refuses to serve it to a 0.1 request (PROTOCOL_VERSION_UNSUPPORTED)",
    ),
    (
        "evaluation.results",
        "cannot be represented under protocol 0.1.0",
        "AEVC-VER-0005/0007 (DEV-07 resolved): an evaluation result records its invocation provenance (D4), so it is a protocol 0.2.0 object; refused to a 0.1 request",
    ),
];

/// The v0.1.2 suite against the v0.2 daemon. The D5 differences are gone: v0.1.2's
/// reference-kv and probe fixture emit facts inside their own namespace. So `verification.results`
/// and `extension.environment` now get as far as reading a host-run verification result back,
/// which carries invocation provenance (D4). That makes it a protocol-0.2 object, refused to a
/// 0.1 request like evidence and evaluation results (COMPATIBILITY.md, "Reading back a
/// verification or evaluation result").
const V012_EXPECTED_DIFFERENCES: &[(&str, &str, &str)] = &[
    (
        "evidence.binding",
        "cannot be represented under protocol 0.1.0",
        "AEVC-VER-0005/0007, as for v0.1.0",
    ),
    (
        "verification.results",
        "cannot be represented under protocol 0.1.0",
        "AEVC-VER-0005/0007: a host-run verification result records its invocation provenance (D4)",
    ),
    (
        "evaluation.results",
        "cannot be represented under protocol 0.1.0",
        "AEVC-VER-0005/0007, as for v0.1.0",
    ),
    (
        "extension.environment",
        "cannot be represented under protocol 0.1.0",
        "AEVC-VER-0005/0007: the probe's verification result, as for verification.results",
    ),
];

/// The frozen v0.1.0 conformance runner (v0.1 Rust SDK) drives the v0.2 daemon, including its
/// restart and tamper cases, with the v0.1.0 extension artifacts on a confined host.
#[test]
fn ma_28_frozen_v01_conformance_suite_against_the_v02_daemon() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    frozen_suite("v0.1.0", frozen(), EXPECTED_DIFFERENCES);
}

/// The same with the v0.1.2 runner and extension artifacts. The suite, runner, SDK and
/// extension sources of v0.1.1 and v0.1.2 are identical (checked below; v0.1.2 changed only
/// the runtime library's verification), so this run stands for both patch releases' clients.
#[test]
fn frozen_v012_conformance_suite_against_the_v02_daemon() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let clients = [
        "crates/openaevc-conformance",
        "bins/openaevc-conformance",
        "sdk/rust/src",
        "sdk/python/openaevc",
        "sdk/typescript/src",
        "sdk/go",
        "extensions",
    ];
    let same = Command::new("git")
        .current_dir(repo())
        .args(["diff", "--quiet", "v0.1.1", "v0.1.2", "--"])
        .args(clients)
        .status()
        .unwrap();
    assert!(same.success(), "v0.1.1 and v0.1.2 client sources differ");
    let f = frozen_at("v0.1.2", RELEASES[2].1);
    frozen_suite("v0.1.2", &f, V012_EXPECTED_DIFFERENCES);
}

/// Runs the frozen `tag` conformance runner, FULL profile, remote target with restart control,
/// against the v0.2 daemon; every outcome is PASSED except the classified `expected` ones.
fn frozen_suite(tag: &str, frozen: &(PathBuf, PathBuf), expected: &[(&str, &str, &str)]) {
    let Some(bwrap) = bubblewrap() else {
        assert!(
            allow_missing(),
            "bubblewrap is needed: the v0.1 suite registers without approve_unconfined"
        );
        return;
    };
    let (_, bin) = frozen;
    let ext = tempfile::tempdir().unwrap();
    for name in ["openaevc-ext-reference-kv", "openaevc-ext-reference-null"] {
        std::fs::copy(bin.join(name), ext.path().join(name)).unwrap();
    }
    for mode in V010_FIXTURE_MODES {
        std::fs::copy(
            bin.join("openaevc-ext-conformance-fixtures"),
            ext.path().join(format!("conformance-fixture-{mode}")),
        )
        .unwrap();
    }
    let (dir, config, admin, data) = configure(ext.path(), Some(&bwrap));
    let run = |filter: Option<&str>| -> serde_json::Value {
        let report = dir.path().join("report.json");
        let _ = std::fs::remove_file(&report);
        let mut cmd = Command::new(bin.join("openaevc-conformance"));
        cmd.args(["--profile", "FULL", "--target", "remote", "--admin-key"])
            .arg(&admin)
            .arg("--extensions")
            .arg(ext.path())
            .arg("--daemon")
            .arg(BIN)
            .arg("--daemon-config")
            .arg(&config)
            .arg("--daemon-data-root")
            .arg(&data)
            .args(["--checkpoint-interval", "10"])
            .arg("--report-json")
            .arg(&report);
        if let Some(f) = filter {
            cmd.args(["--filter", f]);
        }
        let out = cmd.output().unwrap();
        println!("{}", String::from_utf8_lossy(&out.stdout));
        // Evidence capture: the runner's stderr carries the daemon's log (it launches the
        // daemon with inherited stderr); kept when OPENAEVC_DAEMON_LOG_DIR is set.
        if let Some(d) = std::env::var_os("OPENAEVC_DAEMON_LOG_DIR") {
            let d = std::path::PathBuf::from(d);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(
                d.join(format!("ma28-frozen-{tag}-runner.stderr")),
                &out.stderr,
            )
            .unwrap();
        }
        serde_json::from_slice(&std::fs::read(&report).expect("frozen runner wrote its report"))
            .unwrap()
    };
    let r = run(None);
    assert_eq!(
        r["conformance_version"], "0.1.0",
        "the frozen {tag} suite ran"
    );
    let differences = expected.len();
    let expected: BTreeMap<&str, &str> =
        expected.iter().map(|(id, text, _)| (*id, *text)).collect();
    // No automatic rerun: a failure of any case is reported as it happened. The frozen suite's
    // known `full.recovery` timing family (open, host-latency related) fails this
    // test when it occurs; the frozen client is not changed.
    let mut unexpected = vec![];
    for c in r["cases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let status = c["status"]["status"].as_str().unwrap();
        let detail = c["status"]["detail"].as_str().unwrap_or_default();
        match (expected.get(id), status) {
            (None, "PASSED") => {}
            (Some(text), "FAILED") if detail.contains(text) => {}
            _ => unexpected.push(format!("{id}: {status} {detail}")),
        }
    }
    assert!(
        unexpected.is_empty(),
        "{tag}: unclassified outcomes:\n{}",
        unexpected.join("\n")
    );
    let failed = r["failed"].as_u64().unwrap();
    assert_eq!(failed as usize, differences, "{tag}");
    assert_eq!(r["skipped"], 0);
    assert_eq!(r["not_exercised"], 0);
}

/// The frozen daemon of release `tag`, built in its frozen tree (its own lockfile).
fn frozen_daemon(tag: &str, commit: &str) -> PathBuf {
    let (src, bin) = frozen_at(tag, commit);
    let mut build = Command::new("cargo");
    build
        .current_dir(&src)
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env("CARGO_TARGET_DIR", bin.parent().unwrap())
        .args(["build", "-q", "--locked", "-p", "openaevcd"]);
    ok(&mut build, &format!("build the frozen {tag} daemon"));
    bin.join("openaevcd")
}

fn copy_root(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let p = e.path();
        if p.is_dir() {
            copy_root(&p, &to.join(e.file_name()));
        } else if e.file_name() != "fixture.json" {
            std::fs::copy(&p, to.join(e.file_name())).unwrap();
        }
    }
}

/// A config for `program` serving `data`: `program init` on a throwaway root, then the data
/// root rewritten and a TCP listener added.
fn config_for(program: &Path, dir: &Path, data: &Path) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let config = dir.join("openaevcd.toml");
    ok(
        Command::new(program)
            .args(["init", "--data-root"])
            .arg(dir.join("throwaway"))
            .arg("--config-out")
            .arg(&config)
            .arg("--admin-key-out")
            .arg(dir.join("admin.json")),
        "openaevcd init",
    );
    let text: String = std::fs::read_to_string(&config)
        .unwrap()
        .replace("[listen]", "[listen]\ntcp = \"127.0.0.1:0\"")
        .lines()
        .map(|l| match l.split(" = ").next() {
            Some("data_root") => format!("data_root = {:?}", data.display().to_string()),
            _ => l.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(text.contains("data_root = "), "{text}");
    std::fs::write(&config, text + "\n").unwrap();
    config
}

/// Runs `program run --config`: `Ok(child)` once it listens, `Err(output)` if it exits first.
fn try_run(program: &Path, config: &Path) -> Result<Child, String> {
    let mut child = Command::new(program)
        .args(["run", "--config"])
        .arg(config)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = String::new();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline {
        match lines.next() {
            Some(Ok(line)) if line.contains("listening tcp ") => {
                std::thread::spawn(move || for _ in lines {});
                return Ok(child);
            }
            Some(Ok(line)) => out.push_str(&(line + "\n")),
            _ => break,
        }
    }
    let _ = child.kill();
    let o = child.wait_with_output().unwrap();
    Err(format!(
        "{} {out}{}",
        o.status,
        String::from_utf8_lossy(&o.stderr)
    ))
}

fn stop(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Scenario T (plan §16.5), negative part, and downgrade protection for every v0.1.x
/// release: each frozen daemon (v0.1.0, v0.1.1, v0.1.2) refuses a v0.1 root once it has been
/// upgraded (paged genesis) and served by v0.2. The control first shows the same frozen
/// binaries serving an unmigrated copy of that root, so the refusal is about the upgrade.
#[test]
fn scenario_t_the_frozen_v01_daemon_refuses_an_upgraded_root() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let daemons: Vec<(&str, PathBuf)> = RELEASES
        .iter()
        .map(|(tag, commit)| (*tag, frozen_daemon(tag, commit)))
        .collect();
    let fixture = repo().join("fixtures/data-roots/v0.1.0/populated");
    let dir = tempfile::tempdir().unwrap();

    // The fixture roots were written through the library (no daemon key); the daemon's runtime
    // key is two files under `runtime-key/`, taken from a root the frozen `init` created.
    let control = dir.path().join("control");
    let upgraded = dir.path().join("upgraded");
    let backup = dir.path().join("backup");
    copy_root(&fixture, &control);
    copy_root(&fixture, &upgraded);
    copy_root(&fixture, &backup);
    let cfgs: Vec<PathBuf> = daemons
        .iter()
        .map(|(tag, d)| config_for(d, &dir.path().join(format!("cfg-control-{tag}")), &control))
        .collect();
    let key = dir.path().join("cfg-control-v0.1.0/throwaway/runtime-key");
    copy_root(&key, &control.join("runtime-key"));
    copy_root(&key, &upgraded.join("runtime-key"));
    for ((tag, d), cfg) in daemons.iter().zip(&cfgs) {
        stop(
            try_run(d, cfg)
                .unwrap_or_else(|e| panic!("the frozen {tag} daemon serves the v0.1 root: {e}")),
        );
    }
    // Read-only v0.2 use (open, migration planning) does not mark the root (ADR 0038), so the
    // frozen binaries still serve it.
    {
        let s = openaevc::store::SqliteStore::open(&control, Default::default()).unwrap();
        assert!(!openaevc::store::genesis::pending(&s).unwrap().is_empty());
        assert_eq!(s.schema_version(), 1);
    }
    for ((tag, d), cfg) in daemons.iter().zip(&cfgs) {
        stop(try_run(d, cfg).unwrap_or_else(|e| {
            panic!("the frozen {tag} daemon serves a root v0.2 only read: {e}")
        }));
    }
    {
        use openaevc::store::genesis;
        let s = openaevc::store::SqliteStore::open(&upgraded, Default::default()).unwrap();
        let o = genesis::Options {
            backup_confirmed: backup.clone(),
            recorded_heads: genesis::pending(&s).unwrap().into_iter().collect(),
            take_over: None,
            page_cap: 4,
            source_schema_version: s.schema_version(),
            host: "scenario-t".into(),
        };
        let ids = openaevc::core::UuidV7Ids::new(std::sync::Arc::new(openaevc::core::SystemClock));
        genesis::migrate(&s, &ids, &openaevc::core::SystemClock, &o).expect("paged genesis");
    }
    let cfg = config_for(Path::new(BIN), &dir.path().join("cfg-v02"), &upgraded);
    stop(try_run(Path::new(BIN), &cfg).expect("the v0.2 daemon serves the upgraded root"));

    for (tag, d) in &daemons {
        let cfg = config_for(
            d,
            &dir.path().join(format!("cfg-upgraded-{tag}")),
            &upgraded,
        );
        match try_run(d, &cfg) {
            Ok(child) => {
                stop(child);
                panic!("the frozen {tag} daemon served the upgraded root");
            }
            Err(out) => {
                assert!(
                    out.contains("refusing to downgrade"),
                    "the frozen {tag} daemon failed for another reason: {out}"
                );
                println!("frozen {tag} daemon refused the upgraded root: {out}");
            }
        }
    }
}
