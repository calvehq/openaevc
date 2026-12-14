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
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    // Windows `canonicalize` gives a `\\?\` verbatim path, which git and tar do not accept.
    match p.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        Some(s) if !s.starts_with("UNC") => PathBuf::from(s),
        _ => p,
    }
}

/// `name` with the platform's executable suffix (`.exe` on Windows).
fn exe(name: &str) -> String {
    format!("{name}{}", std::env::consts::EXE_SUFFIX)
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
        // Relative paths: GNU tar reads `C:\...` as a remote host.
        ok(
            Command::new("tar")
                .current_dir(&dir)
                .arg("-xf")
                .arg(format!("{tag}.tar"))
                .args(["-C", "src"]),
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
        .flat_map(|d| [d.join(tool), d.join(exe(tool))])
        .find(|p| p.is_file())
}

/// Python 3: `python3`, or `python` where only that name exists (Windows).
fn python() -> Option<PathBuf> {
    find("python3").or_else(|| find("python"))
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
        python().map(|py| {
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
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "platform: needs linux-bwrap, the only confining runner (AEVC-EXT-0015); portable coverage: frozen_v01_suites_on_an_unconfined_host, frozen_v01_sdks_on_an_unconfined_host"
)]
fn ma_28_frozen_v01_sdks_against_the_v02_daemon() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let ext = Extensions::install();
    let mut missing = vec![];
    frozen_sdks_refused_unconfined(&ext, &mut missing);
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
        bin.join(exe("openaevc-ext-reference-null")),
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
    match python() {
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

/// The frozen SDK flows against an unconfined v0.2 daemon all end at the explicit refusal of
/// their v0.1 (unapproved) registration.
fn frozen_sdks_refused_unconfined(ext: &Extensions, missing: &mut Vec<&'static str>) {
    let d = start(ext.dir.path(), None);
    for (name, passed, text) in frozen_sdks(&d, ext, missing) {
        assert!(!passed, "{name}: unconfined v0.1 registration ran:\n{text}");
        assert!(
            text.contains("SANDBOX_UNAVAILABLE") && text.contains(UNCONFINED_REFUSAL),
            "{name}: expected the explicit refusal:\n{text}"
        );
    }
}

/// Every platform: the unconfined half of `ma_28_frozen_v01_sdks_against_the_v02_daemon`, the
/// part a host without a confining runner (macOS, Windows) can run. The confined half is not
/// exercised there.
#[test]
fn frozen_v01_sdks_on_an_unconfined_host() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let ext = Extensions::install();
    let mut missing = vec![];
    frozen_sdks_refused_unconfined(&ext, &mut missing);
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
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "platform: needs linux-bwrap, the only confining runner (AEVC-EXT-0015); portable coverage: frozen_v01_suites_on_an_unconfined_host, frozen_v01_sdks_on_an_unconfined_host"
)]
fn ma_28_frozen_v01_conformance_suite_against_the_v02_daemon() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    frozen_suite("v0.1.0", frozen(), EXPECTED_DIFFERENCES);
}

/// The same with the v0.1.2 runner and extension artifacts. The suite, runner, SDK and
/// extension sources of v0.1.1 and v0.1.2 are identical (checked below; v0.1.2 changed only
/// the runtime library's verification), so this run stands for both patch releases' clients.
#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "platform: needs linux-bwrap, the only confining runner (AEVC-EXT-0015); portable coverage: frozen_v01_suites_on_an_unconfined_host, frozen_v01_sdks_on_an_unconfined_host"
)]
fn frozen_v012_conformance_suite_against_the_v02_daemon() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    assert!(
        v011_clients_are_v012(),
        "v0.1.1 and v0.1.2 client sources differ"
    );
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
    let run = run_frozen(tag, frozen, Some(&bwrap), None);
    let r = &run.report;
    assert_eq!(
        r["conformance_version"], "0.1.0",
        "the frozen {tag} suite ran"
    );
    // No automatic rerun: a failure of any case is reported as it happened. The only failure
    // outside `expected` that can be classified is the owner-approved historical v0.1.0
    // `full.recovery` client race, and only with its evidence (`historical_recovery`).
    let c = classify(tag, &cases(r), expected, false, || {
        historical_recovery(&run, Some(&bwrap))
    });
    c.report(tag, "confined host");
    assert!(
        c.unexpected.is_empty(),
        "{tag}: unclassified outcomes:\n{}",
        c.unexpected.join("\n")
    );
    let failed = r["failed"].as_u64().unwrap() as usize;
    assert_eq!(
        c.differences,
        expected.len(),
        "{tag}: every expected difference occurred"
    );
    assert_eq!(
        failed,
        c.differences + usize::from(c.historical.is_some()),
        "{tag}"
    );
    assert_eq!(r["skipped"], 0);
    assert_eq!(r["not_exercised"], 0);
}

/// The refusal a v0.1 registration meets when its extension is used on an unconfined runner: a
/// 0.1 `RegisterExtension` cannot carry `approve_unconfined` (AEVC-EXT-0015).
const UNCONFINED_REFUSAL: &str = "was not approved to run unconfined on this host";

/// The frozen cases that register and use an extension, so on an unconfined host they end at
/// [`UNCONFINED_REFUSAL`] (identical for the v0.1.0 and v0.1.2 suites).
const UNCONFINED_REFUSED: &[&str] = &[
    "lifecycle.reopen_invalidates",
    "execution.scope_authority",
    "execution.effects_and_provenance",
    "verification.results",
    "evaluation.results",
    "revision.history",
    "extension.kind_conflicts",
    "extension.upgrades",
    "extension.capabilities",
    "extension.limits",
    "extension.environment",
    "extension.reverification",
];

/// Every platform. macOS and Windows have no confining runner (`linux-bwrap` is the only one,
/// AEVC-EXT-0015), so there the original frozen suites above cannot register their extensions.
/// This runs the same unmodified frozen v0.1.0 and v0.1.2 runners against a v0.2 daemon whose
/// runner is `unconfined-native`: every case passes, fails with its classified difference, or
/// fails with the documented explicit refusal of an unapproved unconfined registration. It is
/// equivalent coverage of the frozen clients' non-extension protocol paths and of that refusal,
/// not an execution of the original confined test, and it is reported as such.
#[test]
fn frozen_v01_suites_on_an_unconfined_host() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let v012 = frozen_at("v0.1.2", RELEASES[2].1);
    for (tag, f, expected) in [
        ("v0.1.0", frozen(), EXPECTED_DIFFERENCES),
        ("v0.1.2", &v012, V012_EXPECTED_DIFFERENCES),
    ] {
        let run = run_frozen(tag, f, None, None);
        let r = &run.report;
        assert_eq!(
            r["conformance_version"], "0.1.0",
            "the frozen {tag} suite ran"
        );
        let c = classify(tag, &cases(r), expected, true, || {
            historical_recovery(&run, None)
        });
        c.report(tag, "unconfined host");
        assert!(
            c.unexpected.is_empty(),
            "{tag} (unconfined host): unclassified outcomes:\n{}",
            c.unexpected.join("\n")
        );
        assert_eq!(
            c.refused, UNCONFINED_REFUSED,
            "{tag}: exactly the extension-using cases meet the unconfined refusal"
        );
        assert_eq!(r["skipped"], 0);
        assert_eq!(r["not_exercised"], 0);
    }
}

/// One frozen-runner run: its JSON report and the v0.2 daemon's data root, kept for evidence.
struct FrozenRun {
    report: serde_json::Value,
    data: PathBuf,
    _dir: tempfile::TempDir,
}

/// Runs the frozen `tag` runner (all cases, or those matching `filter`) against a fresh v0.2
/// daemon, bubblewrap-confined when `bwrap` is given.
fn run_frozen(
    tag: &str,
    frozen: &(PathBuf, PathBuf),
    bwrap: Option<&Path>,
    filter: Option<&str>,
) -> FrozenRun {
    let (_, bin) = frozen;
    let ext = tempfile::tempdir().unwrap();
    for name in ["openaevc-ext-reference-kv", "openaevc-ext-reference-null"] {
        std::fs::copy(bin.join(exe(name)), ext.path().join(exe(name))).unwrap();
    }
    for mode in V010_FIXTURE_MODES {
        std::fs::copy(
            bin.join(exe("openaevc-ext-conformance-fixtures")),
            ext.path().join(exe(&format!("conformance-fixture-{mode}"))),
        )
        .unwrap();
    }
    let (dir, config, admin, data) = configure(ext.path(), bwrap);
    let run = |filter: Option<&str>| -> serde_json::Value {
        let report = dir.path().join("report.json");
        let _ = std::fs::remove_file(&report);
        let mut cmd = Command::new(bin.join(exe("openaevc-conformance")));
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
                d.join(format!(
                    "ma28-frozen-{tag}-{}-runner.stderr",
                    if bwrap.is_some() {
                        "confined"
                    } else {
                        "unconfined"
                    }
                )),
                &out.stderr,
            )
            .unwrap();
        }
        serde_json::from_slice(&std::fs::read(&report).expect("frozen runner wrote its report"))
            .unwrap()
    };
    let report = run(filter);
    FrozenRun {
        report,
        data,
        _dir: dir,
    }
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
    bin.join(exe("openaevcd"))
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

/// The suite, runner, SDK and extension sources of v0.1.1 and v0.1.2 are identical, so a v0.1.2
/// client run stands for both patch releases.
fn v011_clients_are_v012() -> bool {
    let clients = [
        "crates/openaevc-conformance",
        "bins/openaevc-conformance",
        "sdk/rust/src",
        "sdk/python/openaevc",
        "sdk/typescript/src",
        "sdk/go",
        "extensions",
    ];
    Command::new("git")
        .current_dir(repo())
        .args(["diff", "--quiet", "v0.1.1", "v0.1.2", "--"])
        .args(clients)
        .status()
        .unwrap()
        .success()
}

// ---------------------------------------------------------------------------------------------
// Owner-approved historical-client exception (2026-12-14): frozen v0.1.0 `full.recovery`.
//
// The frozen v0.1.0 case waits until the *admission-time* lease expiry + 1 s, although its own
// heartbeat renewed the lease; when the heartbeat lands more than ~1 s after admission, the case
// checks before the renewed expiry and finds the execution correctly still `Running`. v0.1.1
// fixed the client. This is a test-client exception, not a relaxation of lease semantics. It
// applies only when every condition holds; otherwise the failure stays unexpected:
//
// 1. exactly the frozen v0.1.0 suite and exactly the case `full.recovery`;
// 2. exactly the detail `HISTORICAL_RECOVERY_DETAIL` (the `Running` mismatch, nothing else);
// 3. journal evidence that the frozen check came before the renewed expiry: one heartbeat
//    renewed the lease by exactly the lease length from its own time, the renewed expiry is more
//    than 1 s after the admission expiry, and the daemon was restarted in between;
// 4. the execution became `Lost` no earlier than the renewed expiry and at most
//    `LOSS_SLACK_MS` after it;
// 5. the controlled-clock probe (`openaevc-testkit/tests/lease_renewal_probe.rs`, identical
//    source) prints the same result on the frozen v0.1.0 runtime and on this candidate;
// 6. the frozen v0.1.2 runner's `full.recovery` (standing for v0.1.1, `v011_clients_are_v012`)
//    passes against this daemon in the same run;
// 7. v0.2's own recovery, renewal and fencing tests are the mandatory workspace and FULL runs;
// 8. every other case keeps its own classification. The outcome is reported as
//    `EXPECTED_HISTORICAL_CLIENT_FAILURE` and never counted as passed.
// ---------------------------------------------------------------------------------------------

/// Condition 2: the frozen v0.1.0 client's whole failure detail.
const HISTORICAL_RECOVERY_DETAIL: &str = "expired lease must be LOST after restart, found Running";
/// Condition 4: the daemon's tick (200 ms here) plus scheduling.
const LOSS_SLACK_MS: i128 = 2_000;
/// The frozen v0.1.0 check point is the admission expiry plus this.
const FROZEN_CHECK_AFTER_ADMISSION_MS: i128 = 1_000;

/// `(id, status, detail)` of every case in a frozen report.
fn cases(r: &serde_json::Value) -> Vec<(String, String, String)> {
    r["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["id"].as_str().unwrap().to_owned(),
                c["status"]["status"].as_str().unwrap().to_owned(),
                c["status"]["detail"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            )
        })
        .collect()
}

/// How the cases of one frozen run were classified.
#[derive(Debug, Default)]
struct Classification {
    passed: usize,
    differences: usize,
    refused: Vec<String>,
    /// `EXPECTED_HISTORICAL_CLIENT_FAILURE` evidence, when the exception applied.
    historical: Option<String>,
    unexpected: Vec<String>,
}

impl Classification {
    fn report(&self, tag: &str, host: &str) {
        let line = format!(
            "frozen {tag} suite, {host}: {} passed, {} classified differences, {} refused unconfined ({}), {}",
            self.passed,
            self.differences,
            self.refused.len(),
            self.refused.join(", "),
            match &self.historical {
                Some(e) => format!("EXPECTED_HISTORICAL_CLIENT_FAILURE full.recovery ({e})"),
                None => "no historical-client exception".into(),
            }
        );
        println!("{line}");
        if let Some(d) = std::env::var_os("OPENAEVC_DAEMON_LOG_DIR") {
            let d = PathBuf::from(d);
            let _ = std::fs::create_dir_all(&d);
            // Append in one write: the suites and the SDK tests report concurrently.
            let _ = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(d.join("frozen-classification.txt"))
                .and_then(|mut f| {
                    std::io::Write::write_all(&mut f, format!("{line}\n").as_bytes())
                });
        }
    }
}

/// Conditions 1 and 2.
fn historical_exception_candidate(tag: &str, id: &str, status: &str, detail: &str) -> bool {
    tag == "v0.1.0"
        && id == "full.recovery"
        && status == "FAILED"
        && detail == HISTORICAL_RECOVERY_DETAIL
}

/// Classifies every case: PASSED; FAILED with its `expected` difference; on an `unconfined`
/// host, FAILED with [`UNCONFINED_REFUSAL`]; the historical exception, decided by `exception`
/// (conditions 3–6) and asked at most once; anything else is unexpected.
fn classify(
    tag: &str,
    cases: &[(String, String, String)],
    expected: &[(&str, &str, &str)],
    unconfined: bool,
    exception: impl FnOnce() -> Result<String, String>,
) -> Classification {
    let expected: BTreeMap<&str, &str> =
        expected.iter().map(|(id, text, _)| (*id, *text)).collect();
    let mut exception = Some(exception);
    let mut c = Classification::default();
    for (id, status, detail) in cases {
        match (expected.get(id.as_str()), status.as_str()) {
            (None, "PASSED") => c.passed += 1,
            // An expected difference that passes on an unconfined host is fine; on a confined
            // host it must fail as classified (checked by the caller's counts).
            (Some(_), "PASSED") if unconfined => c.passed += 1,
            (_, "FAILED") if unconfined && detail.contains(UNCONFINED_REFUSAL) => {
                c.refused.push(id.clone())
            }
            (Some(text), "FAILED") if detail.contains(text) => c.differences += 1,
            (None, _) if historical_exception_candidate(tag, id, status, detail) => {
                match exception.take().map(|f| f()) {
                    Some(Ok(evidence)) => c.historical = Some(evidence),
                    Some(Err(why)) => c.unexpected.push(format!(
                        "{id}: {status} {detail} (historical-client exception refused: {why})"
                    )),
                    None => c
                        .unexpected
                        .push(format!("{id}: {status} {detail} (twice)")),
                }
            }
            _ => c.unexpected.push(format!("{id}: {status} {detail}")),
        }
    }
    c
}

/// One execution's lease history in a daemon journal, in milliseconds since the epoch.
#[derive(Debug, Clone, PartialEq)]
struct LeaseTrace {
    execution: String,
    started_ms: i128,
    admission_expiry_ms: i128,
    /// `(time, renewed expiry, runtime instance)` of each heartbeat.
    heartbeats: Vec<(i128, i128, String)>,
    /// `(time, runtime instance)` of the `execution.lost` event.
    lost: Option<(i128, String)>,
}

/// Conditions 3 and 4 for the single execution that matches the frozen case's shape.
fn lease_evidence(traces: &[LeaseTrace]) -> Result<String, String> {
    // The frozen case: one heartbeat, then lost by a later runtime instance (after the restart).
    let candidates: Vec<&LeaseTrace> = traces
        .iter()
        .filter(|t| {
            matches!((&t.lost, t.heartbeats.as_slice()), (Some((_, lost_by)), [(_, _, hb_by)]) if lost_by != hb_by)
        })
        .collect();
    let [t] = candidates.as_slice() else {
        return Err(format!(
            "{} executions match the frozen case's lease shape, not exactly one",
            candidates.len()
        ));
    };
    let lease = t.admission_expiry_ms - t.started_ms;
    let (hb_at, renewed, _) = &t.heartbeats[0];
    let (lost_at, _) = t.lost.as_ref().unwrap();
    if lease <= 0 {
        return Err(format!("{}: no positive lease length", t.execution));
    }
    if *renewed != hb_at + lease {
        return Err(format!(
            "{}: incorrect renewal: heartbeat at {hb_at} renewed to {renewed}, not {}",
            t.execution,
            hb_at + lease
        ));
    }
    if *renewed - t.admission_expiry_ms <= FROZEN_CHECK_AFTER_ADMISSION_MS {
        return Err(format!(
            "{}: renewed expiry only {} ms after the admission expiry; the frozen check was not before it",
            t.execution,
            renewed - t.admission_expiry_ms
        ));
    }
    if lost_at < renewed {
        return Err(format!(
            "{}: lost at {lost_at}, before the renewed expiry {renewed}",
            t.execution
        ));
    }
    if lost_at - renewed > LOSS_SLACK_MS {
        return Err(format!(
            "{}: lost {} ms after the renewed expiry (more than {LOSS_SLACK_MS} ms)",
            t.execution,
            lost_at - renewed
        ));
    }
    Ok(format!(
        "{}: lease {lease} ms; heartbeat {} ms after start renewed the expiry by {} ms; lost {} ms after the renewed expiry, after a restart",
        t.execution,
        hb_at - t.started_ms,
        renewed - t.admission_expiry_ms,
        lost_at - renewed
    ))
}

/// Every execution's lease history in the v0.2 daemon's data root (the daemon has stopped).
fn lease_traces(data: &Path) -> Result<Vec<LeaseTrace>, String> {
    use openaevc::store::Store;
    let ms = |v: &serde_json::Value| -> Result<i128, String> {
        let t: openaevc::protocol::Timestamp =
            serde_json::from_value(v.clone()).map_err(|e| format!("timestamp: {e}"))?;
        Ok(t.unix_nanos() / 1_000_000)
    };
    let store = openaevc::store::SqliteStore::open(data, Default::default())
        .map_err(|e| format!("open the daemon's data root: {e:?}"))?;
    let mut traces: BTreeMap<String, LeaseTrace> = BTreeMap::new();
    for ns in store.namespaces().map_err(|e| format!("{e:?}"))? {
        let mut after = 0;
        loop {
            let page = store
                .read_events(&ns, after, 1000)
                .map_err(|e| format!("{e:?}"))?;
            let Some(last) = page.last() else { break };
            after = last.sequence;
            for e in &page {
                let Some(id) = e.body["execution"].as_str() else {
                    continue;
                };
                let at = e.timestamp.unix_nanos() / 1_000_000;
                let instance = e.runtime_instance.to_string();
                match e.kind.as_str() {
                    "execution.starting" => {
                        traces.insert(
                            id.to_owned(),
                            LeaseTrace {
                                execution: id.to_owned(),
                                started_ms: at,
                                admission_expiry_ms: ms(&e.body["expires_at"])?,
                                heartbeats: vec![],
                                lost: None,
                            },
                        );
                    }
                    "execution.heartbeat" => {
                        if let Some(t) = traces.get_mut(id) {
                            t.heartbeats
                                .push((at, ms(&e.body["expires_at"])?, instance));
                        }
                    }
                    "execution.lost" => {
                        if let Some(t) = traces.get_mut(id) {
                            t.lost = Some((at, instance));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(traces.into_values().collect())
}

/// The `PROBE` line of `lease_renewal_probe` run by `cargo test` in `dir` (a workspace root).
fn probe_line(dir: &Path, extra: &[&str]) -> Result<String, String> {
    let out = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .current_dir(dir)
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .args(["test", "-q", "-p", "openaevc-testkit"])
        .args(extra)
        .args(["--test", "lease_renewal_probe", "--", "--nocapture"])
        .output()
        .map_err(|e| format!("run the probe: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    match text.lines().find(|l| l.starts_with("PROBE ")) {
        Some(l) if out.status.success() => Ok(l.to_owned()),
        _ => Err(format!(
            "probe in {} failed: {text}{}",
            dir.display(),
            String::from_utf8_lossy(&out.stderr)
        )),
    }
}

/// Condition 5: the identical probe source on the frozen v0.1.0 runtime and on this candidate.
fn probes_agree() -> Result<String, String> {
    const PROBE: &str = "crates/openaevc-testkit/tests/lease_renewal_probe.rs";
    const EXPECTED: &str = "at_admission_expiry_plus_1s=Running past_renewed_expiry=Lost";
    let candidate = probe_line(&repo(), &["--all-features"])?;
    let (src, _) = frozen();
    // Added to the extracted frozen tree for this run only; no frozen client source changes.
    let target = src.join(PROBE);
    std::fs::copy(repo().join(PROBE), &target).map_err(|e| e.to_string())?;
    let frozen = probe_line(src, &["--locked"]);
    let _ = std::fs::remove_file(&target);
    let frozen = frozen?;
    if candidate != frozen || !candidate.ends_with(EXPECTED) {
        return Err(format!(
            "probes differ: v0.1.0 `{frozen}`, candidate `{candidate}`"
        ));
    }
    Ok(frozen)
}

/// Conditions 3–6 for a frozen v0.1.0 `full.recovery` failure with the historical detail.
fn historical_recovery(run: &FrozenRun, bwrap: Option<&Path>) -> Result<String, String> {
    let lease = lease_evidence(&lease_traces(&run.data)?)?;
    let probe = probes_agree()?;
    if !v011_clients_are_v012() {
        return Err("v0.1.1 and v0.1.2 client sources differ".into());
    }
    let v012 = frozen_at("v0.1.2", RELEASES[2].1);
    let later = run_frozen("v0.1.2", &v012, bwrap, Some("full.recovery"));
    let ok = cases(&later.report)
        .iter()
        .any(|(id, status, _)| id == "full.recovery" && status == "PASSED");
    if !ok {
        return Err(format!(
            "the frozen v0.1.2 full.recovery did not pass in the same run: {}",
            later.report["cases"]
        ));
    }
    Ok(format!(
        "{lease}; probes agree (`{probe}`); frozen v0.1.2 (= v0.1.1) full.recovery PASSED"
    ))
}

#[cfg(test)]
mod classifier {
    use super::*;

    fn case(id: &str, status: &str, detail: &str) -> (String, String, String) {
        (id.into(), status.into(), detail.into())
    }

    const EVIDENCE: &str = "lease evidence";
    fn approve() -> Result<String, String> {
        Ok(EVIDENCE.into())
    }

    fn race() -> (String, String, String) {
        case("full.recovery", "FAILED", HISTORICAL_RECOVERY_DETAIL)
    }

    #[test]
    fn the_exact_v010_race_with_evidence_is_the_historical_failure_not_a_pass() {
        let c = classify(
            "v0.1.0",
            &[race(), case("a", "PASSED", "")],
            &[],
            false,
            approve,
        );
        assert_eq!(c.historical.as_deref(), Some(EVIDENCE));
        assert_eq!(c.passed, 1, "the exception is never counted as passed");
        assert!(c.unexpected.is_empty());
    }

    #[test]
    fn the_exception_needs_its_evidence() {
        let c = classify("v0.1.0", &[race()], &[], false, || Err("no".into()));
        assert!(c.historical.is_none());
        assert_eq!(c.unexpected.len(), 1);
    }

    #[test]
    fn no_other_tag_case_or_detail_is_covered() {
        let other = |tag: &str, c: (String, String, String)| {
            let mut asked = false;
            let r = classify(tag, &[c], &[], false, || {
                asked = true;
                approve()
            });
            assert!(!asked, "evidence asked for an uncovered failure");
            assert!(r.historical.is_none());
            assert_eq!(r.unexpected.len(), 1);
        };
        for tag in ["v0.1.1", "v0.1.2", "v0.2.0"] {
            other(tag, race());
        }
        // Transport timeouts, other states, other recovery failures, other cases.
        for detail in [
            "expired lease must be LOST after restart, found Starting",
            "expired lease must be LOST after restart, found Succeeded",
            "expected EXECUTION_LOST, got TIMEOUT",
            "transport: operation timed out",
            "a data root missing committed bytes must not start",
            "restart must preserve the journal",
            "storage: disk I/O error",
            "expired lease must be LOST after restart, found Running; and more",
            "",
        ] {
            other("v0.1.0", case("full.recovery", "FAILED", detail));
        }
        other(
            "v0.1.0",
            case("full.recovery", "NOT_EXERCISED", HISTORICAL_RECOVERY_DETAIL),
        );
        other(
            "v0.1.0",
            case("full.other", "FAILED", HISTORICAL_RECOVERY_DETAIL),
        );
    }

    #[test]
    fn the_exception_masks_no_other_failure() {
        let c = classify(
            "v0.1.0",
            &[race(), case("b", "FAILED", "boom"), case("c", "PASSED", "")],
            &[],
            false,
            approve,
        );
        assert!(c.historical.is_some());
        assert_eq!(c.unexpected, vec!["b: FAILED boom".to_owned()]);
        // A second report of the same case is never covered.
        let c = classify("v0.1.0", &[race(), race()], &[], false, approve);
        assert_eq!(c.unexpected.len(), 1);
    }

    #[test]
    fn the_unconfined_refusal_is_accepted_only_on_an_unconfined_host() {
        let refused = case(
            "extension.limits",
            "FAILED",
            &format!("x {UNCONFINED_REFUSAL} y"),
        );
        let c = classify("v0.1.0", std::slice::from_ref(&refused), &[], true, approve);
        assert_eq!(c.refused, vec!["extension.limits".to_owned()]);
        let c = classify("v0.1.0", &[refused], &[], false, approve);
        assert_eq!(c.unexpected.len(), 1);
    }

    fn trace(hb_after: i128, renewed_delta: i128, lost_after_renewed: i128) -> LeaseTrace {
        let (start, lease) = (1_000_000, 30_000);
        let hb = start + hb_after;
        let renewed = hb + lease + renewed_delta;
        LeaseTrace {
            execution: "exe_1".into(),
            started_ms: start,
            admission_expiry_ms: start + lease,
            heartbeats: vec![(hb, renewed, "rt_1".into())],
            lost: Some((renewed + lost_after_renewed, "rt_2".into())),
        }
    }

    #[test]
    fn lease_evidence_accepts_only_the_race() {
        assert!(lease_evidence(&[trace(2_000, 0, 150)]).is_ok());
        // Incorrect renewal.
        assert!(lease_evidence(&[trace(2_000, 1, 150)]).is_err());
        assert!(lease_evidence(&[trace(2_000, -500, 150)]).is_err());
        // The frozen check (admission + 1 s) was not before the renewed expiry.
        assert!(lease_evidence(&[trace(900, 0, 150)]).is_err());
        // Lost before the renewed expiry, or long after it.
        assert!(lease_evidence(&[trace(2_000, 0, -1)]).is_err());
        assert!(lease_evidence(&[trace(2_000, 0, LOSS_SLACK_MS + 1)]).is_err());
        // Never lost; no restart between heartbeat and loss; two heartbeats.
        let mut t = trace(2_000, 0, 150);
        t.lost = None;
        assert!(lease_evidence(&[t]).is_err());
        let mut t = trace(2_000, 0, 150);
        t.lost.as_mut().unwrap().1 = "rt_1".into();
        assert!(lease_evidence(&[t]).is_err());
        let mut t = trace(2_000, 0, 150);
        t.heartbeats.push(t.heartbeats[0].clone());
        assert!(lease_evidence(&[t]).is_err());
        // Ambiguous: two executions match.
        assert!(lease_evidence(&[trace(2_000, 0, 150), trace(2_000, 0, 150)]).is_err());
    }
}
