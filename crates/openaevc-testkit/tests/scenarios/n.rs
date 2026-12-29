//! Scenario N (plan §16.5): source-control independence. The case is `scenario.n`: A's full
//! flow through the non-Git reference adapter (`reference-kv`, §11.3), plus a Baseline.
//!
//! Checked here, because a client cannot observe them:
//! - the scenario passes in a process with no `git` on `PATH` and no checkout around its working
//!   directory (the extensions inherit that `PATH`);
//! - nothing is materialised on the file system: the working directory, the temp directory and
//!   the extension directory are unchanged, and every file in the data root is the runtime's own
//!   (database, locks, or a content-addressed object whose bytes hash to its name);
//! - the build graph has no Git dependency (`Cargo.lock` and `cargo tree`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use openaevc::store::{SqliteOptions, SqliteStore};
use openaevc_conformance::target::Identity;
use openaevc_conformance::{run, Profile, Status, Target};
use openaevc_testkit::Extensions;

crate::in_process!("scenario.n");

const CHILD_ENV: &str = "OPENAEVC_SCENARIO_N_EXTENSIONS";

/// Every file under `dir`, relative, with its length.
fn files(dir: &Path) -> BTreeMap<PathBuf, u64> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            let m = std::fs::symlink_metadata(&p).unwrap();
            if m.is_dir() {
                stack.push(p);
            } else {
                out.insert(p.strip_prefix(dir).unwrap().to_path_buf(), m.len());
            }
        }
    }
    out
}

/// A data-root file the runtime owns: the database (and its journal files), a lock file, or a
/// content-addressed object `objects/sha256/<xx>/<hex>` whose bytes hash to `<hex>`.
fn runtime_owned(root: &Path, rel: &Path) -> Result<(), String> {
    // Component-wise, so it holds for `\` separators too.
    if rel.to_string_lossy().starts_with("runtime.sqlite3") || rel.starts_with("locks") {
        return Ok(());
    }
    let parts: Vec<String> = rel
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
    if let ["objects", "sha256", shard, hex] = parts.as_slice() {
        let bytes = std::fs::read(root.join(rel)).map_err(|e| e.to_string())?;
        let digest = openaevc::crypto::sha256(&bytes).to_string();
        if hex.starts_with(*shard) && digest.ends_with(*hex) {
            return Ok(());
        }
        return Err(format!(
            "{}: bytes do not hash to the name ({digest})",
            rel.display()
        ));
    }
    Err(format!("{}: not a runtime file", rel.display()))
}

/// The child half of `runs_without_git_on_path_or_a_checkout`; a no-op unless started by it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "run as a child process by runs_without_git_on_path_or_a_checkout"]
async fn child() {
    let Some(ext) = std::env::var_os(CHILD_ENV).map(PathBuf::from) else {
        return;
    };
    // No `git` reachable, and no checkout around the working directory.
    let spawned = std::process::Command::new("git").arg("--version").output();
    assert!(
        matches!(&spawned, Err(e) if e.kind() == std::io::ErrorKind::NotFound),
        "git is reachable: {spawned:?}"
    );
    let cwd = std::env::current_dir().unwrap();
    assert!(
        cwd.ancestors().all(|d| !d.join(".git").exists()),
        "{} is inside a checkout",
        cwd.display()
    );

    let root = cwd.join("data");
    let tmp = std::env::temp_dir();
    let before_ext = files(&ext);
    let before_tmp = files(&tmp);
    let store = SqliteStore::open(&root, SqliteOptions::create()).unwrap();
    let target =
        Target::with_store(Arc::new(store), &Identity::generate(), Some(ext.clone())).unwrap();
    let report = run(target, Profile::Full, Some("scenario.n")).await;
    let outcome: Vec<_> = report
        .cases
        .iter()
        .filter(|o| o.id == "scenario.n")
        .collect();
    assert_eq!(outcome.len(), 1, "{}", report.summary());
    assert_eq!(outcome[0].status, Status::Passed, "{}", report.summary());
    drop(report);

    // Nothing materialised: the data root holds only runtime files, nothing else appeared in
    // the working directory, and the temp and extension directories are as they were.
    let in_root = files(&root);
    assert!(
        in_root
            .get(Path::new("runtime.sqlite3"))
            .is_some_and(|n| *n > 0),
        "the data root holds the runtime database: {in_root:?}"
    );
    for rel in in_root.keys() {
        runtime_owned(&root, rel).unwrap();
    }
    let outside: Vec<_> = files(&cwd)
        .into_keys()
        .filter(|p| !p.starts_with("data") && !p.starts_with("tmp"))
        .collect();
    assert!(
        outside.is_empty(),
        "files outside the data root: {outside:?}"
    );
    assert_eq!(files(&tmp), before_tmp, "temp directory changed");
    assert_eq!(files(&ext), before_ext, "extension directory changed");
    println!(
        "scenario.n child: PASS without git, {} data-root files",
        in_root.len()
    );
}

#[test]
fn runs_without_git_on_path_or_a_checkout() {
    let ext = Extensions::install();
    let work = tempfile::tempdir().unwrap();
    let (bin, tmp) = (work.path().join("bin"), work.path().join("tmp"));
    std::fs::create_dir(&bin).unwrap();
    std::fs::create_dir(&tmp).unwrap();
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "n::child",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .current_dir(work.path())
        .env_clear()
        .env("PATH", &bin)
        // TMPDIR on Unix, TMP/TEMP on Windows.
        .env("TMPDIR", &tmp)
        .env("TMP", &tmp)
        .env("TEMP", &tmp)
        .env(CHILD_ENV, ext.dir.path())
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{text}");
    assert!(
        text.contains("scenario.n child: PASS without git"),
        "{text}"
    );
}

#[test]
fn the_build_graph_has_no_git_dependency() {
    let ws = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let lock = std::fs::read_to_string(ws.join("Cargo.lock")).unwrap();
    assert!(
        !lock.contains("source = \"git+"),
        "Cargo.lock has a git source"
    );
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let out = std::process::Command::new(cargo)
        .current_dir(&ws)
        .args([
            "tree",
            "--workspace",
            "--locked",
            "--offline",
            "--all-features",
            "-e",
            "normal,build,dev",
            "--prefix",
            "none",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let tree = String::from_utf8(out.stdout).unwrap();
    assert!(tree.lines().count() > 50, "cargo tree listed the graph");
    let git: Vec<_> = tree
        .lines()
        .filter(|l| {
            let name = l.split(' ').next().unwrap_or("");
            l.contains("(git+")
                || name == "git2"
                || name.starts_with("gix")
                || name.starts_with("libgit2")
                || name.starts_with("git-")
        })
        .collect();
    assert!(git.is_empty(), "git dependencies: {git:?}");
}
