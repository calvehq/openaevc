//! `openaevc-migrate genesis` against a frozen v0.1.0 data root: plan (read-only), refusal
//! without a backup or recorded head, migration, and nothing left to migrate afterwards.

use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_openaevc-migrate");

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let p = e.path();
        if p.is_dir() {
            copy_dir(&p, &to.join(e.file_name()));
        } else {
            std::fs::copy(&p, to.join(e.file_name())).unwrap();
        }
    }
}

fn run(args: &[&str]) -> (bool, String, String) {
    let o = Command::new(BIN).args(args).output().unwrap();
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn genesis_plan_refuse_migrate() {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/data-roots/v0.1.0/populated");
    let dir = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    copy_dir(&src, dir.path());
    copy_dir(&src, backup.path());
    let root = dir.path().to_str().unwrap();

    let (ok, out, err) = run(&["genesis", root, "--plan"]);
    assert!(ok, "{err}");
    let plan: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    let p = &plan["pending"][0];
    let head = format!(
        "{}={}",
        p["namespace"].as_str().unwrap(),
        p["journal_head"].as_str().unwrap()
    );

    // No backup confirmation, then no recorded head: refused.
    let (ok, _, err) = run(&["genesis", root, "--head", &head]);
    assert!(!ok && err.contains("--backup-confirmed"), "{err}");
    let b = backup.path().to_str().unwrap();
    let (ok, _, err) = run(&["genesis", root, "--backup-confirmed", b]);
    assert!(!ok && err.contains("no recorded journal head"), "{err}");

    let (ok, out, err) = run(&["genesis", root, "--backup-confirmed", b, "--head", &head]);
    assert!(ok, "{err}");
    let report: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert!(
        report["namespaces"][0]["count"].as_u64().unwrap() > 0,
        "{report}"
    );

    let (ok, out, _) = run(&["genesis", root, "--plan"]);
    assert!(ok);
    assert!(out.contains(r#""pending":[]"#), "{out}");
}

#[test]
fn reserved_prefix_refuses_an_unregistered_mapping_and_writes_nothing() {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/data-roots/v0.1.0/populated");
    let dir = tempfile::tempdir().unwrap();
    copy_dir(&src, dir.path());
    let root = dir.path().to_str().unwrap();
    let b = src.to_str().unwrap();
    let (ok, _, err) = run(&[
        "reserved-prefix",
        root,
        "--backup-confirmed",
        b,
        "--map",
        "aevc.none=org.example.none",
    ]);
    assert!(!ok && err.contains("not registered"), "{err}");
    let (ok, _, err) = run(&[
        "reserved-prefix",
        root,
        "--backup-confirmed",
        b,
        "--map",
        "org.example.x=org.example.y",
    ]);
    assert!(!ok && err.contains("not under the reserved"), "{err}");
}

/// MA-14, ADR 0032: a data root whose ownership record names another host (here, one that
/// crashed while holding it) is refused by every opener until an offline `take-over` names that
/// host exactly and the operator confirms its quiescence; the take-over is logged.
#[test]
fn take_over_moves_a_crashed_root_to_this_host_only_when_named() {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/data-roots/v0.1.0/populated");
    let dir = tempfile::tempdir().unwrap();
    copy_dir(&src, dir.path());
    let root = dir.path().to_str().unwrap();
    std::fs::create_dir_all(dir.path().join("locks")).unwrap();
    std::fs::write(
        dir.path().join("locks/owner"),
        br#"{"host":"crashed-host.example","pid":4242,"opened_at":0}"#,
    )
    .unwrap();
    let (ok, _, err) = run(&["genesis", root, "--plan"]);
    assert!(
        !ok && err.contains("owned by host 'crashed-host.example'") && err.contains("unsupported"),
        "{err}"
    );
    let (ok, _, err) = run(&[
        "take-over",
        root,
        "--from",
        "someone-else.example",
        "--confirm-quiescent",
        "someone-else.example",
    ]);
    assert!(!ok && err.contains("not owned by that other host"), "{err}");
    // No confirmation, or a confirmation naming another host: refused, nothing changes.
    let (ok, _, err) = run(&["take-over", root, "--from", "crashed-host.example"]);
    assert!(!ok && err.contains("confirm-quiescent"), "{err}");
    let (ok, _, err) = run(&[
        "take-over",
        root,
        "--from",
        "crashed-host.example",
        "--confirm-quiescent",
        "other.example",
    ]);
    assert!(
        !ok && err.contains("requires the operator to confirm"),
        "{err}"
    );
    assert!(dir.path().join("locks/owner").exists());
    assert!(!dir.path().join("locks/takeover.log").exists());
    let (ok, out, err) = run(&[
        "take-over",
        root,
        "--from",
        "crashed-host.example",
        "--confirm-quiescent",
        "crashed-host.example",
    ]);
    assert!(ok, "{err}");
    assert!(out.contains("crashed-host.example"));
    let log = std::fs::read_to_string(dir.path().join("locks/takeover.log")).unwrap();
    assert!(log.contains("\"from\":\"crashed-host.example\""), "{log}");
    assert!(
        !dir.path().join("locks/owner").exists(),
        "released on close"
    );
    let (ok, _, err) = run(&["genesis", root, "--plan"]);
    assert!(ok, "{err}");
}
