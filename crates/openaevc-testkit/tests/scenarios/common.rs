//! Running one scenario case and checking the shared cleanup rule.

use openaevc_conformance::{run, Profile, Status, Target};
use openaevc_testkit::Extensions;

/// Scenarios run one at a time, so the cleanup check sees only the scenario's own processes.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Processes whose executable path starts with one of `prefixes` (text, so a copy whose
/// directory was already removed still matches). Linux only; elsewhere `None` (not checked).
pub fn processes_under(prefixes: &[String]) -> Option<Vec<String>> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let mut found = vec![];
    for e in std::fs::read_dir("/proc").ok()?.flatten() {
        let Ok(exe) = std::fs::read_link(e.path().join("exe")) else {
            continue;
        };
        let exe = exe.to_string_lossy().into_owned();
        if prefixes.iter().any(|p| exe.starts_with(p.as_str())) {
            found.push(format!("{} {exe}", e.file_name().to_string_lossy()));
        }
    }
    Some(found)
}

/// Runs conformance case `id` in-process (memory or SQLite store) and asserts it PASSED; then
/// asserts no extension process of this scenario is left running.
pub async fn scenario(id: &str, sqlite: bool) {
    let _one = ONE_AT_A_TIME.lock().await;
    let ext = Extensions::install();
    let target = Target::in_process(Some(ext.dir.path().to_path_buf()), sqlite).unwrap();
    let report = run(target, Profile::Full, Some(id)).await;
    let outcome: Vec<_> = report.cases.iter().filter(|o| o.id == id).collect();
    assert_eq!(outcome.len(), 1, "{}", report.summary());
    assert_eq!(outcome[0].status, Status::Passed, "{}", report.summary());
    // Cleanup: the runtime and its sessions are gone; no extension process may survive them.
    drop(report);
    let prefixes = [
        // This process's verified copies (ADR 0037) and the installed extensions.
        std::env::temp_dir()
            .join(format!("openaevc-exec-{}-", std::process::id()))
            .to_string_lossy()
            .into_owned(),
        ext.dir.path().to_string_lossy().into_owned(),
    ];
    if let Some(left) = processes_under(&prefixes) {
        assert!(left.is_empty(), "orphan extension processes: {left:?}");
    }
}

/// One `#[tokio::test]` per store.
#[macro_export]
macro_rules! in_process {
    ($id:literal) => {
        #[tokio::test(flavor = "multi_thread")]
        async fn in_process_memory() {
            $crate::common::scenario($id, false).await
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn in_process_sqlite() {
            $crate::common::scenario($id, true).await
        }
    };
}

/// The cleanup check itself detects a live process under a watched prefix.
#[cfg(target_os = "linux")]
#[test]
fn the_cleanup_check_sees_a_live_process() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("lingering");
    std::fs::copy("/bin/sleep", &exe).unwrap();
    let mut child = std::process::Command::new(&exe).arg("30").spawn().unwrap();
    let prefix = vec![dir.path().to_string_lossy().into_owned()];
    let seen = processes_under(&prefix).unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(processes_under(&prefix).unwrap().is_empty());
}
