//! The store's writer lock and child processes of the embedding process. In its own test binary
//! because it forks continuously, which would disturb the timing assertions of other tests.

/// A reopen in a process that keeps spawning children is never refused by a child that
/// inherited the closed store's `runtime.lock` between `fork` and `exec`. Before the explicit
/// unlock, a probe of this loop saw 2,967 of 3,000 reopens refused.
#[test]
fn a_reopen_is_not_refused_by_children_spawned_meanwhile() {
    use openaevc::store::{SqliteOptions, SqliteStore};
    let dir = tempfile::tempdir().unwrap();
    drop(SqliteStore::open(dir.path(), SqliteOptions::create()).unwrap());
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let spawners: Vec<std::thread::JoinHandle<()>> = (0..8)
        .map(|_| {
            let stop = stop.clone();
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = std::process::Command::new("/bin/true").status();
                }
            })
        })
        .collect();
    let refused = (0..100)
        .filter(|_| SqliteStore::open(dir.path(), SqliteOptions::create()).is_err())
        .count();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    spawners.into_iter().for_each(|t| t.join().unwrap());
    assert_eq!(refused, 0, "reopens refused while children were spawned");
}

/// The open descriptors of this process whose target is `path`.
fn fds_on(path: &std::path::Path) -> Vec<String> {
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|e| {
            let e = e.ok()?;
            (std::fs::read_link(e.path()).ok()? == path)
                .then(|| e.file_name().to_string_lossy().into_owned())
        })
        .collect()
}

/// The store opens `runtime.lock` close-on-exec, and a child spawned while the store is open
/// holds no copy of it once it has exec'd (Linux `/proc`).
#[test]
fn spawned_children_do_not_inherit_the_lock_descriptor() {
    use openaevc::store::{SqliteOptions, SqliteStore};
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(dir.path(), SqliteOptions::create()).unwrap();
    let lock = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("locks/runtime.lock");
    let fds = fds_on(&lock);
    assert_eq!(fds.len(), 1, "one lock descriptor: {fds:?}");
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fds[0])).unwrap();
    let flags = info
        .lines()
        .find_map(|l| l.strip_prefix("flags:"))
        .map(|f| u32::from_str_radix(f.trim(), 8).unwrap())
        .unwrap();
    const O_CLOEXEC: u32 = 0o2_000_000;
    assert_ne!(flags & O_CLOEXEC, 0, "O_CLOEXEC not set: {info}");
    let out = std::process::Command::new("sh")
        .args(["-c", "for f in /proc/self/fd/*; do readlink \"$f\"; done"])
        .output()
        .unwrap();
    let seen = String::from_utf8_lossy(&out.stdout);
    assert!(
        !seen.contains("runtime.lock"),
        "the child holds the lock after exec:\n{seen}"
    );
    drop(store);
}

/// Child mode of `a_separate_process_is_excluded_while_the_owner_is_open`: opens the root named
/// by `AEVC_PROBE_ROOT` once and prints the outcome.
#[test]
#[ignore = "run as a child process by a_separate_process_is_excluded_while_the_owner_is_open"]
fn probe_child() {
    use openaevc::store::{SqliteOptions, SqliteStore};
    let Ok(root) = std::env::var("AEVC_PROBE_ROOT") else {
        return;
    };
    match SqliteStore::open(std::path::Path::new(&root), SqliteOptions::default()) {
        Ok(_) => println!("PROBE OPEN_OK"),
        Err(e) => println!("PROBE OPEN_ERR {} {}", e.code.as_str(), e.message),
    }
}

/// Owner exclusion holds across processes while the owner is open, and the root opens on the
/// first attempt, with no retry, as soon as the owner closes.
#[test]
fn a_separate_process_is_excluded_while_the_owner_is_open() {
    use openaevc::store::{SqliteOptions, SqliteStore};
    let dir = tempfile::tempdir().unwrap();
    let probe = || {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "probe_child",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("AEVC_PROBE_ROOT", dir.path())
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        // libtest prints `test probe_child ... ` before the child's own output.
        text.lines()
            .find_map(|l| l.find("PROBE ").map(|i| l[i..].trim_end().to_owned()))
            .unwrap_or_else(|| panic!("no probe line:\n{text}"))
    };
    let store = SqliteStore::open(dir.path(), SqliteOptions::create()).unwrap();
    for _ in 0..3 {
        let r = probe();
        assert!(
            r.starts_with("PROBE OPEN_ERR CONFLICT")
                && r.contains("in use by another runtime process"),
            "{r}"
        );
    }
    drop(store);
    assert_eq!(
        probe(),
        "PROBE OPEN_OK",
        "the first attempt after close succeeds"
    );
}
