//! Process information for tests and the conformance runner, through each OS's documented API:
//!
//! | | resident memory of a process | executables of running processes |
//! |---|---|---|
//! | Linux | `/proc/<pid>/status` `VmRSS` | `/proc/<pid>/exe` |
//! | macOS | `proc_pidinfo(PROC_PIDTASKINFO)` `pti_resident_size` | `proc_listallpids`, `proc_pidpath` |
//! | Windows | `K32GetProcessMemoryInfo` `WorkingSetSize` | Toolhelp snapshot, `QueryFullProcessImageNameW` |
//!
//! [`resident_bytes`] is the *current* resident memory in bytes (Linux RSS, macOS resident size,
//! Windows working set), never a peak: an OS peak counter covers the whole process lifetime, so it
//! cannot give growth from a baseline taken mid-run. Callers that need a peak sample it. Every
//! function returns `None` when the value cannot be read, never zero.

/// Current resident memory of process `pid`, in bytes; `None` if unreadable. A live process
/// always has resident pages, so a zero reading (Linux reports one mid-`exec`) is `None` too.
pub fn resident_bytes(pid: u32) -> Option<u64> {
    imp::resident_bytes(pid).filter(|b| *b > 0)
}

/// macOS only: the process's physical footprint (`proc_pid_rusage` `ri_phys_footprint`), the
/// measure Apple's tools report. Unlike the resident size it drops when the allocator marks freed
/// memory reusable, which macOS's malloc does instead of unmapping it. `None` elsewhere and when
/// unreadable. Diagnostic: no bound is asserted on it.
pub fn footprint_bytes(pid: u32) -> Option<u64> {
    imp::footprint_bytes(pid).filter(|b| *b > 0)
}

/// `(pid, executable path)` of every process whose executable this process can see; `None` if
/// the list cannot be read. Paths are as the OS reports them (symlinks resolved on macOS, long
/// names on Windows); compare with [`same_prefix`].
pub fn executables() -> Option<Vec<(u32, std::path::PathBuf)>> {
    imp::executables()
}

/// `path` starts with `prefix`, compared as the OS spells paths: case-insensitively on Windows,
/// ignoring a `\\?\` verbatim prefix. Text, not components, so a prefix may end inside a name
/// (`…/openaevc-exec-123-`).
pub fn same_prefix(path: &std::path::Path, prefix: &std::path::Path) -> bool {
    let norm = |p: &std::path::Path| {
        let s = p.to_string_lossy();
        let s = s.strip_prefix(r"\\?\").unwrap_or(&s).to_owned();
        if cfg!(windows) {
            s.to_lowercase()
        } else {
            s
        }
    };
    norm(path).starts_with(&norm(prefix))
}

/// The spellings of `prefix` the OS may report: as given, and with its longest existing ancestor
/// canonicalized (macOS `/var` → `/private/var`, Windows 8.3 names → long names).
pub fn prefix_spellings(prefix: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = vec![prefix.to_path_buf()];
    let mut tail = vec![];
    let mut cur = prefix;
    loop {
        if let Ok(real) = std::fs::canonicalize(cur) {
            let mut p = real;
            p.extend(tail.iter().rev());
            out.push(p);
            break;
        }
        match (cur.parent(), cur.file_name()) {
            (Some(parent), Some(name)) => {
                tail.push(name.to_owned());
                cur = parent;
            }
            _ => break,
        }
    }
    out
}

#[cfg(target_os = "linux")]
mod imp {
    pub fn footprint_bytes(_: u32) -> Option<u64> {
        None
    }

    pub fn resident_bytes(pid: u32) -> Option<u64> {
        let s = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let kib: u64 = s
            .lines()
            .find_map(|l| l.strip_prefix("VmRSS:"))?
            .trim()
            .trim_end_matches("kB")
            .trim()
            .parse()
            .ok()?;
        Some(kib * 1024)
    }

    pub fn executables() -> Option<Vec<(u32, std::path::PathBuf)>> {
        let mut out = vec![];
        for e in std::fs::read_dir("/proc").ok()?.flatten() {
            let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            if let Ok(exe) = std::fs::read_link(e.path().join("exe")) {
                out.push((pid, exe));
            }
        }
        Some(out)
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::c_void;

    pub fn footprint_bytes(pid: u32) -> Option<u64> {
        let mut info: libc::rusage_info_v2 = unsafe { std::mem::zeroed() };
        // SAFETY: `info` is a writable `rusage_info_v2`, the struct `RUSAGE_INFO_V2` fills.
        let rc = unsafe {
            libc::proc_pid_rusage(
                pid as libc::c_int,
                libc::RUSAGE_INFO_V2,
                (&mut info as *mut libc::rusage_info_v2).cast(),
            )
        };
        (rc == 0).then_some(info.ri_phys_footprint)
    }

    pub fn resident_bytes(pid: u32) -> Option<u64> {
        let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
        // SAFETY: `info` is a writable buffer of exactly `size` bytes.
        let n = unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTASKINFO,
                0,
                (&mut info as *mut libc::proc_taskinfo).cast::<c_void>(),
                size,
            )
        };
        (n == size).then_some(info.pti_resident_size)
    }

    pub fn executables() -> Option<Vec<(u32, std::path::PathBuf)>> {
        use std::os::unix::ffi::OsStrExt;
        // SAFETY: a null buffer asks for the number of PIDs.
        let count = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
        if count <= 0 {
            return None;
        }
        let mut pids = vec![0 as libc::c_int; count as usize + 64];
        let bytes = (pids.len() * std::mem::size_of::<libc::c_int>()) as libc::c_int;
        // SAFETY: `pids` is a writable buffer of `bytes` bytes.
        let n = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast::<c_void>(), bytes) };
        // A full buffer may have cut the list short: unreadable, never a partial answer.
        if n <= 0 || n as usize >= pids.len() {
            return None;
        }
        pids.truncate(n as usize);
        let mut out = vec![];
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        for pid in pids.into_iter().filter(|p| *p > 0) {
            // SAFETY: `buf` is a writable buffer of `buf.len()` bytes.
            let len = unsafe {
                libc::proc_pidpath(pid, buf.as_mut_ptr().cast::<c_void>(), buf.len() as u32)
            };
            if len > 0 {
                let path = std::ffi::OsStr::from_bytes(&buf[..len as usize]);
                out.push((pid as u32, std::path::PathBuf::from(path)));
            }
        }
        Some(out)
    }
}

#[cfg(windows)]
mod imp {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    /// A handle closed on drop.
    struct Owned(HANDLE);
    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: the handle was returned open by the OS and is closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    fn open(pid: u32) -> Option<Owned> {
        // SAFETY: plain call; a null result is checked.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        (!h.is_null()).then_some(Owned(h))
    }

    pub fn footprint_bytes(_: u32) -> Option<u64> {
        None
    }

    pub fn resident_bytes(pid: u32) -> Option<u64> {
        let h = open(pid)?;
        let mut c: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
        c.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        // SAFETY: `c` is a writable counters struct whose `cb` gives its size.
        let ok = unsafe { K32GetProcessMemoryInfo(h.0, &mut c, c.cb) };
        (ok != 0).then_some(c.WorkingSetSize as u64)
    }

    fn image(pid: u32) -> Option<std::path::PathBuf> {
        let h = open(pid)?;
        let mut buf = vec![0u16; 32_768];
        let mut len = buf.len() as u32;
        // SAFETY: `buf` holds `len` UTF-16 units; the call writes at most that many.
        let ok = unsafe { QueryFullProcessImageNameW(h.0, 0, buf.as_mut_ptr(), &mut len) };
        (ok != 0).then(|| std::ffi::OsString::from_wide(&buf[..len as usize]).into())
    }

    pub fn executables() -> Option<Vec<(u32, std::path::PathBuf)>> {
        // SAFETY: plain call; an invalid handle is checked.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE {
            return None;
        }
        let snap = Owned(snap);
        let mut e: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut out = vec![];
        // SAFETY: `e` is an entry struct whose `dwSize` gives its size.
        let mut more = unsafe { Process32FirstW(snap.0, &mut e) } != 0;
        // A snapshot always holds at least the System process: a failed first read is an error,
        // never an empty process list (which would pass a leftover-process check).
        if !more {
            return None;
        }
        while more {
            if let Some(p) = image(e.th32ProcessID) {
                out.push((e.th32ProcessID, p));
            }
            // SAFETY: as above.
            more = unsafe { Process32NextW(snap.0, &mut e) } != 0;
        }
        Some(out)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod imp {
    pub fn footprint_bytes(_: u32) -> Option<u64> {
        None
    }
    pub fn resident_bytes(_: u32) -> Option<u64> {
        None
    }
    pub fn executables() -> Option<Vec<(u32, std::path::PathBuf)>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;

    /// 128 MiB mapped directly from the OS (not through the allocator, which may keep freed
    /// memory resident: macOS's malloc does), touched page by page.
    struct Region {
        ptr: *mut u8,
        len: usize,
    }

    impl Region {
        #[cfg(unix)]
        fn map(len: usize) -> Self {
            // SAFETY: an anonymous private mapping; the result is checked.
            let p = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            assert_ne!(p, libc::MAP_FAILED);
            Region { ptr: p.cast(), len }
        }

        #[cfg(windows)]
        fn map(len: usize) -> Self {
            use windows_sys::Win32::System::Memory::*;
            // SAFETY: a fresh committed region; the result is checked.
            let p = unsafe {
                VirtualAlloc(
                    std::ptr::null(),
                    len,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_READWRITE,
                )
            };
            assert!(!p.is_null());
            Region { ptr: p.cast(), len }
        }

        fn touch(&self) {
            for i in (0..self.len).step_by(4096) {
                // SAFETY: `i < len`, inside the writable mapping.
                unsafe { self.ptr.add(i).write_volatile(1) };
            }
        }
    }

    impl Drop for Region {
        fn drop(&mut self) {
            // SAFETY: the mapping created by `map`, released once.
            #[cfg(unix)]
            unsafe {
                libc::munmap(self.ptr.cast(), self.len);
            }
            #[cfg(windows)]
            unsafe {
                windows_sys::Win32::System::Memory::VirtualFree(
                    self.ptr.cast(),
                    0,
                    windows_sys::Win32::System::Memory::MEM_RELEASE,
                );
            }
        }
    }

    /// Touching 128 MiB raises this process's resident memory by most of it, and releasing the
    /// pages lowers it again: the reading is current, not a peak.
    #[test]
    fn a_controlled_allocation_is_measured() {
        let me = std::process::id();
        let before = resident_bytes(me).expect("own resident memory");
        let region = Region::map((128 * MIB) as usize);
        region.touch();
        let during = resident_bytes(me).unwrap();
        assert!(
            during >= before + 96 * MIB,
            "before {before} during {during}"
        );
        drop(region);
        let after = resident_bytes(me).unwrap();
        assert!(
            after + 64 * MIB <= during,
            "during {during} after {after}: not a current reading"
        );
    }

    /// Another process is measured by its PID, and a PID that names no process reads as `None`.
    #[test]
    fn another_process_and_a_missing_one() {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::idle_child",
                "--ignored",
                "--test-threads=1",
            ])
            .env("AEVC_PROCINFO_IDLE", "1")
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let start = std::time::Instant::now();
        let seen = loop {
            if let Some(r) = resident_bytes(pid) {
                break r;
            }
            assert!(start.elapsed().as_secs() < 30, "child memory unreadable");
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        let listed = executables()
            .expect("process list")
            .into_iter()
            .find(|(p, _)| *p == pid);
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(seen > 0);
        let exe = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        let (_, path) = listed.expect("the child is listed");
        assert!(
            same_prefix(&path, &exe) || same_prefix(&exe, &path),
            "{path:?} vs {exe:?}"
        );
        assert_eq!(resident_bytes(u32::MAX - 1), None);
    }

    /// Scenario K's sensitivity: another process that touches 192 MiB after its baseline is
    /// read shows growth above the 160 MiB bound, so buffering a 300 MiB object whole in the
    /// serving process could not pass unseen.
    #[test]
    fn another_processs_allocation_is_seen() {
        let go = std::env::temp_dir().join(format!("openaevc-procinfo-go-{}", std::process::id()));
        let _ = std::fs::remove_file(&go);
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::idle_child",
                "--ignored",
                "--test-threads=1",
            ])
            .env("AEVC_PROCINFO_IDLE", "1")
            .env("AEVC_PROCINFO_GO", &go)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let start = std::time::Instant::now();
        let base = loop {
            if let Some(r) = resident_bytes(pid) {
                break r;
            }
            assert!(start.elapsed().as_secs() < 30, "child memory unreadable");
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        std::fs::write(&go, b"").unwrap();
        let mut peak = base;
        while peak < base + 160 * MIB && start.elapsed().as_secs() < 60 {
            std::thread::sleep(std::time::Duration::from_millis(20));
            peak = peak.max(resident_bytes(pid).expect("every sample is readable"));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        let _ = std::fs::remove_file(&go);
        assert!(peak >= base + 160 * MIB, "base {base} peak {peak}");
    }

    #[test]
    #[ignore = "run as a child process by the cross-process tests"]
    fn idle_child() {
        if std::env::var_os("AEVC_PROCINFO_IDLE").is_none() {
            return;
        }
        let mut region = None;
        if let Some(go) = std::env::var_os("AEVC_PROCINFO_GO") {
            // Bounded, so a parent that failed before signalling never leaves this running.
            let start = std::time::Instant::now();
            while !std::path::Path::new(&go).exists() {
                if start.elapsed().as_secs() > 60 {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            let r = Region::map((192 * MIB) as usize);
            r.touch();
            region = Some(r);
        }
        std::thread::sleep(std::time::Duration::from_secs(60));
        drop(region);
    }

    #[test]
    fn prefixes_match_as_the_os_spells_them() {
        let dir = tempfile_dir();
        let spellings = prefix_spellings(&dir.join("openaevc-exec-1-"));
        let real = std::fs::canonicalize(&dir)
            .unwrap()
            .join("openaevc-exec-1-x/bin");
        assert!(
            spellings.iter().any(|p| same_prefix(&real, p)),
            "{spellings:?}"
        );
        assert!(!same_prefix(std::path::Path::new("/elsewhere/x"), &dir));
        let _ = std::fs::remove_dir(&dir);
    }

    fn tempfile_dir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("openaevc-procinfo-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }
}
