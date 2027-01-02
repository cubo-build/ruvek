// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Cross-platform process ownership and tree-reap verification before reclaiming stale locks.

#[cfg(unix)]
use std::ffi::c_int;
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(unix)]
use std::io;
#[cfg(all(unix, not(target_os = "linux")))]
use std::process::{Command, Stdio};

/// Verified liveness state of a reservation's recorded owner process and tree.
///
/// Reclamation is permitted only for [`OwnerStatus::Dead`]. Both
/// [`OwnerStatus::Alive`] and [`OwnerStatus::Uncertain`] fail closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OwnerStatus {
    /// Owner process or at least one tracked descendant/child group member is still alive.
    Alive,
    /// Owner process and all tracked process trees are confirmed dead/reaped.
    Dead,
    /// Ownership or tree liveness could not be established safely.
    Uncertain,
}

/// Return the current process group ID on Unix, or `0` on non-Unix platforms.
pub(crate) fn current_pgid() -> u32 {
    #[cfg(unix)]
    {
        // SAFETY: `getpgrp` is a standard POSIX syscall taking no arguments.
        let pgid = unsafe { getpgrp() };
        u32::try_from(pgid).unwrap_or(0)
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// Verify whether `pid` alone is still alive (used for waiters).
pub(crate) fn check_owner(pid: u32) -> OwnerStatus {
    if pid == 0 {
        return OwnerStatus::Uncertain;
    }
    check_owner_platform(pid)
}

/// Verify that the holder `pid`, any tracked holder process group, and any
/// linked supervised child (`child_pid` / `child_pgid` in its own separate
/// process group, even if reparented to PID 1 on Unix) are all dead.
pub(crate) fn check_owner_and_tree(
    pid: u32,
    pgid: u32,
    tree_isolated: bool,
    child_pid: u32,
    child_pgid: u32,
) -> OwnerStatus {
    match check_owner(pid) {
        OwnerStatus::Alive => return OwnerStatus::Alive,
        OwnerStatus::Uncertain => return OwnerStatus::Uncertain,
        OwnerStatus::Dead => {}
    }

    if child_pid != 0 {
        match check_owner(child_pid) {
            OwnerStatus::Alive => return OwnerStatus::Alive,
            OwnerStatus::Uncertain => return OwnerStatus::Uncertain,
            OwnerStatus::Dead => {}
        }
    }

    #[cfg(unix)]
    {
        check_unix_tree(pid, pgid, tree_isolated, child_pid, child_pgid)
    }
    #[cfg(not(unix))]
    {
        let _ = (pgid, tree_isolated, child_pgid);
        OwnerStatus::Dead
    }
}

#[cfg(unix)]
const ESRCH: c_int = 3;
#[cfg(unix)]
const EPERM: c_int = 1;

#[cfg(unix)]
unsafe extern "C" {
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn getpgrp() -> c_int;
}

#[cfg(unix)]
fn check_owner_platform(pid: u32) -> OwnerStatus {
    let Ok(raw_pid) = c_int::try_from(pid) else {
        return OwnerStatus::Uncertain;
    };
    if raw_pid <= 1 {
        return OwnerStatus::Uncertain;
    }
    // SAFETY: `kill(pid, 0)` probes process existence without sending a signal,
    // and `raw_pid` has been validated to be strictly greater than 1.
    let rc = unsafe { kill(raw_pid, 0) };
    if rc != 0 {
        return match io::Error::last_os_error().raw_os_error() {
            Some(ESRCH) => OwnerStatus::Dead,
            Some(EPERM) => OwnerStatus::Alive,
            _ => OwnerStatus::Uncertain,
        };
    }
    check_unix_run_state(raw_pid)
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug)]
struct UnixProcEntry {
    pid: u32,
    ppid: u32,
    pgid: u32,
    is_zombie: bool,
}

#[cfg(unix)]
fn probe_pgid_exists(pgid: u32) -> OwnerStatus {
    if pgid <= 1 {
        return OwnerStatus::Dead;
    }
    let Ok(raw_pgid) = c_int::try_from(pgid) else {
        return OwnerStatus::Uncertain;
    };
    // SAFETY: `kill(-pgid, 0)` probes whether any process remains in `pgid`
    // without delivering a signal (`raw_pgid > 1`).
    let rc = unsafe { kill(-raw_pgid, 0) };
    if rc == 0 {
        return OwnerStatus::Alive;
    }
    match io::Error::last_os_error().raw_os_error() {
        Some(ESRCH) => OwnerStatus::Dead,
        Some(EPERM) => OwnerStatus::Alive,
        _ => OwnerStatus::Uncertain,
    }
}

#[cfg(unix)]
fn check_unix_tree(
    pid: u32,
    pgid: u32,
    tree_isolated: bool,
    child_pid: u32,
    child_pgid: u32,
) -> OwnerStatus {
    // Probe both the isolated holder PGID (if any) and the supervised child's
    // distinct PGID (which survives even after the supervisor crashes and the
    // child is reparented to PID 1).
    let holder_pgid_active = if tree_isolated && pgid > 1 {
        match probe_pgid_exists(pgid) {
            OwnerStatus::Uncertain => return OwnerStatus::Uncertain,
            OwnerStatus::Alive => true,
            OwnerStatus::Dead => false,
        }
    } else {
        false
    };

    let child_pgid_active = if child_pgid > 1 {
        match probe_pgid_exists(child_pgid) {
            OwnerStatus::Uncertain => return OwnerStatus::Uncertain,
            OwnerStatus::Alive => true,
            OwnerStatus::Dead => false,
        }
    } else {
        false
    };

    let Some(entries) = list_unix_processes() else {
        return OwnerStatus::Uncertain;
    };

    for entry in &entries {
        if entry.is_zombie {
            continue;
        }
        if entry.ppid == pid {
            return OwnerStatus::Alive;
        }
        if holder_pgid_active && entry.pgid == pgid {
            return OwnerStatus::Alive;
        }
        if child_pid != 0 && (entry.pid == child_pid || entry.ppid == child_pid) {
            return OwnerStatus::Alive;
        }
        if child_pgid_active && entry.pgid == child_pgid {
            return OwnerStatus::Alive;
        }
    }

    OwnerStatus::Dead
}

#[cfg(target_os = "linux")]
fn check_unix_run_state(pid: c_int) -> OwnerStatus {
    match fs::read(format!("/proc/{pid}/stat")) {
        Ok(stat) => match String::from_utf8_lossy(&stat).rsplit_once(") ") {
            Some((_, fields)) if fields.starts_with("Z ") => OwnerStatus::Dead,
            Some((_, fields)) if !fields.trim().is_empty() => OwnerStatus::Alive,
            _ => OwnerStatus::Uncertain,
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => OwnerStatus::Dead,
        Err(error) if error.raw_os_error() == Some(ESRCH) => OwnerStatus::Dead,
        Err(_) => OwnerStatus::Uncertain,
    }
}

#[cfg(target_os = "linux")]
fn list_unix_processes() -> Option<Vec<UnixProcEntry>> {
    let entries = fs::read_dir("/proc").ok()?;
    let mut result = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        let Ok(stat) = fs::read(entry.path().join("stat")) else {
            continue;
        };
        let text = String::from_utf8_lossy(&stat);
        let Some((_, rest)) = text.rsplit_once(") ") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let (Some(state), Some(ppid_s), Some(pgid_s)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let (Ok(ppid), Ok(pgid)) = (ppid_s.parse::<u32>(), pgid_s.parse::<u32>()) else {
            continue;
        };
        result.push(UnixProcEntry {
            pid,
            ppid,
            pgid,
            is_zombie: state == "Z",
        });
    }
    Some(result)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn check_unix_run_state(pid: c_int) -> OwnerStatus {
    let output = Command::new("/bin/ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    match output {
        Ok(out) => {
            let stat = String::from_utf8_lossy(&out.stdout);
            let trimmed = stat.trim();
            if trimmed.is_empty() {
                // SAFETY: `kill(pid, 0)` probes existence without delivering a signal.
                let rc = unsafe { kill(pid, 0) };
                if rc != 0 && io::Error::last_os_error().raw_os_error() == Some(ESRCH) {
                    OwnerStatus::Dead
                } else {
                    OwnerStatus::Uncertain
                }
            } else if trimmed.starts_with('Z') {
                OwnerStatus::Dead
            } else {
                OwnerStatus::Alive
            }
        }
        Err(_) => OwnerStatus::Uncertain,
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn list_unix_processes() -> Option<Vec<UnixProcEntry>> {
    let output = Command::new("/bin/ps")
        .args(["-axo", "pid=,ppid=,pgid=,stat="])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut result = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(pid_s), Some(ppid_s), Some(pgid_s), Some(stat)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let (Ok(pid), Ok(ppid), Ok(pgid)) = (
            pid_s.parse::<u32>(),
            ppid_s.parse::<u32>(),
            pgid_s.parse::<u32>(),
        ) else {
            continue;
        };
        result.push(UnixProcEntry {
            pid,
            ppid,
            pgid,
            is_zombie: stat.starts_with('Z'),
        });
    }
    Some(result)
}

#[cfg(windows)]
mod win {
    use super::OwnerStatus;
    use std::ffi::c_void;

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_INVALID_PARAMETER: u32 = 87;

    unsafe extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
        fn GetExitCodeProcess(process: *mut c_void, exit_code: *mut u32) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn GetLastError() -> u32;
    }

    pub(super) fn check(pid: u32) -> OwnerStatus {
        // SAFETY: `OpenProcess` is called with a read-only query permission and valid PID.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            // SAFETY: `GetLastError` reads the calling thread's last Win32 error code.
            return match unsafe { GetLastError() } {
                ERROR_INVALID_PARAMETER => OwnerStatus::Dead,
                ERROR_ACCESS_DENIED => OwnerStatus::Alive,
                _ => OwnerStatus::Uncertain,
            };
        }
        let mut exit_code: u32 = 0;
        // SAFETY: `handle` is non-null from `OpenProcess` and `exit_code` is a valid out-pointer.
        let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
        // SAFETY: `handle` is owned by this function and closed exactly once.
        let _ = unsafe { CloseHandle(handle) };
        if ok == 0 {
            return OwnerStatus::Uncertain;
        }
        if exit_code == STILL_ACTIVE {
            OwnerStatus::Alive
        } else {
            OwnerStatus::Dead
        }
    }
}

#[cfg(windows)]
fn check_owner_platform(pid: u32) -> OwnerStatus {
    win::check(pid)
}

#[cfg(not(any(unix, windows)))]
fn check_owner_platform(_pid: u32) -> OwnerStatus {
    OwnerStatus::Uncertain
}
