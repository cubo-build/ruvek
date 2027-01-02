// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Cross-platform process ownership verification before reclaiming stale locks.

#[cfg(unix)]
use std::ffi::c_int;
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(unix)]
use std::io;
#[cfg(all(unix, not(target_os = "linux")))]
use std::process::{Command, Stdio};

/// Verified liveness state of a reservation's recorded owner process.
///
/// Reclamation is permitted only for [`OwnerStatus::Dead`]. Both
/// [`OwnerStatus::Alive`] and [`OwnerStatus::Uncertain`] fail closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OwnerStatus {
    /// Owner process is still alive.
    Alive,
    /// Owner process is confirmed dead (or zombie awaiting parent reap).
    Dead,
    /// Ownership liveness could not be established safely.
    Uncertain,
}

/// Verify whether `pid` is still alive before reclaiming an unlocked state entry.
pub(crate) fn check_owner(pid: u32) -> OwnerStatus {
    if pid == 0 {
        return OwnerStatus::Dead;
    }
    check_owner_platform(pid)
}

#[cfg(unix)]
const ESRCH: c_int = 3;
#[cfg(unix)]
const EPERM: c_int = 1;

#[cfg(unix)]
unsafe extern "C" {
    fn kill(pid: c_int, sig: c_int) -> c_int;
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
                // Process may have exited between `kill(pid, 0)` and `ps`.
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
