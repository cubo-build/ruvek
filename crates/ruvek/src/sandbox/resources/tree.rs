// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Cross-platform spawned process-tree identity and OS tree-reap verification.
//!
//! Ensures external-collection recovery only succeeds when a supervised run had
//! verified OS tree containment (isolated process group on Unix, non-breakaway
//! kill-on-close Job Object on Windows) and every member of that tree is dead.

#[cfg(unix)]
use std::collections::HashSet;
#[cfg(unix)]
use std::ffi::c_int;
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(unix)]
use std::io;
#[cfg(all(unix, not(target_os = "linux")))]
use std::process::{Command, Stdio};

use crate::build::process::TrackedTree;

/// Tree identity recorded synchronously from `on_spawn` when a supervised child starts
/// and enriched with any tracked descendant PIDs and subgroup PGIDs observed during cleanup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SpawnedTree {
    pub(crate) child_pid: u32,
    pub(crate) child_pgid: u32,
    pub(crate) tree_contained: bool,
    pub(crate) descendant_pids: Vec<u32>,
    pub(crate) subgroup_pgids: Vec<u32>,
    pub(crate) tree_complete: bool,
}

impl SpawnedTree {
    pub(crate) const fn from_spawn(
        child_pid: u32,
        actually_contained: bool,
        allow_breakaway: bool,
    ) -> Self {
        let tree_contained =
            child_pid != 0 && actually_contained && (!cfg!(windows) || !allow_breakaway);
        let child_pgid = if cfg!(unix) && tree_contained {
            child_pid
        } else {
            0
        };
        Self {
            child_pid,
            child_pgid,
            tree_contained,
            descendant_pids: Vec::new(),
            subgroup_pgids: Vec::new(),
            tree_complete: true,
        }
    }

    pub(crate) fn with_tracked_tree(mut self, tracked: &TrackedTree) -> Self {
        for &pid in &tracked.descendant_pids {
            if pid > 1 && pid != self.child_pid {
                self.descendant_pids.push(pid);
            }
        }
        for &pgid in &tracked.subgroup_pgids {
            if pgid > 1 && pgid != self.child_pgid {
                self.subgroup_pgids.push(pgid);
            }
        }
        self.descendant_pids.sort_unstable();
        self.descendant_pids.dedup();
        self.subgroup_pgids.sort_unstable();
        self.subgroup_pgids.dedup();
        self.tree_complete = self.tree_complete && tracked.complete;
        self
    }

    pub(crate) const fn mark_tree_incomplete(mut self) -> Self {
        self.tree_complete = false;
        self
    }
}

/// Verified OS liveness state of a recorded [`SpawnedTree`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TreeStatus {
    /// Direct child or at least one descendant in the isolated tree is still alive.
    Alive,
    /// Contained child and all members of its isolated tree are confirmed dead.
    Dead,
    /// Tree was uncontained, breakaway-enabled, unlinked, or could not be inspected completely.
    Unprovable,
}

/// Verifies that `tree` had OS-level containment, complete tree tracking, and that
/// `child_pid`, any tracked descendant PIDs, and all isolated process groups
/// (`child_pgid` plus tracked subgroup PGIDs on Unix) are completely dead.
pub(crate) fn verify_spawned_tree_dead(tree: &SpawnedTree) -> TreeStatus {
    if !tree.tree_contained || tree.child_pid == 0 || !tree.tree_complete {
        return TreeStatus::Unprovable;
    }
    match check_pid_status(tree.child_pid) {
        TreeStatus::Alive => return TreeStatus::Alive,
        TreeStatus::Unprovable => return TreeStatus::Unprovable,
        TreeStatus::Dead => {}
    }

    #[cfg(unix)]
    {
        verify_unix_child_tree_dead(tree)
    }
    #[cfg(windows)]
    {
        // `tree.tree_contained` is `true` on Windows only when a non-breakaway Job Object
        // with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` was assigned before resuming the child.
        // Because `TerminalIncomplete` is entered only after `WindowsSupervisor` (and its
        // sole Job Object handle) has been dropped, kernel job-close termination covers all
        // descendants once `check_pid_status(tree.child_pid)` confirms `Dead`.
        TreeStatus::Dead
    }
    #[cfg(not(any(unix, windows)))]
    {
        TreeStatus::Unprovable
    }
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
fn check_pid_status(pid: u32) -> TreeStatus {
    let Ok(raw_pid) = c_int::try_from(pid) else {
        return TreeStatus::Unprovable;
    };
    if raw_pid <= 1 {
        return TreeStatus::Unprovable;
    }
    // SAFETY: `kill(raw_pid, 0)` probes process existence without sending a signal (`raw_pid > 1`).
    let rc = unsafe { kill(raw_pid, 0) };
    if rc != 0 {
        return match io::Error::last_os_error().raw_os_error() {
            Some(ESRCH) => TreeStatus::Dead,
            Some(EPERM) => TreeStatus::Alive,
            _ => TreeStatus::Unprovable,
        };
    }
    check_unix_run_state(raw_pid)
}

#[cfg(unix)]
fn probe_unix_pgid(pgid: u32) -> TreeStatus {
    if pgid <= 1 {
        return TreeStatus::Unprovable;
    }
    let Ok(raw_pgid) = c_int::try_from(pgid) else {
        return TreeStatus::Unprovable;
    };
    // SAFETY: `kill(-raw_pgid, 0)` probes whether any member remains in process group `raw_pgid`.
    let rc = unsafe { kill(-raw_pgid, 0) };
    if rc == 0 {
        return TreeStatus::Alive;
    }
    match io::Error::last_os_error().raw_os_error() {
        Some(ESRCH) => TreeStatus::Dead,
        Some(EPERM) => TreeStatus::Alive,
        _ => TreeStatus::Unprovable,
    }
}

#[cfg(unix)]
struct UnixProcEntry {
    pid: u32,
    ppid: u32,
    pgid: u32,
    is_zombie: bool,
}

#[cfg(unix)]
struct ProcTableSnapshot {
    entries: Vec<UnixProcEntry>,
    complete: bool,
}

#[cfg(unix)]
fn verify_unix_child_tree_dead(tree: &SpawnedTree) -> TreeStatus {
    if tree.child_pgid <= 1 {
        return TreeStatus::Unprovable;
    }

    let mut tracked_pids = HashSet::new();
    tracked_pids.insert(tree.child_pid);
    for &pid in &tree.descendant_pids {
        if pid <= 1 {
            return TreeStatus::Unprovable;
        }
        match check_pid_status(pid) {
            TreeStatus::Alive => return TreeStatus::Alive,
            TreeStatus::Unprovable => return TreeStatus::Unprovable,
            TreeStatus::Dead => {}
        }
        tracked_pids.insert(pid);
    }

    let mut tracked_pgids = HashSet::new();
    tracked_pgids.insert(tree.child_pgid);
    for &pgid in &tree.subgroup_pgids {
        if pgid <= 1 {
            return TreeStatus::Unprovable;
        }
        tracked_pgids.insert(pgid);
    }

    let mut alive_pgids = HashSet::new();
    for &pgid in &tracked_pgids {
        match probe_unix_pgid(pgid) {
            TreeStatus::Alive => {
                alive_pgids.insert(pgid);
            }
            TreeStatus::Dead => {}
            TreeStatus::Unprovable => return TreeStatus::Unprovable,
        }
    }

    let Some(snapshot) = list_unix_processes() else {
        return TreeStatus::Unprovable;
    };

    let mut saw_zombie_pgids = HashSet::new();
    for entry in &snapshot.entries {
        if entry.is_zombie {
            if tracked_pgids.contains(&entry.pgid) {
                saw_zombie_pgids.insert(entry.pgid);
            }
            continue;
        }
        if tracked_pids.contains(&entry.pid)
            || tracked_pids.contains(&entry.ppid)
            || tracked_pgids.contains(&entry.pgid)
        {
            return TreeStatus::Alive;
        }
    }

    if !snapshot.complete {
        return TreeStatus::Unprovable;
    }
    if alive_pgids
        .iter()
        .any(|pgid| !saw_zombie_pgids.contains(pgid))
    {
        return TreeStatus::Alive;
    }
    TreeStatus::Dead
}

#[cfg(target_os = "linux")]
fn check_unix_run_state(pid: c_int) -> TreeStatus {
    match fs::read(format!("/proc/{pid}/stat")) {
        Ok(stat) => match String::from_utf8_lossy(&stat).rsplit_once(") ") {
            Some((_, fields)) if fields.starts_with("Z ") => TreeStatus::Dead,
            Some((_, fields)) if !fields.trim().is_empty() => TreeStatus::Alive,
            _ => TreeStatus::Unprovable,
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => TreeStatus::Dead,
        Err(error) if error.raw_os_error() == Some(ESRCH) => TreeStatus::Dead,
        Err(_) => TreeStatus::Unprovable,
    }
}

#[cfg(target_os = "linux")]
fn list_unix_processes() -> Option<ProcTableSnapshot> {
    let entries = fs::read_dir("/proc").ok()?;
    let mut result = Vec::new();
    let mut complete = true;
    for entry in entries {
        let Ok(entry) = entry else {
            complete = false;
            continue;
        };
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        let stat = match fs::read(entry.path().join("stat")) {
            Ok(stat) => stat,
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    || error.raw_os_error() == Some(ESRCH) =>
            {
                continue;
            }
            Err(_) => {
                complete = false;
                continue;
            }
        };
        let text = String::from_utf8_lossy(&stat);
        let Some((_, rest)) = text.rsplit_once(") ") else {
            complete = false;
            continue;
        };
        let mut parts = rest.split_whitespace();
        let (Some(state), Some(ppid_s), Some(pgid_s)) = (parts.next(), parts.next(), parts.next())
        else {
            complete = false;
            continue;
        };
        let (Ok(ppid), Ok(pgid)) = (ppid_s.parse::<u32>(), pgid_s.parse::<u32>()) else {
            complete = false;
            continue;
        };
        result.push(UnixProcEntry {
            pid,
            ppid,
            pgid,
            is_zombie: state == "Z",
        });
    }
    Some(ProcTableSnapshot {
        entries: result,
        complete,
    })
}

#[cfg(all(unix, not(target_os = "linux")))]
fn check_unix_run_state(pid: c_int) -> TreeStatus {
    let output = Command::new("/bin/ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .env("LC_ALL", "C")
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
                    TreeStatus::Dead
                } else {
                    TreeStatus::Unprovable
                }
            } else if trimmed.starts_with('Z') {
                TreeStatus::Dead
            } else {
                TreeStatus::Alive
            }
        }
        Err(_) => TreeStatus::Unprovable,
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn list_unix_processes() -> Option<ProcTableSnapshot> {
    let output = Command::new("/bin/ps")
        .args(["-axo", "pid=,ppid=,pgid=,stat="])
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut result = Vec::new();
    let mut complete = true;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(pid_s), Some(ppid_s), Some(pgid_s), Some(stat)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            complete = false;
            continue;
        };
        let (Ok(pid), Ok(ppid), Ok(pgid)) = (
            pid_s.parse::<u32>(),
            ppid_s.parse::<u32>(),
            pgid_s.parse::<u32>(),
        ) else {
            complete = false;
            continue;
        };
        result.push(UnixProcEntry {
            pid,
            ppid,
            pgid,
            is_zombie: stat.starts_with('Z'),
        });
    }
    Some(ProcTableSnapshot {
        entries: result,
        complete,
    })
}

#[cfg(windows)]
fn check_pid_status(pid: u32) -> TreeStatus {
    use std::ffi::c_void;

    type Handle = *mut c_void;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const WAIT_TIMEOUT: u32 = 0x0000_0102;
    const STILL_ACTIVE: u32 = 259;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_INVALID_PARAMETER: u32 = 87;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> Handle;
        fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
        fn GetExitCodeProcess(handle: Handle, exit_code: *mut u32) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
        fn GetLastError() -> u32;
    }

    if pid == 0 {
        return TreeStatus::Unprovable;
    }
    // SAFETY: Opening a Win32 process handle with query and synchronize access.
    let handle = unsafe { OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if !handle.is_null() {
        // SAFETY: `handle` is valid; zero timeout polls process completion non-blockingly.
        let wait_rc = unsafe { WaitForSingleObject(handle, 0) };
        // SAFETY: Closing the owned handle once.
        unsafe {
            let _ = CloseHandle(handle);
        }
        return match wait_rc {
            WAIT_OBJECT_0 => TreeStatus::Dead,
            WAIT_TIMEOUT => TreeStatus::Alive,
            _ => TreeStatus::Unprovable,
        };
    }

    // SAFETY: Reading the thread-local Win32 error immediately after `OpenProcess` failed.
    match unsafe { GetLastError() } {
        ERROR_INVALID_PARAMETER => TreeStatus::Dead,
        ERROR_ACCESS_DENIED => {
            // SAFETY: Fallback when `SYNCHRONIZE` is denied on a live privileged process.
            let query_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if query_handle.is_null() {
                return TreeStatus::Alive;
            }
            let mut code: u32 = 0;
            // SAFETY: `query_handle` is valid and `code` is an initialized stack variable.
            let ok = unsafe { GetExitCodeProcess(query_handle, &raw mut code) };
            // SAFETY: Closing the owned handle once.
            unsafe {
                let _ = CloseHandle(query_handle);
            }
            if ok == 0 {
                TreeStatus::Unprovable
            } else if code == STILL_ACTIVE {
                TreeStatus::Alive
            } else {
                TreeStatus::Dead
            }
        }
        _ => TreeStatus::Unprovable,
    }
}

#[cfg(not(any(unix, windows)))]
fn check_pid_status(_pid: u32) -> TreeStatus {
    TreeStatus::Unprovable
}
