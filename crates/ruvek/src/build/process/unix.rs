// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Unix process-group supervision and descendant tree termination.

use std::ffi::c_int;
#[cfg(target_os = "linux")]
use std::fs;
use std::io;
use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, ExitStatus};
use std::thread;
use std::time::{Duration, Instant};

use super::{
    CleanupReport, ContainmentMode, DescendantState, IncompleteReason, ProcessPolicy,
    TerminationProof,
};
use descendants::{
    Descendants, Leader, Member, StartTime, TableError, process_start_time, process_table,
};

mod descendants;

pub(super) type Pid = i32;

const REAP_POLL_INTERVAL: Duration = Duration::from_millis(10);
const ESRCH: c_int = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Signal {
    Term = 15,
    Kill = 9,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Liveness {
    Alive,
    Dead,
    Uncertain,
}

unsafe extern "C" {
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn killpg(pgrp: c_int, sig: c_int) -> c_int;
}

pub(super) fn kill_pid(pid: Pid, signal: Signal) -> io::Result<()> {
    if pid <= 1 {
        return Ok(());
    }
    // SAFETY: `kill` is a standard POSIX syscall taking a validated PID (> 1) and signal number.
    let rc = unsafe { kill(pid, signal as c_int) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(super) fn kill_group(group: Pid, signal: Signal) -> io::Result<()> {
    if group <= 1 {
        return Ok(());
    }
    // SAFETY: `killpg` is a standard POSIX syscall taking a validated PGID (> 1) and signal number.
    let rc = unsafe { killpg(group, signal as c_int) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn probe_pid_exists(pid: Pid) -> bool {
    if pid <= 1 {
        return false;
    }
    // SAFETY: `kill(pid, 0)` probes process existence without delivering a signal.
    let rc = unsafe { kill(pid, 0) };
    !(rc != 0 && io::Error::last_os_error().raw_os_error() == Some(ESRCH))
}

pub(super) fn process_liveness(pid: Pid) -> Liveness {
    if !probe_pid_exists(pid) {
        return Liveness::Dead;
    }
    process_run_state(pid)
}

#[cfg(test)]
pub(super) fn process_alive(pid: Pid) -> bool {
    process_liveness(pid) != Liveness::Dead
}

#[cfg(target_os = "linux")]
fn process_run_state(pid: Pid) -> Liveness {
    match fs::read(format!("/proc/{pid}/stat")) {
        Ok(stat) => match String::from_utf8_lossy(&stat).rsplit_once(") ") {
            Some((_, fields)) if fields.starts_with("Z ") => Liveness::Dead,
            Some((_, fields)) if !fields.trim().is_empty() => Liveness::Alive,
            _ => Liveness::Uncertain,
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => Liveness::Dead,
        Err(error) if error.raw_os_error() == Some(ESRCH) => Liveness::Dead,
        Err(_) => Liveness::Uncertain,
    }
}

#[cfg(not(target_os = "linux"))]
fn process_run_state(pid: Pid) -> Liveness {
    let Ok(output) = Command::new("/bin/ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .env("LC_ALL", "C")
        .process_group(0)
        .output()
    else {
        return if probe_pid_exists(pid) {
            Liveness::Uncertain
        } else {
            Liveness::Dead
        };
    };
    if !output.status.success() {
        return if probe_pid_exists(pid) {
            Liveness::Uncertain
        } else {
            Liveness::Dead
        };
    }
    let stat = String::from_utf8_lossy(&output.stdout);
    let trimmed = stat.trim();
    if trimmed.is_empty() {
        return if probe_pid_exists(pid) {
            Liveness::Uncertain
        } else {
            Liveness::Dead
        };
    }
    if trimmed.starts_with('Z') {
        Liveness::Dead
    } else {
        Liveness::Alive
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
const EINTR: c_int = 4;
#[cfg(any(target_os = "linux", target_os = "macos"))]
const P_PID: std::ffi::c_uint = 1;
#[cfg(any(target_os = "linux", target_os = "macos"))]
const WNOHANG: c_int = 1;
#[cfg(any(target_os = "linux", target_os = "macos"))]
const WEXITED: c_int = 4;
#[cfg(target_os = "linux")]
const WNOWAIT: c_int = 0x0100_0000;
#[cfg(target_os = "macos")]
const WNOWAIT: c_int = 0x0000_0020;

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[repr(C, align(16))]
struct RawSigInfo([u8; 256]);

#[cfg(any(target_os = "linux", target_os = "macos"))]
unsafe extern "C" {
    fn waitid(idtype: std::ffi::c_uint, id: u32, infop: *mut RawSigInfo, options: c_int) -> c_int;
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn peek_child_exited(child_id: u32) -> io::Result<bool> {
    loop {
        let mut info = RawSigInfo([0u8; 256]);
        // SAFETY: `RawSigInfo` is 16-byte aligned and 256 bytes wide (exceeding `siginfo_t`
        // on both Linux and macOS), and `WNOWAIT` inspects zombie state without reaping.
        let rc = unsafe { waitid(P_PID, child_id, &raw mut info, WNOHANG | WEXITED | WNOWAIT) };
        if rc == 0 {
            return Ok(info.0.iter().any(|&byte| byte != 0));
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(err);
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn peek_child_exited(child_id: u32) -> io::Result<bool> {
    let Ok(pid) = i32::try_from(child_id) else {
        return Ok(false);
    };
    Ok(process_liveness(pid) == Liveness::Dead)
}

pub(super) struct UnixSupervisor {
    child: Child,
    pid: Pid,
    leader_started: Option<StartTime>,
    leader_reaped: bool,
    pre_reap_descendants: Option<Descendants>,
    pre_reap_inspection_failed: bool,
    containment: ContainmentMode,
}

impl UnixSupervisor {
    pub(super) fn spawn(mut command: Command, policy: ProcessPolicy) -> io::Result<Self> {
        let containment = policy.containment();
        if containment == ContainmentMode::Isolated {
            command.process_group(0);
        }
        let mut child = command.spawn()?;
        let pid = match i32::try_from(child.id()) {
            Ok(pid) => pid,
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "child pid exceeds i32",
                ));
            }
        };
        let leader_started = if containment == ContainmentMode::Isolated {
            process_start_time(pid)
        } else {
            None
        };
        Ok(Self {
            child,
            pid,
            leader_started,
            leader_reaped: false,
            pre_reap_descendants: None,
            pre_reap_inspection_failed: false,
            containment,
        })
    }

    pub(super) fn child_mut(&mut self) -> &mut Child {
        &mut self.child
    }

    pub(super) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.try_wait_with(process_table)
    }

    fn try_wait_with<F>(&mut self, mut table_fn: F) -> io::Result<Option<ExitStatus>>
    where
        F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
    {
        if !self.leader_reaped && self.containment == ContainmentMode::Isolated {
            match peek_child_exited(self.child.id()) {
                Ok(false) => return Ok(None),
                Ok(true) => {
                    if self.pre_reap_descendants.is_none() && !self.pre_reap_inspection_failed {
                        match Descendants::capture_with(self.leader_info(), &mut table_fn) {
                            Ok(descendants) => {
                                self.pre_reap_descendants = Some(descendants);
                            }
                            Err(TableError) => {
                                self.pre_reap_inspection_failed = true;
                            }
                        }
                    }
                }
                Err(_) => {}
            }
        }
        let polled = self.child.try_wait()?;
        if polled.is_some() {
            self.leader_reaped = true;
            if let Some(descendants) = self.pre_reap_descendants.as_mut() {
                descendants.mark_leader_reaped();
            }
        } else {
            self.pre_reap_descendants = None;
            self.pre_reap_inspection_failed = false;
        }
        Ok(polled)
    }

    fn leader_info(&self) -> Leader {
        #[cfg(target_os = "linux")]
        let started = self.leader_started;
        #[cfg(not(target_os = "linux"))]
        let started = self.leader_started.clone();
        Leader {
            pid: self.pid,
            started,
            reaped: self.leader_reaped,
        }
    }

    pub(super) fn verify_after_exit(
        &mut self,
        status: Option<ExitStatus>,
        grace_period: Duration,
        reap_grace: Duration,
    ) -> CleanupReport {
        self.verify_after_exit_with(status, grace_period, reap_grace, process_table)
    }

    fn verify_after_exit_with<F>(
        &mut self,
        status: Option<ExitStatus>,
        grace_period: Duration,
        reap_grace: Duration,
        table_fn: F,
    ) -> CleanupReport
    where
        F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
    {
        self.verify_after_exit_with_signals(
            status,
            grace_period,
            reap_grace,
            table_fn,
            kill_pid,
            kill_group,
        )
    }

    fn verify_after_exit_with_signals<F, KP, KG>(
        &mut self,
        status: Option<ExitStatus>,
        grace_period: Duration,
        reap_grace: Duration,
        mut table_fn: F,
        mut kill_pid_fn: KP,
        mut kill_group_fn: KG,
    ) -> CleanupReport
    where
        F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
        KP: FnMut(Pid, Signal) -> io::Result<()>,
        KG: FnMut(Pid, Signal) -> io::Result<()>,
    {
        self.leader_reaped = true;

        if self.containment != ContainmentMode::Isolated {
            self.pre_reap_descendants = None;
            self.pre_reap_inspection_failed = false;
            return CleanupReport {
                status,
                descendants: DescendantState::Unknown,
                proof: TerminationProof::Incomplete {
                    reason: IncompleteReason::UnsupportedContainment,
                },
            };
        }

        let mut inspection_failed = std::mem::take(&mut self.pre_reap_inspection_failed);
        let mut descendants = if let Some(mut pre_reap) = self.pre_reap_descendants.take() {
            if pre_reap.extend_with(&mut table_fn).is_err() {
                inspection_failed = true;
            }
            pre_reap
        } else {
            let leader = self.leader_info();
            match Descendants::capture_with(leader.clone(), &mut table_fn) {
                Ok(descendants) => descendants,
                Err(TableError) => {
                    inspection_failed = true;
                    Descendants::new(leader)
                }
            }
        };

        let initial_alive = match descendants.alive_count_with(&mut table_fn) {
            Ok(count) => count,
            Err(TableError) => {
                inspection_failed = true;
                0
            }
        };
        let mut escalated = false;
        if initial_alive > 0 || descendants.is_uncertain() {
            // Respect the soft-termination grace window for surviving descendants before
            // escalating to `SIGKILL`, including when cancellation and leader exit coincided.
            // Never directly signal `self.pid` or `kill_group(self.pid)` without table-verified
            // continuity because the direct leader has already been reaped.
            let grace_deadline = Deadline::after(grace_period);
            if descendants
                .send_from(
                    Signal::Term,
                    &mut table_fn,
                    &mut kill_pid_fn,
                    &mut kill_group_fn,
                )
                .is_err()
            {
                inspection_failed = true;
            }
            let after_grace = wait_for_descendants_until(
                &mut descendants,
                grace_deadline,
                &mut table_fn,
                &mut inspection_failed,
            );
            if after_grace > 0 || inspection_failed || descendants.is_uncertain() {
                escalated = true;
                let reap_deadline = Deadline::after(reap_grace);
                if descendants.extend_with(&mut table_fn).is_err() {
                    inspection_failed = true;
                }
                if descendants
                    .send_from(
                        Signal::Kill,
                        &mut table_fn,
                        &mut kill_pid_fn,
                        &mut kill_group_fn,
                    )
                    .is_err()
                {
                    inspection_failed = true;
                }
                let remaining = wait_for_descendants_until(
                    &mut descendants,
                    reap_deadline,
                    &mut table_fn,
                    &mut inspection_failed,
                );
                if remaining > 0 {
                    return CleanupReport {
                        status,
                        descendants: DescendantState::Surviving { count: remaining },
                        proof: TerminationProof::Incomplete {
                            reason: IncompleteReason::DescendantsRemaining,
                        },
                    };
                }
            }
        }

        if descendants.extend_with(&mut table_fn).is_err() {
            inspection_failed = true;
        }
        let mut remaining = match descendants.alive_count_with(&mut table_fn) {
            Ok(count) => count,
            Err(TableError) => {
                inspection_failed = true;
                0
            }
        };
        if remaining > 0 && !escalated {
            let reap_deadline = Deadline::after(reap_grace);
            if descendants
                .send_from(
                    Signal::Kill,
                    &mut table_fn,
                    &mut kill_pid_fn,
                    &mut kill_group_fn,
                )
                .is_err()
            {
                inspection_failed = true;
            }
            remaining = wait_for_descendants_until(
                &mut descendants,
                reap_deadline,
                &mut table_fn,
                &mut inspection_failed,
            );
        }
        if remaining > 0 {
            CleanupReport {
                status,
                descendants: DescendantState::Surviving { count: remaining },
                proof: TerminationProof::Incomplete {
                    reason: IncompleteReason::DescendantsRemaining,
                },
            }
        } else if inspection_failed || descendants.is_uncertain() {
            CleanupReport {
                status,
                descendants: DescendantState::Unknown,
                proof: TerminationProof::Incomplete {
                    reason: IncompleteReason::InspectionFailed,
                },
            }
        } else {
            CleanupReport {
                status,
                descendants: DescendantState::AccountedFor,
                proof: TerminationProof::Complete,
            }
        }
    }

    pub(super) fn terminate_and_reap(
        &mut self,
        grace_period: Duration,
        reap_grace: Duration,
    ) -> CleanupReport {
        self.terminate_and_reap_with(grace_period, reap_grace, process_table)
    }

    fn terminate_and_reap_with<F>(
        &mut self,
        grace_period: Duration,
        reap_grace: Duration,
        table_fn: F,
    ) -> CleanupReport
    where
        F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
    {
        self.terminate_and_reap_with_signals(
            grace_period,
            reap_grace,
            table_fn,
            kill_pid,
            kill_group,
        )
    }

    fn terminate_and_reap_with_signals<F, KP, KG>(
        &mut self,
        grace_period: Duration,
        reap_grace: Duration,
        mut table_fn: F,
        mut kill_pid_fn: KP,
        mut kill_group_fn: KG,
    ) -> CleanupReport
    where
        F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
        KP: FnMut(Pid, Signal) -> io::Result<()>,
        KG: FnMut(Pid, Signal) -> io::Result<()>,
    {
        if self.containment != ContainmentMode::Isolated {
            let grace_deadline = Deadline::after(grace_period);
            if !self.leader_reaped {
                let _ = kill_pid_fn(self.pid, Signal::Term);
            }
            let mut status = if self.leader_reaped {
                None
            } else {
                wait_child_until_deadline(&mut self.child, grace_deadline)
            };
            if status.is_some() {
                self.leader_reaped = true;
            } else if !self.leader_reaped {
                let reap_deadline = Deadline::after(reap_grace);
                let _ = kill_pid_fn(self.pid, Signal::Kill);
                status = wait_child_until_deadline(&mut self.child, reap_deadline);
                if status.is_some() {
                    self.leader_reaped = true;
                }
            }
            return CleanupReport {
                status,
                descendants: DescendantState::Unknown,
                proof: TerminationProof::Incomplete {
                    reason: IncompleteReason::UnsupportedContainment,
                },
            };
        }

        let grace_deadline = Deadline::after(grace_period);
        let mut inspection_failed = std::mem::take(&mut self.pre_reap_inspection_failed);
        let mut descendants = if let Some(mut pre_reap) = self.pre_reap_descendants.take() {
            if pre_reap.extend_with(&mut table_fn).is_err() {
                inspection_failed = true;
            }
            pre_reap
        } else {
            let leader = self.leader_info();
            match Descendants::capture_with(leader.clone(), &mut table_fn) {
                Ok(descendants) => descendants,
                Err(TableError) => {
                    inspection_failed = true;
                    Descendants::new(leader)
                }
            }
        };

        if !self.leader_reaped {
            let _ = kill_group_fn(self.pid, Signal::Term);
        }
        if descendants
            .send_from(
                Signal::Term,
                &mut table_fn,
                &mut kill_pid_fn,
                &mut kill_group_fn,
            )
            .is_err()
        {
            inspection_failed = true;
        }

        // Wait within a single monotonic grace deadline across both the leader and
        // any discovered/group descendants so an early leader exit does not cut off
        // the descendants' soft-termination grace window. Once the leader has been
        // reaped (`status.is_some()`), never directly signal its numeric PID or
        // unverified group, since the OS may recycle that PID immediately.
        let mut status = if self.leader_reaped {
            None
        } else {
            wait_child_until_deadline(&mut self.child, grace_deadline)
        };
        if status.is_some() {
            self.leader_reaped = true;
            descendants.mark_leader_reaped();
        }
        if descendants.extend_with(&mut table_fn).is_err() {
            inspection_failed = true;
        }
        if !self.leader_reaped {
            let _ = kill_group_fn(self.pid, Signal::Term);
        }
        if descendants
            .send_from(
                Signal::Term,
                &mut table_fn,
                &mut kill_pid_fn,
                &mut kill_group_fn,
            )
            .is_err()
        {
            inspection_failed = true;
        }
        let grace_remaining_descendants = wait_for_descendants_until(
            &mut descendants,
            grace_deadline,
            &mut table_fn,
            &mut inspection_failed,
        );
        if status.is_none() && !self.leader_reaped {
            status = self.child.try_wait().ok().flatten();
            if status.is_some() {
                self.leader_reaped = true;
                descendants.mark_leader_reaped();
            }
        }

        let reap_deadline = Deadline::after(reap_grace);
        let mut remaining = grace_remaining_descendants;
        if status.is_none() || remaining > 0 || inspection_failed || descendants.is_uncertain() {
            if descendants.extend_with(&mut table_fn).is_err() {
                inspection_failed = true;
            }
            if descendants
                .send_from(
                    Signal::Kill,
                    &mut table_fn,
                    &mut kill_pid_fn,
                    &mut kill_group_fn,
                )
                .is_err()
            {
                inspection_failed = true;
            }
            if status.is_none() && !self.leader_reaped {
                let _ = kill_group_fn(self.pid, Signal::Kill);
                let _ = kill_pid_fn(self.pid, Signal::Kill);
                status = wait_child_until_deadline(&mut self.child, reap_deadline);
                if status.is_some() {
                    self.leader_reaped = true;
                    descendants.mark_leader_reaped();
                }
            }
            remaining = wait_for_descendants_until(
                &mut descendants,
                reap_deadline,
                &mut table_fn,
                &mut inspection_failed,
            );
        } else {
            if descendants.extend_with(&mut table_fn).is_err() {
                inspection_failed = true;
            }
            remaining = match descendants.alive_count_with(&mut table_fn) {
                Ok(count) => count,
                Err(TableError) => {
                    inspection_failed = true;
                    0
                }
            };
            if remaining > 0 {
                if descendants
                    .send_from(
                        Signal::Kill,
                        &mut table_fn,
                        &mut kill_pid_fn,
                        &mut kill_group_fn,
                    )
                    .is_err()
                {
                    inspection_failed = true;
                }
                remaining = wait_for_descendants_until(
                    &mut descendants,
                    reap_deadline,
                    &mut table_fn,
                    &mut inspection_failed,
                );
            }
        }

        if status.is_none() {
            return CleanupReport {
                status: None,
                descendants: if remaining > 0 {
                    DescendantState::Surviving { count: remaining }
                } else {
                    DescendantState::Unknown
                },
                proof: TerminationProof::Incomplete {
                    reason: IncompleteReason::ReapFailed,
                },
            };
        }

        if remaining > 0 {
            CleanupReport {
                status,
                descendants: DescendantState::Surviving { count: remaining },
                proof: TerminationProof::Incomplete {
                    reason: IncompleteReason::DescendantsRemaining,
                },
            }
        } else if inspection_failed || descendants.is_uncertain() {
            CleanupReport {
                status,
                descendants: DescendantState::Unknown,
                proof: TerminationProof::Incomplete {
                    reason: IncompleteReason::InspectionFailed,
                },
            }
        } else {
            CleanupReport {
                status,
                descendants: DescendantState::AccountedFor,
                proof: TerminationProof::Complete,
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Deadline {
    started: Instant,
    budget: Duration,
}

impl Deadline {
    fn after(budget: Duration) -> Self {
        Self {
            started: Instant::now(),
            budget,
        }
    }

    fn remaining(self) -> Duration {
        self.budget.saturating_sub(self.started.elapsed())
    }
}

fn wait_child_until_deadline(child: &mut Child, deadline: Deadline) -> Option<ExitStatus> {
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        let remaining = deadline.remaining();
        if remaining.is_zero() {
            return child.try_wait().ok().flatten();
        }
        thread::sleep(REAP_POLL_INTERVAL.min(remaining));
    }
}

fn wait_for_descendants_until<F>(
    descendants: &mut Descendants,
    deadline: Deadline,
    table_fn: &mut F,
    inspection_failed: &mut bool,
) -> usize
where
    F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
{
    loop {
        match descendants.alive_count_with(&mut *table_fn) {
            Ok(0) => return 0,
            Ok(alive) => {
                let remaining = deadline.remaining();
                if remaining.is_zero() {
                    return alive;
                }
                thread::sleep(REAP_POLL_INTERVAL.min(remaining));
            }
            Err(TableError) => {
                *inspection_failed = true;
                return 0;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::os::unix::process::CommandExt as _;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use super::{
        ContainmentMode, DescendantState, IncompleteReason, Member, Pid, ProcessPolicy, Signal,
        StartTime, TableError, TerminationProof, UnixSupervisor, kill_group, kill_pid,
        process_start_time,
    };

    struct ChildKillGuard(Child);

    impl Drop for ChildKillGuard {
        fn drop(&mut self) {
            if let Ok(pid) = i32::try_from(self.0.id()) {
                let _ = kill_group(pid, Signal::Kill);
            }
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn clone_started(started: &StartTime) -> StartTime {
        #[cfg(target_os = "linux")]
        {
            *started
        }
        #[cfg(not(target_os = "linux"))]
        {
            started.clone()
        }
    }

    fn spawn_pipe_free_orphan(script: &str) -> (ChildKillGuard, Pid, StartTime) {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", script])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        let child = ChildKillGuard(cmd.spawn().unwrap());
        let pid = i32::try_from(child.0.id()).unwrap();
        let started = process_start_time(pid).expect("spawned child start time");
        (child, pid, started)
    }

    #[test]
    fn enumeration_failure_propagates_unknown_and_incomplete_after_exit_and_cancel() {
        let mut exited_cmd = Command::new("/bin/sh");
        exited_cmd.args(["-c", "exit 0"]);
        let mut exited_sup = UnixSupervisor::spawn(exited_cmd, ProcessPolicy::new()).unwrap();
        let status = exited_sup.child_mut().wait().unwrap();
        let verify_report = exited_sup.verify_after_exit_with(
            Some(status),
            Duration::from_millis(20),
            Duration::from_millis(50),
            || Err(TableError),
        );
        assert_eq!(verify_report.descendants, DescendantState::Unknown);
        assert_eq!(
            verify_report.proof,
            TerminationProof::Incomplete {
                reason: IncompleteReason::InspectionFailed,
            }
        );

        let mut running_cmd = Command::new("/bin/sh");
        running_cmd.args(["-c", "sleep 5"]);
        let mut running_sup = UnixSupervisor::spawn(running_cmd, ProcessPolicy::new()).unwrap();
        let cancel_report = running_sup.terminate_and_reap_with(
            Duration::from_millis(20),
            Duration::from_millis(200),
            || Err(TableError),
        );
        assert!(cancel_report.status.is_some());
        assert_eq!(cancel_report.descendants, DescendantState::Unknown);
        assert_eq!(
            cancel_report.proof,
            TerminationProof::Incomplete {
                reason: IncompleteReason::InspectionFailed,
            }
        );

        // Repeat clean control verification right after failure to ensure no leaked state.
        let mut control_cmd = Command::new("/bin/sh");
        control_cmd.args(["-c", "exit 0"]);
        let policy = ProcessPolicy::new().with_containment(ContainmentMode::Isolated);
        let mut control_sup = UnixSupervisor::spawn(control_cmd, policy).unwrap();
        let control_status = control_sup.child_mut().wait().unwrap();
        let control_report = control_sup.verify_after_exit(
            Some(control_status),
            Duration::from_millis(20),
            Duration::from_millis(100),
        );
        assert_eq!(control_report.descendants, DescendantState::AccountedFor);
        assert_eq!(control_report.proof, TerminationProof::Complete);
    }

    fn reap_via_try_wait_with<F>(
        sup: &mut UnixSupervisor,
        mut table_fn: F,
    ) -> std::process::ExitStatus
    where
        F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
    {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = sup.try_wait_with(&mut table_fn).unwrap() {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for leader child to exit via try_wait_with"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn group_mutated_orphan_without_pipes_never_reports_complete_and_honors_post_exit_grace() {
        // 1. Leader exits via `try_wait_with` (capturing pre-reap descendant identity before
        // reaping); observed pipe-free `SIGTERM`-ignoring descendant mutates its group and
        // reparents to `ppid = 1`. `verify_after_exit_with` must honor the full grace window
        // before escalating `SIGKILL` to the updated sub-group.
        {
            let mut leader_cmd = Command::new("/bin/sh");
            leader_cmd.args(["-c", "exit 0"]);
            let mut sup = UnixSupervisor::spawn(leader_cmd, ProcessPolicy::new()).unwrap();
            let leader_pid = sup.pid;
            let (term_resistant, orphan_pid, orphan_started) =
                spawn_pipe_free_orphan("trap '' TERM; while :; do sleep 1; done");
            let status = reap_via_try_wait_with(&mut sup, || {
                Ok(vec![(
                    leader_pid,
                    Member {
                        pid: orphan_pid,
                        group: leader_pid,
                        started: clone_started(&orphan_started),
                    },
                )])
            });

            let step = AtomicUsize::new(0);
            let grace = Duration::from_millis(140);
            let timer = Instant::now();
            let report =
                sup.verify_after_exit_with(Some(status), grace, Duration::from_millis(400), || {
                    if step.fetch_add(1, Ordering::SeqCst) == 0 {
                        Ok(vec![(
                            1,
                            Member {
                                pid: orphan_pid,
                                group: leader_pid,
                                started: clone_started(&orphan_started),
                            },
                        )])
                    } else {
                        Ok(vec![(
                            1,
                            Member {
                                pid: orphan_pid,
                                group: orphan_pid,
                                started: clone_started(&orphan_started),
                            },
                        )])
                    }
                });
            assert!(
                timer.elapsed() >= Duration::from_millis(110),
                "post-exit descendant grace window cut short: {:?}",
                timer.elapsed()
            );
            assert_eq!(report.descendants, DescendantState::AccountedFor);
            assert_eq!(report.proof, TerminationProof::Complete);
            drop(term_resistant);
        }

        // 2. If a pre-reap verified, group-mutated, orphaned, pipe-free descendant remains
        // alive after kill/reap, `verify_after_exit_with_signals` must report `Surviving` +
        // `Incomplete` (never `Complete`).
        {
            let mut leader_cmd = Command::new("/bin/sh");
            leader_cmd.args(["-c", "exit 0"]);
            let mut sup = UnixSupervisor::spawn(leader_cmd, ProcessPolicy::new()).unwrap();
            let leader_pid = sup.pid;
            let (surviving, orphan_pid, orphan_started) = spawn_pipe_free_orphan("sleep 10");
            let status = reap_via_try_wait_with(&mut sup, || {
                Ok(vec![(
                    leader_pid,
                    Member {
                        pid: orphan_pid,
                        group: leader_pid,
                        started: clone_started(&orphan_started),
                    },
                )])
            });

            let step = AtomicUsize::new(0);
            let report = sup.verify_after_exit_with_signals(
                Some(status),
                Duration::ZERO,
                Duration::ZERO,
                || {
                    if step.fetch_add(1, Ordering::SeqCst) == 0 {
                        Ok(vec![(
                            1,
                            Member {
                                pid: orphan_pid,
                                group: leader_pid,
                                started: clone_started(&orphan_started),
                            },
                        )])
                    } else {
                        Ok(vec![(
                            1,
                            Member {
                                pid: orphan_pid,
                                group: orphan_pid,
                                started: clone_started(&orphan_started),
                            },
                        )])
                    }
                },
                |_pid, _sig| Ok(()),
                |_group, _sig| Ok(()),
            );
            assert_eq!(report.descendants, DescendantState::Surviving { count: 1 });
            assert_eq!(
                report.proof,
                TerminationProof::Incomplete {
                    reason: IncompleteReason::DescendantsRemaining,
                }
            );
            drop(surviving);
        }

        // 3. If a pre-reap verified, group-mutated orphan shares its group with another
        // non-member process (simulated with our own isolated stand-in child rather than any
        // unowned host PID), that non-member is protected from `kill_group` and survives
        // untouched while cleanup kills the verified orphan by PID and reports `Unknown` +
        // `Incomplete`.
        {
            let mut leader_cmd = Command::new("/bin/sh");
            leader_cmd.args(["-c", "exit 0"]);
            let mut sup = UnixSupervisor::spawn(leader_cmd, ProcessPolicy::new()).unwrap();
            let leader_pid = sup.pid;
            let (colliding, orphan_pid, orphan_started) = spawn_pipe_free_orphan("sleep 10");
            let (mut standin, standin_pid, standin_started) = spawn_pipe_free_orphan("sleep 10");
            let status = reap_via_try_wait_with(&mut sup, || {
                Ok(vec![(
                    leader_pid,
                    Member {
                        pid: orphan_pid,
                        group: leader_pid,
                        started: clone_started(&orphan_started),
                    },
                )])
            });

            let step = AtomicUsize::new(0);
            let group_signals = RefCell::new(Vec::new());
            let report = sup.verify_after_exit_with_signals(
                Some(status),
                Duration::from_millis(20),
                Duration::from_millis(300),
                || {
                    if step.fetch_add(1, Ordering::SeqCst) == 0 {
                        Ok(vec![(
                            1,
                            Member {
                                pid: orphan_pid,
                                group: leader_pid,
                                started: clone_started(&orphan_started),
                            },
                        )])
                    } else {
                        Ok(vec![
                            (
                                1,
                                Member {
                                    pid: orphan_pid,
                                    group: standin_pid,
                                    started: clone_started(&orphan_started),
                                },
                            ),
                            (
                                1,
                                Member {
                                    pid: standin_pid,
                                    group: standin_pid,
                                    started: clone_started(&standin_started),
                                },
                            ),
                        ])
                    }
                },
                kill_pid,
                |group, sig| {
                    group_signals.borrow_mut().push((group, sig));
                    kill_group(group, sig)
                },
            );
            assert!(group_signals.borrow().is_empty());
            assert!(standin.0.try_wait().unwrap().is_none());
            assert_eq!(report.descendants, DescendantState::Unknown);
            assert_eq!(
                report.proof,
                TerminationProof::Incomplete {
                    reason: IncompleteReason::InspectionFailed,
                }
            );
            drop(colliding);
            drop(standin);
        }

        // 4. Without pre-reap proof (`reaped = true` on the very first read), observing only
        // `pid = 801` in `group = leader_pid` across the first two+ post-reap reads never
        // adopts 801, delivers zero signals, and reports `Unknown` + `Incomplete`.
        {
            let mut leader_cmd = Command::new("/bin/sh");
            leader_cmd.args(["-c", "exit 0"]);
            let mut sup = UnixSupervisor::spawn(leader_cmd, ProcessPolicy::new()).unwrap();
            let leader_pid = sup.pid;
            let sample_started =
                clone_started(sup.leader_started.as_ref().expect("leader start time"));
            let status = sup.child_mut().wait().unwrap();

            let reads = Cell::new(0_usize);
            let pid_signals = RefCell::new(Vec::new());
            let group_signals = RefCell::new(Vec::new());
            let report = sup.verify_after_exit_with_signals(
                Some(status),
                Duration::from_millis(20),
                Duration::from_millis(50),
                || {
                    reads.set(reads.get() + 1);
                    Ok(vec![(
                        1,
                        Member {
                            pid: 801,
                            group: leader_pid,
                            started: clone_started(&sample_started),
                        },
                    )])
                },
                |pid, sig| {
                    pid_signals.borrow_mut().push((pid, sig));
                    Ok(())
                },
                |group, sig| {
                    group_signals.borrow_mut().push((group, sig));
                    Ok(())
                },
            );
            assert!(reads.get() >= 2, "expected at least two post-reap reads");
            assert!(pid_signals.borrow().is_empty());
            assert!(group_signals.borrow().is_empty());
            assert_eq!(report.descendants, DescendantState::Unknown);
            assert_eq!(
                report.proof,
                TerminationProof::Incomplete {
                    reason: IncompleteReason::InspectionFailed,
                }
            );
        }

        // 5. Clean control verifications pass both via direct post-reap exit without
        // descendants and via `try_wait` pre-reap capture.
        let mut control_cmd = Command::new("/bin/sh");
        control_cmd.args(["-c", "exit 0"]);
        let mut control_sup = UnixSupervisor::spawn(control_cmd, ProcessPolicy::new()).unwrap();
        let control_status = control_sup.child_mut().wait().unwrap();
        let control_report = control_sup.verify_after_exit(
            Some(control_status),
            Duration::from_millis(20),
            Duration::from_millis(100),
        );
        assert_eq!(control_report.descendants, DescendantState::AccountedFor);
        assert_eq!(control_report.proof, TerminationProof::Complete);

        let mut try_wait_cmd = Command::new("/bin/sh");
        try_wait_cmd.args(["-c", "exit 0"]);
        let mut try_wait_sup = UnixSupervisor::spawn(try_wait_cmd, ProcessPolicy::new()).unwrap();
        let try_wait_status = reap_via_try_wait_with(&mut try_wait_sup, super::process_table);
        let try_wait_report = try_wait_sup.verify_after_exit(
            Some(try_wait_status),
            Duration::from_millis(20),
            Duration::from_millis(100),
        );
        assert_eq!(try_wait_report.descendants, DescendantState::AccountedFor);
        assert_eq!(try_wait_report.proof, TerminationProof::Complete);
    }

    #[test]
    fn terminate_and_reap_never_signals_reaped_leader_pid_or_reused_leader_tree() {
        let mut leader_cmd = Command::new("/bin/sh");
        leader_cmd.args(["-c", "exit 0"]);
        let mut sup = UnixSupervisor::spawn(leader_cmd, ProcessPolicy::new()).unwrap();
        let leader_pid = sup.pid;
        let leader_started = clone_started(sup.leader_started.as_ref().expect("leader start time"));

        // Spawn an owned `SIGTERM`-ignoring descendant and an owned stand-in representing a
        // child of a recycled leader PID so zero unowned host PIDs ever appear in the table.
        let (orphan, orphan_pid, orphan_started) =
            spawn_pipe_free_orphan("trap '' TERM; while :; do sleep 1; done");
        let (mut reused_child, reused_child_pid, reused_child_started) =
            spawn_pipe_free_orphan("sleep 10");

        let step = AtomicUsize::new(0);
        let post_reap = Cell::new(false);
        let pid_signals = RefCell::new(Vec::new());
        let group_signals = RefCell::new(Vec::new());

        let report = sup.terminate_and_reap_with_signals(
            Duration::from_millis(40),
            Duration::from_millis(400),
            || {
                let current = step.fetch_add(1, Ordering::SeqCst);
                if current <= 1 {
                    // Pre-reap snapshots: leader is un-reaped and orphan is in leader's group.
                    Ok(vec![
                        (
                            1,
                            Member {
                                pid: leader_pid,
                                group: leader_pid,
                                started: clone_started(&leader_started),
                            },
                        ),
                        (
                            leader_pid,
                            Member {
                                pid: orphan_pid,
                                group: leader_pid,
                                started: clone_started(&orphan_started),
                            },
                        ),
                    ])
                } else {
                    // Post-reap snapshots (`unix.rs:389-424` after `wait_child_until_deadline`
                    // reaped `leader_pid`): simulate immediate reuse of `leader_pid` (even with
                    // the same timestamp) spawning `reused_child_pid`, while `orphan_pid`
                    // mutated its group to `orphan_pid` and reparented to `ppid = 1`.
                    post_reap.set(true);
                    Ok(vec![
                        (
                            1,
                            Member {
                                pid: leader_pid,
                                group: leader_pid,
                                started: clone_started(&leader_started),
                            },
                        ),
                        (
                            leader_pid,
                            Member {
                                pid: reused_child_pid,
                                group: leader_pid,
                                started: clone_started(&reused_child_started),
                            },
                        ),
                        (
                            1,
                            Member {
                                pid: orphan_pid,
                                group: orphan_pid,
                                started: clone_started(&orphan_started),
                            },
                        ),
                    ])
                }
            },
            |pid, sig| {
                pid_signals.borrow_mut().push((pid, sig, post_reap.get()));
                if pid == orphan_pid {
                    kill_pid(pid, sig)
                } else {
                    Ok(())
                }
            },
            |group, sig| {
                group_signals
                    .borrow_mut()
                    .push((group, sig, post_reap.get()));
                if group == orphan_pid {
                    kill_group(group, sig)
                } else {
                    Ok(())
                }
            },
        );

        assert!(report.status.is_some());
        assert!(post_reap.get());
        // After the leader is reaped (`after_reap == true`), `leader_pid` must never be
        // signaled by PID or group, and `reused_child_pid` must never be signaled at all.
        assert!(
            !pid_signals
                .borrow()
                .iter()
                .any(|(pid, _, after_reap)| (*pid == leader_pid && *after_reap)
                    || *pid == reused_child_pid),
            "unexpected direct PID signals: {:?}",
            pid_signals.borrow()
        );
        assert!(
            !group_signals
                .borrow()
                .iter()
                .any(
                    |(group, _, after_reap)| (*group == leader_pid && *after_reap)
                        || *group == reused_child_pid
                ),
            "unexpected post-reap leader/reused group signals: {:?}",
            group_signals.borrow()
        );
        assert!(
            group_signals
                .borrow()
                .iter()
                .any(|(group, sig, _)| *group == orphan_pid && *sig == Signal::Kill),
            "expected SIGKILL escalation on orphan sub-group: {:?}",
            group_signals.borrow()
        );
        assert!(reused_child.0.try_wait().unwrap().is_none());
        assert_eq!(report.descendants, DescendantState::Unknown);
        assert_eq!(
            report.proof,
            TerminationProof::Incomplete {
                reason: IncompleteReason::InspectionFailed,
            }
        );

        drop(orphan);
        drop(reused_child);

        // Clean control run right after simulated reuse must still report Complete.
        let mut control_cmd = Command::new("/bin/sh");
        control_cmd.args(["-c", "exit 0"]);
        let mut control_sup = UnixSupervisor::spawn(control_cmd, ProcessPolicy::new()).unwrap();
        let control_report =
            control_sup.terminate_and_reap(Duration::from_millis(20), Duration::from_millis(200));
        assert!(control_report.status.is_some());
        assert_eq!(control_report.descendants, DescendantState::AccountedFor);
        assert_eq!(control_report.proof, TerminationProof::Complete);
    }
}
