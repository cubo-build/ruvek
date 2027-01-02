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
use descendants::{Descendants, Member, TableError, process_table};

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

pub(super) struct UnixSupervisor {
    child: Child,
    pid: Pid,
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
        Ok(Self {
            child,
            pid,
            containment,
        })
    }

    pub(super) fn child_mut(&mut self) -> &mut Child {
        &mut self.child
    }

    pub(super) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.try_wait()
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
        mut table_fn: F,
    ) -> CleanupReport
    where
        F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
    {
        if self.containment != ContainmentMode::Isolated {
            return CleanupReport {
                status,
                descendants: DescendantState::Unknown,
                proof: TerminationProof::Incomplete {
                    reason: IncompleteReason::UnsupportedContainment,
                },
            };
        }

        let mut inspection_failed = false;
        let mut descendants = match Descendants::capture_with(self.pid, &mut table_fn) {
            Ok(descendants) => descendants,
            Err(TableError) => {
                inspection_failed = true;
                let _ = kill_group(self.pid, Signal::Kill);
                Descendants::default()
            }
        };

        let initial_alive = match descendants.alive_count_with(self.pid, &mut table_fn) {
            Ok(count) => count,
            Err(TableError) => {
                inspection_failed = true;
                let _ = kill_group(self.pid, Signal::Kill);
                0
            }
        };
        let mut escalated = false;
        if initial_alive > 0 || descendants.is_uncertain() {
            // Respect the soft-termination grace window for surviving descendants before
            // escalating to `SIGKILL`, including when cancellation and leader exit coincided.
            let grace_deadline = Deadline::after(grace_period);
            let _ = kill_group(self.pid, Signal::Term);
            if descendants
                .send_with(self.pid, Signal::Term, &mut table_fn)
                .is_err()
            {
                inspection_failed = true;
            }
            let after_grace = wait_for_descendants_until(
                &mut descendants,
                self.pid,
                grace_deadline,
                &mut table_fn,
                &mut inspection_failed,
            );
            if after_grace > 0 || inspection_failed || descendants.is_uncertain() {
                escalated = true;
                let reap_deadline = Deadline::after(reap_grace);
                if descendants.extend_with(self.pid, &mut table_fn).is_err() {
                    inspection_failed = true;
                }
                if descendants
                    .send_with(self.pid, Signal::Kill, &mut table_fn)
                    .is_err()
                {
                    inspection_failed = true;
                }
                let _ = kill_group(self.pid, Signal::Kill);
                let remaining = wait_for_descendants_until(
                    &mut descendants,
                    self.pid,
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

        if descendants.extend_with(self.pid, &mut table_fn).is_err() {
            inspection_failed = true;
        }
        let mut remaining = match descendants.alive_count_with(self.pid, &mut table_fn) {
            Ok(count) => count,
            Err(TableError) => {
                inspection_failed = true;
                0
            }
        };
        if remaining > 0 && !escalated {
            let reap_deadline = Deadline::after(reap_grace);
            if descendants
                .send_with(self.pid, Signal::Kill, &mut table_fn)
                .is_err()
            {
                inspection_failed = true;
            }
            let _ = kill_group(self.pid, Signal::Kill);
            remaining = wait_for_descendants_until(
                &mut descendants,
                self.pid,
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
        mut table_fn: F,
    ) -> CleanupReport
    where
        F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
    {
        if self.containment != ContainmentMode::Isolated {
            let grace_deadline = Deadline::after(grace_period);
            let _ = kill_pid(self.pid, Signal::Term);
            let mut status = wait_child_until_deadline(&mut self.child, grace_deadline);
            if status.is_none() {
                let reap_deadline = Deadline::after(reap_grace);
                let _ = self.child.kill();
                status = wait_child_until_deadline(&mut self.child, reap_deadline);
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
        let mut inspection_failed = false;
        let mut descendants = match Descendants::capture_with(self.pid, &mut table_fn) {
            Ok(descendants) => descendants,
            Err(TableError) => {
                inspection_failed = true;
                Descendants::default()
            }
        };

        let _ = kill_group(self.pid, Signal::Term);
        if descendants
            .send_with(self.pid, Signal::Term, &mut table_fn)
            .is_err()
        {
            inspection_failed = true;
        }

        // Wait within a single monotonic grace deadline across both the leader and
        // any discovered/group descendants so an early leader exit does not cut off
        // the descendants' soft-termination grace window.
        let mut status = wait_child_until_deadline(&mut self.child, grace_deadline);
        if descendants.extend_with(self.pid, &mut table_fn).is_err() {
            inspection_failed = true;
        }
        let _ = kill_group(self.pid, Signal::Term);
        if descendants
            .send_with(self.pid, Signal::Term, &mut table_fn)
            .is_err()
        {
            inspection_failed = true;
        }
        let grace_remaining_descendants = wait_for_descendants_until(
            &mut descendants,
            self.pid,
            grace_deadline,
            &mut table_fn,
            &mut inspection_failed,
        );
        if status.is_none() {
            status = self.child.try_wait().ok().flatten();
        }

        let reap_deadline = Deadline::after(reap_grace);
        let mut remaining = grace_remaining_descendants;
        if status.is_none() || remaining > 0 || inspection_failed || descendants.is_uncertain() {
            if descendants.extend_with(self.pid, &mut table_fn).is_err() {
                inspection_failed = true;
            }
            if descendants
                .send_with(self.pid, Signal::Kill, &mut table_fn)
                .is_err()
            {
                inspection_failed = true;
            }
            let _ = kill_group(self.pid, Signal::Kill);
            let _ = kill_pid(self.pid, Signal::Kill);

            if status.is_none() {
                status = wait_child_until_deadline(&mut self.child, reap_deadline);
            }
            remaining = wait_for_descendants_until(
                &mut descendants,
                self.pid,
                reap_deadline,
                &mut table_fn,
                &mut inspection_failed,
            );
        } else {
            let _ = kill_group(self.pid, Signal::Kill);
            if descendants.extend_with(self.pid, &mut table_fn).is_err() {
                inspection_failed = true;
            }
            remaining = match descendants.alive_count_with(self.pid, &mut table_fn) {
                Ok(count) => count,
                Err(TableError) => {
                    inspection_failed = true;
                    0
                }
            };
            if remaining > 0 {
                if descendants
                    .send_with(self.pid, Signal::Kill, &mut table_fn)
                    .is_err()
                {
                    inspection_failed = true;
                }
                let _ = kill_group(self.pid, Signal::Kill);
                remaining = wait_for_descendants_until(
                    &mut descendants,
                    self.pid,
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
    leader: Pid,
    deadline: Deadline,
    table_fn: &mut F,
    inspection_failed: &mut bool,
) -> usize
where
    F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
{
    loop {
        match descendants.alive_count_with(leader, &mut *table_fn) {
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
    use std::process::Command;
    use std::time::Duration;

    use super::{
        ContainmentMode, DescendantState, IncompleteReason, ProcessPolicy, TableError,
        TerminationProof, UnixSupervisor,
    };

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

    #[test]
    fn group_mutated_orphan_without_pipes_never_reports_complete_and_honors_post_exit_grace() {
        use std::os::unix::process::CommandExt as _;
        use std::process::{Child, Stdio};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Instant;

        use super::descendants::StartTime;
        use super::{Member, Signal, kill_group};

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

        fn sample_started() -> StartTime {
            #[cfg(target_os = "linux")]
            {
                42_000
            }
            #[cfg(not(target_os = "linux"))]
            {
                String::from("Thu Jan 1 12:00:00 2027")
            }
        }

        fn spawn_pipe_free_orphan(script: &str) -> (ChildKillGuard, i32) {
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", script])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0);
            let child = ChildKillGuard(cmd.spawn().unwrap());
            let pid = i32::try_from(child.0.id()).unwrap();
            (child, pid)
        }

        // 1. Leader already exited; observed pipe-free `SIGTERM`-ignoring descendant mutates
        // its group and reparents to `ppid = 1`. `verify_after_exit_with` must honor the full
        // grace window before escalating `SIGKILL` to the updated sub-group.
        {
            let (term_resistant, orphan_pid) =
                spawn_pipe_free_orphan("trap '' TERM; while :; do sleep 1; done");

            let mut leader_cmd = Command::new("/bin/sh");
            leader_cmd.args(["-c", "exit 0"]);
            let mut sup = UnixSupervisor::spawn(leader_cmd, ProcessPolicy::new()).unwrap();
            let leader_pid = sup.pid;
            let status = sup.child_mut().wait().unwrap();

            let step = AtomicUsize::new(0);
            let grace = Duration::from_millis(140);
            let timer = Instant::now();
            let report =
                sup.verify_after_exit_with(Some(status), grace, Duration::from_millis(400), || {
                    if step.fetch_add(1, Ordering::SeqCst) == 0 {
                        Ok(vec![(
                            leader_pid,
                            Member {
                                pid: orphan_pid,
                                group: leader_pid,
                                started: sample_started(),
                            },
                        )])
                    } else {
                        Ok(vec![(
                            1,
                            Member {
                                pid: orphan_pid,
                                group: orphan_pid,
                                started: sample_started(),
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

        // 2. If a group-mutated, orphaned, pipe-free descendant remains alive after kill/reap,
        // `verify_after_exit_with` must report `Surviving` + `Incomplete` (never `Complete`).
        {
            let (surviving, orphan_pid) = spawn_pipe_free_orphan("sleep 10");

            let mut leader_cmd = Command::new("/bin/sh");
            leader_cmd.args(["-c", "exit 0"]);
            let mut sup = UnixSupervisor::spawn(leader_cmd, ProcessPolicy::new()).unwrap();
            let leader_pid = sup.pid;
            let status = sup.child_mut().wait().unwrap();

            let step = AtomicUsize::new(0);
            let report =
                sup.verify_after_exit_with(Some(status), Duration::ZERO, Duration::ZERO, || {
                    match step.fetch_add(1, Ordering::SeqCst) {
                        0 => Ok(vec![(
                            leader_pid,
                            Member {
                                pid: orphan_pid,
                                group: leader_pid,
                                started: sample_started(),
                            },
                        )]),
                        2 | 5 => Ok(Vec::new()),
                        _ => Ok(vec![(
                            1,
                            Member {
                                pid: orphan_pid,
                                group: orphan_pid,
                                started: sample_started(),
                            },
                        )]),
                    }
                });
            assert_eq!(report.descendants, DescendantState::Surviving { count: 1 });
            assert_eq!(
                report.proof,
                TerminationProof::Incomplete {
                    reason: IncompleteReason::DescendantsRemaining,
                }
            );
            drop(surviving);
        }

        // 3. If a group-mutated orphan shares its group with a foreign process, foreign PIDs
        // are protected from `kill_group` while cleanup reports `Unknown` + `Incomplete`.
        {
            let (colliding, orphan_pid) = spawn_pipe_free_orphan("sleep 10");
            let foreign_pid = 999_999;

            let mut leader_cmd = Command::new("/bin/sh");
            leader_cmd.args(["-c", "exit 0"]);
            let mut sup = UnixSupervisor::spawn(leader_cmd, ProcessPolicy::new()).unwrap();
            let leader_pid = sup.pid;
            let status = sup.child_mut().wait().unwrap();

            let step = AtomicUsize::new(0);
            let report = sup.verify_after_exit_with(
                Some(status),
                Duration::from_millis(20),
                Duration::from_millis(300),
                || {
                    if step.fetch_add(1, Ordering::SeqCst) == 0 {
                        Ok(vec![(
                            leader_pid,
                            Member {
                                pid: orphan_pid,
                                group: leader_pid,
                                started: sample_started(),
                            },
                        )])
                    } else {
                        Ok(vec![
                            (
                                1,
                                Member {
                                    pid: orphan_pid,
                                    group: foreign_pid,
                                    started: sample_started(),
                                },
                            ),
                            (
                                1,
                                Member {
                                    pid: foreign_pid,
                                    group: foreign_pid,
                                    started: sample_started(),
                                },
                            ),
                        ])
                    }
                },
            );
            assert_eq!(report.descendants, DescendantState::Unknown);
            assert_eq!(
                report.proof,
                TerminationProof::Incomplete {
                    reason: IncompleteReason::InspectionFailed,
                }
            );
            drop(colliding);
        }

        // 4. Clean control verification passes immediately afterward.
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
    }
}
