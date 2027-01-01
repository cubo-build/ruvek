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
use descendants::Descendants;

mod descendants;

pub(super) type Pid = i32;

const REAP_POLL_INTERVAL: Duration = Duration::from_millis(10);
const ESRCH: c_int = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Signal {
    Term = 15,
    Kill = 9,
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

pub(super) fn process_alive(pid: Pid) -> bool {
    if pid <= 1 {
        return false;
    }
    // SAFETY: `kill(pid, 0)` probes process existence without delivering a signal.
    let rc = unsafe { kill(pid, 0) };
    if rc != 0 && io::Error::last_os_error().raw_os_error() == Some(ESRCH) {
        return false;
    }
    process_is_running(pid)
}

#[cfg(target_os = "linux")]
fn process_is_running(pid: Pid) -> bool {
    match fs::read(format!("/proc/{pid}/stat")) {
        Ok(stat) => String::from_utf8_lossy(&stat)
            .rsplit_once(") ")
            .is_some_and(|(_, fields)| !fields.starts_with("Z ")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

#[cfg(not(target_os = "linux"))]
fn process_is_running(pid: Pid) -> bool {
    let Ok(output) = Command::new("/bin/ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .env("LC_ALL", "C")
        .process_group(0)
        .output()
    else {
        return true;
    };
    output.status.success()
        && !String::from_utf8_lossy(&output.stdout)
            .trim()
            .starts_with('Z')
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
        let child = command.spawn()?;
        let pid = i32::try_from(child.id())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "child pid exceeds i32"))?;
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
        reap_grace: Duration,
    ) -> CleanupReport {
        if self.containment != ContainmentMode::Isolated {
            return CleanupReport {
                status,
                descendants: DescendantState::Unknown,
                proof: TerminationProof::Incomplete {
                    reason: IncompleteReason::UnsupportedContainment,
                },
            };
        }

        let mut descendants = Descendants::capture(self.pid);
        if descendants.alive_count(self.pid) > 0 {
            descendants.send(Signal::Kill);
            let _ = kill_group(self.pid, Signal::Kill);
            let remaining = wait_for_descendants_exit(&descendants, self.pid, reap_grace);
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
        descendants.extend(self.pid);
        let remaining = descendants.alive_count(self.pid);
        if remaining > 0 {
            CleanupReport {
                status,
                descendants: DescendantState::Surviving { count: remaining },
                proof: TerminationProof::Incomplete {
                    reason: IncompleteReason::DescendantsRemaining,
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
        if self.containment != ContainmentMode::Isolated {
            let _ = self.child.kill();
            let status = wait_child_until(&mut self.child, reap_grace);
            return CleanupReport {
                status,
                descendants: DescendantState::Unknown,
                proof: TerminationProof::Incomplete {
                    reason: IncompleteReason::UnsupportedContainment,
                },
            };
        }

        let mut descendants = Descendants::capture(self.pid);
        let _ = kill_group(self.pid, Signal::Term);
        descendants.send(Signal::Term);

        let mut status = wait_child_until(&mut self.child, grace_period);

        descendants.extend(self.pid);
        descendants.send(Signal::Kill);
        let _ = kill_group(self.pid, Signal::Kill);
        let _ = kill_pid(self.pid, Signal::Kill);

        if status.is_none() {
            status = wait_child_until(&mut self.child, reap_grace);
        }

        let remaining = wait_for_descendants_exit(&descendants, self.pid, reap_grace);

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
        } else {
            CleanupReport {
                status,
                descendants: DescendantState::AccountedFor,
                proof: TerminationProof::Complete,
            }
        }
    }
}

fn wait_child_until(child: &mut Child, budget: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + budget;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return child.try_wait().ok().flatten();
        }
        thread::sleep(REAP_POLL_INTERVAL.min(remaining));
    }
}

fn wait_for_descendants_exit(descendants: &Descendants, leader: Pid, budget: Duration) -> usize {
    let deadline = Instant::now() + budget;
    loop {
        let alive = descendants.alive_count(leader);
        if alive == 0 {
            return 0;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return alive;
        }
        thread::sleep(REAP_POLL_INTERVAL.min(remaining));
    }
}
