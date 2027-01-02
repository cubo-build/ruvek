// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Crate-internal handle for supervising a running child across external waits.

use std::io;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use super::stream::{StreamDrainer, StreamMonitor};
use super::{
    ArmedSupervisor, DescendantState, PlatformSupervisor, ProcessEvent, ProcessOutcome,
    ProcessPolicy, ProcessStateMachine, StreamCapture, TerminationProof, TerminationReason,
    breakaway_excuses_undrained_streams, finalize_proof,
};

pub(crate) struct SupervisedHandle {
    pid: Option<u32>,
    policy: ProcessPolicy,
    started_at: SystemTime,
    started: Instant,
    state: ProcessStateMachine,
    guard: Option<ArmedSupervisor>,
    monitor: Arc<StreamMonitor>,
    stdout_drainer: Option<StreamDrainer>,
    stderr_drainer: Option<StreamDrainer>,
}

impl SupervisedHandle {
    pub(crate) fn spawn(mut command: Command, policy: ProcessPolicy) -> io::Result<Self> {
        let mut state = ProcessStateMachine::new();
        let started_at = SystemTime::now();

        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut guard = ArmedSupervisor::new(
            PlatformSupervisor::spawn(command, policy)?,
            policy.reap_grace(),
        );
        let pid = Some(guard.supervisor_mut().child_mut().id());
        let _ = state.apply(ProcessEvent::Start);

        let started = Instant::now();
        let monitor = Arc::new(StreamMonitor::new(started));
        let stdout_drainer = match guard
            .supervisor_mut()
            .child_mut()
            .stdout
            .take()
            .map(|pipe| StreamDrainer::spawn(pipe, policy.max_stdout_bytes(), Arc::clone(&monitor)))
            .transpose()
        {
            Ok(drainer) => drainer,
            Err(error) => {
                guard.abort_and_reap(policy.grace_period(), policy.reap_grace());
                return Err(error);
            }
        };
        let stderr_drainer = match guard
            .supervisor_mut()
            .child_mut()
            .stderr
            .take()
            .map(|pipe| StreamDrainer::spawn(pipe, policy.max_stderr_bytes(), Arc::clone(&monitor)))
            .transpose()
        {
            Ok(drainer) => drainer,
            Err(error) => {
                guard.abort_and_reap(policy.grace_period(), policy.reap_grace());
                let _ = StreamDrainer::finish_pair(stdout_drainer, None, policy.reap_grace());
                return Err(error);
            }
        };

        Ok(Self {
            pid,
            policy,
            started_at,
            started,
            state,
            guard: Some(guard),
            monitor,
            stdout_drainer,
            stderr_drainer,
        })
    }

    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        let Some(guard) = self.guard.as_mut() else {
            return Ok(None);
        };
        guard.supervisor_mut().try_wait()
    }

    pub(crate) fn limit_exceeded(&self) -> bool {
        self.monitor.limit_exceeded()
    }

    pub(crate) fn policy_violation(&self, now: Instant) -> Option<TerminationReason> {
        if self.monitor.limit_exceeded() {
            return Some(TerminationReason::OutputLimitExceeded);
        }
        if let Some(limit) = self.policy.total_deadline()
            && self
                .started
                .checked_add(limit)
                .is_none_or(|deadline| now >= deadline)
        {
            return Some(TerminationReason::TotalDeadline);
        }
        if let Some(idle_limit) = self.policy.idle_deadline()
            && now.saturating_duration_since(self.monitor.last_activity()) >= idle_limit
        {
            return Some(TerminationReason::IdleDeadline);
        }
        None
    }

    pub(crate) fn next_deadline(&self, now: Instant) -> Option<Duration> {
        let mut remaining: Option<Duration> = None;
        if let Some(limit) = self.policy.total_deadline() {
            let rem = self
                .started
                .checked_add(limit)
                .map_or(Duration::ZERO, |deadline| {
                    deadline.saturating_duration_since(now)
                });
            remaining = Some(remaining.map_or(rem, |cur| cur.min(rem)));
        }
        if let Some(idle_limit) = self.policy.idle_deadline() {
            let rem = self
                .monitor
                .last_activity()
                .checked_add(idle_limit)
                .map_or(Duration::ZERO, |idle_at| {
                    idle_at.saturating_duration_since(now)
                });
            remaining = Some(remaining.map_or(rem, |cur| cur.min(rem)));
        }
        remaining
    }

    pub(crate) fn finish(
        mut self,
        reason: TerminationReason,
        mut exit_status: Option<ExitStatus>,
    ) -> ProcessOutcome {
        let Some(mut guard) = self.guard.take() else {
            return Self::cancelled_outcome();
        };
        let stdout_drainer = self.stdout_drainer.take();
        let stderr_drainer = self.stderr_drainer.take();

        if reason != TerminationReason::Exited {
            let _ = self.state.apply(ProcessEvent::Cancel);
        }
        if let Some(status) = exit_status {
            let _ = self.state.apply(ProcessEvent::Exit {
                code: status.code(),
            });
        }

        let supervisor = guard.disarm();
        let cleanup = if exit_status.is_some() {
            supervisor.verify_after_exit(
                exit_status,
                self.policy.grace_period(),
                self.policy.reap_grace(),
            )
        } else {
            supervisor.terminate_and_reap(self.policy.grace_period(), self.policy.reap_grace())
        };

        if exit_status.is_none()
            && let Some(status) = cleanup.status
        {
            exit_status = Some(status);
            let _ = self.state.apply(ProcessEvent::Exit {
                code: status.code(),
            });
        }

        let (stdout, stderr) =
            StreamDrainer::finish_pair(stdout_drainer, stderr_drainer, self.policy.reap_grace());
        let streams_drained = stdout.eof_reached() && stderr.eof_reached();
        let streams_healthy = !stdout.read_failed()
            && !stderr.read_failed()
            && stdout.reader_joined()
            && stderr.reader_joined();
        let breakaway_excused =
            breakaway_excuses_undrained_streams(&self.policy, &cleanup, &stdout, &stderr);

        let (final_reason, final_proof) = finalize_proof(
            reason,
            exit_status,
            &stdout,
            &stderr,
            &cleanup,
            streams_drained,
            breakaway_excused,
        );
        let final_descendants = if (!streams_healthy || (!streams_drained && !breakaway_excused))
            && cleanup.descendants == DescendantState::AccountedFor
        {
            DescendantState::Unknown
        } else {
            cleanup.descendants
        };
        let contained = final_proof == TerminationProof::Complete;
        let _ = self.state.apply(ProcessEvent::Reap {
            descendants: final_descendants,
            contained,
        });

        ProcessOutcome {
            pid: self.pid,
            started_at: self.started_at,
            finished_at: SystemTime::now(),
            reason: final_reason,
            exit_status,
            exit_code: exit_status.and_then(|status| status.code()),
            stdout,
            stderr,
            descendant_state: final_descendants,
            proof: final_proof,
            transitions: self.state.transitions().to_vec(),
        }
    }

    pub(crate) fn cancelled_outcome() -> ProcessOutcome {
        let mut state = ProcessStateMachine::new();
        let now = SystemTime::now();
        let _ = state.apply(ProcessEvent::Cancel);
        ProcessOutcome {
            pid: None,
            started_at: now,
            finished_at: now,
            reason: TerminationReason::Cancelled,
            exit_status: None,
            exit_code: None,
            stdout: StreamCapture::empty(),
            stderr: StreamCapture::empty(),
            descendant_state: DescendantState::AccountedFor,
            proof: TerminationProof::Complete,
            transitions: state.transitions().to_vec(),
        }
    }
}

impl Drop for SupervisedHandle {
    fn drop(&mut self) {
        if let Some(mut guard) = self.guard.take() {
            guard.abort_and_reap(Duration::ZERO, self.policy.reap_grace());
        }
        let stdout_drainer = self.stdout_drainer.take();
        let stderr_drainer = self.stderr_drainer.take();
        if stdout_drainer.is_some() || stderr_drainer.is_some() {
            let _ = StreamDrainer::finish_pair(
                stdout_drainer,
                stderr_drainer,
                self.policy.reap_grace(),
            );
        }
    }
}
