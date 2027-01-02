// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Bounded, generation-tagged readiness waits for supervised integration fixtures.
//!
//! Races a consumer-declared [`ReadinessEvent`] bound to a [`ProcessGeneration`] against
//! an explicit deadline, supervised child exit, and [`CancellationToken`] cancellation.
//! Failed waits and fixture teardown reap the child and its owned descendants via
//! [`crate::build::process`].

use std::io;
use std::process::Command;
use std::time::{Duration, Instant};

use crate::build::process::handle::SupervisedHandle;
use crate::build::process::{CancellationToken, ProcessOutcome, ProcessPolicy, TerminationReason};

mod channel;
#[cfg(test)]
mod tests;

pub use channel::{ProcessGeneration, PublishStatus, ReadinessChannel, ReadinessEvent};

use channel::PollEvent;

const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(5);
const MIN_POLL_INTERVAL: Duration = Duration::from_millis(1);
const MAX_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Explicit deadline and supervision settings for a readiness wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadinessPolicy {
    deadline: Duration,
    poll_interval: Duration,
    process_policy: ProcessPolicy,
}

impl ReadinessPolicy {
    /// Create a readiness policy with a required bounded `deadline`.
    pub fn new(deadline: Duration) -> Self {
        Self {
            deadline,
            poll_interval: DEFAULT_POLL_INTERVAL,
            process_policy: ProcessPolicy::new(),
        }
    }

    /// Override the internal child/cancellation poll slice (clamped between 1ms and 50ms).
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval.clamp(MIN_POLL_INTERVAL, MAX_POLL_INTERVAL);
        self
    }

    /// Configure the underlying [`ProcessPolicy`] used to supervise and reap the child tree.
    pub fn with_process_policy(mut self, policy: ProcessPolicy) -> Self {
        self.process_policy = policy;
        self
    }

    /// Explicit readiness deadline.
    pub fn deadline(&self) -> Duration {
        self.deadline
    }

    /// Internal poll slice used when racing readiness events against child exit and cancellation.
    pub fn poll_interval(&self) -> Duration {
        self.poll_interval
    }

    /// Underlying process supervision policy.
    pub fn process_policy(&self) -> &ProcessPolicy {
        &self.process_policy
    }
}

/// Terminal reason a readiness wait completed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReadinessReason {
    /// A matching-generation readiness event arrived within budget while the child remained alive.
    Ready,
    /// The supervised child exited before readiness was declared.
    ChildExited { exit_code: Option<i32> },
    /// The explicit readiness deadline expired without a matching-generation event.
    DeadlineExceeded,
    /// Cancellation was requested via [`CancellationToken`].
    Cancelled,
    /// The [`ReadinessChannel`] closed before a matching-generation event arrived.
    ChannelClosed,
}

/// Recorded result of waiting for fixture readiness, including elapsed duration and terminal reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadinessOutcome {
    generation: ProcessGeneration,
    elapsed: Duration,
    reason: ReadinessReason,
    event: Option<ReadinessEvent>,
    stale_events_ignored: usize,
    cleanup: Option<ProcessOutcome>,
}

impl ReadinessOutcome {
    /// Process generation this wait targeted.
    pub fn generation(&self) -> ProcessGeneration {
        self.generation
    }

    /// Elapsed monotonic duration spent waiting (excluding post-failure teardown).
    pub fn elapsed(&self) -> Duration {
        self.elapsed
    }

    /// Terminal reason the wait concluded.
    pub fn reason(&self) -> ReadinessReason {
        self.reason
    }

    /// Returns `true` only when [`Self::reason`] is [`ReadinessReason::Ready`].
    pub fn is_ready(&self) -> bool {
        self.reason == ReadinessReason::Ready
    }

    /// Winning readiness event when [`Self::is_ready`] is `true`.
    pub fn event(&self) -> Option<&ReadinessEvent> {
        self.event.as_ref()
    }

    /// Number of events with a non-matching generation ignored during the wait.
    pub fn stale_events_ignored(&self) -> usize {
        self.stale_events_ignored
    }

    /// Cleanup outcome recorded automatically when readiness failed and the child tree was reaped.
    pub fn cleanup(&self) -> Option<&ProcessOutcome> {
        self.cleanup.as_ref()
    }
}

/// Supervised integration fixture process bound to a unique [`ProcessGeneration`].
///
/// Dropping a live `SupervisedFixture` terminates and reaps the child and its owned
/// descendants automatically.
pub struct SupervisedFixture {
    generation: ProcessGeneration,
    policy: ReadinessPolicy,
    cancel: CancellationToken,
    handle: Option<SupervisedHandle>,
    cleanup: Option<ProcessOutcome>,
}

impl SupervisedFixture {
    /// Spawn `command` under process-tree supervision and assign it a fresh [`ProcessGeneration`].
    ///
    /// If `cancel` is already cancelled, no child process is spawned and [`Self::wait_ready`]
    /// immediately reports [`ReadinessReason::Cancelled`].
    ///
    /// # Errors
    /// Returns an [`io::Error`] if spawning the supervised process or its stream drainers fails.
    pub fn spawn(
        command: Command,
        policy: ReadinessPolicy,
        cancel: CancellationToken,
    ) -> io::Result<Self> {
        let generation = ProcessGeneration::allocate();
        if cancel.is_cancelled() {
            return Ok(Self {
                generation,
                policy,
                cancel,
                handle: None,
                cleanup: Some(SupervisedHandle::cancelled_outcome()),
            });
        }
        let handle = SupervisedHandle::spawn(command, *policy.process_policy())?;
        Ok(Self {
            generation,
            policy,
            cancel,
            handle: Some(handle),
            cleanup: None,
        })
    }

    /// Unique generation assigned to this supervised fixture process.
    pub fn generation(&self) -> ProcessGeneration {
        self.generation
    }

    /// Wait for a matching-generation [`ReadinessEvent`] on `channel`, racing against
    /// the configured deadline, child exit, and cancellation.
    ///
    /// Any non-ready outcome terminates and reaps the supervised child and its descendants
    /// before returning so no owned process or waiter survives failure.
    ///
    /// # Errors
    /// Returns an [`io::Error`] if polling the supervised child status fails; the child tree
    /// is still reaped before returning the error.
    pub fn wait_ready(&mut self, channel: &ReadinessChannel) -> io::Result<ReadinessOutcome> {
        let _waiter = channel.enter_wait();
        let started = Instant::now();
        let deadline_at = started.checked_add(self.policy.deadline());
        let mut cursor = 0_u64;
        let mut stale_events_ignored = 0_usize;

        if self.handle.is_none() {
            let _ = channel.poll_now(self.generation, &mut cursor, &mut stale_events_ignored);
            let cleanup = self
                .cleanup
                .clone()
                .unwrap_or_else(SupervisedHandle::cancelled_outcome);
            let reason = match cleanup.reason() {
                TerminationReason::Exited => ReadinessReason::ChildExited {
                    exit_code: cleanup.exit_code(),
                },
                TerminationReason::TotalDeadline | TerminationReason::IdleDeadline => {
                    ReadinessReason::DeadlineExceeded
                }
                _ => ReadinessReason::Cancelled,
            };
            return Ok(ReadinessOutcome {
                generation: self.generation,
                elapsed: started.elapsed(),
                reason,
                event: None,
                stale_events_ignored,
                cleanup: Some(cleanup),
            });
        }

        loop {
            if self.cancel.is_cancelled() {
                let _ = channel.poll_now(self.generation, &mut cursor, &mut stale_events_ignored);
                let elapsed = started.elapsed();
                let cleanup = self.reap_with(TerminationReason::Cancelled, None);
                return Ok(ReadinessOutcome {
                    generation: self.generation,
                    elapsed,
                    reason: ReadinessReason::Cancelled,
                    event: None,
                    stale_events_ignored,
                    cleanup: Some(cleanup),
                });
            }

            if let Some(status) = self.poll_child_exit()? {
                let _ = channel.poll_now(self.generation, &mut cursor, &mut stale_events_ignored);
                let elapsed = started.elapsed();
                if self.cancel.is_cancelled() {
                    let cleanup = self.reap_with(TerminationReason::Cancelled, Some(status));
                    return Ok(ReadinessOutcome {
                        generation: self.generation,
                        elapsed,
                        reason: ReadinessReason::Cancelled,
                        event: None,
                        stale_events_ignored,
                        cleanup: Some(cleanup),
                    });
                }
                let cleanup = self.reap_with(TerminationReason::Exited, Some(status));
                return Ok(ReadinessOutcome {
                    generation: self.generation,
                    elapsed,
                    reason: ReadinessReason::ChildExited {
                        exit_code: status.code(),
                    },
                    event: None,
                    stale_events_ignored,
                    cleanup: Some(cleanup),
                });
            }

            match channel.poll_now(self.generation, &mut cursor, &mut stale_events_ignored) {
                PollEvent::Ready(event) => {
                    return self.finalize_ready(started, event, stale_events_ignored);
                }
                PollEvent::Closed => {
                    let elapsed = started.elapsed();
                    let cleanup = self.reap_with(TerminationReason::Cancelled, None);
                    return Ok(ReadinessOutcome {
                        generation: self.generation,
                        elapsed,
                        reason: ReadinessReason::ChannelClosed,
                        event: None,
                        stale_events_ignored,
                        cleanup: Some(cleanup),
                    });
                }
                PollEvent::Pending => {}
            }

            let now = Instant::now();
            if let Some(deadline) = deadline_at
                && now >= deadline
            {
                let elapsed = now.saturating_duration_since(started);
                let cleanup = self.reap_with(TerminationReason::TotalDeadline, None);
                return Ok(ReadinessOutcome {
                    generation: self.generation,
                    elapsed,
                    reason: ReadinessReason::DeadlineExceeded,
                    event: None,
                    stale_events_ignored,
                    cleanup: Some(cleanup),
                });
            }

            let remaining = deadline_at.map_or(self.policy.poll_interval(), |deadline| {
                deadline.saturating_duration_since(now)
            });
            let wait_slice = self.policy.poll_interval().min(remaining);

            match channel.wait_for_update(
                self.generation,
                &mut cursor,
                &mut stale_events_ignored,
                wait_slice,
            ) {
                PollEvent::Ready(event) => {
                    return self.finalize_ready(started, event, stale_events_ignored);
                }
                PollEvent::Closed => {
                    let elapsed = started.elapsed();
                    let cleanup = self.reap_with(TerminationReason::Cancelled, None);
                    return Ok(ReadinessOutcome {
                        generation: self.generation,
                        elapsed,
                        reason: ReadinessReason::ChannelClosed,
                        event: None,
                        stale_events_ignored,
                        cleanup: Some(cleanup),
                    });
                }
                PollEvent::Pending => {}
            }
        }
    }

    /// Terminate and reap the supervised child and all owned descendants, returning the
    /// [`ProcessOutcome`] proof.
    pub fn shutdown(mut self) -> ProcessOutcome {
        if let Some(mut handle) = self.handle.take() {
            let exited = handle.try_wait().ok().flatten();
            let reason = if exited.is_some() && !self.cancel.is_cancelled() {
                TerminationReason::Exited
            } else {
                TerminationReason::Cancelled
            };
            handle.finish(reason, exited)
        } else {
            self.cleanup
                .take()
                .unwrap_or_else(SupervisedHandle::cancelled_outcome)
        }
    }

    fn finalize_ready(
        &mut self,
        started: Instant,
        event: ReadinessEvent,
        stale_events_ignored: usize,
    ) -> io::Result<ReadinessOutcome> {
        if self.cancel.is_cancelled() {
            let elapsed = started.elapsed();
            let exited = self.poll_child_exit().ok().flatten();
            let cleanup = self.reap_with(TerminationReason::Cancelled, exited);
            return Ok(ReadinessOutcome {
                generation: self.generation,
                elapsed,
                reason: ReadinessReason::Cancelled,
                event: None,
                stale_events_ignored,
                cleanup: Some(cleanup),
            });
        }
        if let Some(status) = self.poll_child_exit()? {
            let elapsed = started.elapsed();
            let cleanup = self.reap_with(TerminationReason::Exited, Some(status));
            return Ok(ReadinessOutcome {
                generation: self.generation,
                elapsed,
                reason: ReadinessReason::ChildExited {
                    exit_code: status.code(),
                },
                event: None,
                stale_events_ignored,
                cleanup: Some(cleanup),
            });
        }
        Ok(ReadinessOutcome {
            generation: self.generation,
            elapsed: started.elapsed(),
            reason: ReadinessReason::Ready,
            event: Some(event),
            stale_events_ignored,
            cleanup: None,
        })
    }

    fn poll_child_exit(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
        let Some(handle) = self.handle.as_mut() else {
            return Ok(None);
        };
        match handle.try_wait() {
            Ok(status) => Ok(status),
            Err(error) => {
                let _ = self.reap_with(TerminationReason::Cancelled, None);
                Err(error)
            }
        }
    }

    fn reap_with(
        &mut self,
        reason: TerminationReason,
        exit_status: Option<std::process::ExitStatus>,
    ) -> ProcessOutcome {
        if let Some(handle) = self.handle.take() {
            let outcome = handle.finish(reason, exit_status);
            self.cleanup = Some(outcome.clone());
            outcome
        } else {
            self.cleanup
                .clone()
                .unwrap_or_else(SupervisedHandle::cancelled_outcome)
        }
    }
}
