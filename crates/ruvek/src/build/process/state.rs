// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Deterministic lifecycle state machine for supervised build processes.

use std::fmt;

use super::DescendantState;

/// Lifecycle phase of a supervised process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcessPhase {
    /// Process has not been started yet.
    Pending,
    /// Process is running under supervision.
    Running,
    /// Shutdown has been initiated (cancel, deadline, or output limit).
    Cancelling,
    /// Direct child process has exited; descendant cleanup is pending.
    Exited,
    /// Direct child and descendant tree have been accounted for.
    Reaped,
    /// Process finished or stopped without complete containment or reap proof.
    Incomplete,
}

/// Lifecycle event observed by the supervisor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcessEvent {
    /// Child process spawned.
    Start,
    /// Cancellation or limit-triggered stop was requested.
    Cancel,
    /// Direct child exited with optional numeric exit code.
    Exit { code: Option<i32> },
    /// Reap and descendant verification completed.
    Reap {
        descendants: DescendantState,
        contained: bool,
    },
}

/// One recorded state transition in a supervised run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transition {
    from: ProcessPhase,
    event: ProcessEvent,
    to: ProcessPhase,
}

impl Transition {
    /// Phase before the event was applied.
    pub fn from(self) -> ProcessPhase {
        self.from
    }

    /// Event that triggered the transition.
    pub fn event(self) -> ProcessEvent {
        self.event
    }

    /// Phase after the event was applied.
    pub fn to(self) -> ProcessPhase {
        self.to
    }
}

/// Error returned when an invalid lifecycle event is applied to a [`ProcessStateMachine`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransitionError {
    phase: ProcessPhase,
    event: ProcessEvent,
}

impl TransitionError {
    /// Current phase when the rejected event arrived.
    pub fn phase(self) -> ProcessPhase {
        self.phase
    }

    /// Event that could not be applied in the current phase.
    pub fn event(self) -> ProcessEvent {
        self.event
    }
}

impl fmt::Display for TransitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid process transition from {:?} on {:?}",
            self.phase, self.event
        )
    }
}

impl std::error::Error for TransitionError {}

/// Explicit state machine recording start, cancel, exit, and reap transitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessStateMachine {
    phase: ProcessPhase,
    transitions: Vec<Transition>,
}

impl Default for ProcessStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessStateMachine {
    /// Create a new state machine in [`ProcessPhase::Pending`].
    pub fn new() -> Self {
        Self {
            phase: ProcessPhase::Pending,
            transitions: Vec::new(),
        }
    }

    /// Current lifecycle phase.
    pub fn phase(&self) -> ProcessPhase {
        self.phase
    }

    /// Ordered history of transitions applied so far.
    pub fn transitions(&self) -> &[Transition] {
        &self.transitions
    }

    /// Returns `true` only when the process reached [`ProcessPhase::Reaped`].
    pub fn is_complete(&self) -> bool {
        self.phase == ProcessPhase::Reaped
    }

    /// Apply a lifecycle event and record the resulting transition.
    pub fn apply(&mut self, event: ProcessEvent) -> Result<Transition, TransitionError> {
        let next = match (self.phase, event) {
            (ProcessPhase::Pending, ProcessEvent::Start) => ProcessPhase::Running,
            (ProcessPhase::Pending, ProcessEvent::Cancel) => ProcessPhase::Cancelling,
            (ProcessPhase::Running, ProcessEvent::Cancel) => ProcessPhase::Cancelling,
            (ProcessPhase::Cancelling, ProcessEvent::Cancel) => ProcessPhase::Cancelling,
            (ProcessPhase::Running | ProcessPhase::Cancelling, ProcessEvent::Exit { .. }) => {
                ProcessPhase::Exited
            }
            (ProcessPhase::Exited, ProcessEvent::Cancel) => ProcessPhase::Exited,
            (
                ProcessPhase::Exited,
                ProcessEvent::Reap {
                    descendants: DescendantState::AccountedFor,
                    contained: true,
                },
            ) => ProcessPhase::Reaped,
            (
                ProcessPhase::Exited | ProcessPhase::Cancelling | ProcessPhase::Running,
                ProcessEvent::Reap { .. },
            ) => ProcessPhase::Incomplete,
            (ProcessPhase::Reaped, ProcessEvent::Cancel) => ProcessPhase::Reaped,
            (ProcessPhase::Incomplete, ProcessEvent::Cancel) => ProcessPhase::Incomplete,
            _ => {
                return Err(TransitionError {
                    phase: self.phase,
                    event,
                });
            }
        };
        let transition = Transition {
            from: self.phase,
            event,
            to: next,
        };
        self.phase = next;
        self.transitions.push(transition);
        Ok(transition)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_start_exit_reap_reaches_reaped() {
        let mut sm = ProcessStateMachine::new();
        assert_eq!(sm.phase(), ProcessPhase::Pending);
        assert_eq!(
            sm.apply(ProcessEvent::Start).unwrap().to(),
            ProcessPhase::Running
        );
        assert_eq!(
            sm.apply(ProcessEvent::Exit { code: Some(0) }).unwrap().to(),
            ProcessPhase::Exited
        );
        assert_eq!(
            sm.apply(ProcessEvent::Reap {
                descendants: DescendantState::AccountedFor,
                contained: true,
            })
            .unwrap()
            .to(),
            ProcessPhase::Reaped
        );
        assert!(sm.is_complete());
        assert_eq!(sm.transitions().len(), 3);
    }

    #[test]
    fn cancel_then_exit_then_reap_reaches_reaped() {
        let mut sm = ProcessStateMachine::new();
        sm.apply(ProcessEvent::Start).unwrap();
        assert_eq!(
            sm.apply(ProcessEvent::Cancel).unwrap().to(),
            ProcessPhase::Cancelling
        );
        assert_eq!(
            sm.apply(ProcessEvent::Exit { code: None }).unwrap().to(),
            ProcessPhase::Exited
        );
        assert_eq!(
            sm.apply(ProcessEvent::Reap {
                descendants: DescendantState::AccountedFor,
                contained: true,
            })
            .unwrap()
            .to(),
            ProcessPhase::Reaped
        );
        assert!(sm.is_complete());
    }

    #[test]
    fn repeated_cancel_is_idempotent_across_phases() {
        let mut sm = ProcessStateMachine::new();
        sm.apply(ProcessEvent::Start).unwrap();
        assert_eq!(
            sm.apply(ProcessEvent::Cancel).unwrap().to(),
            ProcessPhase::Cancelling
        );
        assert_eq!(
            sm.apply(ProcessEvent::Cancel).unwrap().to(),
            ProcessPhase::Cancelling
        );
        sm.apply(ProcessEvent::Exit { code: Some(143) }).unwrap();
        assert_eq!(
            sm.apply(ProcessEvent::Cancel).unwrap().to(),
            ProcessPhase::Exited
        );
        sm.apply(ProcessEvent::Reap {
            descendants: DescendantState::AccountedFor,
            contained: true,
        })
        .unwrap();
        assert_eq!(
            sm.apply(ProcessEvent::Cancel).unwrap().to(),
            ProcessPhase::Reaped
        );
        assert!(sm.is_complete());
    }

    #[test]
    fn exit_before_cancel_preserves_exited_until_reap() {
        let mut sm = ProcessStateMachine::new();
        sm.apply(ProcessEvent::Start).unwrap();
        sm.apply(ProcessEvent::Exit { code: Some(0) }).unwrap();
        assert_eq!(
            sm.apply(ProcessEvent::Cancel).unwrap().to(),
            ProcessPhase::Exited
        );
        assert_eq!(
            sm.apply(ProcessEvent::Reap {
                descendants: DescendantState::AccountedFor,
                contained: true,
            })
            .unwrap()
            .to(),
            ProcessPhase::Reaped
        );
    }

    #[test]
    fn reap_without_exit_or_with_surviving_descendants_is_incomplete() {
        let mut no_exit = ProcessStateMachine::new();
        no_exit.apply(ProcessEvent::Start).unwrap();
        no_exit.apply(ProcessEvent::Cancel).unwrap();
        assert_eq!(
            no_exit
                .apply(ProcessEvent::Reap {
                    descendants: DescendantState::AccountedFor,
                    contained: true,
                })
                .unwrap()
                .to(),
            ProcessPhase::Incomplete
        );
        assert!(!no_exit.is_complete());

        let mut surviving = ProcessStateMachine::new();
        surviving.apply(ProcessEvent::Start).unwrap();
        surviving
            .apply(ProcessEvent::Exit { code: Some(0) })
            .unwrap();
        assert_eq!(
            surviving
                .apply(ProcessEvent::Reap {
                    descendants: DescendantState::Surviving { count: 1 },
                    contained: true,
                })
                .unwrap()
                .to(),
            ProcessPhase::Incomplete
        );
        assert!(!surviving.is_complete());

        let mut uncontained = ProcessStateMachine::new();
        uncontained.apply(ProcessEvent::Start).unwrap();
        uncontained
            .apply(ProcessEvent::Exit { code: Some(0) })
            .unwrap();
        assert_eq!(
            uncontained
                .apply(ProcessEvent::Reap {
                    descendants: DescendantState::Unknown,
                    contained: false,
                })
                .unwrap()
                .to(),
            ProcessPhase::Incomplete
        );
        assert!(!uncontained.is_complete());
    }

    #[test]
    fn rejects_invalid_event_orderings() {
        let mut sm = ProcessStateMachine::new();
        assert!(sm.apply(ProcessEvent::Exit { code: Some(0) }).is_err());
        assert!(
            sm.apply(ProcessEvent::Reap {
                descendants: DescendantState::AccountedFor,
                contained: true,
            })
            .is_err()
        );
        sm.apply(ProcessEvent::Start).unwrap();
        assert!(sm.apply(ProcessEvent::Start).is_err());
    }
}
