// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Bounded local watch loop coalescing workspace edits into supervised ordinary Cargo reruns.
//!
//! Fingerprints workspace inputs, debounces bursts of file events, keeps at most one pending
//! generation, triggers a full workspace rescan on event overflow, and waits for the
//! integrated [`crate::build::process`] supervisor to reap the old generation before starting
//! the replacement. Uses ordinary Cargo rebuilds only (no hot reload or consumer reload
//! adapter).

mod coalesce;
mod fingerprint;
mod runner;
mod session;
#[cfg(test)]
mod tests;

use std::fmt;
use std::io;
use std::time::{Duration, SystemTime};

use crate::build::cargo;
use crate::build::process::{ProcessPolicy, TerminalRecord, TerminationProof};

pub use coalesce::{SendOutcome, WatchEvent, WatchEventSender};
pub use fingerprint::{FingerprintPolicy, WorkspaceFingerprint, WorkspaceSnapshot};
pub use runner::{BuildExecution, CargoWatchRunner, WatchRunner};
pub use session::WatchSession;

const DEFAULT_DEBOUNCE: Duration = Duration::from_millis(50);
const DEFAULT_MAX_EVENT_QUEUE: usize = 64;
const DEFAULT_BUILD_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_RUN_OUTPUT_BYTES: usize = 1024 * 1024;

/// Configuration for a bounded local watch session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchPolicy {
    debounce: Duration,
    max_event_queue: usize,
    build_policy: ProcessPolicy,
    run_policy: ProcessPolicy,
    fingerprint: FingerprintPolicy,
}

impl Default for WatchPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl WatchPolicy {
    /// Create a policy with 50 ms debounce, a 64-event bounded queue, and isolated supervision.
    pub fn new() -> Self {
        Self {
            debounce: DEFAULT_DEBOUNCE,
            max_event_queue: DEFAULT_MAX_EVENT_QUEUE,
            build_policy: ProcessPolicy::new().with_max_output_bytes(DEFAULT_BUILD_OUTPUT_BYTES),
            run_policy: ProcessPolicy::new().with_max_output_bytes(DEFAULT_RUN_OUTPUT_BYTES),
            fingerprint: FingerprintPolicy::new(),
        }
    }

    /// Set the debounce window used to coalesce bursts of edits.
    pub fn with_debounce(mut self, debounce: Duration) -> Self {
        self.debounce = debounce;
        self
    }

    /// Set the maximum buffered change events before folding into an overflow rescan.
    pub fn with_max_event_queue(mut self, capacity: usize) -> Self {
        self.max_event_queue = capacity;
        self
    }

    /// Set the supervision policy applied to Cargo rebuild invocations.
    pub fn with_build_policy(mut self, policy: ProcessPolicy) -> Self {
        self.build_policy = policy;
        self
    }

    /// Set the supervision policy applied to optional child run commands.
    pub fn with_run_policy(mut self, policy: ProcessPolicy) -> Self {
        self.run_policy = policy;
        self
    }

    /// Set workspace fingerprinting bounds and directory exclusions.
    pub fn with_fingerprint_policy(mut self, policy: FingerprintPolicy) -> Self {
        self.fingerprint = policy;
        self
    }

    /// Configured debounce duration.
    pub fn debounce(&self) -> Duration {
        self.debounce
    }

    /// Maximum buffered events before overflow folding.
    pub fn max_event_queue(&self) -> usize {
        self.max_event_queue
    }

    /// Supervision policy for builds.
    pub fn build_policy(&self) -> ProcessPolicy {
        self.build_policy
    }

    /// Supervision policy for child run commands.
    pub fn run_policy(&self) -> ProcessPolicy {
        self.run_policy
    }

    /// Workspace fingerprinting policy.
    pub fn fingerprint(&self) -> &FingerprintPolicy {
        &self.fingerprint
    }
}

/// Reason a watch generation was scheduled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RestartTrigger {
    /// Initial generation launched when the watch session starts.
    Initial,
    /// Coalesced file-change event(s) altered the workspace fingerprint.
    SourceChange,
    /// Event queue overflow forced a full workspace rescan that detected changes.
    OverflowRescan,
}

/// Terminal status of a completed watch generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum GenerationStatus {
    /// Build succeeded and any child run exited cleanly on its own.
    Succeeded,
    /// Ordinary Cargo rebuild failed; no child run was started.
    BuildFailed { exit_code: Option<i32> },
    /// Build succeeded, but the supervised child run exited with a non-zero status.
    RunFailed { exit_code: Option<i32> },
    /// Generation was cancelled and reaped to make room for a newer pending generation.
    Superseded,
    /// Generation was cancelled and reaped due to watch session shutdown.
    Shutdown,
    /// Supervision could not prove complete reap of the process tree.
    IncompleteProof,
}

/// Lifecycle notification emitted to an optional [`WatchSession`] observer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WatchNotification {
    /// A new generation has been launched after any previous generation was reaped.
    GenerationStarted {
        generation: u64,
        trigger: RestartTrigger,
        fingerprint: WorkspaceFingerprint,
    },
    /// The build phase of a generation finished.
    BuildFinished {
        generation: u64,
        build_pid: Option<u32>,
        succeeded: bool,
    },
    /// A generation completed and its process tree was reaped (or failed proof).
    GenerationFinished {
        generation: u64,
        status: GenerationStatus,
        run_pid: Option<u32>,
        proof: Option<TerminationProof>,
    },
    /// A full workspace rescan ran in response to an event overflow.
    OverflowRescan {
        fingerprint: WorkspaceFingerprint,
        changed: bool,
    },
    /// The watch session finished shutting down cleanly.
    ShutdownComplete { generations: usize },
}

/// Evidence record for one supervised watch generation, including before/after identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenerationRecord {
    generation: u64,
    trigger: RestartTrigger,
    fingerprint: WorkspaceFingerprint,
    build_terminal: Option<TerminalRecord>,
    run_terminal: Option<TerminalRecord>,
    previous_generation: Option<u64>,
    previous_run_pid: Option<u32>,
    previous_reaped_before_start: bool,
    previous_reap_proof: Option<TerminationProof>,
    started_at: SystemTime,
    finished_at: SystemTime,
    status: GenerationStatus,
}

impl GenerationRecord {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        generation: u64,
        trigger: RestartTrigger,
        fingerprint: WorkspaceFingerprint,
        build_terminal: Option<TerminalRecord>,
        run_terminal: Option<TerminalRecord>,
        previous_generation: Option<u64>,
        previous_run_pid: Option<u32>,
        previous_reaped_before_start: bool,
        previous_reap_proof: Option<TerminationProof>,
        started_at: SystemTime,
        finished_at: SystemTime,
        status: GenerationStatus,
    ) -> Self {
        Self {
            generation,
            trigger,
            fingerprint,
            build_terminal,
            run_terminal,
            previous_generation,
            previous_run_pid,
            previous_reaped_before_start,
            previous_reap_proof,
            started_at,
            finished_at,
            status,
        }
    }

    /// Monotonic generation number starting at 1.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// What triggered this generation.
    pub fn trigger(&self) -> RestartTrigger {
        self.trigger
    }

    /// Workspace input fingerprint built by this generation.
    pub fn fingerprint(&self) -> WorkspaceFingerprint {
        self.fingerprint
    }

    /// OS process identifier of the build process, when spawned.
    pub fn build_pid(&self) -> Option<u32> {
        self.build_terminal.and_then(TerminalRecord::pid)
    }

    /// Supervisor terminal proof record for the build phase.
    pub fn build_terminal(&self) -> Option<TerminalRecord> {
        self.build_terminal
    }

    /// OS process identifier of the child run process, when spawned.
    pub fn run_pid(&self) -> Option<u32> {
        self.run_terminal.and_then(TerminalRecord::pid)
    }

    /// Supervisor terminal proof record for the child run phase.
    pub fn run_terminal(&self) -> Option<TerminalRecord> {
        self.run_terminal
    }

    /// Immediately preceding generation number, if any.
    pub fn previous_generation(&self) -> Option<u64> {
        self.previous_generation
    }

    /// OS process identifier of the previous generation's run process, if any.
    pub fn previous_run_pid(&self) -> Option<u32> {
        self.previous_run_pid
    }

    /// Returns `true` when the preceding generation was confirmed reaped before this one started.
    pub fn previous_reaped_before_start(&self) -> bool {
        self.previous_reaped_before_start
    }

    /// Termination proof recorded when reaping the preceding generation.
    pub fn previous_reap_proof(&self) -> Option<TerminationProof> {
        self.previous_reap_proof
    }

    /// Wall-clock timestamp when this generation started.
    pub fn started_at(&self) -> SystemTime {
        self.started_at
    }

    /// Wall-clock timestamp when this generation finished and was reaped.
    pub fn finished_at(&self) -> SystemTime {
        self.finished_at
    }

    /// Terminal status of this generation.
    pub fn status(&self) -> GenerationStatus {
        self.status
    }

    pub(crate) fn is_reaped_cleanly(&self) -> bool {
        let build_ok = self
            .build_terminal
            .is_none_or(session::terminal_reaped_cleanly);
        let run_ok = self
            .run_terminal
            .is_none_or(session::terminal_reaped_cleanly);
        build_ok && run_ok
    }

    pub(crate) fn reap_proof(&self) -> Option<TerminationProof> {
        if let Some(run) = self.run_terminal {
            if run.proof() != TerminationProof::Complete {
                return Some(run.proof());
            }
            if let Some(build) = self.build_terminal
                && build.proof() != TerminationProof::Complete
            {
                return Some(build.proof());
            }
            return Some(run.proof());
        }
        self.build_terminal.map(TerminalRecord::proof)
    }
}

/// Summary report produced when a [`WatchSession`] shuts down.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchReport {
    generations: Vec<GenerationRecord>,
    overflow_rescans: usize,
    coalesced_events: usize,
    superseded_pending: usize,
    max_pending_observed: usize,
}

impl WatchReport {
    pub(crate) fn new(
        generations: Vec<GenerationRecord>,
        overflow_rescans: usize,
        coalesced_events: usize,
        superseded_pending: usize,
        max_pending_observed: usize,
    ) -> Self {
        Self {
            generations,
            overflow_rescans,
            coalesced_events,
            superseded_pending,
            max_pending_observed,
        }
    }

    /// Ordered records of all generations executed during the watch session.
    pub fn generations(&self) -> &[GenerationRecord] {
        &self.generations
    }

    /// Number of full workspace rescans triggered by event overflow.
    pub fn overflow_rescans(&self) -> usize {
        self.overflow_rescans
    }

    /// Number of redundant events coalesced within debounce windows.
    pub fn coalesced_events(&self) -> usize {
        self.coalesced_events
    }

    /// Number of pending generations overwritten by a newer edit before launch.
    pub fn superseded_pending(&self) -> usize {
        self.superseded_pending
    }

    /// Maximum number of pending generations ever buffered simultaneously (always `<= 1`).
    pub fn max_pending_observed(&self) -> usize {
        self.max_pending_observed
    }

    /// Most recent generation executed, if any.
    pub fn latest_generation(&self) -> Option<&GenerationRecord> {
        self.generations.last()
    }

    /// Returns `true` when every generation proved complete reap of its build and run trees.
    pub fn all_children_reaped(&self) -> bool {
        self.generations
            .iter()
            .all(GenerationRecord::is_reaped_cleanly)
    }
}

/// Errors returned by watch fingerprinting, policy validation, or supervision.
#[derive(Debug)]
#[non_exhaustive]
pub enum WatchError {
    /// Watch root does not exist or is not a directory.
    InvalidRoot(String),
    /// Watch policy configuration is invalid.
    InvalidPolicy(String),
    /// Workspace exceeded configured file-count or file-size bounds.
    FingerprintLimit(String),
    /// Preceding generation failed to prove clean reap before starting a replacement.
    IncompleteReap {
        generation: u64,
        proof: Option<TerminationProof>,
    },
    /// Underlying Cargo planning or execution error.
    Cargo(cargo::Error),
    /// Underlying I/O error.
    Io(io::Error),
}

impl fmt::Display for WatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRoot(msg) | Self::InvalidPolicy(msg) | Self::FingerprintLimit(msg) => {
                f.write_str(msg)
            }
            Self::IncompleteReap { generation, proof } => write!(
                f,
                "generation {generation} did not prove complete process-tree reap (proof={proof:?})"
            ),
            Self::Cargo(error) => write!(f, "cargo watch build failed: {error}"),
            Self::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for WatchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Cargo(error) => Some(error),
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<cargo::Error> for WatchError {
    fn from(error: cargo::Error) -> Self {
        Self::Cargo(error)
    }
}

impl From<io::Error> for WatchError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
