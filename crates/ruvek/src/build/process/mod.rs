// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Supervised process execution with cancellation, bounded output, and descendant cleanup.
//!
//! Tracks an isolated process group on Unix and a Job Object on Windows, drains
//! standard output and standard error concurrently within configured byte limits,
//! applies a grace period before escalating termination, and distinguishes clean
//! process-tree cleanup from incomplete termination proof.

use std::io;
#[cfg(not(any(unix, windows)))]
use std::process::Child;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

mod state;
mod stream;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

pub use state::{ProcessEvent, ProcessPhase, ProcessStateMachine, Transition, TransitionError};

use stream::{StreamDrainer, StreamMonitor};

const DEFAULT_GRACE_PERIOD: Duration = Duration::from_millis(500);
const DEFAULT_REAP_GRACE: Duration = Duration::from_millis(250);
const DEFAULT_MAX_STREAM_BYTES: usize = 64 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Containment strategy for isolating child and descendant processes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContainmentMode {
    /// Isolate descendants in a dedicated process group (Unix) or Job Object (Windows).
    Isolated,
    /// Run without OS-level tree containment; always reports incomplete termination proof.
    Uncontained,
}

/// Limits and cleanup policy for a supervised process run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessPolicy {
    total_deadline: Option<Duration>,
    idle_deadline: Option<Duration>,
    grace_period: Duration,
    reap_grace: Duration,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
    containment: ContainmentMode,
    allow_breakaway: bool,
}

impl Default for ProcessPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessPolicy {
    /// Create a policy with isolated containment, 64 KiB stream caps, and default grace periods.
    pub fn new() -> Self {
        Self {
            total_deadline: None,
            idle_deadline: None,
            grace_period: DEFAULT_GRACE_PERIOD,
            reap_grace: DEFAULT_REAP_GRACE,
            max_stdout_bytes: DEFAULT_MAX_STREAM_BYTES,
            max_stderr_bytes: DEFAULT_MAX_STREAM_BYTES,
            containment: ContainmentMode::Isolated,
            allow_breakaway: false,
        }
    }

    /// Set the total wall-clock deadline for the supervised run.
    pub fn with_total_deadline(mut self, deadline: Duration) -> Self {
        self.total_deadline = Some(deadline);
        self
    }

    /// Set the maximum idle duration without stdout or stderr activity.
    pub fn with_idle_deadline(mut self, deadline: Duration) -> Self {
        self.idle_deadline = Some(deadline);
        self
    }

    /// Set the grace period between soft termination and forced kill.
    pub fn with_grace_period(mut self, grace: Duration) -> Self {
        self.grace_period = grace;
        self
    }

    /// Set the time budget to reap the child after forced kill.
    pub fn with_reap_grace(mut self, grace: Duration) -> Self {
        self.reap_grace = grace;
        self
    }

    /// Set the maximum retained bytes for standard output.
    pub fn with_max_stdout_bytes(mut self, limit: usize) -> Self {
        self.max_stdout_bytes = limit;
        self
    }

    /// Set the maximum retained bytes for standard error.
    pub fn with_max_stderr_bytes(mut self, limit: usize) -> Self {
        self.max_stderr_bytes = limit;
        self
    }

    /// Set the maximum retained bytes for both standard output and standard error.
    pub fn with_max_output_bytes(mut self, limit: usize) -> Self {
        self.max_stdout_bytes = limit;
        self.max_stderr_bytes = limit;
        self
    }

    /// Select the process-tree containment mode.
    pub fn with_containment(mut self, mode: ContainmentMode) -> Self {
        self.containment = mode;
        self
    }

    /// Allow Windows job members to opt into breakaway (`JOB_OBJECT_LIMIT_BREAKAWAY_OK`).
    pub fn with_allow_breakaway(mut self, allow: bool) -> Self {
        self.allow_breakaway = allow;
        self
    }

    /// Total wall-clock deadline, if configured.
    pub fn total_deadline(&self) -> Option<Duration> {
        self.total_deadline
    }

    /// Maximum idle duration without output, if configured.
    pub fn idle_deadline(&self) -> Option<Duration> {
        self.idle_deadline
    }

    /// Grace period between soft termination and forced kill.
    pub fn grace_period(&self) -> Duration {
        self.grace_period
    }

    /// Time budget to reap the child after forced kill.
    pub fn reap_grace(&self) -> Duration {
        self.reap_grace
    }

    /// Maximum retained bytes for standard output.
    pub fn max_stdout_bytes(&self) -> usize {
        self.max_stdout_bytes
    }

    /// Maximum retained bytes for standard error.
    pub fn max_stderr_bytes(&self) -> usize {
        self.max_stderr_bytes
    }

    /// Configured containment mode.
    pub fn containment(&self) -> ContainmentMode {
        self.containment
    }

    /// Whether Windows job breakaway is permitted.
    pub fn allow_breakaway(&self) -> bool {
        self.allow_breakaway
    }
}

/// Thread-safe, idempotent cancellation handle shared with a supervised run.
#[derive(Clone, Debug, Default)]
pub struct CancellationToken {
    inner: Arc<CancellationInner>,
}

#[derive(Debug, Default)]
struct CancellationInner {
    cancelled: AtomicBool,
    cancel_count: AtomicUsize,
}

impl CancellationToken {
    /// Create a fresh, uncancelled token.
    pub fn new() -> Self {
        Self::default()
    }

    /// Request cancellation. Repeated calls are idempotent and safe.
    pub fn cancel(&self) {
        self.inner.cancel_count.fetch_add(1, Ordering::SeqCst);
        self.inner.cancelled.store(true, Ordering::SeqCst);
    }

    /// Returns `true` if cancellation has been requested at least once.
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::SeqCst)
    }

    /// Number of times [`Self::cancel`] has been called on this token.
    pub fn cancel_count(&self) -> usize {
        self.inner.cancel_count.load(Ordering::SeqCst)
    }
}

/// Bounded output captured from a single child stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamCapture {
    bytes: Vec<u8>,
    truncated: bool,
    total_bytes: u64,
    eof_reached: bool,
}

impl StreamCapture {
    #[cfg(test)]
    pub(crate) fn new(bytes: Vec<u8>, truncated: bool, total_bytes: u64) -> Self {
        Self::with_eof(bytes, truncated, total_bytes, true)
    }

    pub(crate) fn with_eof(
        bytes: Vec<u8>,
        truncated: bool,
        total_bytes: u64,
        eof_reached: bool,
    ) -> Self {
        Self {
            bytes,
            truncated,
            total_bytes,
            eof_reached,
        }
    }

    pub(crate) fn empty() -> Self {
        Self::with_eof(Vec::new(), false, 0, true)
    }

    /// Captured bytes up to the configured stream limit.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns `true` if the stream exceeded its capture limit and was truncated.
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// Total number of bytes drained from the stream, including bytes dropped after truncation.
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Returns `true` if the stream drained cleanly to EOF before any post-exit timeout or error.
    pub fn eof_reached(&self) -> bool {
        self.eof_reached
    }

    /// Returns `true` when the stream reached EOF without exceeding its configured byte cap.
    pub fn is_complete(&self) -> bool {
        self.eof_reached && !self.truncated
    }
}

/// Primary reason a supervised process run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TerminationReason {
    /// Child exited on its own within all configured bounds.
    Exited,
    /// Run exceeded [`ProcessPolicy::total_deadline`].
    TotalDeadline,
    /// Run produced no output within [`ProcessPolicy::idle_deadline`].
    IdleDeadline,
    /// Standard output or standard error exceeded its configured byte limit.
    OutputLimitExceeded,
    /// Explicit cancellation was requested through [`CancellationToken`].
    Cancelled,
}

/// Observed cleanup state of the process tree after termination or exit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DescendantState {
    /// Process group or job and discovered descendants were confirmed terminated and reaped.
    AccountedFor,
    /// One or more descendants remained alive after forced kill and reap grace.
    Surviving { count: usize },
    /// Containment or process-tree inspection was unavailable, so cleanup could not be proved.
    Unknown,
}

/// Why termination cleanup could not be proved complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IncompleteReason {
    /// Platform or policy did not provide process-tree containment.
    UnsupportedContainment,
    /// OS containment setup (such as Windows Job Object assignment) failed.
    ContainmentSetupFailed,
    /// Descendants remained alive after forced termination.
    DescendantsRemaining,
    /// Direct child could not be reaped within the reap grace period.
    ReapFailed,
    /// Output was truncated without independent termination verification.
    OutputTruncatedWithoutExit,
}

/// Whether the supervisor proved clean termination of the process and its descendants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TerminationProof {
    /// Child exited or terminated and the entire contained tree is accounted for.
    Complete,
    /// Cleanup or independent termination evidence is incomplete.
    Incomplete { reason: IncompleteReason },
}

/// Compact terminal proof record produced by the supervisor for downstream consumers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TerminalRecord {
    started_at: SystemTime,
    finished_at: SystemTime,
    reason: TerminationReason,
    exit_code: Option<i32>,
    stdout_truncated: bool,
    stderr_truncated: bool,
    stdout_eof_reached: bool,
    stderr_eof_reached: bool,
    descendant_state: DescendantState,
    proof: TerminationProof,
}

impl TerminalRecord {
    /// Wall-clock timestamp recorded when supervision started.
    pub fn started_at(self) -> SystemTime {
        self.started_at
    }

    /// Wall-clock timestamp recorded when supervision and cleanup finished.
    pub fn finished_at(self) -> SystemTime {
        self.finished_at
    }

    /// Primary reason the supervised run ended.
    pub fn reason(self) -> TerminationReason {
        self.reason
    }

    /// Numeric exit code reported by the direct child, when available.
    pub fn exit_code(self) -> Option<i32> {
        self.exit_code
    }

    /// Whether standard output was truncated at the capture bound.
    pub fn stdout_truncated(self) -> bool {
        self.stdout_truncated
    }

    /// Whether standard error was truncated at the capture bound.
    pub fn stderr_truncated(self) -> bool {
        self.stderr_truncated
    }

    /// Whether standard output reached EOF before post-exit drain ended.
    pub fn stdout_eof_reached(self) -> bool {
        self.stdout_eof_reached
    }

    /// Whether standard error reached EOF before post-exit drain ended.
    pub fn stderr_eof_reached(self) -> bool {
        self.stderr_eof_reached
    }

    /// Returns `true` when both standard output and standard error drained to EOF
    /// without truncation.
    pub fn streams_complete(self) -> bool {
        self.stdout_eof_reached
            && self.stderr_eof_reached
            && !self.stdout_truncated
            && !self.stderr_truncated
    }

    /// Accounting state of descendant processes at completion.
    pub fn descendant_state(self) -> DescendantState {
        self.descendant_state
    }

    /// Whether termination and descendant cleanup were proved complete.
    pub fn proof(self) -> TerminationProof {
        self.proof
    }

    /// Returns `true` only when the run exited with status 0, neither stream was truncated,
    /// all descendants were accounted for, and termination proof is [`TerminationProof::Complete`].
    pub fn is_complete_success(self) -> bool {
        self.reason == TerminationReason::Exited
            && self.exit_code == Some(0)
            && !self.stdout_truncated
            && !self.stderr_truncated
            && self.descendant_state == DescendantState::AccountedFor
            && self.proof == TerminationProof::Complete
    }
}

/// Full outcome of a supervised process run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessOutcome {
    started_at: SystemTime,
    finished_at: SystemTime,
    reason: TerminationReason,
    exit_status: Option<ExitStatus>,
    exit_code: Option<i32>,
    stdout: StreamCapture,
    stderr: StreamCapture,
    descendant_state: DescendantState,
    proof: TerminationProof,
    transitions: Vec<Transition>,
}

impl ProcessOutcome {
    /// Primary reason the run ended.
    pub fn reason(&self) -> TerminationReason {
        self.reason
    }

    /// Raw exit status reported by the direct child, when available.
    pub fn exit_status(&self) -> Option<ExitStatus> {
        self.exit_status
    }

    /// Exit code reported by the direct child, if it exited normally.
    pub fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    /// Bounded capture of standard output.
    pub fn stdout(&self) -> &StreamCapture {
        &self.stdout
    }

    /// Bounded capture of standard error.
    pub fn stderr(&self) -> &StreamCapture {
        &self.stderr
    }

    /// Accounting state of descendant processes.
    pub fn descendant_state(&self) -> DescendantState {
        self.descendant_state
    }

    /// Whether termination and cleanup were proved complete.
    pub fn proof(&self) -> TerminationProof {
        self.proof
    }

    /// Ordered lifecycle transitions recorded during the run.
    pub fn transitions(&self) -> &[Transition] {
        &self.transitions
    }

    /// Returns `true` when both standard output and standard error drained to EOF
    /// without truncation.
    pub fn streams_complete(&self) -> bool {
        self.stdout.is_complete() && self.stderr.is_complete()
    }

    /// Compact terminal record for downstream completion-evidence consumers.
    pub fn terminal_record(&self) -> TerminalRecord {
        TerminalRecord {
            started_at: self.started_at,
            finished_at: self.finished_at,
            reason: self.reason,
            exit_code: self.exit_code,
            stdout_truncated: self.stdout.truncated(),
            stderr_truncated: self.stderr.truncated(),
            stdout_eof_reached: self.stdout.eof_reached(),
            stderr_eof_reached: self.stderr.eof_reached(),
            descendant_state: self.descendant_state,
            proof: self.proof,
        }
    }

    /// Returns `true` when the child exited on its own with an observed status,
    /// neither stream was truncated, all descendants were accounted for, and
    /// termination proof is [`TerminationProof::Complete`].
    pub fn is_complete_exit(&self) -> bool {
        self.reason == TerminationReason::Exited
            && self.exit_status.is_some()
            && !self.stdout.truncated()
            && !self.stderr.truncated()
            && self.descendant_state == DescendantState::AccountedFor
            && self.proof == TerminationProof::Complete
    }

    /// Returns `true` only when the child exited with status 0, no stream was truncated,
    /// all descendants are accounted for, and termination proof is [`TerminationProof::Complete`].
    pub fn is_success(&self) -> bool {
        self.terminal_record().is_complete_success()
    }

    pub(crate) fn into_complete_exit(self) -> Result<CompleteExit, Box<Self>> {
        if !self.is_complete_exit() {
            return Err(Box::new(self));
        }
        let Some(status) = self.exit_status else {
            return Err(Box::new(self));
        };
        let terminal = self.terminal_record();
        Ok(CompleteExit {
            status,
            stdout: self.stdout.bytes,
            stderr: self.stderr.bytes,
            terminal,
            transitions: self.transitions,
        })
    }
}

pub(crate) struct CompleteExit {
    pub(crate) status: ExitStatus,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    pub(crate) terminal: TerminalRecord,
    pub(crate) transitions: Vec<Transition>,
}

pub(super) struct CleanupReport {
    pub(super) status: Option<ExitStatus>,
    pub(super) descendants: DescendantState,
    pub(super) proof: TerminationProof,
}

/// Run `command` under process-tree supervision with bounded output and cancellation.
///
/// # Errors
/// Returns an [`io::Error`] if spawning the command or its stream drainer threads fails.
pub fn run_supervised(
    mut command: Command,
    policy: &ProcessPolicy,
    cancel: &CancellationToken,
) -> io::Result<ProcessOutcome> {
    let mut state = ProcessStateMachine::new();
    let started_at = SystemTime::now();

    if cancel.is_cancelled() {
        let _ = state.apply(ProcessEvent::Cancel);
        return Ok(ProcessOutcome {
            started_at,
            finished_at: SystemTime::now(),
            reason: TerminationReason::Cancelled,
            exit_status: None,
            exit_code: None,
            stdout: StreamCapture::empty(),
            stderr: StreamCapture::empty(),
            descendant_state: DescendantState::AccountedFor,
            proof: TerminationProof::Complete,
            transitions: state.transitions().to_vec(),
        });
    }

    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut supervisor = PlatformSupervisor::spawn(command, *policy)?;
    let _ = state.apply(ProcessEvent::Start);

    let started = Instant::now();
    let monitor = Arc::new(StreamMonitor::new(started));

    let stdout_drainer = supervisor
        .child_mut()
        .stdout
        .take()
        .map(|pipe| StreamDrainer::spawn(pipe, policy.max_stdout_bytes(), Arc::clone(&monitor)))
        .transpose()?;
    let stderr_drainer = supervisor
        .child_mut()
        .stderr
        .take()
        .map(|pipe| StreamDrainer::spawn(pipe, policy.max_stderr_bytes(), Arc::clone(&monitor)))
        .transpose()?;

    let total_deadline = policy
        .total_deadline()
        .and_then(|limit| started.checked_add(limit));
    let mut exit_status: Option<ExitStatus> = None;
    let reason = loop {
        if let Some(status) = supervisor.try_wait()? {
            exit_status = Some(status);
            let _ = state.apply(ProcessEvent::Exit {
                code: status.code(),
            });
            if monitor.limit_exceeded() {
                break TerminationReason::OutputLimitExceeded;
            }
            break TerminationReason::Exited;
        }
        if cancel.is_cancelled() {
            let _ = state.apply(ProcessEvent::Cancel);
            break TerminationReason::Cancelled;
        }
        if monitor.limit_exceeded() {
            let _ = state.apply(ProcessEvent::Cancel);
            break TerminationReason::OutputLimitExceeded;
        }
        let now = Instant::now();
        if let Some(deadline) = total_deadline
            && now >= deadline
        {
            let _ = state.apply(ProcessEvent::Cancel);
            break TerminationReason::TotalDeadline;
        }
        if let Some(idle_limit) = policy.idle_deadline()
            && now.saturating_duration_since(monitor.last_activity()) >= idle_limit
        {
            let _ = state.apply(ProcessEvent::Cancel);
            break TerminationReason::IdleDeadline;
        }

        let wait = next_wait_slice(
            now,
            total_deadline,
            policy.idle_deadline(),
            monitor.last_activity(),
        );
        monitor.wait_timeout(wait);
    };

    let cleanup = if exit_status.is_some() {
        supervisor.verify_after_exit(exit_status, policy.reap_grace())
    } else {
        supervisor.terminate_and_reap(policy.grace_period(), policy.reap_grace())
    };

    if exit_status.is_none()
        && let Some(status) = cleanup.status
    {
        exit_status = Some(status);
        let _ = state.apply(ProcessEvent::Exit {
            code: status.code(),
        });
    }

    let drain_deadline = Instant::now().checked_add(policy.reap_grace());
    let (stdout, stdout_eof) = stdout_drainer.map_or_else(
        || (StreamCapture::empty(), true),
        |drainer| drainer.finish_until(drain_deadline),
    );
    let (stderr, stderr_eof) = stderr_drainer.map_or_else(
        || (StreamCapture::empty(), true),
        |drainer| drainer.finish_until(drain_deadline),
    );
    let streams_drained = stdout_eof && stderr_eof;

    let (final_reason, final_proof) = finalize_proof(
        reason,
        exit_status,
        &stdout,
        &stderr,
        &cleanup,
        streams_drained,
        policy.allow_breakaway(),
    );
    let final_descendants = if !streams_drained
        && !policy.allow_breakaway()
        && cleanup.descendants == DescendantState::AccountedFor
    {
        DescendantState::Unknown
    } else {
        cleanup.descendants
    };
    let contained = final_proof == TerminationProof::Complete;
    let _ = state.apply(ProcessEvent::Reap {
        descendants: final_descendants,
        contained,
    });

    Ok(ProcessOutcome {
        started_at,
        finished_at: SystemTime::now(),
        reason: final_reason,
        exit_status,
        exit_code: exit_status.and_then(|status| status.code()),
        stdout,
        stderr,
        descendant_state: final_descendants,
        proof: final_proof,
        transitions: state.transitions().to_vec(),
    })
}

fn next_wait_slice(
    now: Instant,
    total_deadline: Option<Instant>,
    idle_deadline: Option<Duration>,
    last_activity: Instant,
) -> Duration {
    let mut wait = POLL_INTERVAL;
    if let Some(deadline) = total_deadline {
        wait = wait.min(deadline.saturating_duration_since(now));
    }
    if let Some(idle_limit) = idle_deadline
        && let Some(idle_at) = last_activity.checked_add(idle_limit)
    {
        wait = wait.min(idle_at.saturating_duration_since(now));
    }
    wait
}

fn finalize_proof(
    reason: TerminationReason,
    exit_status: Option<ExitStatus>,
    stdout: &StreamCapture,
    stderr: &StreamCapture,
    cleanup: &CleanupReport,
    streams_drained: bool,
    allow_breakaway: bool,
) -> (TerminationReason, TerminationProof) {
    let truncated = stdout.truncated() || stderr.truncated();
    let final_reason = if truncated && reason == TerminationReason::Exited {
        TerminationReason::OutputLimitExceeded
    } else {
        reason
    };

    let final_proof = match cleanup.proof {
        TerminationProof::Incomplete { reason } => TerminationProof::Incomplete { reason },
        TerminationProof::Complete if truncated && exit_status.is_none() => {
            TerminationProof::Incomplete {
                reason: IncompleteReason::OutputTruncatedWithoutExit,
            }
        }
        TerminationProof::Complete if !streams_drained && !allow_breakaway => {
            TerminationProof::Incomplete {
                reason: IncompleteReason::DescendantsRemaining,
            }
        }
        TerminationProof::Complete => TerminationProof::Complete,
    };

    (final_reason, final_proof)
}

#[cfg(unix)]
type PlatformSupervisor = unix::UnixSupervisor;

#[cfg(windows)]
type PlatformSupervisor = windows::WindowsSupervisor;

#[cfg(not(any(unix, windows)))]
struct PlatformSupervisor {
    child: Child,
}

#[cfg(not(any(unix, windows)))]
impl PlatformSupervisor {
    fn spawn(mut command: Command, _policy: ProcessPolicy) -> io::Result<Self> {
        let child = command.spawn()?;
        Ok(Self { child })
    }

    fn child_mut(&mut self) -> &mut Child {
        &mut self.child
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }

    fn verify_after_exit(
        &mut self,
        status: Option<ExitStatus>,
        _reap_grace: Duration,
    ) -> CleanupReport {
        CleanupReport {
            status,
            descendants: DescendantState::Unknown,
            proof: TerminationProof::Incomplete {
                reason: IncompleteReason::UnsupportedContainment,
            },
        }
    }

    fn terminate_and_reap(&mut self, _grace: Duration, _reap_grace: Duration) -> CleanupReport {
        let _ = self.child.kill();
        let status = self.child.wait().ok();
        CleanupReport {
            status,
            descendants: DescendantState::Unknown,
            proof: TerminationProof::Incomplete {
                reason: IncompleteReason::UnsupportedContainment,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancellation_token_is_idempotent_across_repeated_calls() {
        let token = CancellationToken::new();
        assert!(!token.is_cancelled());
        assert_eq!(token.cancel_count(), 0);
        token.cancel();
        token.cancel();
        token.cancel();
        assert!(token.is_cancelled());
        assert_eq!(token.cancel_count(), 3);
    }

    #[test]
    fn truncated_success_prefix_never_counts_as_success() {
        let now = SystemTime::now();
        let outcome = ProcessOutcome {
            started_at: now,
            finished_at: now,
            reason: TerminationReason::OutputLimitExceeded,
            exit_status: None,
            exit_code: Some(0),
            stdout: StreamCapture::new(b"test result: ok.\n".to_vec(), true, 128),
            stderr: StreamCapture::empty(),
            descendant_state: DescendantState::AccountedFor,
            proof: TerminationProof::Complete,
            transitions: Vec::new(),
        };
        assert!(outcome.stdout().truncated());
        assert!(!outcome.is_success());
        assert!(!outcome.terminal_record().is_complete_success());
    }

    #[test]
    fn incomplete_proof_prevents_success_even_with_exit_zero() {
        let now = SystemTime::now();
        let outcome = ProcessOutcome {
            started_at: now,
            finished_at: now,
            reason: TerminationReason::Exited,
            exit_status: None,
            exit_code: Some(0),
            stdout: StreamCapture::new(b"ok\n".to_vec(), false, 3),
            stderr: StreamCapture::empty(),
            descendant_state: DescendantState::Unknown,
            proof: TerminationProof::Incomplete {
                reason: IncompleteReason::UnsupportedContainment,
            },
            transitions: Vec::new(),
        };
        assert!(!outcome.is_success());
        assert!(!outcome.terminal_record().is_complete_success());
    }

    #[test]
    fn finalize_proof_requires_independent_exit_when_truncated() {
        let truncated_out = StreamCapture::new(b"OK\n".to_vec(), true, 64);
        let clean_err = StreamCapture::empty();
        let cleanup = CleanupReport {
            status: None,
            descendants: DescendantState::AccountedFor,
            proof: TerminationProof::Complete,
        };
        let (reason, proof) = finalize_proof(
            TerminationReason::Exited,
            None,
            &truncated_out,
            &clean_err,
            &cleanup,
            true,
            false,
        );
        assert_eq!(reason, TerminationReason::OutputLimitExceeded);
        assert_eq!(
            proof,
            TerminationProof::Incomplete {
                reason: IncompleteReason::OutputTruncatedWithoutExit,
            }
        );
    }

    #[test]
    fn finalize_proof_marks_incomplete_when_stream_drain_times_out_without_breakaway() {
        let clean_out = StreamCapture::new(b"ok\n".to_vec(), false, 3);
        let clean_err = StreamCapture::empty();
        let cleanup = CleanupReport {
            status: None,
            descendants: DescendantState::AccountedFor,
            proof: TerminationProof::Complete,
        };
        let (reason, strict_proof) = finalize_proof(
            TerminationReason::Exited,
            None,
            &clean_out,
            &clean_err,
            &cleanup,
            false,
            false,
        );
        assert_eq!(reason, TerminationReason::Exited);
        assert_eq!(
            strict_proof,
            TerminationProof::Incomplete {
                reason: IncompleteReason::DescendantsRemaining,
            }
        );

        let (_, breakaway_proof) = finalize_proof(
            TerminationReason::Exited,
            None,
            &clean_out,
            &clean_err,
            &cleanup,
            false,
            true,
        );
        assert_eq!(breakaway_proof, TerminationProof::Complete);

        let now = SystemTime::now();
        let breakaway_outcome = ProcessOutcome {
            started_at: now,
            finished_at: now,
            reason: TerminationReason::Exited,
            exit_status: None,
            exit_code: Some(0),
            stdout: StreamCapture::with_eof(b"ok\n".to_vec(), false, 3, false),
            stderr: StreamCapture::empty(),
            descendant_state: DescendantState::AccountedFor,
            proof: breakaway_proof,
            transitions: Vec::new(),
        };
        assert!(breakaway_outcome.is_success());
        assert!(!breakaway_outcome.stdout().eof_reached());
        assert!(!breakaway_outcome.stdout().is_complete());
        assert!(!breakaway_outcome.streams_complete());
        assert!(!breakaway_outcome.terminal_record().stdout_eof_reached());
        assert!(breakaway_outcome.terminal_record().stderr_eof_reached());
        assert!(!breakaway_outcome.terminal_record().streams_complete());
    }
}
