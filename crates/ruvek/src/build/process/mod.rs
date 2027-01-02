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

pub(crate) mod handle;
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

    /// Set the monotonic time budget to reap the child and descendants after forced kill,
    /// and the equal monotonic post-reap budget shared across `stdout`/`stderr` draining
    /// and reader-thread cancellation/join.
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

    /// Monotonic time budget to reap the child and descendants after forced kill,
    /// and the equal monotonic post-reap budget shared across stream draining and
    /// reader-thread cancellation/join.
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
    read_failed: bool,
    reader_joined: bool,
}

impl StreamCapture {
    #[cfg(test)]
    pub(crate) fn new(bytes: Vec<u8>, truncated: bool, total_bytes: u64) -> Self {
        Self::with_status(bytes, truncated, total_bytes, true, false, true)
    }

    #[cfg(test)]
    pub(crate) fn with_eof(
        bytes: Vec<u8>,
        truncated: bool,
        total_bytes: u64,
        eof_reached: bool,
    ) -> Self {
        Self::with_status(bytes, truncated, total_bytes, eof_reached, false, true)
    }

    pub(crate) fn with_status(
        bytes: Vec<u8>,
        truncated: bool,
        total_bytes: u64,
        eof_reached: bool,
        read_failed: bool,
        reader_joined: bool,
    ) -> Self {
        Self {
            bytes,
            truncated,
            total_bytes,
            eof_reached,
            read_failed,
            reader_joined,
        }
    }

    pub(crate) fn empty() -> Self {
        Self::with_status(Vec::new(), false, 0, true, false, true)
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

    /// Returns `true` when the stream reached EOF without truncation, read failure, or reader detach.
    pub fn is_complete(&self) -> bool {
        self.eof_reached && !self.truncated && !self.read_failed && self.reader_joined
    }

    pub(crate) fn read_failed(&self) -> bool {
        self.read_failed
    }

    pub(crate) fn reader_joined(&self) -> bool {
        self.reader_joined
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
    /// Process-tree enumeration or stream-reader inspection failed, preventing cleanup proof.
    InspectionFailed,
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
    pid: Option<u32>,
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
    /// OS process identifier of the direct child, when a child was spawned.
    pub fn pid(self) -> Option<u32> {
        self.pid
    }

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
    pid: Option<u32>,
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
    tracked_tree: Option<TrackedTree>,
}

impl ProcessOutcome {
    /// OS process identifier of the direct child, when a child was spawned.
    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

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

    pub(crate) fn tracked_tree(&self) -> Option<&TrackedTree> {
        self.tracked_tree.as_ref()
    }

    #[cfg(all(test, unix))]
    pub(crate) fn test_incomplete_outcome(
        pid: Option<u32>,
        descendant_state: DescendantState,
        proof: TerminationProof,
        tracked_tree: Option<TrackedTree>,
    ) -> Self {
        let now = SystemTime::now();
        Self {
            pid,
            started_at: now,
            finished_at: now,
            reason: TerminationReason::Exited,
            exit_status: None,
            exit_code: Some(0),
            stdout: StreamCapture::empty(),
            stderr: StreamCapture::empty(),
            descendant_state,
            proof,
            transitions: Vec::new(),
            tracked_tree,
        }
    }

    /// Returns `true` when both standard output and standard error drained to EOF
    /// without truncation.
    pub fn streams_complete(&self) -> bool {
        self.stdout.is_complete() && self.stderr.is_complete()
    }

    /// Compact terminal record for downstream completion-evidence consumers.
    pub fn terminal_record(&self) -> TerminalRecord {
        TerminalRecord {
            pid: self.pid,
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

/// Snapshot of descendant process and subgroup identities tracked during supervision.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TrackedTree {
    pub(crate) descendant_pids: Vec<u32>,
    pub(crate) subgroup_pgids: Vec<u32>,
    pub(crate) complete: bool,
}

pub(super) struct CleanupReport {
    pub(super) status: Option<ExitStatus>,
    pub(super) descendants: DescendantState,
    pub(super) proof: TerminationProof,
    pub(super) tracked_tree: Option<TrackedTree>,
}

#[derive(Debug)]
pub(super) enum SpawnError {
    NotSpawned(io::Error),
    AfterSpawn(io::Error),
}

impl SpawnError {
    pub(super) fn into_io(self) -> io::Error {
        match self {
            Self::NotSpawned(error) | Self::AfterSpawn(error) => error,
        }
    }
}

#[derive(Debug)]
pub(crate) enum SupervisedRunError {
    /// Process spawn itself failed; no child process was created.
    SpawnFailed(io::Error),
    /// A failure occurred after the child process had already been spawned.
    PostSpawnFailed(io::Error),
}

impl SupervisedRunError {
    pub(crate) fn into_io(self) -> io::Error {
        match self {
            Self::SpawnFailed(error) | Self::PostSpawnFailed(error) => error,
        }
    }
}

/// Run `command` under process-tree supervision with bounded output and cancellation.
///
/// # Errors
/// Returns an [`io::Error`] if spawning the command or its stream drainer threads fails.
pub fn run_supervised(
    command: Command,
    policy: &ProcessPolicy,
    cancel: &CancellationToken,
) -> io::Result<ProcessOutcome> {
    run_supervised_with(
        command,
        policy,
        cancel,
        StreamDrainer::spawn,
        StreamDrainer::spawn,
        PlatformSupervisor::try_wait,
    )
}

pub(crate) fn run_supervised_with_on_spawn<OnSpawn>(
    command: Command,
    policy: &ProcessPolicy,
    cancel: &CancellationToken,
    on_spawn: OnSpawn,
) -> Result<ProcessOutcome, SupervisedRunError>
where
    OnSpawn: FnOnce(u32, bool) -> io::Result<()>,
{
    run_supervised_core(
        command,
        policy,
        cancel,
        StreamDrainer::spawn,
        StreamDrainer::spawn,
        PlatformSupervisor::try_wait,
        on_spawn,
    )
}

struct ArmedSupervisor {
    supervisor: PlatformSupervisor,
    reap_grace: Duration,
    armed: bool,
}

impl ArmedSupervisor {
    fn new(supervisor: PlatformSupervisor, reap_grace: Duration) -> Self {
        Self {
            supervisor,
            reap_grace,
            armed: true,
        }
    }

    fn supervisor_mut(&mut self) -> &mut PlatformSupervisor {
        &mut self.supervisor
    }

    fn disarm(&mut self) -> &mut PlatformSupervisor {
        self.armed = false;
        &mut self.supervisor
    }

    fn abort_and_reap(&mut self, grace_period: Duration, reap_grace: Duration) {
        self.armed = false;
        drop(self.supervisor.child_mut().stdout.take());
        drop(self.supervisor.child_mut().stderr.take());
        let _ = self.supervisor.terminate_and_reap(grace_period, reap_grace);
    }
}

impl Drop for ArmedSupervisor {
    fn drop(&mut self) {
        if self.armed {
            drop(self.supervisor.child_mut().stdout.take());
            drop(self.supervisor.child_mut().stderr.take());
            let _ = self
                .supervisor
                .terminate_and_reap(Duration::ZERO, self.reap_grace);
        }
    }
}

fn run_supervised_with<OutSpawn, ErrSpawn, WaitFn>(
    command: Command,
    policy: &ProcessPolicy,
    cancel: &CancellationToken,
    spawn_stdout: OutSpawn,
    spawn_stderr: ErrSpawn,
    try_wait: WaitFn,
) -> io::Result<ProcessOutcome>
where
    OutSpawn:
        FnMut(std::process::ChildStdout, usize, Arc<StreamMonitor>) -> io::Result<StreamDrainer>,
    ErrSpawn:
        FnMut(std::process::ChildStderr, usize, Arc<StreamMonitor>) -> io::Result<StreamDrainer>,
    WaitFn: FnMut(&mut PlatformSupervisor) -> io::Result<Option<ExitStatus>>,
{
    run_supervised_core(
        command,
        policy,
        cancel,
        spawn_stdout,
        spawn_stderr,
        try_wait,
        |_, _| Ok(()),
    )
    .map_err(SupervisedRunError::into_io)
}

fn run_supervised_core<OutSpawn, ErrSpawn, WaitFn, OnSpawn>(
    mut command: Command,
    policy: &ProcessPolicy,
    cancel: &CancellationToken,
    mut spawn_stdout: OutSpawn,
    mut spawn_stderr: ErrSpawn,
    mut try_wait: WaitFn,
    on_spawn: OnSpawn,
) -> Result<ProcessOutcome, SupervisedRunError>
where
    OutSpawn:
        FnMut(std::process::ChildStdout, usize, Arc<StreamMonitor>) -> io::Result<StreamDrainer>,
    ErrSpawn:
        FnMut(std::process::ChildStderr, usize, Arc<StreamMonitor>) -> io::Result<StreamDrainer>,
    WaitFn: FnMut(&mut PlatformSupervisor) -> io::Result<Option<ExitStatus>>,
    OnSpawn: FnOnce(u32, bool) -> io::Result<()>,
{
    let mut state = ProcessStateMachine::new();
    let started_at = SystemTime::now();

    if cancel.is_cancelled() {
        let _ = state.apply(ProcessEvent::Cancel);
        return Ok(ProcessOutcome {
            pid: None,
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
            tracked_tree: None,
        });
    }

    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let supervisor = match PlatformSupervisor::spawn(command, *policy) {
        Ok(supervisor) => supervisor,
        Err(SpawnError::NotSpawned(error)) => return Err(SupervisedRunError::SpawnFailed(error)),
        Err(SpawnError::AfterSpawn(error)) => {
            return Err(SupervisedRunError::PostSpawnFailed(error));
        }
    };
    let actually_contained = supervisor.is_contained();
    let mut guard = ArmedSupervisor::new(supervisor, policy.reap_grace());
    let child_pid = guard.supervisor_mut().child_mut().id();
    let pid = Some(child_pid);
    let _ = state.apply(ProcessEvent::Start);

    if let Err(error) = on_spawn(child_pid, actually_contained) {
        guard.abort_and_reap(policy.grace_period(), policy.reap_grace());
        return Err(SupervisedRunError::PostSpawnFailed(error));
    }

    let started = Instant::now();
    let monitor = Arc::new(StreamMonitor::new(started));

    let stdout_drainer = match guard
        .supervisor_mut()
        .child_mut()
        .stdout
        .take()
        .map(|pipe| spawn_stdout(pipe, policy.max_stdout_bytes(), Arc::clone(&monitor)))
        .transpose()
    {
        Ok(drainer) => drainer,
        Err(error) => {
            guard.abort_and_reap(policy.grace_period(), policy.reap_grace());
            return Err(SupervisedRunError::PostSpawnFailed(error));
        }
    };
    let stderr_drainer = match guard
        .supervisor_mut()
        .child_mut()
        .stderr
        .take()
        .map(|pipe| spawn_stderr(pipe, policy.max_stderr_bytes(), Arc::clone(&monitor)))
        .transpose()
    {
        Ok(drainer) => drainer,
        Err(error) => {
            guard.abort_and_reap(policy.grace_period(), policy.reap_grace());
            let _ = StreamDrainer::finish_pair(stdout_drainer, None, policy.reap_grace());
            return Err(SupervisedRunError::PostSpawnFailed(error));
        }
    };

    let total_deadline = policy
        .total_deadline()
        .and_then(|limit| started.checked_add(limit));
    let mut exit_status: Option<ExitStatus> = None;
    let reason = loop {
        let polled = match try_wait(guard.supervisor_mut()) {
            Ok(polled) => polled,
            Err(error) => {
                guard.abort_and_reap(policy.grace_period(), policy.reap_grace());
                let _ =
                    StreamDrainer::finish_pair(stdout_drainer, stderr_drainer, policy.reap_grace());
                return Err(SupervisedRunError::PostSpawnFailed(error));
            }
        };
        if let Some(status) = polled {
            if cancel.is_cancelled() {
                let _ = state.apply(ProcessEvent::Cancel);
                exit_status = Some(status);
                let _ = state.apply(ProcessEvent::Exit {
                    code: status.code(),
                });
                break TerminationReason::Cancelled;
            }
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

    let supervisor = guard.disarm();
    let cleanup = if exit_status.is_some() {
        supervisor.verify_after_exit(exit_status, policy.grace_period(), policy.reap_grace())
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

    let (stdout, stderr) =
        StreamDrainer::finish_pair(stdout_drainer, stderr_drainer, policy.reap_grace());
    let streams_drained = stdout.eof_reached() && stderr.eof_reached();
    let streams_healthy = !stdout.read_failed()
        && !stderr.read_failed()
        && stdout.reader_joined()
        && stderr.reader_joined();
    let breakaway_excused = breakaway_excuses_undrained_streams(policy, &cleanup, &stdout, &stderr);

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
    let _ = state.apply(ProcessEvent::Reap {
        descendants: final_descendants,
        contained,
    });

    Ok(ProcessOutcome {
        pid,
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
        tracked_tree: cleanup.tracked_tree,
    })
}

fn breakaway_excuses_undrained_streams(
    policy: &ProcessPolicy,
    cleanup: &CleanupReport,
    stdout: &StreamCapture,
    stderr: &StreamCapture,
) -> bool {
    cfg!(windows)
        && policy.containment() == ContainmentMode::Isolated
        && policy.allow_breakaway()
        && cleanup.proof == TerminationProof::Complete
        && cleanup.descendants == DescendantState::AccountedFor
        && !stdout.read_failed()
        && !stderr.read_failed()
        && stdout.reader_joined()
        && stderr.reader_joined()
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
    breakaway_excused: bool,
) -> (TerminationReason, TerminationProof) {
    let truncated = stdout.truncated() || stderr.truncated();
    let final_reason = if truncated && reason == TerminationReason::Exited {
        TerminationReason::OutputLimitExceeded
    } else {
        reason
    };

    let streams_healthy = !stdout.read_failed()
        && !stderr.read_failed()
        && stdout.reader_joined()
        && stderr.reader_joined();

    let final_proof = match cleanup.proof {
        TerminationProof::Incomplete { reason } => TerminationProof::Incomplete { reason },
        TerminationProof::Complete if truncated && exit_status.is_none() => {
            TerminationProof::Incomplete {
                reason: IncompleteReason::OutputTruncatedWithoutExit,
            }
        }
        TerminationProof::Complete if !streams_healthy => TerminationProof::Incomplete {
            reason: IncompleteReason::InspectionFailed,
        },
        TerminationProof::Complete if !streams_drained && !breakaway_excused => {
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
    fn spawn(mut command: Command, _policy: ProcessPolicy) -> Result<Self, SpawnError> {
        let child = command.spawn().map_err(SpawnError::NotSpawned)?;
        Ok(Self { child })
    }

    fn is_contained(&self) -> bool {
        false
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
        _grace_period: Duration,
        _reap_grace: Duration,
    ) -> CleanupReport {
        CleanupReport {
            status,
            descendants: DescendantState::Unknown,
            proof: TerminationProof::Incomplete {
                reason: IncompleteReason::UnsupportedContainment,
            },
            tracked_tree: None,
        }
    }

    fn terminate_and_reap(&mut self, grace: Duration, reap_grace: Duration) -> CleanupReport {
        let mut status = poll_child_until(&mut self.child, grace);
        if status.is_none() {
            let _ = self.child.kill();
            status = poll_child_until(&mut self.child, reap_grace);
        }
        CleanupReport {
            status,
            descendants: DescendantState::Unknown,
            proof: TerminationProof::Incomplete {
                reason: IncompleteReason::UnsupportedContainment,
            },
            tracked_tree: None,
        }
    }
}

#[cfg(not(any(unix, windows)))]
fn poll_child_until(child: &mut Child, budget: Duration) -> Option<ExitStatus> {
    let started = Instant::now();
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        let remaining = budget.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return child.try_wait().ok().flatten();
        }
        std::thread::sleep(POLL_INTERVAL.min(remaining));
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
            pid: None,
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
            tracked_tree: None,
        };
        assert!(outcome.stdout().truncated());
        assert!(!outcome.is_success());
        assert!(!outcome.terminal_record().is_complete_success());
    }

    #[test]
    fn incomplete_proof_prevents_success_even_with_exit_zero() {
        let now = SystemTime::now();
        let outcome = ProcessOutcome {
            pid: None,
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
            tracked_tree: None,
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
            tracked_tree: None,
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
            tracked_tree: None,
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
            pid: None,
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
            tracked_tree: None,
        };
        assert!(breakaway_outcome.is_success());
        assert!(!breakaway_outcome.stdout().eof_reached());
        assert!(!breakaway_outcome.stdout().is_complete());
        assert!(!breakaway_outcome.streams_complete());
        assert!(!breakaway_outcome.terminal_record().stdout_eof_reached());
        assert!(breakaway_outcome.terminal_record().stderr_eof_reached());
        assert!(!breakaway_outcome.terminal_record().streams_complete());

        let detached_out =
            StreamCapture::with_status(b"ok\n".to_vec(), false, 3, false, false, false);
        let (_, detached_proof) = finalize_proof(
            TerminationReason::Exited,
            None,
            &detached_out,
            &clean_err,
            &cleanup,
            false,
            true,
        );
        assert_eq!(
            detached_proof,
            TerminationProof::Incomplete {
                reason: IncompleteReason::InspectionFailed,
            }
        );
    }

    #[test]
    fn allow_breakaway_never_excuses_missing_eof_on_non_windows_or_unhealthy_streams() {
        let policy = ProcessPolicy::new().with_allow_breakaway(true);
        let cleanup = CleanupReport {
            status: None,
            descendants: DescendantState::AccountedFor,
            proof: TerminationProof::Complete,
            tracked_tree: None,
        };
        let undrained = StreamCapture::with_eof(b"ok\n".to_vec(), false, 3, false);
        let clean = StreamCapture::empty();

        #[cfg(not(windows))]
        assert!(!breakaway_excuses_undrained_streams(
            &policy, &cleanup, &undrained, &clean
        ));
        #[cfg(windows)]
        assert!(breakaway_excuses_undrained_streams(
            &policy, &cleanup, &undrained, &clean
        ));

        let uncontained = policy.with_containment(ContainmentMode::Uncontained);
        assert!(!breakaway_excuses_undrained_streams(
            &uncontained,
            &cleanup,
            &undrained,
            &clean
        ));

        let read_failed = StreamCapture::with_status(Vec::new(), false, 0, false, true, true);
        assert!(!breakaway_excuses_undrained_streams(
            &policy,
            &cleanup,
            &read_failed,
            &clean
        ));

        let reader_detached = StreamCapture::with_status(Vec::new(), false, 0, false, false, false);
        assert!(!breakaway_excuses_undrained_streams(
            &policy,
            &cleanup,
            &reader_detached,
            &clean
        ));
    }

    const ERROR_FIXTURE_ROLE_ENV: &str = "RUVEK_PROCESS_ERROR_FIXTURE_ROLE";
    const ERROR_FIXTURE_ADDR_ENV: &str = "RUVEK_PROCESS_ERROR_FIXTURE_ADDR";

    #[test]
    fn error_cleanup_fixture_entrypoint() {
        use std::io::Write as _;
        use std::net::TcpStream;

        let Ok(role) = std::env::var(ERROR_FIXTURE_ROLE_ENV) else {
            return;
        };
        let Ok(addr) = std::env::var(ERROR_FIXTURE_ADDR_ENV) else {
            std::process::exit(2);
        };
        if role == "leader" {
            let exe = std::env::current_exe().expect("test binary");
            let mut grandchild = Command::new(exe);
            grandchild
                .args([
                    "--exact",
                    "build::process::tests::error_cleanup_fixture_entrypoint",
                    "--nocapture",
                ])
                .env(ERROR_FIXTURE_ROLE_ENV, "grandchild")
                .env(ERROR_FIXTURE_ADDR_ENV, &addr)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if grandchild.spawn().is_err() {
                std::process::exit(3);
            }
        }
        let Ok(mut stream) = TcpStream::connect(&addr) else {
            std::process::exit(4);
        };
        let pid_bytes = std::process::id().to_be_bytes();
        let _ = stream.write_all(&pid_bytes);
        std::thread::sleep(Duration::from_secs(10));
        std::process::exit(0);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn drainer_and_try_wait_errors_terminate_spawned_tree_and_preserve_primary_error() {
        use std::io::Read as _;
        use std::net::{TcpListener, TcpStream};

        struct TreeCleanupGuard {
            pids: Vec<u32>,
        }

        impl Drop for TreeCleanupGuard {
            fn drop(&mut self) {
                #[cfg(unix)]
                for &pid in &self.pids {
                    if let Ok(pid) = i32::try_from(pid) {
                        let _ = unix::kill_pid(pid, unix::Signal::Kill);
                    }
                }
                #[cfg(not(unix))]
                let _ = &self.pids;
            }
        }

        fn accept_tagged(listener: &TcpListener) -> (TcpStream, u32) {
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        assert!(
                            Instant::now() < deadline,
                            "timed out waiting for tree member"
                        );
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(err) => panic!("accept failed: {err}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buf = [0_u8; 4];
            stream.read_exact(&mut buf).unwrap();
            (stream, u32::from_be_bytes(buf))
        }

        fn assert_eof(mut stream: TcpStream) {
            let mut byte = [0_u8; 1];
            match stream.read(&mut byte) {
                Ok(0) => {}
                Err(err) if err.kind() == io::ErrorKind::ConnectionReset => {}
                other => panic!("expected tree member socket to close, got {other:?}"),
            }
        }

        fn tree_command(addr: &str) -> Command {
            let exe = std::env::current_exe().expect("test binary");
            let mut cmd = Command::new(exe);
            cmd.args([
                "--exact",
                "build::process::tests::error_cleanup_fixture_entrypoint",
                "--nocapture",
            ])
            .env(ERROR_FIXTURE_ROLE_ENV, "leader")
            .env(ERROR_FIXTURE_ADDR_ENV, addr);
            cmd
        }

        fn control_command() -> Command {
            let exe = std::env::current_exe().expect("test binary");
            let mut cmd = Command::new(exe);
            cmd.args([
                "--exact",
                "build::process::tests::cancellation_token_is_idempotent_across_repeated_calls",
            ])
            .env_remove(ERROR_FIXTURE_ROLE_ENV)
            .env_remove(ERROR_FIXTURE_ADDR_ENV);
            cmd
        }

        let policy = ProcessPolicy::new()
            .with_grace_period(Duration::from_millis(50))
            .with_reap_grace(Duration::from_millis(500));

        // 1. Failure creating stderr drainer after child + stdout drainer already started.
        {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let mut cleanup_guard = TreeCleanupGuard { pids: Vec::new() };
            let mut sockets = Vec::new();

            let error = run_supervised_with(
                tree_command(&addr),
                &policy,
                &CancellationToken::new(),
                StreamDrainer::spawn,
                |_pipe, _max_bytes, _monitor| {
                    let (s1, p1) = accept_tagged(&listener);
                    let (s2, p2) = accept_tagged(&listener);
                    cleanup_guard.pids.extend([p1, p2]);
                    sockets.extend([s1, s2]);
                    Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "injected stderr drainer failure",
                    ))
                },
                PlatformSupervisor::try_wait,
            )
            .unwrap_err();

            assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
            assert!(
                error
                    .to_string()
                    .contains("injected stderr drainer failure")
            );
            for stream in sockets {
                assert_eof(stream);
            }
            #[cfg(unix)]
            for &pid in &cleanup_guard.pids {
                if let Ok(pid) = i32::try_from(pid) {
                    assert!(
                        !unix::process_alive(pid),
                        "process {pid} survived drainer setup error"
                    );
                }
            }
            cleanup_guard.pids.clear();
        }

        // 2. Failure in `try_wait` after both child and grandchild are live.
        {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let mut cleanup_guard = TreeCleanupGuard { pids: Vec::new() };
            let mut sockets = Vec::new();

            let error = run_supervised_with(
                tree_command(&addr),
                &policy,
                &CancellationToken::new(),
                StreamDrainer::spawn,
                StreamDrainer::spawn,
                |_sup| {
                    let (s1, p1) = accept_tagged(&listener);
                    let (s2, p2) = accept_tagged(&listener);
                    cleanup_guard.pids.extend([p1, p2]);
                    sockets.extend([s1, s2]);
                    Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "injected try_wait failure",
                    ))
                },
            )
            .unwrap_err();

            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(error.to_string().contains("injected try_wait failure"));
            for stream in sockets {
                assert_eof(stream);
            }
            #[cfg(unix)]
            for &pid in &cleanup_guard.pids {
                if let Ok(pid) = i32::try_from(pid) {
                    assert!(
                        !unix::process_alive(pid),
                        "process {pid} survived try_wait error"
                    );
                }
            }
            cleanup_guard.pids.clear();
        }

        // 3. Control verification right after both error-cleanup paths.
        let outcome =
            run_supervised(control_command(), &policy, &CancellationToken::new()).unwrap();
        assert!(outcome.is_success());
    }

    #[test]
    fn spawn_error_explicit_conversion_supports_supervised_handle_and_preserves_variants() {
        let not_spawned =
            SpawnError::NotSpawned(io::Error::new(io::ErrorKind::NotFound, "missing binary"));
        assert_eq!(not_spawned.into_io().kind(), io::ErrorKind::NotFound);

        let after_spawn = SpawnError::AfterSpawn(io::Error::new(
            io::ErrorKind::InvalidData,
            "post-spawn failure",
        ));
        assert_eq!(after_spawn.into_io().kind(), io::ErrorKind::InvalidData);

        let missing =
            std::env::temp_dir().join("definitely-missing-ruvek-supervised-handle-binary");
        let Err(err) =
            handle::SupervisedHandle::spawn(Command::new(&missing), ProcessPolicy::new())
        else {
            panic!("missing binary must fail SupervisedHandle::spawn");
        };
        assert_eq!(err.kind(), io::ErrorKind::NotFound);

        let admission_err = run_supervised_with_on_spawn(
            Command::new(&missing),
            &ProcessPolicy::new(),
            &CancellationToken::new(),
            |_, _| Ok(()),
        )
        .expect_err("missing binary must fail run_supervised_with_on_spawn");
        assert!(matches!(
            admission_err,
            SupervisedRunError::SpawnFailed(ref inner) if inner.kind() == io::ErrorKind::NotFound
        ));
    }
}
