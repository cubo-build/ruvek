// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Independent completion evidence per target and atomic receipt publication.
//!
//! A success-looking line on stdout or stderr can precede premature exit,
//! truncation, or surviving descendants. This module binds expected targets and
//! invocation identity to independent supervisor start/terminal records (from
//! [`crate::build::process`]) and an independent harness completion signal,
//! committing a [`CompletionReceipt`] atomically only after full coverage.
//!
//! # Per-Target State Machine
//!
//! Each expected target starts in [`TargetPhase::Expected`] and transitions as
//! independent evidence arrives:
//!
//! ```text
//! Expected
//!   ├─ SupervisorStarted ──▶ Started
//!   │                          ├─ SupervisorTerminated (valid) ──▶ SupervisorFinished
//!   │                          │     └─ HarnessSignaled (valid) ──▶ Completed
//!   │                          ├─ HarnessSignaled (valid) ───────▶ HarnessFinished
//!   │                          │     └─ SupervisorTerminated (valid) ──▶ Completed
//!   │                          └─ (if harness signal not required)
//!   │                                SupervisorTerminated (valid) ──▶ Completed
//!   └─ Any invalid / duplicate / stale / truncated / premature / deceptive-zero event
//!        ──▶ Rejected (specific RejectionReason preserved)
//! ```
//!
//! Reordering across distinct targets is permitted, and within a started target
//! the supervisor terminal record and the harness completion signal may arrive
//! in either order. Any event before `SupervisorStarted` is rejected.
//!
//! # Minimum Contract for Test Catalog Integration
//!
//! Higher-level test discovery and routing binds into this module through:
//! - [`TargetId`]: uniquely identifies `(package, TargetKind, name)` so
//!   identical test names in separate targets never collide, and doctests or
//!   custom harnesses stay distinct from standard test targets.
//! - [`ExpectedTarget`]: declares each expected target, whether an independent
//!   harness signal is required, and an optional set of expected test names
//!   (`with_expected_tests`) that must all be accounted for before completion.
//! - [`HarnessSignal`]: carries normalized per-target counts ([`Receipt`]),
//!   completed/ignored/failed test names, libtest corroboration
//!   ([`LibtestCompletion`]), and an explicit `final_sentinel_seen` bit.
//! - [`TargetReceipt`] and [`CompletionReceipt`]: immutable, atomically
//!   published proof records binding invocation identity, Cargo artifacts,
//!   supervisor termination proof, and normalized per-target test outcomes.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use crate::build::process::{
    DescendantState, IncompleteReason, ProcessOutcome, ProcessPhase, TerminalRecord,
    TerminationProof, TerminationReason,
};

pub mod libtest;
pub mod receipt;
pub mod store;

pub use libtest::{Libtest, LibtestCompletion, LibtestTarget, Verification};
pub use receipt::{Receipt, Tally, TestCaseId};
pub use store::{ReceiptStore, StoreError};

/// Unique identity for a single build/test invocation attempt.
///
/// Every supervisor record and harness signal must match the tracker's
/// [`InvocationId`]; mismatched identities are rejected as stale.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InvocationId(String);

impl InvocationId {
    /// Creates a new invocation identifier, returning `None` if `raw` is empty
    /// or whitespace-only.
    #[must_use]
    pub fn new(raw: impl Into<String>) -> Option<Self> {
        let raw = raw.into();
        if raw.trim().is_empty() {
            return None;
        }
        Some(Self(raw))
    }

    /// Underlying identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for InvocationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Kind of Cargo target covered by a completion proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum TargetKind {
    Lib,
    Bin,
    IntegrationTest,
    Example,
    Bench,
    Doctest,
    CustomHarness,
}

impl fmt::Display for TargetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Lib => "lib",
            Self::Bin => "bin",
            Self::IntegrationTest => "test",
            Self::Example => "example",
            Self::Bench => "bench",
            Self::Doctest => "doctest",
            Self::CustomHarness => "custom",
        };
        f.write_str(label)
    }
}

/// Stable target identity keyed by package, target kind, and target name.
///
/// Duplicate test names in different targets remain distinct because each
/// target carries its own [`TargetId`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TargetId {
    package: String,
    kind: TargetKind,
    name: String,
}

impl TargetId {
    /// Creates a new target identifier.
    #[must_use]
    pub fn new(package: impl Into<String>, kind: TargetKind, name: impl Into<String>) -> Self {
        Self {
            package: package.into(),
            kind,
            name: name.into(),
        }
    }

    /// Package name owning this target.
    #[must_use]
    pub fn package(&self) -> &str {
        &self.package
    }

    /// Target kind.
    #[must_use]
    pub fn kind(&self) -> TargetKind {
        self.kind
    }

    /// Target name within the package.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl fmt::Display for TargetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}::{}/{}", self.package, self.kind, self.name)
    }
}

/// Cargo artifact metadata bound to an expected target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactRecord {
    target: TargetId,
    executable: Option<PathBuf>,
    fresh: bool,
    has_doctests: bool,
}

impl ArtifactRecord {
    /// Creates a Cargo artifact record for `target`.
    #[must_use]
    pub fn new(
        target: TargetId,
        executable: Option<PathBuf>,
        fresh: bool,
        has_doctests: bool,
    ) -> Self {
        Self {
            target,
            executable,
            fresh,
            has_doctests,
        }
    }

    /// Target this artifact belongs to.
    #[must_use]
    pub fn target(&self) -> &TargetId {
        &self.target
    }

    /// Compiled test or binary executable path, if Cargo emitted one.
    #[must_use]
    pub fn executable(&self) -> Option<&Path> {
        self.executable.as_deref()
    }

    /// Whether Cargo reported the artifact as fresh.
    #[must_use]
    pub fn is_fresh(&self) -> bool {
        self.fresh
    }

    /// Whether the target's package exposes doctests.
    #[must_use]
    pub fn has_doctests(&self) -> bool {
        self.has_doctests
    }
}

/// Declaration of a target expected to complete within an invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedTarget {
    target: TargetId,
    require_harness_signal: bool,
    expected_tests: Option<BTreeSet<String>>,
    allow_zero_executed: bool,
}

impl ExpectedTarget {
    /// Declares a test target requiring an independent harness completion signal
    /// and at least one executed test.
    #[must_use]
    pub fn test(target: TargetId) -> Self {
        Self {
            target,
            require_harness_signal: true,
            expected_tests: None,
            allow_zero_executed: false,
        }
    }

    /// Declares a target that completes on supervisor exit/reap alone without a
    /// separate test harness signal.
    #[must_use]
    pub fn supervisor_only(target: TargetId) -> Self {
        Self {
            target,
            require_harness_signal: false,
            expected_tests: None,
            allow_zero_executed: true,
        }
    }

    /// Binds an explicit set of expected test names (catalog contract hook).
    #[must_use]
    pub fn with_expected_tests<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.expected_tests = Some(names.into_iter().map(Into::into).collect());
        self
    }

    /// Controls whether zero executed tests is permitted for this target.
    #[must_use]
    pub fn with_allow_zero_executed(mut self, allow: bool) -> Self {
        self.allow_zero_executed = allow;
        self
    }

    /// Target identity.
    #[must_use]
    pub fn target(&self) -> &TargetId {
        &self.target
    }

    /// Whether an independent harness completion signal is required.
    #[must_use]
    pub fn requires_harness_signal(&self) -> bool {
        self.require_harness_signal
    }

    /// Expected test names, if supplied by a test catalog.
    #[must_use]
    pub fn expected_tests(&self) -> Option<&BTreeSet<String>> {
        self.expected_tests.as_ref()
    }

    /// Whether zero executed tests is allowed.
    #[must_use]
    pub fn allows_zero_executed(&self) -> bool {
        self.allow_zero_executed
    }
}

/// Terminal supervisor evidence extracted from [`ProcessOutcome`].
///
/// Consumes [`crate::build::process`] types directly without reimplementing
/// process supervision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SupervisorTerminal {
    reason: TerminationReason,
    exit_code: Option<i32>,
    stdout_truncated: bool,
    stderr_truncated: bool,
    descendant_state: DescendantState,
    proof: TerminationProof,
    final_phase: ProcessPhase,
}

impl SupervisorTerminal {
    /// Extracts terminal supervisor evidence directly from a [`ProcessOutcome`].
    #[must_use]
    pub fn from_outcome(outcome: &ProcessOutcome) -> Self {
        let final_phase = outcome
            .transitions()
            .last()
            .map_or(ProcessPhase::Pending, |transition| transition.to());
        Self::from_terminal_record(outcome.terminal_record(), final_phase)
    }

    /// Extracts terminal supervisor evidence directly from a supervisor [`TerminalRecord`].
    #[must_use]
    pub fn from_terminal_record(record: TerminalRecord, final_phase: ProcessPhase) -> Self {
        Self {
            reason: record.reason(),
            exit_code: record.exit_code(),
            stdout_truncated: record.stdout_truncated() || !record.stdout_eof_reached(),
            stderr_truncated: record.stderr_truncated() || !record.stderr_eof_reached(),
            descendant_state: record.descendant_state(),
            proof: record.proof(),
            final_phase,
        }
    }

    /// Constructs a clean, reaped supervisor exit with `exit_code`.
    #[must_use]
    pub fn clean_exit(exit_code: i32) -> Self {
        Self {
            reason: TerminationReason::Exited,
            exit_code: Some(exit_code),
            stdout_truncated: false,
            stderr_truncated: false,
            descendant_state: DescendantState::AccountedFor,
            proof: TerminationProof::Complete,
            final_phase: ProcessPhase::Reaped,
        }
    }

    /// Overrides the termination reason.
    #[must_use]
    pub fn with_reason(mut self, reason: TerminationReason) -> Self {
        self.reason = reason;
        self
    }

    /// Overrides the child exit code.
    #[must_use]
    pub fn with_exit_code(mut self, exit_code: Option<i32>) -> Self {
        self.exit_code = exit_code;
        self
    }

    /// Overrides stream truncation markers.
    #[must_use]
    pub fn with_truncated(mut self, stdout: bool, stderr: bool) -> Self {
        self.stdout_truncated = stdout;
        self.stderr_truncated = stderr;
        self
    }

    /// Overrides the descendant cleanup state.
    #[must_use]
    pub fn with_descendant_state(mut self, state: DescendantState) -> Self {
        self.descendant_state = state;
        self
    }

    /// Overrides the supervisor termination proof.
    #[must_use]
    pub fn with_proof(mut self, proof: TerminationProof) -> Self {
        self.proof = proof;
        self
    }

    /// Overrides the final [`ProcessPhase`].
    #[must_use]
    pub fn with_final_phase(mut self, phase: ProcessPhase) -> Self {
        self.final_phase = phase;
        self
    }

    /// Primary reason the supervised process ended.
    #[must_use]
    pub fn reason(&self) -> TerminationReason {
        self.reason
    }

    /// Exit code reported by the direct child, if any.
    #[must_use]
    pub fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    /// Whether either standard output or standard error was truncated.
    #[must_use]
    pub fn is_truncated(&self) -> bool {
        self.stdout_truncated || self.stderr_truncated
    }

    /// Descendant cleanup state reported by the supervisor.
    #[must_use]
    pub fn descendant_state(&self) -> DescendantState {
        self.descendant_state
    }

    /// Termination proof reported by the supervisor.
    #[must_use]
    pub fn proof(&self) -> TerminationProof {
        self.proof
    }

    /// Final [`ProcessPhase`] reached by the supervised process.
    #[must_use]
    pub fn final_phase(&self) -> ProcessPhase {
        self.final_phase
    }
}

/// Independent harness completion signal bound to an invocation and target.
///
/// Printing a success-looking line on stdout is never sufficient on its own:
/// `final_sentinel_seen` must be `true`, `truncated` must be `false`, and
/// `libtest_completion` must be [`LibtestCompletion::Complete`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarnessSignal {
    invocation: InvocationId,
    target: TargetId,
    receipt: Receipt,
    libtest_completion: LibtestCompletion,
    completed_tests: BTreeSet<String>,
    ignored_tests: BTreeSet<String>,
    failed_tests: BTreeSet<String>,
    final_sentinel_seen: bool,
    truncated: bool,
}

impl HarnessSignal {
    /// Builds a harness signal from a corroborated [`Tally`] and
    /// [`LibtestCompletion`], paired with independent sentinel and truncation
    /// flags.
    #[must_use]
    pub fn from_libtest(
        invocation: InvocationId,
        target: TargetId,
        tally: &Tally,
        libtest_completion: LibtestCompletion,
        final_sentinel_seen: bool,
        truncated: bool,
    ) -> Self {
        let completed_tests = tally
            .passed_tests
            .iter()
            .map(|id| id.name.clone())
            .collect();
        let ignored_tests = tally
            .ignored_tests
            .iter()
            .map(|id| id.name.clone())
            .collect();
        let failed_tests = tally
            .failed_tests
            .iter()
            .map(|id| id.name.clone())
            .collect();
        Self {
            invocation,
            target,
            receipt: tally.receipt(),
            libtest_completion,
            completed_tests,
            ignored_tests,
            failed_tests,
            final_sentinel_seen,
            truncated,
        }
    }

    /// Builds a harness signal with default empty test sets, complete libtest
    /// status, `final_sentinel_seen = false`, and `truncated = false`.
    ///
    /// Callers must explicitly opt into [`Self::with_final_sentinel`] after
    /// observing the independent terminal signal.
    #[must_use]
    pub fn new(invocation: InvocationId, target: TargetId, receipt: Receipt) -> Self {
        Self {
            invocation,
            target,
            receipt,
            libtest_completion: LibtestCompletion::Complete,
            completed_tests: BTreeSet::new(),
            ignored_tests: BTreeSet::new(),
            failed_tests: BTreeSet::new(),
            final_sentinel_seen: false,
            truncated: false,
        }
    }

    /// Sets the libtest corroboration status.
    #[must_use]
    pub fn with_libtest_completion(mut self, completion: LibtestCompletion) -> Self {
        self.libtest_completion = completion;
        self
    }

    /// Sets the passed test names observed in this target.
    #[must_use]
    pub fn with_completed_tests<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.completed_tests = names.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the ignored test names observed in this target.
    #[must_use]
    pub fn with_ignored_tests<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.ignored_tests = names.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the failed test names observed in this target.
    #[must_use]
    pub fn with_failed_tests<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.failed_tests = names.into_iter().map(Into::into).collect();
        self
    }

    /// Marks whether the independent terminal sentinel was observed.
    #[must_use]
    pub fn with_final_sentinel(mut self, seen: bool) -> Self {
        self.final_sentinel_seen = seen;
        self
    }

    /// Marks whether the signal stream was truncated.
    #[must_use]
    pub fn with_truncated(mut self, truncated: bool) -> Self {
        self.truncated = truncated;
        self
    }

    /// Invocation identity carried by this signal.
    #[must_use]
    pub fn invocation(&self) -> &InvocationId {
        &self.invocation
    }

    /// Target identity carried by this signal.
    #[must_use]
    pub fn target(&self) -> &TargetId {
        &self.target
    }

    /// Test-count receipt carried by this signal.
    #[must_use]
    pub fn receipt(&self) -> Receipt {
        self.receipt
    }

    /// Libtest corroboration status.
    #[must_use]
    pub fn libtest_completion(&self) -> &LibtestCompletion {
        &self.libtest_completion
    }

    /// Whether the independent terminal sentinel was observed.
    #[must_use]
    pub fn final_sentinel_seen(&self) -> bool {
        self.final_sentinel_seen
    }

    /// Whether the signal stream was truncated.
    #[must_use]
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }
}

/// Lifecycle phase of one expected target inside [`CompletionTracker`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TargetPhase {
    Expected,
    Started,
    SupervisorFinished,
    HarnessFinished,
    Completed,
    Rejected,
}

/// Event kind applied to a target in [`CompletionTracker`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TargetEventKind {
    ArtifactBound,
    SupervisorStarted,
    SupervisorTerminated,
    HarnessSignaled,
}

/// One recorded state transition for a target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetTransition {
    target: TargetId,
    from: TargetPhase,
    event: TargetEventKind,
    to: TargetPhase,
}

impl TargetTransition {
    /// Target that transitioned.
    #[must_use]
    pub fn target(&self) -> &TargetId {
        &self.target
    }

    /// Phase before the event.
    #[must_use]
    pub fn from(&self) -> TargetPhase {
        self.from
    }

    /// Event that caused the transition.
    #[must_use]
    pub fn event(&self) -> TargetEventKind {
        self.event
    }

    /// Phase after the event.
    #[must_use]
    pub fn to(&self) -> TargetPhase {
        self.to
    }
}

/// Specific reason a completion proof was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RejectionReason {
    /// Tracker was constructed without any expected targets.
    EmptyExpectedTargets,
    /// Same expected target was declared more than once.
    DuplicateExpectedTarget { target: TargetId },
    /// Event or signal belonged to a different invocation identity.
    StaleInvocation {
        expected: InvocationId,
        observed: InvocationId,
    },
    /// Event or signal referenced a target not in the expected set.
    UnexpectedTarget { target: TargetId },
    /// Supervisor start was recorded more than once for a target.
    DuplicateStart { target: TargetId },
    /// Supervisor terminal outcome was recorded more than once for a target.
    DuplicateCompletion { target: TargetId },
    /// Harness completion signal was recorded more than once for a target.
    DuplicateSignal { target: TargetId },
    /// Terminal or harness event arrived before supervisor start.
    MissingStart {
        target: TargetId,
        event: TargetEventKind,
    },
    /// Expected target never started or completed.
    MissingTarget { target: TargetId },
    /// Target started but never received a supervisor terminal record.
    MissingSupervisorOutcome { target: TargetId },
    /// Target required a harness signal that never arrived.
    MissingHarnessSignal { target: TargetId },
    /// Stream capture or harness signal was truncated.
    TruncatedOutput { target: TargetId, detail: String },
    /// Process or harness exited before emitting its independent final sentinel.
    PrematureExit { target: TargetId, detail: String },
    /// Process exited with status 0 while missing required completion evidence.
    DeceptiveZeroExit { target: TargetId, detail: String },
    /// Supervisor could not prove clean termination or descendant cleanup.
    IncompleteTermination {
        target: TargetId,
        reason: Option<IncompleteReason>,
        descendants: DescendantState,
    },
    /// Supervised process exited non-zero or terminated abnormally.
    NonZeroOrAbnormalExit {
        target: TargetId,
        reason: TerminationReason,
        exit_code: Option<i32>,
    },
    /// Libtest corroboration reported incomplete output.
    IncompleteHarness { target: TargetId, detail: String },
    /// Libtest corroboration marked the run uncacheable (e.g., obscured output).
    UncacheableHarness { target: TargetId, detail: String },
    /// Target reported one or more failed tests.
    TargetFailed { target: TargetId, failed: u64 },
    /// Catalog-declared tests were missing from the harness signal.
    MissingExpectedTests {
        target: TargetId,
        missing: BTreeSet<String>,
    },
}

impl fmt::Display for RejectionReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyExpectedTargets => write!(f, "no expected targets declared for invocation"),
            Self::DuplicateExpectedTarget { target } => {
                write!(f, "duplicate expected target '{target}'")
            }
            Self::StaleInvocation { expected, observed } => {
                write!(f, "stale invocation '{observed}': expected '{expected}'")
            }
            Self::UnexpectedTarget { target } => write!(f, "unexpected target '{target}'"),
            Self::DuplicateStart { target } => {
                write!(f, "duplicate supervisor start for target '{target}'")
            }
            Self::DuplicateCompletion { target } => {
                write!(f, "duplicate supervisor completion for target '{target}'")
            }
            Self::DuplicateSignal { target } => {
                write!(f, "duplicate harness signal for target '{target}'")
            }
            Self::MissingStart { target, event } => write!(
                f,
                "target '{target}' received {event:?} before supervisor start"
            ),
            Self::MissingTarget { target } => write!(f, "missing expected target '{target}'"),
            Self::MissingSupervisorOutcome { target } => {
                write!(f, "target '{target}' missing supervisor terminal record")
            }
            Self::MissingHarnessSignal { target } => {
                write!(f, "target '{target}' missing independent harness signal")
            }
            Self::TruncatedOutput { target, detail } => {
                write!(f, "target '{target}' output truncated: {detail}")
            }
            Self::PrematureExit { target, detail } => {
                write!(f, "target '{target}' exited prematurely: {detail}")
            }
            Self::DeceptiveZeroExit { target, detail } => {
                write!(f, "target '{target}' deceptive zero exit: {detail}")
            }
            Self::IncompleteTermination {
                target,
                reason,
                descendants,
            } => write!(
                f,
                "target '{target}' incomplete termination (reason={reason:?}, descendants={descendants:?})"
            ),
            Self::NonZeroOrAbnormalExit {
                target,
                reason,
                exit_code,
            } => write!(
                f,
                "target '{target}' exited abnormally (reason={reason:?}, exit_code={exit_code:?})"
            ),
            Self::IncompleteHarness { target, detail } => {
                write!(f, "target '{target}' incomplete harness output: {detail}")
            }
            Self::UncacheableHarness { target, detail } => {
                write!(f, "target '{target}' uncacheable harness output: {detail}")
            }
            Self::TargetFailed { target, failed } => {
                write!(f, "target '{target}' reported {failed} failed tests")
            }
            Self::MissingExpectedTests { target, missing } => {
                write!(f, "target '{target}' missing expected tests: {missing:?}")
            }
        }
    }
}

/// Complete rejection report returned when an invocation cannot be finalized.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletionRejection {
    invocation: InvocationId,
    reasons: Vec<RejectionReason>,
    transitions: Vec<TargetTransition>,
}

impl CompletionRejection {
    /// Invocation identity that was rejected.
    #[must_use]
    pub fn invocation(&self) -> &InvocationId {
        &self.invocation
    }

    /// Primary rejection reason (the first recorded reason).
    #[must_use]
    pub fn primary(&self) -> &RejectionReason {
        &self.reasons[0]
    }

    /// All recorded rejection reasons in order.
    #[must_use]
    pub fn reasons(&self) -> &[RejectionReason] {
        &self.reasons
    }

    /// Recorded target transitions up to finalization.
    #[must_use]
    pub fn transitions(&self) -> &[TargetTransition] {
        &self.transitions
    }
}

impl fmt::Display for CompletionRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invocation '{}' rejected: {}",
            self.invocation, self.reasons[0]
        )
    }
}

impl std::error::Error for CompletionRejection {}

/// Error returned by [`CompletionTracker::commit`].
#[derive(Debug)]
pub enum CommitError {
    /// Completion proof failed validation; nothing was written to the store.
    Rejected(CompletionRejection),
    /// Atomic persistence failed after validation succeeded.
    Store(StoreError),
}

impl fmt::Display for CommitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(rejection) => write!(f, "{rejection}"),
            Self::Store(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for CommitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Rejected(rejection) => Some(rejection),
            Self::Store(error) => Some(error),
        }
    }
}

/// Verified completion evidence for a single target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetReceipt {
    target: TargetId,
    invocation: InvocationId,
    artifact: Option<ArtifactRecord>,
    receipt: Receipt,
    completed_tests: BTreeSet<String>,
    ignored_tests: BTreeSet<String>,
    failed_tests: BTreeSet<String>,
    exit_code: i32,
    proof: TerminationProof,
    descendant_state: DescendantState,
}

pub(super) struct TargetReceiptInit {
    pub(super) target: TargetId,
    pub(super) invocation: InvocationId,
    pub(super) artifact: Option<ArtifactRecord>,
    pub(super) receipt: Receipt,
    pub(super) completed_tests: BTreeSet<String>,
    pub(super) ignored_tests: BTreeSet<String>,
    pub(super) failed_tests: BTreeSet<String>,
    pub(super) exit_code: i32,
    pub(super) proof: TerminationProof,
    pub(super) descendant_state: DescendantState,
}

impl TargetReceipt {
    pub(super) fn from_parts(init: TargetReceiptInit) -> Self {
        Self {
            target: init.target,
            invocation: init.invocation,
            artifact: init.artifact,
            receipt: init.receipt,
            completed_tests: init.completed_tests,
            ignored_tests: init.ignored_tests,
            failed_tests: init.failed_tests,
            exit_code: init.exit_code,
            proof: init.proof,
            descendant_state: init.descendant_state,
        }
    }

    /// Target covered by this receipt.
    #[must_use]
    pub fn target(&self) -> &TargetId {
        &self.target
    }

    /// Invocation identity that produced this receipt.
    #[must_use]
    pub fn invocation(&self) -> &InvocationId {
        &self.invocation
    }

    /// Cargo artifact bound to this target, if recorded.
    #[must_use]
    pub fn artifact(&self) -> Option<&ArtifactRecord> {
        self.artifact.as_ref()
    }

    /// Test-count receipt for this target.
    #[must_use]
    pub fn receipt(&self) -> Receipt {
        self.receipt
    }

    /// Passing test names observed for this target.
    #[must_use]
    pub fn completed_tests(&self) -> &BTreeSet<String> {
        &self.completed_tests
    }

    /// Ignored test names observed for this target.
    #[must_use]
    pub fn ignored_tests(&self) -> &BTreeSet<String> {
        &self.ignored_tests
    }

    /// Failed test names observed for this target (always empty in committed receipts).
    #[must_use]
    pub fn failed_tests(&self) -> &BTreeSet<String> {
        &self.failed_tests
    }

    /// Process exit code (always `0` in committed receipts).
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        self.exit_code
    }

    /// Supervisor termination proof (always [`TerminationProof::Complete`]).
    #[must_use]
    pub fn proof(&self) -> TerminationProof {
        self.proof
    }

    /// Supervisor descendant accounting (always [`DescendantState::AccountedFor`]).
    #[must_use]
    pub fn descendant_state(&self) -> DescendantState {
        self.descendant_state
    }
}

/// Complete, immutable invocation receipt ready for atomic publication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletionReceipt {
    invocation: InvocationId,
    targets: BTreeMap<TargetId, TargetReceipt>,
    summary: Receipt,
}

impl CompletionReceipt {
    pub(super) fn from_parts(
        invocation: InvocationId,
        targets: BTreeMap<TargetId, TargetReceipt>,
        summary: Receipt,
    ) -> Self {
        Self {
            invocation,
            targets,
            summary,
        }
    }

    /// Invocation identity covered by this receipt.
    #[must_use]
    pub fn invocation(&self) -> &InvocationId {
        &self.invocation
    }

    /// Per-target receipts indexed by [`TargetId`].
    #[must_use]
    pub fn targets(&self) -> &BTreeMap<TargetId, TargetReceipt> {
        &self.targets
    }

    /// Aggregated test-count summary across all targets.
    #[must_use]
    pub fn summary(&self) -> Receipt {
        self.summary
    }
}

struct TargetSlot {
    expected: ExpectedTarget,
    phase: TargetPhase,
    artifact: Option<ArtifactRecord>,
    supervisor: Option<SupervisorTerminal>,
    harness: Option<HarnessSignal>,
    rejection: Option<RejectionReason>,
}

impl TargetSlot {
    fn new(expected: ExpectedTarget) -> Self {
        Self {
            expected,
            phase: TargetPhase::Expected,
            artifact: None,
            supervisor: None,
            harness: None,
            rejection: None,
        }
    }
}

/// Tracks independent completion evidence for all expected targets in one invocation.
pub struct CompletionTracker {
    invocation: InvocationId,
    slots: BTreeMap<TargetId, TargetSlot>,
    transitions: Vec<TargetTransition>,
    rejections: Vec<RejectionReason>,
}

impl CompletionTracker {
    /// Creates a tracker for `invocation` expecting every target in `expected`.
    ///
    /// # Errors
    /// Returns [`CompletionRejection`] if `expected` is empty or contains
    /// duplicate [`TargetId`] entries.
    pub fn new<I>(invocation: InvocationId, expected: I) -> Result<Self, CompletionRejection>
    where
        I: IntoIterator<Item = ExpectedTarget>,
    {
        let mut slots = BTreeMap::new();
        for item in expected {
            let target = item.target().clone();
            if slots.contains_key(&target) {
                return Err(CompletionRejection {
                    invocation,
                    reasons: vec![RejectionReason::DuplicateExpectedTarget { target }],
                    transitions: Vec::new(),
                });
            }
            slots.insert(target, TargetSlot::new(item));
        }
        if slots.is_empty() {
            return Err(CompletionRejection {
                invocation,
                reasons: vec![RejectionReason::EmptyExpectedTargets],
                transitions: Vec::new(),
            });
        }
        Ok(Self {
            invocation,
            slots,
            transitions: Vec::new(),
            rejections: Vec::new(),
        })
    }

    /// Invocation identity tracked by this instance.
    #[must_use]
    pub fn invocation(&self) -> &InvocationId {
        &self.invocation
    }

    /// Current lifecycle phase for `target`, if it is in the expected set.
    #[must_use]
    pub fn phase(&self, target: &TargetId) -> Option<TargetPhase> {
        self.slots.get(target).map(|slot| slot.phase)
    }

    /// Ordered history of target transitions recorded so far.
    #[must_use]
    pub fn transitions(&self) -> &[TargetTransition] {
        &self.transitions
    }

    /// All rejection reasons observed so far.
    #[must_use]
    pub fn rejections(&self) -> &[RejectionReason] {
        &self.rejections
    }

    /// Binds a Cargo [`ArtifactRecord`] to its expected target.
    ///
    /// # Errors
    /// Rejects stale invocations and unexpected targets.
    pub fn record_artifact(
        &mut self,
        invocation: &InvocationId,
        artifact: ArtifactRecord,
    ) -> Result<(), RejectionReason> {
        self.check_invocation(invocation)?;
        let target = artifact.target().clone();
        let Some(slot) = self.slots.get_mut(&target) else {
            let reason = RejectionReason::UnexpectedTarget { target };
            self.rejections.push(reason.clone());
            return Err(reason);
        };
        let from = slot.phase;
        slot.artifact = Some(artifact);
        self.transitions.push(TargetTransition {
            target,
            from,
            event: TargetEventKind::ArtifactBound,
            to: from,
        });
        Ok(())
    }

    /// Records that the supervisor started executing `target`.
    ///
    /// # Errors
    /// Rejects stale invocations, unexpected targets, and duplicate starts.
    pub fn record_supervisor_start(
        &mut self,
        invocation: &InvocationId,
        target: &TargetId,
    ) -> Result<TargetTransition, RejectionReason> {
        self.check_invocation(invocation)?;
        let Some(slot) = self.slots.get_mut(target) else {
            let reason = RejectionReason::UnexpectedTarget {
                target: target.clone(),
            };
            self.rejections.push(reason.clone());
            return Err(reason);
        };
        if slot.phase != TargetPhase::Expected {
            let reason = RejectionReason::DuplicateStart {
                target: target.clone(),
            };
            return Err(self.reject_target(target, TargetEventKind::SupervisorStarted, reason));
        }
        let transition = TargetTransition {
            target: target.clone(),
            from: slot.phase,
            event: TargetEventKind::SupervisorStarted,
            to: TargetPhase::Started,
        };
        slot.phase = TargetPhase::Started;
        self.transitions.push(transition.clone());
        Ok(transition)
    }

    /// Records supervisor termination directly from a [`ProcessOutcome`].
    ///
    /// # Errors
    /// Returns the specific [`RejectionReason`] if the outcome is stale,
    /// unexpected, unstarted, duplicate, truncated, incomplete, or non-zero.
    pub fn record_supervisor_outcome(
        &mut self,
        invocation: &InvocationId,
        target: &TargetId,
        outcome: &ProcessOutcome,
    ) -> Result<TargetTransition, RejectionReason> {
        self.record_supervisor_terminal(
            invocation,
            target,
            SupervisorTerminal::from_outcome(outcome),
        )
    }

    /// Records supervisor termination from [`SupervisorTerminal`].
    ///
    /// # Errors
    /// Returns the specific [`RejectionReason`] if validation fails.
    pub fn record_supervisor_terminal(
        &mut self,
        invocation: &InvocationId,
        target: &TargetId,
        terminal: SupervisorTerminal,
    ) -> Result<TargetTransition, RejectionReason> {
        self.check_invocation(invocation)?;
        let Some(slot) = self.slots.get(target) else {
            let reason = RejectionReason::UnexpectedTarget {
                target: target.clone(),
            };
            self.rejections.push(reason.clone());
            return Err(reason);
        };
        if slot.phase == TargetPhase::Expected {
            let reason = RejectionReason::MissingStart {
                target: target.clone(),
                event: TargetEventKind::SupervisorTerminated,
            };
            return Err(self.reject_target(target, TargetEventKind::SupervisorTerminated, reason));
        }
        if slot.supervisor.is_some() {
            let reason = RejectionReason::DuplicateCompletion {
                target: target.clone(),
            };
            return Err(self.reject_target(target, TargetEventKind::SupervisorTerminated, reason));
        }

        if let Err(reason) = validate_supervisor_terminal(target, &terminal) {
            return Err(self.reject_target(target, TargetEventKind::SupervisorTerminated, reason));
        }

        let slot = self
            .slots
            .get_mut(target)
            .expect("target presence already verified");
        slot.supervisor = Some(terminal);
        let from = slot.phase;
        let to = match from {
            TargetPhase::Rejected => TargetPhase::Rejected,
            TargetPhase::HarnessFinished => TargetPhase::Completed,
            TargetPhase::Started if !slot.expected.requires_harness_signal() => {
                TargetPhase::Completed
            }
            TargetPhase::Started => TargetPhase::SupervisorFinished,
            other => other,
        };
        slot.phase = to;
        let transition = TargetTransition {
            target: target.clone(),
            from,
            event: TargetEventKind::SupervisorTerminated,
            to,
        };
        self.transitions.push(transition.clone());
        Ok(transition)
    }

    /// Records an independent [`HarnessSignal`] for its target.
    ///
    /// # Errors
    /// Returns the specific [`RejectionReason`] if the signal is stale,
    /// unexpected, unstarted, duplicate, truncated, missing its final sentinel,
    /// inconsistent with libtest corroboration, failed, deceptive-zero, or
    /// missing expected catalog tests.
    pub fn record_harness_signal(
        &mut self,
        signal: HarnessSignal,
    ) -> Result<TargetTransition, RejectionReason> {
        self.check_invocation(&signal.invocation)?;
        let target = signal.target.clone();
        let Some(slot) = self.slots.get(&target) else {
            let reason = RejectionReason::UnexpectedTarget { target };
            self.rejections.push(reason.clone());
            return Err(reason);
        };
        if slot.phase == TargetPhase::Expected {
            let reason = RejectionReason::MissingStart {
                target: target.clone(),
                event: TargetEventKind::HarnessSignaled,
            };
            return Err(self.reject_target(&target, TargetEventKind::HarnessSignaled, reason));
        }
        if slot.harness.is_some() {
            let reason = RejectionReason::DuplicateSignal {
                target: target.clone(),
            };
            return Err(self.reject_target(&target, TargetEventKind::HarnessSignaled, reason));
        }

        if let Err(reason) = validate_harness_signal(&slot.expected, &signal) {
            return Err(self.reject_target(&target, TargetEventKind::HarnessSignaled, reason));
        }

        let slot = self
            .slots
            .get_mut(&target)
            .expect("target presence already verified");
        slot.harness = Some(signal);
        let from = slot.phase;
        let to = match from {
            TargetPhase::Rejected => TargetPhase::Rejected,
            TargetPhase::SupervisorFinished => TargetPhase::Completed,
            TargetPhase::Started => TargetPhase::HarnessFinished,
            other => other,
        };
        slot.phase = to;
        let transition = TargetTransition {
            target,
            from,
            event: TargetEventKind::HarnessSignaled,
            to,
        };
        self.transitions.push(transition.clone());
        Ok(transition)
    }

    /// Validates full coverage across every expected target and produces a
    /// [`CompletionReceipt`].
    ///
    /// # Errors
    /// Returns [`CompletionRejection`] preserving all specific rejection
    /// reasons if any target is missing, incomplete, or previously rejected.
    pub fn finalize(mut self) -> Result<CompletionReceipt, CompletionRejection> {
        let mut reasons = self.rejections.clone();

        for (target, slot) in &self.slots {
            if let Some(rejection) = &slot.rejection {
                if !reasons.contains(rejection) {
                    reasons.push(rejection.clone());
                }
                continue;
            }
            match slot.phase {
                TargetPhase::Completed => {}
                TargetPhase::Expected => {
                    reasons.push(RejectionReason::MissingTarget {
                        target: target.clone(),
                    });
                }
                TargetPhase::Started => {
                    reasons.push(RejectionReason::MissingSupervisorOutcome {
                        target: target.clone(),
                    });
                }
                TargetPhase::HarnessFinished => {
                    reasons.push(RejectionReason::MissingSupervisorOutcome {
                        target: target.clone(),
                    });
                }
                TargetPhase::SupervisorFinished => {
                    if slot.supervisor.and_then(|s| s.exit_code()) == Some(0) {
                        reasons.push(RejectionReason::DeceptiveZeroExit {
                            target: target.clone(),
                            detail: "process exited with status 0 without an independent harness completion signal".to_owned(),
                        });
                    } else {
                        reasons.push(RejectionReason::MissingHarnessSignal {
                            target: target.clone(),
                        });
                    }
                }
                TargetPhase::Rejected => {}
            }
        }

        if !reasons.is_empty() {
            return Err(CompletionRejection {
                invocation: self.invocation,
                reasons,
                transitions: self.transitions,
            });
        }

        let mut summary = Receipt::default();
        let mut targets = BTreeMap::new();
        for (target, slot) in self.slots {
            let supervisor = slot
                .supervisor
                .expect("completed target always has supervisor terminal");
            let exit_code = supervisor
                .exit_code()
                .expect("completed target always has exit code 0");
            let (receipt, completed_tests, ignored_tests, failed_tests) = match slot.harness {
                Some(signal) => (
                    signal.receipt,
                    signal.completed_tests,
                    signal.ignored_tests,
                    signal.failed_tests,
                ),
                None => (
                    Receipt::default(),
                    BTreeSet::new(),
                    BTreeSet::new(),
                    BTreeSet::new(),
                ),
            };
            summary.accumulate(receipt);
            targets.insert(
                target.clone(),
                TargetReceipt::from_parts(TargetReceiptInit {
                    target,
                    invocation: self.invocation.clone(),
                    artifact: slot.artifact,
                    receipt,
                    completed_tests,
                    ignored_tests,
                    failed_tests,
                    exit_code,
                    proof: supervisor.proof(),
                    descendant_state: supervisor.descendant_state(),
                }),
            );
        }

        self.rejections.clear();
        Ok(CompletionReceipt::from_parts(
            self.invocation,
            targets,
            summary,
        ))
    }

    /// Finalizes the invocation and atomically publishes the resulting
    /// [`CompletionReceipt`] to `store`.
    ///
    /// Never writes to `store` when finalization fails.
    ///
    /// # Errors
    /// Returns [`CommitError::Rejected`] if completion proof fails, or
    /// [`CommitError::Store`] if atomic publication fails.
    pub fn commit(self, store: &ReceiptStore) -> Result<CompletionReceipt, CommitError> {
        let receipt = self.finalize().map_err(CommitError::Rejected)?;
        store.publish(&receipt).map_err(CommitError::Store)?;
        Ok(receipt)
    }

    fn check_invocation(&mut self, observed: &InvocationId) -> Result<(), RejectionReason> {
        if observed != &self.invocation {
            let reason = RejectionReason::StaleInvocation {
                expected: self.invocation.clone(),
                observed: observed.clone(),
            };
            self.rejections.push(reason.clone());
            return Err(reason);
        }
        Ok(())
    }

    fn reject_target(
        &mut self,
        target: &TargetId,
        event: TargetEventKind,
        reason: RejectionReason,
    ) -> RejectionReason {
        if let Some(slot) = self.slots.get_mut(target) {
            let from = slot.phase;
            slot.phase = TargetPhase::Rejected;
            if slot.rejection.is_none() {
                slot.rejection = Some(reason.clone());
            }
            self.transitions.push(TargetTransition {
                target: target.clone(),
                from,
                event,
                to: TargetPhase::Rejected,
            });
        }
        self.rejections.push(reason.clone());
        reason
    }
}

fn validate_supervisor_terminal(
    target: &TargetId,
    terminal: &SupervisorTerminal,
) -> Result<(), RejectionReason> {
    if terminal.is_truncated()
        || terminal.reason() == TerminationReason::OutputLimitExceeded
        || matches!(
            terminal.proof(),
            TerminationProof::Incomplete {
                reason: IncompleteReason::OutputTruncatedWithoutExit
            }
        )
    {
        return Err(RejectionReason::TruncatedOutput {
            target: target.clone(),
            detail: format!(
                "supervised stream truncated (reason={:?}, proof={:?})",
                terminal.reason(),
                terminal.proof()
            ),
        });
    }

    match terminal.proof() {
        TerminationProof::Complete => {}
        TerminationProof::Incomplete { reason } => {
            return Err(RejectionReason::IncompleteTermination {
                target: target.clone(),
                reason: Some(reason),
                descendants: terminal.descendant_state(),
            });
        }
    }

    if terminal.descendant_state() != DescendantState::AccountedFor {
        return Err(RejectionReason::IncompleteTermination {
            target: target.clone(),
            reason: None,
            descendants: terminal.descendant_state(),
        });
    }

    if terminal.final_phase() != ProcessPhase::Reaped {
        return Err(RejectionReason::IncompleteTermination {
            target: target.clone(),
            reason: None,
            descendants: terminal.descendant_state(),
        });
    }

    if terminal.reason() != TerminationReason::Exited || terminal.exit_code() != Some(0) {
        return Err(RejectionReason::NonZeroOrAbnormalExit {
            target: target.clone(),
            reason: terminal.reason(),
            exit_code: terminal.exit_code(),
        });
    }

    Ok(())
}

fn validate_harness_signal(
    expected: &ExpectedTarget,
    signal: &HarnessSignal,
) -> Result<(), RejectionReason> {
    let target = expected.target();
    if signal.truncated {
        return Err(RejectionReason::TruncatedOutput {
            target: target.clone(),
            detail: "harness signal marked as truncated".to_owned(),
        });
    }

    if !signal.final_sentinel_seen {
        return Err(RejectionReason::PrematureExit {
            target: target.clone(),
            detail: "missing independent final harness sentinel".to_owned(),
        });
    }

    match &signal.libtest_completion {
        LibtestCompletion::Complete => {}
        LibtestCompletion::Incomplete(detail) => {
            return Err(RejectionReason::IncompleteHarness {
                target: target.clone(),
                detail: detail.clone(),
            });
        }
        LibtestCompletion::Uncacheable(detail) => {
            return Err(RejectionReason::UncacheableHarness {
                target: target.clone(),
                detail: detail.clone(),
            });
        }
    }

    if signal.receipt.failed > 0 || !signal.failed_tests.is_empty() {
        return Err(RejectionReason::TargetFailed {
            target: target.clone(),
            failed: signal.receipt.failed.max(signal.failed_tests.len() as u64),
        });
    }

    if !expected.allows_zero_executed() && signal.receipt.executed == 0 {
        return Err(RejectionReason::DeceptiveZeroExit {
            target: target.clone(),
            detail: "zero tests executed when non-zero execution was required".to_owned(),
        });
    }

    if let Some(expected_tests) = expected.expected_tests() {
        let mut missing = BTreeSet::new();
        for name in expected_tests {
            if !signal.completed_tests.contains(name) && !signal.ignored_tests.contains(name) {
                missing.insert(name.clone());
            }
        }
        if !missing.is_empty() {
            return Err(RejectionReason::MissingExpectedTests {
                target: target.clone(),
                missing,
            });
        }
    }

    Ok(())
}
