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
//! - [`HarnessSignal`]: derived from [`BoundProcessOutcome`], carries the
//!   immutable execution `run_id` shared with [`SupervisorTerminal`],
//!   normalized per-target counts ([`Receipt`]), completed/ignored/failed test
//!   names, libtest corroboration ([`LibtestCompletion`]), and an explicit
//!   `final_sentinel_seen` bit.
//! - [`TargetReceipt`] and [`CompletionReceipt`]: immutable, atomically
//!   published proof records binding invocation identity, Cargo artifacts,
//!   supervisor termination proof, and normalized per-target test outcomes.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::build::process::{
    CancellationToken, DescendantState, IncompleteReason, ProcessOutcome, ProcessPhase,
    ProcessPolicy, TerminalRecord, TerminationProof, TerminationReason, run_supervised,
};

static RUN_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_run_id() -> u64 {
    RUN_SEQ.fetch_add(1, Ordering::Relaxed)
}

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
    require_artifact: bool,
    expected_artifact: Option<ArtifactRecord>,
    expected_tests: Option<BTreeSet<String>>,
    allow_zero_executed: bool,
}

impl ExpectedTarget {
    /// Declares a test target requiring a bound Cargo artifact, an independent
    /// harness completion signal, and at least one executed test.
    #[must_use]
    pub fn test(target: TargetId) -> Self {
        Self {
            target,
            require_harness_signal: true,
            require_artifact: true,
            expected_artifact: None,
            expected_tests: None,
            allow_zero_executed: false,
        }
    }

    /// Declares a target that completes on supervisor exit/reap alone without a
    /// separate test harness signal unless expected tests are later bound.
    #[must_use]
    pub fn supervisor_only(target: TargetId) -> Self {
        Self {
            target,
            require_harness_signal: false,
            require_artifact: false,
            expected_artifact: None,
            expected_tests: None,
            allow_zero_executed: true,
        }
    }

    /// Binds an explicit set of expected test names (catalog contract hook).
    ///
    /// When `names` is non-empty, an independent harness completion signal is
    /// automatically required.
    #[must_use]
    pub fn with_expected_tests<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let set: BTreeSet<String> = names.into_iter().map(Into::into).collect();
        if !set.is_empty() {
            self.require_harness_signal = true;
        }
        self.expected_tests = Some(set);
        self
    }

    /// Controls whether a Cargo [`ArtifactRecord`] must be bound before finalization.
    #[must_use]
    pub fn with_require_artifact(mut self, require: bool) -> Self {
        self.require_artifact = require;
        self
    }

    /// Requires a specific Cargo [`ArtifactRecord`] identity for this target.
    #[must_use]
    pub fn with_expected_artifact(mut self, artifact: ArtifactRecord) -> Self {
        self.require_artifact = true;
        self.expected_artifact = Some(artifact);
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
            || self
                .expected_tests
                .as_ref()
                .is_some_and(|tests| !tests.is_empty())
    }

    /// Whether a Cargo artifact record must be bound before finalization.
    #[must_use]
    pub fn requires_artifact(&self) -> bool {
        self.require_artifact || self.expected_artifact.is_some()
    }

    /// Exact expected Cargo artifact identity, if specified.
    #[must_use]
    pub fn expected_artifact(&self) -> Option<&ArtifactRecord> {
        self.expected_artifact.as_ref()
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

/// Supervised process outcome bound at execution time to a specific
/// [`InvocationId`], [`TargetId`], and unique run identifier.
///
/// Constructed exclusively by [`run_bound_target`] so the raw outcome of one
/// target or invocation cannot be re-labeled to certify another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundProcessOutcome {
    run_id: u64,
    invocation: InvocationId,
    target: TargetId,
    outcome: ProcessOutcome,
}

impl BoundProcessOutcome {
    /// Unique monotonic identifier assigned when this supervised run executed.
    #[must_use]
    pub fn run_id(&self) -> u64 {
        self.run_id
    }

    /// Invocation identity bound when this command was executed.
    #[must_use]
    pub fn invocation(&self) -> &InvocationId {
        &self.invocation
    }

    /// Target identity bound when this command was executed.
    #[must_use]
    pub fn target(&self) -> &TargetId {
        &self.target
    }

    /// Underlying supervised [`ProcessOutcome`] produced by [`crate::build::process`].
    #[must_use]
    pub fn outcome(&self) -> &ProcessOutcome {
        &self.outcome
    }

    /// Extracts a [`SupervisorTerminal`] preserving this run's original
    /// `run_id`, `invocation`, and `target`.
    #[must_use]
    pub fn to_terminal(&self) -> SupervisorTerminal {
        SupervisorTerminal::from_bound(self)
    }
}

/// Runs `command` through [`crate::build::process::run_supervised`] and binds
/// the resulting [`ProcessOutcome`] to `invocation` and `target` at execution
/// time.
///
/// # Errors
/// Propagates any [`io::Error`] from [`run_supervised`].
pub fn run_bound_target(
    invocation: InvocationId,
    target: TargetId,
    command: Command,
    policy: &ProcessPolicy,
    cancel: &CancellationToken,
) -> io::Result<BoundProcessOutcome> {
    let outcome = run_supervised(command, policy, cancel)?;
    Ok(BoundProcessOutcome {
        run_id: next_run_id(),
        invocation,
        target,
        outcome,
    })
}

/// Terminal supervisor evidence extracted from [`BoundProcessOutcome`] or
/// [`TerminalRecord`], bound unambiguously to an [`InvocationId`],
/// [`TargetId`], and unique `run_id`.
///
/// Consumes [`crate::build::process`] types directly without reimplementing
/// process supervision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupervisorTerminal {
    run_id: u64,
    invocation: InvocationId,
    target: TargetId,
    reason: TerminationReason,
    exit_code: Option<i32>,
    stdout_truncated: bool,
    stderr_truncated: bool,
    descendant_state: DescendantState,
    proof: TerminationProof,
    final_phase: ProcessPhase,
}

impl SupervisorTerminal {
    /// Extracts terminal supervisor evidence directly from a [`BoundProcessOutcome`],
    /// preserving the original `run_id`, `invocation`, and `target` recorded at
    /// execution time.
    #[must_use]
    pub fn from_bound(bound: &BoundProcessOutcome) -> Self {
        let final_phase = bound
            .outcome()
            .transitions()
            .last()
            .map_or(ProcessPhase::Pending, |transition| transition.to());
        Self::from_terminal_record_with_id(
            bound.run_id(),
            bound.invocation().clone(),
            bound.target().clone(),
            bound.outcome().terminal_record(),
            final_phase,
        )
    }

    fn from_terminal_record_with_id(
        run_id: u64,
        invocation: InvocationId,
        target: TargetId,
        record: TerminalRecord,
        final_phase: ProcessPhase,
    ) -> Self {
        Self {
            run_id,
            invocation,
            target,
            reason: record.reason(),
            exit_code: record.exit_code(),
            stdout_truncated: record.stdout_truncated() || !record.stdout_eof_reached(),
            stderr_truncated: record.stderr_truncated() || !record.stderr_eof_reached(),
            descendant_state: record.descendant_state(),
            proof: record.proof(),
            final_phase,
        }
    }

    /// Constructs a synthetic clean, reaped supervisor exit for internal unit tests.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn clean_exit(invocation: InvocationId, target: TargetId, exit_code: i32) -> Self {
        Self {
            run_id: next_run_id(),
            invocation,
            target,
            reason: TerminationReason::Exited,
            exit_code: Some(exit_code),
            stdout_truncated: false,
            stderr_truncated: false,
            descendant_state: DescendantState::AccountedFor,
            proof: TerminationProof::Complete,
            final_phase: ProcessPhase::Reaped,
        }
    }

    /// Unique run identifier bound to this terminal record.
    #[must_use]
    pub fn run_id(&self) -> u64 {
        self.run_id
    }

    /// Invocation identity bound to this terminal record.
    #[must_use]
    pub fn invocation(&self) -> &InvocationId {
        &self.invocation
    }

    /// Target identity bound to this terminal record.
    #[must_use]
    pub fn target(&self) -> &TargetId {
        &self.target
    }

    /// Overrides the termination reason in unit tests.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_reason(mut self, reason: TerminationReason) -> Self {
        self.reason = reason;
        self
    }

    /// Overrides stream truncation markers in unit tests.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_truncated(mut self, stdout: bool, stderr: bool) -> Self {
        self.stdout_truncated = stdout;
        self.stderr_truncated = stderr;
        self
    }

    /// Overrides the descendant cleanup state in unit tests.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_descendant_state(mut self, state: DescendantState) -> Self {
        self.descendant_state = state;
        self
    }

    /// Overrides the supervisor termination proof in unit tests.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_proof(mut self, proof: TerminationProof) -> Self {
        self.proof = proof;
        self
    }

    /// Overrides the final [`ProcessPhase`] in unit tests.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_final_phase(mut self, phase: ProcessPhase) -> Self {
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

/// Test harness backend that produced a [`HarnessSignal`] and its persisted target outcomes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum HarnessKind {
    Libtest,
    Nextest,
}

impl fmt::Display for HarnessKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Libtest => "libtest",
            Self::Nextest => "nextest",
        };
        f.write_str(label)
    }
}

pub(crate) struct NextestSignalParts {
    pub(crate) receipt: Receipt,
    pub(crate) batch_targets: BTreeSet<String>,
    pub(crate) completed_cases: BTreeSet<TestCaseId>,
    pub(crate) ignored_cases: BTreeSet<TestCaseId>,
    pub(crate) failed_cases: BTreeSet<TestCaseId>,
    pub(crate) validation_error: Option<String>,
    pub(crate) final_sentinel_seen: bool,
}

/// Independent harness completion signal bound to an invocation, target, and
/// immutable execution `run_id`.
///
/// Constructed from a [`BoundProcessOutcome`] so a signal always shares the exact
/// `run_id`, [`InvocationId`], and [`TargetId`] of the supervised execution
/// that produced its [`SupervisorTerminal`]. Printing a success-looking line on
/// stdout is never sufficient on its own: `final_sentinel_seen` must be `true`,
/// `truncated` must be `false`, and `libtest_completion` must be
/// [`LibtestCompletion::Complete`]. Each recorded [`TestCaseId`] preserves its
/// originating target label so results from one target cannot be reused under
/// another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarnessSignal {
    run_id: u64,
    invocation: InvocationId,
    target: TargetId,
    harness_kind: HarnessKind,
    receipt: Receipt,
    libtest_completion: LibtestCompletion,
    batch_targets: BTreeSet<String>,
    completed_cases: BTreeSet<TestCaseId>,
    ignored_cases: BTreeSet<TestCaseId>,
    failed_cases: BTreeSet<TestCaseId>,
    final_sentinel_seen: bool,
    truncated: bool,
}

impl HarnessSignal {
    /// Builds a harness signal directly from a [`BoundProcessOutcome`] by
    /// corroborating its captured libtest stdout under the bound execution's
    /// immutable `run_id`, `invocation`, and `target`.
    #[must_use]
    pub fn from_bound_libtest(bound: &BoundProcessOutcome, final_sentinel_seen: bool) -> Self {
        let stdout = String::from_utf8_lossy(bound.outcome().stdout().bytes());
        let mut parser = Libtest::new(Verification::Corroborate);
        let label = bound.target().to_string();
        let libtest_target = match bound.target().kind() {
            TargetKind::Doctest => LibtestTarget::Doctest(label),
            _ => LibtestTarget::Test(label),
        };
        parser.enter_target(libtest_target);
        for line in stdout.lines() {
            parser.line(line);
        }
        let (tally, completion) = parser.finish();
        let record = bound.outcome().terminal_record();
        let truncated = bound.outcome().stdout().truncated()
            || record.stdout_truncated()
            || !record.stdout_eof_reached();
        Self::from_bound_tally(bound, &tally, completion, final_sentinel_seen, truncated)
    }

    #[must_use]
    pub(crate) fn from_bound_nextest(
        bound: &BoundProcessOutcome,
        parts: NextestSignalParts,
    ) -> Self {
        let record = bound.outcome().terminal_record();
        let truncated = bound.outcome().stdout().truncated()
            || bound.outcome().stderr().truncated()
            || record.stdout_truncated()
            || record.stderr_truncated()
            || !record.stdout_eof_reached()
            || !record.stderr_eof_reached();
        let libtest_completion = match parts.validation_error {
            Some(detail) => LibtestCompletion::Incomplete(detail),
            None => LibtestCompletion::Complete,
        };
        Self {
            run_id: bound.run_id(),
            invocation: bound.invocation().clone(),
            target: bound.target().clone(),
            harness_kind: HarnessKind::Nextest,
            receipt: parts.receipt,
            libtest_completion,
            batch_targets: parts.batch_targets,
            completed_cases: parts.completed_cases,
            ignored_cases: parts.ignored_cases,
            failed_cases: parts.failed_cases,
            final_sentinel_seen: parts.final_sentinel_seen,
            truncated,
        }
    }

    fn from_bound_tally(
        bound: &BoundProcessOutcome,
        tally: &Tally,
        libtest_completion: LibtestCompletion,
        final_sentinel_seen: bool,
        truncated: bool,
    ) -> Self {
        Self::from_tally_with_identity(
            bound.run_id(),
            bound.invocation().clone(),
            bound.target().clone(),
            tally,
            libtest_completion,
            final_sentinel_seen,
            truncated,
        )
    }

    fn from_tally_with_identity(
        run_id: u64,
        invocation: InvocationId,
        target: TargetId,
        tally: &Tally,
        libtest_completion: LibtestCompletion,
        final_sentinel_seen: bool,
        truncated: bool,
    ) -> Self {
        let batch_targets = tally.batch_targets.iter().cloned().collect();
        let completed_cases = tally.passed_tests.iter().cloned().collect();
        let ignored_cases = tally.ignored_tests.iter().cloned().collect();
        let failed_cases = tally.failed_tests.iter().cloned().collect();
        Self {
            run_id,
            invocation,
            target,
            harness_kind: HarnessKind::Libtest,
            receipt: tally.receipt(),
            libtest_completion,
            batch_targets,
            completed_cases,
            ignored_cases,
            failed_cases,
            final_sentinel_seen,
            truncated,
        }
    }

    /// Builds a synthetic harness signal for internal unit tests.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn new(invocation: InvocationId, target: TargetId, receipt: Receipt) -> Self {
        let batch_targets = BTreeSet::from([target.to_string()]);
        Self {
            run_id: next_run_id(),
            invocation,
            target,
            harness_kind: HarnessKind::Libtest,
            receipt,
            libtest_completion: LibtestCompletion::Complete,
            batch_targets,
            completed_cases: BTreeSet::new(),
            ignored_cases: BTreeSet::new(),
            failed_cases: BTreeSet::new(),
            final_sentinel_seen: false,
            truncated: false,
        }
    }

    /// Overrides the execution `run_id` in internal unit tests.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_run_id(mut self, run_id: u64) -> Self {
        self.run_id = run_id;
        self
    }

    /// Unique execution run identifier shared with the originating
    /// [`BoundProcessOutcome`] and [`SupervisorTerminal`].
    #[must_use]
    pub fn run_id(&self) -> u64 {
        self.run_id
    }

    /// Test harness backend that produced this signal.
    #[must_use]
    pub const fn harness_kind(&self) -> HarnessKind {
        self.harness_kind
    }

    /// Originating batch target labels recorded for this signal (including terse batches).
    #[must_use]
    pub fn batch_targets(&self) -> &BTreeSet<String> {
        &self.batch_targets
    }

    /// Sets the passed test names observed in this target in unit tests.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_completed_tests<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let label = self.target.to_string();
        self.completed_cases = names
            .into_iter()
            .map(|name| TestCaseId {
                target: label.clone(),
                name: name.into(),
            })
            .collect();
        self
    }

    /// Marks whether the independent terminal sentinel was observed in unit tests.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_final_sentinel(mut self, seen: bool) -> Self {
        self.final_sentinel_seen = seen;
        self
    }

    /// Passed test cases with their originating target labels preserved.
    #[must_use]
    pub fn completed_cases(&self) -> &BTreeSet<TestCaseId> {
        &self.completed_cases
    }

    /// Ignored test cases with their originating target labels preserved.
    #[must_use]
    pub fn ignored_cases(&self) -> &BTreeSet<TestCaseId> {
        &self.ignored_cases
    }

    /// Failed test cases with their originating target labels preserved.
    #[must_use]
    pub fn failed_cases(&self) -> &BTreeSet<TestCaseId> {
        &self.failed_cases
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
    /// Cargo artifact was recorded more than once for a target.
    DuplicateArtifact { target: TargetId },
    /// Required Cargo artifact was never bound before finalization.
    MissingArtifact { target: TargetId },
    /// Bound Cargo artifact did not match the expected artifact identity.
    MismatchedArtifact { target: TargetId, detail: String },
    /// Harness test case or supervisor record carried a different target label.
    TargetLabelMismatch {
        target: TargetId,
        observed_label: String,
        test_name: String,
    },
    /// Supervisor terminal record and harness signal came from different target executions.
    RunIdMismatch {
        target: TargetId,
        expected_run_id: u64,
        observed_run_id: u64,
    },
    /// Harness receipt counts were internally inconsistent or mismatched named tests.
    InconsistentCounts { target: TargetId, detail: String },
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
            Self::DuplicateArtifact { target } => {
                write!(f, "duplicate Cargo artifact bound for target '{target}'")
            }
            Self::MissingArtifact { target } => {
                write!(f, "target '{target}' missing required Cargo artifact")
            }
            Self::MismatchedArtifact { target, detail } => {
                write!(f, "target '{target}' artifact mismatch: {detail}")
            }
            Self::TargetLabelMismatch {
                target,
                observed_label,
                test_name,
            } => write!(
                f,
                "target '{target}' rejected result '{test_name}' labeled '{observed_label}' (expected '{target}')"
            ),
            Self::RunIdMismatch {
                target,
                expected_run_id,
                observed_run_id,
            } => write!(
                f,
                "target '{target}' mismatched execution run_id {observed_run_id} (expected {expected_run_id})"
            ),
            Self::InconsistentCounts { target, detail } => {
                write!(f, "target '{target}' inconsistent counts: {detail}")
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
#[derive(Clone, Debug)]
pub struct TargetReceipt {
    run_id: Option<u64>,
    target: TargetId,
    invocation: InvocationId,
    harness_kind: Option<HarnessKind>,
    artifact: Option<ArtifactRecord>,
    require_artifact: bool,
    expected_tests: BTreeSet<String>,
    batch_targets: BTreeSet<String>,
    receipt: Receipt,
    completed_cases: BTreeSet<TestCaseId>,
    ignored_cases: BTreeSet<TestCaseId>,
    failed_cases: BTreeSet<TestCaseId>,
    completed_tests: BTreeSet<String>,
    ignored_tests: BTreeSet<String>,
    failed_tests: BTreeSet<String>,
    exit_code: i32,
    proof: TerminationProof,
    descendant_state: DescendantState,
}

impl PartialEq for TargetReceipt {
    fn eq(&self, other: &Self) -> bool {
        self.target == other.target
            && self.invocation == other.invocation
            && self.artifact == other.artifact
            && self.require_artifact == other.require_artifact
            && self.expected_tests == other.expected_tests
            && self.batch_targets == other.batch_targets
            && self.receipt == other.receipt
            && self.completed_tests == other.completed_tests
            && self.ignored_tests == other.ignored_tests
            && self.failed_tests == other.failed_tests
            && self.exit_code == other.exit_code
            && self.proof == other.proof
            && self.descendant_state == other.descendant_state
    }
}

impl Eq for TargetReceipt {}

pub(super) struct TargetReceiptInit {
    pub(super) run_id: Option<u64>,
    pub(super) target: TargetId,
    pub(super) invocation: InvocationId,
    pub(super) harness_kind: Option<HarnessKind>,
    pub(super) artifact: Option<ArtifactRecord>,
    pub(super) require_artifact: bool,
    pub(super) expected_tests: BTreeSet<String>,
    pub(super) batch_targets: BTreeSet<String>,
    pub(super) receipt: Receipt,
    pub(super) completed_cases: BTreeSet<TestCaseId>,
    pub(super) ignored_cases: BTreeSet<TestCaseId>,
    pub(super) failed_cases: BTreeSet<TestCaseId>,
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
            run_id: init.run_id,
            target: init.target,
            invocation: init.invocation,
            harness_kind: init.harness_kind,
            artifact: init.artifact,
            require_artifact: init.require_artifact,
            expected_tests: init.expected_tests,
            batch_targets: init.batch_targets,
            receipt: init.receipt,
            completed_cases: init.completed_cases,
            ignored_cases: init.ignored_cases,
            failed_cases: init.failed_cases,
            completed_tests: init.completed_tests,
            ignored_tests: init.ignored_tests,
            failed_tests: init.failed_tests,
            exit_code: init.exit_code,
            proof: init.proof,
            descendant_state: init.descendant_state,
        }
    }

    /// Execution `run_id` proven by [`CompletionTracker`] when this receipt was
    /// finalized in-process, or `None` when decoded from persisted storage.
    #[must_use]
    pub const fn run_id(&self) -> Option<u64> {
        self.run_id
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

    /// Test harness backend recorded for this target, or `None` for supervisor-only targets.
    #[must_use]
    pub const fn harness_kind(&self) -> Option<HarnessKind> {
        self.harness_kind
    }

    /// Cargo artifact bound to this target, if recorded.
    #[must_use]
    pub fn artifact(&self) -> Option<&ArtifactRecord> {
        self.artifact.as_ref()
    }

    /// Whether a Cargo artifact was required for this target.
    #[must_use]
    pub fn requires_artifact(&self) -> bool {
        self.require_artifact
    }

    /// Catalog-declared expected tests that were required for this target.
    #[must_use]
    pub fn expected_tests(&self) -> &BTreeSet<String> {
        &self.expected_tests
    }

    /// Immutable originating batch target labels recorded for this target.
    #[must_use]
    pub fn batch_targets(&self) -> &BTreeSet<String> {
        &self.batch_targets
    }

    /// Test-count receipt for this target.
    #[must_use]
    pub fn receipt(&self) -> Receipt {
        self.receipt
    }

    /// Target-qualified passing test cases observed for this target.
    #[must_use]
    pub fn completed_cases(&self) -> &BTreeSet<TestCaseId> {
        &self.completed_cases
    }

    /// Target-qualified ignored test cases observed for this target.
    #[must_use]
    pub fn ignored_cases(&self) -> &BTreeSet<TestCaseId> {
        &self.ignored_cases
    }

    /// Target-qualified failed test cases observed for this target (always empty in committed receipts).
    #[must_use]
    pub fn failed_cases(&self) -> &BTreeSet<TestCaseId> {
        &self.failed_cases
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
    run_id: Option<u64>,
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
            run_id: None,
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
    run_id_owners: BTreeMap<u64, TargetId>,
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
            run_id_owners: BTreeMap::new(),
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
    /// Rejects stale invocations, unexpected targets, duplicate artifacts, and
    /// mismatched artifact identities.
    pub fn record_artifact(
        &mut self,
        invocation: &InvocationId,
        artifact: ArtifactRecord,
    ) -> Result<(), RejectionReason> {
        self.check_invocation(invocation)?;
        let target = artifact.target().clone();
        let Some(slot) = self.slots.get(&target) else {
            let reason = RejectionReason::UnexpectedTarget { target };
            self.rejections.push(reason.clone());
            return Err(reason);
        };
        if slot.artifact.is_some() {
            let reason = RejectionReason::DuplicateArtifact {
                target: target.clone(),
            };
            return Err(self.reject_target(&target, TargetEventKind::ArtifactBound, reason));
        }
        if artifact
            .executable()
            .is_some_and(|path| path.as_os_str().is_empty())
        {
            let reason = RejectionReason::MismatchedArtifact {
                target: target.clone(),
                detail: "artifact executable path is empty".to_owned(),
            };
            return Err(self.reject_target(&target, TargetEventKind::ArtifactBound, reason));
        }
        if let Some(expected_artifact) = slot.expected.expected_artifact()
            && expected_artifact != &artifact
        {
            let reason = RejectionReason::MismatchedArtifact {
                target: target.clone(),
                detail: format!(
                    "expected executable {:?}, observed {:?}",
                    expected_artifact.executable(),
                    artifact.executable()
                ),
            };
            return Err(self.reject_target(&target, TargetEventKind::ArtifactBound, reason));
        }
        let slot = self
            .slots
            .get_mut(&target)
            .expect("target presence already verified");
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

    /// Records supervisor termination directly from a [`BoundProcessOutcome`].
    ///
    /// The invocation and target identities are read from `bound` (recorded at
    /// execution time by [`run_bound_target`]), never stamped from caller
    /// arguments, so a single supervised run cannot prove another target or
    /// invocation.
    ///
    /// # Errors
    /// Returns the specific [`RejectionReason`] if the outcome is stale,
    /// mismatched, unexpected, unstarted, duplicate/reused, truncated,
    /// incomplete, or non-zero.
    pub fn record_supervisor_outcome(
        &mut self,
        target: &TargetId,
        bound: &BoundProcessOutcome,
    ) -> Result<TargetTransition, RejectionReason> {
        self.record_supervisor_terminal(target, bound.to_terminal())
    }

    /// Records supervisor termination from [`SupervisorTerminal`].
    ///
    /// # Errors
    /// Returns the specific [`RejectionReason`] if validation fails, including
    /// when `terminal` is bound to a different invocation or target or reuses a
    /// previously consumed supervised run.
    pub fn record_supervisor_terminal(
        &mut self,
        target: &TargetId,
        terminal: SupervisorTerminal,
    ) -> Result<TargetTransition, RejectionReason> {
        self.check_invocation(terminal.invocation())?;
        let Some(slot) = self.slots.get(target) else {
            let reason = RejectionReason::UnexpectedTarget {
                target: target.clone(),
            };
            self.rejections.push(reason.clone());
            return Err(reason);
        };
        if terminal.target() != target {
            let reason = RejectionReason::TargetLabelMismatch {
                target: target.clone(),
                observed_label: terminal.target().to_string(),
                test_name: "<supervisor>".to_owned(),
            };
            return Err(self.reject_target(target, TargetEventKind::SupervisorTerminated, reason));
        }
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

        self.bind_or_verify_run_id(
            target,
            TargetEventKind::SupervisorTerminated,
            terminal.run_id(),
        )?;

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
    /// unexpected, unstarted, duplicate, mismatched against the target's
    /// supervisor `run_id`, truncated, missing its final sentinel,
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

        self.bind_or_verify_run_id(&target, TargetEventKind::HarnessSignaled, signal.run_id())?;

        let slot = self
            .slots
            .get(&target)
            .expect("target presence already verified");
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
                    if slot
                        .supervisor
                        .as_ref()
                        .and_then(SupervisorTerminal::exit_code)
                        == Some(0)
                    {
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
            if slot.expected.requires_artifact() && slot.artifact.is_none() {
                reasons.push(RejectionReason::MissingArtifact {
                    target: target.clone(),
                });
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
            let (
                harness_kind,
                receipt,
                batch_targets,
                completed_cases,
                ignored_cases,
                failed_cases,
            ) = match slot.harness {
                Some(signal) => (
                    Some(signal.harness_kind),
                    signal.receipt,
                    signal.batch_targets,
                    signal.completed_cases,
                    signal.ignored_cases,
                    signal.failed_cases,
                ),
                None => (
                    None,
                    Receipt::default(),
                    BTreeSet::new(),
                    BTreeSet::new(),
                    BTreeSet::new(),
                    BTreeSet::new(),
                ),
            };
            let completed_tests = completed_cases
                .iter()
                .map(|case| case.name.clone())
                .collect();
            let ignored_tests = ignored_cases.iter().map(|case| case.name.clone()).collect();
            let failed_tests = failed_cases.iter().map(|case| case.name.clone()).collect();
            let require_artifact = slot.expected.requires_artifact();
            let expected_tests = slot.expected.expected_tests().cloned().unwrap_or_default();
            summary.accumulate(receipt);
            targets.insert(
                target.clone(),
                TargetReceipt::from_parts(TargetReceiptInit {
                    run_id: Some(supervisor.run_id()),
                    target,
                    invocation: self.invocation.clone(),
                    harness_kind,
                    artifact: slot.artifact,
                    require_artifact,
                    expected_tests,
                    batch_targets,
                    receipt,
                    completed_cases,
                    ignored_cases,
                    failed_cases,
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

    fn bind_or_verify_run_id(
        &mut self,
        target: &TargetId,
        event: TargetEventKind,
        observed_run_id: u64,
    ) -> Result<(), RejectionReason> {
        if let Some(owner) = self.run_id_owners.get(&observed_run_id)
            && owner != target
        {
            let reason = RejectionReason::DuplicateCompletion {
                target: target.clone(),
            };
            return Err(self.reject_target(target, event, reason));
        }
        let existing = self.slots.get(target).and_then(|slot| slot.run_id);
        if let Some(expected_run_id) = existing {
            if expected_run_id != observed_run_id {
                let reason = RejectionReason::RunIdMismatch {
                    target: target.clone(),
                    expected_run_id,
                    observed_run_id,
                };
                return Err(self.reject_target(target, event, reason));
            }
            return Ok(());
        }
        if let Some(slot) = self.slots.get_mut(target) {
            slot.run_id = Some(observed_run_id);
        }
        self.run_id_owners.insert(observed_run_id, target.clone());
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

    if signal.harness_kind == HarnessKind::Nextest && target.kind() == TargetKind::Doctest {
        return Err(RejectionReason::UncacheableHarness {
            target: target.clone(),
            detail: "doctest target cannot be certified by nextest".to_owned(),
        });
    }

    if signal.receipt.failed > 0 || !signal.failed_cases.is_empty() {
        return Err(RejectionReason::TargetFailed {
            target: target.clone(),
            failed: signal.receipt.failed.max(signal.failed_cases.len() as u64),
        });
    }

    let expected_label = target.to_string();
    if (signal.receipt.executed > 0 || signal.receipt.picked > 0) && signal.batch_targets.is_empty()
    {
        return Err(RejectionReason::TargetLabelMismatch {
            target: target.clone(),
            observed_label: "<none>".to_owned(),
            test_name: "<batch>".to_owned(),
        });
    }
    for batch_label in &signal.batch_targets {
        if batch_label != &expected_label {
            return Err(RejectionReason::TargetLabelMismatch {
                target: target.clone(),
                observed_label: batch_label.clone(),
                test_name: "<batch>".to_owned(),
            });
        }
    }
    for case in signal
        .completed_cases
        .iter()
        .chain(&signal.ignored_cases)
        .chain(&signal.failed_cases)
    {
        if case.target != expected_label {
            return Err(RejectionReason::TargetLabelMismatch {
                target: target.clone(),
                observed_label: case.target.clone(),
                test_name: case.name.clone(),
            });
        }
    }

    validate_receipt_counts(target, signal)?;

    if !expected.allows_zero_executed() && signal.receipt.executed == 0 {
        return Err(RejectionReason::DeceptiveZeroExit {
            target: target.clone(),
            detail: "zero tests executed when non-zero execution was required".to_owned(),
        });
    }

    if let Some(expected_tests) = expected.expected_tests() {
        let completed_names: BTreeSet<&str> = signal
            .completed_cases
            .iter()
            .map(|case| case.name.as_str())
            .collect();
        let ignored_names: BTreeSet<&str> = signal
            .ignored_cases
            .iter()
            .map(|case| case.name.as_str())
            .collect();
        let mut missing = BTreeSet::new();
        for name in expected_tests {
            if !completed_names.contains(name.as_str()) && !ignored_names.contains(name.as_str()) {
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

fn validate_receipt_counts(
    target: &TargetId,
    signal: &HarnessSignal,
) -> Result<(), RejectionReason> {
    let receipt = signal.receipt;
    if receipt.cached != 0 {
        return Err(RejectionReason::InconsistentCounts {
            target: target.clone(),
            detail: format!(
                "live harness signal cannot report cached={}",
                receipt.cached
            ),
        });
    }
    if receipt.passed.checked_add(receipt.failed) != Some(receipt.executed) {
        return Err(RejectionReason::InconsistentCounts {
            target: target.clone(),
            detail: format!("passed+failed does not equal executed ({receipt})"),
        });
    }
    let accounted = receipt.executed.checked_add(receipt.skipped);
    if accounted.is_none_or(|n| n > receipt.picked) || receipt.picked > receipt.listed {
        return Err(RejectionReason::InconsistentCounts {
            target: target.clone(),
            detail: format!("executed/skipped/picked/listed counts are inconsistent ({receipt})"),
        });
    }
    if (signal.harness_kind == HarnessKind::Nextest || !signal.completed_cases.is_empty())
        && signal.completed_cases.len() as u64 != receipt.passed
    {
        return Err(RejectionReason::InconsistentCounts {
            target: target.clone(),
            detail: format!(
                "{} named passed tests do not match receipt.passed={}",
                signal.completed_cases.len(),
                receipt.passed
            ),
        });
    }
    if (signal.harness_kind == HarnessKind::Nextest
        && signal.ignored_cases.len() as u64 != receipt.skipped)
        || signal.ignored_cases.len() as u64 > receipt.skipped
    {
        return Err(RejectionReason::InconsistentCounts {
            target: target.clone(),
            detail: format!(
                "{} named ignored tests do not match receipt.skipped={}",
                signal.ignored_cases.len(),
                receipt.skipped
            ),
        });
    }
    let completed_names: BTreeSet<&str> = signal
        .completed_cases
        .iter()
        .map(|case| case.name.as_str())
        .collect();
    if signal
        .ignored_cases
        .iter()
        .any(|case| completed_names.contains(case.name.as_str()))
    {
        return Err(RejectionReason::InconsistentCounts {
            target: target.clone(),
            detail: "same test reported as both passed and ignored".to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inv(id: &str) -> InvocationId {
        InvocationId::new(id).expect("non-empty invocation id")
    }

    fn target_it(pkg: &str, name: &str) -> TargetId {
        TargetId::new(pkg, TargetKind::IntegrationTest, name)
    }

    #[test]
    fn internal_synthetic_terminal_rejects_surviving_descendants_and_truncation() {
        let invocation = inv("inv-internal-term");
        let target = target_it("demo", "sound");

        let mut tracker =
            CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(target.clone())])
                .expect("tracker initializes");
        tracker
            .record_supervisor_start(&invocation, &target)
            .expect("start");
        let truncated = SupervisorTerminal::clean_exit(invocation.clone(), target.clone(), 0)
            .with_reason(TerminationReason::OutputLimitExceeded)
            .with_truncated(true, false);
        let err = tracker
            .record_supervisor_terminal(&target, truncated)
            .expect_err("truncated terminal must fail");
        assert!(matches!(err, RejectionReason::TruncatedOutput { .. }));

        let mut tracker =
            CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(target.clone())])
                .expect("tracker initializes");
        tracker
            .record_supervisor_start(&invocation, &target)
            .expect("start");
        let surviving = SupervisorTerminal::clean_exit(invocation.clone(), target.clone(), 0)
            .with_descendant_state(DescendantState::Surviving { count: 1 })
            .with_proof(TerminationProof::Incomplete {
                reason: IncompleteReason::DescendantsRemaining,
            })
            .with_final_phase(ProcessPhase::Incomplete);
        let err = tracker
            .record_supervisor_terminal(&target, surviving)
            .expect_err("surviving descendants must fail");
        assert!(matches!(
            err,
            RejectionReason::IncompleteTermination {
                reason: Some(IncompleteReason::DescendantsRemaining),
                descendants: DescendantState::Surviving { count: 1 },
                ..
            }
        ));
    }

    #[test]
    fn internal_synthetic_signal_rejects_incoherent_counts_and_zero_executed() {
        let invocation = inv("inv-internal-counts");
        let target = target_it("demo", "strict");

        let mut tracker =
            CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(target.clone())])
                .expect("tracker initializes");
        tracker
            .record_supervisor_start(&invocation, &target)
            .expect("start");
        let bad_receipt = Receipt {
            listed: 2,
            picked: 2,
            executed: 2,
            passed: 1,
            failed: 0,
            skipped: 0,
            cached: 0,
        };
        let bad_signal = HarnessSignal::new(invocation.clone(), target.clone(), bad_receipt)
            .with_completed_tests(["t1"])
            .with_final_sentinel(true);
        let err = tracker
            .record_harness_signal(bad_signal)
            .expect_err("incoherent counts must fail");
        assert!(matches!(err, RejectionReason::InconsistentCounts { .. }));

        let mut tracker =
            CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(target.clone())])
                .expect("tracker initializes");
        tracker
            .record_supervisor_start(&invocation, &target)
            .expect("start");
        let zero_signal =
            HarnessSignal::new(invocation.clone(), target.clone(), Receipt::default())
                .with_final_sentinel(true);
        let err = tracker
            .record_harness_signal(zero_signal)
            .expect_err("zero executed must fail");
        assert!(matches!(err, RejectionReason::DeceptiveZeroExit { .. }));
    }

    #[test]
    fn internal_defense_in_depth_rejects_mismatched_labels_and_enforces_common_run_id() {
        let invocation = inv("inv-internal-run-id");
        let alpha = target_it("demo", "alpha");
        let beta = target_it("demo", "beta");

        // 1. Named tally from alpha applied to beta is rejected by validate_harness_signal.
        let mut parser = Libtest::new(Verification::Corroborate);
        parser.enter_target(LibtestTarget::Test(alpha.to_string()));
        parser.line("running 1 test");
        parser.line("test case_a ... ok");
        parser.line("test result: ok. 1 passed; 0 failed; 0 ignored");
        let (alpha_tally, completion) = parser.finish();
        let mut tracker =
            CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(beta.clone())])
                .expect("tracker initializes");
        tracker
            .record_supervisor_start(&invocation, &beta)
            .expect("start");
        let wrong_label = HarnessSignal::from_tally_with_identity(
            next_run_id(),
            invocation.clone(),
            beta.clone(),
            &alpha_tally,
            completion,
            true,
            false,
        );
        let err = tracker
            .record_harness_signal(wrong_label)
            .expect_err("wrong tally target label must fail");
        assert!(matches!(
            err,
            RejectionReason::TargetLabelMismatch {
                ref target,
                ref observed_label,
                ..
            } if target == &beta && observed_label == &alpha.to_string()
        ));

        // 2. Unnamed terse tally applied to alpha is rejected by validate_harness_signal.
        let mut unnamed_parser = Libtest::new(Verification::Corroborate);
        unnamed_parser.line("running 2 tests");
        unnamed_parser.line("..");
        unnamed_parser.line("test result: ok. 2 passed; 0 failed; 0 ignored");
        let (unnamed_tally, unnamed_comp) = unnamed_parser.finish();
        let mut tracker =
            CompletionTracker::new(invocation.clone(), [ExpectedTarget::test(alpha.clone())])
                .expect("tracker initializes");
        tracker
            .record_supervisor_start(&invocation, &alpha)
            .expect("start");
        let unnamed_sig = HarnessSignal::from_tally_with_identity(
            next_run_id(),
            invocation.clone(),
            alpha.clone(),
            &unnamed_tally,
            unnamed_comp,
            true,
            false,
        );
        let err = tracker
            .record_harness_signal(unnamed_sig)
            .expect_err("unnamed terse tally must fail");
        assert!(matches!(
            err,
            RejectionReason::TargetLabelMismatch {
                ref observed_label,
                ..
            } if observed_label.is_empty()
        ));

        // 3. Common run_id required in BOTH arrival orders.
        let pass_receipt = Receipt {
            listed: 1,
            picked: 1,
            executed: 1,
            passed: 1,
            failed: 0,
            skipped: 0,
            cached: 0,
        };

        // Order A: terminal (run 101) then signal (run 202) -> RunIdMismatch.
        let mut tracker = CompletionTracker::new(
            invocation.clone(),
            [ExpectedTarget::test(alpha.clone()).with_require_artifact(false)],
        )
        .expect("tracker initializes");
        tracker
            .record_supervisor_start(&invocation, &alpha)
            .expect("start");
        let mut term_101 = SupervisorTerminal::clean_exit(invocation.clone(), alpha.clone(), 0);
        term_101.run_id = 101;
        tracker
            .record_supervisor_terminal(&alpha, term_101)
            .expect("terminal 101 accepted");
        let sig_202 = HarnessSignal::new(invocation.clone(), alpha.clone(), pass_receipt)
            .with_completed_tests(["t1"])
            .with_final_sentinel(true)
            .with_run_id(202);
        let err = tracker
            .record_harness_signal(sig_202)
            .expect_err("mismatched signal run_id must fail");
        assert_eq!(
            err,
            RejectionReason::RunIdMismatch {
                target: alpha.clone(),
                expected_run_id: 101,
                observed_run_id: 202,
            }
        );

        // Order B: signal (run 101) then terminal (run 202) -> RunIdMismatch.
        let mut tracker = CompletionTracker::new(
            invocation.clone(),
            [ExpectedTarget::test(alpha.clone()).with_require_artifact(false)],
        )
        .expect("tracker initializes");
        tracker
            .record_supervisor_start(&invocation, &alpha)
            .expect("start");
        let sig_101 = HarnessSignal::new(invocation.clone(), alpha.clone(), pass_receipt)
            .with_completed_tests(["t1"])
            .with_final_sentinel(true)
            .with_run_id(101);
        tracker
            .record_harness_signal(sig_101)
            .expect("signal 101 accepted");
        let mut term_202 = SupervisorTerminal::clean_exit(invocation.clone(), alpha.clone(), 0);
        term_202.run_id = 202;
        let err = tracker
            .record_supervisor_terminal(&alpha, term_202)
            .expect_err("mismatched terminal run_id must fail");
        assert_eq!(
            err,
            RejectionReason::RunIdMismatch {
                target: alpha.clone(),
                expected_run_id: 101,
                observed_run_id: 202,
            }
        );

        // Inverse control in BOTH orders when run_id == 303 matches.
        for signal_first in [false, true] {
            let mut tracker = CompletionTracker::new(
                invocation.clone(),
                [ExpectedTarget::test(alpha.clone()).with_require_artifact(false)],
            )
            .expect("tracker initializes");
            tracker
                .record_supervisor_start(&invocation, &alpha)
                .expect("start");
            let mut term = SupervisorTerminal::clean_exit(invocation.clone(), alpha.clone(), 0);
            term.run_id = 303;
            let sig = HarnessSignal::new(invocation.clone(), alpha.clone(), pass_receipt)
                .with_completed_tests(["t1"])
                .with_final_sentinel(true)
                .with_run_id(303);
            if signal_first {
                tracker.record_harness_signal(sig).expect("signal 303");
                tracker
                    .record_supervisor_terminal(&alpha, term)
                    .expect("terminal 303");
            } else {
                tracker
                    .record_supervisor_terminal(&alpha, term)
                    .expect("terminal 303");
                tracker.record_harness_signal(sig).expect("signal 303");
            }
            assert!(tracker.finalize().is_ok());
        }
    }
}
