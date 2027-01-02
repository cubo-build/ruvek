// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Owned domain types for equivalent-workload benchmark execution.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::io;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// Schema version emitted in versioned JSON benchmark reports.
pub const CURRENT_BENCH_SCHEMA_VERSION: u32 = 1;

/// Maximum number of measured rounds accepted by [`BenchConfig::new`].
pub const MAX_MEASURED_ROUNDS: usize = 100_000;

/// Maximum number of warmup rounds accepted by [`BenchConfig`].
pub const MAX_WARMUP_ROUNDS: usize = 100_000;

/// Which implementation is executing in a benchmark round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Variant {
    /// Baseline control implementation.
    Control,
    /// Candidate implementation being compared against control.
    Candidate,
}

impl Variant {
    /// Stable lowercase identifier for reports and environment variables.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Candidate => "candidate",
        }
    }
}

/// Lifecycle phase of a benchmark execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Phase {
    /// Consumer-defined setup before warmup and measurement.
    Setup,
    /// Unmeasured warmup rounds.
    Warmup,
    /// Measured, balanced alternating rounds.
    Measure,
    /// Cleanup after measurement, failure, or interruption.
    Teardown,
}

impl Phase {
    /// Stable lowercase identifier for reports and environment variables.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Setup => "setup",
            Self::Warmup => "warmup",
            Self::Measure => "measure",
            Self::Teardown => "teardown",
        }
    }
}

/// Execution order within a single interleaved round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RoundOrder {
    /// Control executes first, then candidate.
    ControlFirst,
    /// Candidate executes first, then control.
    CandidateFirst,
}

impl RoundOrder {
    /// Balanced alternating order for a 0-based round index.
    #[must_use]
    pub const fn for_index(index: usize) -> Self {
        if index.is_multiple_of(2) {
            Self::ControlFirst
        } else {
            Self::CandidateFirst
        }
    }

    /// Stable lowercase identifier for JSON reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ControlFirst => "control_first",
            Self::CandidateFirst => "candidate_first",
        }
    }
}

/// Cooperative interruption handle shared between a benchmark runner and its caller.
#[derive(Clone, Debug, Default)]
pub struct InterruptHandle {
    interrupted: Arc<AtomicUsize>,
    external: Option<&'static AtomicUsize>,
}

impl InterruptHandle {
    /// Creates an active, uninterrupted handle.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a handle that also directly observes a caller-owned static atomic counter
    /// (for example, an async-signal-safe `SIGINT` counter in the CLI binary) without polling lag.
    #[must_use]
    pub fn from_static_counter(counter: &'static AtomicUsize) -> Self {
        Self {
            interrupted: Arc::new(AtomicUsize::new(0)),
            external: Some(counter),
        }
    }

    /// Signals that the benchmark run should stop at the next safe checkpoint and run teardown.
    /// Calling this again during a variant's teardown cancels that blocked teardown attempt
    /// while still allowing remaining initialized variants to attempt their own teardown.
    pub fn interrupt(&self) {
        self.interrupted.fetch_add(1, Ordering::SeqCst);
    }

    /// Returns the total number of interruption signals observed by this handle.
    #[must_use]
    pub fn interrupt_count(&self) -> usize {
        let local = self.interrupted.load(Ordering::SeqCst);
        let external = self.external.map_or(0, |flag| flag.load(Ordering::SeqCst));
        local.saturating_add(external)
    }

    /// Returns whether at least one interruption has been requested.
    #[must_use]
    pub fn is_interrupted(&self) -> bool {
        self.interrupt_count() > 0
    }
}

/// Owned configuration for an equivalent-workload benchmark run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchConfig {
    warmup_rounds: usize,
    measured_rounds: usize,
    workload_name: Option<String>,
    labels: BTreeMap<String, String>,
}

impl BenchConfig {
    /// Creates a benchmark configuration requiring at least one measured round and at most
    /// [`MAX_MEASURED_ROUNDS`].
    ///
    /// # Errors
    /// Returns [`BenchError::InvalidConfig`] when `measured_rounds` is zero or exceeds
    /// [`MAX_MEASURED_ROUNDS`].
    pub fn new(measured_rounds: usize) -> Result<Self, BenchError> {
        if measured_rounds == 0 {
            return Err(BenchError::InvalidConfig(
                "measured_rounds must be at least 1".to_owned(),
            ));
        }
        if measured_rounds > MAX_MEASURED_ROUNDS {
            return Err(BenchError::InvalidConfig(format!(
                "measured_rounds ({measured_rounds}) exceeds maximum ({MAX_MEASURED_ROUNDS})"
            )));
        }
        Ok(Self {
            warmup_rounds: 1,
            measured_rounds,
            workload_name: None,
            labels: BTreeMap::new(),
        })
    }

    /// Sets the number of unmeasured warmup rounds (may be `0`, clamped to [`MAX_WARMUP_ROUNDS`]).
    #[must_use]
    pub fn with_warmup_rounds(mut self, warmup_rounds: usize) -> Self {
        self.warmup_rounds = warmup_rounds.min(MAX_WARMUP_ROUNDS);
        self
    }

    /// Fallibly sets the number of unmeasured warmup rounds, rejecting values above
    /// [`MAX_WARMUP_ROUNDS`].
    ///
    /// # Errors
    /// Returns [`BenchError::InvalidConfig`] when `warmup_rounds` exceeds [`MAX_WARMUP_ROUNDS`].
    pub fn try_with_warmup_rounds(mut self, warmup_rounds: usize) -> Result<Self, BenchError> {
        if warmup_rounds > MAX_WARMUP_ROUNDS {
            return Err(BenchError::InvalidConfig(format!(
                "warmup_rounds ({warmup_rounds}) exceeds maximum ({MAX_WARMUP_ROUNDS})"
            )));
        }
        self.warmup_rounds = warmup_rounds;
        Ok(self)
    }

    /// Sets an optional consumer-defined workload name recorded in metadata.
    #[must_use]
    pub fn with_workload_name(mut self, name: impl Into<String>) -> Self {
        self.workload_name = Some(name.into());
        self
    }

    /// Adds a consumer-defined metadata label.
    #[must_use]
    pub fn with_label(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.labels.insert(key.into(), value.into());
        self
    }

    /// Number of unmeasured warmup rounds.
    #[must_use]
    pub const fn warmup_rounds(&self) -> usize {
        self.warmup_rounds
    }

    /// Number of measured alternating rounds.
    #[must_use]
    pub const fn measured_rounds(&self) -> usize {
        self.measured_rounds
    }

    /// Optional consumer-defined workload name.
    #[must_use]
    pub fn workload_name(&self) -> Option<&str> {
        self.workload_name.as_deref()
    }

    /// Consumer-defined metadata labels.
    #[must_use]
    pub const fn labels(&self) -> &BTreeMap<String, String> {
        &self.labels
    }
}

/// Details explaining why candidate output failed equivalence validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationMismatch {
    reason: String,
    missing_outputs: Vec<String>,
    unexpected_outputs: Vec<String>,
}

impl ValidationMismatch {
    /// Creates a mismatch record with a human-readable reason.
    #[must_use]
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            missing_outputs: Vec::new(),
            unexpected_outputs: Vec::new(),
        }
    }

    /// Records expected outputs produced by control that were missing from candidate.
    #[must_use]
    pub fn with_missing_outputs<I>(mut self, missing: I) -> Self
    where
        I: IntoIterator<Item = String>,
    {
        self.missing_outputs = missing.into_iter().collect();
        self
    }

    /// Records unexpected outputs produced by candidate that were absent from control.
    #[must_use]
    pub fn with_unexpected_outputs<I>(mut self, unexpected: I) -> Self
    where
        I: IntoIterator<Item = String>,
    {
        self.unexpected_outputs = unexpected.into_iter().collect();
        self
    }

    /// Explanation of the equivalence failure.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// Expected control outputs missing from candidate output.
    #[must_use]
    pub fn missing_outputs(&self) -> &[String] {
        &self.missing_outputs
    }

    /// Unexpected candidate outputs not present in control output.
    #[must_use]
    pub fn unexpected_outputs(&self) -> &[String] {
        &self.unexpected_outputs
    }
}

/// Consumer-defined output validation outcome for a single measured round.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ValidationOutcome {
    /// Candidate output is equivalent to control output.
    Equivalent,
    /// Candidate output failed validation, invalidating the comparison.
    Invalid(ValidationMismatch),
}

impl ValidationOutcome {
    /// Returns `true` only when outputs were proven equivalent.
    #[must_use]
    pub const fn is_equivalent(&self) -> bool {
        matches!(self, Self::Equivalent)
    }
}

/// Raw timing and validation sample retained for one measured round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawSample {
    round: usize,
    order: RoundOrder,
    control_duration: Duration,
    candidate_duration: Duration,
    validation: ValidationOutcome,
}

impl RawSample {
    pub(super) const fn new(
        round: usize,
        order: RoundOrder,
        control_duration: Duration,
        candidate_duration: Duration,
        validation: ValidationOutcome,
    ) -> Self {
        Self {
            round,
            order,
            control_duration,
            candidate_duration,
            validation,
        }
    }

    /// 1-based measured round number.
    #[must_use]
    pub const fn round(&self) -> usize {
        self.round
    }

    /// Execution order used in this round.
    #[must_use]
    pub const fn order(&self) -> RoundOrder {
        self.order
    }

    /// Raw elapsed duration of the control invocation.
    #[must_use]
    pub const fn control_duration(&self) -> Duration {
        self.control_duration
    }

    /// Raw elapsed duration of the candidate invocation.
    #[must_use]
    pub const fn candidate_duration(&self) -> Duration {
        self.candidate_duration
    }

    /// Output validation outcome recorded for this round.
    #[must_use]
    pub const fn validation(&self) -> &ValidationOutcome {
        &self.validation
    }
}

/// Non-identifying environment metadata captured for a benchmark run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvironmentMetadata {
    os: String,
    arch: String,
    family: String,
    logical_cpus: Option<usize>,
    profiling_available: bool,
    ruvek_version: String,
    workload_name: Option<String>,
    labels: BTreeMap<String, String>,
}

impl EnvironmentMetadata {
    /// Captures platform and configuration metadata without hostnames, usernames, or paths.
    #[must_use]
    pub fn capture(config: &BenchConfig) -> Self {
        Self {
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            family: std::env::consts::FAMILY.to_owned(),
            logical_cpus: std::thread::available_parallelism()
                .ok()
                .map(NonZeroUsize::get),
            profiling_available: false,
            ruvek_version: env!("CARGO_PKG_VERSION").to_owned(),
            workload_name: config.workload_name().map(ToOwned::to_owned),
            labels: config.labels().clone(),
        }
    }

    /// Operating system identifier (`std::env::consts::OS`).
    #[must_use]
    pub fn os(&self) -> &str {
        &self.os
    }

    /// CPU architecture identifier (`std::env::consts::ARCH`).
    #[must_use]
    pub fn arch(&self) -> &str {
        &self.arch
    }

    /// Platform family identifier (`std::env::consts::FAMILY`).
    #[must_use]
    pub fn family(&self) -> &str {
        &self.family
    }

    /// Logical CPU count reported by the runtime, if available.
    #[must_use]
    pub const fn logical_cpus(&self) -> Option<usize> {
        self.logical_cpus
    }

    /// Whether optional profiling/sample collection was active during this run.
    #[must_use]
    pub const fn profiling_available(&self) -> bool {
        self.profiling_available
    }

    /// Ruvek crate version that produced this report.
    #[must_use]
    pub fn ruvek_version(&self) -> &str {
        &self.ruvek_version
    }

    /// Optional consumer-defined workload name.
    #[must_use]
    pub fn workload_name(&self) -> Option<&str> {
        self.workload_name.as_deref()
    }

    /// Consumer-defined metadata labels.
    #[must_use]
    pub const fn labels(&self) -> &BTreeMap<String, String> {
        &self.labels
    }
}

/// Summary of teardown execution across initialized variants.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TeardownReport {
    control_attempted: bool,
    control_succeeded: bool,
    candidate_attempted: bool,
    candidate_succeeded: bool,
    errors: Vec<String>,
}

impl TeardownReport {
    pub(super) fn record(&mut self, variant: Variant, result: Result<(), BenchError>) {
        match variant {
            Variant::Control => {
                self.control_attempted = true;
                match result {
                    Ok(()) => self.control_succeeded = true,
                    Err(error) => self.errors.push(format!("control teardown: {error}")),
                }
            }
            Variant::Candidate => {
                self.candidate_attempted = true;
                match result {
                    Ok(()) => self.candidate_succeeded = true,
                    Err(error) => self.errors.push(format!("candidate teardown: {error}")),
                }
            }
        }
    }

    /// Whether control teardown was attempted.
    #[must_use]
    pub const fn control_attempted(&self) -> bool {
        self.control_attempted
    }

    /// Whether control teardown succeeded.
    #[must_use]
    pub const fn control_succeeded(&self) -> bool {
        self.control_succeeded
    }

    /// Whether candidate teardown was attempted.
    #[must_use]
    pub const fn candidate_attempted(&self) -> bool {
        self.candidate_attempted
    }

    /// Whether candidate teardown succeeded.
    #[must_use]
    pub const fn candidate_succeeded(&self) -> bool {
        self.candidate_succeeded
    }

    /// Errors collected during teardown, if any.
    #[must_use]
    pub fn errors(&self) -> &[String] {
        &self.errors
    }

    /// Returns `true` when every attempted teardown completed without error.
    #[must_use]
    pub const fn all_succeeded(&self) -> bool {
        self.errors.is_empty()
            && (!self.control_attempted || self.control_succeeded)
            && (!self.candidate_attempted || self.candidate_succeeded)
    }
}

/// Descriptive timing summary emitted ONLY when [`BenchStatus::Valid`] holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimingSummary {
    rounds: usize,
    control_total: Duration,
    candidate_total: Duration,
    control_min: Duration,
    control_median: Duration,
    control_max: Duration,
    candidate_min: Duration,
    candidate_median: Duration,
    candidate_max: Duration,
}

impl TimingSummary {
    pub(super) fn from_valid_samples(samples: &[RawSample]) -> Option<Self> {
        if samples.is_empty()
            || samples
                .iter()
                .any(|sample| !sample.validation().is_equivalent())
        {
            return None;
        }
        let mut control: Vec<Duration> = samples.iter().map(RawSample::control_duration).collect();
        let mut candidate: Vec<Duration> =
            samples.iter().map(RawSample::candidate_duration).collect();
        control.sort_unstable();
        candidate.sort_unstable();

        let control_total = control
            .iter()
            .copied()
            .fold(Duration::ZERO, |acc, d| acc.saturating_add(d));
        let candidate_total = candidate
            .iter()
            .copied()
            .fold(Duration::ZERO, |acc, d| acc.saturating_add(d));

        Some(Self {
            rounds: samples.len(),
            control_total,
            candidate_total,
            control_min: control[0],
            control_median: median_duration(&control),
            control_max: control[control.len() - 1],
            candidate_min: candidate[0],
            candidate_median: median_duration(&candidate),
            candidate_max: candidate[candidate.len() - 1],
        })
    }

    /// Number of valid measured rounds summarized.
    #[must_use]
    pub const fn rounds(&self) -> usize {
        self.rounds
    }

    /// Total elapsed control time across valid measured rounds.
    #[must_use]
    pub const fn control_total(&self) -> Duration {
        self.control_total
    }

    /// Total elapsed candidate time across valid measured rounds.
    #[must_use]
    pub const fn candidate_total(&self) -> Duration {
        self.candidate_total
    }

    /// Minimum control round duration.
    #[must_use]
    pub const fn control_min(&self) -> Duration {
        self.control_min
    }

    /// Median control round duration.
    #[must_use]
    pub const fn control_median(&self) -> Duration {
        self.control_median
    }

    /// Maximum control round duration.
    #[must_use]
    pub const fn control_max(&self) -> Duration {
        self.control_max
    }

    /// Minimum candidate round duration.
    #[must_use]
    pub const fn candidate_min(&self) -> Duration {
        self.candidate_min
    }

    /// Median candidate round duration.
    #[must_use]
    pub const fn candidate_median(&self) -> Duration {
        self.candidate_median
    }

    /// Maximum candidate round duration.
    #[must_use]
    pub const fn candidate_max(&self) -> Duration {
        self.candidate_max
    }
}

fn median_duration(sorted: &[Duration]) -> Duration {
    let mid = sorted.len() / 2;
    if sorted.len().is_multiple_of(2) {
        let lower = sorted[mid - 1].as_nanos();
        let upper = sorted[mid].as_nanos();
        let avg = lower.midpoint(upper);
        let clamped = u64::try_from(avg).unwrap_or(u64::MAX);
        Duration::from_nanos(clamped)
    } else {
        sorted[mid]
    }
}

/// Top-level verdict of a benchmark run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BenchStatus {
    /// All measured rounds completed, outputs validated equivalent, and teardown succeeded.
    Valid,
    /// Candidate output failed validation; comparison is invalid before timing interpretation.
    InvalidComparison,
    /// Run was interrupted or failed before producing a complete valid comparison.
    Incomplete,
}

impl BenchStatus {
    /// Stable lowercase identifier for JSON reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::InvalidComparison => "invalid_comparison",
            Self::Incomplete => "incomplete",
        }
    }
}

/// Structured reason for [`BenchStatus::Incomplete`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IncompleteReason {
    /// Cooperative or signal interruption stopped execution before completion.
    Interrupted {
        /// Lifecycle phase during which interruption was observed.
        phase: Phase,
        /// Number of complete measured rounds recorded before interruption.
        completed_rounds: usize,
    },
    /// Consumer setup returned an error.
    SetupFailed {
        /// Variant whose setup failed.
        variant: Variant,
        /// Error description.
        message: String,
    },
    /// Consumer workload execution returned an error.
    ExecutionFailed {
        /// Phase during which execution failed.
        phase: Phase,
        /// Variant that failed.
        variant: Variant,
        /// 1-based round number within the phase.
        round: usize,
        /// Error description.
        message: String,
    },
    /// Teardown returned one or more errors after execution.
    TeardownFailed {
        /// Joined teardown error summary.
        message: String,
    },
}

/// Complete report returned by both the Rust SDK and `ruvek bench` CLI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchReport {
    schema_version: u32,
    status: BenchStatus,
    warmup_rounds_completed: usize,
    measured_rounds_requested: usize,
    raw_samples: Vec<RawSample>,
    invalid_reason: Option<ValidationMismatch>,
    incomplete_reason: Option<IncompleteReason>,
    teardown: TeardownReport,
    metadata: EnvironmentMetadata,
    timing_summary: Option<TimingSummary>,
}

impl BenchReport {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        status: BenchStatus,
        warmup_rounds_completed: usize,
        measured_rounds_requested: usize,
        raw_samples: Vec<RawSample>,
        invalid_reason: Option<ValidationMismatch>,
        incomplete_reason: Option<IncompleteReason>,
        teardown: TeardownReport,
        metadata: EnvironmentMetadata,
    ) -> Self {
        let timing_summary = if status == BenchStatus::Valid
            && raw_samples.len() == measured_rounds_requested
            && invalid_reason.is_none()
            && incomplete_reason.is_none()
            && teardown.all_succeeded()
        {
            TimingSummary::from_valid_samples(&raw_samples)
        } else {
            None
        };
        Self {
            schema_version: CURRENT_BENCH_SCHEMA_VERSION,
            status,
            warmup_rounds_completed,
            measured_rounds_requested,
            raw_samples,
            invalid_reason,
            incomplete_reason,
            teardown,
            metadata,
            timing_summary,
        }
    }

    /// Report JSON schema version.
    #[must_use]
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Top-level benchmark status.
    #[must_use]
    pub const fn status(&self) -> BenchStatus {
        self.status
    }

    /// Number of warmup rounds completed before measurement.
    #[must_use]
    pub const fn warmup_rounds_completed(&self) -> usize {
        self.warmup_rounds_completed
    }

    /// Number of measured rounds requested by the configuration.
    #[must_use]
    pub const fn measured_rounds_requested(&self) -> usize {
        self.measured_rounds_requested
    }

    /// Raw samples retained for measured rounds.
    #[must_use]
    pub fn raw_samples(&self) -> &[RawSample] {
        &self.raw_samples
    }

    /// Validation failure details when output equivalence failed, even if a subsequent
    /// lifecycle error or interruption transitioned [`Self::status`] to [`BenchStatus::Incomplete`].
    #[must_use]
    pub const fn invalid_reason(&self) -> Option<&ValidationMismatch> {
        self.invalid_reason.as_ref()
    }

    /// Incomplete run details when [`Self::status`] is [`BenchStatus::Incomplete`].
    #[must_use]
    pub const fn incomplete_reason(&self) -> Option<&IncompleteReason> {
        self.incomplete_reason.as_ref()
    }

    /// Teardown outcome recorded after execution.
    #[must_use]
    pub const fn teardown(&self) -> &TeardownReport {
        &self.teardown
    }

    /// Environment metadata recorded for this run.
    #[must_use]
    pub const fn metadata(&self) -> &EnvironmentMetadata {
        &self.metadata
    }

    /// Timing summary, guaranteed `None` whenever comparison is invalid or incomplete.
    #[must_use]
    pub const fn timing_summary(&self) -> Option<&TimingSummary> {
        self.timing_summary.as_ref()
    }

    /// Canonical CLI exit code (`0` valid, `1` invalid comparison, `2` incomplete).
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self.status {
            BenchStatus::Valid => 0,
            BenchStatus::InvalidComparison => 1,
            BenchStatus::Incomplete => 2,
        }
    }
}

/// Owned error type for benchmark configuration and workload lifecycle failures.
#[derive(Debug)]
#[non_exhaustive]
pub enum BenchError {
    /// Invalid configuration parameter.
    InvalidConfig(String),
    /// Setup failed.
    Setup(String),
    /// Workload execution failed.
    Execution(String),
    /// Teardown failed.
    Teardown(String),
    /// Underlying I/O error.
    Io(io::Error),
}

impl fmt::Display for BenchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(message) => write!(f, "invalid benchmark config: {message}"),
            Self::Setup(message) => write!(f, "setup failed: {message}"),
            Self::Execution(message) => write!(f, "execution failed: {message}"),
            Self::Teardown(message) => write!(f, "teardown failed: {message}"),
            Self::Io(error) => write!(f, "I/O error: {error}"),
        }
    }
}

impl Error for BenchError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for BenchError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
