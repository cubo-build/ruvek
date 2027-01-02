// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::ci::workflows::Limits;

/// Versioned policy governing changes to declared CI job time budgets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetPolicy {
    require_evidence_on_increase: bool,
    require_approval_on_increase: bool,
    min_evidence_samples: usize,
    default_job_timeout: Option<Duration>,
    limits: Limits,
}

impl Default for BudgetPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl BudgetPolicy {
    /// Creates a fail-closed policy requiring both timing evidence and a
    /// matching revision approval record for every budget increase.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            require_evidence_on_increase: true,
            require_approval_on_increase: true,
            min_evidence_samples: 1,
            default_job_timeout: None,
            limits: Limits::new(),
        }
    }

    /// Configures whether timing evidence is required when a deadline increases.
    #[must_use]
    pub const fn with_require_evidence(mut self, required: bool) -> Self {
        self.require_evidence_on_increase = required;
        self
    }

    /// Configures whether an approval record is required when a deadline increases.
    #[must_use]
    pub const fn with_require_approval(mut self, required: bool) -> Self {
        self.require_approval_on_increase = required;
        self
    }

    /// Configures the minimum number of timing samples required in evidence
    /// (clamped to at least 1).
    #[must_use]
    pub const fn with_min_evidence_samples(mut self, min_samples: usize) -> Self {
        self.min_evidence_samples = if min_samples == 0 { 1 } else { min_samples };
        self
    }

    /// Configures an optional inherited default timeout for runner jobs that do
    /// not declare `timeout-minutes`. When unset, missing timeouts produce an
    /// incomplete analysis.
    #[must_use]
    pub const fn with_default_job_timeout(mut self, timeout: Duration) -> Self {
        self.default_job_timeout = Some(timeout);
        self
    }

    /// Replaces the workflow YAML parser and file size limits.
    #[must_use]
    pub const fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Whether timing evidence is required on budget increases.
    #[must_use]
    pub const fn require_evidence(&self) -> bool {
        self.require_evidence_on_increase
    }

    /// Whether a matching approval record is required on budget increases.
    #[must_use]
    pub const fn require_approval(&self) -> bool {
        self.require_approval_on_increase
    }

    /// Minimum number of samples required for valid timing evidence.
    #[must_use]
    pub const fn min_evidence_samples(&self) -> usize {
        self.min_evidence_samples
    }

    /// Optional policy-level default timeout for runner jobs.
    #[must_use]
    pub const fn default_job_timeout(&self) -> Option<Duration> {
        self.default_job_timeout
    }

    /// Active parser and file size limits.
    #[must_use]
    pub const fn limits(&self) -> &Limits {
        &self.limits
    }
}

/// How a job's effective timeout was determined.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum DeadlineSource {
    /// Declared directly on the job (including YAML anchor/merge keys).
    Direct,
    /// Inherited from workflow-level `timeout-minutes` or `defaults.timeout-minutes`.
    WorkflowDefault,
    /// Inherited from a local reusable workflow called via `uses:`.
    ReusableWorkflow { workflow: PathBuf, job: String },
    /// Inherited from [`BudgetPolicy::default_job_timeout`].
    PolicyDefault,
}

/// Identifies a resolved CI job stage in a workflow.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BudgetStage {
    workflow_path: PathBuf,
    job: String,
    line: usize,
    source: DeadlineSource,
}

impl BudgetStage {
    pub(crate) fn new(
        workflow_path: PathBuf,
        job: String,
        line: usize,
        source: DeadlineSource,
    ) -> Self {
        Self {
            workflow_path,
            job,
            line,
            source,
        }
    }

    /// Workflow path owning this stage.
    #[must_use]
    pub fn workflow_path(&self) -> &Path {
        &self.workflow_path
    }

    /// Job or nested reusable stage identifier (for example `test` or `verify/test`).
    #[must_use]
    pub fn job(&self) -> &str {
        &self.job
    }

    /// One-based line number where the deadline or job is declared.
    #[must_use]
    pub const fn line(&self) -> usize {
        self.line
    }

    /// How the effective deadline was obtained.
    #[must_use]
    pub fn source(&self) -> &DeadlineSource {
        &self.source
    }

    /// Canonical stage label combining workflow path and job identifier.
    #[must_use]
    pub fn label(&self) -> String {
        format!("{}::{}", self.workflow_path.display(), self.job)
    }
}

impl fmt::Display for BudgetStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}::{}", self.workflow_path.display(), self.job)
    }
}

/// Declared timing evidence supporting a budget increase for a specific stage
/// and revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimingEvidence {
    workflow_path: PathBuf,
    job: String,
    revision: String,
    observed_duration: Duration,
    sample_count: usize,
    source: String,
}

impl TimingEvidence {
    /// Creates a timing evidence record for a workflow stage at `revision`.
    #[must_use]
    pub fn new(
        workflow_path: impl AsRef<Path>,
        job: impl Into<String>,
        revision: impl Into<String>,
        observed_duration: Duration,
        sample_count: usize,
        source: impl Into<String>,
    ) -> Self {
        Self {
            workflow_path: normalize_stage_path(workflow_path.as_ref()),
            job: job.into(),
            revision: revision.into(),
            observed_duration,
            sample_count,
            source: source.into(),
        }
    }

    /// Normalized workflow path this evidence applies to.
    #[must_use]
    pub fn workflow_path(&self) -> &Path {
        &self.workflow_path
    }

    /// Stage job identifier this evidence applies to.
    #[must_use]
    pub fn job(&self) -> &str {
        &self.job
    }

    /// Revision identifier for which the timing measurements were collected.
    #[must_use]
    pub fn revision(&self) -> &str {
        &self.revision
    }

    /// Measured duration justifying the proposed limit.
    #[must_use]
    pub const fn observed_duration(&self) -> Duration {
        self.observed_duration
    }

    /// Number of observations included in the measurement.
    #[must_use]
    pub const fn sample_count(&self) -> usize {
        self.sample_count
    }

    /// Declared provenance or measurement label.
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }
}

/// Explicit approval record authorizing a budget increase for a specific stage
/// and exact revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRecord {
    workflow_path: PathBuf,
    job: String,
    revision: String,
    approver: String,
    approved_limit: Duration,
    reason: String,
}

impl ApprovalRecord {
    /// Creates an approval record bound to `revision` and `approved_limit`.
    #[must_use]
    pub fn new(
        workflow_path: impl AsRef<Path>,
        job: impl Into<String>,
        revision: impl Into<String>,
        approver: impl Into<String>,
        approved_limit: Duration,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            workflow_path: normalize_stage_path(workflow_path.as_ref()),
            job: job.into(),
            revision: revision.into(),
            approver: approver.into(),
            approved_limit,
            reason: reason.into(),
        }
    }

    /// Normalized workflow path this approval applies to.
    #[must_use]
    pub fn workflow_path(&self) -> &Path {
        &self.workflow_path
    }

    /// Stage job identifier this approval applies to.
    #[must_use]
    pub fn job(&self) -> &str {
        &self.job
    }

    /// Exact proposed revision authorized by this approval.
    #[must_use]
    pub fn revision(&self) -> &str {
        &self.revision
    }

    /// Approver identifier.
    #[must_use]
    pub fn approver(&self) -> &str {
        &self.approver
    }

    /// Maximum deadline authorized by this approval.
    #[must_use]
    pub const fn approved_limit(&self) -> Duration {
        self.approved_limit
    }

    /// Declared reason for approving the increase.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

/// Aggregate result of checking CI time budget changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BudgetOutcome {
    /// Every mandatory comparison completed and satisfied the declared policy.
    Passed,
    /// Every mandatory comparison completed, and at least one policy rule failed.
    Violation,
    /// At least one mandatory input or timeout could not be resolved.
    Incomplete,
}

/// Direction of a resolved stage deadline between base and head.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum BudgetChangeKind {
    Unchanged,
    Decreased,
    Increased,
    Added,
    Removed,
}

/// Comparison record for a single resolved CI stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetChange {
    stage: BudgetStage,
    previous_limit: Option<Duration>,
    proposed_limit: Option<Duration>,
    kind: BudgetChangeKind,
}

impl BudgetChange {
    pub(crate) fn new(
        stage: BudgetStage,
        previous_limit: Option<Duration>,
        proposed_limit: Option<Duration>,
        kind: BudgetChangeKind,
    ) -> Self {
        Self {
            stage,
            previous_limit,
            proposed_limit,
            kind,
        }
    }

    /// Affected stage.
    #[must_use]
    pub fn stage(&self) -> &BudgetStage {
        &self.stage
    }

    /// Effective deadline at base, if the stage existed at base.
    #[must_use]
    pub const fn previous_limit(&self) -> Option<Duration> {
        self.previous_limit
    }

    /// Effective deadline at head, if the stage exists at head.
    #[must_use]
    pub const fn proposed_limit(&self) -> Option<Duration> {
        self.proposed_limit
    }

    /// Classification of the deadline change.
    #[must_use]
    pub const fn kind(&self) -> BudgetChangeKind {
        self.kind
    }
}

/// Policy violation reported for a budget increase.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BudgetViolationKind {
    MissingTimingEvidence,
    InsufficientTimingEvidence {
        observed_samples: usize,
        required_samples: usize,
    },
    InvalidTimingEvidence {
        reason: String,
    },
    EvidenceRevisionMismatch {
        expected_revision: String,
        evidence_revision: String,
    },
    MissingApproval,
    ApprovalRevisionMismatch {
        expected_revision: String,
        approved_revision: String,
    },
    ApprovalLimitExceeded {
        approved_limit: Duration,
        proposed_limit: Duration,
    },
    InvalidApproval {
        reason: String,
    },
}

/// Reason a budget analysis could not be completed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BudgetIncompleteKind {
    MissingBase,
    NoWorkflows,
    MissingRevision,
    DynamicTimeout { expression: String },
    InvalidTimeout { value: String },
    MissingTimeout,
    UnresolvedReusableWorkflow { reference: String },
    CyclicReusableWorkflow { reference: String },
    AmbiguousStageIdentity { workflow: PathBuf, job: String },
    FileSizeLimit { max_bytes: usize },
    DepthLimit { max_depth: usize },
    RecursiveAlias { name: String },
    AliasLimit { max_aliases: usize },
    AliasDepthLimit { max_alias_depth: usize },
    UnknownAlias { name: String },
    ParseError { message: String },
    Unreadable { message: String },
    NotRegularFile,
}

/// Classification of a [`BudgetFinding`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BudgetFindingKind {
    Violation(BudgetViolationKind),
    Incomplete(BudgetIncompleteKind),
}

/// A single policy violation or incomplete-analysis finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetFinding {
    stage: Option<BudgetStage>,
    previous_limit: Option<Duration>,
    proposed_limit: Option<Duration>,
    kind: BudgetFindingKind,
    message: String,
}

impl BudgetFinding {
    pub(crate) fn violation(
        stage: BudgetStage,
        previous_limit: Duration,
        proposed_limit: Duration,
        kind: BudgetViolationKind,
        message: impl Into<String>,
    ) -> Self {
        Self {
            stage: Some(stage),
            previous_limit: Some(previous_limit),
            proposed_limit: Some(proposed_limit),
            kind: BudgetFindingKind::Violation(kind),
            message: message.into(),
        }
    }

    pub(crate) fn incomplete(
        stage: Option<BudgetStage>,
        kind: BudgetIncompleteKind,
        message: impl Into<String>,
    ) -> Self {
        Self {
            stage,
            previous_limit: None,
            proposed_limit: None,
            kind: BudgetFindingKind::Incomplete(kind),
            message: message.into(),
        }
    }

    /// Affected stage, when the finding maps to a specific workflow job.
    #[must_use]
    pub fn stage(&self) -> Option<&BudgetStage> {
        self.stage.as_ref()
    }

    /// Previous resolved limit, when applicable.
    #[must_use]
    pub const fn previous_limit(&self) -> Option<Duration> {
        self.previous_limit
    }

    /// Proposed resolved limit, when applicable.
    #[must_use]
    pub const fn proposed_limit(&self) -> Option<Duration> {
        self.proposed_limit
    }

    /// Structured classification of the finding.
    #[must_use]
    pub fn kind(&self) -> &BudgetFindingKind {
        &self.kind
    }

    /// Human-readable diagnostic message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns `true` if this finding is a policy violation.
    #[must_use]
    pub const fn is_violation(&self) -> bool {
        matches!(self.kind, BudgetFindingKind::Violation(_))
    }

    /// Returns `true` if this finding indicates incomplete analysis.
    #[must_use]
    pub const fn is_incomplete(&self) -> bool {
        matches!(self.kind, BudgetFindingKind::Incomplete(_))
    }
}

impl fmt::Display for BudgetFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(stage) = &self.stage {
            write!(f, "{stage}: {}", self.message)?;
        } else {
            write!(f, "{}", self.message)?;
        }
        if let (Some(prev), Some(next)) = (self.previous_limit, self.proposed_limit) {
            write!(
                f,
                " (previous={}m, proposed={}m)",
                prev.as_secs() / 60,
                next.as_secs() / 60
            )?;
        }
        Ok(())
    }
}

/// Immutable report returned by [`crate::ci::budgets::BudgetChecker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetReport {
    outcome: BudgetOutcome,
    base_revision: Option<String>,
    head_revision: String,
    changes: Vec<BudgetChange>,
    findings: Vec<BudgetFinding>,
}

impl BudgetReport {
    pub(crate) fn build(
        base_revision: Option<String>,
        head_revision: String,
        mut changes: Vec<BudgetChange>,
        mut findings: Vec<BudgetFinding>,
    ) -> Self {
        changes.sort_by(|a, b| a.stage.cmp(&b.stage));
        findings.sort_by(|a, b| a.stage.cmp(&b.stage).then(a.message.cmp(&b.message)));
        let outcome = if findings.iter().any(BudgetFinding::is_incomplete) {
            BudgetOutcome::Incomplete
        } else if findings.iter().any(BudgetFinding::is_violation) {
            BudgetOutcome::Violation
        } else {
            BudgetOutcome::Passed
        };
        Self {
            outcome,
            base_revision,
            head_revision,
            changes,
            findings,
        }
    }

    /// Aggregate evaluation outcome.
    #[must_use]
    pub const fn outcome(&self) -> BudgetOutcome {
        self.outcome
    }

    /// Returns `true` when [`Self::outcome`] is [`BudgetOutcome::Passed`].
    #[must_use]
    pub const fn is_passed(&self) -> bool {
        matches!(self.outcome, BudgetOutcome::Passed)
    }

    /// Base revision identifier, when a base snapshot was supplied.
    #[must_use]
    pub fn base_revision(&self) -> Option<&str> {
        self.base_revision.as_deref()
    }

    /// Proposed head revision identifier.
    #[must_use]
    pub fn head_revision(&self) -> &str {
        &self.head_revision
    }

    /// All resolved stage comparisons in deterministic order.
    #[must_use]
    pub fn changes(&self) -> &[BudgetChange] {
        &self.changes
    }

    /// All findings in deterministic order.
    #[must_use]
    pub fn findings(&self) -> &[BudgetFinding] {
        &self.findings
    }
}

pub(crate) fn normalize_stage_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy().replace('\\', "/");
    let trimmed = raw.strip_prefix("./").unwrap_or(&raw);
    PathBuf::from(trimmed)
}
