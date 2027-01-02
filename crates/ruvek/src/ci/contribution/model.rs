// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Domain types for contribution evidence, head-only policy edits, and sanitized findings.

use std::collections::BTreeMap;
use std::fmt;

use crate::ci::changes::{InventoryKind, ProtectedPolicyIdentity, Revision};

use super::policy::{ContributionRuleKind, ContributionRules};

/// Candidate policy configuration observed at the pull request head revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidatePolicyEdit {
    head_revision: Revision,
    rules: ContributionRules,
}

impl CandidatePolicyEdit {
    /// Creates a candidate head-only policy edit bound to `head_revision`.
    #[must_use]
    pub const fn new(head_revision: Revision, rules: ContributionRules) -> Self {
        Self {
            head_revision,
            rules,
        }
    }

    /// Returns the head revision where this candidate policy was observed.
    #[must_use]
    pub fn head_revision(&self) -> &Revision {
        &self.head_revision
    }

    /// Returns the candidate opt-in rules proposed at head.
    #[must_use]
    pub const fn rules(&self) -> ContributionRules {
        self.rules
    }
}

/// Event-scoped contribution message evidence bound to `(base, head)`.
///
/// Raw message text is held only in memory for evaluation and is redacted from [`fmt::Debug`] and
/// all emitted reports.
#[derive(Clone, PartialEq, Eq)]
pub struct ContributionEvidence {
    base: Revision,
    head: Revision,
    pull_request_title: Option<String>,
    pull_request_body: Option<String>,
    commit_bodies: BTreeMap<Revision, String>,
    candidate_policy: Option<CandidatePolicyEdit>,
}

impl ContributionEvidence {
    /// Creates contribution evidence bound to `base` and `head`.
    #[must_use]
    pub const fn new(base: Revision, head: Revision) -> Self {
        Self {
            base,
            head,
            pull_request_title: None,
            pull_request_body: None,
            commit_bodies: BTreeMap::new(),
            candidate_policy: None,
        }
    }

    /// Attaches an optional pull request title.
    #[must_use]
    pub fn with_pull_request_title(mut self, title: impl Into<String>) -> Self {
        self.pull_request_title = Some(title.into());
        self
    }

    /// Attaches an optional pull request body.
    #[must_use]
    pub fn with_pull_request_body(mut self, body: impl Into<String>) -> Self {
        self.pull_request_body = Some(body.into());
        self
    }

    /// Attaches optional commit message body text for a specific commit revision.
    #[must_use]
    pub fn with_commit_body(mut self, revision: Revision, body: impl Into<String>) -> Self {
        self.commit_bodies.insert(revision, body.into());
        self
    }

    /// Attaches an optional candidate head-only policy edit to compare against the base policy.
    #[must_use]
    pub fn with_candidate_policy(mut self, candidate: CandidatePolicyEdit) -> Self {
        self.candidate_policy = Some(candidate);
        self
    }

    /// Returns the base revision the evidence claims to cover.
    #[must_use]
    pub fn base(&self) -> &Revision {
        &self.base
    }

    /// Returns the head revision the evidence claims to cover.
    #[must_use]
    pub fn head(&self) -> &Revision {
        &self.head
    }

    /// Returns the candidate head-only policy edit, if supplied.
    #[must_use]
    pub fn candidate_policy(&self) -> Option<&CandidatePolicyEdit> {
        self.candidate_policy.as_ref()
    }

    pub(super) fn pull_request_title(&self) -> Option<&str> {
        self.pull_request_title.as_deref()
    }

    pub(super) fn pull_request_body(&self) -> Option<&str> {
        self.pull_request_body.as_deref()
    }

    pub(super) fn commit_bodies(&self) -> &BTreeMap<Revision, String> {
        &self.commit_bodies
    }
}

impl fmt::Debug for ContributionEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContributionEvidence")
            .field("base", &self.base)
            .field("head", &self.head)
            .field("has_pull_request_title", &self.pull_request_title.is_some())
            .field("has_pull_request_body", &self.pull_request_body.is_some())
            .field("commit_body_count", &self.commit_bodies.len())
            .field("candidate_policy", &self.candidate_policy)
            .finish()
    }
}

/// Sanitized classification of a contribution policy violation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ContributionViolationKind {
    /// Subject was absent or did not satisfy Conventional Commits format.
    InvalidConventionalSubject,
    /// Required issue reference was not present in visible contribution text.
    MissingIssueReference,
    /// Candidate head-only policy edit attempted to disable a rule required by the base policy.
    HeadPolicyRelaxationRejected,
}

impl ContributionViolationKind {
    /// Returns a stable lowercase code for text and structured output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidConventionalSubject => "invalid_conventional_subject",
            Self::MissingIssueReference => "missing_issue_reference",
            Self::HeadPolicyRelaxationRejected => "head_policy_relaxation_rejected",
        }
    }
}

impl fmt::Display for ContributionViolationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A sanitized contribution finding carrying rule kind and optional 1-based commit position,
/// never copying message content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContributionFinding {
    kind: ContributionViolationKind,
    rule: ContributionRuleKind,
    commit_position: Option<usize>,
}

impl ContributionFinding {
    pub(super) const fn new(
        kind: ContributionViolationKind,
        rule: ContributionRuleKind,
        commit_position: Option<usize>,
    ) -> Self {
        Self {
            kind,
            rule,
            commit_position,
        }
    }

    /// Returns the violation classification.
    #[must_use]
    pub const fn kind(self) -> ContributionViolationKind {
        self.kind
    }

    /// Returns the opt-in rule associated with this finding.
    #[must_use]
    pub const fn rule(self) -> ContributionRuleKind {
        self.rule
    }

    /// Returns the 1-based position of the offending commit in the verified commit inventory,
    /// or `None` for pull-request-wide or policy-level findings.
    #[must_use]
    pub const fn commit_position(self) -> Option<usize> {
        self.commit_position
    }
}

/// Summary counters emitted for evaluated contribution reports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContributionCounts {
    commits_evaluated: usize,
    offending_commit_positions: usize,
    conventional_violations: usize,
    issue_reference_violations: usize,
    rejected_policy_relaxations: usize,
    total_findings: usize,
}

impl ContributionCounts {
    pub(super) const fn new(
        commits_evaluated: usize,
        offending_commit_positions: usize,
        conventional_violations: usize,
        issue_reference_violations: usize,
        rejected_policy_relaxations: usize,
        total_findings: usize,
    ) -> Self {
        Self {
            commits_evaluated,
            offending_commit_positions,
            conventional_violations,
            issue_reference_violations,
            rejected_policy_relaxations,
            total_findings,
        }
    }

    /// Number of commits in the verified commit inventory.
    #[must_use]
    pub const fn commits_evaluated(self) -> usize {
        self.commits_evaluated
    }

    /// Number of distinct 1-based offending commit positions.
    #[must_use]
    pub const fn offending_commit_positions(self) -> usize {
        self.offending_commit_positions
    }

    /// Number of Conventional Commits violations recorded.
    #[must_use]
    pub const fn conventional_violations(self) -> usize {
        self.conventional_violations
    }

    /// Number of missing issue reference violations recorded.
    #[must_use]
    pub const fn issue_reference_violations(self) -> usize {
        self.issue_reference_violations
    }

    /// Number of head-only policy relaxations rejected.
    #[must_use]
    pub const fn rejected_policy_relaxations(self) -> usize {
        self.rejected_policy_relaxations
    }

    /// Total findings recorded.
    #[must_use]
    pub const fn total_findings(self) -> usize {
        self.total_findings
    }
}

/// Specific sanitized reason contribution checking stopped before content judgment.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContributionIncompleteReason {
    /// Upstream file and/or commit inventory was incomplete (for example, truncated).
    InventoryIncomplete {
        /// Incomplete inventory kinds in canonical order (`Files`, then `Commits`).
        incomplete_kinds: Vec<InventoryKind>,
    },
    /// Contribution evidence claimed a different base revision than the verified inventory.
    BaseRevisionMismatch {
        /// Proven base revision on the verified inventory.
        inventory_base: Revision,
        /// Base revision attached to the evidence.
        observed_base: Revision,
    },
    /// Contribution evidence claimed a different head revision than the verified inventory.
    HeadRevisionMismatch {
        /// Proven head revision on the verified inventory.
        inventory_head: Revision,
        /// Head revision attached to the evidence.
        observed_head: Revision,
    },
    /// Candidate policy edit claimed a different head revision than the verified inventory.
    CandidateHeadMismatch {
        /// Proven head revision on the verified inventory.
        inventory_head: Revision,
        /// Head revision attached to the candidate policy edit.
        candidate_head: Revision,
    },
    /// Protected-base policy identity did not match the verified inventory policy.
    PolicyIdentityMismatch {
        /// Base revision expected by the verified inventory policy.
        expected_base: Revision,
        /// Base revision attached to the supplied contribution policy.
        observed_base: Revision,
    },
    /// Verified inventory policy identity did not carry a base policy content digest.
    PolicyDigestMissing,
    /// Supplied contribution policy rules did not match the pinned base policy digest.
    PolicyContentMismatch,
    /// Evidence supplied a commit body for a commit revision absent from the verified inventory.
    UnknownCommitBody {
        /// Unrecognized commit revision.
        revision: Revision,
    },
    /// Verified commit inventory omitted commit subjects needed by enabled contribution rules.
    MissingCommitSubjects {
        /// 1-based positions of commits whose subject was absent (`None`).
        commit_positions: Vec<usize>,
    },
}

/// Sanitized report produced when contribution rules were evaluated against a verified inventory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContributionReport {
    policy_identity: ProtectedPolicyIdentity,
    enforced_rules: ContributionRules,
    candidate_policy_relaxed: bool,
    counts: ContributionCounts,
    offending_positions: Vec<usize>,
    findings: Vec<ContributionFinding>,
}

impl ContributionReport {
    pub(super) fn new(
        policy_identity: ProtectedPolicyIdentity,
        enforced_rules: ContributionRules,
        candidate_policy_relaxed: bool,
        counts: ContributionCounts,
        offending_positions: Vec<usize>,
        findings: Vec<ContributionFinding>,
    ) -> Self {
        Self {
            policy_identity,
            enforced_rules,
            candidate_policy_relaxed,
            counts,
            offending_positions,
            findings,
        }
    }

    /// Returns `true` when zero findings were recorded under the protected-base policy.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.findings.is_empty()
    }

    /// Returns the protected-base policy identity enforced for this evaluation.
    #[must_use]
    pub fn policy_identity(&self) -> &ProtectedPolicyIdentity {
        &self.policy_identity
    }

    /// Returns the protected-base rules that were enforced.
    #[must_use]
    pub const fn enforced_rules(&self) -> ContributionRules {
        self.enforced_rules
    }

    /// Returns `true` if a candidate head-only policy edit attempted to weaken enabled rules.
    #[must_use]
    pub const fn candidate_policy_relaxed(&self) -> bool {
        self.candidate_policy_relaxed
    }

    /// Returns the summary counts for this evaluation.
    #[must_use]
    pub const fn counts(&self) -> ContributionCounts {
        self.counts
    }

    /// Returns sorted, deduplicated 1-based positions of offending commits without message content.
    #[must_use]
    pub fn offending_positions(&self) -> &[usize] {
        &self.offending_positions
    }

    /// Returns all sanitized findings in deterministic order.
    #[must_use]
    pub fn findings(&self) -> &[ContributionFinding] {
        &self.findings
    }
}

/// Sanitized report emitted when contribution checking stopped before content judgment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncompleteContributionReport {
    policy_identity: ProtectedPolicyIdentity,
    incomplete_kinds: Vec<InventoryKind>,
    reasons: Vec<ContributionIncompleteReason>,
}

impl IncompleteContributionReport {
    pub(super) fn new(
        policy_identity: ProtectedPolicyIdentity,
        incomplete_kinds: Vec<InventoryKind>,
        reasons: Vec<ContributionIncompleteReason>,
    ) -> Self {
        Self {
            policy_identity,
            incomplete_kinds,
            reasons,
        }
    }

    /// Returns the protected-base policy identity associated with the event.
    #[must_use]
    pub fn policy_identity(&self) -> &ProtectedPolicyIdentity {
        &self.policy_identity
    }

    /// Returns the incomplete upstream inventory kinds (`Files`, `Commits`, or both), if any.
    #[must_use]
    pub fn incomplete_kinds(&self) -> &[InventoryKind] {
        &self.incomplete_kinds
    }

    /// Returns all sanitized reasons why evaluation stopped before content judgment.
    #[must_use]
    pub fn reasons(&self) -> &[ContributionIncompleteReason] {
        &self.reasons
    }

    /// Always returns `false`: content judgment never runs for incomplete reports.
    #[must_use]
    pub const fn content_judged(&self) -> bool {
        false
    }
}
