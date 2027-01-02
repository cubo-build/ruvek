// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Stateless contribution message checker bound to verified inventories and protected-base policy.

use std::collections::BTreeSet;

use crate::ci::changes::{InventoryDecision, Revision, VerifiedInventory};

use super::conventional::is_conventional_subject;
use super::format;
use super::issue_ref;
use super::model::{
    ContributionCounts, ContributionEvidence, ContributionFinding, ContributionIncompleteReason,
    ContributionReport, ContributionViolationKind, IncompleteContributionReport,
};
use super::policy::{ContributionPolicy, ContributionRuleKind};

/// Top-level outcome of checking contribution messages under a protected-base policy.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContributionOutcome {
    /// Inventory and policy bindings verified; opt-in contribution rules were evaluated.
    Evaluated(ContributionReport),
    /// Evaluation stopped before content judgment because inventory or bindings were incomplete.
    Incomplete(IncompleteContributionReport),
}

impl ContributionOutcome {
    /// Returns `true` when evaluation completed and passed with zero findings.
    #[must_use]
    pub fn is_passed(&self) -> bool {
        matches!(self, Self::Evaluated(report) if report.passed())
    }

    /// Returns `true` when evaluation stopped before content judgment.
    #[must_use]
    pub const fn is_incomplete(&self) -> bool {
        matches!(self, Self::Incomplete(_))
    }

    /// Returns the evaluated report when content judgment ran.
    #[must_use]
    pub fn evaluated(&self) -> Option<&ContributionReport> {
        match self {
            Self::Evaluated(report) => Some(report),
            Self::Incomplete(_) => None,
        }
    }

    /// Returns the incomplete report when checking stopped before content judgment.
    #[must_use]
    pub fn incomplete(&self) -> Option<&IncompleteContributionReport> {
        match self {
            Self::Evaluated(_) => None,
            Self::Incomplete(report) => Some(report),
        }
    }

    /// Renders a sanitized plain-text report exposing policy identity and offending positions
    /// without copying message content.
    #[must_use]
    pub fn render_text(&self) -> String {
        format::render_text(self)
    }

    /// Renders a deterministic, sanitized JSON report exposing policy identity and offending
    /// positions without copying message content.
    #[must_use]
    pub fn render_structured(&self) -> String {
        format::render_structured(self)
    }
}

/// Stateless evaluator for opt-in contribution message rules under protected-base policy.
#[derive(Clone, Copy, Debug, Default)]
pub struct ContributionChecker;

impl ContributionChecker {
    /// Creates a new stateless [`ContributionChecker`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Evaluates contribution messages from a reconciled [`InventoryDecision`].
    ///
    /// If either the file or commit inventory is incomplete (for example due to truncation),
    /// checking stops immediately before content judgment and returns
    /// [`ContributionOutcome::Incomplete`].
    #[must_use]
    pub fn check_decision(
        &self,
        decision: &InventoryDecision,
        policy: &ContributionPolicy,
        evidence: &ContributionEvidence,
    ) -> ContributionOutcome {
        match decision {
            InventoryDecision::Incomplete(incomplete) => {
                let incomplete_kinds = incomplete.incomplete_kinds();
                ContributionOutcome::Incomplete(IncompleteContributionReport::new(
                    incomplete.policy().clone(),
                    incomplete_kinds.clone(),
                    vec![ContributionIncompleteReason::InventoryIncomplete { incomplete_kinds }],
                ))
            }
            InventoryDecision::Complete(verified) => {
                self.check_verified(verified, policy, evidence)
            }
        }
    }

    /// Evaluates contribution messages against a [`VerifiedInventory`] and base-pinned
    /// [`ContributionPolicy`].
    #[must_use]
    pub fn check_verified(
        &self,
        inventory: &VerifiedInventory,
        policy: &ContributionPolicy,
        evidence: &ContributionEvidence,
    ) -> ContributionOutcome {
        let mut reasons = Vec::new();
        check_bindings(inventory, policy, evidence, &mut reasons);
        if !reasons.is_empty() {
            return ContributionOutcome::Incomplete(IncompleteContributionReport::new(
                inventory.policy().clone(),
                Vec::new(),
                reasons,
            ));
        }

        let enforced_rules = policy.rules();
        let commits = inventory.commits().commits();
        let missing_subject_positions: Vec<usize> = commits
            .iter()
            .enumerate()
            .filter_map(|(index, commit)| commit.subject().is_none().then_some(index + 1))
            .collect();

        if enforced_rules.require_conventional_commits() && !missing_subject_positions.is_empty() {
            return ContributionOutcome::Incomplete(IncompleteContributionReport::new(
                inventory.policy().clone(),
                Vec::new(),
                vec![ContributionIncompleteReason::MissingCommitSubjects {
                    commit_positions: missing_subject_positions,
                }],
            ));
        }

        let has_ref =
            enforced_rules.require_issue_reference() && has_issue_reference(inventory, evidence);
        if enforced_rules.require_issue_reference()
            && !has_ref
            && !missing_subject_positions.is_empty()
        {
            return ContributionOutcome::Incomplete(IncompleteContributionReport::new(
                inventory.policy().clone(),
                Vec::new(),
                vec![ContributionIncompleteReason::MissingCommitSubjects {
                    commit_positions: missing_subject_positions,
                }],
            ));
        }

        let mut findings = Vec::new();
        let mut offending_positions = BTreeSet::new();
        let mut conventional_violations = 0usize;
        let mut issue_reference_violations = 0usize;
        let mut rejected_policy_relaxations = 0usize;

        if let Some(candidate) = evidence.candidate_policy() {
            for relaxed_rule in candidate.rules().relaxed_relative_to(enforced_rules) {
                rejected_policy_relaxations += 1;
                findings.push(ContributionFinding::new(
                    ContributionViolationKind::HeadPolicyRelaxationRejected,
                    relaxed_rule,
                    None,
                ));
            }
        }

        if enforced_rules.require_conventional_commits() {
            if let Some(title) = evidence.pull_request_title()
                && !is_conventional_subject(title)
            {
                conventional_violations += 1;
                findings.push(ContributionFinding::new(
                    ContributionViolationKind::InvalidConventionalSubject,
                    ContributionRuleKind::ConventionalCommits,
                    None,
                ));
            }

            for (index, commit) in commits.iter().enumerate() {
                let position = index + 1;
                if let Some(subject) = commit.subject()
                    && !is_conventional_subject(subject)
                {
                    conventional_violations += 1;
                    offending_positions.insert(position);
                    findings.push(ContributionFinding::new(
                        ContributionViolationKind::InvalidConventionalSubject,
                        ContributionRuleKind::ConventionalCommits,
                        Some(position),
                    ));
                }
            }
        }

        if enforced_rules.require_issue_reference() && !has_ref {
            issue_reference_violations += 1;
            findings.push(ContributionFinding::new(
                ContributionViolationKind::MissingIssueReference,
                ContributionRuleKind::IssueReference,
                None,
            ));
        }

        let offending_positions: Vec<usize> = offending_positions.into_iter().collect();
        let counts = ContributionCounts::new(
            commits.len(),
            offending_positions.len(),
            conventional_violations,
            issue_reference_violations,
            rejected_policy_relaxations,
            findings.len(),
        );

        ContributionOutcome::Evaluated(ContributionReport::new(
            inventory.policy().clone(),
            enforced_rules,
            rejected_policy_relaxations > 0,
            counts,
            offending_positions,
            findings,
        ))
    }
}

fn check_bindings(
    inventory: &VerifiedInventory,
    policy: &ContributionPolicy,
    evidence: &ContributionEvidence,
    reasons: &mut Vec<ContributionIncompleteReason>,
) {
    if policy.identity() != inventory.policy()
        || policy.identity().base_revision() != inventory.base()
    {
        reasons.push(ContributionIncompleteReason::PolicyIdentityMismatch {
            expected_base: inventory.policy().base_revision().clone(),
            observed_base: policy.identity().base_revision().clone(),
        });
    } else {
        match inventory.policy().policy_digest() {
            None => reasons.push(ContributionIncompleteReason::PolicyDigestMissing),
            Some(expected) if expected != policy.content_digest() => {
                reasons.push(ContributionIncompleteReason::PolicyContentMismatch);
            }
            Some(_) => {}
        }
    }

    if evidence.base() != inventory.base() {
        reasons.push(ContributionIncompleteReason::BaseRevisionMismatch {
            inventory_base: inventory.base().clone(),
            observed_base: evidence.base().clone(),
        });
    }

    if evidence.head() != inventory.head() {
        reasons.push(ContributionIncompleteReason::HeadRevisionMismatch {
            inventory_head: inventory.head().clone(),
            observed_head: evidence.head().clone(),
        });
    }

    if let Some(candidate) = evidence.candidate_policy()
        && candidate.head_revision() != inventory.head()
    {
        reasons.push(ContributionIncompleteReason::CandidateHeadMismatch {
            inventory_head: inventory.head().clone(),
            candidate_head: candidate.head_revision().clone(),
        });
    }

    let known_commits: BTreeSet<&Revision> = inventory
        .commits()
        .commits()
        .iter()
        .map(crate::ci::changes::CommitRecord::revision)
        .collect();
    for revision in evidence.commit_bodies().keys() {
        if !known_commits.contains(revision) {
            reasons.push(ContributionIncompleteReason::UnknownCommitBody {
                revision: revision.clone(),
            });
        }
    }
}

fn has_issue_reference(inventory: &VerifiedInventory, evidence: &ContributionEvidence) -> bool {
    let has_visible_link = |text: &str| issue_ref::links(&issue_ref::visible(text));

    if evidence.pull_request_title().is_some_and(has_visible_link) {
        return true;
    }

    if evidence.pull_request_body().is_some_and(has_visible_link) {
        return true;
    }

    for commit in inventory.commits().commits() {
        if commit.subject().is_some_and(has_visible_link) {
            return true;
        }
        if evidence
            .commit_bodies()
            .get(commit.revision())
            .map(String::as_str)
            .is_some_and(has_visible_link)
        {
            return true;
        }
    }

    false
}
