// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

use super::model::{
    ApprovalRecord, BudgetChange, BudgetChangeKind, BudgetFinding, BudgetIncompleteKind,
    BudgetPolicy, BudgetReport, BudgetStage, BudgetViolationKind, TimingEvidence,
};
use super::resolve::{ResolvedDeadline, WorkflowSnapshot, resolve_snapshot};

/// Stateless checker comparing resolved CI time budgets between base and head
/// workflow snapshots.
#[derive(Debug, Clone, Default)]
pub struct BudgetChecker {
    policy: BudgetPolicy,
}

impl BudgetChecker {
    /// Creates a checker enforcing `policy`.
    #[must_use]
    pub const fn new(policy: BudgetPolicy) -> Self {
        Self { policy }
    }

    /// Returns the active [`BudgetPolicy`].
    #[must_use]
    pub const fn policy(&self) -> &BudgetPolicy {
        &self.policy
    }

    /// Compares resolved job deadlines between `base` and `head` and validates
    /// any increases against `evidence` and `approvals`.
    #[must_use]
    pub fn check(
        &self,
        base: Option<&WorkflowSnapshot>,
        head: &WorkflowSnapshot,
        evidence: &[TimingEvidence],
        approvals: &[ApprovalRecord],
    ) -> BudgetReport {
        let head_revision = head.revision().to_owned();
        let Some(base) = base else {
            return BudgetReport::build(
                None,
                head_revision,
                Vec::new(),
                vec![BudgetFinding::incomplete(
                    None,
                    BudgetIncompleteKind::MissingBase,
                    "base workflow snapshot is required to compare CI time budgets",
                )],
            );
        };
        let base_revision = Some(base.revision().to_owned());
        if base.is_empty() {
            return BudgetReport::build(
                base_revision,
                head_revision,
                Vec::new(),
                vec![BudgetFinding::incomplete(
                    None,
                    BudgetIncompleteKind::MissingBase,
                    "base workflow snapshot contains no workflow files",
                )],
            );
        }

        let resolved_base = resolve_snapshot(base, &self.policy);
        let resolved_head = resolve_snapshot(head, &self.policy);

        let mut findings = resolved_base.findings;
        findings.extend(resolved_head.findings);

        let mut keys = BTreeSet::new();
        keys.extend(resolved_base.deadlines.keys().cloned());
        keys.extend(resolved_head.deadlines.keys().cloned());

        let mut changes = Vec::new();
        let mut unmatched_base_by_decl: BTreeMap<(PathBuf, String), Vec<&ResolvedDeadline>> =
            BTreeMap::new();
        let mut unmatched_head_by_decl: BTreeMap<(PathBuf, String), Vec<&ResolvedDeadline>> =
            BTreeMap::new();
        let mut swapped_key_prev: BTreeMap<(PathBuf, String), &ResolvedDeadline> = BTreeMap::new();

        for key in keys {
            match (
                resolved_base.deadlines.get(&key),
                resolved_head.deadlines.get(&key),
            ) {
                (Some(prev), Some(next)) if prev.declaration == next.declaration => {
                    self.compare_pair(
                        prev.limit,
                        next,
                        &head_revision,
                        evidence,
                        approvals,
                        &mut changes,
                        &mut findings,
                    );
                }
                (Some(prev), Some(next)) => {
                    // Same stage key, but the underlying declaration target changed
                    // (for example `push.yml::verify` switched from `B.yml` to `A.yml`).
                    // Reconcile both sides by declaration identity instead of consuming
                    // them as a direct pair.
                    swapped_key_prev.insert(key.clone(), prev);
                    unmatched_base_by_decl
                        .entry(prev.declaration.clone())
                        .or_default()
                        .push(prev);
                    unmatched_head_by_decl
                        .entry(next.declaration.clone())
                        .or_default()
                        .push(next);
                }
                (None, Some(next)) => {
                    unmatched_head_by_decl
                        .entry(next.declaration.clone())
                        .or_default()
                        .push(next);
                }
                (Some(prev), None) => {
                    unmatched_base_by_decl
                        .entry(prev.declaration.clone())
                        .or_default()
                        .push(prev);
                }
                (None, None) => {}
            }
        }

        let mut unmatched_decls = BTreeSet::new();
        unmatched_decls.extend(unmatched_base_by_decl.keys().cloned());
        unmatched_decls.extend(unmatched_head_by_decl.keys().cloned());
        let mut consumed_swapped_base_stages: BTreeSet<(PathBuf, String)> = BTreeSet::new();

        for decl in &unmatched_decls {
            if unmatched_base_by_decl.contains_key(decl)
                && unmatched_head_by_decl.contains_key(decl)
            {
                let base_entries = &unmatched_base_by_decl[decl];
                let head_entries = &unmatched_head_by_decl[decl];
                let base_limits: BTreeSet<Duration> =
                    base_entries.iter().map(|entry| entry.limit).collect();
                let unambiguous =
                    base_entries.len() == 1 || (base_limits.len() == 1 && head_entries.len() == 1);
                if unambiguous {
                    let prev_limit = base_entries[0].limit;
                    for next in head_entries {
                        self.compare_pair(
                            prev_limit,
                            next,
                            &head_revision,
                            evidence,
                            approvals,
                            &mut changes,
                            &mut findings,
                        );
                    }
                } else {
                    for next in head_entries {
                        findings.push(BudgetFinding::incomplete(
                            Some(next.stage.clone()),
                            BudgetIncompleteKind::AmbiguousStageIdentity {
                                workflow: decl.0.clone(),
                                job: decl.1.clone(),
                            },
                            format!(
                                "stage `{}` maps ambiguously to {} base declarations for `{}::{}`",
                                next.stage,
                                base_entries.len(),
                                decl.0.display(),
                                decl.1,
                            ),
                        ));
                    }
                }
            }
        }

        for decl in &unmatched_decls {
            if !unmatched_base_by_decl.contains_key(decl)
                && let Some(head_entries) = unmatched_head_by_decl.get(decl)
            {
                for next in head_entries {
                    let key = stage_key(&next.stage);
                    if let Some(prev) = swapped_key_prev.get(&key) {
                        if unmatched_head_by_decl.contains_key(&prev.declaration) {
                            findings.push(BudgetFinding::incomplete(
                                Some(next.stage.clone()),
                                BudgetIncompleteKind::AmbiguousStageIdentity {
                                    workflow: decl.0.clone(),
                                    job: decl.1.clone(),
                                },
                                format!(
                                    "stage `{}` switched target to new declaration `{}::{}` while previous target `{}::{}` remains present",
                                    next.stage,
                                    decl.0.display(),
                                    decl.1,
                                    prev.declaration.0.display(),
                                    prev.declaration.1,
                                ),
                            ));
                        } else {
                            consumed_swapped_base_stages.insert(stage_key(&prev.stage));
                            self.compare_pair(
                                prev.limit,
                                next,
                                &head_revision,
                                evidence,
                                approvals,
                                &mut changes,
                                &mut findings,
                            );
                        }
                    } else {
                        changes.push(BudgetChange::new(
                            next.stage.clone(),
                            None,
                            Some(next.limit),
                            BudgetChangeKind::Added,
                        ));
                    }
                }
            }
        }

        for decl in &unmatched_decls {
            if !unmatched_head_by_decl.contains_key(decl)
                && let Some(base_entries) = unmatched_base_by_decl.get(decl)
            {
                for prev in base_entries {
                    if !consumed_swapped_base_stages.contains(&stage_key(&prev.stage)) {
                        changes.push(BudgetChange::new(
                            prev.stage.clone(),
                            Some(prev.limit),
                            None,
                            BudgetChangeKind::Removed,
                        ));
                    }
                }
            }
        }

        BudgetReport::build(base_revision, head_revision, changes, findings)
    }

    #[allow(clippy::too_many_arguments)]
    fn compare_pair(
        &self,
        prev_limit: Duration,
        next: &ResolvedDeadline,
        head_revision: &str,
        evidence: &[TimingEvidence],
        approvals: &[ApprovalRecord],
        changes: &mut Vec<BudgetChange>,
        findings: &mut Vec<BudgetFinding>,
    ) {
        let kind = match next.limit.cmp(&prev_limit) {
            std::cmp::Ordering::Equal => BudgetChangeKind::Unchanged,
            std::cmp::Ordering::Less => BudgetChangeKind::Decreased,
            std::cmp::Ordering::Greater => BudgetChangeKind::Increased,
        };
        if kind == BudgetChangeKind::Increased {
            self.validate_increase(
                &next.stage,
                prev_limit,
                next.limit,
                head_revision,
                evidence,
                approvals,
                findings,
            );
        }
        changes.push(BudgetChange::new(
            next.stage.clone(),
            Some(prev_limit),
            Some(next.limit),
            kind,
        ));
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_increase(
        &self,
        stage: &BudgetStage,
        previous_limit: Duration,
        proposed_limit: Duration,
        head_revision: &str,
        evidence: &[TimingEvidence],
        approvals: &[ApprovalRecord],
        findings: &mut Vec<BudgetFinding>,
    ) {
        if self.policy.require_evidence() {
            self.validate_evidence(
                stage,
                previous_limit,
                proposed_limit,
                head_revision,
                evidence,
                findings,
            );
        }
        if self.policy.require_approval() {
            self.validate_approval(
                stage,
                previous_limit,
                proposed_limit,
                head_revision,
                approvals,
                findings,
            );
        }
    }

    fn validate_evidence(
        &self,
        stage: &BudgetStage,
        previous_limit: Duration,
        proposed_limit: Duration,
        head_revision: &str,
        evidence: &[TimingEvidence],
        findings: &mut Vec<BudgetFinding>,
    ) {
        let matching_stage: Vec<&TimingEvidence> = evidence
            .iter()
            .filter(|item| {
                item.workflow_path() == stage.workflow_path() && item.job() == stage.job()
            })
            .collect();
        if matching_stage.is_empty() {
            findings.push(BudgetFinding::violation(
                stage.clone(),
                previous_limit,
                proposed_limit,
                BudgetViolationKind::MissingTimingEvidence,
                format!("stage `{stage}` increased timeout without declared timing evidence"),
            ));
            return;
        }

        let matching_rev: Vec<&TimingEvidence> = matching_stage
            .iter()
            .copied()
            .filter(|item| item.revision() == head_revision)
            .collect();
        if matching_rev.is_empty() {
            let evidence_revision = matching_stage[0].revision().to_owned();
            findings.push(BudgetFinding::violation(
                stage.clone(),
                previous_limit,
                proposed_limit,
                BudgetViolationKind::EvidenceRevisionMismatch {
                    expected_revision: head_revision.to_owned(),
                    evidence_revision: evidence_revision.clone(),
                },
                format!(
                    "timing evidence for `{stage}` targets revision `{evidence_revision}` instead of `{head_revision}`"
                ),
            ));
            return;
        }

        let min_samples = self.policy.min_evidence_samples();
        let mut best_samples = 0usize;
        let mut invalid_reason: Option<String> = None;
        for item in matching_rev {
            if item.observed_duration().is_zero() {
                invalid_reason = Some("observed duration must be greater than zero".to_owned());
                continue;
            }
            if item.source().trim().is_empty() {
                invalid_reason = Some("evidence source must not be empty".to_owned());
                continue;
            }
            if item.sample_count() < min_samples {
                best_samples = best_samples.max(item.sample_count());
                continue;
            }
            return;
        }

        if let Some(reason) = invalid_reason {
            findings.push(BudgetFinding::violation(
                stage.clone(),
                previous_limit,
                proposed_limit,
                BudgetViolationKind::InvalidTimingEvidence {
                    reason: reason.clone(),
                },
                format!("timing evidence for `{stage}` is invalid: {reason}"),
            ));
        } else {
            findings.push(BudgetFinding::violation(
                stage.clone(),
                previous_limit,
                proposed_limit,
                BudgetViolationKind::InsufficientTimingEvidence {
                    observed_samples: best_samples,
                    required_samples: min_samples,
                },
                format!(
                    "timing evidence for `{stage}` has {best_samples} sample(s); policy requires at least {min_samples}"
                ),
            ));
        }
    }

    fn validate_approval(
        &self,
        stage: &BudgetStage,
        previous_limit: Duration,
        proposed_limit: Duration,
        head_revision: &str,
        approvals: &[ApprovalRecord],
        findings: &mut Vec<BudgetFinding>,
    ) {
        let matching_stage: Vec<&ApprovalRecord> = approvals
            .iter()
            .filter(|item| {
                item.workflow_path() == stage.workflow_path() && item.job() == stage.job()
            })
            .collect();
        if matching_stage.is_empty() {
            findings.push(BudgetFinding::violation(
                stage.clone(),
                previous_limit,
                proposed_limit,
                BudgetViolationKind::MissingApproval,
                format!("stage `{stage}` increased timeout without a matching approval record"),
            ));
            return;
        }

        let matching_rev: Vec<&ApprovalRecord> = matching_stage
            .iter()
            .copied()
            .filter(|item| item.revision() == head_revision)
            .collect();
        if matching_rev.is_empty() {
            let approved_revision = matching_stage[0].revision().to_owned();
            findings.push(BudgetFinding::violation(
                stage.clone(),
                previous_limit,
                proposed_limit,
                BudgetViolationKind::ApprovalRevisionMismatch {
                    expected_revision: head_revision.to_owned(),
                    approved_revision: approved_revision.clone(),
                },
                format!(
                    "approval for `{stage}` targets revision `{approved_revision}` instead of `{head_revision}`"
                ),
            ));
            return;
        }

        let mut highest_approved: Option<Duration> = None;
        let mut invalid_reason: Option<String> = None;
        for record in matching_rev {
            if record.approver().trim().is_empty() {
                invalid_reason = Some("approver must not be empty".to_owned());
                continue;
            }
            if record.reason().trim().is_empty() {
                invalid_reason = Some("approval reason must not be empty".to_owned());
                continue;
            }
            if record.approved_limit() < proposed_limit {
                highest_approved = Some(highest_approved.map_or(record.approved_limit(), |cur| {
                    cur.max(record.approved_limit())
                }));
                continue;
            }
            return;
        }

        if let Some(approved_limit) = highest_approved {
            findings.push(BudgetFinding::violation(
                stage.clone(),
                previous_limit,
                proposed_limit,
                BudgetViolationKind::ApprovalLimitExceeded {
                    approved_limit,
                    proposed_limit,
                },
                format!(
                    "approval for `{stage}` authorizes at most {}m, below proposed {}m",
                    approved_limit.as_secs() / 60,
                    proposed_limit.as_secs() / 60
                ),
            ));
        } else {
            let reason = invalid_reason.unwrap_or_else(|| "invalid approval record".to_owned());
            findings.push(BudgetFinding::violation(
                stage.clone(),
                previous_limit,
                proposed_limit,
                BudgetViolationKind::InvalidApproval {
                    reason: reason.clone(),
                },
                format!("approval for `{stage}` is invalid: {reason}"),
            ));
        }
    }
}

fn stage_key(stage: &BudgetStage) -> (PathBuf, String) {
    (stage.workflow_path().to_path_buf(), stage.job().to_owned())
}
