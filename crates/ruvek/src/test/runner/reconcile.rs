// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};

use super::identity::{TargetId, TestId};
use super::routing::{RoutingPlan, RunnerKind};
use super::selection::SelectedPlan;

/// Independent target-completion evidence supplied by the completion-proof subsystem.
///
/// This module never synthesizes completion proof on its own: when proof is absent or
/// unverified, reconciliation marks the run [`RunStatus::Incomplete`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CompletionProof {
    Verified { receipt_id: String },
    Missing { reason: String },
}

/// Receipt binding a target execution to its runner, exit status, and completion proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TargetReceipt {
    pub(crate) target: TargetId,
    pub(crate) runner: RunnerKind,
    pub(crate) exit_code: Option<i32>,
    pub(crate) completion: CompletionProof,
}

/// Raw outcome reported by a test harness for one qualified test identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ObservedOutcome {
    Completed,
    Failed { message: Option<String> },
    Ignored,
}

/// One test execution observation emitted by a harness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ObservedTest {
    pub(crate) id: TestId,
    pub(crate) outcome: ObservedOutcome,
}

/// Normalized per-test outcome across the selected catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NormalizedOutcome {
    Completed,
    Failed,
    Ignored,
    Missing,
}

/// Overall verdict of reconciling selected tests against harness observations and receipts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunStatus {
    /// Every selected test completed, every target receipt carried verified completion proof,
    /// and no completeness defects occurred.
    Passed,
    /// Evidence was complete and consistent, but at least one selected test failed.
    Failed,
    /// At least one selected test, runner, or completion proof was missing, skipped
    /// unexpectedly, duplicated, or contradicted by exit status.
    Incomplete,
}

/// Normalized counts across all selected tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct OutcomeCounts {
    pub(crate) selected: usize,
    pub(crate) completed: usize,
    pub(crate) failed: usize,
    pub(crate) ignored: usize,
    pub(crate) missing: usize,
}

/// Completeness or consistency defect detected during reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReconciliationIssue {
    EmptySelection,
    MissingRequestedFromCatalog {
        id: TestId,
    },
    DuplicateCatalogEntry {
        id: TestId,
    },
    UnavailableRunner {
        runner: RunnerKind,
        reason: String,
        affected_tests: usize,
    },
    MissingTargetReceipt {
        target: TargetId,
    },
    DuplicateTargetReceipt {
        target: TargetId,
    },
    MissingCompletionProof {
        target: TargetId,
        reason: String,
    },
    MissingTest {
        id: TestId,
        exit_code: Option<i32>,
    },
    UnexpectedSkip {
        id: TestId,
    },
    DuplicateObservation {
        id: TestId,
    },
    UnexpectedObservation {
        id: TestId,
    },
    UnexplainedNonZeroExit {
        target: TargetId,
        exit_code: Option<i32>,
    },
    ZeroExitWithFailure {
        target: TargetId,
    },
}

/// Policy knobs controlling how reconciliation classifies optional edge cases.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ReconciliationPolicy {
    /// When `false` (default), any ignored test in the selected set is flagged as an
    /// unexpected skip and marks the run [`RunStatus::Incomplete`].
    pub(crate) allow_ignored: bool,
}

/// Target-bound reconciliation summary for one test run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReconciliationSummary {
    status: RunStatus,
    counts: OutcomeCounts,
    outcomes: BTreeMap<TestId, NormalizedOutcome>,
    target_receipts: BTreeMap<TargetId, TargetReceipt>,
    issues: Vec<ReconciliationIssue>,
}

impl ReconciliationSummary {
    pub(crate) const fn status(&self) -> RunStatus {
        self.status
    }

    pub(crate) const fn counts(&self) -> OutcomeCounts {
        self.counts
    }

    pub(crate) fn outcomes(&self) -> &BTreeMap<TestId, NormalizedOutcome> {
        &self.outcomes
    }

    pub(crate) fn outcome_of(&self, id: &TestId) -> Option<NormalizedOutcome> {
        self.outcomes.get(id).copied()
    }

    pub(crate) fn target_receipts(&self) -> &BTreeMap<TargetId, TargetReceipt> {
        &self.target_receipts
    }

    pub(crate) fn issues(&self) -> &[ReconciliationIssue] {
        &self.issues
    }
}

/// Reconciles every selected test identity against target receipts and harness observations.
pub(crate) fn reconcile(
    plan: &SelectedPlan,
    routing: &RoutingPlan,
    receipts: &[TargetReceipt],
    observations: &[ObservedTest],
    policy: ReconciliationPolicy,
) -> ReconciliationSummary {
    let mut issues = Vec::new();
    let mut outcomes = BTreeMap::new();
    let mut target_receipts = BTreeMap::new();

    if plan.selected().is_empty() {
        issues.push(ReconciliationIssue::EmptySelection);
    }

    for id in plan.missing_requested() {
        issues.push(ReconciliationIssue::MissingRequestedFromCatalog { id: id.clone() });
    }

    for id in plan.catalog_duplicates() {
        issues.push(ReconciliationIssue::DuplicateCatalogEntry { id: id.clone() });
    }

    for unavailable in routing.unavailable() {
        issues.push(ReconciliationIssue::UnavailableRunner {
            runner: unavailable.runner,
            reason: unavailable.reason.clone(),
            affected_tests: unavailable.tests.len(),
        });
    }

    let selected_targets = plan.selected_targets();
    for receipt in receipts {
        if target_receipts.contains_key(&receipt.target) {
            issues.push(ReconciliationIssue::DuplicateTargetReceipt {
                target: receipt.target.clone(),
            });
            continue;
        }
        target_receipts.insert(receipt.target.clone(), receipt.clone());
    }

    for target in &selected_targets {
        match target_receipts.get(target) {
            None => issues.push(ReconciliationIssue::MissingTargetReceipt {
                target: target.clone(),
            }),
            Some(receipt) => match &receipt.completion {
                CompletionProof::Verified { .. } => {}
                CompletionProof::Missing { reason } => {
                    issues.push(ReconciliationIssue::MissingCompletionProof {
                        target: target.clone(),
                        reason: reason.clone(),
                    });
                }
            },
        }
    }

    let selected_set: BTreeSet<&TestId> = plan.selected().iter().collect();
    let mut seen_observations = BTreeSet::new();
    let mut failures_by_target: BTreeMap<&TargetId, usize> = BTreeMap::new();

    for observation in observations {
        if !seen_observations.insert(&observation.id) {
            issues.push(ReconciliationIssue::DuplicateObservation {
                id: observation.id.clone(),
            });
            continue;
        }
        if !selected_set.contains(&observation.id) {
            issues.push(ReconciliationIssue::UnexpectedObservation {
                id: observation.id.clone(),
            });
            continue;
        }

        let normalized = match &observation.outcome {
            ObservedOutcome::Completed => NormalizedOutcome::Completed,
            ObservedOutcome::Failed { .. } => {
                *failures_by_target
                    .entry(observation.id.target())
                    .or_insert(0) += 1;
                NormalizedOutcome::Failed
            }
            ObservedOutcome::Ignored => {
                if !policy.allow_ignored {
                    issues.push(ReconciliationIssue::UnexpectedSkip {
                        id: observation.id.clone(),
                    });
                }
                NormalizedOutcome::Ignored
            }
        };
        outcomes.insert(observation.id.clone(), normalized);
    }

    for id in plan.selected() {
        if !outcomes.contains_key(id) {
            outcomes.insert(id.clone(), NormalizedOutcome::Missing);
            let exit_code = target_receipts
                .get(id.target())
                .and_then(|receipt| receipt.exit_code);
            issues.push(ReconciliationIssue::MissingTest {
                id: id.clone(),
                exit_code,
            });
        }
    }

    for target in &selected_targets {
        if let Some(receipt) = target_receipts.get(target) {
            let target_failures = failures_by_target.get(target).copied().unwrap_or(0);
            if receipt.exit_code != Some(0) && target_failures == 0 {
                issues.push(ReconciliationIssue::UnexplainedNonZeroExit {
                    target: target.clone(),
                    exit_code: receipt.exit_code,
                });
            } else if receipt.exit_code == Some(0) && target_failures > 0 {
                issues.push(ReconciliationIssue::ZeroExitWithFailure {
                    target: target.clone(),
                });
            }
        }
    }

    let mut counts = OutcomeCounts {
        selected: plan.selected().len(),
        ..OutcomeCounts::default()
    };
    for outcome in outcomes.values() {
        match outcome {
            NormalizedOutcome::Completed => counts.completed += 1,
            NormalizedOutcome::Failed => counts.failed += 1,
            NormalizedOutcome::Ignored => counts.ignored += 1,
            NormalizedOutcome::Missing => counts.missing += 1,
        }
    }

    let status = if !issues.is_empty() {
        RunStatus::Incomplete
    } else if counts.failed > 0 {
        RunStatus::Failed
    } else {
        RunStatus::Passed
    };

    ReconciliationSummary {
        status,
        counts,
        outcomes,
        target_receipts,
        issues,
    }
}
