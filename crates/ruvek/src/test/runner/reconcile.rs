// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::build::process::{DescendantState, TerminationProof};
use crate::cache::completion::{CompletionReceipt, HarnessKind};

use super::identity::{TargetId, TestId};
use super::routing::{Phase, RoutingPlan, RunnerKind};
use super::selection::SelectedPlan;

/// Opaque, execution-bound completion evidence for a single target.
///
/// Verified proofs can only be minted by supervised execution in this module or
/// extracted from an immutable [`CompletionReceipt`]. External callers cannot
/// construct an arbitrary verified proof without bound execution evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionProof {
    inner: CompletionProofInner,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CompletionProofInner {
    Verified(VerifiedProof),
    Missing { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VerifiedProof {
    receipt_id: String,
    target: TargetId,
    runner: RunnerKind,
    executable: Option<PathBuf>,
    exit_code: Option<i32>,
    certified_outcomes: BTreeMap<String, NormalizedOutcome>,
    supervisor_complete: bool,
}

impl CompletionProof {
    /// Records that independent completion evidence was absent or rejected.
    #[must_use]
    pub fn missing(reason: impl Into<String>) -> Self {
        Self {
            inner: CompletionProofInner::Missing {
                reason: reason.into(),
            },
        }
    }

    /// Extracts an execution-bound proof for `target` from an immutable [`CompletionReceipt`].
    #[must_use]
    pub fn from_completion_receipt(
        receipt: &CompletionReceipt,
        target: &TargetId,
        runner: RunnerKind,
    ) -> Self {
        let ct = target.to_completion_target();
        let Some(target_receipt) = receipt.targets().get(&ct) else {
            return Self::missing(format!(
                "target '{target}' was not present in completion receipt '{}'",
                receipt.invocation()
            ));
        };
        let supervisor_complete = target_receipt.proof() == TerminationProof::Complete
            && target_receipt.descendant_state() == DescendantState::AccountedFor;
        if !supervisor_complete {
            return Self::missing(format!(
                "target '{target}' lacked complete supervisor termination proof"
            ));
        }
        if target_receipt.exit_code() != 0 {
            return Self::missing(format!(
                "completion receipt for '{target}' recorded non-zero exit code {}",
                target_receipt.exit_code()
            ));
        }
        if target.is_doctest() && runner == RunnerKind::Nextest {
            return Self::missing(format!(
                "doctest target '{target}' cannot be labeled as nextest"
            ));
        }
        let Some(harness_kind) = target_receipt.harness_kind() else {
            return Self::missing(format!(
                "completion receipt for '{target}' has no recorded test harness origin"
            ));
        };
        match (runner, harness_kind) {
            (RunnerKind::Cargo, HarnessKind::Libtest)
            | (RunnerKind::Nextest, HarnessKind::Nextest) => {}
            _ => {
                return Self::missing(format!(
                    "completion receipt for '{target}' recorded harness '{harness_kind}' and cannot be labeled as '{runner}'"
                ));
            }
        }
        let expected_label = ct.to_string();
        if target_receipt.batch_targets().is_empty()
            || target_receipt
                .batch_targets()
                .iter()
                .any(|label| label != &expected_label)
        {
            return Self::missing(format!(
                "completion receipt for '{target}' lacks a matching originating target batch"
            ));
        }
        let executable = target_receipt
            .artifact()
            .and_then(|artifact| artifact.executable().map(Path::to_path_buf));
        if !target.is_doctest() && executable.is_none() {
            return Self::missing(format!(
                "completion receipt for non-doctest target '{target}' is missing its compiled executable artifact"
            ));
        }
        if target_receipt.receipt().executed == 0 {
            return Self::missing(format!(
                "completion receipt for '{target}' recorded zero executed tests"
            ));
        }
        let mut certified_outcomes = BTreeMap::new();
        for case in target_receipt.completed_cases() {
            if case.target != expected_label {
                return Self::missing(format!(
                    "completion receipt for '{target}' contains case '{}' bound to mismatched target '{}'",
                    case.name, case.target
                ));
            }
            certified_outcomes.insert(case.name.clone(), NormalizedOutcome::Completed);
        }
        for case in target_receipt.ignored_cases() {
            if case.target != expected_label {
                return Self::missing(format!(
                    "completion receipt for '{target}' contains ignored case '{}' bound to mismatched target '{}'",
                    case.name, case.target
                ));
            }
            if certified_outcomes
                .insert(case.name.clone(), NormalizedOutcome::Ignored)
                .is_some()
            {
                return Self::missing(format!(
                    "completion receipt for '{target}' recorded conflicting outcomes for '{}'",
                    case.name
                ));
            }
        }
        for case in target_receipt.failed_cases() {
            if case.target != expected_label {
                return Self::missing(format!(
                    "completion receipt for '{target}' contains failed case '{}' bound to mismatched target '{}'",
                    case.name, case.target
                ));
            }
            if certified_outcomes
                .insert(case.name.clone(), NormalizedOutcome::Failed)
                .is_some()
            {
                return Self::missing(format!(
                    "completion receipt for '{target}' recorded conflicting outcomes for '{}'",
                    case.name
                ));
            }
        }
        if certified_outcomes.is_empty() {
            return Self::missing(format!(
                "completion receipt for '{target}' contains no named qualified test outcomes"
            ));
        }
        Self::verified_execution(
            receipt.invocation().to_string(),
            target.clone(),
            runner,
            executable,
            Some(target_receipt.exit_code()),
            certified_outcomes,
            true,
        )
    }

    pub(super) fn verified_execution(
        receipt_id: String,
        target: TargetId,
        runner: RunnerKind,
        executable: Option<PathBuf>,
        exit_code: Option<i32>,
        certified_outcomes: BTreeMap<String, NormalizedOutcome>,
        supervisor_complete: bool,
    ) -> Self {
        if !supervisor_complete {
            return Self::missing("supervisor termination proof was incomplete");
        }
        Self {
            inner: CompletionProofInner::Verified(VerifiedProof {
                receipt_id,
                target,
                runner,
                executable,
                exit_code,
                certified_outcomes,
                supervisor_complete,
            }),
        }
    }

    /// Returns `true` when this proof carries verified, execution-bound evidence.
    #[must_use]
    pub fn is_verified(&self) -> bool {
        matches!(self.inner, CompletionProofInner::Verified(_))
    }

    /// Receipt or invocation identifier bound to a verified proof.
    #[must_use]
    pub fn receipt_id(&self) -> Option<&str> {
        match &self.inner {
            CompletionProofInner::Verified(proof) => Some(proof.receipt_id.as_str()),
            CompletionProofInner::Missing { .. } => None,
        }
    }

    /// Reason why completion proof is missing, if unverified.
    #[must_use]
    pub fn missing_reason(&self) -> Option<&str> {
        match &self.inner {
            CompletionProofInner::Missing { reason } => Some(reason.as_str()),
            CompletionProofInner::Verified(_) => None,
        }
    }
}

/// Receipt binding a target execution to its runner, exit status, and opaque completion proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetReceipt {
    pub target: TargetId,
    pub runner: RunnerKind,
    pub exit_code: Option<i32>,
    pub completion: CompletionProof,
}

/// Raw outcome reported by a test harness for one qualified test identity.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ObservedOutcome {
    Completed,
    Failed { message: Option<String> },
    Ignored,
}

/// One test execution observation emitted by a harness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedTest {
    pub id: TestId,
    pub outcome: ObservedOutcome,
}

/// Normalized per-test outcome across the selected catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NormalizedOutcome {
    Completed,
    Failed,
    Ignored,
    Missing,
}

/// Overall verdict of reconciling selected tests against harness observations and receipts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RunStatus {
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
pub struct OutcomeCounts {
    pub selected: usize,
    pub completed: usize,
    pub failed: usize,
    pub ignored: usize,
    pub missing: usize,
}

/// Completeness or consistency defect detected during reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReconciliationIssue {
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
pub struct ReconciliationPolicy {
    /// When `true`, selected tests genuinely marked `#[ignore]` in the originating
    /// [`SelectedPlan`] are permitted to resolve as [`NormalizedOutcome::Ignored`].
    /// Active non-ignored tests that are skipped remain [`RunStatus::Incomplete`].
    pub allow_ignored: bool,
}

/// Target-bound reconciliation summary for one test run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciliationSummary {
    status: RunStatus,
    counts: OutcomeCounts,
    outcomes: BTreeMap<TestId, NormalizedOutcome>,
    target_receipts: BTreeMap<TargetId, TargetReceipt>,
    issues: Vec<ReconciliationIssue>,
}

impl ReconciliationSummary {
    #[must_use]
    pub const fn status(&self) -> RunStatus {
        self.status
    }

    #[must_use]
    pub const fn counts(&self) -> OutcomeCounts {
        self.counts
    }

    #[must_use]
    pub fn outcomes(&self) -> &BTreeMap<TestId, NormalizedOutcome> {
        &self.outcomes
    }

    #[must_use]
    pub fn outcome_of(&self, id: &TestId) -> Option<NormalizedOutcome> {
        self.outcomes.get(id).copied()
    }

    #[must_use]
    pub fn target_receipts(&self) -> &BTreeMap<TargetId, TargetReceipt> {
        &self.target_receipts
    }

    #[must_use]
    pub fn issues(&self) -> &[ReconciliationIssue] {
        &self.issues
    }
}

/// Reconciles every selected test identity against target receipts and harness observations.
#[must_use]
pub fn reconcile(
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

    let mut routed_runner_by_target: BTreeMap<&TargetId, RunnerKind> = BTreeMap::new();
    for phase in routing.phases() {
        match phase {
            Phase::Harness {
                runner, targets, ..
            }
            | Phase::Doctest {
                runner, targets, ..
            } => {
                for target in targets {
                    routed_runner_by_target.insert(target, *runner);
                }
            }
        }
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

    let selected_set: BTreeSet<&TestId> = plan.selected().iter().collect();
    let mut seen_observations = BTreeSet::new();
    let mut failures_by_target: BTreeMap<&TargetId, usize> = BTreeMap::new();
    let mut observed_by_target: BTreeMap<&TargetId, BTreeMap<&str, NormalizedOutcome>> =
        BTreeMap::new();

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
                if !policy.allow_ignored || !plan.is_catalog_ignored(&observation.id) {
                    issues.push(ReconciliationIssue::UnexpectedSkip {
                        id: observation.id.clone(),
                    });
                }
                NormalizedOutcome::Ignored
            }
        };
        observed_by_target
            .entry(observation.id.target())
            .or_default()
            .insert(observation.id.name(), normalized);
        outcomes.insert(observation.id.clone(), normalized);
    }

    let mut expected_invocation: Option<String> = None;
    for target in &selected_targets {
        match target_receipts.get(target) {
            None => issues.push(ReconciliationIssue::MissingTargetReceipt {
                target: target.clone(),
            }),
            Some(receipt) => validate_target_proof(
                plan,
                target,
                receipt,
                routed_runner_by_target.get(&target).copied(),
                observed_by_target.get(&target),
                &mut expected_invocation,
                &mut issues,
            ),
        }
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
            let target_failures = failures_by_target.get(&target).copied().unwrap_or(0);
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

/// Reconciles `plan` and `routing` directly against a persisted [`CompletionReceipt`],
/// deriving each target's [`TargetReceipt`] and qualified [`ObservedTest`] outcomes from
/// the persisted target proofs and running full [`reconcile`] validation.
#[must_use]
pub fn reconcile_completion_receipt(
    plan: &SelectedPlan,
    routing: &RoutingPlan,
    receipt: &CompletionReceipt,
    policy: ReconciliationPolicy,
) -> ReconciliationSummary {
    let mut receipts = Vec::new();
    let mut observations = Vec::new();

    for phase in routing.phases() {
        let (runner, targets) = match phase {
            Phase::Harness {
                runner, targets, ..
            }
            | Phase::Doctest {
                runner, targets, ..
            } => (*runner, targets),
        };
        for target in targets {
            let ct = target.to_completion_target();
            let expected_label = ct.to_string();
            let exit_code = receipt
                .targets()
                .get(&ct)
                .map(crate::cache::completion::TargetReceipt::exit_code);
            let completion = CompletionProof::from_completion_receipt(receipt, target, runner);
            receipts.push(TargetReceipt {
                target: target.clone(),
                runner,
                exit_code,
                completion,
            });

            if let Some(persisted) = receipt.targets().get(&ct) {
                for case in persisted.completed_cases() {
                    if case.target == expected_label
                        && let Ok(id) = TestId::new(target.clone(), case.name.clone())
                    {
                        observations.push(ObservedTest {
                            id,
                            outcome: ObservedOutcome::Completed,
                        });
                    }
                }
                for case in persisted.ignored_cases() {
                    if case.target == expected_label
                        && let Ok(id) = TestId::new(target.clone(), case.name.clone())
                    {
                        observations.push(ObservedTest {
                            id,
                            outcome: ObservedOutcome::Ignored,
                        });
                    }
                }
                for case in persisted.failed_cases() {
                    if case.target == expected_label
                        && let Ok(id) = TestId::new(target.clone(), case.name.clone())
                    {
                        observations.push(ObservedTest {
                            id,
                            outcome: ObservedOutcome::Failed { message: None },
                        });
                    }
                }
            }
        }
    }

    reconcile(plan, routing, &receipts, &observations, policy)
}

fn validate_target_proof(
    plan: &SelectedPlan,
    target: &TargetId,
    receipt: &TargetReceipt,
    routed_runner: Option<RunnerKind>,
    observed: Option<&BTreeMap<&str, NormalizedOutcome>>,
    expected_invocation: &mut Option<String>,
    issues: &mut Vec<ReconciliationIssue>,
) {
    if let Some(expected_runner) = routed_runner
        && receipt.runner != expected_runner
    {
        issues.push(ReconciliationIssue::MissingCompletionProof {
            target: target.clone(),
            reason: format!(
                "receipt runner '{}' did not match routed runner '{expected_runner}'",
                receipt.runner
            ),
        });
        return;
    }

    match &receipt.completion.inner {
        CompletionProofInner::Missing { reason } => {
            issues.push(ReconciliationIssue::MissingCompletionProof {
                target: target.clone(),
                reason: reason.clone(),
            });
        }
        CompletionProofInner::Verified(proof) => {
            if !proof.supervisor_complete {
                issues.push(ReconciliationIssue::MissingCompletionProof {
                    target: target.clone(),
                    reason: "supervisor termination proof was incomplete".to_owned(),
                });
                return;
            }
            match expected_invocation {
                Some(inv) if inv.as_str() != proof.receipt_id => {
                    issues.push(ReconciliationIssue::MissingCompletionProof {
                        target: target.clone(),
                        reason: format!(
                            "completion proof invocation '{}' disagreed with invocation '{inv}'",
                            proof.receipt_id
                        ),
                    });
                    return;
                }
                None => {
                    *expected_invocation = Some(proof.receipt_id.clone());
                }
                Some(_) => {}
            }
            if &proof.target != target {
                issues.push(ReconciliationIssue::MissingCompletionProof {
                    target: target.clone(),
                    reason: format!(
                        "completion proof bound to target '{}' cannot certify '{}'",
                        proof.target, target
                    ),
                });
                return;
            }
            if proof.runner != receipt.runner {
                issues.push(ReconciliationIssue::MissingCompletionProof {
                    target: target.clone(),
                    reason: format!(
                        "completion proof bound to runner '{}' cannot certify '{}'",
                        proof.runner, receipt.runner
                    ),
                });
                return;
            }
            if proof.exit_code != receipt.exit_code {
                issues.push(ReconciliationIssue::MissingCompletionProof {
                    target: target.clone(),
                    reason: format!(
                        "completion proof exit code {:?} disagreed with receipt exit code {:?}",
                        proof.exit_code, receipt.exit_code
                    ),
                });
                return;
            }
            if !target.is_doctest() && proof.executable.is_none() {
                issues.push(ReconciliationIssue::MissingCompletionProof {
                    target: target.clone(),
                    reason: format!(
                        "completion proof for non-doctest target '{target}' is missing its compiled executable artifact"
                    ),
                });
                return;
            }
            if let Some(expected_exe) = plan
                .target_metadata(target)
                .and_then(|meta| meta.executable())
                && proof.executable.as_deref() != Some(expected_exe)
            {
                issues.push(ReconciliationIssue::MissingCompletionProof {
                    target: target.clone(),
                    reason: format!(
                        "completion proof executable {:?} did not match discovered binary '{}'",
                        proof.executable,
                        expected_exe.display()
                    ),
                });
                return;
            }
            if proof.certified_outcomes.is_empty() {
                issues.push(ReconciliationIssue::MissingCompletionProof {
                    target: target.clone(),
                    reason: format!(
                        "bound execution proof for '{target}' certified zero named test outcomes"
                    ),
                });
                return;
            }
            if let Some(observed_map) = observed {
                for (&name, &observed_outcome) in observed_map {
                    match proof.certified_outcomes.get(name) {
                        Some(&certified_outcome) if certified_outcome == observed_outcome => {}
                        Some(certified_outcome) => {
                            issues.push(ReconciliationIssue::MissingCompletionProof {
                                target: target.clone(),
                                reason: format!(
                                    "observed outcome {observed_outcome:?} for '{name}' disagreed with bound proof outcome {certified_outcome:?}"
                                ),
                            });
                            return;
                        }
                        None => {
                            issues.push(ReconciliationIssue::MissingCompletionProof {
                                target: target.clone(),
                                reason: format!(
                                    "observed test '{name}' was not certified by the bound execution proof"
                                ),
                            });
                            return;
                        }
                    }
                }
            }
        }
    }
}
