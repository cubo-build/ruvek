// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Supervised execution of a [`SelectedPlan`] bound to [`crate::cache::completion`] receipts.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::process::Command;

use crate::build::process::{CancellationToken, DescendantState, ProcessPolicy, TerminationProof};
use crate::cache::completion::{
    BoundProcessOutcome, CompletionReceipt, CompletionRejection, CompletionTracker, ExpectedTarget,
    HarnessSignal, InvocationId, RejectionReason, TargetId as CompletionTargetId, run_bound_target,
};

use super::identity::{TargetId, TargetKind, TestId};
use super::reconcile::{
    CompletionProof, ObservedOutcome, ObservedTest, ReconciliationPolicy, ReconciliationSummary,
    TargetReceipt, reconcile,
};
use super::routing::{Phase, RoutingPlan, RunnerEnvironment, RunnerKind, route_plan};
use super::selection::SelectedPlan;

/// Configuration for executing a [`SelectedPlan`] under process supervision.
#[derive(Debug, Clone)]
pub struct ExecutionOptions {
    pub manifest_dir: PathBuf,
    pub cargo: PathBuf,
    pub target_dir: Option<PathBuf>,
    pub runner: RunnerKind,
    pub invocation_id: InvocationId,
    pub process_policy: ProcessPolicy,
    pub reconciliation_policy: ReconciliationPolicy,
    /// Extra arguments forwarded to the test harness (e.g. filters or `--ignored`).
    pub extra_harness_args: Vec<String>,
}

impl ExecutionOptions {
    #[must_use]
    pub fn new(manifest_dir: impl Into<PathBuf>, invocation_id: InvocationId) -> Self {
        Self {
            manifest_dir: manifest_dir.into(),
            cargo: PathBuf::from("cargo"),
            target_dir: None,
            runner: RunnerKind::Cargo,
            invocation_id,
            process_policy: ProcessPolicy::new().with_max_output_bytes(4 * 1024 * 1024),
            reconciliation_policy: ReconciliationPolicy::default(),
            extra_harness_args: Vec::new(),
        }
    }
}

/// Error returned when supervised execution cannot be initialized or launched.
#[derive(Debug)]
#[non_exhaustive]
pub enum ExecutionError {
    Io { target: TargetId, source: io::Error },
}

impl fmt::Display for ExecutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { target, source } => {
                write!(
                    f,
                    "failed to execute supervised target '{target}': {source}"
                )
            }
        }
    }
}

impl Error for ExecutionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
        }
    }
}

/// Full outcome of executing and reconciling a [`SelectedPlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionReport {
    routing: RoutingPlan,
    summary: ReconciliationSummary,
    completion_receipt: Option<CompletionReceipt>,
    completion_rejection: Option<CompletionRejection>,
}

impl ExecutionReport {
    #[must_use]
    pub fn routing(&self) -> &RoutingPlan {
        &self.routing
    }

    #[must_use]
    pub fn summary(&self) -> &ReconciliationSummary {
        &self.summary
    }

    /// Atomic completion receipt produced by [`CompletionTracker::finalize`] when all
    /// targets passed with complete independent completion evidence.
    #[must_use]
    pub fn completion_receipt(&self) -> Option<&CompletionReceipt> {
        self.completion_receipt.as_ref()
    }

    /// Specific rejection report from [`CompletionTracker`] when completion proof was
    /// incomplete or a target failed.
    #[must_use]
    pub fn completion_rejection(&self) -> Option<&CompletionRejection> {
        self.completion_rejection.as_ref()
    }
}

struct TargetExecutionState {
    target: TargetId,
    runner: RunnerKind,
    exit_code: Option<i32>,
    clean_termination: bool,
    harness_corroborated: bool,
    detail: Option<String>,
}

/// Executes `plan` using [`crate::build::process`] supervision and [`crate::cache::completion`]
/// target tracking, then reconciles every selected test identity.
pub fn execute_plan(
    plan: &SelectedPlan,
    env: &RunnerEnvironment,
    options: &ExecutionOptions,
    cancel: &CancellationToken,
) -> Result<ExecutionReport, ExecutionError> {
    let routing = route_plan(plan, options.runner, env);
    let selected_targets = plan.selected_targets();

    let mut expected_by_target: BTreeMap<TargetId, BTreeSet<String>> = BTreeMap::new();
    for id in plan.selected() {
        expected_by_target
            .entry(id.target().clone())
            .or_default()
            .insert(id.name().to_owned());
    }

    let mut expected_targets = Vec::new();
    for target in &selected_targets {
        let ct = target.to_completion_target();
        let names = expected_by_target.get(target).cloned().unwrap_or_default();
        let expected = if target.is_doctest() {
            ExpectedTarget::test(ct)
                .with_require_artifact(false)
                .with_expected_tests(names)
        } else if options.runner == RunnerKind::Nextest {
            ExpectedTarget::supervisor_only(ct).with_require_artifact(false)
        } else {
            ExpectedTarget::test(ct).with_expected_tests(names)
        };
        expected_targets.push(expected);
    }

    let mut tracker = CompletionTracker::new(options.invocation_id.clone(), expected_targets).ok();
    let mut target_states: BTreeMap<TargetId, TargetExecutionState> = BTreeMap::new();
    let mut observations: Vec<ObservedTest> = Vec::new();

    for phase in routing.phases() {
        match phase {
            Phase::Harness {
                runner: RunnerKind::Cargo,
                targets,
                ..
            } => {
                for target in targets {
                    run_cargo_libtest_target(
                        plan,
                        target,
                        options,
                        cancel,
                        tracker.as_mut(),
                        &mut target_states,
                        &mut observations,
                    )?;
                }
            }
            Phase::Harness {
                runner: RunnerKind::Nextest,
                targets,
                ..
            } => {
                for target in targets {
                    run_nextest_target(
                        target,
                        options,
                        cancel,
                        tracker.as_mut(),
                        &mut target_states,
                        &mut observations,
                    )?;
                }
            }
            Phase::Doctest { targets, .. } => {
                for target in targets {
                    run_doctest_target(
                        target,
                        options,
                        cancel,
                        tracker.as_mut(),
                        &mut target_states,
                        &mut observations,
                    )?;
                }
            }
        }
    }

    let (completion_receipt, completion_rejection) = match tracker {
        Some(tracker) => match tracker.finalize() {
            Ok(receipt) => (Some(receipt), None),
            Err(rejection) => (None, Some(rejection)),
        },
        None => (None, None),
    };

    let mut receipts = Vec::new();
    for state in target_states.into_values() {
        let ct = state.target.to_completion_target();
        let completion = if let Some(detail) = state.detail {
            CompletionProof::Missing { reason: detail }
        } else if !state.clean_termination {
            CompletionProof::Missing {
                reason: "supervisor termination proof was incomplete or output was truncated"
                    .to_owned(),
            }
        } else if !state.harness_corroborated {
            CompletionProof::Missing {
                reason: "independent harness completion sentinel was not observed".to_owned(),
            }
        } else if completion_receipt.is_some() {
            CompletionProof::Verified {
                receipt_id: options.invocation_id.to_string(),
            }
        } else if let Some(rejection) = &completion_rejection {
            match non_failure_rejection_for_target(rejection, &ct) {
                Some(reason) => CompletionProof::Missing {
                    reason: reason.to_string(),
                },
                None => CompletionProof::Verified {
                    receipt_id: options.invocation_id.to_string(),
                },
            }
        } else {
            CompletionProof::Missing {
                reason: "completion tracker did not produce a receipt".to_owned(),
            }
        };

        receipts.push(TargetReceipt {
            target: state.target,
            runner: state.runner,
            exit_code: state.exit_code,
            completion,
        });
    }

    let summary = reconcile(
        plan,
        &routing,
        &receipts,
        &observations,
        options.reconciliation_policy,
    );

    Ok(ExecutionReport {
        routing,
        summary,
        completion_receipt,
        completion_rejection,
    })
}

fn run_cargo_libtest_target(
    plan: &SelectedPlan,
    target: &TargetId,
    options: &ExecutionOptions,
    cancel: &CancellationToken,
    mut tracker: Option<&mut CompletionTracker>,
    target_states: &mut BTreeMap<TargetId, TargetExecutionState>,
    observations: &mut Vec<ObservedTest>,
) -> Result<(), ExecutionError> {
    let ct = target.to_completion_target();
    let Some(meta) = plan.target_metadata(target) else {
        target_states.insert(
            target.clone(),
            TargetExecutionState {
                target: target.clone(),
                runner: RunnerKind::Cargo,
                exit_code: None,
                clean_termination: false,
                harness_corroborated: false,
                detail: Some("missing discovered test executable metadata".to_owned()),
            },
        );
        return Ok(());
    };
    let Some(exe) = meta.executable() else {
        target_states.insert(
            target.clone(),
            TargetExecutionState {
                target: target.clone(),
                runner: RunnerKind::Cargo,
                exit_code: None,
                clean_termination: false,
                harness_corroborated: false,
                detail: Some("discovered target has no compiled executable path".to_owned()),
            },
        );
        return Ok(());
    };

    if let Some(tracker) = tracker.as_deref_mut() {
        let _ = tracker.record_artifact(&options.invocation_id, meta.to_artifact_record());
        let _ = tracker.record_supervisor_start(&options.invocation_id, &ct);
    }

    let mut cmd = Command::new(exe);
    cmd.current_dir(&options.manifest_dir)
        .args(["--test-threads=1"])
        .args(&options.extra_harness_args);

    let bound = run_bound_target(
        options.invocation_id.clone(),
        ct.clone(),
        cmd,
        &options.process_policy,
        cancel,
    )
    .map_err(|source| ExecutionError::Io {
        target: target.clone(),
        source,
    })?;

    record_libtest_bound(
        target,
        &ct,
        RunnerKind::Cargo,
        &bound,
        tracker,
        target_states,
        observations,
    );
    Ok(())
}

fn run_doctest_target(
    target: &TargetId,
    options: &ExecutionOptions,
    cancel: &CancellationToken,
    mut tracker: Option<&mut CompletionTracker>,
    target_states: &mut BTreeMap<TargetId, TargetExecutionState>,
    observations: &mut Vec<ObservedTest>,
) -> Result<(), ExecutionError> {
    let ct = target.to_completion_target();
    if let Some(tracker) = tracker.as_deref_mut() {
        let _ = tracker.record_supervisor_start(&options.invocation_id, &ct);
    }

    let mut cmd = Command::new(&options.cargo);
    cmd.current_dir(&options.manifest_dir)
        .args([
            "test",
            "--doc",
            "-p",
            target.package(),
            "--color=never",
            "--offline",
            "--",
            "--test-threads=1",
        ])
        .args(&options.extra_harness_args)
        .env("CARGO_TERM_PROGRESS_WHEN", "never");
    if let Some(dir) = &options.target_dir {
        cmd.env("CARGO_TARGET_DIR", dir);
    }

    let bound = run_bound_target(
        options.invocation_id.clone(),
        ct.clone(),
        cmd,
        &options.process_policy,
        cancel,
    )
    .map_err(|source| ExecutionError::Io {
        target: target.clone(),
        source,
    })?;

    record_libtest_bound(
        target,
        &ct,
        RunnerKind::Cargo,
        &bound,
        tracker,
        target_states,
        observations,
    );
    Ok(())
}

fn record_libtest_bound(
    target: &TargetId,
    ct: &CompletionTargetId,
    runner: RunnerKind,
    bound: &BoundProcessOutcome,
    mut tracker: Option<&mut CompletionTracker>,
    target_states: &mut BTreeMap<TargetId, TargetExecutionState>,
    observations: &mut Vec<ObservedTest>,
) {
    let record = bound.outcome().terminal_record();
    let clean_termination = record.proof() == TerminationProof::Complete
        && record.descendant_state() == DescendantState::AccountedFor
        && !record.stdout_truncated()
        && !record.stderr_truncated()
        && record.stdout_eof_reached()
        && record.stderr_eof_reached();

    let stdout = String::from_utf8_lossy(bound.outcome().stdout().bytes());
    let has_summary = stdout
        .lines()
        .any(|line| line.trim_start().starts_with("test result: "));
    let final_sentinel_seen = clean_termination && has_summary;
    let signal = HarnessSignal::from_bound_libtest(bound, final_sentinel_seen);
    let harness_corroborated =
        final_sentinel_seen && signal.libtest_completion().is_complete() && !signal.is_truncated();

    if let Some(tracker) = tracker.as_deref_mut() {
        let _ = tracker.record_supervisor_outcome(ct, bound);
        let _ = tracker.record_harness_signal(signal.clone());
    }

    for case in signal.completed_cases() {
        if let Ok(id) = TestId::new(target.clone(), case.name.clone()) {
            observations.push(ObservedTest {
                id,
                outcome: ObservedOutcome::Completed,
            });
        }
    }
    for case in signal.failed_cases() {
        if let Ok(id) = TestId::new(target.clone(), case.name.clone()) {
            observations.push(ObservedTest {
                id,
                outcome: ObservedOutcome::Failed { message: None },
            });
        }
    }
    for case in signal.ignored_cases() {
        if let Ok(id) = TestId::new(target.clone(), case.name.clone()) {
            observations.push(ObservedTest {
                id,
                outcome: ObservedOutcome::Ignored,
            });
        }
    }

    target_states.insert(
        target.clone(),
        TargetExecutionState {
            target: target.clone(),
            runner,
            exit_code: record.exit_code(),
            clean_termination,
            harness_corroborated,
            detail: None,
        },
    );
}

fn run_nextest_target(
    target: &TargetId,
    options: &ExecutionOptions,
    cancel: &CancellationToken,
    mut tracker: Option<&mut CompletionTracker>,
    target_states: &mut BTreeMap<TargetId, TargetExecutionState>,
    observations: &mut Vec<ObservedTest>,
) -> Result<(), ExecutionError> {
    let ct = target.to_completion_target();
    if let Some(tracker) = tracker.as_deref_mut() {
        let _ = tracker.record_supervisor_start(&options.invocation_id, &ct);
    }

    let mut cmd = Command::new(&options.cargo);
    cmd.current_dir(&options.manifest_dir).args([
        "nextest",
        "run",
        "-p",
        target.package(),
        "--no-fail-fast",
        "--color=never",
        "--offline",
        "--test-threads=1",
    ]);
    match target.kind() {
        TargetKind::Lib => {
            cmd.arg("--lib");
        }
        TargetKind::Bin(name) => {
            cmd.args(["--bin", name]);
        }
        TargetKind::Integration(name) => {
            cmd.args(["--test", name]);
        }
        TargetKind::Example(name) => {
            cmd.args(["--example", name]);
        }
        TargetKind::Bench(name) => {
            cmd.args(["--bench", name]);
        }
        TargetKind::Doctest => {}
    }
    if !options.extra_harness_args.is_empty() {
        cmd.arg("--").args(&options.extra_harness_args);
    }
    if let Some(dir) = &options.target_dir {
        cmd.env("CARGO_TARGET_DIR", dir);
    }

    let bound = run_bound_target(
        options.invocation_id.clone(),
        ct.clone(),
        cmd,
        &options.process_policy,
        cancel,
    )
    .map_err(|source| ExecutionError::Io {
        target: target.clone(),
        source,
    })?;

    if let Some(tracker) = tracker.as_deref_mut() {
        let _ = tracker.record_supervisor_outcome(&ct, &bound);
    }

    let record = bound.outcome().terminal_record();
    let clean_termination = record.proof() == TerminationProof::Complete
        && record.descendant_state() == DescendantState::AccountedFor
        && !record.stdout_truncated()
        && !record.stderr_truncated()
        && record.stdout_eof_reached()
        && record.stderr_eof_reached();

    let stderr = String::from_utf8_lossy(bound.outcome().stderr().bytes());
    let (parsed, summary_seen) = parse_nextest_observations(target, &stderr);
    observations.extend(parsed);

    target_states.insert(
        target.clone(),
        TargetExecutionState {
            target: target.clone(),
            runner: RunnerKind::Nextest,
            exit_code: record.exit_code(),
            clean_termination,
            harness_corroborated: clean_termination && summary_seen,
            detail: None,
        },
    );
    Ok(())
}

const NEXTEST_FAILURE_STATUSES: [&str; 9] = [
    "FAIL",
    "SIGSEGV",
    "SIGABRT",
    "SIGBUS",
    "SIGILL",
    "SIGKILL",
    "TIMEOUT",
    "ABORT",
    "LEAK-FAIL",
];

fn parse_nextest_observations(target: &TargetId, stderr: &str) -> (Vec<ObservedTest>, bool) {
    let mut observations = Vec::new();
    let mut summary_seen = false;
    for raw_line in stderr.lines() {
        let line = raw_line.trim_start();
        if line.starts_with("Summary [") {
            summary_seen = true;
            continue;
        }
        if let Some(rest) = line.strip_prefix("SKIP [") {
            if let Some(name) = rest.rsplit(' ').next().filter(|w| !w.is_empty())
                && let Ok(id) = TestId::new(target.clone(), name)
            {
                observations.push(ObservedTest {
                    id,
                    outcome: ObservedOutcome::Ignored,
                });
            }
            continue;
        }
        let Some((status, rest)) = line.split_once(" [") else {
            continue;
        };
        if !rest.contains(']') {
            continue;
        }
        let Some(name) = rest.rsplit(' ').next().filter(|w| !w.is_empty()) else {
            continue;
        };
        let outcome = if status == "PASS" || status == "LEAK" {
            ObservedOutcome::Completed
        } else if NEXTEST_FAILURE_STATUSES.contains(&status) {
            ObservedOutcome::Failed { message: None }
        } else {
            continue;
        };
        if let Ok(id) = TestId::new(target.clone(), name) {
            observations.push(ObservedTest { id, outcome });
        }
    }
    (observations, summary_seen)
}

fn non_failure_rejection_for_target<'a>(
    rejection: &'a CompletionRejection,
    target: &CompletionTargetId,
) -> Option<&'a RejectionReason> {
    rejection.reasons().iter().find(|reason| match reason {
        RejectionReason::TargetFailed { target: t, .. }
        | RejectionReason::NonZeroOrAbnormalExit { target: t, .. }
            if t == target =>
        {
            false
        }
        RejectionReason::MissingTarget { target: t }
        | RejectionReason::MissingSupervisorOutcome { target: t }
        | RejectionReason::MissingHarnessSignal { target: t }
        | RejectionReason::TruncatedOutput { target: t, .. }
        | RejectionReason::PrematureExit { target: t, .. }
        | RejectionReason::DeceptiveZeroExit { target: t, .. }
        | RejectionReason::IncompleteTermination { target: t, .. }
        | RejectionReason::IncompleteHarness { target: t, .. }
        | RejectionReason::UncacheableHarness { target: t, .. }
        | RejectionReason::MissingExpectedTests { target: t, .. }
        | RejectionReason::MissingArtifact { target: t }
        | RejectionReason::MismatchedArtifact { target: t, .. }
        | RejectionReason::TargetLabelMismatch { target: t, .. }
        | RejectionReason::RunIdMismatch { target: t, .. }
        | RejectionReason::InconsistentCounts { target: t, .. }
        | RejectionReason::DuplicateStart { target: t }
        | RejectionReason::DuplicateCompletion { target: t }
        | RejectionReason::DuplicateSignal { target: t }
        | RejectionReason::DuplicateArtifact { target: t }
        | RejectionReason::MissingStart { target: t, .. }
        | RejectionReason::UnexpectedTarget { target: t } => t == target,
        _ => false,
    })
}
