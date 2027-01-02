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
    HarnessSignal, InvocationId, NextestSignalParts, Receipt, RejectionReason,
    TargetId as CompletionTargetId, TestCaseId, run_bound_target,
};

use super::catalog::DiscoveredTarget;
use super::discover::extract_target_artifact;
use super::identity::{TargetId, TargetKind, TestId};
use super::reconcile::{
    CompletionProof, NormalizedOutcome, ObservedOutcome, ObservedTest, ReconciliationPolicy,
    ReconciliationSummary, TargetReceipt, reconcile,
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
    executable: Option<PathBuf>,
    exit_code: Option<i32>,
    clean_termination: bool,
    harness_corroborated: bool,
    certified_outcomes: BTreeMap<String, NormalizedOutcome>,
    detail: Option<String>,
}

struct ExecutionContext<'a> {
    plan: &'a SelectedPlan,
    options: &'a ExecutionOptions,
    cancel: &'a CancellationToken,
    tracker: Option<CompletionTracker>,
    target_states: BTreeMap<TargetId, TargetExecutionState>,
    observations: Vec<ObservedTest>,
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
    let mut catalog_ignored_by_target: BTreeMap<TargetId, BTreeSet<String>> = BTreeMap::new();
    for id in plan.selected() {
        expected_by_target
            .entry(id.target().clone())
            .or_default()
            .insert(id.name().to_owned());
        if plan.is_catalog_ignored(id) {
            catalog_ignored_by_target
                .entry(id.target().clone())
                .or_default()
                .insert(id.name().to_owned());
        }
    }

    let mut filtered_siblings_by_target: BTreeMap<TargetId, BTreeSet<String>> = BTreeMap::new();
    for id in plan.excluded() {
        filtered_siblings_by_target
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
        } else {
            ExpectedTarget::test(ct).with_expected_tests(names)
        };
        expected_targets.push(expected);
    }

    let mut ctx = ExecutionContext {
        plan,
        options,
        cancel,
        tracker: CompletionTracker::new(options.invocation_id.clone(), expected_targets).ok(),
        target_states: BTreeMap::new(),
        observations: Vec::new(),
    };

    let empty_names = BTreeSet::new();
    for phase in routing.phases() {
        match phase {
            Phase::Harness {
                runner: RunnerKind::Cargo,
                targets,
                ..
            } => {
                for target in targets {
                    let selected_names: Vec<String> = expected_by_target
                        .get(target)
                        .map_or_else(Vec::new, |set| set.iter().cloned().collect());
                    run_cargo_libtest_target(&mut ctx, target, &selected_names)?;
                }
            }
            Phase::Harness {
                runner: RunnerKind::Nextest,
                targets,
                ..
            } => {
                for target in targets {
                    let selected_set = expected_by_target.get(target).unwrap_or(&empty_names);
                    let catalog_ignored_set = catalog_ignored_by_target
                        .get(target)
                        .unwrap_or(&empty_names);
                    let filtered_siblings = filtered_siblings_by_target
                        .get(target)
                        .unwrap_or(&empty_names);
                    run_nextest_target(
                        &mut ctx,
                        target,
                        selected_set,
                        catalog_ignored_set,
                        filtered_siblings,
                    )?;
                }
            }
            Phase::Doctest { targets, .. } => {
                for target in targets {
                    let selected_set = expected_by_target.get(target).unwrap_or(&empty_names);
                    let filtered_siblings = filtered_siblings_by_target
                        .get(target)
                        .unwrap_or(&empty_names);
                    run_doctest_target(&mut ctx, target, selected_set, filtered_siblings)?;
                }
            }
        }
    }

    let (mut completion_receipt, completion_rejection) = match ctx.tracker {
        Some(tracker) => match tracker.finalize() {
            Ok(receipt) => (Some(receipt), None),
            Err(rejection) => (None, Some(rejection)),
        },
        None => (None, None),
    };

    let mut receipts = Vec::new();
    let mut any_incomplete_target = false;
    for state in ctx.target_states.into_values() {
        let ct = state.target.to_completion_target();
        let completion = if let Some(detail) = state.detail {
            any_incomplete_target = true;
            CompletionProof::missing(detail)
        } else if !state.clean_termination {
            any_incomplete_target = true;
            CompletionProof::missing(
                "supervisor termination proof was incomplete or output was truncated",
            )
        } else if !state.harness_corroborated {
            any_incomplete_target = true;
            CompletionProof::missing("independent harness completion sentinel was not observed")
        } else if completion_receipt.is_some() {
            CompletionProof::verified_execution(
                options.invocation_id.to_string(),
                state.target.clone(),
                state.runner,
                state.executable.clone(),
                state.exit_code,
                state.certified_outcomes,
                true,
            )
        } else if let Some(rejection) = &completion_rejection {
            match non_failure_rejection_for_target(rejection, &ct) {
                Some(reason) => {
                    any_incomplete_target = true;
                    CompletionProof::missing(reason.to_string())
                }
                None => CompletionProof::verified_execution(
                    options.invocation_id.to_string(),
                    state.target.clone(),
                    state.runner,
                    state.executable.clone(),
                    state.exit_code,
                    state.certified_outcomes,
                    true,
                ),
            }
        } else {
            any_incomplete_target = true;
            CompletionProof::missing("completion tracker did not produce a receipt")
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
        &ctx.observations,
        options.reconciliation_policy,
    );

    // Never publish a cacheable CompletionReceipt if any target or reconciliation check
    // found incomplete evidence, zero executed tests, or missing selected tests.
    if any_incomplete_target || !summary.issues().is_empty() || summary.counts().failed > 0 {
        completion_receipt = None;
    }

    Ok(ExecutionReport {
        routing,
        summary,
        completion_receipt,
        completion_rejection,
    })
}

fn run_cargo_libtest_target(
    ctx: &mut ExecutionContext<'_>,
    target: &TargetId,
    selected_names: &[String],
) -> Result<(), ExecutionError> {
    let ct = target.to_completion_target();
    let Some(meta) = ctx.plan.target_metadata(target) else {
        ctx.target_states.insert(
            target.clone(),
            TargetExecutionState {
                target: target.clone(),
                runner: RunnerKind::Cargo,
                executable: None,
                exit_code: None,
                clean_termination: false,
                harness_corroborated: false,
                certified_outcomes: BTreeMap::new(),
                detail: Some("missing discovered test executable metadata".to_owned()),
            },
        );
        return Ok(());
    };
    let Some(exe) = meta.executable() else {
        ctx.target_states.insert(
            target.clone(),
            TargetExecutionState {
                target: target.clone(),
                runner: RunnerKind::Cargo,
                executable: None,
                exit_code: None,
                clean_termination: false,
                harness_corroborated: false,
                certified_outcomes: BTreeMap::new(),
                detail: Some("discovered target has no compiled executable path".to_owned()),
            },
        );
        return Ok(());
    };

    if let Some(tracker) = ctx.tracker.as_mut() {
        let _ = tracker.record_artifact(&ctx.options.invocation_id, meta.to_artifact_record());
        let _ = tracker.record_supervisor_start(&ctx.options.invocation_id, &ct);
    }

    let mut cmd = Command::new(exe);
    cmd.current_dir(&ctx.options.manifest_dir)
        .args(["--test-threads=1", "--exact"])
        .args(selected_names)
        .args(&ctx.options.extra_harness_args);

    let bound = run_bound_target(
        ctx.options.invocation_id.clone(),
        ct.clone(),
        cmd,
        &ctx.options.process_policy,
        ctx.cancel,
    )
    .map_err(|source| ExecutionError::Io {
        target: target.clone(),
        source,
    })?;

    record_libtest_bound(
        ctx,
        target,
        &ct,
        RunnerKind::Cargo,
        Some(exe.to_path_buf()),
        &bound,
    );
    Ok(())
}

fn run_doctest_target(
    ctx: &mut ExecutionContext<'_>,
    target: &TargetId,
    selected_set: &BTreeSet<String>,
    filtered_siblings: &BTreeSet<String>,
) -> Result<(), ExecutionError> {
    let filter_args = match build_doctest_filter_args(selected_set, filtered_siblings) {
        Ok(args) => args,
        Err(detail) => {
            ctx.target_states.insert(
                target.clone(),
                TargetExecutionState {
                    target: target.clone(),
                    runner: RunnerKind::Cargo,
                    executable: None,
                    exit_code: None,
                    clean_termination: false,
                    harness_corroborated: false,
                    certified_outcomes: BTreeMap::new(),
                    detail: Some(detail),
                },
            );
            return Ok(());
        }
    };

    let ct = target.to_completion_target();
    if let Some(tracker) = ctx.tracker.as_mut() {
        let _ = tracker.record_supervisor_start(&ctx.options.invocation_id, &ct);
    }

    let mut cmd = Command::new(&ctx.options.cargo);
    cmd.current_dir(&ctx.options.manifest_dir)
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
        .args(&filter_args)
        .args(&ctx.options.extra_harness_args)
        .env("CARGO_TERM_PROGRESS_WHEN", "never");
    if let Some(dir) = &ctx.options.target_dir {
        cmd.env("CARGO_TARGET_DIR", dir);
    }

    let bound = run_bound_target(
        ctx.options.invocation_id.clone(),
        ct.clone(),
        cmd,
        &ctx.options.process_policy,
        ctx.cancel,
    )
    .map_err(|source| ExecutionError::Io {
        target: target.clone(),
        source,
    })?;

    record_libtest_bound(ctx, target, &ct, RunnerKind::Cargo, None, &bound);
    Ok(())
}

/// Builds whitespace-free libtest filter arguments for `cargo test --doc`.
///
/// `rustdoc` splits `--test-args` values on whitespace, so `--exact` cannot match
/// doctest names (which always contain spaces, e.g. `src/lib.rs - add (line 3)`).
/// When `filtered_siblings` is empty, no filter arguments are needed; otherwise we
/// select whitespace-free `--skip` and/or substring tokens and verify that they
/// partition `selected_set` from `filtered_siblings` without overlap.
pub(super) fn build_doctest_filter_args(
    selected_set: &BTreeSet<String>,
    filtered_siblings: &BTreeSet<String>,
) -> Result<Vec<String>, String> {
    if filtered_siblings.is_empty() {
        return Ok(Vec::new());
    }

    let mut skip_tokens = BTreeSet::new();
    let mut unskipped_siblings = Vec::new();

    for excluded in filtered_siblings {
        let token = excluded
            .split_whitespace()
            .find(|tok| !tok.is_empty() && selected_set.iter().all(|sel| !sel.contains(tok)));
        if let Some(tok) = token {
            skip_tokens.insert(tok.to_owned());
        } else {
            unskipped_siblings.push(excluded.as_str());
        }
    }

    let mut positive_tokens = BTreeSet::new();
    if !unskipped_siblings.is_empty() {
        for selected in selected_set {
            let token = selected.split_whitespace().find(|tok| {
                !tok.is_empty() && unskipped_siblings.iter().all(|sib| !sib.contains(tok))
            });
            let Some(tok) = token else {
                return Err(format!(
                    "cannot isolate doctest '{selected}' from sibling doctests with whitespace-free rustdoc arguments"
                ));
            };
            positive_tokens.insert(tok.to_owned());
        }
    }

    let matches_predicate = |name: &str| {
        (positive_tokens.is_empty() || positive_tokens.iter().any(|tok| name.contains(tok)))
            && !skip_tokens.iter().any(|tok| name.contains(tok))
    };

    for selected in selected_set {
        if !matches_predicate(selected) {
            return Err(format!(
                "doctest filter predicate unexpectedly excluded selected doctest '{selected}'"
            ));
        }
    }
    for excluded in filtered_siblings {
        if matches_predicate(excluded) {
            return Err(format!(
                "doctest filter predicate could not exclude sibling doctest '{excluded}'"
            ));
        }
    }

    let mut args = Vec::new();
    for tok in &skip_tokens {
        args.push("--skip".to_owned());
        args.push(tok.clone());
    }
    args.extend(positive_tokens);
    Ok(args)
}

fn record_libtest_bound(
    ctx: &mut ExecutionContext<'_>,
    target: &TargetId,
    ct: &CompletionTargetId,
    runner: RunnerKind,
    executable: Option<PathBuf>,
    bound: &BoundProcessOutcome,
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

    let mut unauthorized_ignore = None;
    let mut certified_outcomes = BTreeMap::new();
    for case in signal.completed_cases() {
        if let Ok(id) = TestId::new(target.clone(), case.name.clone()) {
            certified_outcomes.insert(case.name.clone(), NormalizedOutcome::Completed);
            ctx.observations.push(ObservedTest {
                id,
                outcome: ObservedOutcome::Completed,
            });
        }
    }
    for case in signal.failed_cases() {
        if let Ok(id) = TestId::new(target.clone(), case.name.clone()) {
            certified_outcomes.insert(case.name.clone(), NormalizedOutcome::Failed);
            ctx.observations.push(ObservedTest {
                id,
                outcome: ObservedOutcome::Failed { message: None },
            });
        }
    }
    for case in signal.ignored_cases() {
        if let Ok(id) = TestId::new(target.clone(), case.name.clone()) {
            if !ctx.plan.is_catalog_ignored(&id) {
                unauthorized_ignore.get_or_insert_with(|| {
                    format!(
                        "libtest reported active non-ignored test '{}' as ignored in target '{target}'",
                        case.name
                    )
                });
            }
            certified_outcomes.insert(case.name.clone(), NormalizedOutcome::Ignored);
            ctx.observations.push(ObservedTest {
                id,
                outcome: ObservedOutcome::Ignored,
            });
        }
    }

    let harness_corroborated = final_sentinel_seen
        && signal.libtest_completion().is_complete()
        && !signal.is_truncated()
        && unauthorized_ignore.is_none();

    if let Some(tracker) = ctx.tracker.as_mut() {
        let _ = tracker.record_supervisor_outcome(ct, bound);
        if unauthorized_ignore.is_none() {
            let _ = tracker.record_harness_signal(signal);
        }
    }

    ctx.target_states.insert(
        target.clone(),
        TargetExecutionState {
            target: target.clone(),
            runner,
            executable,
            exit_code: record.exit_code(),
            clean_termination,
            harness_corroborated,
            certified_outcomes,
            detail: unauthorized_ignore,
        },
    );
}

fn run_nextest_target(
    ctx: &mut ExecutionContext<'_>,
    target: &TargetId,
    selected_set: &BTreeSet<String>,
    catalog_ignored_set: &BTreeSet<String>,
    filtered_siblings: &BTreeSet<String>,
) -> Result<(), ExecutionError> {
    let ct = target.to_completion_target();
    if let Some(tracker) = ctx.tracker.as_mut() {
        let _ = tracker.record_supervisor_start(&ctx.options.invocation_id, &ct);
    }

    let filter_expr = nextest_filter_expr(selected_set);
    let mut cmd = Command::new(&ctx.options.cargo);
    cmd.current_dir(&ctx.options.manifest_dir).args([
        "nextest",
        "run",
        "-p",
        target.package(),
        "--cargo-message-format=json",
        "--status-level=all",
        "--final-status-level=none",
        "--no-fail-fast",
        "--color=never",
        "--offline",
        "--test-threads=1",
        "-E",
        &filter_expr,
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
    cmd.args(&ctx.options.extra_harness_args);
    if let Some(dir) = &ctx.options.target_dir {
        cmd.env("CARGO_TARGET_DIR", dir);
    }

    let bound = run_bound_target(
        ctx.options.invocation_id.clone(),
        ct.clone(),
        cmd,
        &ctx.options.process_policy,
        ctx.cancel,
    )
    .map_err(|source| ExecutionError::Io {
        target: target.clone(),
        source,
    })?;

    let stdout = String::from_utf8_lossy(bound.outcome().stdout().bytes());
    let observed_artifact = extract_target_artifact(&stdout, target);
    let observed_executable = observed_artifact
        .as_ref()
        .and_then(|artifact| artifact.executable().map(std::path::Path::to_path_buf));
    let expected_discovered_exe = ctx
        .plan
        .target_metadata(target)
        .and_then(DiscoveredTarget::executable);

    let record = bound.outcome().terminal_record();
    let clean_termination = record.proof() == TerminationProof::Complete
        && record.descendant_state() == DescendantState::AccountedFor
        && !record.stdout_truncated()
        && !record.stderr_truncated()
        && record.stdout_eof_reached()
        && record.stderr_eof_reached();

    let stderr = String::from_utf8_lossy(bound.outcome().stderr().bytes());
    let parsed = parse_nextest_output(
        target,
        selected_set,
        catalog_ignored_set,
        filtered_siblings,
        &stderr,
    );
    let mut detail = parsed.validation_error(selected_set, filtered_siblings);
    if detail.is_none() && observed_executable.is_none() {
        detail = Some(format!(
            "nextest did not emit a unique compiler-artifact executable for target '{target}'"
        ));
    }
    if detail.is_none()
        && let Some(expected_exe) = expected_discovered_exe
        && observed_executable.as_deref() != Some(expected_exe)
    {
        detail = Some(format!(
            "nextest compiler-artifact executable {observed_executable:?} did not match discovered binary '{}'",
            expected_exe.display()
        ));
    }
    let summary_seen = parsed.summary_count == 1;
    let final_sentinel_seen = clean_termination && summary_seen;

    let ct_label = ct.to_string();
    let mut completed_cases = BTreeSet::new();
    let mut ignored_cases = BTreeSet::new();
    let mut failed_cases = BTreeSet::new();
    let mut certified_outcomes = BTreeMap::new();
    for obs in &parsed.observations {
        let case = TestCaseId {
            target: ct_label.clone(),
            name: obs.id.name().to_owned(),
        };
        let normalized = match obs.outcome {
            ObservedOutcome::Completed => {
                completed_cases.insert(case);
                NormalizedOutcome::Completed
            }
            ObservedOutcome::Failed { .. } => {
                failed_cases.insert(case);
                NormalizedOutcome::Failed
            }
            ObservedOutcome::Ignored => {
                ignored_cases.insert(case);
                NormalizedOutcome::Ignored
            }
        };
        certified_outcomes.insert(obs.id.name().to_owned(), normalized);
    }

    let executed = parsed.raw_executed.unwrap_or_else(|| {
        parsed
            .observed_passed
            .saturating_add(parsed.observed_failed)
    });
    let picked = executed.saturating_add(parsed.observed_selected_skipped);
    let filtered_count = u64::try_from(filtered_siblings.len()).unwrap_or(u64::MAX);
    let nextest_receipt = Receipt {
        listed: picked.saturating_add(filtered_count),
        picked,
        executed,
        passed: parsed.observed_passed,
        failed: parsed.observed_failed,
        skipped: parsed.observed_selected_skipped,
        cached: 0,
    };
    let batch_targets = if summary_seen {
        BTreeSet::from([ct_label])
    } else {
        BTreeSet::new()
    };
    let signal = HarnessSignal::from_bound_nextest(
        &bound,
        NextestSignalParts {
            receipt: nextest_receipt,
            batch_targets,
            completed_cases,
            ignored_cases,
            failed_cases,
            validation_error: detail.clone(),
            final_sentinel_seen,
        },
    );

    if let Some(tracker) = ctx.tracker.as_mut() {
        if let Some(artifact) = &observed_artifact
            && expected_discovered_exe.is_none_or(|exp| artifact.executable() == Some(exp))
        {
            let _ =
                tracker.record_artifact(&ctx.options.invocation_id, artifact.to_artifact_record());
        }
        let _ = tracker.record_supervisor_outcome(&ct, &bound);
        let _ = tracker.record_harness_signal(signal);
    }

    ctx.observations.extend(parsed.observations);

    let harness_corroborated = clean_termination && summary_seen && detail.is_none();

    ctx.target_states.insert(
        target.clone(),
        TargetExecutionState {
            target: target.clone(),
            runner: RunnerKind::Nextest,
            executable: observed_executable,
            exit_code: record.exit_code(),
            clean_termination,
            harness_corroborated,
            certified_outcomes,
            detail,
        },
    );
    Ok(())
}

fn nextest_filter_expr(selected_names: &BTreeSet<String>) -> String {
    selected_names
        .iter()
        .map(|name| format!("test(={name})"))
        .collect::<Vec<_>>()
        .join(" | ")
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum NextestStatusKind {
    Passed,
    Failed,
    Skipped,
}

pub(super) struct ParsedNextest {
    pub(super) observations: Vec<ObservedTest>,
    pub(super) summary_count: usize,
    pub(super) malformed_summary: Option<String>,
    pub(super) raw_executed: Option<u64>,
    pub(super) raw_passed: u64,
    pub(super) raw_failed: u64,
    pub(super) raw_skipped: u64,
    pub(super) observed_passed: u64,
    pub(super) observed_failed: u64,
    pub(super) observed_selected_skipped: u64,
    pub(super) observed_filtered_skipped: u64,
    pub(super) line_error: Option<String>,
}

impl ParsedNextest {
    pub(super) fn validation_error(
        &self,
        selected_names: &BTreeSet<String>,
        filtered_siblings: &BTreeSet<String>,
    ) -> Option<String> {
        if let Some(error) = &self.line_error {
            return Some(error.clone());
        }
        if let Some(malformed) = &self.malformed_summary {
            return Some(malformed.clone());
        }
        if self.summary_count == 0 {
            return Some("nextest output ended without a Summary line".to_owned());
        }
        if self.summary_count > 1 {
            return Some(format!(
                "nextest emitted {} Summary lines; expected exactly 1",
                self.summary_count
            ));
        }
        let Some(raw_executed) = self.raw_executed else {
            return Some("nextest Summary line had an unparseable executed count".to_owned());
        };
        if !selected_names.is_empty() && raw_executed == 0 {
            return Some(format!(
                "nextest executed 0 tests for target expecting {} test(s)",
                selected_names.len()
            ));
        }
        if Some(raw_executed) != self.raw_passed.checked_add(self.raw_failed) {
            return Some(format!(
                "nextest Summary executed count ({raw_executed}) disagreed with passed ({}) + failed ({})",
                self.raw_passed, self.raw_failed
            ));
        }
        if self.observed_passed != self.raw_passed
            || self.observed_failed != self.raw_failed
            || self.observed_passed.checked_add(self.observed_failed) != Some(raw_executed)
        {
            return Some(format!(
                "nextest summary (executed={raw_executed}, passed={}, failed={}) disagreed with observed lines (passed={}, failed={})",
                self.raw_passed, self.raw_failed, self.observed_passed, self.observed_failed
            ));
        }
        let Ok(expected_selected) = u64::try_from(selected_names.len()) else {
            return Some("selected test count overflowed u64".to_owned());
        };
        let Ok(filtered_total) = u64::try_from(filtered_siblings.len()) else {
            return Some("filtered sibling count overflowed u64".to_owned());
        };
        let accounted_selected = self
            .observed_passed
            .checked_add(self.observed_failed)
            .and_then(|n| n.checked_add(self.observed_selected_skipped));
        if accounted_selected != Some(expected_selected) {
            return Some(format!(
                "nextest accounted for {accounted_selected:?} of {expected_selected} selected test(s)"
            ));
        }
        let expected_with_siblings = self.observed_selected_skipped.checked_add(filtered_total);
        let skipped_matches = if self.observed_filtered_skipped > 0 {
            self.observed_filtered_skipped == filtered_total
                && Some(self.raw_skipped) == expected_with_siblings
        } else {
            self.raw_skipped == self.observed_selected_skipped
                || Some(self.raw_skipped) == expected_with_siblings
        };
        if !skipped_matches {
            return Some(format!(
                "nextest summary skipped count ({}) disagreed with selected ignored ({}) and filtered siblings (observed={}, catalog={filtered_total})",
                self.raw_skipped, self.observed_selected_skipped, self.observed_filtered_skipped
            ));
        }
        None
    }
}

pub(super) fn parse_nextest_output(
    target: &TargetId,
    selected_names: &BTreeSet<String>,
    catalog_ignored_names: &BTreeSet<String>,
    filtered_siblings: &BTreeSet<String>,
    stderr: &str,
) -> ParsedNextest {
    let mut observations = Vec::new();
    let mut summary_count = 0usize;
    let mut malformed_summary = None;
    let mut raw_executed: Option<u64> = None;
    let mut raw_passed = 0u64;
    let mut raw_failed = 0u64;
    let mut raw_skipped = 0u64;
    let mut observed_passed = 0u64;
    let mut observed_failed = 0u64;
    let mut observed_selected_skipped = 0u64;
    let mut observed_filtered_skipped = 0u64;
    let mut line_error = None;
    let mut seen_tests = BTreeSet::new();

    for raw_line in stderr.lines() {
        let line = raw_line.trim_start();
        if let Some(summary) = line.strip_prefix("Summary [") {
            summary_count += 1;
            match parse_raw_nextest_summary(summary) {
                Some((executed, passed, failed, skipped)) if summary_count == 1 => {
                    raw_executed = Some(executed);
                    raw_passed = passed;
                    raw_failed = failed;
                    raw_skipped = skipped;
                }
                Some(_) => {}
                None => {
                    malformed_summary
                        .get_or_insert_with(|| format!("malformed nextest Summary line: {line:?}"));
                }
            }
            continue;
        }
        let Some((status, rest)) = line.split_once(" [") else {
            continue;
        };
        let status_kind = if status == "PASS" || status == "LEAK" {
            NextestStatusKind::Passed
        } else if status == "SKIP" {
            NextestStatusKind::Skipped
        } else if NEXTEST_FAILURE_STATUSES.contains(&status) {
            NextestStatusKind::Failed
        } else {
            continue;
        };
        let Some((bracket_body, after_bracket)) = rest.split_once(']') else {
            line_error.get_or_insert_with(|| {
                format!("malformed nextest status line missing closing bracket: {line:?}")
            });
            continue;
        };
        let valid_bracket = if status_kind == NextestStatusKind::Skipped {
            bracket_body.trim().is_empty() || is_valid_nextest_duration(bracket_body.trim())
        } else {
            is_valid_nextest_duration(bracket_body.trim())
        };
        if !valid_bracket {
            line_error.get_or_insert_with(|| {
                format!("malformed nextest duration bracket in line: {line:?}")
            });
            continue;
        }

        let Some(after_counter) = strip_optional_progress_counter(after_bracket) else {
            line_error.get_or_insert_with(|| {
                format!("malformed nextest progress counter in line: {line:?}")
            });
            continue;
        };
        let mut tokens = after_counter.split_whitespace();
        let Some(binary_label) = tokens.next() else {
            line_error
                .get_or_insert_with(|| format!("nextest line missing binary identifier: {line:?}"));
            continue;
        };
        let Some(test_name) = tokens.next() else {
            line_error.get_or_insert_with(|| {
                format!("nextest line missing test name after binary '{binary_label}': {line:?}")
            });
            continue;
        };
        if tokens.next().is_some() {
            line_error.get_or_insert_with(|| {
                format!("nextest line contained unexpected trailing tokens: {line:?}")
            });
            continue;
        }
        if !target.matches_nextest_binary(binary_label) {
            line_error.get_or_insert_with(|| {
                format!(
                    "nextest reported binary '{binary_label}' for test '{test_name}', expected target '{target}'"
                )
            });
            continue;
        }
        let Ok(id) = TestId::new(target.clone(), test_name) else {
            line_error.get_or_insert_with(|| {
                format!("nextest reported invalid test identifier '{test_name}' in line: {line:?}")
            });
            continue;
        };
        if !seen_tests.insert(test_name.to_owned()) {
            line_error.get_or_insert_with(|| {
                format!("nextest emitted duplicate status line for test '{test_name}' in target '{target}'")
            });
        }

        match status_kind {
            NextestStatusKind::Passed => {
                if !selected_names.contains(test_name) {
                    line_error.get_or_insert_with(|| {
                        format!(
                            "nextest executed unselected test '{test_name}' in target '{target}'"
                        )
                    });
                }
                observed_passed += 1;
                observations.push(ObservedTest {
                    id,
                    outcome: ObservedOutcome::Completed,
                });
            }
            NextestStatusKind::Failed => {
                if !selected_names.contains(test_name) {
                    line_error.get_or_insert_with(|| {
                        format!(
                            "nextest executed unselected test '{test_name}' in target '{target}'"
                        )
                    });
                }
                observed_failed += 1;
                observations.push(ObservedTest {
                    id,
                    outcome: ObservedOutcome::Failed { message: None },
                });
            }
            NextestStatusKind::Skipped => {
                if selected_names.contains(test_name) {
                    if catalog_ignored_names.contains(test_name) {
                        observed_selected_skipped += 1;
                        observations.push(ObservedTest {
                            id,
                            outcome: ObservedOutcome::Ignored,
                        });
                    } else {
                        line_error.get_or_insert_with(|| {
                            format!(
                                "nextest skipped active non-ignored test '{test_name}' in target '{target}'"
                            )
                        });
                    }
                } else if filtered_siblings.contains(test_name) {
                    observed_filtered_skipped += 1;
                } else {
                    line_error.get_or_insert_with(|| {
                        format!("nextest reported SKIP for unknown test '{test_name}' in target '{target}'")
                    });
                }
            }
        }
    }

    ParsedNextest {
        observations,
        summary_count,
        malformed_summary,
        raw_executed,
        raw_passed,
        raw_failed,
        raw_skipped,
        observed_passed,
        observed_failed,
        observed_selected_skipped,
        observed_filtered_skipped,
        line_error,
    }
}

fn strip_optional_progress_counter(after_bracket: &str) -> Option<&str> {
    let trimmed = after_bracket.trim_start();
    let Some(inside) = trimmed.strip_prefix('(') else {
        return Some(trimmed);
    };
    let (counter, rest) = inside.split_once(')')?;
    let (done, total) = counter.split_once('/')?;
    parse_strict_u64(done.trim())?;
    parse_strict_u64(total.trim())?;
    Some(rest.trim_start())
}

fn is_valid_nextest_duration(raw: &str) -> bool {
    let Some(num) = raw.strip_suffix('s') else {
        return false;
    };
    if num.is_empty() {
        return false;
    }
    match num.split_once('.') {
        None => num.bytes().all(|b| b.is_ascii_digit()),
        Some((whole, frac)) => {
            !whole.is_empty()
                && !frac.is_empty()
                && whole.bytes().all(|b| b.is_ascii_digit())
                && frac.bytes().all(|b| b.is_ascii_digit())
        }
    }
}

fn parse_strict_u64(raw: &str) -> Option<u64> {
    (!raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()))
        .then(|| raw.parse::<u64>().ok())
        .flatten()
}

/// Parses a raw nextest summary tail (`0.071s] 3 tests run: 2 passed, 1 failed, 1 skipped`)
/// without clamping `executed` upward to `passed`, rejecting malformed segments.
fn parse_raw_nextest_summary(summary: &str) -> Option<(u64, u64, u64, u64)> {
    let (duration_part, rest) = summary.split_once("] ")?;
    if !is_valid_nextest_duration(duration_part.trim()) {
        return None;
    }
    let (run_part, counts_part) = rest.split_once(':')?;
    let run_part = run_part.trim();
    let (executed_raw, singular) = if let Some(num) = run_part.strip_suffix(" tests run") {
        (num, false)
    } else {
        let num = run_part.strip_suffix(" test run")?;
        (num, true)
    };
    let executed = parse_strict_u64(executed_raw)?;
    if singular != (executed == 1) {
        return None;
    }

    let counts_part = counts_part.trim();
    if counts_part.is_empty() {
        return None;
    }
    let mut passed: Option<u64> = None;
    let mut failed: Option<u64> = None;
    let mut skipped: Option<u64> = None;
    let mut timed_out: Option<u64> = None;
    let mut seen_leaky = false;
    let mut seen_flaky = false;

    for raw_segment in counts_part.split(',') {
        if skipped.is_some() {
            return None;
        }
        let segment = raw_segment.trim();
        if segment.is_empty() {
            return None;
        }
        let mut words = segment.split_whitespace();
        let count = parse_strict_u64(words.next()?)?;
        let word = words.next()?;
        if word != "passed" && passed.is_none() {
            return None;
        }
        match word {
            "passed" => {
                if words.next().is_some() || passed.replace(count).is_some() {
                    return None;
                }
            }
            "failed" => {
                if words.next().is_some() || failed.replace(count).is_some() {
                    return None;
                }
            }
            "skipped" => {
                if words.next().is_some() || skipped.replace(count).is_some() {
                    return None;
                }
            }
            "leaky" => {
                if words.next().is_some() || std::mem::replace(&mut seen_leaky, true) {
                    return None;
                }
            }
            "flaky" => {
                if words.next().is_some() || std::mem::replace(&mut seen_flaky, true) {
                    return None;
                }
            }
            "timed" => {
                if words.next() != Some("out")
                    || words.next().is_some()
                    || timed_out.replace(count).is_some()
                {
                    return None;
                }
            }
            _ => return None,
        }
    }

    let passed = passed?;
    let total_failed = failed.unwrap_or(0).checked_add(timed_out.unwrap_or(0))?;
    let skipped = skipped?;
    Some((executed, passed, total_failed, skipped))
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
