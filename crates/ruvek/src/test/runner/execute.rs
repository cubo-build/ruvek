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
            // Nextest targets require a bound compiler-artifact executable in CompletionTracker
            // plus strict binary-label, raw summary, and non-zero execution validation below.
            ExpectedTarget::supervisor_only(ct).with_require_artifact(true)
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
                        .map(|set| set.iter().cloned().collect())
                        .unwrap_or_default();
                    run_cargo_libtest_target(&mut ctx, target, &selected_names)?;
                }
            }
            Phase::Harness {
                runner: RunnerKind::Nextest,
                targets,
                ..
            } => {
                for target in targets {
                    let selected_names: Vec<String> = expected_by_target
                        .get(target)
                        .map(|set| set.iter().cloned().collect())
                        .unwrap_or_default();
                    run_nextest_target(&mut ctx, target, &selected_names)?;
                }
            }
            Phase::Doctest { targets, .. } => {
                for target in targets {
                    let selected_names: Vec<String> = expected_by_target
                        .get(target)
                        .map(|set| set.iter().cloned().collect())
                        .unwrap_or_default();
                    run_doctest_target(&mut ctx, target, &selected_names)?;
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
    selected_names: &[String],
) -> Result<(), ExecutionError> {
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
            "--exact",
        ])
        .args(selected_names)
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
    let harness_corroborated =
        final_sentinel_seen && signal.libtest_completion().is_complete() && !signal.is_truncated();

    if let Some(tracker) = ctx.tracker.as_mut() {
        let _ = tracker.record_supervisor_outcome(ct, bound);
        let _ = tracker.record_harness_signal(signal.clone());
    }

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
            certified_outcomes.insert(case.name.clone(), NormalizedOutcome::Ignored);
            ctx.observations.push(ObservedTest {
                id,
                outcome: ObservedOutcome::Ignored,
            });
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
            detail: None,
        },
    );
}

fn run_nextest_target(
    ctx: &mut ExecutionContext<'_>,
    target: &TargetId,
    selected_names: &[String],
) -> Result<(), ExecutionError> {
    let ct = target.to_completion_target();
    if let Some(tracker) = ctx.tracker.as_mut() {
        let _ = tracker.record_supervisor_start(&ctx.options.invocation_id, &ct);
    }

    let filter_expr = nextest_filter_expr(selected_names);
    let mut cmd = Command::new(&ctx.options.cargo);
    cmd.current_dir(&ctx.options.manifest_dir).args([
        "nextest",
        "run",
        "-p",
        target.package(),
        "--cargo-message-format=json",
        "--status-level=all",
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

    if let Some(tracker) = ctx.tracker.as_mut() {
        if let Some(artifact) = &observed_artifact {
            let _ =
                tracker.record_artifact(&ctx.options.invocation_id, artifact.to_artifact_record());
        }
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
    let parsed = parse_nextest_output(target, &stderr);
    let mut detail = parsed.validation_error(selected_names.len());
    if detail.is_none() && observed_executable.is_none() {
        detail = Some(format!(
            "nextest did not emit a unique compiler-artifact executable for target '{target}'"
        ));
    }
    let summary_seen = parsed.summary_count == 1;

    let mut certified_outcomes = BTreeMap::new();
    for obs in &parsed.observations {
        let normalized = match obs.outcome {
            ObservedOutcome::Completed => NormalizedOutcome::Completed,
            ObservedOutcome::Failed { .. } => NormalizedOutcome::Failed,
            ObservedOutcome::Ignored => NormalizedOutcome::Ignored,
        };
        certified_outcomes.insert(obs.id.name().to_owned(), normalized);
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

fn nextest_filter_expr(selected_names: &[String]) -> String {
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
    pub(super) observed_skipped: u64,
    pub(super) binary_mismatch: Option<String>,
}

impl ParsedNextest {
    pub(super) fn validation_error(&self, expected_count: usize) -> Option<String> {
        if let Some(mismatch) = &self.binary_mismatch {
            return Some(mismatch.clone());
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
        if expected_count > 0 && raw_executed == 0 {
            return Some(format!(
                "nextest executed 0 tests for target expecting {expected_count} test(s)"
            ));
        }
        if raw_executed != self.raw_passed.saturating_add(self.raw_failed) {
            return Some(format!(
                "nextest Summary executed count ({raw_executed}) disagreed with passed ({}) + failed ({})",
                self.raw_passed, self.raw_failed
            ));
        }
        if self.observed_passed != self.raw_passed
            || self.observed_failed != self.raw_failed
            || self.observed_passed.saturating_add(self.observed_failed) != raw_executed
        {
            return Some(format!(
                "nextest summary (executed={raw_executed}, passed={}, failed={}) disagreed with observed lines (passed={}, failed={})",
                self.raw_passed, self.raw_failed, self.observed_passed, self.observed_failed
            ));
        }
        // Nextest 0.9.155 may omit SKIP lines for filtered-out siblings while still reporting
        // them in Summary's `skipped` count. Allow `raw_skipped >= observed_skipped` only when
        // every expected test was accounted for by observed lines, and reject `observed_skipped > raw_skipped`.
        let expected_u64 = u64::try_from(expected_count).unwrap_or(u64::MAX);
        let observed_total = self
            .observed_passed
            .saturating_add(self.observed_failed)
            .saturating_add(self.observed_skipped);
        if self.observed_skipped > self.raw_skipped
            || (self.raw_skipped > self.observed_skipped && observed_total < expected_u64)
        {
            return Some(format!(
                "nextest summary skipped count ({}) disagreed with observed SKIP lines ({})",
                self.raw_skipped, self.observed_skipped
            ));
        }
        None
    }
}

pub(super) fn parse_nextest_output(target: &TargetId, stderr: &str) -> ParsedNextest {
    let mut observations = Vec::new();
    let mut summary_count = 0usize;
    let mut malformed_summary = None;
    let mut raw_executed: Option<u64> = None;
    let mut raw_passed = 0u64;
    let mut raw_failed = 0u64;
    let mut raw_skipped = 0u64;
    let mut observed_passed = 0u64;
    let mut observed_failed = 0u64;
    let mut observed_skipped = 0u64;
    let mut binary_mismatch = None;

    for raw_line in stderr.lines() {
        let line = raw_line.trim_start();
        if let Some(summary) = line.strip_prefix("Summary [") {
            summary_count += 1;
            if summary_count == 1 {
                match parse_raw_nextest_summary(summary) {
                    Some((executed, passed, failed, skipped)) => {
                        raw_executed = Some(executed);
                        raw_passed = passed;
                        raw_failed = failed;
                        raw_skipped = skipped;
                    }
                    None => {
                        malformed_summary =
                            Some(format!("malformed nextest Summary line: {line:?}"));
                    }
                }
            }
            continue;
        }
        let Some((status, rest)) = line.split_once(" [") else {
            continue;
        };
        let Some((_, after_bracket)) = rest.split_once(']') else {
            continue;
        };
        let outcome = if status == "PASS" || status == "LEAK" {
            ObservedOutcome::Completed
        } else if status == "SKIP" {
            ObservedOutcome::Ignored
        } else if NEXTEST_FAILURE_STATUSES.contains(&status) {
            ObservedOutcome::Failed { message: None }
        } else {
            continue;
        };

        let mut tokens = after_bracket.split_whitespace().peekable();
        if tokens
            .peek()
            .is_some_and(|tok| tok.starts_with('(') && tok.ends_with(')'))
        {
            tokens.next();
        }
        let Some(binary_label) = tokens.next() else {
            binary_mismatch
                .get_or_insert_with(|| format!("nextest line missing binary identifier: {line:?}"));
            continue;
        };
        let Some(test_name) = tokens.next() else {
            binary_mismatch.get_or_insert_with(|| {
                format!("nextest line missing test name after binary '{binary_label}': {line:?}")
            });
            continue;
        };
        if !target.matches_nextest_binary(binary_label) {
            binary_mismatch.get_or_insert_with(|| {
                format!(
                    "nextest reported binary '{binary_label}' for test '{test_name}', expected target '{target}'"
                )
            });
            continue;
        }

        if let Ok(id) = TestId::new(target.clone(), test_name) {
            match outcome {
                ObservedOutcome::Completed => observed_passed += 1,
                ObservedOutcome::Failed { .. } => observed_failed += 1,
                ObservedOutcome::Ignored => observed_skipped += 1,
            }
            observations.push(ObservedTest { id, outcome });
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
        observed_skipped,
        binary_mismatch,
    }
}

/// Parses a raw nextest summary tail (`0.071s] 3 tests run: 2 passed, 1 failed, 1 skipped`)
/// without clamping `executed` upward to `passed`, rejecting malformed segments.
fn parse_raw_nextest_summary(summary: &str) -> Option<(u64, u64, u64, u64)> {
    let (_, rest) = summary.split_once("] ")?;
    let (run_part, counts_part) = rest.split_once(':')?;
    let run_part = run_part.trim();
    if !run_part.ends_with("test run") && !run_part.ends_with("tests run") {
        return None;
    }
    let executed = run_part
        .split(['/', ' '])
        .next()?
        .trim()
        .parse::<u64>()
        .ok()?;
    let counts_part = counts_part.trim();
    if counts_part.is_empty() {
        return None;
    }
    let mut passed = 0u64;
    let mut failed = 0u64;
    let mut skipped = 0u64;
    let mut seen_any = false;
    for segment in counts_part.split(',') {
        let segment = segment.trim();
        if segment.is_empty() {
            return None;
        }
        let mut words = segment.split_whitespace();
        let count = words.next()?.parse::<u64>().ok()?;
        let word = words.next()?;
        seen_any = true;
        match word {
            "passed" => passed = passed.saturating_add(count),
            "failed" => failed = failed.saturating_add(count),
            "skipped" => skipped = skipped.saturating_add(count),
            "leaky" | "flaky" | "timed" => {}
            _ => return None,
        }
    }
    seen_any.then_some((executed, passed, failed, skipped))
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
