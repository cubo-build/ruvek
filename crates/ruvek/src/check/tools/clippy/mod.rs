// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Stable `cargo clippy --message-format=json` orchestration, target coverage reconciliation,
//! and required blocking rule verification.

mod groups;
mod invocations;
mod parse;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

use groups::{EffectiveRuleState, normalize_lint_name, resolve_effective_rule_state};
use invocations::build_invocations;
use parse::{DedupKey, InvocationParseContext, parse_invocation};

use super::runner::{CommandRunner, probe_cargo_subcommand};
use super::workspace::{CargoTarget, TargetIdentity, TargetRequest, WorkspaceMetadata};
use super::{DiagnosticLevel, TargetCoverage, ToolId, ToolIssue, ToolRunResult, ToolStatus};
use crate::check::CheckErrorKind;

/// Configuration for stable Clippy checks.
///
/// Lint selection is kept separate in [`RuleSelection`]; enabling Clippy here does not
/// enable any new lints on its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClippyConfig {
    /// Whether `cargo clippy` should run. Disabled tools never start.
    pub enabled: bool,
}

impl Default for ClippyConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

/// Effective severity level for a rule in [`RuleSelection`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RuleLevel {
    Warn,
    Deny,
}

/// A blocking rule that callers require to be enabled at the intended level.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RequiredRule {
    pub id: String,
    pub level: RuleLevel,
}

/// Separate rule selection contract supplied by configuration or callers.
///
/// `check/tools` never invents or enables lints on its own.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleSelection {
    /// Rules that must be enabled at least at their declared level for coverage to be complete.
    pub required_rules: Vec<RequiredRule>,
    /// Effective active rule levels reported by the caller's configuration (if known).
    pub active_rules: BTreeMap<String, RuleLevel>,
    /// Additional lint arguments explicitly chosen by configuration and forwarded after `--`.
    pub extra_args: Vec<String>,
}

pub(crate) fn probe_clippy(root: &Path, runner: &dyn CommandRunner) -> Result<bool, String> {
    probe_cargo_subcommand(root, "clippy", runner)
}

pub(crate) fn probe_failure(probe: Result<bool, String>) -> ToolRunResult {
    let mut result = ToolRunResult::new(ToolId::Clippy, BTreeSet::new());
    match probe {
        Ok(false) => {
            result.issues.push(ToolIssue::new(
                CheckErrorKind::ToolMissing,
                "clippy",
                PathBuf::from("."),
                "`cargo clippy` is not installed for the active toolchain",
            ));
        }
        Err(message) => {
            result.issues.push(ToolIssue::new(
                CheckErrorKind::ToolExecution,
                "clippy",
                PathBuf::from("."),
                message,
            ));
        }
        Ok(true) => {}
    }
    result.status = ToolStatus::Incomplete;
    result
}

type SlotKey = (String, TargetIdentity);
type SlotLevels = BTreeMap<SlotKey, BTreeMap<String, BTreeSet<DiagnosticLevel>>>;
type WarningObservations = BTreeMap<String, (String, Option<CargoTarget>)>;

pub(crate) fn run_clippy_probed(
    root: &Path,
    request: &TargetRequest,
    rules: &RuleSelection,
    workspace: &WorkspaceMetadata,
    runner: &dyn CommandRunner,
) -> ToolRunResult {
    let (required_targets, request_errors) = workspace.resolve_targets(request);
    let mut result = ToolRunResult::new(ToolId::Clippy, required_targets.clone());
    let mut any_incomplete = false;

    for error in request_errors {
        result.issues.push(ToolIssue::new(
            CheckErrorKind::ToolCoverage,
            "clippy",
            PathBuf::from("."),
            error,
        ));
        any_incomplete = true;
    }

    if required_targets.is_empty() {
        if !any_incomplete {
            result.issues.push(ToolIssue::new(
                CheckErrorKind::ToolCoverage,
                "clippy",
                PathBuf::from("."),
                "no eligible Cargo targets matched the requested scope",
            ));
        }
        result.status = ToolStatus::Incomplete;
        return result;
    }

    let invocations = build_invocations(root, &required_targets, request, rules);
    let workspace_roots = [workspace.root.as_path(), workspace.raw_root.as_path()];
    let mut checked_slots: BTreeSet<SlotKey> = BTreeSet::new();
    let mut seen_per_target: BTreeSet<DedupKey> = BTreeSet::new();
    let mut expected_slots: Vec<(String, CargoTarget)> = Vec::new();
    let mut target_invocation: BTreeMap<TargetIdentity, String> = BTreeMap::new();
    let mut observed_by_slot: SlotLevels = BTreeMap::new();
    let mut warning_observations: WarningObservations = BTreeMap::new();

    for invocation in invocations {
        result.invocations.push(invocation.id.clone());
        for target in &required_targets {
            let identity = target.identity();
            if invocation.expected_targets.contains_key(&identity) {
                expected_slots.push((invocation.id.clone(), target.clone()));
                target_invocation
                    .entry(identity)
                    .or_insert_with(|| invocation.id.clone());
            }
        }

        let arg_refs: Vec<&str> = invocation.args.iter().map(String::as_str).collect();
        let output = match runner.run(root, "cargo", &arg_refs) {
            Ok(output) => output,
            Err(error) => {
                let error_kind = if error.kind() == io::ErrorKind::NotFound {
                    CheckErrorKind::ToolMissing
                } else {
                    CheckErrorKind::ToolExecution
                };
                result.issues.push(
                    ToolIssue::new(
                        error_kind,
                        "clippy",
                        PathBuf::from("."),
                        format!("`cargo clippy` could not run: {error}"),
                    )
                    .with_invocation(invocation.id),
                );
                any_incomplete = true;
                continue;
            }
        };

        let parse_ctx = InvocationParseContext {
            id: &invocation.id,
            expected_targets: &invocation.expected_targets,
            rules,
            workspace_roots: &workspace_roots,
            root,
            required_targets: &required_targets,
        };
        let mut parsed = parse_invocation(&output, &parse_ctx);

        // Only credit `(invocation, target)` slots whose expected target and feature set
        // reconciled within this exact invocation.
        for expected_identity in invocation.expected_targets.keys() {
            if parsed.checked.contains(expected_identity) {
                checked_slots.insert((invocation.id.clone(), expected_identity.clone()));
            }
        }

        for diagnostic in parsed.diagnostics {
            let in_expected_scope = diagnostic
                .target
                .as_ref()
                .is_some_and(|target| invocation.expected_targets.contains_key(&target.identity()));

            if diagnostic.level == DiagnosticLevel::Warning {
                if !in_expected_scope {
                    // Out-of-scope dependency warnings neither invalidate requested `Deny`
                    // coverage nor pollute requested target diagnostics.
                    continue;
                }
                warning_observations
                    .entry(diagnostic.rule.clone())
                    .or_insert_with(|| (invocation.id.clone(), diagnostic.target.clone()));
            }
            if in_expected_scope && let Some(target) = &diagnostic.target {
                observed_by_slot
                    .entry((invocation.id.clone(), target.identity()))
                    .or_default()
                    .entry(diagnostic.rule.clone())
                    .or_default()
                    .insert(diagnostic.level);
            }
            let key = DedupKey::from_diagnostic(&diagnostic);
            if seen_per_target.insert(key) {
                result.diagnostics.push(diagnostic);
            }
        }
        if !parsed.issues.is_empty() {
            any_incomplete = true;
            result.issues.append(&mut parsed.issues);
        }
    }

    let mut checked = BTreeSet::new();
    let mut missing = BTreeSet::new();
    for target in &required_targets {
        let identity = target.identity();
        let mut had_slot = false;
        let all_slots_checked = expected_slots
            .iter()
            .filter(|(_, candidate)| candidate.identity() == identity)
            .all(|(inv_id, _)| {
                had_slot = true;
                checked_slots.contains(&(inv_id.clone(), identity.clone()))
            });
        if had_slot && all_slots_checked {
            checked.insert(target.clone());
        } else {
            missing.insert(target.clone());
        }
    }
    result.coverage = TargetCoverage {
        required: required_targets,
        checked,
        missing: missing.clone(),
    };

    if !missing.is_empty() {
        let names: Vec<&str> = missing.iter().map(|target| target.name.as_str()).collect();
        let (single_inv, single_target) = if missing.len() == 1 {
            let target = missing.iter().next().cloned();
            let inv = target
                .as_ref()
                .and_then(|t| target_invocation.get(&t.identity()).cloned());
            (inv, target)
        } else {
            let invs: BTreeSet<&str> = missing
                .iter()
                .filter_map(|t| target_invocation.get(&t.identity()).map(String::as_str))
                .collect();
            let inv = if invs.len() == 1 {
                invs.into_iter().next().map(str::to_owned)
            } else {
                None
            };
            (inv, None)
        };
        result.issues.push(
            ToolIssue::new(
                CheckErrorKind::ToolCoverage,
                "clippy",
                PathBuf::from("."),
                format!(
                    "required Cargo target(s) were not covered by Clippy: {}",
                    names.join(", ")
                ),
            )
            .with_opt_invocation(single_inv)
            .with_opt_target(single_target),
        );
        any_incomplete = true;
    }

    if verify_required_rules(
        rules,
        &expected_slots,
        &observed_by_slot,
        &warning_observations,
        &mut result.issues,
    ) {
        any_incomplete = true;
    }

    result.diagnostics.sort();

    let has_blocking_violation = result
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.level == DiagnosticLevel::Error);

    result.status = if any_incomplete {
        ToolStatus::Incomplete
    } else if has_blocking_violation {
        ToolStatus::Violation
    } else {
        ToolStatus::Passed
    };
    result
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CliLintLevel {
    Allow,
    Warn,
    Deny,
    Forbid,
}

fn verify_required_rules(
    rules: &RuleSelection,
    expected_slots: &[(String, CargoTarget)],
    observed_by_slot: &SlotLevels,
    warning_observations: &WarningObservations,
    issues: &mut Vec<ToolIssue>,
) -> bool {
    let mut incomplete = false;
    let cap_lints = parse_cap_lints(&rules.extra_args);
    let default_inv = if expected_slots.len() == 1 {
        Some(expected_slots[0].0.clone())
    } else {
        None
    };

    for required in &rules.required_rules {
        let canonical_id = normalize_lint_name(&required.id);
        let configured = rules.active_rules.get(&required.id).copied().or_else(|| {
            rules
                .active_rules
                .iter()
                .find(|(key, _)| normalize_lint_name(key) == canonical_id)
                .map(|(_, &level)| level)
        });
        let state = resolve_effective_rule_state(&canonical_id, configured, &rules.extra_args);
        let warning_obs = warning_observations.get(&canonical_id);

        match required.level {
            RuleLevel::Deny => {
                let unverified_slot = expected_slots.iter().find(|(inv_id, target)| {
                    !observed_by_slot
                        .get(&(inv_id.clone(), target.identity()))
                        .and_then(|by_rule| by_rule.get(&canonical_id))
                        .is_some_and(|levels| levels.contains(&DiagnosticLevel::Error))
                });
                let all_slots_observed_error =
                    !expected_slots.is_empty() && unverified_slot.is_none();

                if matches!(cap_lints, Some(CliLintLevel::Allow | CliLintLevel::Warn)) {
                    issues.push(
                        ToolIssue::new(
                            CheckErrorKind::ToolCoverage,
                            required.id.clone(),
                            PathBuf::from("."),
                            format!(
                                "required blocking rule `{}` was capped below deny by `--cap-lints`",
                                required.id
                            ),
                        )
                        .with_opt_invocation(default_inv.clone()),
                    );
                    incomplete = true;
                } else if let Some((inv_id, target)) = warning_obs {
                    issues.push(
                        ToolIssue::new(
                            CheckErrorKind::ToolCoverage,
                            required.id.clone(),
                            PathBuf::from("."),
                            format!(
                                "required blocking rule `{}` was observed as a warning instead of deny",
                                required.id
                            ),
                        )
                        .with_invocation(inv_id.clone())
                        .with_opt_target(target.clone()),
                    );
                    incomplete = true;
                } else if all_slots_observed_error {
                    // Every expected target emitted this rule at `Error` level without warnings.
                } else {
                    match state {
                        EffectiveRuleState::Known {
                            level: CliLintLevel::Deny | CliLintLevel::Forbid,
                            ..
                        } => {}
                        EffectiveRuleState::Known {
                            level: CliLintLevel::Allow | CliLintLevel::Warn,
                            weakened_by_cli: true,
                        }
                        | EffectiveRuleState::AmbiguousWeakened => {
                            issues.push(
                                ToolIssue::new(
                                    CheckErrorKind::ToolCoverage,
                                    required.id.clone(),
                                    PathBuf::from("."),
                                    format!(
                                        "required blocking rule `{}` was neutralized or weakened by CLI arguments",
                                        required.id
                                    ),
                                )
                                .with_opt_invocation(default_inv.clone()),
                            );
                            incomplete = true;
                        }
                        EffectiveRuleState::Known {
                            level: CliLintLevel::Allow | CliLintLevel::Warn,
                            weakened_by_cli: false,
                        } => {
                            issues.push(
                                ToolIssue::new(
                                    CheckErrorKind::ToolCoverage,
                                    required.id.clone(),
                                    PathBuf::from("."),
                                    format!(
                                        "required blocking rule `{}` is configured below deny",
                                        required.id
                                    ),
                                )
                                .with_opt_invocation(default_inv.clone()),
                            );
                            incomplete = true;
                        }
                        EffectiveRuleState::Unset => {
                            let (inv, tgt) = match unverified_slot {
                                Some((inv_id, target)) => {
                                    (Some(inv_id.clone()), Some(target.clone()))
                                }
                                None => (default_inv.clone(), None),
                            };
                            issues.push(
                                ToolIssue::new(
                                    CheckErrorKind::ToolCoverage,
                                    required.id.clone(),
                                    PathBuf::from("."),
                                    format!(
                                        "required blocking rule `{}` was not verified as enabled at deny level",
                                        required.id
                                    ),
                                )
                                .with_opt_invocation(inv)
                                .with_opt_target(tgt),
                            );
                            incomplete = true;
                        }
                    }
                }
            }
            RuleLevel::Warn => {
                let unverified_slot = expected_slots.iter().find(|(inv_id, target)| {
                    !observed_by_slot
                        .get(&(inv_id.clone(), target.identity()))
                        .and_then(|by_rule| by_rule.get(&canonical_id))
                        .is_some_and(|levels| !levels.is_empty())
                });
                let all_slots_observed = !expected_slots.is_empty() && unverified_slot.is_none();

                if matches!(cap_lints, Some(CliLintLevel::Allow)) {
                    issues.push(
                        ToolIssue::new(
                            CheckErrorKind::ToolCoverage,
                            required.id.clone(),
                            PathBuf::from("."),
                            format!(
                                "required rule `{}` was neutralized by CLI arguments",
                                required.id
                            ),
                        )
                        .with_opt_invocation(default_inv.clone()),
                    );
                    incomplete = true;
                } else if all_slots_observed {
                    // Every expected target emitted this rule.
                } else {
                    match state {
                        EffectiveRuleState::Known {
                            level: CliLintLevel::Warn | CliLintLevel::Deny | CliLintLevel::Forbid,
                            ..
                        } => {}
                        EffectiveRuleState::Known {
                            level: CliLintLevel::Allow,
                            ..
                        }
                        | EffectiveRuleState::AmbiguousWeakened => {
                            issues.push(
                                ToolIssue::new(
                                    CheckErrorKind::ToolCoverage,
                                    required.id.clone(),
                                    PathBuf::from("."),
                                    format!(
                                        "required rule `{}` was neutralized by CLI arguments",
                                        required.id
                                    ),
                                )
                                .with_opt_invocation(default_inv.clone()),
                            );
                            incomplete = true;
                        }
                        EffectiveRuleState::Unset => {
                            let (inv, tgt) = match unverified_slot {
                                Some((inv_id, target)) => {
                                    (Some(inv_id.clone()), Some(target.clone()))
                                }
                                None => (default_inv.clone(), None),
                            };
                            issues.push(
                                ToolIssue::new(
                                    CheckErrorKind::ToolCoverage,
                                    required.id.clone(),
                                    PathBuf::from("."),
                                    format!(
                                        "required rule `{}` was not verified as enabled",
                                        required.id
                                    ),
                                )
                                .with_opt_invocation(inv)
                                .with_opt_target(tgt),
                            );
                            incomplete = true;
                        }
                    }
                }
            }
        }
    }
    incomplete
}

fn parse_cap_lints(extra_args: &[String]) -> Option<CliLintLevel> {
    let mut cap = None;
    let mut index = 0;
    while index < extra_args.len() {
        let arg = extra_args[index].as_str();
        let value = if arg == "--cap-lints" {
            index += 1;
            extra_args.get(index).map(String::as_str)
        } else {
            arg.strip_prefix("--cap-lints=")
        };
        if let Some(level) = value.and_then(parse_lint_level_name) {
            cap = Some(level);
        }
        index += 1;
    }
    cap
}

fn parse_lint_level_name(name: &str) -> Option<CliLintLevel> {
    match name {
        "allow" => Some(CliLintLevel::Allow),
        "warn" => Some(CliLintLevel::Warn),
        "deny" => Some(CliLintLevel::Deny),
        "forbid" => Some(CliLintLevel::Forbid),
        _ => None,
    }
}
