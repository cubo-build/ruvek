// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Stable `cargo clippy --message-format=json` orchestration, target coverage reconciliation,
//! and required blocking rule verification.

mod invocations;
mod parse;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

use invocations::build_invocations;
use parse::{DedupKey, parse_invocation};

use super::runner::{CommandRunner, probe_cargo_subcommand};
use super::workspace::{TargetIdentity, TargetRequest, WorkspaceMetadata};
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
            result.issues.push(ToolIssue {
                error_kind: CheckErrorKind::ToolMissing,
                rule: "clippy".to_owned(),
                path: PathBuf::from("."),
                message: "`cargo clippy` is not installed for the active toolchain".to_owned(),
            });
        }
        Err(message) => {
            result.issues.push(ToolIssue {
                error_kind: CheckErrorKind::ToolExecution,
                rule: "clippy".to_owned(),
                path: PathBuf::from("."),
                message,
            });
        }
        Ok(true) => {}
    }
    result.status = ToolStatus::Incomplete;
    result
}

pub(crate) fn run_clippy_probed(
    root: &Path,
    request: &TargetRequest,
    rules: &RuleSelection,
    workspace: &WorkspaceMetadata,
    runner: &dyn CommandRunner,
) -> ToolRunResult {
    let required_targets = workspace.required_targets(request);
    let mut result = ToolRunResult::new(ToolId::Clippy, required_targets.clone());

    if required_targets.is_empty() {
        result.issues.push(ToolIssue {
            error_kind: CheckErrorKind::ToolCoverage,
            rule: "clippy".to_owned(),
            path: PathBuf::from("."),
            message: "no eligible Cargo targets matched the requested scope".to_owned(),
        });
        result.status = ToolStatus::Incomplete;
        return result;
    }

    let invocations = build_invocations(root, &required_targets, request, rules);
    let mut checked_identities: BTreeSet<TargetIdentity> = BTreeSet::new();
    let mut seen_per_target: BTreeSet<DedupKey> = BTreeSet::new();
    let mut observed_levels: BTreeMap<String, BTreeSet<DiagnosticLevel>> = BTreeMap::new();
    let mut any_incomplete = false;

    for invocation in invocations {
        result.invocations.push(invocation.id.clone());
        let arg_refs: Vec<&str> = invocation.args.iter().map(String::as_str).collect();
        let output = match runner.run(root, "cargo", &arg_refs) {
            Ok(output) => output,
            Err(error) => {
                let error_kind = if error.kind() == io::ErrorKind::NotFound {
                    CheckErrorKind::ToolMissing
                } else {
                    CheckErrorKind::ToolExecution
                };
                result.issues.push(ToolIssue {
                    error_kind,
                    rule: "clippy".to_owned(),
                    path: PathBuf::from("."),
                    message: format!("`cargo clippy` could not run: {error}"),
                });
                any_incomplete = true;
                continue;
            }
        };

        let mut parsed = parse_invocation(
            &output,
            &invocation.id,
            &workspace.root,
            root,
            &required_targets,
        );

        checked_identities.extend(parsed.checked);
        for diagnostic in parsed.diagnostics {
            observed_levels
                .entry(diagnostic.rule.clone())
                .or_default()
                .insert(diagnostic.level);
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
        if checked_identities.contains(&target.identity()) {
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
        result.issues.push(ToolIssue {
            error_kind: CheckErrorKind::ToolCoverage,
            rule: "clippy".to_owned(),
            path: PathBuf::from("."),
            message: format!(
                "required Cargo target(s) were not covered by Clippy: {}",
                names.join(", ")
            ),
        });
        any_incomplete = true;
    }

    if verify_required_rules(rules, &observed_levels, &mut result.issues) {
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

fn verify_required_rules(
    rules: &RuleSelection,
    observed_levels: &BTreeMap<String, BTreeSet<DiagnosticLevel>>,
    issues: &mut Vec<ToolIssue>,
) -> bool {
    let mut incomplete = false;
    for required in &rules.required_rules {
        let observed = observed_levels.get(&required.id);
        let configured = rules.active_rules.get(&required.id).copied();

        match required.level {
            RuleLevel::Deny => {
                let saw_warning =
                    observed.is_some_and(|levels| levels.contains(&DiagnosticLevel::Warning));
                let saw_error =
                    observed.is_some_and(|levels| levels.contains(&DiagnosticLevel::Error));

                if saw_warning {
                    issues.push(ToolIssue {
                        error_kind: CheckErrorKind::ToolCoverage,
                        rule: required.id.clone(),
                        path: PathBuf::from("."),
                        message: format!(
                            "required blocking rule `{}` was observed as a warning instead of deny",
                            required.id
                        ),
                    });
                    incomplete = true;
                } else if let Some(actual) = configured {
                    if actual < RuleLevel::Deny {
                        issues.push(ToolIssue {
                            error_kind: CheckErrorKind::ToolCoverage,
                            rule: required.id.clone(),
                            path: PathBuf::from("."),
                            message: format!(
                                "required blocking rule `{}` is configured below deny",
                                required.id
                            ),
                        });
                        incomplete = true;
                    }
                } else if !saw_error {
                    issues.push(ToolIssue {
                        error_kind: CheckErrorKind::ToolCoverage,
                        rule: required.id.clone(),
                        path: PathBuf::from("."),
                        message: format!(
                            "required blocking rule `{}` was not verified as enabled at deny level",
                            required.id
                        ),
                    });
                    incomplete = true;
                }
            }
            RuleLevel::Warn => {
                let saw_any = observed.is_some_and(|levels| !levels.is_empty());
                if configured.is_none() && !saw_any {
                    issues.push(ToolIssue {
                        error_kind: CheckErrorKind::ToolCoverage,
                        rule: required.id.clone(),
                        path: PathBuf::from("."),
                        message: format!(
                            "required rule `{}` was not verified as enabled",
                            required.id
                        ),
                    });
                    incomplete = true;
                }
            }
        }
    }
    incomplete
}
