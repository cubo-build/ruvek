// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Stable `cargo clippy --message-format=json` ingestion, target coverage reconciliation,
//! and rule-level verification.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

use super::json::{Json, json_lines};
use super::runner::{CommandRunner, ToolOutput, cargo_subcommand_missing};
use super::workspace::{CargoTarget, TargetIdentity, TargetRequest, WorkspaceMetadata};
use super::{
    DiagnosticLevel, NormalizedDiagnostic, TargetCoverage, ToolId, ToolIssue, ToolRunResult,
    ToolStatus, normalize_path,
};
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

#[derive(Debug)]
struct ClippyInvocation {
    id: String,
    args: Vec<String>,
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

    // Reconcile required targets against observed target identities.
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

    // Verify required blocking rules were enabled at the intended level.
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
                    result.issues.push(ToolIssue {
                        error_kind: CheckErrorKind::ToolCoverage,
                        rule: required.id.clone(),
                        path: PathBuf::from("."),
                        message: format!(
                            "required blocking rule `{}` was observed as a warning instead of deny",
                            required.id
                        ),
                    });
                    any_incomplete = true;
                } else if let Some(actual) = configured {
                    if actual < RuleLevel::Deny {
                        result.issues.push(ToolIssue {
                            error_kind: CheckErrorKind::ToolCoverage,
                            rule: required.id.clone(),
                            path: PathBuf::from("."),
                            message: format!(
                                "required blocking rule `{}` is configured below deny",
                                required.id
                            ),
                        });
                        any_incomplete = true;
                    }
                } else if !saw_error {
                    result.issues.push(ToolIssue {
                        error_kind: CheckErrorKind::ToolCoverage,
                        rule: required.id.clone(),
                        path: PathBuf::from("."),
                        message: format!(
                            "required blocking rule `{}` was not verified as enabled at deny level",
                            required.id
                        ),
                    });
                    any_incomplete = true;
                }
            }
            RuleLevel::Warn => {
                let saw_any = observed.is_some_and(|levels| !levels.is_empty());
                if configured.is_none() && !saw_any {
                    result.issues.push(ToolIssue {
                        error_kind: CheckErrorKind::ToolCoverage,
                        rule: required.id.clone(),
                        path: PathBuf::from("."),
                        message: format!(
                            "required rule `{}` was not verified as enabled",
                            required.id
                        ),
                    });
                    any_incomplete = true;
                }
            }
        }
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

pub(crate) fn probe_clippy(root: &Path, runner: &dyn CommandRunner) -> Result<bool, String> {
    match runner.run(root, "cargo", &["clippy", "--version"]) {
        Ok(output) if output.succeeded() => Ok(true),
        Ok(output) if cargo_subcommand_missing(&output, "clippy") => Ok(false),
        Ok(output) => {
            let detail = output
                .stderr
                .lines()
                .map(str::trim)
                .find(|line| !line.is_empty())
                .unwrap_or("unknown probe error");
            Err(format!("`cargo clippy --version` failed: {detail}"))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("`cargo clippy --version` could not run: {error}")),
    }
}

fn build_invocations(
    root: &Path,
    required_targets: &BTreeSet<CargoTarget>,
    request: &TargetRequest,
    rules: &RuleSelection,
) -> Vec<ClippyInvocation> {
    let locked = request.use_locked(root);
    let has_feature_gated = required_targets
        .iter()
        .any(|target| !target.required_features.is_empty());
    let needs_explicit_targets = has_feature_gated
        || !request.packages.is_empty()
        || !request.target_names.is_empty()
        || !request.features.is_empty();

    if !needs_explicit_targets {
        return vec![ClippyInvocation {
            id: "clippy:0".to_owned(),
            args: base_clippy_args(locked, &request.features, &rules.extra_args, true),
        }];
    }

    let mut invocations = Vec::new();
    for (index, target) in required_targets.iter().enumerate() {
        let Some(selector) = target.selector_args() else {
            continue;
        };
        let mut args = vec![
            "clippy".to_owned(),
            "--message-format=json".to_owned(),
            "--package".to_owned(),
            target.package_name.clone(),
        ];
        args.extend(selector);
        let mut combined_features = request.features.clone();
        combined_features.extend(target.required_features.iter().cloned());
        if !combined_features.is_empty() {
            let csv = combined_features.into_iter().collect::<Vec<_>>().join(",");
            args.push("--features".to_owned());
            args.push(csv);
        }
        args.push("--keep-going".to_owned());
        if locked {
            args.push("--locked".to_owned());
        }
        args.extend([
            "--quiet".to_owned(),
            "--color=never".to_owned(),
            "--manifest-path".to_owned(),
            "Cargo.toml".to_owned(),
        ]);
        if !rules.extra_args.is_empty() {
            args.push("--".to_owned());
            args.extend(rules.extra_args.iter().cloned());
        }
        invocations.push(ClippyInvocation {
            id: format!("clippy:{index}:{}", target.name),
            args,
        });
    }

    if invocations.is_empty() {
        invocations.push(ClippyInvocation {
            id: "clippy:0".to_owned(),
            args: base_clippy_args(locked, &request.features, &rules.extra_args, true),
        });
    }
    invocations
}

fn base_clippy_args(
    locked: bool,
    features: &BTreeSet<String>,
    extra_args: &[String],
    workspace_all_targets: bool,
) -> Vec<String> {
    let mut args = vec!["clippy".to_owned(), "--message-format=json".to_owned()];
    if workspace_all_targets {
        args.push("--workspace".to_owned());
        args.push("--all-targets".to_owned());
    }
    if !features.is_empty() {
        let csv = features.iter().cloned().collect::<Vec<_>>().join(",");
        args.push("--features".to_owned());
        args.push(csv);
    }
    args.push("--keep-going".to_owned());
    if locked {
        args.push("--locked".to_owned());
    }
    args.extend([
        "--quiet".to_owned(),
        "--color=never".to_owned(),
        "--manifest-path".to_owned(),
        "Cargo.toml".to_owned(),
    ]);
    if !extra_args.is_empty() {
        args.push("--".to_owned());
        args.extend(extra_args.iter().cloned());
    }
    args
}

#[derive(Debug, Default)]
struct ParsedInvocation {
    diagnostics: Vec<NormalizedDiagnostic>,
    checked: BTreeSet<TargetIdentity>,
    finished: Option<bool>,
    issues: Vec<ToolIssue>,
}

fn parse_invocation(
    output: &ToolOutput,
    invocation_id: &str,
    workspace_root: &Path,
    root: &Path,
    required_targets: &BTreeSet<CargoTarget>,
) -> ParsedInvocation {
    let mut parsed = ParsedInvocation::default();

    if output.status.is_none() {
        parsed.issues.push(ToolIssue {
            error_kind: CheckErrorKind::ToolExecution,
            rule: "clippy".to_owned(),
            path: PathBuf::from("."),
            message: "`cargo clippy` was terminated by a signal".to_owned(),
        });
    }

    for record_result in json_lines(output.stdout.lines()) {
        let record = match record_result {
            Ok(record) => record,
            Err(reason) => {
                parsed.issues.push(ToolIssue {
                    error_kind: CheckErrorKind::ToolMalformed,
                    rule: "clippy".to_owned(),
                    path: PathBuf::from("."),
                    message: format!("malformed Clippy JSON stream: {reason}"),
                });
                return parsed;
            }
        };

        if parsed.finished.is_some() {
            parsed.issues.push(ToolIssue {
                error_kind: CheckErrorKind::ToolMalformed,
                rule: "clippy".to_owned(),
                path: PathBuf::from("."),
                message: "unexpected record after Cargo `build-finished` message".to_owned(),
            });
            return parsed;
        }

        match record.get("reason").and_then(Json::text) {
            Some("compiler-message") => {
                parse_compiler_message(
                    &record,
                    invocation_id,
                    workspace_root,
                    root,
                    required_targets,
                    &mut parsed,
                );
            }
            Some("compiler-artifact") => match TargetIdentity::from_record(&record) {
                Ok(identity) => {
                    parsed.checked.insert(identity);
                }
                Err(reason) => {
                    parsed.issues.push(ToolIssue {
                        error_kind: CheckErrorKind::ToolMalformed,
                        rule: "clippy".to_owned(),
                        path: PathBuf::from("."),
                        message: reason,
                    });
                    return parsed;
                }
            },
            Some("build-finished") => match record.get("success") {
                Some(Json::Bool(success)) => parsed.finished = Some(*success),
                _ => {
                    parsed.issues.push(ToolIssue {
                        error_kind: CheckErrorKind::ToolMalformed,
                        rule: "clippy".to_owned(),
                        path: PathBuf::from("."),
                        message: "Cargo `build-finished` message has no boolean `success`"
                            .to_owned(),
                    });
                    return parsed;
                }
            },
            Some(_) => {}
            None => {
                parsed.issues.push(ToolIssue {
                    error_kind: CheckErrorKind::ToolMalformed,
                    rule: "clippy".to_owned(),
                    path: PathBuf::from("."),
                    message: "Cargo JSON record has no `reason`".to_owned(),
                });
                return parsed;
            }
        }
    }

    classify_completion(output, &mut parsed);
    parsed
}

fn parse_compiler_message(
    record: &Json,
    invocation_id: &str,
    workspace_root: &Path,
    root: &Path,
    required_targets: &BTreeSet<CargoTarget>,
    parsed: &mut ParsedInvocation,
) {
    let Some(message) = record.get("message") else {
        parsed.issues.push(ToolIssue {
            error_kind: CheckErrorKind::ToolMalformed,
            rule: "clippy".to_owned(),
            path: PathBuf::from("."),
            message: "Cargo diagnostic has no `message`".to_owned(),
        });
        return;
    };
    let Some(level) = message.get("level").and_then(Json::text) else {
        parsed.issues.push(ToolIssue {
            error_kind: CheckErrorKind::ToolMalformed,
            rule: "clippy".to_owned(),
            path: PathBuf::from("."),
            message: "Cargo diagnostic has no `level`".to_owned(),
        });
        return;
    };

    let text = match message.get("message").and_then(Json::text) {
        Some(text) => text,
        None => {
            parsed.issues.push(ToolIssue {
                error_kind: CheckErrorKind::ToolMalformed,
                rule: "clippy".to_owned(),
                path: PathBuf::from("."),
                message: "Clippy diagnostic has no message text".to_owned(),
            });
            return;
        }
    };

    if matches!(level, "error: internal compiler error" | "fatal") {
        parsed.issues.push(ToolIssue {
            error_kind: CheckErrorKind::ToolExecution,
            rule: "clippy".to_owned(),
            path: PathBuf::from("."),
            message: text.to_owned(),
        });
        return;
    }

    let diagnostic_level = match level {
        "warning" => DiagnosticLevel::Warning,
        "error" => DiagnosticLevel::Error,
        _ => return,
    };

    let code = message.at(&["code", "code"]).and_then(Json::text);
    let Some(rule) = code.filter(|code| is_clippy_rule(code)) else {
        if diagnostic_level == DiagnosticLevel::Error {
            // Non-Clippy compiler error (e.g. E0425) cannot be treated as a clean lint run.
            parsed.issues.push(ToolIssue {
                error_kind: CheckErrorKind::ToolExecution,
                rule: code
                    .map(|code| format!("rustc::{code}"))
                    .unwrap_or_else(|| "rustc::error".to_owned()),
                path: PathBuf::from("."),
                message: text.to_owned(),
            });
        }
        // Unrelated non-blocking warnings (e.g. rustc warnings or summary lines) are ignored
        // without altering confirmed lint identities.
        return;
    };

    let target = match TargetIdentity::from_record(record) {
        Ok(identity) => {
            if diagnostic_level == DiagnosticLevel::Error {
                parsed.checked.insert(identity.clone());
            }
            required_targets
                .iter()
                .find(|candidate| candidate.identity() == identity)
                .cloned()
                .or_else(|| {
                    Some(CargoTarget {
                        package_id: identity.package_id,
                        package_name: String::new(),
                        name: identity.name,
                        kinds: identity.kinds,
                        required_features: Vec::new(),
                    })
                })
        }
        Err(_) => None,
    };

    let (path, line, column, byte_range) =
        match extract_location(record, message, rule, workspace_root, root) {
            Ok(location) => location,
            Err(reason) => {
                parsed.issues.push(ToolIssue {
                    error_kind: CheckErrorKind::ToolMalformed,
                    rule: rule.to_owned(),
                    path: PathBuf::from("."),
                    message: reason,
                });
                return;
            }
        };

    parsed.diagnostics.push(NormalizedDiagnostic {
        tool: ToolId::Clippy,
        invocation_id: invocation_id.to_owned(),
        target,
        rule: rule.to_owned(),
        level: diagnostic_level,
        path,
        line,
        column,
        byte_range,
        message: text.to_owned(),
    });
}

fn classify_completion(output: &ToolOutput, parsed: &mut ParsedInvocation) {
    if !parsed.issues.is_empty() {
        return;
    }

    let has_denied_lint = parsed
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.level == DiagnosticLevel::Error);

    if output.succeeded() && parsed.finished == Some(true) && !has_denied_lint {
        return;
    }

    if parsed.finished == Some(false) && stopped_by_denied_lints(output, &parsed.diagnostics) {
        return;
    }

    if parsed.finished.is_none() {
        parsed.issues.push(ToolIssue {
            error_kind: CheckErrorKind::ToolMalformed,
            rule: "clippy".to_owned(),
            path: PathBuf::from("."),
            message: "Clippy report ended before Cargo emitted `build-finished`".to_owned(),
        });
        return;
    }

    let stderr = output.stderr.trim();
    let detail = if stderr.is_empty() {
        "Cargo did not report a successful build or a build stopped solely by denied Clippy lints"
            .to_owned()
    } else {
        stderr.to_owned()
    };
    parsed.issues.push(ToolIssue {
        error_kind: CheckErrorKind::ToolExecution,
        rule: "clippy".to_owned(),
        path: PathBuf::from("."),
        message: detail,
    });
}

/// Accept exit 101 (Cargo) or exit 1 (Clippy driver) only when denied Clippy lints
/// were observed and stderr contains no unexpected fatal/crash error.
fn stopped_by_denied_lints(output: &ToolOutput, diagnostics: &[NormalizedDiagnostic]) -> bool {
    let has_denied = diagnostics
        .iter()
        .any(|item| item.level == DiagnosticLevel::Error && is_clippy_rule(&item.rule));
    if !has_denied {
        return false;
    }
    match output.status {
        Some(101) => denied_lint_summaries(&output.stderr),
        Some(1) => !has_unexpected_stderr_error(&output.stderr),
        _ => false,
    }
}

fn denied_lint_summaries(stderr: &str) -> bool {
    let mut errors = stderr.lines().filter(|line| line.starts_with("error:"));
    errors.next().is_some_and(compile_summary) && errors.all(compile_summary)
}

fn has_unexpected_stderr_error(stderr: &str) -> bool {
    stderr
        .lines()
        .filter(|line| line.starts_with("error:"))
        .any(|line| !compile_summary(line))
}

fn compile_summary(line: &str) -> bool {
    line.starts_with("error: could not compile `")
        && line.rsplit_once(" due to ").is_some_and(|(_, reason)| {
            let errors = reason.split_once("; ").map_or(reason, |(errors, _)| errors);
            errors
                .split_once(" previous ")
                .is_some_and(|(count, kind)| {
                    count.parse::<u32>().is_ok() && matches!(kind, "error" | "errors")
                })
        })
}

fn is_clippy_rule(id: &str) -> bool {
    id.strip_prefix("clippy::").is_some_and(|lint| {
        !lint.is_empty()
            && lint
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    })
}

type ExtractedLocation = (
    PathBuf,
    Option<usize>,
    Option<usize>,
    Option<(usize, usize)>,
);

fn extract_location(
    record: &Json,
    message: &Json,
    rule: &str,
    workspace_root: &Path,
    root: &Path,
) -> Result<ExtractedLocation, String> {
    let spans = message.get("spans");
    if let Some(mut span) = primary_span(message) {
        if rule == "clippy::disallowed_methods" {
            while let Some(caller) = span.at(&["expansion", "span"]) {
                span = caller;
            }
        }
        let raw_path = span
            .get("file_name")
            .and_then(Json::text)
            .filter(|path| !path.is_empty());
        let line = span
            .get("line_start")
            .and_then(Json::usize_number)
            .filter(|n| *n > 0);
        let column = span
            .get("column_start")
            .and_then(Json::usize_number)
            .filter(|n| *n > 0);
        let byte_range = match (
            span.get("byte_start").and_then(Json::usize_number),
            span.get("byte_end").and_then(Json::usize_number),
        ) {
            (Some(start), Some(end)) if start <= end => Some((start, end)),
            _ => None,
        };
        match (raw_path, line, column) {
            (Some(raw_path), Some(line), Some(column)) => Ok((
                normalize_path(raw_path, workspace_root, root),
                Some(line),
                Some(column),
                byte_range,
            )),
            _ => Err("Clippy diagnostic has an invalid source position".to_owned()),
        }
    } else if matches!(spans, Some(Json::Array(_))) {
        let manifest = record
            .get("manifest_path")
            .and_then(Json::text)
            .filter(|path| !path.is_empty())
            .ok_or_else(|| {
                "Clippy diagnostic without spans has no Cargo manifest path".to_owned()
            })?;
        Ok((
            normalize_path(manifest, workspace_root, root),
            Some(1),
            Some(1),
            None,
        ))
    } else {
        Err("Clippy diagnostic has no `spans` array".to_owned())
    }
}

fn primary_span(message: &Json) -> Option<&Json> {
    let spans = message.get("spans")?.items();
    spans
        .iter()
        .find(|span| span.get("is_primary") == Some(&Json::Bool(true)))
        .or_else(|| spans.first())
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct DedupKey {
    target: Option<TargetIdentity>,
    rule: String,
    level: DiagnosticLevel,
    path: PathBuf,
    line: Option<usize>,
    column: Option<usize>,
    message: String,
}

impl DedupKey {
    fn from_diagnostic(diagnostic: &NormalizedDiagnostic) -> Self {
        Self {
            target: diagnostic.target.as_ref().map(CargoTarget::identity),
            rule: diagnostic.rule.clone(),
            level: diagnostic.level,
            path: diagnostic.path.clone(),
            line: diagnostic.line,
            column: diagnostic.column,
            message: diagnostic.message.clone(),
        }
    }
}
