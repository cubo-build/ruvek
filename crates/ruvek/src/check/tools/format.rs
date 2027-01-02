// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Stable `cargo fmt` check-mode execution and normalization.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};

use super::runner::{CommandRunner, ToolOutput, first_non_empty_line, probe_cargo_subcommand};
use super::workspace::{TargetRequest, WorkspaceMetadata};
use super::{
    DiagnosticLevel, NormalizedDiagnostic, TargetCoverage, ToolId, ToolIssue, ToolRunResult,
    ToolStatus, normalize_path_with_roots,
};
use crate::check::CheckErrorKind;

/// Configuration for stable Rust formatting checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormatConfig {
    /// Whether `cargo fmt --check` should run. Disabled tools never start.
    pub enabled: bool,
}

impl Default for FormatConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

pub(crate) fn probe_rustfmt(root: &Path, runner: &dyn CommandRunner) -> Result<bool, String> {
    probe_cargo_subcommand(root, "fmt", runner)
}

pub(crate) fn probe_failure(probe: Result<bool, String>) -> ToolRunResult {
    let mut result = ToolRunResult::new(ToolId::Rustfmt, BTreeSet::new());
    match probe {
        Ok(false) => {
            result.issues.push(ToolIssue::new(
                CheckErrorKind::ToolMissing,
                "rustfmt",
                PathBuf::from("."),
                "`cargo fmt` is not installed for the active toolchain",
            ));
        }
        Err(message) => {
            result.issues.push(ToolIssue::new(
                CheckErrorKind::ToolExecution,
                "rustfmt",
                PathBuf::from("."),
                message,
            ));
        }
        Ok(true) => {}
    }
    result.status = ToolStatus::Incomplete;
    result
}

pub(crate) fn run_format_probed(
    root: &Path,
    request: &TargetRequest,
    workspace: &WorkspaceMetadata,
    runner: &dyn CommandRunner,
) -> ToolRunResult {
    let (required_targets, request_errors) = workspace.resolve_targets(request);
    let mut result = ToolRunResult::new(ToolId::Rustfmt, required_targets.clone());

    let mut request_invalid = false;
    for error in request_errors {
        result.issues.push(ToolIssue::new(
            CheckErrorKind::ToolCoverage,
            "rustfmt",
            PathBuf::from("."),
            error,
        ));
        request_invalid = true;
    }

    if required_targets.is_empty() {
        if !request_invalid {
            result.issues.push(ToolIssue::new(
                CheckErrorKind::ToolCoverage,
                "rustfmt",
                PathBuf::from("."),
                "no eligible Cargo targets matched the requested scope",
            ));
        }
        result.status = ToolStatus::Incomplete;
        return result;
    }

    let valid_packages: BTreeSet<&str> = required_targets
        .iter()
        .map(|target| target.package_name.as_str())
        .collect();

    let invocation_id = if request.packages.is_empty() {
        "rustfmt:0:all".to_owned()
    } else {
        let pkgs = valid_packages.iter().copied().collect::<Vec<_>>().join(",");
        format!("rustfmt:0:packages={pkgs}")
    };

    let mut args: Vec<String> = vec!["fmt".to_owned()];
    if request.packages.is_empty() {
        args.push("--all".to_owned());
    } else {
        for package in &valid_packages {
            args.push("--package".to_owned());
            args.push((*package).to_owned());
        }
    }
    args.extend(["--".to_owned(), "--check".to_owned()]);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    result.invocations.push(invocation_id.clone());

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
                    "rustfmt",
                    PathBuf::from("."),
                    format!("`cargo fmt` could not run: {error}"),
                )
                .with_invocation(invocation_id),
            );
            result.status = ToolStatus::Incomplete;
            return result;
        }
    };

    if output.status.is_none() {
        result.issues.push(
            ToolIssue::new(
                CheckErrorKind::ToolExecution,
                "rustfmt",
                PathBuf::from("."),
                "`cargo fmt` was terminated by a signal before completing",
            )
            .with_invocation(invocation_id),
        );
        result.status = ToolStatus::Incomplete;
        return result;
    }

    let stderr_has_error = has_stderr_error(&output.stderr);

    if output.succeeded() && !stderr_has_error {
        if request_invalid {
            result.status = ToolStatus::Incomplete;
        } else {
            result.coverage = TargetCoverage::all_checked(result.coverage.required);
            result.status = ToolStatus::Passed;
        }
        return result;
    }

    let roots = [workspace.root.as_path(), workspace.raw_root.as_path()];
    let diagnostics = parse_diff_diagnostics(&output, &roots, root, &invocation_id);
    if output.status == Some(1) && !diagnostics.is_empty() && !stderr_has_error {
        result.diagnostics = diagnostics;
        if request_invalid {
            result.status = ToolStatus::Incomplete;
        } else {
            result.coverage = TargetCoverage::all_checked(result.coverage.required);
            result.status = ToolStatus::Violation;
        }
        return result;
    }

    // Preserve any confirmed formatting diagnostics, do not presume coverage, and fail closed.
    result.diagnostics = diagnostics;
    let detail = first_error_line(&output.stderr)
        .or_else(|| first_non_empty_line(&output.stderr))
        .or_else(|| first_non_empty_line(&output.stdout))
        .unwrap_or("formatting check exited without a complete diff report");
    result.issues.push(
        ToolIssue::new(
            CheckErrorKind::ToolExecution,
            "rustfmt",
            PathBuf::from("."),
            format!(
                "`cargo fmt --check` failed with status {}: {detail}",
                output.status.unwrap_or(-1)
            ),
        )
        .with_invocation(invocation_id),
    );
    result.status = ToolStatus::Incomplete;
    result
}

fn has_stderr_error(stderr: &str) -> bool {
    first_error_line(stderr).is_some()
}

fn first_error_line(stderr: &str) -> Option<&str> {
    let mut in_warning_block = false;
    for raw_line in stderr.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            in_warning_block = false;
            continue;
        }
        if is_warning_header(trimmed) {
            in_warning_block = true;
            continue;
        }
        if in_warning_block && is_diagnostic_continuation(raw_line, trimmed) {
            continue;
        }
        return Some(trimmed);
    }
    None
}

fn is_warning_header(trimmed: &str) -> bool {
    trimmed.starts_with("Warning:")
        || trimmed.starts_with("warning:")
        || trimmed.starts_with("warning[")
}

fn is_diagnostic_continuation(raw_line: &str, trimmed: &str) -> bool {
    if is_explicit_error_header(trimmed) {
        return false;
    }
    raw_line.starts_with(' ')
        || raw_line.starts_with('\t')
        || trimmed == "..."
        || trimmed.starts_with("-->")
        || trimmed.starts_with(":::")
        || trimmed.starts_with('|')
        || trimmed.starts_with('=')
        || trimmed.starts_with("note:")
        || trimmed.starts_with("help:")
        || is_numbered_gutter_line(trimmed)
}

fn is_explicit_error_header(trimmed: &str) -> bool {
    trimmed.starts_with("error:")
        || trimmed.starts_with("error[")
        || trimmed.starts_with("Error:")
        || trimmed.starts_with("Error ")
        || trimmed.starts_with("fatal:")
}

fn is_numbered_gutter_line(trimmed: &str) -> bool {
    let Some((left, _)) = trimmed.split_once('|') else {
        return false;
    };
    let digits = left.trim_end_matches(' ');
    !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
}

fn parse_diff_diagnostics(
    output: &ToolOutput,
    workspace_roots: &[&Path],
    root: &Path,
    invocation_id: &str,
) -> Vec<NormalizedDiagnostic> {
    let mut seen = BTreeSet::new();
    let mut diagnostics = Vec::new();
    for line in output.stdout.lines() {
        if let Some((raw_path, line_number)) = parse_diff_header(line) {
            let path = normalize_path_with_roots(raw_path, workspace_roots, root);
            if seen.insert((path.clone(), line_number)) {
                diagnostics.push(NormalizedDiagnostic {
                    tool: ToolId::Rustfmt,
                    invocation_id: invocation_id.to_owned(),
                    target: None,
                    rule: "rustfmt::format".to_owned(),
                    level: DiagnosticLevel::Error,
                    path,
                    line: Some(line_number),
                    column: Some(1),
                    byte_range: None,
                    message: "file is not formatted according to rustfmt".to_owned(),
                });
            }
        }
    }
    diagnostics
}

/// Parses both modern (`Diff in <path>:<line>:`) and legacy (`Diff in <path> at line <line>:`)
/// rustfmt headers from the right, preserving spaces and Windows drive letters.
pub(crate) fn parse_diff_header(line: &str) -> Option<(&str, usize)> {
    let body = line.strip_prefix("Diff in ")?.strip_suffix(':')?;
    if let Some((path, line_str)) = body.rsplit_once(" at line ")
        && let Ok(line_number) = line_str.parse::<usize>()
        && line_number > 0
        && !path.is_empty()
    {
        return Some((path, line_number));
    }
    let (path, line_str) = body.rsplit_once(':')?;
    let line_number = line_str.parse::<usize>().ok().filter(|n| *n > 0)?;
    if path.is_empty() {
        return None;
    }
    Some((path, line_number))
}
