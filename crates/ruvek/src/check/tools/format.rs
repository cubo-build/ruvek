// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Stable `cargo fmt` check-mode execution and normalization.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};

use super::runner::{CommandRunner, ToolOutput, cargo_subcommand_missing};
use super::workspace::{TargetRequest, WorkspaceMetadata};
use super::{
    DiagnosticLevel, NormalizedDiagnostic, TargetCoverage, ToolId, ToolIssue, ToolRunResult,
    ToolStatus, normalize_path,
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

pub(crate) fn run_format_probed(
    root: &Path,
    probe: Result<bool, String>,
    request: &TargetRequest,
    workspace: Option<&WorkspaceMetadata>,
    runner: &dyn CommandRunner,
) -> ToolRunResult {
    let required_targets = workspace
        .map(|meta| meta.required_targets(request))
        .unwrap_or_default();
    let mut result = ToolRunResult::new(ToolId::Rustfmt, required_targets);

    match probe {
        Ok(true) => {}
        Ok(false) => {
            result.issues.push(ToolIssue {
                error_kind: CheckErrorKind::ToolMissing,
                rule: "rustfmt".to_owned(),
                path: PathBuf::from("."),
                message: "`cargo fmt` is not installed for the active toolchain".to_owned(),
            });
            result.status = ToolStatus::Incomplete;
            return result;
        }
        Err(message) => {
            result.issues.push(ToolIssue {
                error_kind: CheckErrorKind::ToolExecution,
                rule: "rustfmt".to_owned(),
                path: PathBuf::from("."),
                message,
            });
            result.status = ToolStatus::Incomplete;
            return result;
        }
    }

    let invocation_id = "rustfmt:0".to_owned();
    let mut args: Vec<String> = vec!["fmt".to_owned()];
    if request.packages.is_empty() {
        args.push("--all".to_owned());
    } else {
        for package in &request.packages {
            args.push("--package".to_owned());
            args.push(package.clone());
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
            result.issues.push(ToolIssue {
                error_kind,
                rule: "rustfmt".to_owned(),
                path: PathBuf::from("."),
                message: format!("`cargo fmt` could not run: {error}"),
            });
            result.status = ToolStatus::Incomplete;
            return result;
        }
    };

    if output.status.is_none() {
        result.issues.push(ToolIssue {
            error_kind: CheckErrorKind::ToolExecution,
            rule: "rustfmt".to_owned(),
            path: PathBuf::from("."),
            message: "`cargo fmt` was terminated by a signal before completing".to_owned(),
        });
        result.status = ToolStatus::Incomplete;
        return result;
    }

    let workspace_root = workspace.map_or(root, |meta| meta.root.as_path());
    if output.succeeded() {
        result.coverage = TargetCoverage::all_checked(result.coverage.required);
        result.status = ToolStatus::Passed;
        return result;
    }

    let diagnostics = parse_diff_diagnostics(&output, workspace_root, root, &invocation_id);
    if output.status == Some(1) && !diagnostics.is_empty() {
        result.coverage = TargetCoverage::all_checked(result.coverage.required);
        result.diagnostics = diagnostics;
        result.status = ToolStatus::Violation;
        return result;
    }

    // Preserve any parsed formatting diagnostics even when execution failed abnormally.
    result.diagnostics = diagnostics;
    let detail = first_non_empty_line(&output.stderr)
        .or_else(|| first_non_empty_line(&output.stdout))
        .unwrap_or("formatting check exited without a complete diff report");
    result.issues.push(ToolIssue {
        error_kind: CheckErrorKind::ToolExecution,
        rule: "rustfmt".to_owned(),
        path: PathBuf::from("."),
        message: format!(
            "`cargo fmt --check` failed with status {}: {detail}",
            output.status.unwrap_or(-1)
        ),
    });
    result.status = ToolStatus::Incomplete;
    result
}

pub(crate) fn probe_rustfmt(root: &Path, runner: &dyn CommandRunner) -> Result<bool, String> {
    match runner.run(root, "cargo", &["fmt", "--version"]) {
        Ok(output) if output.succeeded() => Ok(true),
        Ok(output) if cargo_subcommand_missing(&output, "fmt") => Ok(false),
        Ok(output) => {
            let detail = first_non_empty_line(&output.stderr).unwrap_or("unknown probe error");
            Err(format!("`cargo fmt --version` failed: {detail}"))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("`cargo fmt --version` could not run: {error}")),
    }
}

fn parse_diff_diagnostics(
    output: &ToolOutput,
    workspace_root: &Path,
    root: &Path,
    invocation_id: &str,
) -> Vec<NormalizedDiagnostic> {
    let mut seen = BTreeSet::new();
    let mut diagnostics = Vec::new();
    for line in output.stdout.lines() {
        if let Some((raw_path, line_number)) = parse_diff_header(line) {
            let path = normalize_path(raw_path, workspace_root, root);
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

fn parse_diff_header(line: &str) -> Option<(&str, usize)> {
    let rest = line.strip_prefix("Diff in ")?;
    let (path, tail) = rest.rsplit_once(" at line ")?;
    let line_str = tail.strip_suffix(':')?;
    let line_number = line_str.parse::<usize>().ok().filter(|n| *n > 0)?;
    if path.is_empty() {
        return None;
    }
    Some((path, line_number))
}

fn first_non_empty_line(text: &str) -> Option<&str> {
    text.lines().map(str::trim).find(|line| !line.is_empty())
}
