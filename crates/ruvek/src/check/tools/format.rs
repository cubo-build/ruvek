// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Stable `cargo fmt` check-mode execution and normalization.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

use super::runner::{CommandRunner, ToolOutput, first_non_empty_line, probe_cargo_subcommand};
use super::workspace::{CargoTarget, TargetRequest, WorkspaceMetadata};
use super::{
    DiagnosticLevel, NormalizedDiagnostic, TargetCoverage, ToolId, ToolIssue, ToolRunResult,
    ToolStatus, is_stderr_warning_continuation, is_stderr_warning_header,
    normalize_path_with_roots,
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

    let all_packages = workspace.member_package_names();
    let valid_packages: BTreeSet<&str> = required_targets
        .iter()
        .map(|target| target.package_name.as_str())
        .collect();
    let use_all = request.packages.is_empty()
        && request.target_names.is_empty()
        && valid_packages == all_packages;

    let invocation_id = if use_all {
        "rustfmt:0:all".to_owned()
    } else {
        let pkgs = valid_packages.iter().copied().collect::<Vec<_>>().join(",");
        format!("rustfmt:0:packages={pkgs}")
    };

    let mut args: Vec<String> = vec!["fmt".to_owned()];
    if use_all {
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

    let roots = [workspace.root.as_path(), workspace.raw_root.as_path()];
    let scope = FormatScope::build(
        workspace,
        &required_targets,
        &valid_packages,
        &roots,
        root,
        use_all,
    );
    let parsed = parse_diff_output(&output, &roots, root, &scope, &invocation_id);
    let stderr_has_error = has_stderr_error(&output.stderr);

    if let Some(reason) = parsed.malformed_error {
        result.diagnostics = parsed.diagnostics;
        result.issues.push(
            ToolIssue::new(
                CheckErrorKind::ToolMalformed,
                "rustfmt",
                PathBuf::from("."),
                reason,
            )
            .with_invocation(invocation_id.clone()),
        );
        if stderr_has_error {
            let detail = first_error_line(&output.stderr).unwrap_or("formatting check failed");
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
        }
        result.status = ToolStatus::Incomplete;
        return result;
    }

    if output.succeeded() && !stderr_has_error && !parsed.saw_any_block {
        if request_invalid {
            result.status = ToolStatus::Incomplete;
        } else {
            result.coverage = TargetCoverage::all_checked(result.coverage.required);
            result.status = ToolStatus::Passed;
        }
        return result;
    }

    if output.status == Some(1) && parsed.saw_any_block && !stderr_has_error {
        result.diagnostics = parsed.diagnostics;
        if request_invalid {
            result.status = ToolStatus::Incomplete;
        } else {
            result.coverage = TargetCoverage::all_checked(result.coverage.required);
            result.status = if result.diagnostics.is_empty() {
                ToolStatus::Passed
            } else {
                ToolStatus::Violation
            };
        }
        return result;
    }

    // Preserve any confirmed formatting diagnostics, do not presume coverage, and fail closed.
    result.diagnostics = parsed.diagnostics;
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
        if is_stderr_warning_header(trimmed) {
            in_warning_block = true;
            continue;
        }
        if in_warning_block && is_stderr_warning_continuation(raw_line, trimmed) {
            continue;
        }
        return Some(trimmed);
    }
    None
}

struct FormatScope {
    use_all: bool,
    package_dirs: Vec<(PathBuf, bool)>,
    excluded_target_files: BTreeSet<PathBuf>,
    excluded_target_dirs: Vec<PathBuf>,
}

impl FormatScope {
    fn build(
        workspace: &WorkspaceMetadata,
        required_targets: &BTreeSet<CargoTarget>,
        valid_packages: &BTreeSet<&str>,
        workspace_roots: &[&Path],
        root: &Path,
        use_all: bool,
    ) -> Self {
        let mut pkg_map: BTreeMap<PathBuf, bool> = BTreeMap::new();
        for (pkg_name, manifest) in &workspace.package_manifests {
            let norm_manifest =
                normalize_path_with_roots(&manifest.to_string_lossy(), workspace_roots, root);
            let pkg_dir = package_dir_from_manifest(&norm_manifest);
            let included = valid_packages.contains(pkg_name.as_str());
            pkg_map
                .entry(pkg_dir)
                .and_modify(|flag| *flag |= included)
                .or_insert(included);
        }

        let mut included_sources = BTreeSet::new();
        for target in required_targets {
            if let Some(src) = &target.src_path {
                included_sources.insert(normalize_path_with_roots(
                    &src.to_string_lossy(),
                    workspace_roots,
                    root,
                ));
            }
        }

        let mut excluded_target_files = BTreeSet::new();
        let mut excluded_target_dirs = Vec::new();
        for target in &workspace.targets {
            if required_targets.contains(target) {
                continue;
            }
            let Some(src) = &target.src_path else {
                continue;
            };
            let norm_src = normalize_path_with_roots(&src.to_string_lossy(), workspace_roots, root);
            if included_sources.contains(&norm_src) {
                continue;
            }
            let pkg_dir = target
                .manifest_path
                .as_ref()
                .map(|m| {
                    let norm_m =
                        normalize_path_with_roots(&m.to_string_lossy(), workspace_roots, root);
                    package_dir_from_manifest(&norm_m)
                })
                .unwrap_or_default();
            if let Some(dir) = isolated_target_module_dir(&norm_src, &pkg_dir)
                && !included_sources.iter().any(|src| src.starts_with(&dir))
            {
                excluded_target_dirs.push(dir);
            }
            excluded_target_files.insert(norm_src);
        }

        Self {
            use_all,
            package_dirs: pkg_map.into_iter().collect(),
            excluded_target_files,
            excluded_target_dirs,
        }
    }

    fn allows(&self, path: &Path) -> bool {
        if self.excluded_target_files.contains(path)
            || self
                .excluded_target_dirs
                .iter()
                .any(|dir| !dir.as_os_str().is_empty() && path.starts_with(dir))
        {
            return false;
        }

        let longest_match = self
            .package_dirs
            .iter()
            .filter(|(dir, _)| {
                if dir.as_os_str().is_empty() {
                    !path.has_root()
                } else {
                    path.starts_with(dir)
                }
            })
            .max_by_key(|(dir, _)| dir.components().count());

        match longest_match {
            Some((_, included)) => *included,
            None => self.use_all,
        }
    }
}

fn package_dir_from_manifest(manifest: &Path) -> PathBuf {
    match manifest.parent() {
        Some(parent) if parent != Path::new(".") && !parent.as_os_str().is_empty() => {
            parent.to_path_buf()
        }
        _ => PathBuf::new(),
    }
}

fn isolated_target_module_dir(norm_src: &Path, pkg_dir: &Path) -> Option<PathBuf> {
    let rel = if pkg_dir.as_os_str().is_empty() {
        norm_src
    } else {
        norm_src.strip_prefix(pkg_dir).unwrap_or(norm_src)
    };
    let sub = rel
        .strip_prefix("examples")
        .or_else(|_| rel.strip_prefix("tests"))
        .or_else(|_| rel.strip_prefix("benches"))
        .or_else(|_| rel.strip_prefix("src/bin"))
        .ok()?;
    let count = sub.components().count();
    if count == 2 && sub.file_name() == Some(std::ffi::OsStr::new("main.rs")) {
        norm_src.parent().map(Path::to_path_buf)
    } else if count == 1 {
        Some(norm_src.with_extension(""))
    } else {
        None
    }
}

struct ParsedDiffOutput {
    diagnostics: Vec<NormalizedDiagnostic>,
    saw_any_block: bool,
    malformed_error: Option<&'static str>,
}

fn parse_diff_output(
    output: &ToolOutput,
    workspace_roots: &[&Path],
    root: &Path,
    scope: &FormatScope,
    invocation_id: &str,
) -> ParsedDiffOutput {
    let mut seen = BTreeSet::new();
    let mut diagnostics = Vec::new();
    let mut saw_any_block = false;
    let mut malformed_error: Option<&'static str> = None;
    let mut current_header: Option<(&str, usize)> = None;
    let mut current_has_change = false;

    let mut emit_confirmed = |raw_path: &str, line_number: usize| {
        let path = normalize_path_with_roots(raw_path, workspace_roots, root);
        if scope.allows(&path) && seen.insert((path.clone(), line_number)) {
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
    };

    for line in output.stdout.lines() {
        if let Some((raw_path, line_number)) = parse_diff_header(line) {
            if let Some((prev_path, prev_line)) = current_header.take() {
                if current_has_change {
                    emit_confirmed(prev_path, prev_line);
                } else if malformed_error.is_none() {
                    malformed_error =
                        Some("truncated rustfmt diff output: diff header without diff body");
                }
            }
            saw_any_block = true;
            current_header = Some((raw_path, line_number));
            current_has_change = false;
        } else if line.starts_with("Diff in ") {
            if let Some((prev_path, prev_line)) = current_header.take()
                && current_has_change
            {
                emit_confirmed(prev_path, prev_line);
            }
            current_has_change = false;
            if malformed_error.is_none() {
                malformed_error = Some("malformed or truncated rustfmt diff header");
            }
        } else if current_header.is_some() {
            if line.starts_with('+') || line.starts_with('-') {
                current_has_change = true;
            } else if line.starts_with(' ') || line.is_empty() || line.starts_with('⏎') {
                // Valid context, blank, or no-trailing-newline indicator line.
            } else if malformed_error.is_none() {
                malformed_error = Some("unexpected non-diff line in rustfmt diff body");
            }
        } else if !line.trim().is_empty() && malformed_error.is_none() {
            malformed_error = Some("unexpected output before rustfmt diff header");
        }
    }

    if let Some((prev_path, prev_line)) = current_header.take() {
        if current_has_change {
            emit_confirmed(prev_path, prev_line);
        } else if malformed_error.is_none() {
            malformed_error =
                Some("truncated rustfmt diff output: diff header ended without diff body");
        }
    }

    ParsedDiffOutput {
        diagnostics,
        saw_any_block,
        malformed_error,
    }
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
