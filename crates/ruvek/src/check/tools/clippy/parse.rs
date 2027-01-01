// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Parsing and completion classification for `cargo clippy --message-format=json` streams.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::check::CheckErrorKind;
use crate::check::tools::json::{Json, json_lines};
use crate::check::tools::runner::ToolOutput;
use crate::check::tools::workspace::{CargoTarget, TargetIdentity};
use crate::check::tools::{
    DiagnosticLevel, NormalizedDiagnostic, ToolId, ToolIssue, normalize_path,
};

#[derive(Debug, Default)]
pub(super) struct ParsedInvocation {
    pub(super) diagnostics: Vec<NormalizedDiagnostic>,
    pub(super) checked: BTreeSet<TargetIdentity>,
    denied_targets: BTreeSet<CargoTarget>,
    denied_error_count: usize,
    finished: Option<bool>,
    pub(super) issues: Vec<ToolIssue>,
}

pub(super) fn parse_invocation(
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

    let Some(text) = message.get("message").and_then(Json::text) else {
        parsed.issues.push(ToolIssue {
            error_kind: CheckErrorKind::ToolMalformed,
            rule: "clippy".to_owned(),
            path: PathBuf::from("."),
            message: "Clippy diagnostic has no message text".to_owned(),
        });
        return;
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
            parsed.issues.push(ToolIssue {
                error_kind: CheckErrorKind::ToolExecution,
                rule: code
                    .map(|code| format!("rustc::{code}"))
                    .unwrap_or_else(|| "rustc::error".to_owned()),
                path: PathBuf::from("."),
                message: text.to_owned(),
            });
        }
        return;
    };

    let identity = match TargetIdentity::from_record(record) {
        Ok(identity) => identity,
        Err(reason) => {
            parsed.issues.push(ToolIssue {
                error_kind: CheckErrorKind::ToolMalformed,
                rule: rule.to_owned(),
                path: PathBuf::from("."),
                message: format!(
                    "Clippy diagnostic has missing or invalid target identity: {reason}"
                ),
            });
            return;
        }
    };

    let target = required_targets
        .iter()
        .find(|candidate| candidate.identity() == identity)
        .cloned()
        .unwrap_or_else(|| CargoTarget {
            package_id: identity.package_id.clone(),
            package_name: String::new(),
            name: identity.name.clone(),
            kinds: identity.kinds.clone(),
            required_features: Vec::new(),
            available_features: None,
        });

    if diagnostic_level == DiagnosticLevel::Error {
        parsed.checked.insert(identity);
        parsed.denied_targets.insert(target.clone());
        parsed.denied_error_count += 1;
    }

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
        target: Some(target),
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

    if parsed.finished == Some(false) && stopped_by_denied_lints(output, parsed) {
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

fn stopped_by_denied_lints(output: &ToolOutput, parsed: &ParsedInvocation) -> bool {
    if parsed.denied_error_count == 0 || parsed.denied_targets.is_empty() {
        return false;
    }
    match output.status {
        Some(101) => reconcile_cargo_stderr(&output.stderr, parsed),
        Some(1) => reconcile_driver_stderr(&output.stderr, parsed),
        _ => false,
    }
}

fn is_error_line(line: &str) -> bool {
    line.starts_with("error:") || line.starts_with("error[")
}

fn reconcile_cargo_stderr(stderr: &str, parsed: &ParsedInvocation) -> bool {
    let mut summary_count = 0usize;
    let mut total_errors = 0usize;

    for line in stderr
        .lines()
        .map(str::trim)
        .filter(|line| is_error_line(line))
    {
        let Some(summary) = parse_compile_summary(line) else {
            return false;
        };
        if !parsed
            .denied_targets
            .iter()
            .any(|target| summary_matches_target(&summary, target))
        {
            return false;
        }
        summary_count += 1;
        total_errors += summary.count;
    }

    summary_count > 0 && total_errors == parsed.denied_error_count
}

fn reconcile_driver_stderr(stderr: &str, parsed: &ParsedInvocation) -> bool {
    let mut summary_count = 0usize;
    let mut total_errors = 0usize;

    for line in stderr
        .lines()
        .map(str::trim)
        .filter(|line| is_error_line(line))
    {
        let Some(summary) = parse_compile_summary(line) else {
            return false;
        };
        if !parsed
            .denied_targets
            .iter()
            .any(|target| summary_matches_target(&summary, target))
        {
            return false;
        }
        summary_count += 1;
        total_errors += summary.count;
    }

    summary_count == 0 || total_errors == parsed.denied_error_count
}

#[derive(Debug, PartialEq, Eq)]
struct CompileSummary<'a> {
    package: &'a str,
    target_desc: &'a str,
    count: usize,
}

fn parse_compile_summary(line: &str) -> Option<CompileSummary<'_>> {
    let rest = line.strip_prefix("error: could not compile `")?;
    let (package, tail) = rest.split_once("` (")?;
    let (target_desc, reason_part) = tail.split_once(") due to ")?;
    let errors = reason_part
        .split_once("; ")
        .map_or(reason_part, |(errors, _)| errors);
    let (count_str, kind) = errors.split_once(" previous ")?;
    if !matches!(kind, "error" | "errors") {
        return None;
    }
    let count = count_str.parse::<usize>().ok().filter(|n| *n > 0)?;
    if package.is_empty() || target_desc.is_empty() {
        return None;
    }
    Some(CompileSummary {
        package,
        target_desc,
        count,
    })
}

fn summary_matches_target(summary: &CompileSummary<'_>, target: &CargoTarget) -> bool {
    let pkg_matches = if !target.package_name.is_empty() {
        target.package_name == summary.package
    } else {
        target.name == summary.package || target.package_id.contains(summary.package)
    };
    if !pkg_matches {
        return false;
    }
    let desc = summary
        .target_desc
        .strip_suffix(" test")
        .unwrap_or(summary.target_desc);
    if desc == "lib" {
        return target.kinds.iter().any(|kind| {
            matches!(
                kind.as_str(),
                "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro"
            )
        });
    }
    if desc == "build script" {
        return target.kinds.iter().any(|kind| kind == "custom-build");
    }
    for (prefix, expected_kind) in [
        ("bin \"", "bin"),
        ("example \"", "example"),
        ("test \"", "test"),
        ("bench \"", "bench"),
    ] {
        if let Some(name) = desc.strip_prefix(prefix).and_then(|s| s.strip_suffix('"')) {
            return target.name == name && target.kinds.iter().any(|kind| kind == expected_kind);
        }
    }
    false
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
pub(super) struct DedupKey {
    target: Option<TargetIdentity>,
    rule: String,
    level: DiagnosticLevel,
    path: PathBuf,
    line: Option<usize>,
    column: Option<usize>,
    message: String,
}

impl DedupKey {
    pub(super) fn from_diagnostic(diagnostic: &NormalizedDiagnostic) -> Self {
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
