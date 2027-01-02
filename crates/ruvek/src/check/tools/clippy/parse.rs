// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Parsing and completion classification for `cargo clippy --message-format=json` streams.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::check::CheckErrorKind;
use crate::check::tools::json::{Json, json_lines};
use crate::check::tools::runner::ToolOutput;
use crate::check::tools::workspace::{CargoTarget, TargetIdentity};
use crate::check::tools::{
    DiagnosticLevel, NormalizedDiagnostic, ToolId, ToolIssue, normalize_path_with_roots,
};

#[derive(Debug, Default)]
pub(super) struct ParsedInvocation {
    pub(super) diagnostics: Vec<NormalizedDiagnostic>,
    pub(super) checked: BTreeSet<TargetIdentity>,
    denied_errors_by_target: BTreeMap<TargetIdentity, (CargoTarget, usize)>,
    finished: Option<bool>,
    pub(super) issues: Vec<ToolIssue>,
}

pub(super) fn parse_invocation(
    output: &ToolOutput,
    invocation_id: &str,
    workspace_roots: &[&Path],
    root: &Path,
    required_targets: &BTreeSet<CargoTarget>,
) -> ParsedInvocation {
    let mut parsed = ParsedInvocation::default();

    if output.status.is_none() {
        parsed.issues.push(
            ToolIssue::new(
                CheckErrorKind::ToolExecution,
                "clippy",
                PathBuf::from("."),
                "`cargo clippy` was terminated by a signal",
            )
            .with_invocation(invocation_id),
        );
    }

    for record_result in json_lines(output.stdout.lines()) {
        let record = match record_result {
            Ok(record) => record,
            Err(reason) => {
                parsed.issues.push(
                    ToolIssue::new(
                        CheckErrorKind::ToolMalformed,
                        "clippy",
                        PathBuf::from("."),
                        format!("malformed Clippy JSON stream: {reason}"),
                    )
                    .with_invocation(invocation_id),
                );
                return parsed;
            }
        };

        if parsed.finished.is_some() {
            parsed.issues.push(
                ToolIssue::new(
                    CheckErrorKind::ToolMalformed,
                    "clippy",
                    PathBuf::from("."),
                    "unexpected record after Cargo `build-finished` message",
                )
                .with_invocation(invocation_id),
            );
            return parsed;
        }

        match record.get("reason").and_then(Json::text) {
            Some("compiler-message") => {
                parse_compiler_message(
                    &record,
                    invocation_id,
                    workspace_roots,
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
                    parsed.issues.push(
                        ToolIssue::new(
                            CheckErrorKind::ToolMalformed,
                            "clippy",
                            PathBuf::from("."),
                            reason,
                        )
                        .with_invocation(invocation_id),
                    );
                    return parsed;
                }
            },
            Some("build-finished") => match record.get("success") {
                Some(Json::Bool(success)) => parsed.finished = Some(*success),
                _ => {
                    parsed.issues.push(
                        ToolIssue::new(
                            CheckErrorKind::ToolMalformed,
                            "clippy",
                            PathBuf::from("."),
                            "Cargo `build-finished` message has no boolean `success`",
                        )
                        .with_invocation(invocation_id),
                    );
                    return parsed;
                }
            },
            Some(_) => {}
            None => {
                parsed.issues.push(
                    ToolIssue::new(
                        CheckErrorKind::ToolMalformed,
                        "clippy",
                        PathBuf::from("."),
                        "Cargo JSON record has no `reason`",
                    )
                    .with_invocation(invocation_id),
                );
                return parsed;
            }
        }
    }

    classify_completion(output, invocation_id, &mut parsed);
    parsed
}

fn resolve_optional_target(
    record: &Json,
    required_targets: &BTreeSet<CargoTarget>,
) -> Option<CargoTarget> {
    let identity = TargetIdentity::from_record(record).ok()?;
    Some(
        required_targets
            .iter()
            .find(|candidate| candidate.identity() == identity)
            .cloned()
            .unwrap_or_else(|| CargoTarget {
                package_id: identity.package_id,
                package_name: String::new(),
                name: identity.name,
                kinds: identity.kinds,
                required_features: Vec::new(),
                available_features: None,
            }),
    )
}

fn parse_compiler_message(
    record: &Json,
    invocation_id: &str,
    workspace_roots: &[&Path],
    root: &Path,
    required_targets: &BTreeSet<CargoTarget>,
    parsed: &mut ParsedInvocation,
) {
    let Some(message) = record.get("message") else {
        parsed.issues.push(
            ToolIssue::new(
                CheckErrorKind::ToolMalformed,
                "clippy",
                PathBuf::from("."),
                "Cargo diagnostic has no `message`",
            )
            .with_invocation(invocation_id),
        );
        return;
    };
    let Some(level) = message.get("level").and_then(Json::text) else {
        parsed.issues.push(
            ToolIssue::new(
                CheckErrorKind::ToolMalformed,
                "clippy",
                PathBuf::from("."),
                "Cargo diagnostic has no `level`",
            )
            .with_invocation(invocation_id),
        );
        return;
    };

    let Some(text) = message.get("message").and_then(Json::text) else {
        parsed.issues.push(
            ToolIssue::new(
                CheckErrorKind::ToolMalformed,
                "clippy",
                PathBuf::from("."),
                "Clippy diagnostic has no message text",
            )
            .with_invocation(invocation_id),
        );
        return;
    };

    if matches!(level, "error: internal compiler error" | "fatal") {
        parsed.issues.push(
            ToolIssue::new(
                CheckErrorKind::ToolExecution,
                "clippy",
                PathBuf::from("."),
                text.to_owned(),
            )
            .with_invocation(invocation_id)
            .with_opt_target(resolve_optional_target(record, required_targets)),
        );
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
            if code.is_none() && is_empty_spans(message) && is_rustc_abort_summary(text) {
                return;
            }
            parsed.issues.push(
                ToolIssue::new(
                    CheckErrorKind::ToolExecution,
                    code.map_or_else(
                        || "rustc::error".to_owned(),
                        |code| format!("rustc::{code}"),
                    ),
                    PathBuf::from("."),
                    text.to_owned(),
                )
                .with_invocation(invocation_id)
                .with_opt_target(resolve_optional_target(record, required_targets)),
            );
        }
        return;
    };

    let identity = match TargetIdentity::from_record(record) {
        Ok(identity) => identity,
        Err(reason) => {
            parsed.issues.push(
                ToolIssue::new(
                    CheckErrorKind::ToolMalformed,
                    rule.to_owned(),
                    PathBuf::from("."),
                    format!("Clippy diagnostic has missing or invalid target identity: {reason}"),
                )
                .with_invocation(invocation_id),
            );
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
        let entry = parsed
            .denied_errors_by_target
            .entry(identity)
            .or_insert_with(|| (target.clone(), 0));
        entry.1 += 1;
    }

    let (path, line, column, byte_range) =
        match extract_location(record, message, rule, workspace_roots, root) {
            Ok(location) => location,
            Err(reason) => {
                parsed.issues.push(
                    ToolIssue::new(
                        CheckErrorKind::ToolMalformed,
                        rule.to_owned(),
                        PathBuf::from("."),
                        reason,
                    )
                    .with_invocation(invocation_id)
                    .with_opt_target(Some(target)),
                );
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

fn is_empty_spans(message: &Json) -> bool {
    matches!(message.get("spans"), Some(Json::Array(items)) if items.is_empty())
}

fn is_rustc_abort_summary(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("aborting due to ") else {
        return false;
    };
    let errors_part = rest
        .split_once("; ")
        .map_or(rest, |(errors_part, _)| errors_part);
    let Some((count_str, kind)) = errors_part.split_once(" previous ") else {
        return false;
    };
    matches!(kind, "error" | "errors") && count_str.parse::<usize>().is_ok_and(|n| n > 0)
}

fn classify_completion(output: &ToolOutput, invocation_id: &str, parsed: &mut ParsedInvocation) {
    if !parsed.issues.is_empty() {
        if parsed.finished.is_none() && output.status.is_some() {
            parsed.issues.push(
                ToolIssue::new(
                    CheckErrorKind::ToolMalformed,
                    "clippy",
                    PathBuf::from("."),
                    "Clippy report ended before Cargo emitted `build-finished`",
                )
                .with_invocation(invocation_id),
            );
        }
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
        parsed
            .checked
            .extend(parsed.denied_errors_by_target.keys().cloned());
        return;
    }

    if parsed.finished.is_none() {
        parsed.issues.push(
            ToolIssue::new(
                CheckErrorKind::ToolMalformed,
                "clippy",
                PathBuf::from("."),
                "Clippy report ended before Cargo emitted `build-finished`",
            )
            .with_invocation(invocation_id),
        );
        return;
    }

    let stderr = output.stderr.trim();
    let detail = if stderr.is_empty() {
        "Cargo did not report a successful build or a build stopped solely by denied Clippy lints"
            .to_owned()
    } else {
        stderr.to_owned()
    };
    parsed.issues.push(
        ToolIssue::new(
            CheckErrorKind::ToolExecution,
            "clippy",
            PathBuf::from("."),
            detail,
        )
        .with_invocation(invocation_id),
    );
}

fn stopped_by_denied_lints(output: &ToolOutput, parsed: &ParsedInvocation) -> bool {
    if parsed.denied_errors_by_target.is_empty() {
        return false;
    }
    match output.status {
        Some(101) => reconcile_stderr_summaries(&output.stderr, parsed, false),
        Some(1) => reconcile_stderr_summaries(&output.stderr, parsed, true),
        _ => false,
    }
}

fn is_error_line(line: &str) -> bool {
    line.starts_with("error:") || line.starts_with("error[")
}

fn reconcile_stderr_summaries(
    stderr: &str,
    parsed: &ParsedInvocation,
    allow_empty_summaries: bool,
) -> bool {
    let mut summary_count = 0usize;
    let mut seen_unit_summaries: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut counts_by_target: BTreeMap<TargetIdentity, usize> = BTreeMap::new();

    for line in stderr
        .lines()
        .map(str::trim)
        .filter(|line| is_error_line(line))
    {
        if line == "error: Failed to build all targets" {
            continue;
        }
        let Some(summary) = parse_compile_summary(line) else {
            return false;
        };
        if !seen_unit_summaries.insert((summary.package, summary.target_desc)) {
            return false;
        }
        let Some((identity, _)) = parsed
            .denied_errors_by_target
            .iter()
            .find(|(_, (target, _))| summary_matches_target(&summary, target))
        else {
            return false;
        };
        summary_count += 1;
        *counts_by_target.entry(identity.clone()).or_default() += summary.count;
    }

    if summary_count == 0 {
        return allow_empty_summaries;
    }

    parsed
        .denied_errors_by_target
        .iter()
        .all(|(identity, (_, expected))| counts_by_target.get(identity) == Some(expected))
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
    workspace_roots: &[&Path],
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
                normalize_path_with_roots(raw_path, workspace_roots, root),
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
            normalize_path_with_roots(manifest, workspace_roots, root),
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
