// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Parsing Cargo JSON diagnostic streams for single `MachineApplicable` suggestions
//! and verifying validation runs.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};

use super::apply::{apply_replacements, authorize_source_path, validate_and_sort_replacements};
use super::sha256;
use super::{
    ByteReplacement, RejectedSuggestion, SourceIdentity, SuggestionCandidate, SuggestionCatalog,
    SuggestionError, SuggestionId, SuggestionOrigin,
};
use crate::check::tools::json::{Json, json_lines};
use crate::check::tools::{ToolOutput, normalize_path_with_roots};

#[derive(Debug)]
struct RawSuggestionGroup {
    message: String,
    spans: Vec<RawSuggestionSpan>,
}

#[derive(Debug)]
struct RawSuggestionSpan {
    file_name: String,
    byte_start: usize,
    byte_end: usize,
    replacement: String,
    applicability: String,
}

/// Parse a Cargo `--message-format=json` stream into a [`SuggestionCatalog`].
pub(super) fn parse_suggestion_stream(
    root: &Path,
    json_stream: &str,
) -> Result<SuggestionCatalog, SuggestionError> {
    let mut candidates_by_id: BTreeMap<SuggestionId, SuggestionCandidate> = BTreeMap::new();
    let mut rejected = Vec::new();
    let mut file_cache: BTreeMap<PathBuf, (String, [u8; 32])> = BTreeMap::new();

    for record_result in json_lines(json_stream.lines()) {
        let record = record_result.map_err(SuggestionError::MalformedDiagnostic)?;
        if record.get("reason").and_then(Json::text) != Some("compiler-message") {
            continue;
        }
        let Some(message) = record.get("message") else {
            return Err(SuggestionError::MalformedDiagnostic(
                "compiler-message record is missing `message`".to_owned(),
            ));
        };

        let groups = extract_suggestion_groups(message)?;
        if groups.is_empty() {
            continue;
        }

        let rule = match message.at(&["code", "code"]).and_then(Json::text) {
            Some(code) if !code.is_empty() => code.to_owned(),
            _ => {
                rejected.push(RejectedSuggestion {
                    rule: None,
                    path: first_group_path(&groups),
                    reason: SuggestionError::MalformedDiagnostic(
                        "suggestion-bearing diagnostic is missing `code.code`".to_owned(),
                    ),
                });
                continue;
            }
        };

        let diagnostic_message = message
            .get("message")
            .and_then(Json::text)
            .unwrap_or_default()
            .to_owned();

        if groups.len() > 1 {
            rejected.push(RejectedSuggestion {
                rule: Some(rule.clone()),
                path: first_group_path(&groups),
                reason: SuggestionError::AmbiguousSuggestion {
                    rule,
                    reason: format!(
                        "diagnostic offers {} alternative suggestion groups",
                        groups.len()
                    ),
                },
            });
            continue;
        }

        let group = groups.into_iter().next().expect("checked non-empty");
        match build_candidate(root, &rule, &diagnostic_message, group, &mut file_cache) {
            Ok(candidate) => {
                candidates_by_id
                    .entry(candidate.id.clone())
                    .or_insert(candidate);
            }
            Err(reason) => {
                let path = match &reason {
                    SuggestionError::UnsupportedConfigRepair { path }
                    | SuggestionError::UnauthorizedSource { path, .. }
                    | SuggestionError::ConflictingRanges { path, .. } => Some(path.clone()),
                    _ => None,
                };
                rejected.push(RejectedSuggestion {
                    rule: Some(rule),
                    path,
                    reason,
                });
            }
        }
    }

    Ok(SuggestionCatalog {
        candidates: candidates_by_id.into_values().collect(),
        rejected,
    })
}

fn first_group_path(groups: &[RawSuggestionGroup]) -> Option<PathBuf> {
    groups
        .first()
        .and_then(|group| group.spans.first())
        .map(|span| PathBuf::from(&span.file_name))
}

fn extract_suggestion_groups(message: &Json) -> Result<Vec<RawSuggestionGroup>, SuggestionError> {
    let mut groups = Vec::new();

    if let Some(spans) = message.get("spans") {
        let direct = parse_suggestion_spans(spans)?;
        if !direct.is_empty() {
            let text = message
                .get("message")
                .and_then(Json::text)
                .unwrap_or_default()
                .to_owned();
            groups.push(RawSuggestionGroup {
                message: text,
                spans: direct,
            });
        }
    }

    if let Some(children) = message.get("children") {
        for child in children.items() {
            if let Some(spans) = child.get("spans") {
                let child_spans = parse_suggestion_spans(spans)?;
                if !child_spans.is_empty() {
                    let text = child
                        .get("message")
                        .and_then(Json::text)
                        .unwrap_or_default()
                        .to_owned();
                    groups.push(RawSuggestionGroup {
                        message: text,
                        spans: child_spans,
                    });
                }
            }
        }
    }

    Ok(groups)
}

fn parse_suggestion_spans(spans: &Json) -> Result<Vec<RawSuggestionSpan>, SuggestionError> {
    let mut out = Vec::new();
    for span in spans.items() {
        let Some(replacement_val) = span.get("suggested_replacement") else {
            continue;
        };
        if matches!(replacement_val, Json::Null) {
            continue;
        }
        let Some(replacement) = replacement_val.text() else {
            return Err(SuggestionError::MalformedDiagnostic(
                "`suggested_replacement` must be a JSON string or null".to_owned(),
            ));
        };
        let Some(file_name) = span
            .get("file_name")
            .and_then(Json::text)
            .filter(|name| !name.is_empty())
        else {
            return Err(SuggestionError::MalformedDiagnostic(
                "suggestion span is missing `file_name`".to_owned(),
            ));
        };
        let Some(byte_start) = span.get("byte_start").and_then(Json::usize_number) else {
            return Err(SuggestionError::MalformedDiagnostic(
                "suggestion span is missing integer `byte_start`".to_owned(),
            ));
        };
        let Some(byte_end) = span.get("byte_end").and_then(Json::usize_number) else {
            return Err(SuggestionError::MalformedDiagnostic(
                "suggestion span is missing integer `byte_end`".to_owned(),
            ));
        };
        let Some(applicability) = span
            .get("suggestion_applicability")
            .and_then(Json::text)
            .filter(|value| !value.is_empty())
        else {
            return Err(SuggestionError::MalformedDiagnostic(
                "suggestion span is missing `suggestion_applicability`".to_owned(),
            ));
        };

        out.push(RawSuggestionSpan {
            file_name: file_name.to_owned(),
            byte_start,
            byte_end,
            replacement: replacement.to_owned(),
            applicability: applicability.to_owned(),
        });
    }
    Ok(out)
}

fn build_candidate(
    root: &Path,
    rule: &str,
    diagnostic_message: &str,
    group: RawSuggestionGroup,
    file_cache: &mut BTreeMap<PathBuf, (String, [u8; 32])>,
) -> Result<SuggestionCandidate, SuggestionError> {
    for span in &group.spans {
        if span.applicability != "MachineApplicable" {
            return Err(SuggestionError::NotMachineApplicable {
                rule: rule.to_owned(),
                applicability: span.applicability.clone(),
            });
        }
    }

    let mut authorized_paths: BTreeSet<(PathBuf, PathBuf)> = BTreeSet::new();
    for span in &group.spans {
        let pair = authorize_source_path(root, &span.file_name)?;
        authorized_paths.insert(pair);
    }

    if authorized_paths.len() != 1 {
        return Err(SuggestionError::AmbiguousSuggestion {
            rule: rule.to_owned(),
            reason: format!(
                "suggestion spans {} files; only single-file edits are permitted",
                authorized_paths.len()
            ),
        });
    }

    let (rel_path, abs_path) = authorized_paths.into_iter().next().expect("checked len 1");
    let (source_text, source_hash) = if let Some(cached) = file_cache.get(&abs_path) {
        cached.clone()
    } else {
        let raw_bytes = fs::read(&abs_path).map_err(|error| SuggestionError::Io {
            path: Some(rel_path.clone()),
            message: format!("could not read authorized source file: {error}"),
        })?;
        let digest = sha256::digest(&raw_bytes);
        let text = String::from_utf8(raw_bytes).map_err(|_| SuggestionError::Io {
            path: Some(rel_path.clone()),
            message: "authorized source file is not valid UTF-8".to_owned(),
        })?;
        file_cache.insert(abs_path.clone(), (text.clone(), digest));
        (text, digest)
    };

    let raw_replacements: Vec<ByteReplacement> = group
        .spans
        .into_iter()
        .map(|span| ByteReplacement {
            byte_start: span.byte_start,
            byte_end: span.byte_end,
            replacement: span.replacement,
        })
        .collect();

    let replacements = validate_and_sort_replacements(&source_text, raw_replacements, &rel_path)?;
    let proposed_bytes = apply_replacements(&source_text, &replacements, &rel_path)?;
    let proposed_sha256 = sha256::digest(&proposed_bytes);
    let origin = if rule.starts_with("clippy::") {
        SuggestionOrigin::Clippy
    } else {
        SuggestionOrigin::Rustc
    };
    let source = SourceIdentity {
        path: rel_path,
        sha256: source_hash,
        byte_len: source_text.len(),
    };
    let id = compute_suggestion_id(rule, &source, &replacements);

    Ok(SuggestionCandidate {
        id,
        origin,
        rule: rule.to_owned(),
        diagnostic_message: diagnostic_message.to_owned(),
        suggestion_message: group.message,
        source,
        replacements,
        proposed_sha256,
    })
}

fn compute_suggestion_id(
    rule: &str,
    source: &SourceIdentity,
    replacements: &[ByteReplacement],
) -> SuggestionId {
    let mut payload = String::new();
    payload.push_str(rule);
    payload.push('\0');
    payload.push_str(&source.path.to_string_lossy().replace('\\', "/"));
    payload.push('\0');
    payload.push_str(&sha256::to_hex(&source.sha256));
    for item in replacements {
        payload.push('\0');
        payload.push_str(&item.byte_start.to_string());
        payload.push(':');
        payload.push_str(&item.byte_end.to_string());
        payload.push('=');
        payload.push_str(&item.replacement);
    }
    let hex = sha256::to_hex(&sha256::digest(payload.as_bytes()));
    SuggestionId(format!("sugg-{}", &hex[..16]))
}

/// Verify that a staged validation command completed cleanly without compiler errors
/// and removed the originating diagnostic in the edited region.
pub(super) fn verify_validation_output(
    stage_root: &Path,
    candidate: &SuggestionCandidate,
    proposed_source: &str,
    output: &ToolOutput,
) -> Result<(), SuggestionError> {
    if output.status.is_none() {
        return Err(SuggestionError::ValidationInterrupted {
            reason: "validation process was terminated by a signal".to_owned(),
        });
    }

    let edited_lines = edited_line_range(candidate, proposed_source);
    let canonical_stage = fs::canonicalize(stage_root).unwrap_or_else(|_| stage_root.to_path_buf());
    let mut finished = None;

    for record_result in json_lines(output.stdout.lines()) {
        let record = record_result.map_err(|reason| SuggestionError::ValidationInterrupted {
            reason: format!("malformed JSON from validation command: {reason}"),
        })?;
        match record.get("reason").and_then(Json::text) {
            Some("build-finished") => {
                finished = record.get("success").and_then(|value| match value {
                    Json::Bool(success) => Some(*success),
                    _ => None,
                });
            }
            Some("compiler-message") => {
                let Some(message) = record.get("message") else {
                    continue;
                };
                let level = message
                    .get("level")
                    .and_then(Json::text)
                    .unwrap_or_default();
                if matches!(level, "error" | "error: internal compiler error" | "fatal") {
                    let detail = message
                        .get("message")
                        .and_then(Json::text)
                        .unwrap_or("compiler error during staged validation");
                    return Err(SuggestionError::ValidationFailed {
                        reason: format!("staged validation emitted compiler error: {detail}"),
                    });
                }

                let code = message.at(&["code", "code"]).and_then(Json::text);
                if code == Some(candidate.rule.as_str())
                    && diagnostic_hits_edited_region(
                        message,
                        &candidate.source.path,
                        &edited_lines,
                        &canonical_stage,
                        stage_root,
                    )
                {
                    return Err(SuggestionError::ValidationFailed {
                        reason: format!(
                            "originating rule `{}` still fired on `{}` after staged edit",
                            candidate.rule,
                            candidate.source.path.display()
                        ),
                    });
                }
            }
            _ => {}
        }
    }

    match finished {
        None => Err(SuggestionError::ValidationInterrupted {
            reason: "validation command exited before emitting Cargo `build-finished`".to_owned(),
        }),
        Some(false) => Err(SuggestionError::ValidationFailed {
            reason: if output.stderr.trim().is_empty() {
                "staged Cargo validation reported `build-finished` with `success: false`".to_owned()
            } else {
                format!("staged Cargo validation failed: {}", output.stderr.trim())
            },
        }),
        Some(true) if !output.succeeded() => Err(SuggestionError::ValidationInterrupted {
            reason: format!(
                "validation command exited with non-zero status {:?}",
                output.status
            ),
        }),
        Some(true) => Ok(()),
    }
}

fn edited_line_range(candidate: &SuggestionCandidate, proposed_source: &str) -> Range<usize> {
    let mut delta: isize = 0;
    let mut min_line = usize::MAX;
    let mut max_line = 0usize;

    for item in &candidate.replacements {
        let start = (item.byte_start as isize + delta).max(0) as usize;
        let end = start + item.replacement.len();
        let line_start = line_number_at_byte(proposed_source, start);
        let line_end = line_number_at_byte(proposed_source, end);
        min_line = min_line.min(line_start);
        max_line = max_line.max(line_end);
        delta += item.replacement.len() as isize - (item.byte_end - item.byte_start) as isize;
    }

    if min_line == usize::MAX {
        1..2
    } else {
        min_line..(max_line + 1)
    }
}

fn line_number_at_byte(text: &str, byte_offset: usize) -> usize {
    let clamped = byte_offset.min(text.len());
    text.as_bytes()[..clamped]
        .iter()
        .filter(|&&byte| byte == b'\n')
        .count()
        + 1
}

fn diagnostic_hits_edited_region(
    message: &Json,
    expected_rel: &Path,
    edited_lines: &Range<usize>,
    canonical_stage: &Path,
    stage_root: &Path,
) -> bool {
    let spans = message.get("spans").map(Json::items).unwrap_or_default();
    for span in spans {
        let Some(file_name) = span.get("file_name").and_then(Json::text) else {
            continue;
        };
        let normalized = normalize_path_with_roots(file_name, &[canonical_stage], stage_root);
        if normalized != expected_rel {
            continue;
        }
        let line_start = span
            .get("line_start")
            .and_then(Json::usize_number)
            .unwrap_or(1);
        let line_end = span
            .get("line_end")
            .and_then(Json::usize_number)
            .unwrap_or(line_start);
        if line_start < edited_lines.end && line_end >= edited_lines.start {
            return true;
        }
    }
    false
}
