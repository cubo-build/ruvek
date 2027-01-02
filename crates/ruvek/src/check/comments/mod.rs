// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Opt-in Rust comment policy checking with explicit exceptions.
//!
//! This module classifies lexed Rust comment tokens in source context, resolves configured
//! exceptions for public API documentation, `SAFETY:` rationales, and tool directives before
//! checking private comments, and emits rule IDs and exact spans through [`CheckReport`].
//!
//! The rule is disabled by default and performs zero rule work when off.

mod lexer;
mod policy;
mod public_docs;

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::{fs, io};

use crate::check::profiles::{CapturedFiles, EffectiveRule, RuleEvaluation, RuleSnapshot};
use crate::check::report::{PolicySummary, Snapshot};
use crate::check::{CheckErrorKind, CheckOutcome, CheckReport, sources};

use self::lexer::{Comment, CommentKind, scan_comments};
use self::public_docs::public_doc_offsets;

pub use self::policy::{
    COMMENT_POLICY_ID, COMMENT_POLICY_RULE, COMMENT_POLICY_SETTING_KEY, CommentPolicy,
    CommentsModule, PolicyParseError,
};

const SAFETY_PREFIX: &str = "SAFETY:";

/// Checks a single Rust source string under `policy` and returns a [`CheckReport`].
///
/// When `policy` is disabled, performs zero lexing and zero parsing and returns a passing report
/// with zero examined files.
#[must_use]
pub fn check_source(path: impl AsRef<Path>, source: &str, policy: &CommentPolicy) -> CheckReport {
    if !policy.is_enabled() {
        return disabled_report();
    }
    let mut report = CheckReport::for_rule(COMMENT_POLICY_ID);
    check_source_into(path.as_ref(), source, policy, &mut report);
    report.sort_diagnostics();
    report
}

/// Scans a Rust source directory under `policy` and returns a [`CheckReport`].
///
/// When `policy` is disabled, performs zero directory discovery, zero file reads, zero lexing,
/// and zero parsing.
#[must_use]
pub fn check_directory(root: &Path, policy: &CommentPolicy) -> CheckReport {
    if !policy.is_enabled() {
        return disabled_report();
    }
    let root: PathBuf = root.components().collect();
    let mut report = CheckReport::for_rule(COMMENT_POLICY_ID);
    let discovery = sources::discover_single_root(&root, &mut report);
    scan_discovered_files(discovery.files, policy, &mut report, |path| {
        fs::read_to_string(path)
    });
    report
}

/// Checks an immutable [`CapturedFiles`] snapshot under `policy` without reading the filesystem.
///
/// Non-UTF-8 files are recorded as [`CheckErrorKind::Read`] so the check fails closed. When
/// `policy` is disabled, performs zero rule work.
#[must_use]
pub fn check_captured_files(files: &CapturedFiles, policy: &CommentPolicy) -> CheckReport {
    if !policy.is_enabled() {
        return disabled_report();
    }
    let mut report = CheckReport::for_rule(COMMENT_POLICY_ID);
    if files.is_empty() {
        report.record_for_rule(
            COMMENT_POLICY_ID,
            Path::new("."),
            None,
            Some(CheckErrorKind::Empty),
            "no Rust source files were captured",
        );
        return report;
    }
    for (path, bytes) in files.iter() {
        match std::str::from_utf8(bytes) {
            Ok(text) => check_source_into(path, text, policy, &mut report),
            Err(error) => {
                report.record_for_rule(
                    COMMENT_POLICY_ID,
                    path,
                    None,
                    Some(CheckErrorKind::Read),
                    error.to_string(),
                );
            }
        }
    }
    report.sort_diagnostics();
    report
}

/// Evaluates [`COMMENT_POLICY_ID`] inside a `check::profiles::PlanCache` callback against an
/// immutable [`RuleSnapshot`] (file set or single-file bytes).
///
/// Returns `None` if `rule.id()` is not [`COMMENT_POLICY_ID`] or if the snapshot carries neither
/// captured files nor captured bytes for this rule.
///
/// Blocking rules with missing, conflicting, unknown, or disabled policy clauses fail closed with
/// an unverified [`CheckOutcome::Incomplete`] evaluation so [`crate::check::profiles::PlanCache`]
/// never caches a vacuous pass.
#[must_use]
pub fn evaluate_rule_snapshot(
    rule: &EffectiveRule,
    snapshot: &RuleSnapshot<'_>,
) -> Option<RuleEvaluation> {
    if rule.id() != COMMENT_POLICY_ID {
        return None;
    }
    let policy = match CommentPolicy::from_effective_rule(rule) {
        Ok(policy) if policy.is_enabled() => policy,
        Ok(_) | Err(_) => return Some(RuleEvaluation::unverified(CheckOutcome::Incomplete)),
    };
    if let Some(eval) =
        snapshot.evaluate_files(|files| check_captured_files(files, &policy).outcome())
    {
        return Some(eval);
    }
    snapshot.evaluate_bytes(|bytes| match std::str::from_utf8(bytes) {
        Ok(text) => check_source(Path::new("<snapshot>"), text, &policy).outcome(),
        Err(_) => CheckOutcome::Incomplete,
    })
}

fn disabled_report() -> CheckReport {
    CheckReport::disabled(PolicySummary::new(
        "opt-in",
        true,
        Vec::new(),
        vec![COMMENT_POLICY_ID],
    ))
}

fn scan_discovered_files(
    files: Vec<sources::DiscoveredFile>,
    policy: &CommentPolicy,
    report: &mut CheckReport,
    mut read: impl FnMut(&Path) -> io::Result<String>,
) {
    if !policy.is_enabled() {
        return;
    }
    for file in files {
        let text = match read(&file.disk_path) {
            Ok(text) => text,
            Err(error) => {
                report.record_for_rule(
                    COMMENT_POLICY_ID,
                    &file.display_path,
                    None,
                    Some(CheckErrorKind::Read),
                    error.to_string(),
                );
                continue;
            }
        };
        check_source_into(&file.display_path, &text, policy, report);
    }
    report.sort_diagnostics();
}

fn check_source_into(
    display_path: &Path,
    text: &str,
    policy: &CommentPolicy,
    report: &mut CheckReport,
) {
    let snapshot = Snapshot::new(text);
    let without_bom = text.strip_prefix('\u{feff}').unwrap_or(text);
    let bom_len = text.len() - without_bom.len();

    let parsed = match syn::parse_file(text) {
        Ok(parsed) => parsed,
        Err(error) => {
            let source = crate::check::failed_parse_prefix(without_bom).map(|shebang_len| {
                (
                    &snapshot,
                    crate::check::original_bytes(error.span(), bom_len + shebang_len),
                )
            });
            report.record_for_rule(
                COMMENT_POLICY_ID,
                display_path,
                source,
                Some(CheckErrorKind::Parse),
                error.to_string(),
            );
            return;
        }
    };

    report.examined_file();
    let prefix = bom_len + parsed.shebang.as_ref().map_or(0, String::len);
    let comments = scan_comments(text, prefix);
    if comments.is_empty() {
        return;
    }

    let public_docs = if comments
        .iter()
        .any(|comment| comment.kind == CommentKind::Doc)
    {
        public_doc_offsets(&parsed, prefix)
    } else {
        BTreeSet::new()
    };

    let mut safety = SafetyAnchor::default();
    for comment in &comments {
        if let Some(violation) = classify_comment(text, comment, &public_docs, policy, &mut safety)
        {
            report.record_for_rule(
                COMMENT_POLICY_ID,
                display_path,
                Some((&snapshot, violation.range)),
                None,
                violation.message,
            );
        }
    }
}

struct Violation {
    range: Range<usize>,
    message: &'static str,
}

#[derive(Default)]
struct SafetyAnchor {
    last: Option<(usize, usize)>,
}

impl SafetyAnchor {
    fn clear(&mut self) {
        self.last = None;
    }

    fn continues(&self, source: &str, comment: &Comment) -> bool {
        let Some((last_line, last_column)) = self.last else {
            return false;
        };
        last_line + 1 == comment.span.line
            && last_column == comment.span.column
            && stands_alone(source, comment.span.range.start)
    }

    fn record(&mut self, source: &str, comment: &Comment) {
        if stands_alone(source, comment.span.range.start) {
            self.last = Some((comment.span.line, comment.span.column));
        } else {
            self.last = None;
        }
    }
}

fn classify_comment(
    source: &str,
    comment: &Comment,
    public_docs: &BTreeSet<usize>,
    policy: &CommentPolicy,
    safety: &mut SafetyAnchor,
) -> Option<Violation> {
    match comment.kind {
        CommentKind::Doc => {
            safety.clear();
            let is_public = public_docs.contains(&comment.span.range.start);
            if is_public && policy.allows_public_docs() {
                return None;
            }
            if !is_public && policy.allows_private_docs() {
                return None;
            }
            let message = if is_public {
                "public doc comment is disallowed by the configured comment policy"
            } else {
                "private doc comment is disallowed by the configured comment policy"
            };
            Some(Violation {
                range: comment.span.range.clone(),
                message,
            })
        }
        CommentKind::Block => {
            safety.clear();
            Some(Violation {
                range: comment.span.range.clone(),
                message: "private block comment is disallowed by the configured comment policy",
            })
        }
        CommentKind::Line => {
            let raw = comment.text(source);
            let body = raw.strip_prefix("//").unwrap_or(raw);
            let trimmed = body.trim_start();

            if policy.allows_safety_comments() && trimmed.starts_with(SAFETY_PREFIX) {
                safety.record(source, comment);
                return None;
            }

            if policy
                .allowed_directives()
                .iter()
                .any(|prefix| trimmed.starts_with(prefix.as_str()))
            {
                safety.clear();
                return None;
            }

            if policy.allows_safety_comments() && safety.continues(source, comment) {
                safety.record(source, comment);
                return None;
            }

            safety.clear();
            Some(Violation {
                range: comment.span.range.clone(),
                message: "private line comment is disallowed by the configured comment policy",
            })
        }
    }
}

fn stands_alone(source: &str, byte_start: usize) -> bool {
    let head = source.get(..byte_start).unwrap_or_default();
    let line_prefix = match head.rsplit_once('\n') {
        Some((_, tail)) => tail,
        None => head.strip_prefix('\u{feff}').unwrap_or(head),
    };
    line_prefix.chars().all(char::is_whitespace)
}
