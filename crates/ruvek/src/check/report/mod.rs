// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::borrow::Cow;
use std::ops::Range;
use std::path::{Path, PathBuf};

mod json_support;
mod line_index;
mod render;
mod snapshot;

pub(super) use snapshot::Snapshot;

pub(super) const RULE_ID: &str = "test-conditional-assertion";

/// The version of the structured check report.
pub const SCHEMA_VERSION: u32 = 1;

/// Overall result of a check. Failure to complete takes precedence over a violation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CheckOutcome {
    Passed,
    Violation,
    Incomplete,
}

impl CheckOutcome {
    /// Label used in report schema version 1.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Violation => "violation",
            Self::Incomplete => "incomplete",
        }
    }
}

/// Stable category of an error that prevented required analysis.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum CheckErrorKind {
    Discovery,
    Read,
    Parse,
    Empty,
    ToolMissing,
    ToolExecution,
    ToolMalformed,
    ToolCoverage,
}

impl CheckErrorKind {
    /// Label used in report schema version 1.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Discovery => "discovery",
            Self::Read => "read",
            Self::Parse => "parse",
            Self::Empty => "empty",
            Self::ToolMissing => "tool_missing",
            Self::ToolExecution => "tool_execution",
            Self::ToolMalformed => "tool_malformed",
            Self::ToolCoverage => "tool_coverage",
        }
    }
}

/// Location of a diagnostic in the original input.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Location {
    path: PathBuf,
    start: Option<(usize, usize)>,
    bytes: Option<(usize, usize)>,
}

impl Location {
    /// Path relative to the scan root. `.` identifies the root itself.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// One-based line and Unicode scalar column.
    pub fn position(&self) -> Option<(usize, usize)> {
        self.start
    }

    /// Zero-based, end-exclusive UTF-8 byte range in the original input.
    pub fn byte_range(&self) -> Option<Range<usize>> {
        self.bytes.map(|(start, end)| start..end)
    }
}

/// A contiguous part of the input's diagnostic line, captured during analysis.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Excerpt {
    text: Box<str>,
    column: usize,
    truncated: bool,
}

impl Excerpt {
    /// Source text without the line terminator.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// One-based Unicode scalar column where the excerpt starts.
    pub fn column(&self) -> usize {
        self.column
    }

    /// Whether any of the line fell outside the excerpt.
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }
}

/// One diagnostic produced by a check.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CheckDiagnostic {
    location: Location,
    rule: Cow<'static, str>,
    error_kind: Option<CheckErrorKind>,
    message: String,
    excerpt: Option<Excerpt>,
    tool: Option<&'static str>,
    invocation: Option<String>,
    target: Option<String>,
}

impl CheckDiagnostic {
    pub fn rule(&self) -> &str {
        &self.rule
    }

    /// Tool name that produced this diagnostic, when reported by `check::tools`.
    pub fn tool(&self) -> Option<&str> {
        self.tool
    }

    /// Invocation identity that produced this diagnostic, when reported by `check::tools`.
    pub fn invocation(&self) -> Option<&str> {
        self.invocation.as_deref()
    }

    /// Target identity (`package:target (kinds)`) that produced this diagnostic, when available.
    pub fn target(&self) -> Option<&str> {
        self.target.as_deref()
    }

    /// Stable diagnostic code. Violations use their rule ID.
    pub fn id(&self) -> &str {
        match self.error_kind {
            None => &self.rule,
            Some(CheckErrorKind::Discovery) => "check-discovery-error",
            Some(CheckErrorKind::Read) => "check-read-error",
            Some(CheckErrorKind::Parse) => "check-parse-error",
            Some(CheckErrorKind::Empty) => "check-empty-input",
            Some(CheckErrorKind::ToolMissing) => "check-tool-missing",
            Some(CheckErrorKind::ToolExecution) => "check-tool-execution",
            Some(CheckErrorKind::ToolMalformed) => "check-tool-malformed",
            Some(CheckErrorKind::ToolCoverage) => "check-tool-coverage",
        }
    }

    pub fn location(&self) -> &Location {
        &self.location
    }

    pub fn excerpt(&self) -> Option<&Excerpt> {
        self.excerpt.as_ref()
    }

    pub fn error_kind(&self) -> Option<CheckErrorKind> {
        self.error_kind
    }

    pub fn is_violation(&self) -> bool {
        self.error_kind.is_none()
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn action(&self) -> &'static str {
        match self.error_kind {
            None if self.rule == RULE_ID => "Verify an outcome on every successful path.",
            None if self.rule == crate::check::comments::COMMENT_POLICY_ID => {
                "Remove the comment, move it to public documentation, or configure an explicit exception."
            }
            None if self.rule == super::layers::RULE_ID => {
                "Respect the declared layer direction or add an exact scoped exception."
            }
            None => "Resolve the reported quality violation and retry.",
            Some(CheckErrorKind::Discovery) => "Provide a readable directory and retry.",
            Some(CheckErrorKind::Read) => "Restore the readable UTF-8 Rust source and retry.",
            Some(CheckErrorKind::Parse) => "Fix the Rust syntax and retry.",
            Some(CheckErrorKind::Empty) => "Choose a directory containing Rust source and retry.",
            Some(CheckErrorKind::ToolMissing) => {
                "Install the required Cargo quality tool and retry."
            }
            Some(CheckErrorKind::ToolExecution) => {
                "Resolve the tool execution or build failure and retry."
            }
            Some(CheckErrorKind::ToolMalformed) => {
                "Ensure the tool emits a complete, valid report and retry."
            }
            Some(CheckErrorKind::ToolCoverage) => {
                "Ensure all required targets and blocking rules are covered and retry."
            }
        }
    }
}

/// File-level coverage of the supported source scan.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Coverage {
    pub(in crate::check) examined: usize,
    read_errors: usize,
    parse_errors: usize,
    discovery_errors: usize,
}

impl Coverage {
    /// Files selected for the required scan, including files that failed to read or parse.
    pub fn selected(&self) -> usize {
        self.examined + self.read_errors + self.parse_errors
    }

    /// Selected files successfully read, parsed and examined.
    pub fn examined(&self) -> usize {
        self.examined
    }

    pub fn read_errors(&self) -> usize {
        self.read_errors
    }

    pub fn parse_errors(&self) -> usize {
        self.parse_errors
    }

    /// Discovery errors can make the selected file count incomplete.
    pub fn discovery_errors(&self) -> usize {
        self.discovery_errors
    }
}

#[derive(Debug)]
pub(in crate::check) struct ToolDiagnosticRecord {
    pub(in crate::check) rule: Cow<'static, str>,
    pub(in crate::check) path: PathBuf,
    pub(in crate::check) start: Option<(usize, usize)>,
    pub(in crate::check) bytes: Option<(usize, usize)>,
    pub(in crate::check) error_kind: Option<CheckErrorKind>,
    pub(in crate::check) message: String,
    pub(in crate::check) tool: &'static str,
    pub(in crate::check) invocation: Option<String>,
    pub(in crate::check) target: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub(in crate::check) struct ToolEvidenceEntry {
    pub(in crate::check) name: &'static str,
    pub(in crate::check) status: &'static str,
    pub(in crate::check) invocations: Vec<String>,
    pub(in crate::check) required_targets: Vec<String>,
    pub(in crate::check) checked_targets: Vec<String>,
    pub(in crate::check) missing_targets: Vec<String>,
}

/// Optional effective policy metadata attached to a [`CheckReport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicySummary {
    preset: &'static str,
    check_module_enabled: bool,
    blocking_rules: Vec<&'static str>,
    off_rules: Vec<&'static str>,
}

impl PolicySummary {
    pub(in crate::check) fn new(
        preset: &'static str,
        check_module_enabled: bool,
        blocking_rules: Vec<&'static str>,
        off_rules: Vec<&'static str>,
    ) -> Self {
        Self {
            preset,
            check_module_enabled,
            blocking_rules,
            off_rules,
        }
    }

    /// Effective preset name.
    #[must_use]
    pub const fn preset(&self) -> &'static str {
        self.preset
    }

    /// Whether the check module was enabled by project configuration.
    #[must_use]
    pub const fn check_module_enabled(&self) -> bool {
        self.check_module_enabled
    }

    /// Canonical IDs of blocking rules in effective scope.
    #[must_use]
    pub fn blocking_rules(&self) -> &[&'static str] {
        &self.blocking_rules
    }

    /// Canonical IDs of disabled rules.
    #[must_use]
    pub fn off_rules(&self) -> &[&'static str] {
        &self.off_rules
    }
}

/// Immutable evidence from a single run. Rendering does not access the source files.
#[derive(Debug)]
pub struct CheckReport {
    default_rule: &'static str,
    coverage: Coverage,
    diagnostics: Vec<CheckDiagnostic>,
    policy: Option<PolicySummary>,
    tool_evidence: Option<Vec<ToolEvidenceEntry>>,
}

impl CheckReport {
    pub(in crate::check) fn new() -> Self {
        Self::for_rule(RULE_ID)
    }

    pub(in crate::check) fn for_rule(default_rule: &'static str) -> Self {
        Self {
            default_rule,
            coverage: Coverage::default(),
            diagnostics: Vec::new(),
            policy: None,
            tool_evidence: None,
        }
    }

    pub(in crate::check) fn default_rule(&self) -> &'static str {
        self.default_rule
    }

    pub(in crate::check) fn with_policy(mut self, policy: PolicySummary) -> Self {
        self.policy = Some(policy);
        self
    }

    pub(in crate::check) fn disabled(policy: PolicySummary) -> Self {
        Self {
            default_rule: RULE_ID,
            coverage: Coverage::default(),
            diagnostics: Vec::new(),
            policy: Some(policy),
            tool_evidence: None,
        }
    }

    pub(in crate::check) fn new_tools() -> Self {
        Self {
            default_rule: RULE_ID,
            coverage: Coverage::default(),
            diagnostics: Vec::new(),
            policy: None,
            tool_evidence: Some(Vec::new()),
        }
    }

    pub(super) fn tool_evidence(&self) -> Option<&[ToolEvidenceEntry]> {
        self.tool_evidence.as_deref()
    }

    pub(in crate::check) fn record_tool_evidence(&mut self, entry: ToolEvidenceEntry) {
        if let Some(entries) = &mut self.tool_evidence {
            entries.push(entry);
        }
    }

    pub(in crate::check) fn record(
        &mut self,
        path: &Path,
        source: Option<(&Snapshot<'_>, Range<usize>)>,
        error_kind: Option<CheckErrorKind>,
        message: impl Into<String>,
    ) {
        self.record_for_rule(self.default_rule, path, source, error_kind, message);
    }

    pub(in crate::check) fn record_for_rule(
        &mut self,
        rule: &'static str,
        path: &Path,
        source: Option<(&Snapshot<'_>, Range<usize>)>,
        error_kind: Option<CheckErrorKind>,
        message: impl Into<String>,
    ) {
        match error_kind {
            Some(CheckErrorKind::Discovery) => self.coverage.discovery_errors += 1,
            Some(CheckErrorKind::Read) => self.coverage.read_errors += 1,
            Some(CheckErrorKind::Parse) => self.coverage.parse_errors += 1,
            _ => {}
        }
        let (start, bytes, excerpt) = source
            .and_then(|(snapshot, bytes)| snapshot.capture(bytes))
            .map_or((None, None, None), |(start, bytes, excerpt)| {
                (Some(start), Some(bytes), excerpt)
            });
        self.diagnostics.push(CheckDiagnostic {
            location: Location {
                path: path.to_owned(),
                start,
                bytes,
            },
            rule: Cow::Borrowed(rule),
            error_kind,
            message: message.into(),
            excerpt,
            tool: None,
            invocation: None,
            target: None,
        });
    }

    pub(in crate::check) fn record_tool(&mut self, record: ToolDiagnosticRecord) {
        self.diagnostics.push(CheckDiagnostic {
            location: Location {
                path: record.path,
                start: record.start,
                bytes: record.bytes,
            },
            rule: record.rule,
            error_kind: record.error_kind,
            message: record.message,
            excerpt: None,
            tool: Some(record.tool),
            invocation: record.invocation,
            target: record.target,
        });
    }

    pub(in crate::check) fn examined_file(&mut self) {
        self.coverage.examined += 1;
    }

    pub(in crate::check) fn sort_diagnostics(&mut self) {
        self.diagnostics.sort();
    }

    pub fn schema_version(&self) -> u32 {
        SCHEMA_VERSION
    }

    /// Scope resolved relative to the directory passed to [`super::check`].
    pub fn scope(&self) -> &'static str {
        "."
    }

    /// Verified source revision, when available. Filesystem scans have no revision proof.
    pub fn revision(&self) -> Option<&str> {
        None
    }

    pub fn tool(&self) -> &'static str {
        "ruvek"
    }

    pub fn tool_version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    pub fn coverage(&self) -> &Coverage {
        &self.coverage
    }

    pub fn diagnostics(&self) -> &[CheckDiagnostic] {
        &self.diagnostics
    }

    /// Effective rule policy attached to this report, when resolved through `check::profiles`.
    #[must_use]
    pub const fn policy(&self) -> Option<&PolicySummary> {
        self.policy.as_ref()
    }

    /// Whether all required inputs were discovered, read and examined.
    pub fn is_complete(&self) -> bool {
        self.diagnostics.iter().all(CheckDiagnostic::is_violation)
    }

    pub fn outcome(&self) -> CheckOutcome {
        if !self.is_complete() {
            CheckOutcome::Incomplete
        } else if self.diagnostics.is_empty() {
            CheckOutcome::Passed
        } else {
            CheckOutcome::Violation
        }
    }
}
