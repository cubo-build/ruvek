// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Normalize stable Cargo quality tool outcomes (rustfmt and Clippy) through the
//! versioned [`CheckReport`] v1 contract.
//!
//! Process exit status, target coverage, and individual diagnostic identities are kept
//! distinct. Disabled tools never start, confirmed findings are preserved even when
//! execution is incomplete, and incomplete execution always takes precedence (exit 2).

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

mod clippy;
mod format;
mod json;
mod runner;
mod workspace;

pub use clippy::{ClippyConfig, RequiredRule, RuleLevel, RuleSelection};
pub use format::FormatConfig;
pub use runner::{CommandRunner, OsCommandRunner, ToolOutput};
pub use workspace::{CargoTarget, TargetIdentity, TargetRequest};

use crate::check::report::{ToolDiagnosticRecord, ToolEvidenceEntry};
use crate::check::{CheckErrorKind, CheckOutcome, CheckReport};
use workspace::{MetadataError, WorkspaceMetadata};

/// Supported stable Cargo quality tools.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum ToolId {
    Rustfmt,
    Clippy,
}

impl ToolId {
    /// Stable wire name of the tool.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rustfmt => "rustfmt",
            Self::Clippy => "clippy",
        }
    }
}

/// Normalized status of a single tool within a check run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ToolStatus {
    Disabled,
    Passed,
    Violation,
    Incomplete,
}

impl ToolStatus {
    /// Stable wire label for this tool status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Passed => "passed",
            Self::Violation => "violation",
            Self::Incomplete => "incomplete",
        }
    }
}

/// Severity of a normalized tool diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiagnosticLevel {
    Warning,
    Error,
}

/// One normalized diagnostic preserving tool, invocation, target, rule and source identity.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct NormalizedDiagnostic {
    pub tool: ToolId,
    pub invocation_id: String,
    pub target: Option<CargoTarget>,
    pub rule: String,
    pub level: DiagnosticLevel,
    pub path: PathBuf,
    pub line: Option<usize>,
    pub column: Option<usize>,
    pub byte_range: Option<(usize, usize)>,
    pub message: String,
}

/// Reconciled Cargo target coverage for a tool run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TargetCoverage {
    pub required: BTreeSet<CargoTarget>,
    pub checked: BTreeSet<CargoTarget>,
    pub missing: BTreeSet<CargoTarget>,
}

impl TargetCoverage {
    pub(crate) fn all_checked(required: BTreeSet<CargoTarget>) -> Self {
        Self {
            checked: required.clone(),
            required,
            missing: BTreeSet::new(),
        }
    }

    /// Whether every required target was covered.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.missing.is_empty()
    }
}

/// Per-tool outcome, target coverage and normalized diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolSummary {
    pub tool: ToolId,
    pub status: ToolStatus,
    pub invocations: Vec<String>,
    pub coverage: TargetCoverage,
    pub diagnostics: Vec<NormalizedDiagnostic>,
}

/// Configuration for running stable Cargo quality tools.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ToolsConfig {
    pub format: FormatConfig,
    pub clippy: ClippyConfig,
    pub targets: TargetRequest,
    pub rules: RuleSelection,
}

/// Normalized result of running configured Cargo quality tools, backed by [`CheckReport`] v1.
#[derive(Debug)]
pub struct ToolsReport {
    report: CheckReport,
    tools: Vec<ToolSummary>,
}

impl ToolsReport {
    /// Underlying versioned [`CheckReport`] v1.
    #[must_use]
    pub fn report(&self) -> &CheckReport {
        &self.report
    }

    /// Consume this wrapper and return the versioned [`CheckReport`] v1.
    #[must_use]
    pub fn into_report(self) -> CheckReport {
        self.report
    }

    /// Overall check outcome. Incomplete execution takes precedence over violations.
    #[must_use]
    pub fn outcome(&self) -> CheckOutcome {
        self.report.outcome()
    }

    /// Standard Ruvek CLI exit code: `0` passed, `1` violation, `2` incomplete.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self.outcome() {
            CheckOutcome::Passed => 0,
            CheckOutcome::Violation => 1,
            _ => 2,
        }
    }

    /// Per-tool summaries in deterministic order (`rustfmt`, then `clippy`).
    #[must_use]
    pub fn tools(&self) -> &[ToolSummary] {
        &self.tools
    }
}

#[derive(Debug)]
pub(crate) struct ToolIssue {
    pub(crate) error_kind: CheckErrorKind,
    pub(crate) rule: String,
    pub(crate) path: PathBuf,
    pub(crate) message: String,
}

#[derive(Debug)]
pub(crate) struct ToolRunResult {
    pub(crate) tool: ToolId,
    pub(crate) status: ToolStatus,
    pub(crate) invocations: Vec<String>,
    pub(crate) coverage: TargetCoverage,
    pub(crate) diagnostics: Vec<NormalizedDiagnostic>,
    pub(crate) issues: Vec<ToolIssue>,
}

impl ToolRunResult {
    pub(crate) fn disabled(tool: ToolId) -> Self {
        Self {
            tool,
            status: ToolStatus::Disabled,
            invocations: Vec::new(),
            coverage: TargetCoverage::default(),
            diagnostics: Vec::new(),
            issues: Vec::new(),
        }
    }

    pub(crate) fn new(tool: ToolId, required: BTreeSet<CargoTarget>) -> Self {
        Self {
            tool,
            status: ToolStatus::Incomplete,
            invocations: Vec::new(),
            coverage: TargetCoverage {
                missing: required.clone(),
                required,
                checked: BTreeSet::new(),
            },
            diagnostics: Vec::new(),
            issues: Vec::new(),
        }
    }
}

/// Run enabled stable Cargo quality tools in `root` using the OS process runner.
#[must_use]
pub fn check_tools(root: &Path, config: &ToolsConfig) -> ToolsReport {
    check_tools_with_runner(root, config, &OsCommandRunner)
}

/// Run enabled stable Cargo quality tools in `root` with a custom [`CommandRunner`].
#[must_use]
pub fn check_tools_with_runner(
    root: &Path,
    config: &ToolsConfig,
    runner: &dyn CommandRunner,
) -> ToolsReport {
    let mut report = CheckReport::new_tools();
    let mut tools = Vec::new();

    if !config.format.enabled && !config.clippy.enabled {
        let disabled_fmt = ToolRunResult::disabled(ToolId::Rustfmt);
        let disabled_clippy = ToolRunResult::disabled(ToolId::Clippy);
        record_into_report(&mut report, &disabled_fmt);
        record_into_report(&mut report, &disabled_clippy);
        tools.push(into_summary(disabled_fmt));
        tools.push(into_summary(disabled_clippy));
        return ToolsReport { report, tools };
    }

    let format_probe = if config.format.enabled {
        Some(format::probe_rustfmt(root, runner))
    } else {
        None
    };
    let clippy_probe = if config.clippy.enabled {
        Some(clippy::probe_clippy(root, runner))
    } else {
        None
    };

    let any_tool_ready =
        matches!(format_probe, Some(Ok(true))) || matches!(clippy_probe, Some(Ok(true)));

    let workspace = if any_tool_ready {
        Some(WorkspaceMetadata::load(root, &config.targets, runner))
    } else {
        None
    };
    let metadata_ref = workspace.as_ref().and_then(|res| res.as_ref().ok());

    if let Some(Err(error)) = &workspace {
        let (error_kind, message) = match error {
            MetadataError::Missing(msg) => (CheckErrorKind::ToolMissing, msg.clone()),
            MetadataError::Spawn(msg) | MetadataError::Failed(msg) => {
                (CheckErrorKind::ToolExecution, msg.clone())
            }
            MetadataError::Malformed(msg) => (CheckErrorKind::ToolMalformed, msg.clone()),
        };
        report.record_tool(ToolDiagnosticRecord {
            rule: Cow::Borrowed("cargo-metadata"),
            path: PathBuf::from("Cargo.toml"),
            start: None,
            bytes: None,
            error_kind: Some(error_kind),
            message,
            tool: "cargo",
            invocation: None,
            target: None,
        });
    }

    let format_result = match format_probe {
        None => ToolRunResult::disabled(ToolId::Rustfmt),
        Some(probe) => {
            format::run_format_probed(root, probe, &config.targets, metadata_ref, runner)
        }
    };
    record_into_report(&mut report, &format_result);
    tools.push(into_summary(format_result));

    let clippy_result = match clippy_probe {
        None => ToolRunResult::disabled(ToolId::Clippy),
        Some(Ok(true)) => {
            if let Some(metadata) = metadata_ref {
                clippy::run_clippy_probed(root, &config.targets, &config.rules, metadata, runner)
            } else {
                ToolRunResult::new(ToolId::Clippy, BTreeSet::new())
            }
        }
        Some(probe) => clippy::probe_failure(probe),
    };
    record_into_report(&mut report, &clippy_result);
    tools.push(into_summary(clippy_result));

    report.sort_diagnostics();
    ToolsReport { report, tools }
}

fn format_target_label(target: &CargoTarget) -> String {
    let kinds = target.kinds.join("+");
    if target.package_name.is_empty() {
        format!("{} ({kinds})", target.name)
    } else {
        format!("{}:{} ({kinds})", target.package_name, target.name)
    }
}

fn record_into_report(report: &mut CheckReport, result: &ToolRunResult) {
    report.record_tool_evidence(ToolEvidenceEntry {
        name: result.tool.as_str(),
        status: result.status.as_str(),
        invocations: result.invocations.clone(),
        required_targets: result
            .coverage
            .required
            .iter()
            .map(format_target_label)
            .collect(),
        checked_targets: result
            .coverage
            .checked
            .iter()
            .map(format_target_label)
            .collect(),
        missing_targets: result
            .coverage
            .missing
            .iter()
            .map(format_target_label)
            .collect(),
    });
    for diagnostic in &result.diagnostics {
        if diagnostic.level == DiagnosticLevel::Error {
            let start = match (diagnostic.line, diagnostic.column) {
                (Some(line), Some(column)) => Some((line, column)),
                _ => None,
            };
            report.record_tool(ToolDiagnosticRecord {
                rule: Cow::Owned(diagnostic.rule.clone()),
                path: diagnostic.path.clone(),
                start,
                bytes: diagnostic.byte_range,
                error_kind: None,
                message: diagnostic.message.clone(),
                tool: diagnostic.tool.as_str(),
                invocation: Some(diagnostic.invocation_id.clone()),
                target: diagnostic.target.as_ref().map(format_target_label),
            });
        }
    }
    let fallback_invocation = if result.invocations.len() == 1 {
        Some(result.invocations[0].clone())
    } else {
        None
    };
    for issue in &result.issues {
        report.record_tool(ToolDiagnosticRecord {
            rule: Cow::Owned(issue.rule.clone()),
            path: issue.path.clone(),
            start: None,
            bytes: None,
            error_kind: Some(issue.error_kind),
            message: issue.message.clone(),
            tool: result.tool.as_str(),
            invocation: fallback_invocation.clone(),
            target: None,
        });
    }
}

fn into_summary(result: ToolRunResult) -> ToolSummary {
    ToolSummary {
        tool: result.tool,
        status: result.status,
        invocations: result.invocations,
        coverage: result.coverage,
        diagnostics: result.diagnostics,
    }
}

pub(crate) fn normalize_path(raw: &str, workspace_root: &Path, root: &Path) -> PathBuf {
    let path = Path::new(raw);
    let stripped = if path.has_root() {
        path.strip_prefix(workspace_root)
            .ok()
            .or_else(|| path.strip_prefix(root).ok())
            .or_else(|| {
                let canonical = fs::canonicalize(root).ok()?;
                path.strip_prefix(canonical).ok()
            })
            .unwrap_or(path)
    } else {
        path
    };
    stripped
        .strip_prefix("./")
        .unwrap_or(stripped)
        .to_path_buf()
}

#[cfg(test)]
mod clippy_tests;
#[cfg(test)]
mod tests;
