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
pub(in crate::check) mod json;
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
    #[cfg(test)]
    pub(crate) checked_slots: BTreeSet<clippy::SlotKey>,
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
    pub(crate) invocation_id: Option<String>,
    pub(crate) target: Option<CargoTarget>,
}

impl ToolIssue {
    pub(crate) fn new(
        error_kind: CheckErrorKind,
        rule: impl Into<String>,
        path: PathBuf,
        message: impl Into<String>,
    ) -> Self {
        Self {
            error_kind,
            rule: rule.into(),
            path,
            message: message.into(),
            invocation_id: None,
            target: None,
        }
    }

    pub(crate) fn with_invocation(mut self, invocation_id: impl Into<String>) -> Self {
        self.invocation_id = Some(invocation_id.into());
        self
    }

    pub(crate) fn with_opt_invocation(mut self, invocation_id: Option<String>) -> Self {
        self.invocation_id = invocation_id;
        self
    }

    pub(crate) fn with_opt_target(mut self, target: Option<CargoTarget>) -> Self {
        self.target = target;
        self
    }
}

#[derive(Debug)]
pub(crate) struct ToolRunResult {
    pub(crate) tool: ToolId,
    pub(crate) status: ToolStatus,
    pub(crate) invocations: Vec<String>,
    pub(crate) coverage: TargetCoverage,
    pub(crate) diagnostics: Vec<NormalizedDiagnostic>,
    pub(crate) issues: Vec<ToolIssue>,
    #[cfg(test)]
    pub(crate) checked_slots: BTreeSet<clippy::SlotKey>,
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
            #[cfg(test)]
            checked_slots: BTreeSet::new(),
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
            #[cfg(test)]
            checked_slots: BTreeSet::new(),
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
        matches!(format_probe, Some(Ok(true))) || matches!(clippy_probe, Some(Ok(Some(_))));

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
        Some(Ok(true)) => {
            if let Some(metadata) = metadata_ref {
                format::run_format_probed(root, &config.targets, metadata, runner)
            } else {
                ToolRunResult::new(ToolId::Rustfmt, BTreeSet::new())
            }
        }
        Some(probe) => format::probe_failure(probe),
    };
    record_into_report(&mut report, &format_result);
    tools.push(into_summary(format_result));

    let clippy_result = match clippy_probe {
        None => ToolRunResult::disabled(ToolId::Clippy),
        Some(Ok(Some(version_stdout))) => {
            if let Some(metadata) = metadata_ref {
                clippy::run_clippy_probed(
                    root,
                    &config.targets,
                    &config.rules,
                    metadata,
                    &version_stdout,
                    runner,
                )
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
    for issue in &result.issues {
        report.record_tool(ToolDiagnosticRecord {
            rule: Cow::Owned(issue.rule.clone()),
            path: issue.path.clone(),
            start: None,
            bytes: None,
            error_kind: Some(issue.error_kind),
            message: issue.message.clone(),
            tool: result.tool.as_str(),
            invocation: issue.invocation_id.clone(),
            target: issue.target.as_ref().map(format_target_label),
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
        #[cfg(test)]
        checked_slots: result.checked_slots,
    }
}

pub(crate) fn normalize_path_with_roots(
    raw: &str,
    workspace_roots: &[&Path],
    root: &Path,
) -> PathBuf {
    let raw_unverbatim = strip_windows_verbatim(raw);
    let path = Path::new(raw);
    let unverbatim_path = Path::new(raw_unverbatim.as_ref());

    let stripped = if path.has_root() || unverbatim_path.has_root() {
        let mut candidates: Vec<PathBuf> = workspace_roots
            .iter()
            .copied()
            .map(Path::to_path_buf)
            .collect();
        candidates.push(root.to_path_buf());
        if let Ok(canonical) = fs::canonicalize(root) {
            candidates.push(canonical);
        }
        if !root.has_root()
            && !root.is_absolute()
            && let Ok(cwd) = std::env::current_dir()
        {
            let joined = cwd.join(root);
            if let Ok(canonical) = fs::canonicalize(&joined) {
                candidates.push(canonical);
            }
            candidates.push(joined);
        }

        candidates
            .iter()
            .find_map(|base| strip_base_prefix(path, unverbatim_path, base))
            .unwrap_or_else(|| unverbatim_path.to_path_buf())
    } else {
        path.to_path_buf()
    };

    let cleaned: PathBuf = stripped
        .components()
        .filter(|component| *component != std::path::Component::CurDir)
        .collect();
    if cleaned.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        cleaned
    }
}

fn strip_base_prefix(path: &Path, unverbatim_path: &Path, base: &Path) -> Option<PathBuf> {
    if let Ok(rel) = path.strip_prefix(base) {
        return Some(rel.to_path_buf());
    }
    let base_text = base.to_string_lossy();
    let base_unverbatim = strip_windows_verbatim(&base_text);
    let base_clean = Path::new(base_unverbatim.as_ref());
    unverbatim_path
        .strip_prefix(base_clean)
        .ok()
        .or_else(|| path.strip_prefix(base_clean).ok())
        .map(Path::to_path_buf)
}

fn strip_windows_verbatim(text: &str) -> Cow<'_, str> {
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        Cow::Owned(format!(r"\\{rest}"))
    } else if let Some(rest) = text.strip_prefix(r"\\?\")
        && rest.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && rest.as_bytes().get(1) == Some(&b':')
    {
        Cow::Borrowed(rest)
    } else {
        Cow::Borrowed(text)
    }
}

pub(crate) fn is_stderr_warning_header(trimmed: &str) -> bool {
    trimmed.starts_with("Warning:")
        || trimmed.starts_with("warning:")
        || trimmed.starts_with("warning[")
}

pub(crate) fn is_stderr_warning_continuation(raw_line: &str, trimmed: &str) -> bool {
    if is_explicit_stderr_error(trimmed) {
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

fn is_explicit_stderr_error(trimmed: &str) -> bool {
    trimmed.starts_with("error:")
        || trimmed.starts_with("error[")
        || trimmed.starts_with("Error:")
        || trimmed.starts_with("Error ")
        || trimmed.starts_with("fatal:")
        || trimmed.starts_with("panicked at")
        || (trimmed.starts_with("thread '") && trimmed.contains("panicked"))
}

fn is_numbered_gutter_line(trimmed: &str) -> bool {
    let Some((left, _)) = trimmed.split_once('|') else {
        return false;
    };
    let digits = left.trim_end_matches(' ');
    !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod clippy_tests;
#[cfg(test)]
mod tests;
