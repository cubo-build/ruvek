// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;
use std::fmt::Write as _;

use super::UpgradeError;
use super::json::{JsonValue, Quoted, parse_json};

/// Legacy synthetic check report format version accepted by the migrator.
pub const LEGACY_REPORT_VERSION: u32 = 0;

/// Current documented check report schema version (`ruvek::check::SCHEMA_VERSION`).
pub const CURRENT_REPORT_VERSION: u32 = 1;

/// Schema version of a parsed check report fixture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ReportSchemaVersion {
    /// Synthetic legacy report format (`format_version: 0`).
    V0,
    /// Documented current report schema (`schema_version: 1`).
    V1,
}

impl ReportSchemaVersion {
    /// Numeric schema version identifier.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::V0 => LEGACY_REPORT_VERSION,
            Self::V1 => CURRENT_REPORT_VERSION,
        }
    }
}

/// File-level coverage counts preserved across report schema versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReportCoverage {
    selected: u64,
    examined: u64,
    read_errors: u64,
    parse_errors: u64,
    discovery_errors: u64,
}

impl ReportCoverage {
    /// Total files selected for the scan.
    #[must_use]
    pub const fn selected(&self) -> u64 {
        self.selected
    }

    /// Files successfully read, parsed, and examined.
    #[must_use]
    pub const fn examined(&self) -> u64 {
        self.examined
    }

    /// Files that failed to read.
    #[must_use]
    pub const fn read_errors(&self) -> u64 {
        self.read_errors
    }

    /// Files that failed to parse.
    #[must_use]
    pub const fn parse_errors(&self) -> u64 {
        self.parse_errors
    }

    /// Directory walk or discovery errors.
    #[must_use]
    pub const fn discovery_errors(&self) -> u64 {
        self.discovery_errors
    }
}

/// Source position preserved for a migrated or parsed diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReportPosition {
    line: u64,
    column: u64,
    byte_range: Option<(u64, u64)>,
}

impl ReportPosition {
    pub(crate) const fn new(line: u64, column: u64, byte_range: Option<(u64, u64)>) -> Self {
        Self {
            line,
            column,
            byte_range,
        }
    }

    /// One-based line number.
    #[must_use]
    pub const fn line(&self) -> u64 {
        self.line
    }

    /// One-based Unicode scalar column.
    #[must_use]
    pub const fn column(&self) -> u64 {
        self.column
    }

    /// Zero-based UTF-8 byte start offset, or `None` when byte offsets were `null`.
    #[must_use]
    pub const fn byte_start(&self) -> Option<u64> {
        match self.byte_range {
            Some((start, _)) => Some(start),
            None => None,
        }
    }

    /// Zero-based exclusive UTF-8 byte end offset, or `None` when byte offsets were `null`.
    #[must_use]
    pub const fn byte_end(&self) -> Option<u64> {
        match self.byte_range {
            Some((_, end)) => Some(end),
            None => None,
        }
    }
}

/// Bounded source excerpt preserved for a migrated or parsed diagnostic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportExcerpt {
    text: String,
    column: u64,
    truncated: bool,
}

impl ReportExcerpt {
    pub(crate) const fn new(text: String, column: u64, truncated: bool) -> Self {
        Self {
            text,
            column,
            truncated,
        }
    }

    /// Excerpt line text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// One-based starting column.
    #[must_use]
    pub const fn column(&self) -> u64 {
        self.column
    }

    /// Whether the excerpt was truncated.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }
}

/// One normalized finding preserved across report schema versions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportFinding {
    id: String,
    rule: String,
    status: String,
    message: String,
    action: String,
    error_category: Option<String>,
    path: String,
    position: Option<ReportPosition>,
    excerpt: Option<ReportExcerpt>,
    tool: Option<String>,
    invocation: Option<String>,
    target: Option<String>,
}

impl ReportFinding {
    /// Stable diagnostic identifier.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Rule identifier.
    #[must_use]
    pub fn rule(&self) -> &str {
        &self.rule
    }

    /// Diagnostic status (`violation` or `incomplete`).
    #[must_use]
    pub fn status(&self) -> &str {
        &self.status
    }

    /// Human-readable diagnostic message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Suggested corrective action.
    #[must_use]
    pub fn action(&self) -> &str {
        &self.action
    }

    /// Optional error category (`discovery`, `read`, `parse`, `empty`, `tool_missing`,
    /// `tool_execution`, `tool_malformed`, or `tool_coverage`).
    #[must_use]
    pub fn error_category(&self) -> Option<&str> {
        self.error_category.as_deref()
    }

    /// Relative file path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Optional line/column/byte position.
    #[must_use]
    pub const fn position(&self) -> Option<ReportPosition> {
        self.position
    }

    /// Optional bounded source excerpt.
    #[must_use]
    pub fn excerpt(&self) -> Option<&ReportExcerpt> {
        self.excerpt.as_ref()
    }

    /// Optional Cargo quality tool name that produced this diagnostic.
    #[must_use]
    pub fn tool(&self) -> Option<&str> {
        self.tool.as_deref()
    }

    /// Optional invocation identifier that produced this diagnostic.
    #[must_use]
    pub fn invocation(&self) -> Option<&str> {
        self.invocation.as_deref()
    }

    /// Optional target label (`package:target (kinds)`) that produced this diagnostic.
    #[must_use]
    pub fn target(&self) -> Option<&str> {
        self.target.as_deref()
    }
}

/// Effective policy metadata preserved across report schema versions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportPolicy {
    preset: String,
    check_module: bool,
    blocking: Vec<String>,
    off: Vec<String>,
}

impl ReportPolicy {
    pub(crate) const fn new(
        preset: String,
        check_module: bool,
        blocking: Vec<String>,
        off: Vec<String>,
    ) -> Self {
        Self {
            preset,
            check_module,
            blocking,
            off,
        }
    }

    /// Effective preset name.
    #[must_use]
    pub fn preset(&self) -> &str {
        &self.preset
    }

    /// Whether the check module was enabled.
    #[must_use]
    pub const fn check_module_enabled(&self) -> bool {
        self.check_module
    }

    /// Canonical IDs of blocking rules.
    #[must_use]
    pub fn blocking_rules(&self) -> &[String] {
        &self.blocking
    }

    /// Canonical IDs of disabled rules.
    #[must_use]
    pub fn off_rules(&self) -> &[String] {
        &self.off
    }
}

/// Reconciled required/checked/missing Cargo target coverage for one quality tool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportToolCoverage {
    required: Vec<String>,
    checked: Vec<String>,
    missing: Vec<String>,
}

impl ReportToolCoverage {
    pub(crate) const fn new(
        required: Vec<String>,
        checked: Vec<String>,
        missing: Vec<String>,
    ) -> Self {
        Self {
            required,
            checked,
            missing,
        }
    }

    /// Required target labels in report order.
    #[must_use]
    pub fn required_targets(&self) -> &[String] {
        &self.required
    }

    /// Checked target labels in report order.
    #[must_use]
    pub fn checked_targets(&self) -> &[String] {
        &self.checked
    }

    /// Missing target labels in report order.
    #[must_use]
    pub fn missing_targets(&self) -> &[String] {
        &self.missing
    }
}

/// Execution and target-coverage evidence for one Cargo quality tool (`tools[]` in schema v1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportToolSummary {
    name: String,
    status: String,
    invocations: Vec<String>,
    coverage: ReportToolCoverage,
}

impl ReportToolSummary {
    pub(crate) const fn new(
        name: String,
        status: String,
        invocations: Vec<String>,
        coverage: ReportToolCoverage,
    ) -> Self {
        Self {
            name,
            status,
            invocations,
            coverage,
        }
    }

    /// Stable quality tool wire name (`rustfmt` or `clippy`).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Normalized tool status (`disabled`, `passed`, `violation`, or `incomplete`).
    #[must_use]
    pub fn status(&self) -> &str {
        &self.status
    }

    /// Invocation identifiers recorded for this tool run.
    #[must_use]
    pub fn invocations(&self) -> &[String] {
        &self.invocations
    }

    /// Reconciled Cargo target coverage for this tool run.
    #[must_use]
    pub const fn coverage(&self) -> &ReportToolCoverage {
        &self.coverage
    }
}

/// Normalized, schema-v1 summary of a check report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportSummary {
    schema_version: u32,
    scope: String,
    revision: String,
    tool_name: String,
    tool_version: String,
    outcome: String,
    complete: bool,
    coverage: ReportCoverage,
    findings: Vec<ReportFinding>,
    policy: Option<ReportPolicy>,
    tools: Option<Vec<ReportToolSummary>>,
}

impl ReportSummary {
    /// Documented target schema version (`1`).
    #[must_use]
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Scan scope preserved from the source report.
    #[must_use]
    pub fn scope(&self) -> &str {
        &self.scope
    }

    /// Revision provenance (`unavailable` when absent).
    #[must_use]
    pub fn revision(&self) -> &str {
        &self.revision
    }

    /// Tool name recorded in the report.
    #[must_use]
    pub fn tool_name(&self) -> &str {
        &self.tool_name
    }

    /// Tool version recorded in the report.
    #[must_use]
    pub fn tool_version(&self) -> &str {
        &self.tool_version
    }

    /// Overall outcome (`passed`, `violation`, or `incomplete`).
    #[must_use]
    pub fn outcome(&self) -> &str {
        &self.outcome
    }

    /// Whether all required inputs were discovered, read, and examined.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.complete
    }

    /// File-level coverage counters.
    #[must_use]
    pub const fn coverage(&self) -> &ReportCoverage {
        &self.coverage
    }

    /// Ordered diagnostics/findings preserved by the migration.
    #[must_use]
    pub fn findings(&self) -> &[ReportFinding] {
        &self.findings
    }

    /// Optional effective policy metadata.
    #[must_use]
    pub fn policy(&self) -> Option<&ReportPolicy> {
        self.policy.as_ref()
    }

    /// Optional per-tool execution and target coverage summaries (`tools` in schema v1).
    #[must_use]
    pub fn tools(&self) -> Option<&[ReportToolSummary]> {
        self.tools.as_deref()
    }
}

/// Result of migrating or validating a check report JSON document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigratedReport {
    source_version: ReportSchemaVersion,
    summary: ReportSummary,
    rendered_json: String,
}

impl MigratedReport {
    /// Schema version detected in the input document.
    #[must_use]
    pub const fn source_version(&self) -> ReportSchemaVersion {
        self.source_version
    }

    /// Target schema version (always [`ReportSchemaVersion::V1`]).
    #[must_use]
    pub const fn target_version(&self) -> ReportSchemaVersion {
        ReportSchemaVersion::V1
    }

    /// Whether a schema migration was required (`source_version != V1`).
    #[must_use]
    pub const fn changed(&self) -> bool {
        !matches!(self.source_version, ReportSchemaVersion::V1)
    }

    /// Normalized summary preserving scope, findings, completion, and policy.
    #[must_use]
    pub const fn summary(&self) -> &ReportSummary {
        &self.summary
    }

    /// Target JSON text (unchanged input when already at v1, documented schema v1 JSON when upgraded).
    #[must_use]
    pub fn rendered_json(&self) -> &str {
        &self.rendered_json
    }
}

/// Migrates a synthetic v0 report JSON or validates a documented v1 report JSON.
///
/// This is the direct in-memory conversion entry point for downstream contract
/// verification (such as CLI contract replays) that need to upgrade a previous
/// report fixture and verify preserved scope, findings, and completion.
///
/// # Errors
///
/// Returns an [`UpgradeError`] when the input is malformed JSON, declares an
/// unknown or missing schema version, contains unknown or inconsistent fields,
/// or carries lossy fields (such as advisory warnings or report suppressions).
pub fn migrate_report_str(input: &str) -> Result<MigratedReport, UpgradeError> {
    let root = parse_json(input).map_err(|message| UpgradeError::Syntax {
        artifact: "report",
        message,
    })?;
    let entries = root.as_object().ok_or_else(|| UpgradeError::InvalidValue {
        artifact: "report",
        field: "$".to_owned(),
        expected: "a JSON object",
    })?;
    ensure_unique_keys(entries, "$")?;

    let schema_ver = lookup(entries, "schema_version");
    let format_ver = lookup(entries, "format_version");

    match (format_ver, schema_ver) {
        (Some(_), Some(_)) => Err(UpgradeError::DuplicateField {
            artifact: "report",
            field: "schema_version".to_owned(),
        }),
        (None, None) => Err(UpgradeError::UnknownVersion {
            artifact: "report",
            found: None,
        }),
        (None, Some(val)) => {
            let ver = val.as_u64().ok_or_else(|| UpgradeError::InvalidValue {
                artifact: "report",
                field: "schema_version".to_owned(),
                expected: "a non-negative integer",
            })?;
            if ver != u64::from(CURRENT_REPORT_VERSION) {
                return Err(UpgradeError::UnknownVersion {
                    artifact: "report",
                    found: Some(ver),
                });
            }
            let summary = parse_v1_report(entries)?;
            Ok(MigratedReport {
                source_version: ReportSchemaVersion::V1,
                summary,
                rendered_json: input.to_owned(),
            })
        }
        (Some(val), None) => {
            let ver = val.as_u64().ok_or_else(|| UpgradeError::InvalidValue {
                artifact: "report",
                field: "format_version".to_owned(),
                expected: "a non-negative integer",
            })?;
            if ver != u64::from(LEGACY_REPORT_VERSION) {
                return Err(UpgradeError::UnknownVersion {
                    artifact: "report",
                    found: Some(ver),
                });
            }
            let summary = parse_v0_report(entries)?;
            let rendered_json = render_v1_json(&summary);
            // Round-trip check guarantees rendered JSON strictly conforms to v1.
            let reparsed = parse_json(&rendered_json).map_err(|message| UpgradeError::Syntax {
                artifact: "report",
                message,
            })?;
            let reparsed_entries =
                reparsed
                    .as_object()
                    .ok_or_else(|| UpgradeError::InvalidValue {
                        artifact: "report",
                        field: "$".to_owned(),
                        expected: "a JSON object",
                    })?;
            let verified = parse_v1_report(reparsed_entries)?;
            Ok(MigratedReport {
                source_version: ReportSchemaVersion::V0,
                summary: verified,
                rendered_json,
            })
        }
    }
}

fn parse_v0_report(entries: &[(String, JsonValue)]) -> Result<ReportSummary, UpgradeError> {
    if let Some(suppressions) = lookup(entries, "suppressions") {
        let items = suppressions
            .as_array()
            .ok_or_else(|| UpgradeError::InvalidValue {
                artifact: "report",
                field: "suppressions".to_owned(),
                expected: "an array",
            })?;
        if !items.is_empty() {
            return Err(UpgradeError::LossyConversion {
                artifact: "report",
                field: "suppressions".to_owned(),
                reason: "schema v1 has no report-level suppressions field",
            });
        }
    }

    reject_unknown_keys(
        entries,
        &[
            "format_version",
            "root",
            "commit",
            "runner",
            "status",
            "completed",
            "files",
            "findings",
            "profile",
            "suppressions",
        ],
        "",
    )?;

    let scope = req_str(entries, "root")?.to_owned();
    let revision = match req_field(entries, "commit")? {
        JsonValue::Null => "unavailable".to_owned(),
        JsonValue::String(rev) if !rev.is_empty() => rev.clone(),
        _ => {
            return Err(UpgradeError::InvalidValue {
                artifact: "report",
                field: "commit".to_owned(),
                expected: "a non-empty string or null",
            });
        }
    };

    let runner = req_obj(entries, "runner")?;
    ensure_unique_keys(runner, "runner")?;
    reject_unknown_keys(runner, &["name", "version"], "runner.")?;
    let tool_name = req_str_in(runner, "name", "runner.name")?.to_owned();
    let tool_version = req_str_in(runner, "version", "runner.version")?.to_owned();

    let raw_status = req_str(entries, "status")?;
    let outcome = match raw_status {
        "passed" => "passed".to_owned(),
        "failed" => "violation".to_owned(),
        "incomplete" => "incomplete".to_owned(),
        "warning" | "advisory" => {
            return Err(UpgradeError::LossyConversion {
                artifact: "report",
                field: "status".to_owned(),
                reason: "schema v1 outcomes are `passed`, `violation`, or `incomplete`; advisory status would be lost",
            });
        }
        _ => {
            return Err(UpgradeError::InvalidValue {
                artifact: "report",
                field: "status".to_owned(),
                expected: "one of `passed`, `failed`, or `incomplete`",
            });
        }
    };
    let complete = req_bool(entries, "completed")?;

    let files = req_obj(entries, "files")?;
    ensure_unique_keys(files, "files")?;
    reject_unknown_keys(
        files,
        &[
            "total",
            "checked",
            "read_failures",
            "parse_failures",
            "walk_failures",
        ],
        "files.",
    )?;
    let coverage = ReportCoverage {
        selected: req_u64_in(files, "total", "files.total")?,
        examined: req_u64_in(files, "checked", "files.checked")?,
        read_errors: req_u64_in(files, "read_failures", "files.read_failures")?,
        parse_errors: req_u64_in(files, "parse_failures", "files.parse_failures")?,
        discovery_errors: req_u64_in(files, "walk_failures", "files.walk_failures")?,
    };
    validate_coverage(coverage)?;

    let raw_findings = req_array(entries, "findings")?;
    let mut findings = Vec::with_capacity(raw_findings.len());
    for (index, item) in raw_findings.iter().enumerate() {
        findings.push(parse_v0_finding(item, index)?);
    }

    validate_outcome_and_completion(&outcome, complete, coverage, &findings)?;

    let policy = match lookup(entries, "profile") {
        None | Some(JsonValue::Null) => None,
        Some(val) => Some(parse_v0_policy(val)?),
    };

    Ok(ReportSummary {
        schema_version: CURRENT_REPORT_VERSION,
        scope,
        revision,
        tool_name,
        tool_version,
        outcome,
        complete,
        coverage,
        findings,
        policy,
        tools: None,
    })
}

fn parse_v0_finding(value: &JsonValue, index: usize) -> Result<ReportFinding, UpgradeError> {
    let prefix = format!("findings[{index}].");
    let obj = value
        .as_object()
        .ok_or_else(|| UpgradeError::InvalidValue {
            artifact: "report",
            field: format!("findings[{index}]"),
            expected: "a JSON object",
        })?;
    ensure_unique_keys(obj, &format!("findings[{index}]"))?;
    if let Some(advisory) = lookup(obj, "advisory") {
        let is_advisory = advisory
            .as_bool()
            .ok_or_else(|| UpgradeError::InvalidValue {
                artifact: "report",
                field: format!("{prefix}advisory"),
                expected: "a boolean",
            })?;
        if is_advisory {
            return Err(UpgradeError::LossyConversion {
                artifact: "report",
                field: format!("{prefix}advisory"),
                reason: "schema v1 diagnostics do not support advisory-only findings",
            });
        }
    }
    reject_unknown_keys(
        obj,
        &[
            "code",
            "rule_id",
            "kind",
            "summary",
            "hint",
            "error_kind",
            "file",
            "span",
            "snippet",
            "advisory",
        ],
        &prefix,
    )?;

    let id = req_str_in(obj, "code", &format!("{prefix}code"))?.to_owned();
    let rule = req_str_in(obj, "rule_id", &format!("{prefix}rule_id"))?.to_owned();
    let raw_kind = req_str_in(obj, "kind", &format!("{prefix}kind"))?;
    let status = match raw_kind {
        "violation" | "incomplete" => raw_kind.to_owned(),
        "warning" | "advisory" => {
            return Err(UpgradeError::LossyConversion {
                artifact: "report",
                field: format!("{prefix}kind"),
                reason: "schema v1 diagnostics model only `violation` and `incomplete`",
            });
        }
        _ => {
            return Err(UpgradeError::InvalidValue {
                artifact: "report",
                field: format!("{prefix}kind"),
                expected: "one of `violation` or `incomplete`",
            });
        }
    };
    let message = req_str_in(obj, "summary", &format!("{prefix}summary"))?.to_owned();
    let action = req_str_in(obj, "hint", &format!("{prefix}hint"))?.to_owned();
    let error_category = parse_error_category(
        req_field_in(obj, "error_kind", &format!("{prefix}error_kind"))?,
        &format!("{prefix}error_kind"),
    )?;
    validate_finding_status_and_error(&status, error_category.as_deref(), &prefix)?;

    let path = req_str_in(obj, "file", &format!("{prefix}file"))?.to_owned();
    let position = match req_field_in(obj, "span", &format!("{prefix}span"))? {
        JsonValue::Null => None,
        other => {
            let span = other
                .as_object()
                .ok_or_else(|| UpgradeError::InvalidValue {
                    artifact: "report",
                    field: format!("{prefix}span"),
                    expected: "a JSON object or null",
                })?;
            let sp = format!("{prefix}span.");
            ensure_unique_keys(span, &format!("{prefix}span"))?;
            reject_unknown_keys(span, &["line", "column", "start", "end"], &sp)?;
            let byte_range = parse_nullable_byte_pair(span, "start", "end", &sp)?;
            Some(ReportPosition::new(
                req_u64_in(span, "line", &format!("{sp}line"))?,
                req_u64_in(span, "column", &format!("{sp}column"))?,
                byte_range,
            ))
        }
    };
    let excerpt = match req_field_in(obj, "snippet", &format!("{prefix}snippet"))? {
        JsonValue::Null => None,
        other => {
            let snip = other
                .as_object()
                .ok_or_else(|| UpgradeError::InvalidValue {
                    artifact: "report",
                    field: format!("{prefix}snippet"),
                    expected: "a JSON object or null",
                })?;
            let sn = format!("{prefix}snippet.");
            ensure_unique_keys(snip, &format!("{prefix}snippet"))?;
            reject_unknown_keys(snip, &["line_text", "start_col", "clipped"], &sn)?;
            Some(ReportExcerpt::new(
                req_str_in(snip, "line_text", &format!("{sn}line_text"))?.to_owned(),
                req_u64_in(snip, "start_col", &format!("{sn}start_col"))?,
                req_bool_in(snip, "clipped", &format!("{sn}clipped"))?,
            ))
        }
    };

    Ok(ReportFinding {
        id,
        rule,
        status,
        message,
        action,
        error_category,
        path,
        position,
        excerpt,
        tool: None,
        invocation: None,
        target: None,
    })
}

fn parse_v0_policy(value: &JsonValue) -> Result<ReportPolicy, UpgradeError> {
    let obj = value
        .as_object()
        .ok_or_else(|| UpgradeError::InvalidValue {
            artifact: "report",
            field: "profile".to_owned(),
            expected: "a JSON object",
        })?;
    ensure_unique_keys(obj, "profile")?;
    reject_unknown_keys(
        obj,
        &["name", "enabled", "active_rules", "disabled_rules"],
        "profile.",
    )?;
    Ok(ReportPolicy {
        preset: req_str_in(obj, "name", "profile.name")?.to_owned(),
        check_module: req_bool_in(obj, "enabled", "profile.enabled")?,
        blocking: req_str_array(obj, "active_rules", "profile.active_rules")?,
        off: req_str_array(obj, "disabled_rules", "profile.disabled_rules")?,
    })
}

fn parse_v1_report(entries: &[(String, JsonValue)]) -> Result<ReportSummary, UpgradeError> {
    reject_unknown_keys(
        entries,
        &[
            "schema_version",
            "scope",
            "revision",
            "tool",
            "outcome",
            "complete",
            "coverage",
            "diagnostics",
            "policy",
            "tools",
        ],
        "",
    )?;

    let scope = req_str(entries, "scope")?.to_owned();
    let revision = req_str(entries, "revision")?.to_owned();

    let tool = req_obj(entries, "tool")?;
    ensure_unique_keys(tool, "tool")?;
    reject_unknown_keys(tool, &["name", "version"], "tool.")?;
    let tool_name = req_str_in(tool, "name", "tool.name")?.to_owned();
    let tool_version = req_str_in(tool, "version", "tool.version")?.to_owned();

    let outcome = req_str(entries, "outcome")?;
    if !matches!(outcome, "passed" | "violation" | "incomplete") {
        return Err(UpgradeError::InvalidValue {
            artifact: "report",
            field: "outcome".to_owned(),
            expected: "one of `passed`, `violation`, or `incomplete`",
        });
    }
    let complete = req_bool(entries, "complete")?;

    let cov = req_obj(entries, "coverage")?;
    ensure_unique_keys(cov, "coverage")?;
    reject_unknown_keys(
        cov,
        &[
            "selected",
            "examined",
            "read_errors",
            "parse_errors",
            "discovery_errors",
        ],
        "coverage.",
    )?;
    let coverage = ReportCoverage {
        selected: req_u64_in(cov, "selected", "coverage.selected")?,
        examined: req_u64_in(cov, "examined", "coverage.examined")?,
        read_errors: req_u64_in(cov, "read_errors", "coverage.read_errors")?,
        parse_errors: req_u64_in(cov, "parse_errors", "coverage.parse_errors")?,
        discovery_errors: req_u64_in(cov, "discovery_errors", "coverage.discovery_errors")?,
    };
    validate_coverage(coverage)?;

    let raw_diagnostics = req_array(entries, "diagnostics")?;
    let mut findings = Vec::with_capacity(raw_diagnostics.len());
    for (index, item) in raw_diagnostics.iter().enumerate() {
        findings.push(parse_v1_finding(item, index)?);
    }

    validate_outcome_and_completion(outcome, complete, coverage, &findings)?;

    let policy = match lookup(entries, "policy") {
        None => None,
        Some(val) => Some(parse_v1_policy(val)?),
    };
    let tools = match lookup(entries, "tools") {
        None => None,
        Some(val) => Some(parse_v1_tools(val)?),
    };

    Ok(ReportSummary {
        schema_version: CURRENT_REPORT_VERSION,
        scope,
        revision,
        tool_name,
        tool_version,
        outcome: outcome.to_owned(),
        complete,
        coverage,
        findings,
        policy,
        tools,
    })
}

fn parse_v1_finding(value: &JsonValue, index: usize) -> Result<ReportFinding, UpgradeError> {
    let prefix = format!("diagnostics[{index}].");
    let obj = value
        .as_object()
        .ok_or_else(|| UpgradeError::InvalidValue {
            artifact: "report",
            field: format!("diagnostics[{index}]"),
            expected: "a JSON object",
        })?;
    ensure_unique_keys(obj, &format!("diagnostics[{index}]"))?;
    reject_unknown_keys(
        obj,
        &[
            "id",
            "rule",
            "status",
            "message",
            "action",
            "error_category",
            "location",
            "excerpt",
            "tool",
            "invocation",
            "target",
        ],
        &prefix,
    )?;

    let id = req_str_in(obj, "id", &format!("{prefix}id"))?.to_owned();
    let rule = req_str_in(obj, "rule", &format!("{prefix}rule"))?.to_owned();
    let status = req_str_in(obj, "status", &format!("{prefix}status"))?;
    if !matches!(status, "violation" | "incomplete") {
        return Err(UpgradeError::InvalidValue {
            artifact: "report",
            field: format!("{prefix}status"),
            expected: "one of `violation` or `incomplete`",
        });
    }
    let message = req_str_in(obj, "message", &format!("{prefix}message"))?.to_owned();
    let action = req_str_in(obj, "action", &format!("{prefix}action"))?.to_owned();
    let error_category = parse_error_category(
        req_field_in(obj, "error_category", &format!("{prefix}error_category"))?,
        &format!("{prefix}error_category"),
    )?;
    validate_finding_status_and_error(status, error_category.as_deref(), &prefix)?;

    let loc = req_obj_in(obj, "location", &format!("{prefix}location"))?;
    let lp = format!("{prefix}location.");
    ensure_unique_keys(loc, &format!("{prefix}location"))?;
    reject_unknown_keys(loc, &["path", "position"], &lp)?;
    let path = req_str_in(loc, "path", &format!("{lp}path"))?.to_owned();
    let position = match req_field_in(loc, "position", &format!("{lp}position"))? {
        JsonValue::Null => None,
        other => {
            let pos = other
                .as_object()
                .ok_or_else(|| UpgradeError::InvalidValue {
                    artifact: "report",
                    field: format!("{lp}position"),
                    expected: "a JSON object or null",
                })?;
            let pp = format!("{lp}position.");
            ensure_unique_keys(pos, &format!("{lp}position"))?;
            reject_unknown_keys(pos, &["line", "column", "byte_start", "byte_end"], &pp)?;
            let byte_range = parse_nullable_byte_pair(pos, "byte_start", "byte_end", &pp)?;
            Some(ReportPosition::new(
                req_u64_in(pos, "line", &format!("{pp}line"))?,
                req_u64_in(pos, "column", &format!("{pp}column"))?,
                byte_range,
            ))
        }
    };

    let excerpt = match req_field_in(obj, "excerpt", &format!("{prefix}excerpt"))? {
        JsonValue::Null => None,
        other => {
            let exc = other
                .as_object()
                .ok_or_else(|| UpgradeError::InvalidValue {
                    artifact: "report",
                    field: format!("{prefix}excerpt"),
                    expected: "a JSON object or null",
                })?;
            let ep = format!("{prefix}excerpt.");
            ensure_unique_keys(exc, &format!("{prefix}excerpt"))?;
            reject_unknown_keys(exc, &["text", "column", "truncated"], &ep)?;
            Some(ReportExcerpt::new(
                req_str_in(exc, "text", &format!("{ep}text"))?.to_owned(),
                req_u64_in(exc, "column", &format!("{ep}column"))?,
                req_bool_in(exc, "truncated", &format!("{ep}truncated"))?,
            ))
        }
    };

    let tool = opt_str_in(obj, "tool", &format!("{prefix}tool"))?;
    let invocation = opt_str_in(obj, "invocation", &format!("{prefix}invocation"))?;
    let target = opt_str_in(obj, "target", &format!("{prefix}target"))?;

    Ok(ReportFinding {
        id,
        rule,
        status: status.to_owned(),
        message,
        action,
        error_category,
        path,
        position,
        excerpt,
        tool,
        invocation,
        target,
    })
}

fn parse_v1_policy(value: &JsonValue) -> Result<ReportPolicy, UpgradeError> {
    let obj = value
        .as_object()
        .ok_or_else(|| UpgradeError::InvalidValue {
            artifact: "report",
            field: "policy".to_owned(),
            expected: "a JSON object",
        })?;
    ensure_unique_keys(obj, "policy")?;
    reject_unknown_keys(
        obj,
        &["preset", "check_module", "blocking", "off"],
        "policy.",
    )?;
    Ok(ReportPolicy::new(
        req_str_in(obj, "preset", "policy.preset")?.to_owned(),
        req_bool_in(obj, "check_module", "policy.check_module")?,
        req_str_array(obj, "blocking", "policy.blocking")?,
        req_str_array(obj, "off", "policy.off")?,
    ))
}

fn parse_v1_tools(value: &JsonValue) -> Result<Vec<ReportToolSummary>, UpgradeError> {
    let items = value.as_array().ok_or_else(|| UpgradeError::InvalidValue {
        artifact: "report",
        field: "tools".to_owned(),
        expected: "a JSON array",
    })?;
    let mut tools = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let context = format!("tools[{index}]");
        let prefix = format!("{context}.");
        let obj = item.as_object().ok_or_else(|| UpgradeError::InvalidValue {
            artifact: "report",
            field: context.clone(),
            expected: "a JSON object",
        })?;
        ensure_unique_keys(obj, &context)?;
        reject_unknown_keys(obj, &["name", "status", "invocations", "coverage"], &prefix)?;
        let name = req_str_in(obj, "name", &format!("{prefix}name"))?.to_owned();
        let status = req_str_in(obj, "status", &format!("{prefix}status"))?;
        if !is_known_tool_status(status) {
            return Err(UpgradeError::InvalidValue {
                artifact: "report",
                field: format!("{prefix}status"),
                expected: "one of `disabled`, `passed`, `violation`, or `incomplete`",
            });
        }
        let invocations = req_str_array(obj, "invocations", &format!("{prefix}invocations"))?;
        let cov_ctx = format!("{prefix}coverage");
        let cov_prefix = format!("{cov_ctx}.");
        let cov_obj = req_obj_in(obj, "coverage", &cov_ctx)?;
        ensure_unique_keys(cov_obj, &cov_ctx)?;
        reject_unknown_keys(cov_obj, &["required", "checked", "missing"], &cov_prefix)?;
        let coverage = ReportToolCoverage::new(
            req_str_array(cov_obj, "required", &format!("{cov_prefix}required"))?,
            req_str_array(cov_obj, "checked", &format!("{cov_prefix}checked"))?,
            req_str_array(cov_obj, "missing", &format!("{cov_prefix}missing"))?,
        );
        tools.push(ReportToolSummary::new(
            name,
            status.to_owned(),
            invocations,
            coverage,
        ));
    }
    Ok(tools)
}

pub(crate) fn is_known_error_category(cat: &str) -> bool {
    matches!(
        cat,
        "discovery"
            | "read"
            | "parse"
            | "empty"
            | "tool_missing"
            | "tool_execution"
            | "tool_malformed"
            | "tool_coverage"
    )
}

pub(crate) fn is_known_tool_status(status: &str) -> bool {
    matches!(status, "disabled" | "passed" | "violation" | "incomplete")
}

fn parse_nullable_byte_pair(
    obj: &[(String, JsonValue)],
    start_key: &str,
    end_key: &str,
    prefix: &str,
) -> Result<Option<(u64, u64)>, UpgradeError> {
    let start_field = format!("{prefix}{start_key}");
    let end_field = format!("{prefix}{end_key}");
    let start_val = req_field_in(obj, start_key, &start_field)?;
    let end_val = req_field_in(obj, end_key, &end_field)?;
    match (start_val, end_val) {
        (JsonValue::Null, JsonValue::Null) => Ok(None),
        (JsonValue::Uint(start), JsonValue::Uint(end)) => Ok(Some((*start, *end))),
        _ => Err(UpgradeError::InvalidValue {
            artifact: "report",
            field: start_field,
            expected: "both byte offsets to be non-negative integers or both null",
        }),
    }
}

fn opt_str_in(
    entries: &[(String, JsonValue)],
    key: &str,
    field: &str,
) -> Result<Option<String>, UpgradeError> {
    match lookup(entries, key) {
        None => Ok(None),
        Some(val) => {
            val.as_str()
                .map(|s| Some(s.to_owned()))
                .ok_or_else(|| UpgradeError::InvalidValue {
                    artifact: "report",
                    field: field.to_owned(),
                    expected: "a string",
                })
        }
    }
}

fn parse_error_category(value: &JsonValue, field: &str) -> Result<Option<String>, UpgradeError> {
    match value {
        JsonValue::Null => Ok(None),
        JsonValue::String(cat) if is_known_error_category(cat) => Ok(Some(cat.clone())),
        _ => Err(UpgradeError::InvalidValue {
            artifact: "report",
            field: field.to_owned(),
            expected: "null or one of `discovery`, `read`, `parse`, `empty`, `tool_missing`, `tool_execution`, `tool_malformed`, `tool_coverage`",
        }),
    }
}

fn validate_coverage(cov: ReportCoverage) -> Result<(), UpgradeError> {
    let sum = cov
        .examined
        .checked_add(cov.read_errors)
        .and_then(|v| v.checked_add(cov.parse_errors));
    if sum != Some(cov.selected) {
        return Err(UpgradeError::InvalidValue {
            artifact: "report",
            field: "coverage.selected".to_owned(),
            expected: "examined + read_errors + parse_errors",
        });
    }
    Ok(())
}

fn validate_finding_status_and_error(
    status: &str,
    error_category: Option<&str>,
    prefix: &str,
) -> Result<(), UpgradeError> {
    match (status, error_category) {
        ("violation", None) | ("incomplete", Some(_)) => Ok(()),
        _ => Err(UpgradeError::InvalidValue {
            artifact: "report",
            field: format!("{prefix}status"),
            expected: "`violation` with null error_category, or `incomplete` with an error_category",
        }),
    }
}

fn validate_outcome_and_completion(
    outcome: &str,
    complete: bool,
    coverage: ReportCoverage,
    findings: &[ReportFinding],
) -> Result<(), UpgradeError> {
    let mut read_diags: u64 = 0;
    let mut parse_diags: u64 = 0;
    let mut discovery_diags: u64 = 0;
    let mut has_incomplete = false;
    let mut has_violation = false;

    for finding in findings {
        if finding.status == "incomplete" {
            has_incomplete = true;
        } else if finding.status == "violation" {
            has_violation = true;
        }
        match finding.error_category.as_deref() {
            Some("read") => read_diags += 1,
            Some("parse") => parse_diags += 1,
            Some("discovery") => discovery_diags += 1,
            _ => {}
        }
    }

    if coverage.read_errors != read_diags {
        return Err(UpgradeError::InvalidValue {
            artifact: "report",
            field: "coverage.read_errors".to_owned(),
            expected: "a count matching `read` incomplete diagnostics",
        });
    }
    if coverage.parse_errors != parse_diags {
        return Err(UpgradeError::InvalidValue {
            artifact: "report",
            field: "coverage.parse_errors".to_owned(),
            expected: "a count matching `parse` incomplete diagnostics",
        });
    }
    if coverage.discovery_errors != discovery_diags {
        return Err(UpgradeError::InvalidValue {
            artifact: "report",
            field: "coverage.discovery_errors".to_owned(),
            expected: "a count matching `discovery` incomplete diagnostics",
        });
    }

    let has_coverage_errors =
        coverage.read_errors > 0 || coverage.parse_errors > 0 || coverage.discovery_errors > 0;
    let expected_complete = !has_incomplete && !has_coverage_errors;
    if complete != expected_complete {
        return Err(UpgradeError::InvalidValue {
            artifact: "report",
            field: "complete".to_owned(),
            expected: "consistency with incomplete diagnostics and coverage errors",
        });
    }
    let expected_outcome = if !complete {
        "incomplete"
    } else if has_violation {
        "violation"
    } else {
        "passed"
    };
    if outcome != expected_outcome {
        return Err(UpgradeError::InvalidValue {
            artifact: "report",
            field: "outcome".to_owned(),
            expected: "consistency with diagnostics and completion",
        });
    }
    Ok(())
}

fn render_v1_json(summary: &ReportSummary) -> String {
    let mut out = String::new();
    let cov = summary.coverage();
    let _ = write!(
        out,
        concat!(
            "{{\"schema_version\":{},\"scope\":{},\"revision\":{},",
            "\"tool\":{{\"name\":{},\"version\":{}}},",
            "\"outcome\":{},\"complete\":{},",
            "\"coverage\":{{\"selected\":{},\"examined\":{},\"read_errors\":{},",
            "\"parse_errors\":{},\"discovery_errors\":{}}},\"diagnostics\":["
        ),
        summary.schema_version(),
        Quoted(summary.scope()),
        Quoted(summary.revision()),
        Quoted(summary.tool_name()),
        Quoted(summary.tool_version()),
        Quoted(summary.outcome()),
        summary.is_complete(),
        cov.selected(),
        cov.examined(),
        cov.read_errors(),
        cov.parse_errors(),
        cov.discovery_errors(),
    );
    for (idx, item) in summary.findings().iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"id\":{},\"rule\":{},\"status\":{},\"message\":{},\"action\":{},\"error_category\":",
            Quoted(item.id()),
            Quoted(item.rule()),
            Quoted(item.status()),
            Quoted(item.message()),
            Quoted(item.action()),
        );
        match item.error_category() {
            Some(cat) => {
                let _ = write!(out, "{}", Quoted(cat));
            }
            None => out.push_str("null"),
        }
        let _ = write!(
            out,
            ",\"location\":{{\"path\":{},\"position\":",
            Quoted(item.path())
        );
        match item.position() {
            Some(pos) => match (pos.byte_start(), pos.byte_end()) {
                (Some(start), Some(end)) => {
                    let _ = write!(
                        out,
                        "{{\"line\":{},\"column\":{},\"byte_start\":{start},\"byte_end\":{end}}}",
                        pos.line(),
                        pos.column(),
                    );
                }
                _ => {
                    let _ = write!(
                        out,
                        "{{\"line\":{},\"column\":{},\"byte_start\":null,\"byte_end\":null}}",
                        pos.line(),
                        pos.column(),
                    );
                }
            },
            None => out.push_str("null"),
        }
        out.push_str("},\"excerpt\":");
        match item.excerpt() {
            Some(exc) => {
                let _ = write!(
                    out,
                    "{{\"text\":{},\"column\":{},\"truncated\":{}}}",
                    Quoted(exc.text()),
                    exc.column(),
                    exc.is_truncated()
                );
            }
            None => out.push_str("null"),
        }
        if let Some(tool) = item.tool() {
            let _ = write!(out, ",\"tool\":{}", Quoted(tool));
        }
        if let Some(invocation) = item.invocation() {
            let _ = write!(out, ",\"invocation\":{}", Quoted(invocation));
        }
        if let Some(target) = item.target() {
            let _ = write!(out, ",\"target\":{}", Quoted(target));
        }
        out.push('}');
    }
    out.push(']');
    if let Some(policy) = summary.policy() {
        let _ = write!(
            out,
            ",\"policy\":{{\"preset\":{},\"check_module\":{},\"blocking\":",
            Quoted(policy.preset()),
            policy.check_module_enabled(),
        );
        write_str_array(&mut out, policy.blocking_rules());
        out.push_str(",\"off\":");
        write_str_array(&mut out, policy.off_rules());
        out.push('}');
    }
    if let Some(tools) = summary.tools() {
        out.push_str(",\"tools\":[");
        for (idx, tool) in tools.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"name\":{},\"status\":{},\"invocations\":",
                Quoted(tool.name()),
                Quoted(tool.status()),
            );
            write_str_array(&mut out, tool.invocations());
            out.push_str(",\"coverage\":{\"required\":");
            write_str_array(&mut out, tool.coverage().required_targets());
            out.push_str(",\"checked\":");
            write_str_array(&mut out, tool.coverage().checked_targets());
            out.push_str(",\"missing\":");
            write_str_array(&mut out, tool.coverage().missing_targets());
            out.push_str("}}");
        }
        out.push(']');
    }
    out.push_str("}\n");
    out
}

fn write_str_array(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, value) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{}", Quoted(value));
    }
    out.push(']');
}

fn lookup<'a>(entries: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    entries
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

fn ensure_unique_keys(entries: &[(String, JsonValue)], context: &str) -> Result<(), UpgradeError> {
    let mut seen = BTreeSet::new();
    for (key, _) in entries {
        if !seen.insert(key.as_str()) {
            let field = if context == "$" {
                key.clone()
            } else {
                format!("{context}.{key}")
            };
            return Err(UpgradeError::DuplicateField {
                artifact: "report",
                field,
            });
        }
    }
    Ok(())
}

fn reject_unknown_keys(
    entries: &[(String, JsonValue)],
    allowed: &[&str],
    prefix: &str,
) -> Result<(), UpgradeError> {
    for (key, _) in entries {
        if !allowed.contains(&key.as_str()) {
            return Err(UpgradeError::UnknownField {
                artifact: "report",
                field: format!("{prefix}{key}"),
            });
        }
    }
    Ok(())
}

fn req_field<'a>(
    entries: &'a [(String, JsonValue)],
    key: &str,
) -> Result<&'a JsonValue, UpgradeError> {
    req_field_in(entries, key, key)
}

fn req_field_in<'a>(
    entries: &'a [(String, JsonValue)],
    key: &str,
    field: &str,
) -> Result<&'a JsonValue, UpgradeError> {
    lookup(entries, key).ok_or_else(|| UpgradeError::InvalidValue {
        artifact: "report",
        field: field.to_owned(),
        expected: "a required field",
    })
}

fn req_str<'a>(entries: &'a [(String, JsonValue)], key: &str) -> Result<&'a str, UpgradeError> {
    req_str_in(entries, key, key)
}

fn req_str_in<'a>(
    entries: &'a [(String, JsonValue)],
    key: &str,
    field: &str,
) -> Result<&'a str, UpgradeError> {
    req_field_in(entries, key, field)?
        .as_str()
        .ok_or_else(|| UpgradeError::InvalidValue {
            artifact: "report",
            field: field.to_owned(),
            expected: "a string",
        })
}

fn req_bool(entries: &[(String, JsonValue)], key: &str) -> Result<bool, UpgradeError> {
    req_bool_in(entries, key, key)
}

fn req_bool_in(
    entries: &[(String, JsonValue)],
    key: &str,
    field: &str,
) -> Result<bool, UpgradeError> {
    req_field_in(entries, key, field)?
        .as_bool()
        .ok_or_else(|| UpgradeError::InvalidValue {
            artifact: "report",
            field: field.to_owned(),
            expected: "a boolean",
        })
}

fn req_u64_in(
    entries: &[(String, JsonValue)],
    key: &str,
    field: &str,
) -> Result<u64, UpgradeError> {
    req_field_in(entries, key, field)?
        .as_u64()
        .ok_or_else(|| UpgradeError::InvalidValue {
            artifact: "report",
            field: field.to_owned(),
            expected: "a non-negative integer",
        })
}

fn req_obj<'a>(
    entries: &'a [(String, JsonValue)],
    key: &str,
) -> Result<&'a [(String, JsonValue)], UpgradeError> {
    req_obj_in(entries, key, key)
}

fn req_obj_in<'a>(
    entries: &'a [(String, JsonValue)],
    key: &str,
    field: &str,
) -> Result<&'a [(String, JsonValue)], UpgradeError> {
    req_field_in(entries, key, field)?
        .as_object()
        .ok_or_else(|| UpgradeError::InvalidValue {
            artifact: "report",
            field: field.to_owned(),
            expected: "a JSON object",
        })
}

fn req_array<'a>(
    entries: &'a [(String, JsonValue)],
    key: &str,
) -> Result<&'a [JsonValue], UpgradeError> {
    req_field_in(entries, key, key)?
        .as_array()
        .ok_or_else(|| UpgradeError::InvalidValue {
            artifact: "report",
            field: key.to_owned(),
            expected: "a JSON array",
        })
}

fn req_str_array(
    entries: &[(String, JsonValue)],
    key: &str,
    field: &str,
) -> Result<Vec<String>, UpgradeError> {
    let items = req_field_in(entries, key, field)?
        .as_array()
        .ok_or_else(|| UpgradeError::InvalidValue {
            artifact: "report",
            field: field.to_owned(),
            expected: "an array of strings",
        })?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let text = item.as_str().ok_or_else(|| UpgradeError::InvalidValue {
            artifact: "report",
            field: field.to_owned(),
            expected: "an array of strings",
        })?;
        out.push(text.to_owned());
    }
    Ok(out)
}
