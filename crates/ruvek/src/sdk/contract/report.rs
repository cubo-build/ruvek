// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Versioned JSON report contract parsing and migration preservation checks.

use std::collections::BTreeSet;

use super::inventory::ContractError;
use crate::sdk::upgrade::json::{JsonValue, parse_json};
use crate::sdk::upgrade::report::{is_known_error_category, is_known_tool_status};
pub use crate::sdk::upgrade::{
    ReportExcerpt, ReportPolicy, ReportPosition, ReportToolCoverage, ReportToolSummary,
};
use crate::sdk::upgrade::{ReportSchemaVersion, UpgradeError, migrate_report_str};

/// Current check report JSON schema version expected by the installed interface.
pub const CURRENT_CHECK_SCHEMA_VERSION: u32 = 1;

/// Summary of one diagnostic entry extracted from a JSON check report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportDiagnosticSummary {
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

impl ReportDiagnosticSummary {
    /// Stable diagnostic identifier.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Rule identifier associated with this diagnostic.
    #[must_use]
    pub fn rule(&self) -> &str {
        &self.rule
    }

    /// Diagnostic status (`"violation"` or `"incomplete"`).
    #[must_use]
    pub fn status(&self) -> &str {
        &self.status
    }

    /// Human-readable diagnostic message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Suggested remediation action.
    #[must_use]
    pub fn action(&self) -> &str {
        &self.action
    }

    /// Error category (`discovery`, `read`, `parse`, `empty`, `tool_missing`,
    /// `tool_execution`, `tool_malformed`, or `tool_coverage`) or `None` for violations.
    #[must_use]
    pub fn error_category(&self) -> Option<&str> {
        self.error_category.as_deref()
    }

    /// Root-relative diagnostic path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Source line/column/byte position, when available.
    #[must_use]
    pub const fn position(&self) -> Option<ReportPosition> {
        self.position
    }

    /// Captured source excerpt, when available.
    #[must_use]
    pub const fn excerpt(&self) -> Option<&ReportExcerpt> {
        self.excerpt.as_ref()
    }

    /// Quality tool name (`rustfmt`, `clippy`, or `cargo`) when reported by `check::tools`.
    #[must_use]
    pub fn tool(&self) -> Option<&str> {
        self.tool.as_deref()
    }

    /// Invocation identifier when reported by `check::tools`.
    #[must_use]
    pub fn invocation(&self) -> Option<&str> {
        self.invocation.as_deref()
    }

    /// Target identity (`package:target (kinds)`) when reported by `check::tools`.
    #[must_use]
    pub fn target(&self) -> Option<&str> {
        self.target.as_deref()
    }
}

/// Structured summary extracted from a check JSON report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportSummary {
    schema_version: u64,
    scope: String,
    revision: String,
    tool_name: String,
    tool_version: String,
    outcome: String,
    complete: bool,
    selected: u64,
    examined: u64,
    read_errors: u64,
    parse_errors: u64,
    discovery_errors: u64,
    diagnostics: Vec<ReportDiagnosticSummary>,
    policy: Option<ReportPolicy>,
    tools: Option<Vec<ReportToolSummary>>,
}

impl ReportSummary {
    /// Parsed `schema_version` integer.
    #[must_use]
    pub const fn schema_version(&self) -> u64 {
        self.schema_version
    }

    /// Parsed `scope` string.
    #[must_use]
    pub fn scope(&self) -> &str {
        &self.scope
    }

    /// Parsed `revision` provenance string.
    #[must_use]
    pub fn revision(&self) -> &str {
        &self.revision
    }

    /// Parsed `tool.name` string.
    #[must_use]
    pub fn tool_name(&self) -> &str {
        &self.tool_name
    }

    /// Parsed `tool.version` string.
    #[must_use]
    pub fn tool_version(&self) -> &str {
        &self.tool_version
    }

    /// Parsed `outcome` label (`passed`, `violation`, or `incomplete`).
    #[must_use]
    pub fn outcome(&self) -> &str {
        &self.outcome
    }

    /// Parsed `complete` boolean.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.complete
    }

    /// Selected file count from `coverage.selected`.
    #[must_use]
    pub const fn selected(&self) -> u64 {
        self.selected
    }

    /// Examined file count from `coverage.examined`.
    #[must_use]
    pub const fn examined(&self) -> u64 {
        self.examined
    }

    /// Read error count from `coverage.read_errors`.
    #[must_use]
    pub const fn read_errors(&self) -> u64 {
        self.read_errors
    }

    /// Parse error count from `coverage.parse_errors`.
    #[must_use]
    pub const fn parse_errors(&self) -> u64 {
        self.parse_errors
    }

    /// Discovery error count from `coverage.discovery_errors`.
    #[must_use]
    pub const fn discovery_errors(&self) -> u64 {
        self.discovery_errors
    }

    /// Extracted diagnostic summaries in report order.
    #[must_use]
    pub fn diagnostics(&self) -> &[ReportDiagnosticSummary] {
        &self.diagnostics
    }

    /// Optional effective policy metadata (`policy` object in schema v1).
    #[must_use]
    pub const fn policy(&self) -> Option<&ReportPolicy> {
        self.policy.as_ref()
    }

    /// Optional per-tool execution and target coverage summaries (`tools` array in schema v1).
    #[must_use]
    pub fn tools(&self) -> Option<&[ReportToolSummary]> {
        self.tools.as_deref()
    }
}

/// Verified outcome of comparing a previous-version report with a migrated v1 report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationComparison {
    previous_version: u64,
    migrated_version: u64,
    scope: String,
    complete: bool,
    finding_count: usize,
}

impl MigrationComparison {
    /// Schema version of the prior report fixture.
    #[must_use]
    pub const fn previous_version(&self) -> u64 {
        self.previous_version
    }

    /// Schema version of the migrated report (always [`CURRENT_CHECK_SCHEMA_VERSION`]).
    #[must_use]
    pub const fn migrated_version(&self) -> u64 {
        self.migrated_version
    }

    /// Preserved report scope.
    #[must_use]
    pub fn scope(&self) -> &str {
        &self.scope
    }

    /// Preserved completion flag.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.complete
    }

    /// Number of preserved diagnostics/findings.
    #[must_use]
    pub const fn finding_count(&self) -> usize {
        self.finding_count
    }
}

/// Parses a JSON check report and enforces [`CURRENT_CHECK_SCHEMA_VERSION`].
///
/// # Errors
/// Returns [`ContractError::InvalidReportJson`] for malformed JSON, duplicate object keys,
/// leading-zero numbers, or missing/invalid fields, and
/// [`ContractError::UnsupportedReportVersion`] when `schema_version` does not equal
/// [`CURRENT_CHECK_SCHEMA_VERSION`].
pub fn parse_check_report_json(json: &str, example: &str) -> Result<ReportSummary, ContractError> {
    let root = parse_json(json).map_err(|reason| ContractError::InvalidReportJson {
        reason,
        example: example.to_owned(),
    })?;
    if has_duplicate_keys(&root) {
        return Err(ContractError::InvalidReportJson {
            reason: "duplicate object key in JSON report".to_owned(),
            example: example.to_owned(),
        });
    }
    let entries = root
        .as_object()
        .ok_or_else(|| ContractError::InvalidReportJson {
            reason: "report root must be a JSON object".to_owned(),
            example: example.to_owned(),
        })?;
    let schema_version = req_u64(entries, "schema_version", example)?;
    if schema_version != u64::from(CURRENT_CHECK_SCHEMA_VERSION) {
        return Err(ContractError::UnsupportedReportVersion {
            found: schema_version,
            expected: CURRENT_CHECK_SCHEMA_VERSION,
            example: example.to_owned(),
        });
    }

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
        example,
    )?;

    let scope = req_str(entries, "scope", example)?;
    let revision = req_str(entries, "revision", example)?;
    let tool = req_obj(entries, "tool", example)?;
    reject_unknown_keys(tool, &["name", "version"], "tool.", example)?;
    let tool_name = req_str(tool, "name", example)?;
    let tool_version = req_str(tool, "version", example)?;
    let outcome = req_str(entries, "outcome", example)?;
    if !matches!(outcome.as_str(), "passed" | "violation" | "incomplete") {
        return Err(ContractError::InvalidReportJson {
            reason: format!("unknown `outcome` value `{outcome}`"),
            example: example.to_owned(),
        });
    }
    let complete = req_bool(entries, "complete", example)?;

    let coverage = req_obj(entries, "coverage", example)?;
    reject_unknown_keys(
        coverage,
        &[
            "selected",
            "examined",
            "read_errors",
            "parse_errors",
            "discovery_errors",
        ],
        "coverage.",
        example,
    )?;
    let selected = req_u64(coverage, "selected", example)?;
    let examined = req_u64(coverage, "examined", example)?;
    let read_errors = req_u64(coverage, "read_errors", example)?;
    let parse_errors = req_u64(coverage, "parse_errors", example)?;
    let discovery_errors = req_u64(coverage, "discovery_errors", example)?;

    let raw_diagnostics = lookup(entries, "diagnostics")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| ContractError::InvalidReportJson {
            reason: "missing array field `diagnostics`".to_owned(),
            example: example.to_owned(),
        })?;
    let mut diagnostics = Vec::with_capacity(raw_diagnostics.len());
    for entry in raw_diagnostics {
        diagnostics.push(parse_diagnostic(entry, example)?);
    }

    let policy = match lookup(entries, "policy") {
        None => None,
        Some(val) => Some(parse_policy(val, example)?),
    };
    let tools = match lookup(entries, "tools") {
        None => None,
        Some(val) => Some(parse_tools(val, example)?),
    };

    Ok(ReportSummary {
        schema_version,
        scope,
        revision,
        tool_name,
        tool_version,
        outcome,
        complete,
        selected,
        examined,
        read_errors,
        parse_errors,
        discovery_errors,
        diagnostics,
        policy,
        tools,
    })
}

/// Verifies that a migrated report (current schema version) preserves `scope`, `revision`,
/// `tool`, `outcome`, `complete`, `coverage`, findings (including positions with nullable byte
/// ranges, messages, actions, error categories, excerpts, and tool/invocation/target provenance),
/// `policy`, and `tools` from a previous-version report fixture.
///
/// Both inputs are normalized through [`crate::sdk::upgrade::migrate_report_str`], so real
/// legacy `format_version: 0` fixtures and current `schema_version: 1` reports are validated
/// against the single canonical v0/v1 contract while unknown versions fail closed.
///
/// # Errors
/// Returns [`ContractError::InvalidReportJson`], [`ContractError::UnsupportedReportVersion`], or
/// [`ContractError::MigrationDrift`] if either report is invalid, uses an unsupported version,
/// or loses any preserved evidence across migration.
pub fn verify_migrated_report(
    previous_json: &str,
    migrated_json: &str,
    example: &str,
) -> Result<MigrationComparison, ContractError> {
    let previous =
        migrate_report_str(previous_json).map_err(|error| map_upgrade_error(error, example))?;

    // Enforce strict RFC 8259 JSON and `schema_version == 1` on the migrated target report.
    let _ = parse_check_report_json(migrated_json, example)?;
    let migrated =
        migrate_report_str(migrated_json).map_err(|error| map_upgrade_error(error, example))?;
    if migrated.source_version() != ReportSchemaVersion::V1 {
        return Err(ContractError::UnsupportedReportVersion {
            found: u64::from(migrated.source_version().as_u32()),
            expected: CURRENT_CHECK_SCHEMA_VERSION,
            example: example.to_owned(),
        });
    }

    let prev = previous.summary();
    let curr = migrated.summary();

    if prev.scope() != curr.scope() {
        return Err(ContractError::MigrationDrift {
            reason: format!(
                "scope changed from `{}` to `{}`",
                prev.scope(),
                curr.scope()
            ),
            example: example.to_owned(),
        });
    }
    if prev.revision() != curr.revision() {
        return Err(ContractError::MigrationDrift {
            reason: format!(
                "revision changed from `{}` to `{}`",
                prev.revision(),
                curr.revision()
            ),
            example: example.to_owned(),
        });
    }
    if prev.tool_name() != curr.tool_name() || prev.tool_version() != curr.tool_version() {
        return Err(ContractError::MigrationDrift {
            reason: format!(
                "tool metadata changed from `{} {}` to `{} {}`",
                prev.tool_name(),
                prev.tool_version(),
                curr.tool_name(),
                curr.tool_version()
            ),
            example: example.to_owned(),
        });
    }
    if prev.outcome() != curr.outcome() {
        return Err(ContractError::MigrationDrift {
            reason: format!(
                "outcome changed from `{}` to `{}`",
                prev.outcome(),
                curr.outcome()
            ),
            example: example.to_owned(),
        });
    }
    if prev.is_complete() != curr.is_complete() {
        return Err(ContractError::MigrationDrift {
            reason: format!(
                "completion changed from `{}` to `{}`",
                prev.is_complete(),
                curr.is_complete()
            ),
            example: example.to_owned(),
        });
    }
    if prev.coverage() != curr.coverage() {
        return Err(ContractError::MigrationDrift {
            reason: "coverage counts differed after migration".to_owned(),
            example: example.to_owned(),
        });
    }
    if prev.findings() != curr.findings() {
        return Err(ContractError::MigrationDrift {
            reason: format!(
                "diagnostic evidence differed after migration ({} before vs {} after)",
                prev.findings().len(),
                curr.findings().len()
            ),
            example: example.to_owned(),
        });
    }
    if prev.policy() != curr.policy() {
        return Err(ContractError::MigrationDrift {
            reason: "policy metadata differed or was lost after migration".to_owned(),
            example: example.to_owned(),
        });
    }
    if prev.tools() != curr.tools() {
        return Err(ContractError::MigrationDrift {
            reason: "tool execution evidence differed or was lost after migration".to_owned(),
            example: example.to_owned(),
        });
    }

    Ok(MigrationComparison {
        previous_version: u64::from(previous.source_version().as_u32()),
        migrated_version: u64::from(migrated.target_version().as_u32()),
        scope: curr.scope().to_owned(),
        complete: curr.is_complete(),
        finding_count: curr.findings().len(),
    })
}

fn map_upgrade_error(error: UpgradeError, example: &str) -> ContractError {
    match error {
        UpgradeError::UnknownVersion {
            found: Some(version),
            ..
        } => ContractError::UnsupportedReportVersion {
            found: version,
            expected: CURRENT_CHECK_SCHEMA_VERSION,
            example: example.to_owned(),
        },
        other => ContractError::InvalidReportJson {
            reason: other.to_string(),
            example: example.to_owned(),
        },
    }
}

fn parse_diagnostic(
    entry: &JsonValue,
    example: &str,
) -> Result<ReportDiagnosticSummary, ContractError> {
    let entries = entry
        .as_object()
        .ok_or_else(|| ContractError::InvalidReportJson {
            reason: "diagnostic entry must be a JSON object".to_owned(),
            example: example.to_owned(),
        })?;
    reject_unknown_keys(
        entries,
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
        "diagnostics[].",
        example,
    )?;

    let id = req_str(entries, "id", example)?;
    let rule = req_str(entries, "rule", example)?;
    let status = req_str(entries, "status", example)?;
    if !matches!(status.as_str(), "violation" | "incomplete") {
        return Err(ContractError::InvalidReportJson {
            reason: format!("unknown diagnostic `status` value `{status}`"),
            example: example.to_owned(),
        });
    }
    let message = req_str(entries, "message", example)?;
    let action = req_str(entries, "action", example)?;
    let error_category = match lookup(entries, "error_category") {
        Some(JsonValue::Null) => None,
        Some(JsonValue::String(cat)) if is_known_error_category(cat) => Some(cat.clone()),
        Some(JsonValue::String(other)) => {
            return Err(ContractError::InvalidReportJson {
                reason: format!("unknown `error_category` value `{other}`"),
                example: example.to_owned(),
            });
        }
        _ => {
            return Err(ContractError::InvalidReportJson {
                reason: "diagnostic missing nullable string field `error_category`".to_owned(),
                example: example.to_owned(),
            });
        }
    };

    let location = req_obj(entries, "location", example)?;
    reject_unknown_keys(
        location,
        &["path", "position"],
        "diagnostics[].location.",
        example,
    )?;
    let path = req_str(location, "path", example)?;
    let position = match lookup(location, "position") {
        Some(JsonValue::Null) => None,
        Some(JsonValue::Object(pos)) => {
            reject_unknown_keys(
                pos,
                &["line", "column", "byte_start", "byte_end"],
                "diagnostics[].location.position.",
                example,
            )?;
            let byte_range = parse_nullable_byte_range(pos, example)?;
            Some(ReportPosition::new(
                req_u64(pos, "line", example)?,
                req_u64(pos, "column", example)?,
                byte_range,
            ))
        }
        _ => {
            return Err(ContractError::InvalidReportJson {
                reason: "diagnostic location missing nullable object `position`".to_owned(),
                example: example.to_owned(),
            });
        }
    };

    let excerpt = match lookup(entries, "excerpt") {
        Some(JsonValue::Null) => None,
        Some(JsonValue::Object(ex)) => {
            reject_unknown_keys(
                ex,
                &["text", "column", "truncated"],
                "diagnostics[].excerpt.",
                example,
            )?;
            Some(ReportExcerpt::new(
                req_str(ex, "text", example)?,
                req_u64(ex, "column", example)?,
                req_bool(ex, "truncated", example)?,
            ))
        }
        _ => {
            return Err(ContractError::InvalidReportJson {
                reason: "diagnostic missing nullable object `excerpt`".to_owned(),
                example: example.to_owned(),
            });
        }
    };

    let tool = opt_str(entries, "tool", example)?;
    let invocation = opt_str(entries, "invocation", example)?;
    let target = opt_str(entries, "target", example)?;

    Ok(ReportDiagnosticSummary {
        id,
        rule,
        status,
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

fn parse_nullable_byte_range(
    pos: &[(String, JsonValue)],
    example: &str,
) -> Result<Option<(u64, u64)>, ContractError> {
    match (lookup(pos, "byte_start"), lookup(pos, "byte_end")) {
        (Some(JsonValue::Null), Some(JsonValue::Null)) => Ok(None),
        (Some(JsonValue::Uint(start)), Some(JsonValue::Uint(end))) => Ok(Some((*start, *end))),
        _ => Err(ContractError::InvalidReportJson {
            reason: "`position.byte_start` and `position.byte_end` must both be non-negative integers or both be `null`".to_owned(),
            example: example.to_owned(),
        }),
    }
}

fn parse_policy(value: &JsonValue, example: &str) -> Result<ReportPolicy, ContractError> {
    let entries = value
        .as_object()
        .ok_or_else(|| ContractError::InvalidReportJson {
            reason: "field `policy` must be a JSON object".to_owned(),
            example: example.to_owned(),
        })?;
    reject_unknown_keys(
        entries,
        &["preset", "check_module", "blocking", "off"],
        "policy.",
        example,
    )?;
    Ok(ReportPolicy::new(
        req_str(entries, "preset", example)?,
        req_bool(entries, "check_module", example)?,
        req_str_array(entries, "blocking", example)?,
        req_str_array(entries, "off", example)?,
    ))
}

fn parse_tools(value: &JsonValue, example: &str) -> Result<Vec<ReportToolSummary>, ContractError> {
    let items = value
        .as_array()
        .ok_or_else(|| ContractError::InvalidReportJson {
            reason: "field `tools` must be a JSON array".to_owned(),
            example: example.to_owned(),
        })?;
    let mut tools = Vec::with_capacity(items.len());
    for item in items {
        let obj = item
            .as_object()
            .ok_or_else(|| ContractError::InvalidReportJson {
                reason: "each `tools` entry must be a JSON object".to_owned(),
                example: example.to_owned(),
            })?;
        reject_unknown_keys(
            obj,
            &["name", "status", "invocations", "coverage"],
            "tools[].",
            example,
        )?;
        let name = req_str(obj, "name", example)?;
        let status = req_str(obj, "status", example)?;
        if !is_known_tool_status(&status) {
            return Err(ContractError::InvalidReportJson {
                reason: format!("unknown tool `status` value `{status}`"),
                example: example.to_owned(),
            });
        }
        let invocations = req_str_array(obj, "invocations", example)?;
        let cov = req_obj(obj, "coverage", example)?;
        reject_unknown_keys(
            cov,
            &["required", "checked", "missing"],
            "tools[].coverage.",
            example,
        )?;
        let coverage = ReportToolCoverage::new(
            req_str_array(cov, "required", example)?,
            req_str_array(cov, "checked", example)?,
            req_str_array(cov, "missing", example)?,
        );
        tools.push(ReportToolSummary::new(name, status, invocations, coverage));
    }
    Ok(tools)
}

fn has_duplicate_keys(value: &JsonValue) -> bool {
    match value {
        JsonValue::Array(items) => items.iter().any(has_duplicate_keys),
        JsonValue::Object(entries) => {
            let mut seen = BTreeSet::new();
            for (key, child) in entries {
                if !seen.insert(key.as_str()) || has_duplicate_keys(child) {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

fn lookup<'a>(entries: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    entries
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

fn reject_unknown_keys(
    entries: &[(String, JsonValue)],
    allowed: &[&str],
    prefix: &str,
    example: &str,
) -> Result<(), ContractError> {
    for (key, _) in entries {
        if !allowed.contains(&key.as_str()) {
            return Err(ContractError::InvalidReportJson {
                reason: format!("unknown field `{prefix}{key}`"),
                example: example.to_owned(),
            });
        }
    }
    Ok(())
}

fn req_obj<'a>(
    entries: &'a [(String, JsonValue)],
    key: &str,
    example: &str,
) -> Result<&'a [(String, JsonValue)], ContractError> {
    lookup(entries, key)
        .and_then(JsonValue::as_object)
        .ok_or_else(|| ContractError::InvalidReportJson {
            reason: format!("missing object field `{key}`"),
            example: example.to_owned(),
        })
}

fn req_u64(
    entries: &[(String, JsonValue)],
    key: &str,
    example: &str,
) -> Result<u64, ContractError> {
    lookup(entries, key)
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| ContractError::InvalidReportJson {
            reason: format!("missing integer field `{key}`"),
            example: example.to_owned(),
        })
}

fn req_str(
    entries: &[(String, JsonValue)],
    key: &str,
    example: &str,
) -> Result<String, ContractError> {
    lookup(entries, key)
        .and_then(JsonValue::as_str)
        .map(ToOwned::to_owned)
        .ok_or_else(|| ContractError::InvalidReportJson {
            reason: format!("missing string field `{key}`"),
            example: example.to_owned(),
        })
}

fn opt_str(
    entries: &[(String, JsonValue)],
    key: &str,
    example: &str,
) -> Result<Option<String>, ContractError> {
    match lookup(entries, key) {
        None => Ok(None),
        Some(value) => value.as_str().map(|s| Some(s.to_owned())).ok_or_else(|| {
            ContractError::InvalidReportJson {
                reason: format!("field `{key}` must be a string"),
                example: example.to_owned(),
            }
        }),
    }
}

fn req_bool(
    entries: &[(String, JsonValue)],
    key: &str,
    example: &str,
) -> Result<bool, ContractError> {
    lookup(entries, key)
        .and_then(JsonValue::as_bool)
        .ok_or_else(|| ContractError::InvalidReportJson {
            reason: format!("missing boolean field `{key}`"),
            example: example.to_owned(),
        })
}

fn req_str_array(
    entries: &[(String, JsonValue)],
    key: &str,
    example: &str,
) -> Result<Vec<String>, ContractError> {
    let items = lookup(entries, key)
        .and_then(JsonValue::as_array)
        .ok_or_else(|| ContractError::InvalidReportJson {
            reason: format!("missing array field `{key}`"),
            example: example.to_owned(),
        })?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let text = item
            .as_str()
            .ok_or_else(|| ContractError::InvalidReportJson {
                reason: format!("field `{key}` must be an array of strings"),
                example: example.to_owned(),
            })?;
        out.push(text.to_owned());
    }
    Ok(out)
}
