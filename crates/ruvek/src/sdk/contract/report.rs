// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Versioned JSON report contract parsing and migration preservation checks.

use super::inventory::ContractError;
use crate::sdk::upgrade::{ReportSchemaVersion, UpgradeError, migrate_report_str};

/// Current check report JSON schema version expected by the installed interface.
pub const CURRENT_CHECK_SCHEMA_VERSION: u32 = 1;

/// Maximum nesting depth accepted while parsing untrusted JSON reports.
const MAX_DEPTH: usize = 64;

/// Source position captured for a diagnostic in a JSON check report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReportPosition {
    line: u64,
    column: u64,
    byte_start: u64,
    byte_end: u64,
}

impl ReportPosition {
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

    /// Zero-based UTF-8 byte start offset.
    #[must_use]
    pub const fn byte_start(&self) -> u64 {
        self.byte_start
    }

    /// Zero-based exclusive UTF-8 byte end offset.
    #[must_use]
    pub const fn byte_end(&self) -> u64 {
        self.byte_end
    }
}

/// Source excerpt captured for a diagnostic in a JSON check report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportExcerpt {
    text: String,
    column: u64,
    truncated: bool,
}

impl ReportExcerpt {
    /// Excerpt source text without the line terminator.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// One-based starting Unicode scalar column.
    #[must_use]
    pub const fn column(&self) -> u64 {
        self.column
    }

    /// Whether the original line was truncated.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }
}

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

    /// Error category (`discovery`, `read`, `parse`, `empty`) or `None` for violations.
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
    let summary = parse_report_summary_any_version(json, example)?;
    if summary.schema_version != u64::from(CURRENT_CHECK_SCHEMA_VERSION) {
        return Err(ContractError::UnsupportedReportVersion {
            found: summary.schema_version,
            expected: CURRENT_CHECK_SCHEMA_VERSION,
            example: example.to_owned(),
        });
    }
    Ok(summary)
}

/// Verifies that a migrated report (current schema version) preserves `scope`, `revision`,
/// `tool`, `outcome`, `complete`, `coverage`, findings (including positions, messages, actions,
/// error categories, and excerpts), and `policy` from a previous-version report fixture.
///
/// Both inputs are normalized through [`crate::sdk::upgrade::migrate_report_str`], so real
/// legacy `format_version: 0` fixtures and current `schema_version: 1` reports are validated
/// against the same versioned contract while unknown versions fail closed.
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

fn parse_report_summary_any_version(
    json: &str,
    example: &str,
) -> Result<ReportSummary, ContractError> {
    let root = parse_json(json).ok_or_else(|| ContractError::InvalidReportJson {
        reason: "document is not valid strict RFC 8259 JSON (malformed syntax, leading zero, or duplicate object key)".to_owned(),
        example: example.to_owned(),
    })?;
    let schema_version = req_u64(&root, "schema_version", example)?;
    let scope = req_str(&root, "scope", example)?;
    let revision = req_str(&root, "revision", example)?;
    let tool = root
        .field("tool")
        .ok_or_else(|| ContractError::InvalidReportJson {
            reason: "missing object field `tool`".to_owned(),
            example: example.to_owned(),
        })?;
    let tool_name = req_str(tool, "name", example)?;
    let tool_version = req_str(tool, "version", example)?;
    let outcome = req_str(&root, "outcome", example)?;
    let complete = req_bool(&root, "complete", example)?;
    let coverage = root
        .field("coverage")
        .ok_or_else(|| ContractError::InvalidReportJson {
            reason: "missing object field `coverage`".to_owned(),
            example: example.to_owned(),
        })?;
    let selected = req_u64(coverage, "selected", example)?;
    let examined = req_u64(coverage, "examined", example)?;
    let read_errors = req_u64(coverage, "read_errors", example)?;
    let parse_errors = req_u64(coverage, "parse_errors", example)?;
    let discovery_errors = req_u64(coverage, "discovery_errors", example)?;

    let raw_diagnostics = root
        .field("diagnostics")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| ContractError::InvalidReportJson {
            reason: "missing array field `diagnostics`".to_owned(),
            example: example.to_owned(),
        })?;

    let mut diagnostics = Vec::with_capacity(raw_diagnostics.len());
    for entry in raw_diagnostics {
        diagnostics.push(parse_diagnostic(entry, example)?);
    }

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
    })
}

fn parse_diagnostic(
    entry: &JsonValue,
    example: &str,
) -> Result<ReportDiagnosticSummary, ContractError> {
    let id = req_str(entry, "id", example)?;
    let rule = req_str(entry, "rule", example)?;
    let status = req_str(entry, "status", example)?;
    let message = req_str(entry, "message", example)?;
    let action = req_str(entry, "action", example)?;
    let error_category = match entry.field("error_category") {
        Some(JsonValue::Null) => None,
        Some(JsonValue::String(cat))
            if matches!(cat.as_str(), "discovery" | "read" | "parse" | "empty") =>
        {
            Some(cat.clone())
        }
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

    let location = entry
        .field("location")
        .ok_or_else(|| ContractError::InvalidReportJson {
            reason: "diagnostic missing `location`".to_owned(),
            example: example.to_owned(),
        })?;
    let path = req_str(location, "path", example)?;
    let position = match location.field("position") {
        Some(JsonValue::Null) => None,
        Some(pos @ JsonValue::Object(_)) => Some(ReportPosition {
            line: req_u64(pos, "line", example)?,
            column: req_u64(pos, "column", example)?,
            byte_start: req_u64(pos, "byte_start", example)?,
            byte_end: req_u64(pos, "byte_end", example)?,
        }),
        _ => {
            return Err(ContractError::InvalidReportJson {
                reason: "diagnostic location missing nullable object `position`".to_owned(),
                example: example.to_owned(),
            });
        }
    };

    let excerpt = match entry.field("excerpt") {
        Some(JsonValue::Null) => None,
        Some(ex @ JsonValue::Object(_)) => Some(ReportExcerpt {
            text: req_str(ex, "text", example)?,
            column: req_u64(ex, "column", example)?,
            truncated: req_bool(ex, "truncated", example)?,
        }),
        _ => {
            return Err(ContractError::InvalidReportJson {
                reason: "diagnostic missing nullable object `excerpt`".to_owned(),
                example: example.to_owned(),
            });
        }
    };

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
    })
}

fn req_u64(obj: &JsonValue, key: &str, example: &str) -> Result<u64, ContractError> {
    obj.field(key)
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| ContractError::InvalidReportJson {
            reason: format!("missing integer field `{key}`"),
            example: example.to_owned(),
        })
}

fn req_str(obj: &JsonValue, key: &str, example: &str) -> Result<String, ContractError> {
    obj.field(key)
        .and_then(JsonValue::as_str)
        .map(ToOwned::to_owned)
        .ok_or_else(|| ContractError::InvalidReportJson {
            reason: format!("missing string field `{key}`"),
            example: example.to_owned(),
        })
}

fn req_bool(obj: &JsonValue, key: &str, example: &str) -> Result<bool, ContractError> {
    obj.field(key)
        .and_then(JsonValue::as_bool)
        .ok_or_else(|| ContractError::InvalidReportJson {
            reason: format!("missing boolean field `{key}`"),
            example: example.to_owned(),
        })
}

#[derive(Debug)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(u64),
    Float,
    String(String),
    Array(Vec<Self>),
    Object(Vec<(String, Self)>),
}

impl JsonValue {
    fn field(&self, key: &str) -> Option<&Self> {
        let Self::Object(entries) = self else {
            return None;
        };
        entries
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(text) => Some(text.as_str()),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(value) => Some(*value),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }
}

fn parse_json(input: &str) -> Option<JsonValue> {
    let mut parser = Parser {
        input,
        bytes: input.as_bytes(),
        pos: 0,
    };
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    (parser.pos == parser.bytes.len()).then_some(value)
}

struct Parser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self, depth: usize) -> Option<JsonValue> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            b'n' => self.consume(b"null").then_some(JsonValue::Null),
            b't' => self.consume(b"true").then_some(JsonValue::Bool(true)),
            b'f' => self.consume(b"false").then_some(JsonValue::Bool(false)),
            b'"' => self.parse_string().map(JsonValue::String),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => None,
        }
    }

    fn consume(&mut self, literal: &[u8]) -> bool {
        let Some(slice) = self.bytes.get(self.pos..self.pos + literal.len()) else {
            return false;
        };
        if slice == literal {
            self.pos += literal.len();
            true
        } else {
            false
        }
    }

    fn parse_array(&mut self, depth: usize) -> Option<JsonValue> {
        self.bump()?;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Some(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bump()? {
                b',' => {}
                b']' => return Some(JsonValue::Array(items)),
                _ => return None,
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Option<JsonValue> {
        self.bump()?;
        self.skip_ws();
        let mut entries: Vec<(String, JsonValue)> = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Some(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if entries.iter().any(|(existing, _)| existing == &key) {
                return None;
            }
            self.skip_ws();
            if self.bump()? != b':' {
                return None;
            }
            let value = self.parse_value(depth)?;
            entries.push((key, value));
            self.skip_ws();
            match self.bump()? {
                b',' => {}
                b'}' => return Some(JsonValue::Object(entries)),
                _ => return None,
            }
        }
    }

    fn parse_string(&mut self) -> Option<String> {
        if self.bump()? != b'"' {
            return None;
        }
        let mut out = String::new();
        let mut chunk_start = self.pos;
        while let Some(byte) = self.peek() {
            match byte {
                b'"' => {
                    out.push_str(self.input.get(chunk_start..self.pos)?);
                    self.pos += 1;
                    return Some(out);
                }
                b'\\' => {
                    out.push_str(self.input.get(chunk_start..self.pos)?);
                    self.pos += 1;
                    self.parse_escape(&mut out)?;
                    chunk_start = self.pos;
                }
                0x00..=0x1F => return None,
                _ => self.pos += 1,
            }
        }
        None
    }

    fn parse_escape(&mut self, out: &mut String) -> Option<()> {
        let ch = match self.bump()? {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{0008}',
            b'f' => '\u{000C}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => self.parse_unicode_escape()?,
            _ => return None,
        };
        out.push(ch);
        Some(())
    }

    fn parse_unicode_escape(&mut self) -> Option<char> {
        let first = self.parse_hex4()?;
        if (0xD800..=0xDBFF).contains(&first) {
            if !self.consume(b"\\u") {
                return None;
            }
            let second = self.parse_hex4()?;
            if !(0xDC00..=0xDFFF).contains(&second) {
                return None;
            }
            let code = 0x10000 + ((u32::from(first) - 0xD800) << 10) + (u32::from(second) - 0xDC00);
            char::from_u32(code)
        } else {
            char::from_u32(u32::from(first))
        }
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        let text = self.input.get(self.pos..self.pos + 4)?;
        let value = u16::from_str_radix(text, 16).ok()?;
        self.pos += 4;
        Some(value)
    }

    fn parse_number(&mut self) -> Option<JsonValue> {
        let start = self.pos;
        let negative = self.peek() == Some(b'-');
        if negative {
            self.pos += 1;
        }
        match self.peek()? {
            b'0' => {
                self.pos += 1;
                if self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    return None;
                }
            }
            b'1'..=b'9' => {
                self.consume_digits()?;
            }
            _ => return None,
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            self.consume_digits()?;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            self.consume_digits()?;
        }
        let text = self.input.get(start..self.pos)?;
        if negative || is_float {
            let value: f64 = text.parse().ok()?;
            value.is_finite().then_some(JsonValue::Float)
        } else {
            text.parse::<u64>().ok().map(JsonValue::Number)
        }
    }

    fn consume_digits(&mut self) -> Option<()> {
        let start = self.pos;
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
        (self.pos > start).then_some(())
    }
}
