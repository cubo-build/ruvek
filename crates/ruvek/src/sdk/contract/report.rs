// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Versioned JSON report contract parsing and migration preservation checks.

use super::inventory::ContractError;

/// Current check report JSON schema version expected by the installed interface.
pub const CURRENT_CHECK_SCHEMA_VERSION: u32 = 1;

/// Maximum nesting depth accepted while parsing untrusted JSON reports.
const MAX_DEPTH: usize = 64;

/// Summary of one diagnostic entry extracted from a JSON check report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportDiagnosticSummary {
    id: String,
    rule: String,
    status: String,
    path: String,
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

    /// Root-relative diagnostic path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }
}

/// Structured summary extracted from a check JSON report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportSummary {
    schema_version: u64,
    scope: String,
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
/// Returns [`ContractError::InvalidReportJson`] for malformed JSON or missing fields, and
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

/// Verifies that a migrated report (current schema version) preserves `scope`, findings, and
/// `complete` from a previous-version report fixture.
///
/// Note: live conversion from prior schema versions is owned by the separate upgrade converter
/// contract (`sdk::upgrade`). This helper validates the post-migration preservation invariant
/// without duplicating conversion logic.
///
/// # Errors
/// Returns [`ContractError::InvalidReportJson`], [`ContractError::UnsupportedReportVersion`], or
/// [`ContractError::MigrationDrift`] if either report is invalid or any invariant was not
/// preserved.
pub fn verify_migrated_report(
    previous_json: &str,
    migrated_json: &str,
    example: &str,
) -> Result<MigrationComparison, ContractError> {
    let previous = parse_report_summary_any_version(previous_json, example)?;
    let migrated = parse_check_report_json(migrated_json, example)?;

    if previous.scope != migrated.scope {
        return Err(ContractError::MigrationDrift {
            reason: format!(
                "scope changed from `{}` to `{}`",
                previous.scope, migrated.scope
            ),
            example: example.to_owned(),
        });
    }
    if previous.complete != migrated.complete {
        return Err(ContractError::MigrationDrift {
            reason: format!(
                "completion changed from `{}` to `{}`",
                previous.complete, migrated.complete
            ),
            example: example.to_owned(),
        });
    }
    if previous.outcome != migrated.outcome {
        return Err(ContractError::MigrationDrift {
            reason: format!(
                "outcome changed from `{}` to `{}`",
                previous.outcome, migrated.outcome
            ),
            example: example.to_owned(),
        });
    }
    if previous.diagnostics != migrated.diagnostics {
        return Err(ContractError::MigrationDrift {
            reason: format!(
                "diagnostics differed after migration ({} before vs {} after)",
                previous.diagnostics.len(),
                migrated.diagnostics.len()
            ),
            example: example.to_owned(),
        });
    }

    Ok(MigrationComparison {
        previous_version: previous.schema_version,
        migrated_version: migrated.schema_version,
        scope: migrated.scope,
        complete: migrated.complete,
        finding_count: migrated.diagnostics.len(),
    })
}

fn parse_report_summary_any_version(
    json: &str,
    example: &str,
) -> Result<ReportSummary, ContractError> {
    let root = parse_json(json).ok_or_else(|| ContractError::InvalidReportJson {
        reason: "document is not valid JSON".to_owned(),
        example: example.to_owned(),
    })?;
    let schema_version = root
        .field("schema_version")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| ContractError::InvalidReportJson {
            reason: "missing integer field `schema_version`".to_owned(),
            example: example.to_owned(),
        })?;
    let scope = root
        .field("scope")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ContractError::InvalidReportJson {
            reason: "missing string field `scope`".to_owned(),
            example: example.to_owned(),
        })?
        .to_owned();
    let outcome = root
        .field("outcome")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ContractError::InvalidReportJson {
            reason: "missing string field `outcome`".to_owned(),
            example: example.to_owned(),
        })?
        .to_owned();
    let complete = root
        .field("complete")
        .and_then(JsonValue::as_bool)
        .ok_or_else(|| ContractError::InvalidReportJson {
            reason: "missing boolean field `complete`".to_owned(),
            example: example.to_owned(),
        })?;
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
        let id = req_str(entry, "id", example)?;
        let rule = req_str(entry, "rule", example)?;
        let status = req_str(entry, "status", example)?;
        let location = entry
            .field("location")
            .ok_or_else(|| ContractError::InvalidReportJson {
                reason: "diagnostic missing `location`".to_owned(),
                example: example.to_owned(),
            })?;
        let path = req_str(location, "path", example)?;
        diagnostics.push(ReportDiagnosticSummary {
            id,
            rule,
            status,
            path,
        });
    }

    Ok(ReportSummary {
        schema_version,
        scope,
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
            .rev()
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
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Some(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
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
        self.consume_digits()?;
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
