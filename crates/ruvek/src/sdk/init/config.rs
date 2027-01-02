// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use super::{InitError, Module, Preset};

/// The name of the versioned project configuration file at the repository root.
pub const CONFIG_FILE_NAME: &str = "ruvek.toml";

/// The supported schema version for [`CONFIG_FILE_NAME`].
pub const CONFIG_VERSION: u32 = 1;

/// Persisted project configuration loaded from `ruvek.toml`.
///
/// Project settings stay separate from transient [`InvocationOverrides`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectConfig {
    version: u32,
    preset: Option<Preset>,
    modules: BTreeMap<Module, bool>,
    rules: BTreeMap<String, String>,
    rule_tables: BTreeSet<String>,
    rule_settings: BTreeMap<(String, String), String>,
}

impl Default for ProjectConfig {
    fn default() -> Self {
        Self {
            version: CONFIG_VERSION,
            preset: None,
            modules: BTreeMap::new(),
            rules: BTreeMap::new(),
            rule_tables: BTreeSet::new(),
            rule_settings: BTreeMap::new(),
        }
    }
}

impl ProjectConfig {
    /// Schema version declared by the project configuration.
    #[must_use]
    pub const fn version(&self) -> u32 {
        self.version
    }

    /// Framework preset declared in the project file, if any.
    #[must_use]
    pub const fn preset(&self) -> Option<Preset> {
        self.preset
    }

    /// Explicit module choice declared in the project file, if any.
    #[must_use]
    pub fn module(&self, module: Module) -> Option<bool> {
        self.modules.get(&module).copied()
    }

    /// Explicit module choices declared in the project file.
    #[must_use]
    pub const fn modules(&self) -> &BTreeMap<Module, bool> {
        &self.modules
    }

    /// Explicit per-rule state overrides declared under `[rules]` or `[rules.<id>]` in the project file.
    #[must_use]
    pub const fn rules(&self) -> &BTreeMap<String, String> {
        &self.rules
    }

    /// Explicit `[rules.<id>]` subtables declared in the project file, including empty tables.
    #[must_use]
    pub const fn rule_tables(&self) -> &BTreeSet<String> {
        &self.rule_tables
    }

    /// Explicit per-rule settings declared under `[rules.<id>]` in the project file.
    #[must_use]
    pub const fn rule_settings(&self) -> &BTreeMap<(String, String), String> {
        &self.rule_settings
    }

    pub(crate) fn set_preset(&mut self, preset: Preset) {
        self.preset = Some(preset);
    }

    pub(crate) fn set_module(&mut self, module: Module, enabled: bool) {
        self.modules.insert(module, enabled);
    }

    /// Parses a versioned `ruvek.toml` document.
    ///
    /// # Errors
    ///
    /// Returns an error if the syntax is invalid, the schema version is missing
    /// or unsupported, any key or module is unknown, any key is duplicated, or
    /// any value has the wrong type.
    pub fn parse(text: &str) -> Result<Self, InitError> {
        parse_document(text).map(|(config, _)| config)
    }

    /// Renders this configuration in canonical TOML form.
    #[must_use]
    pub fn render_canonical(&self) -> String {
        let mut out = format!("version = {}\n", self.version);
        if let Some(preset) = self.preset {
            out.push_str(&format!("preset = \"{preset}\"\n"));
        }
        if !self.modules.is_empty() {
            out.push_str("\n[modules]\n");
            for (module, enabled) in &self.modules {
                out.push_str(&format!("{module} = {enabled}\n"));
            }
        }

        let mut subtable_rules: BTreeSet<&str> =
            self.rule_tables.iter().map(String::as_str).collect();
        for (rule, _) in self.rule_settings.keys() {
            subtable_rules.insert(rule.as_str());
        }

        let mut wrote_rules_header = false;
        for (rule, state) in &self.rules {
            if subtable_rules.contains(rule.as_str()) {
                continue;
            }
            if !wrote_rules_header {
                out.push_str("\n[rules]\n");
                wrote_rules_header = true;
            }
            out.push_str(&format!("{rule} = {}\n", format_toml_string(state)));
        }

        for rule in subtable_rules {
            out.push_str(&format!("\n[rules.{rule}]\n"));
            if let Some(state) = self.rules.get(rule) {
                out.push_str(&format!("state = {}\n", format_toml_string(state)));
            }
            for ((setting_rule, key), value) in &self.rule_settings {
                if setting_rule == rule {
                    out.push_str(&format!("{key} = {}\n", format_toml_string(value)));
                }
            }
        }
        out
    }
}

impl FromStr for ProjectConfig {
    type Err = InitError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

#[derive(Clone, PartialEq, Eq)]
enum Section {
    Root,
    Modules,
    Rules,
    RuleTable(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedLine {
    pub(crate) body: String,
    pub(crate) eol: String,
    pub(crate) kind: ParsedLineKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ParsedLineKind {
    BlankOrComment,
    ModulesHeader,
    OtherTableHeader,
    Version,
    Preset {
        value_start: usize,
        value_end: usize,
    },
    Module {
        module: Module,
        dotted: bool,
        value_start: usize,
        value_end: usize,
    },
}

pub(crate) fn parse_document(text: &str) -> Result<(ProjectConfig, Vec<ParsedLine>), InitError> {
    let mut config = ProjectConfig::default();
    let mut seen_version = false;
    let mut seen_preset = false;
    let mut seen_modules_table = false;
    let mut seen_dotted_modules = false;
    let mut seen_rules_table = false;
    let mut seen_dotted_rules = false;
    let mut seen_scalar_rules = BTreeSet::<String>::new();
    let mut section = Section::Root;
    let mut parsed_lines = Vec::new();

    let body = text.strip_prefix('\u{feff}').unwrap_or(text);
    for (index, raw_slice) in body.split_inclusive('\n').enumerate() {
        let line_no = index + 1;
        let (line_body, eol) = if let Some(stripped) = raw_slice.strip_suffix("\r\n") {
            (stripped, "\r\n")
        } else if let Some(stripped) = raw_slice.strip_suffix('\n') {
            (stripped, "\n")
        } else {
            (raw_slice, "")
        };

        let code = strip_comment(line_body, line_no)?;
        let trimmed = code.trim();
        if trimmed.is_empty() {
            parsed_lines.push(ParsedLine {
                body: line_body.to_owned(),
                eol: eol.to_owned(),
                kind: ParsedLineKind::BlankOrComment,
            });
            continue;
        }

        if let Some(header) = trimmed.strip_prefix('[') {
            if header.starts_with('[') {
                return Err(InitError::Syntax {
                    line: line_no,
                    message: "array of tables is not supported".to_owned(),
                });
            }
            let Some(name) = header.strip_suffix(']') else {
                return Err(InitError::Syntax {
                    line: line_no,
                    message: "unterminated table header".to_owned(),
                });
            };
            let table = name.trim();
            if table == "modules" {
                if seen_modules_table || seen_dotted_modules {
                    return Err(InitError::DuplicateKey {
                        key: "modules".to_owned(),
                    });
                }
                seen_modules_table = true;
                section = Section::Modules;
                parsed_lines.push(ParsedLine {
                    body: line_body.to_owned(),
                    eol: eol.to_owned(),
                    kind: ParsedLineKind::ModulesHeader,
                });
                continue;
            }
            if table == "rules" {
                if seen_rules_table || seen_dotted_rules {
                    return Err(InitError::DuplicateKey {
                        key: "rules".to_owned(),
                    });
                }
                seen_rules_table = true;
                section = Section::Rules;
                parsed_lines.push(ParsedLine {
                    body: line_body.to_owned(),
                    eol: eol.to_owned(),
                    kind: ParsedLineKind::OtherTableHeader,
                });
                continue;
            }
            if let Some(rule_id) = parse_rule_table_header(table, line_no)? {
                if seen_scalar_rules.contains(rule_id)
                    || !config.rule_tables.insert(rule_id.to_owned())
                {
                    return Err(InitError::DuplicateKey {
                        key: format!("rules.{rule_id}"),
                    });
                }
                section = Section::RuleTable(rule_id.to_owned());
                parsed_lines.push(ParsedLine {
                    body: line_body.to_owned(),
                    eol: eol.to_owned(),
                    kind: ParsedLineKind::OtherTableHeader,
                });
                continue;
            }
            return Err(InitError::UnknownSetting {
                key: table.to_owned(),
            });
        }

        let Some(eq_pos) = code.find('=') else {
            return Err(InitError::Syntax {
                line: line_no,
                message: "expected `key = value`".to_owned(),
            });
        };
        let key = code[..eq_pos].trim();
        let after_eq = &code[eq_pos + 1..];
        let leading_ws = after_eq.len() - after_eq.trim_start().len();
        let value = after_eq.trim();
        if key.is_empty() || value.is_empty() {
            return Err(InitError::Syntax {
                line: line_no,
                message: "expected non-empty key and value".to_owned(),
            });
        }
        let value_start = eq_pos + 1 + leading_ws;
        let value_end = value_start + value.len();

        let kind = match &section {
            Section::Root => {
                if let Some(module_key) = parse_dotted_module_key(key, line_no)? {
                    seen_dotted_modules = true;
                    let module = parse_module_entry(&mut config, module_key, value, line_no)?;
                    ParsedLineKind::Module {
                        module,
                        dotted: true,
                        value_start,
                        value_end,
                    }
                } else if let Some(rule_key) = parse_dotted_rule_key(key, line_no)? {
                    seen_dotted_rules = true;
                    parse_scalar_rule_state_entry(
                        &mut config,
                        &mut seen_scalar_rules,
                        rule_key,
                        value,
                        line_no,
                    )?;
                    ParsedLineKind::BlankOrComment
                } else if key == "version" {
                    if seen_version {
                        return Err(InitError::DuplicateKey {
                            key: "version".to_owned(),
                        });
                    }
                    let parsed = parse_version(value, line_no)?;
                    if parsed != u64::from(CONFIG_VERSION) {
                        return Err(InitError::InvalidVersion {
                            found: Some(parsed),
                            expected: CONFIG_VERSION,
                        });
                    }
                    config.version = CONFIG_VERSION;
                    seen_version = true;
                    ParsedLineKind::Version
                } else if key == "preset" {
                    if seen_preset {
                        return Err(InitError::DuplicateKey {
                            key: "preset".to_owned(),
                        });
                    }
                    let name = parse_string("preset", value, line_no)?;
                    let preset = name.parse::<Preset>().map_err(InitError::UnknownPreset)?;
                    config.preset = Some(preset);
                    seen_preset = true;
                    ParsedLineKind::Preset {
                        value_start,
                        value_end,
                    }
                } else {
                    return Err(InitError::UnknownSetting {
                        key: key.to_owned(),
                    });
                }
            }
            Section::Modules => {
                let module = parse_module_entry(&mut config, key, value, line_no)?;
                ParsedLineKind::Module {
                    module,
                    dotted: false,
                    value_start,
                    value_end,
                }
            }
            Section::Rules => {
                parse_scalar_rule_state_entry(
                    &mut config,
                    &mut seen_scalar_rules,
                    key,
                    value,
                    line_no,
                )?;
                ParsedLineKind::BlankOrComment
            }
            Section::RuleTable(rule_id) => {
                parse_rule_table_entry(&mut config, rule_id, key, value, line_no)?;
                ParsedLineKind::BlankOrComment
            }
        };

        parsed_lines.push(ParsedLine {
            body: line_body.to_owned(),
            eol: eol.to_owned(),
            kind,
        });
    }

    if !seen_version {
        return Err(InitError::InvalidVersion {
            found: None,
            expected: CONFIG_VERSION,
        });
    }
    Ok((config, parsed_lines))
}

fn parse_dotted_module_key(key: &str, line_no: usize) -> Result<Option<&str>, InitError> {
    if !key.contains('.') {
        return Ok(None);
    }
    let mut parts = key.split('.');
    let first = parts.next().unwrap_or("").trim();
    if first != "modules" {
        return Ok(None);
    }
    let second = parts.next().map_or("", str::trim);
    if parts.next().is_some() {
        return Err(InitError::UnknownSetting {
            key: key.to_owned(),
        });
    }
    if second.is_empty() {
        return Err(InitError::Syntax {
            line: line_no,
            message: "expected module name".to_owned(),
        });
    }
    Ok(Some(second))
}

fn parse_module_entry(
    config: &mut ProjectConfig,
    key: &str,
    value: &str,
    line_no: usize,
) -> Result<Module, InitError> {
    if key.is_empty() {
        return Err(InitError::Syntax {
            line: line_no,
            message: "expected module name".to_owned(),
        });
    }
    let module = key
        .parse::<Module>()
        .map_err(|_| InitError::UnknownSetting {
            key: format!("modules.{key}"),
        })?;
    let enabled = parse_bool(&format!("modules.{key}"), value)?;
    if config.modules.insert(module, enabled).is_some() {
        return Err(InitError::DuplicateKey {
            key: format!("modules.{key}"),
        });
    }
    Ok(module)
}

fn is_toml_bare_key(raw: &str) -> bool {
    !raw.is_empty()
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn format_toml_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if control.is_control() => {
                out.push_str(&format!("\\u{:04X}", u32::from(control)));
            }
            plain => out.push(plain),
        }
    }
    out.push('"');
    out
}

fn parse_rule_table_header(table: &str, line_no: usize) -> Result<Option<&str>, InitError> {
    if !table.contains('.') {
        return Ok(None);
    }
    let mut parts = table.split('.');
    let first = parts.next().unwrap_or("").trim();
    if first != "rules" {
        return Ok(None);
    }
    let second = parts.next().map_or("", str::trim);
    if parts.next().is_some() {
        return Err(InitError::UnknownSetting {
            key: table.to_owned(),
        });
    }
    if !is_toml_bare_key(second) {
        return Err(InitError::Syntax {
            line: line_no,
            message: "expected rule id".to_owned(),
        });
    }
    Ok(Some(second))
}

fn parse_dotted_rule_key(key: &str, line_no: usize) -> Result<Option<&str>, InitError> {
    if !key.contains('.') {
        return Ok(None);
    }
    let mut parts = key.split('.');
    let first = parts.next().unwrap_or("").trim();
    if first != "rules" {
        return Ok(None);
    }
    let second = parts.next().map_or("", str::trim);
    if parts.next().is_some() {
        return Err(InitError::UnknownSetting {
            key: key.to_owned(),
        });
    }
    if !is_toml_bare_key(second) {
        return Err(InitError::Syntax {
            line: line_no,
            message: "expected rule id".to_owned(),
        });
    }
    Ok(Some(second))
}

fn parse_scalar_rule_state_entry(
    config: &mut ProjectConfig,
    seen_scalar_rules: &mut BTreeSet<String>,
    rule_id: &str,
    value: &str,
    line_no: usize,
) -> Result<(), InitError> {
    if !is_toml_bare_key(rule_id) {
        return Err(InitError::Syntax {
            line: line_no,
            message: "expected rule id".to_owned(),
        });
    }
    let state = parse_string(&format!("rules.{rule_id}"), value, line_no)?;
    if config.rule_tables.contains(rule_id)
        || !seen_scalar_rules.insert(rule_id.to_owned())
        || config.rules.insert(rule_id.to_owned(), state).is_some()
    {
        return Err(InitError::DuplicateKey {
            key: format!("rules.{rule_id}"),
        });
    }
    Ok(())
}

fn parse_rule_table_entry(
    config: &mut ProjectConfig,
    rule_id: &str,
    key: &str,
    value: &str,
    line_no: usize,
) -> Result<(), InitError> {
    if !is_toml_bare_key(key) {
        return Err(InitError::Syntax {
            line: line_no,
            message: "expected rule setting key".to_owned(),
        });
    }
    if key == "state" {
        let state = parse_string(&format!("rules.{rule_id}.state"), value, line_no)?;
        if config.rules.insert(rule_id.to_owned(), state).is_some() {
            return Err(InitError::DuplicateKey {
                key: format!("rules.{rule_id}.state"),
            });
        }
        return Ok(());
    }
    let setting = parse_string(&format!("rules.{rule_id}.{key}"), value, line_no)?;
    if config
        .rule_settings
        .insert((rule_id.to_owned(), key.to_owned()), setting)
        .is_some()
    {
        return Err(InitError::DuplicateKey {
            key: format!("rules.{rule_id}.{key}"),
        });
    }
    Ok(())
}

fn parse_version(raw: &str, line_no: usize) -> Result<u64, InitError> {
    if raw.starts_with('"')
        || raw.starts_with('\'')
        || raw == "true"
        || raw == "false"
        || raw.starts_with('-')
    {
        return Err(InitError::WrongType {
            key: "version".to_owned(),
            expected: "a positive integer",
        });
    }
    if !is_valid_toml_unsigned_decimal(raw) {
        return Err(InitError::Syntax {
            line: line_no,
            message: "invalid integer literal for `version`".to_owned(),
        });
    }
    let cleaned: String = raw.chars().filter(|&ch| ch != '_').collect();
    cleaned.parse::<u64>().map_err(|_| InitError::Syntax {
        line: line_no,
        message: "invalid integer literal for `version`".to_owned(),
    })
}

fn is_valid_toml_unsigned_decimal(raw: &str) -> bool {
    if raw == "0" {
        return true;
    }
    let bytes = raw.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !matches!(first, b'1'..=b'9') || bytes.last() == Some(&b'_') {
        return false;
    }
    let mut prev_underscore = false;
    for &byte in &bytes[1..] {
        match byte {
            b'0'..=b'9' => prev_underscore = false,
            b'_' if !prev_underscore => prev_underscore = true,
            _ => return false,
        }
    }
    true
}

fn parse_bool(key: &str, raw: &str) -> Result<bool, InitError> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(InitError::WrongType {
            key: key.to_owned(),
            expected: "a boolean",
        }),
    }
}

fn parse_string(key: &str, raw: &str, line_no: usize) -> Result<String, InitError> {
    if let Some(inner) = raw.strip_prefix('"') {
        let Some(inner) = inner.strip_suffix('"') else {
            return Err(InitError::Syntax {
                line: line_no,
                message: "unterminated string literal".to_owned(),
            });
        };
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('b') => out.push('\u{0008}'),
                    Some('f') => out.push('\u{000c}'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('u') => out.push(parse_unicode_escape(&mut chars, 4, line_no)?),
                    Some('U') => out.push(parse_unicode_escape(&mut chars, 8, line_no)?),
                    _ => {
                        return Err(InitError::Syntax {
                            line: line_no,
                            message: "unsupported escape sequence".to_owned(),
                        });
                    }
                }
            } else if ch == '"' {
                return Err(InitError::Syntax {
                    line: line_no,
                    message: "unexpected trailing characters after string literal".to_owned(),
                });
            } else if ch != '\t' && ch.is_control() {
                return Err(InitError::Syntax {
                    line: line_no,
                    message: "unescaped control character in string literal".to_owned(),
                });
            } else {
                out.push(ch);
            }
        }
        return Ok(out);
    }
    if let Some(inner) = raw.strip_prefix('\'') {
        let Some(inner) = inner.strip_suffix('\'') else {
            return Err(InitError::Syntax {
                line: line_no,
                message: "unterminated literal string".to_owned(),
            });
        };
        if inner.contains('\'') {
            return Err(InitError::Syntax {
                line: line_no,
                message: "unexpected trailing characters after literal string".to_owned(),
            });
        }
        if inner.chars().any(|ch| ch != '\t' && ch.is_control()) {
            return Err(InitError::Syntax {
                line: line_no,
                message: "control character in literal string".to_owned(),
            });
        }
        return Ok(inner.to_owned());
    }
    Err(InitError::WrongType {
        key: key.to_owned(),
        expected: "a string",
    })
}

fn parse_unicode_escape(
    chars: &mut std::str::Chars<'_>,
    digits: usize,
    line_no: usize,
) -> Result<char, InitError> {
    let mut code: u32 = 0;
    for _ in 0..digits {
        let Some(digit) = chars.next().and_then(|ch| ch.to_digit(16)) else {
            return Err(InitError::Syntax {
                line: line_no,
                message: "invalid unicode escape sequence".to_owned(),
            });
        };
        code = (code << 4) | digit;
    }
    char::from_u32(code).ok_or_else(|| InitError::Syntax {
        line: line_no,
        message: "invalid unicode scalar value".to_owned(),
    })
}

fn strip_comment(line: &str, line_no: usize) -> Result<&str, InitError> {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return Ok(&line[..idx]),
                _ => {}
            }
        }
    }
    if in_double || in_single {
        return Err(InitError::Syntax {
            line: line_no,
            message: "unterminated string literal".to_owned(),
        });
    }
    Ok(line)
}

/// Result of reading `ruvek.toml` from a project root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedProject {
    path: PathBuf,
    exists: bool,
    raw_text: Option<String>,
    config: ProjectConfig,
}

impl LoadedProject {
    /// Path to `ruvek.toml` under the requested root.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether `ruvek.toml` already existed on disk.
    #[must_use]
    pub const fn exists(&self) -> bool {
        self.exists
    }

    /// Original file contents when `ruvek.toml` existed.
    #[must_use]
    pub fn raw_text(&self) -> Option<&str> {
        self.raw_text.as_deref()
    }

    /// Parsed project configuration, or defaults when the file did not exist.
    #[must_use]
    pub const fn config(&self) -> &ProjectConfig {
        &self.config
    }
}

/// Reads `ruvek.toml` from `root`; a missing file yields an empty project layer.
///
/// Non-regular files (including symbolic links and directories) are rejected
/// before reading.
///
/// # Errors
///
/// Returns an error if the path is not a regular file, cannot be read, or
/// fails schema validation.
pub fn load_project(root: impl AsRef<Path>) -> Result<LoadedProject, InitError> {
    let root = root.as_ref();
    if root.as_os_str().is_empty() {
        return Err(InitError::InvalidRoot {
            path: root.to_path_buf(),
            reason: "path cannot be empty",
        });
    }
    match fs::symlink_metadata(root) {
        Err(source) => {
            return Err(InitError::Read {
                path: root.to_path_buf(),
                source,
            });
        }
        Ok(meta) if !meta.is_dir() => return Err(InitError::NotDirectory(root.to_path_buf())),
        Ok(_) => {}
    }

    let abs_root = fs::canonicalize(root).map_err(|source| InitError::Read {
        path: root.to_path_buf(),
        source,
    })?;
    let path = abs_root.join(CONFIG_FILE_NAME);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(LoadedProject {
            path,
            exists: false,
            raw_text: None,
            config: ProjectConfig::default(),
        }),
        Err(source) => Err(InitError::Read { path, source }),
        Ok(meta) if !meta.is_file() => Err(InitError::NotRegularFile(path)),
        Ok(_) => {
            let text = fs::read_to_string(&path).map_err(|source| InitError::Read {
                path: path.clone(),
                source,
            })?;
            let config = ProjectConfig::parse(&text)?;
            Ok(LoadedProject {
                path,
                exists: true,
                raw_text: Some(text),
                config,
            })
        }
    }
}

/// Transient overrides scoped to one invocation and never persisted to `ruvek.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InvocationOverrides {
    preset: Option<Preset>,
    modules: BTreeMap<Module, bool>,
}

impl InvocationOverrides {
    /// Creates an empty set of invocation overrides.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets an invocation-only preset override.
    ///
    /// # Errors
    ///
    /// Returns [`InitError::ConflictingOverride`] if a different preset override
    /// was already specified.
    pub fn with_preset(mut self, preset: Preset) -> Result<Self, InitError> {
        self.set_preset(preset)?;
        Ok(self)
    }

    /// Mutably sets an invocation-only preset override.
    ///
    /// # Errors
    ///
    /// Returns [`InitError::ConflictingOverride`] if a different preset override
    /// was already specified.
    pub fn set_preset(&mut self, preset: Preset) -> Result<(), InitError> {
        if let Some(existing) = self.preset
            && existing != preset
        {
            return Err(InitError::ConflictingOverride {
                setting: "override.preset".to_owned(),
            });
        }
        self.preset = Some(preset);
        Ok(())
    }

    /// Sets an invocation-only module override.
    ///
    /// # Errors
    ///
    /// Returns [`InitError::ConflictingOverride`] if the same module was already
    /// overridden to the opposite state.
    pub fn with_module(mut self, module: Module, enabled: bool) -> Result<Self, InitError> {
        self.set_module(module, enabled)?;
        Ok(self)
    }

    /// Mutably sets an invocation-only module override.
    ///
    /// # Errors
    ///
    /// Returns [`InitError::ConflictingOverride`] if the same module was already
    /// overridden to the opposite state.
    pub fn set_module(&mut self, module: Module, enabled: bool) -> Result<(), InitError> {
        if let Some(&existing) = self.modules.get(&module)
            && existing != enabled
        {
            return Err(InitError::ConflictingOverride {
                setting: format!("override.modules.{module}"),
            });
        }
        self.modules.insert(module, enabled);
        Ok(())
    }

    /// Preset override, if set.
    #[must_use]
    pub const fn preset(&self) -> Option<Preset> {
        self.preset
    }

    /// Module overrides for this invocation.
    #[must_use]
    pub const fn modules(&self) -> &BTreeMap<Module, bool> {
        &self.modules
    }
}

/// Which configuration layer supplied a resolved value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ValueSource {
    /// Hard-coded framework default.
    BuiltinDefault,
    /// Baseline from the active framework [`Preset`].
    FrameworkPreset,
    /// Persisted value from `ruvek.toml`.
    Project,
    /// Transient override from the current invocation.
    InvocationOverride,
}

impl ValueSource {
    /// Short lowercase label for display and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BuiltinDefault => "default",
            Self::FrameworkPreset => "preset",
            Self::Project => "project",
            Self::InvocationOverride => "override",
        }
    }
}

impl fmt::Display for ValueSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Resolved configuration after applying built-in defaults, framework preset,
/// project settings, and explicit invocation overrides in that exact order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveConfig {
    version: u32,
    preset: Preset,
    preset_source: ValueSource,
    modules: BTreeMap<Module, (bool, ValueSource)>,
}

impl EffectiveConfig {
    /// Schema version of the effective configuration.
    #[must_use]
    pub const fn version(&self) -> u32 {
        self.version
    }

    /// Effective framework preset.
    #[must_use]
    pub const fn preset(&self) -> Preset {
        self.preset
    }

    /// Layer that supplied [`Self::preset`].
    #[must_use]
    pub const fn preset_source(&self) -> ValueSource {
        self.preset_source
    }

    /// Whether `module` is enabled in the effective configuration.
    #[must_use]
    pub fn is_module_enabled(&self, module: Module) -> bool {
        self.modules
            .get(&module)
            .is_some_and(|&(enabled, _)| enabled)
    }

    /// Layer that supplied the effective state of `module`.
    #[must_use]
    pub fn module_source(&self, module: Module) -> ValueSource {
        self.modules
            .get(&module)
            .map_or(ValueSource::BuiltinDefault, |&(_, source)| source)
    }

    /// Writes a deterministic human-readable summary shared by CLI and SDK.
    ///
    /// # Errors
    ///
    /// Propagates any write error from `out`.
    pub fn write_text(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(out, "version = {}", self.version)?;
        writeln!(out, "preset = {} ({})", self.preset, self.preset_source)?;
        for module in Module::ALL {
            let enabled = self.is_module_enabled(module);
            let source = self.module_source(module);
            writeln!(out, "modules.{module} = {enabled} ({source})")?;
        }
        Ok(())
    }
}

/// Resolves built-in defaults, framework preset, project settings, and
/// invocation overrides in that order.
#[must_use]
pub fn resolve_effective(
    project: Option<&ProjectConfig>,
    overrides: &InvocationOverrides,
) -> EffectiveConfig {
    // 1. Built-in defaults.
    let mut preset = Preset::default();
    let mut preset_source = ValueSource::BuiltinDefault;
    let mut modules: BTreeMap<Module, (bool, ValueSource)> = Module::ALL
        .into_iter()
        .map(|module| (module, (false, ValueSource::BuiltinDefault)))
        .collect();

    // Determine active preset from project settings and invocation overrides.
    if let Some(project_preset) = project.and_then(ProjectConfig::preset) {
        preset = project_preset;
        preset_source = ValueSource::Project;
    }
    if let Some(override_preset) = overrides.preset() {
        preset = override_preset;
        preset_source = ValueSource::InvocationOverride;
    }

    // 2. Framework preset baseline.
    for module in Module::ALL {
        if preset.default_module_enabled(module) {
            modules.insert(module, (true, ValueSource::FrameworkPreset));
        }
    }

    // 3. Project settings.
    if let Some(project) = project {
        for (&module, &enabled) in project.modules() {
            modules.insert(module, (enabled, ValueSource::Project));
        }
    }

    // 4. Explicit invocation overrides.
    for (&module, &enabled) in overrides.modules() {
        modules.insert(module, (enabled, ValueSource::InvocationOverride));
    }

    EffectiveConfig {
        version: project.map_or(CONFIG_VERSION, ProjectConfig::version),
        preset,
        preset_source,
        modules,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CONFIG_VERSION, InitError, InvocationOverrides, Module, Preset, ProjectConfig, ValueSource,
        resolve_effective,
    };

    #[test]
    fn parses_versioned_project_config_with_comments_and_bom() {
        let text = "\u{feff}# Project settings\r\nversion = 1\r\npreset = \"strict\" # comment\r\n\r\n[modules]\r\ncheck = true\r\nbench = false\r\n";
        let config = ProjectConfig::parse(text).unwrap();
        assert_eq!(config.version(), CONFIG_VERSION);
        assert_eq!(config.preset(), Some(Preset::Strict));
        assert_eq!(config.module(Module::Check), Some(true));
        assert_eq!(config.module(Module::Bench), Some(false));
        assert_eq!(config.module(Module::Sandbox), None);
    }

    #[test]
    fn rejects_invalid_or_missing_version() {
        assert!(matches!(
            ProjectConfig::parse("preset = \"recommended\"\n"),
            Err(InitError::InvalidVersion {
                found: None,
                expected: 1
            })
        ));
        assert!(matches!(
            ProjectConfig::parse("version = 0\n"),
            Err(InitError::InvalidVersion {
                found: Some(0),
                expected: 1
            })
        ));
        assert!(matches!(
            ProjectConfig::parse("version = 2\n"),
            Err(InitError::InvalidVersion {
                found: Some(2),
                expected: 1
            })
        ));
        assert!(matches!(
            ProjectConfig::parse("version = \"1\"\n"),
            Err(InitError::WrongType { key, .. }) if key == "version"
        ));
        for malformed in ["_1", "1_", "01", "1__0", "0_1"] {
            assert!(
                matches!(
                    ProjectConfig::parse(&format!("version = {malformed}\n")),
                    Err(InitError::Syntax { .. })
                ),
                "expected syntax error for version = {malformed}"
            );
        }
    }

    #[test]
    fn rejects_mixing_dotted_modules_and_modules_table() {
        assert!(matches!(
            ProjectConfig::parse("version = 1\nmodules.bench = false\n[modules]\ncheck = true\n"),
            Err(InitError::DuplicateKey { key }) if key == "modules"
        ));
        assert!(matches!(
            ProjectConfig::parse("version = 1\nmodules.bench = false\n[ modules ]\ncheck = true\n"),
            Err(InitError::DuplicateKey { key }) if key == "modules"
        ));
    }

    #[test]
    fn rejects_unknown_settings_and_duplicates() {
        assert!(matches!(
            ProjectConfig::parse("version = 1\nextra = true\n"),
            Err(InitError::UnknownSetting { key }) if key == "extra"
        ));
        assert!(matches!(
            ProjectConfig::parse("version = 1\n[modules]\nlint = true\n"),
            Err(InitError::UnknownSetting { key }) if key == "modules.lint"
        ));
        assert!(matches!(
            ProjectConfig::parse("version = 1\n[unknown_section]\ncheck = \"deny\"\n"),
            Err(InitError::UnknownSetting { key }) if key == "unknown_section"
        ));
        assert!(matches!(
            ProjectConfig::parse(
                "version = 1\n[rules]\nfoo = \"off\"\nfoo = \"blocking\"\n"
            ),
            Err(InitError::DuplicateKey { key }) if key == "rules.foo"
        ));
        assert!(matches!(
            ProjectConfig::parse("version = 1\nrules.foo = \"off\"\n[rules]\nbar = \"blocking\"\n"),
            Err(InitError::DuplicateKey { key }) if key == "rules"
        ));
        assert!(matches!(
            ProjectConfig::parse("version = 1\nversion = 1\n"),
            Err(InitError::DuplicateKey { key }) if key == "version"
        ));
        assert!(matches!(
            ProjectConfig::parse("version = 1\n[modules]\ncheck = true\ncheck = false\n"),
            Err(InitError::DuplicateKey { key }) if key == "modules.check"
        ));
    }

    #[test]
    fn resolves_four_layers_in_order_and_isolates_overrides() {
        let project =
            ProjectConfig::parse("version = 1\npreset = \"strict\"\n\n[modules]\nbench = false\n")
                .unwrap();
        let overrides = InvocationOverrides::new()
            .with_module(Module::Bench, true)
            .unwrap()
            .with_preset(Preset::Pedantic)
            .unwrap();

        let with_override = resolve_effective(Some(&project), &overrides);
        assert_eq!(with_override.preset(), Preset::Pedantic);
        assert_eq!(
            with_override.preset_source(),
            ValueSource::InvocationOverride
        );
        assert!(with_override.is_module_enabled(Module::Bench));
        assert_eq!(
            with_override.module_source(Module::Bench),
            ValueSource::InvocationOverride
        );
        assert!(with_override.is_module_enabled(Module::Sandbox));
        assert_eq!(
            with_override.module_source(Module::Sandbox),
            ValueSource::FrameworkPreset
        );

        let after_expiry = resolve_effective(Some(&project), &InvocationOverrides::new());
        assert_eq!(after_expiry.preset(), Preset::Strict);
        assert_eq!(after_expiry.preset_source(), ValueSource::Project);
        assert!(!after_expiry.is_module_enabled(Module::Bench));
        assert_eq!(
            after_expiry.module_source(Module::Bench),
            ValueSource::Project
        );
        assert!(!after_expiry.is_module_enabled(Module::Sandbox));
        assert_eq!(
            after_expiry.module_source(Module::Sandbox),
            ValueSource::BuiltinDefault
        );
    }

    #[test]
    fn rejects_contradictory_invocation_overrides() {
        let err = InvocationOverrides::new()
            .with_module(Module::Check, true)
            .unwrap()
            .with_module(Module::Check, false)
            .unwrap_err();
        assert!(matches!(err, InitError::ConflictingOverride { .. }));

        let preset_err = InvocationOverrides::new()
            .with_preset(Preset::Recommended)
            .unwrap()
            .with_preset(Preset::Strict)
            .unwrap_err();
        assert!(matches!(preset_err, InitError::ConflictingOverride { .. }));
    }

    #[test]
    fn render_canonical_round_trips_rule_subtable_state_and_preserves_escapes() {
        let source = concat!(
            "version = 1\n",
            "preset = \"strict\"\n\n",
            "[modules]\n",
            "check = true\n\n",
            "[rules]\n",
            "test-conditional-assertion = \"off\"\n\n",
            "[rules.arch-layer-boundaries]\n",
            "state = \"blocking\"\n",
            "layers_map = \"domain -> \\\"app\\\"\\ncore -> infra\\\\db\\t\\r\\b\\f\\u0007\"\n",
            "windows_path = 'C:\\repo\\layers.toml'\n",
        );
        let parsed = ProjectConfig::parse(source).unwrap();
        assert_eq!(
            parsed
                .rules()
                .get("arch-layer-boundaries")
                .map(String::as_str),
            Some("blocking")
        );
        assert_eq!(
            parsed
                .rule_settings()
                .get(&("arch-layer-boundaries".to_owned(), "layers_map".to_owned()))
                .map(String::as_str),
            Some("domain -> \"app\"\ncore -> infra\\db\t\r\u{0008}\u{000c}\u{0007}")
        );
        assert_eq!(
            parsed
                .rule_settings()
                .get(&(
                    "arch-layer-boundaries".to_owned(),
                    "windows_path".to_owned()
                ))
                .map(String::as_str),
            Some("C:\\repo\\layers.toml")
        );

        let canonical = parsed.render_canonical();
        assert!(!canonical.contains("\narch-layer-boundaries = \"blocking\"\n"));
        assert!(canonical.contains(
            "\n[rules]\ntest-conditional-assertion = \"off\"\n\n[rules.arch-layer-boundaries]\nstate = \"blocking\"\n"
        ));
        assert!(canonical.contains(
            "layers_map = \"domain -> \\\"app\\\"\\ncore -> infra\\\\db\\t\\r\\b\\f\\u0007\"\n"
        ));
        assert!(canonical.contains("windows_path = \"C:\\\\repo\\\\layers.toml\"\n"));

        let reparsed = ProjectConfig::parse(&canonical).unwrap();
        assert_eq!(reparsed, parsed);
        assert_eq!(reparsed.render_canonical(), canonical);

        // A config with only a subtable rule omits the `[rules]` header completely.
        let subtable_only = ProjectConfig::parse(
            "version = 1\n\n[rules.arch-layer-boundaries]\nstate = \"blocking\"\nlayers_map = \"domain -> app\"\n",
        )
        .unwrap();
        let subtable_rendered = subtable_only.render_canonical();
        assert_eq!(
            subtable_rendered,
            "version = 1\n\n[rules.arch-layer-boundaries]\nstate = \"blocking\"\nlayers_map = \"domain -> app\"\n"
        );
        assert_eq!(
            ProjectConfig::parse(&subtable_rendered).unwrap(),
            subtable_only
        );
    }

    #[test]
    fn rejects_scalar_and_subtable_rule_conflicts_and_retains_empty_rule_tables() {
        for conflict in [
            "version = 1\n[rules]\narch-layer-boundaries = \"blocking\"\n[rules.arch-layer-boundaries]\nlayers_map = \"domain -> app\"\n",
            "version = 1\n[rules.arch-layer-boundaries]\nlayers_map = \"domain -> app\"\n[rules]\narch-layer-boundaries = \"blocking\"\n",
            "version = 1\n[rules.arch-layer-boundaries]\n[rules]\narch-layer-boundaries = \"off\"\n",
            "version = 1\n[rules]\narch-layer-boundaries = \"off\"\n[rules.arch-layer-boundaries]\n",
            "version = 1\nrules.arch-layer-boundaries = \"blocking\"\n[rules.arch-layer-boundaries]\nlayers_map = \"domain -> app\"\n",
        ] {
            assert!(
                matches!(
                    ProjectConfig::parse(conflict),
                    Err(InitError::DuplicateKey { key }) if key == "rules.arch-layer-boundaries"
                ),
                "expected duplicate/conflict error for:\n{conflict}"
            );
        }

        assert!(matches!(
            ProjectConfig::parse(
                "version = 1\n[rules.arch-layer-boundaries]\nstate = \"off\"\nstate = \"blocking\"\n"
            ),
            Err(InitError::DuplicateKey { key }) if key == "rules.arch-layer-boundaries.state"
        ));

        for malformed_string in [
            "version = 1\n[rules]\nfoo = \"off\" \"blocking\"\n",
            "version = 1\n[rules]\nfoo = 'off' 'blocking'\n",
        ] {
            assert!(matches!(
                ProjectConfig::parse(malformed_string),
                Err(InitError::Syntax { .. })
            ));
        }

        let empty_subtable = ProjectConfig::parse("version = 1\n\n[rules.typo]\n").unwrap();
        assert!(empty_subtable.rule_tables().contains("typo"));
        assert_eq!(
            ProjectConfig::parse(&empty_subtable.render_canonical()).unwrap(),
            empty_subtable
        );
    }
}
