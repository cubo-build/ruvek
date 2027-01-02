// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};

use crate::sdk::init::{
    CONFIG_VERSION, InitError, InvocationOverrides, Module, Preset, ProjectConfig, ValueSource,
    resolve_effective,
};

use super::UpgradeError;

/// Legacy synthetic configuration schema version accepted by the migrator.
pub const LEGACY_CONFIG_VERSION: u32 = 0;

/// Current documented configuration schema version (`ruvek.toml`).
pub const CURRENT_CONFIG_VERSION: u32 = CONFIG_VERSION;

/// Schema version of a parsed configuration fixture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ConfigSchemaVersion {
    /// Synthetic legacy format (`schema_version = 0`).
    V0,
    /// Documented current format (`version = 1`).
    V1,
}

impl ConfigSchemaVersion {
    /// Numeric schema version identifier.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::V0 => LEGACY_CONFIG_VERSION,
            Self::V1 => CURRENT_CONFIG_VERSION,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LegacySemantics {
    preset: Option<Preset>,
    modules: BTreeMap<Module, bool>,
    rules: BTreeMap<String, String>,
    rule_settings: BTreeMap<(String, String), String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ConfigBefore {
    V0(LegacySemantics),
    V1(ProjectConfig),
}

/// Effective configuration behavior combining layered module/preset resolution
/// with persisted rule states and per-rule settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveSnapshot {
    preset: Preset,
    preset_source: ValueSource,
    modules: BTreeMap<Module, (bool, ValueSource)>,
    rules: BTreeMap<String, String>,
    rule_settings: BTreeMap<(String, String), String>,
}

impl EffectiveSnapshot {
    pub(crate) fn from_project(project: &ProjectConfig, overrides: &InvocationOverrides) -> Self {
        let effective = resolve_effective(Some(project), overrides);
        let modules = Module::ALL
            .into_iter()
            .map(|module| {
                (
                    module,
                    (
                        effective.is_module_enabled(module),
                        effective.module_source(module),
                    ),
                )
            })
            .collect();
        Self {
            preset: effective.preset(),
            preset_source: effective.preset_source(),
            modules,
            rules: project.rules().clone(),
            rule_settings: project.rule_settings().clone(),
        }
    }

    fn from_v0(legacy: &LegacySemantics, overrides: &InvocationOverrides) -> Self {
        let mut preset = Preset::default();
        let mut preset_source = ValueSource::BuiltinDefault;
        let mut modules: BTreeMap<Module, (bool, ValueSource)> = Module::ALL
            .into_iter()
            .map(|module| (module, (false, ValueSource::BuiltinDefault)))
            .collect();

        if let Some(project_preset) = legacy.preset {
            preset = project_preset;
            preset_source = ValueSource::Project;
        }
        if let Some(override_preset) = overrides.preset() {
            preset = override_preset;
            preset_source = ValueSource::InvocationOverride;
        }

        for module in Module::ALL {
            if preset.default_module_enabled(module) {
                modules.insert(module, (true, ValueSource::FrameworkPreset));
            }
        }
        for (&module, &enabled) in &legacy.modules {
            modules.insert(module, (enabled, ValueSource::Project));
        }
        for (&module, &enabled) in overrides.modules() {
            modules.insert(module, (enabled, ValueSource::InvocationOverride));
        }

        Self {
            preset,
            preset_source,
            modules,
            rules: legacy.rules.clone(),
            rule_settings: legacy.rule_settings.clone(),
        }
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

    /// Effective persisted rule state overrides (`blocking` / `off`).
    #[must_use]
    pub const fn rules(&self) -> &BTreeMap<String, String> {
        &self.rules
    }

    /// Effective persisted per-rule settings.
    #[must_use]
    pub const fn rule_settings(&self) -> &BTreeMap<(String, String), String> {
        &self.rule_settings
    }
}

/// Result of migrating or validating a configuration document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigratedConfig {
    source_version: ConfigSchemaVersion,
    before: ConfigBefore,
    after: ProjectConfig,
    rendered_toml: String,
}

impl MigratedConfig {
    /// Schema version detected in the input document.
    #[must_use]
    pub const fn source_version(&self) -> ConfigSchemaVersion {
        self.source_version
    }

    /// Target schema version (always [`ConfigSchemaVersion::V1`]).
    #[must_use]
    pub const fn target_version(&self) -> ConfigSchemaVersion {
        ConfigSchemaVersion::V1
    }

    /// Whether a schema migration was required (`source_version != V1`).
    #[must_use]
    pub const fn changed(&self) -> bool {
        !matches!(self.source_version, ConfigSchemaVersion::V1)
    }

    /// Validated current-schema [`ProjectConfig`] parsed via `sdk::init`.
    #[must_use]
    pub const fn project_config(&self) -> &ProjectConfig {
        &self.after
    }

    /// Target TOML text (unchanged input when already at v1, canonical v1 TOML when upgraded).
    #[must_use]
    pub fn rendered_toml(&self) -> &str {
        &self.rendered_toml
    }

    /// Effective behavior resolved independently from the pre-migration representation.
    #[must_use]
    pub fn effective_before(&self, overrides: &InvocationOverrides) -> EffectiveSnapshot {
        match &self.before {
            ConfigBefore::V0(legacy) => EffectiveSnapshot::from_v0(legacy, overrides),
            ConfigBefore::V1(project) => EffectiveSnapshot::from_project(project, overrides),
        }
    }

    /// Effective behavior resolved from the post-migration representation via `sdk::init`.
    #[must_use]
    pub fn effective_after(&self, overrides: &InvocationOverrides) -> EffectiveSnapshot {
        EffectiveSnapshot::from_project(&self.after, overrides)
    }
}

/// Migrates a synthetic v0 configuration or validates an existing v1 configuration.
///
/// # Errors
///
/// Returns an [`UpgradeError`] before any mutation when the input has invalid
/// syntax, an unknown or missing schema version, an unknown or duplicated field,
/// or a lossy conversion (such as an advisory `warn` rule level).
pub fn migrate_config_str(input: &str) -> Result<MigratedConfig, UpgradeError> {
    match detect_config_version(input)? {
        ConfigSchemaVersion::V1 => {
            let parsed = ProjectConfig::parse(input).map_err(map_init_error)?;
            Ok(MigratedConfig {
                source_version: ConfigSchemaVersion::V1,
                before: ConfigBefore::V1(parsed.clone()),
                after: parsed,
                rendered_toml: input.to_owned(),
            })
        }
        ConfigSchemaVersion::V0 => migrate_v0_config(input),
    }
}

fn map_init_error(err: InitError) -> UpgradeError {
    match err {
        InitError::InvalidVersion { found, .. } => UpgradeError::UnknownVersion {
            artifact: "config",
            found,
        },
        InitError::UnknownSetting { key } => UpgradeError::UnknownField {
            artifact: "config",
            field: key,
        },
        InitError::DuplicateKey { key } => UpgradeError::DuplicateField {
            artifact: "config",
            field: key,
        },
        InitError::WrongType { key, expected } => UpgradeError::InvalidValue {
            artifact: "config",
            field: key,
            expected,
        },
        InitError::Syntax { line, message } => UpgradeError::Syntax {
            artifact: "config",
            message: format!("line {line}: {message}"),
        },
        other => UpgradeError::ConfigValidation(other),
    }
}

fn detect_config_version(input: &str) -> Result<ConfigSchemaVersion, UpgradeError> {
    let body = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut in_root = true;
    let mut found_version: Option<u64> = None;
    let mut found_schema_version: Option<u64> = None;

    for (idx, raw_line) in body.lines().enumerate() {
        let line_no = idx + 1;
        let code = strip_comment(raw_line, line_no)?;
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') {
            in_root = false;
            continue;
        }
        if !in_root {
            continue;
        }
        let Some(eq_pos) = code.find('=') else {
            return Err(UpgradeError::Syntax {
                artifact: "config",
                message: format!("line {line_no}: expected `key = value`"),
            });
        };
        let key = code[..eq_pos].trim();
        let value = code[eq_pos + 1..].trim();
        if key == "version" {
            if found_version.is_some() || found_schema_version.is_some() {
                return Err(UpgradeError::DuplicateField {
                    artifact: "config",
                    field: "version".to_owned(),
                });
            }
            found_version = Some(parse_unsigned_int("version", value, line_no)?);
        } else if key == "schema_version" {
            if found_schema_version.is_some() || found_version.is_some() {
                return Err(UpgradeError::DuplicateField {
                    artifact: "config",
                    field: "schema_version".to_owned(),
                });
            }
            found_schema_version = Some(parse_unsigned_int("schema_version", value, line_no)?);
        }
    }

    match (found_schema_version, found_version) {
        (Some(0), None) => Ok(ConfigSchemaVersion::V0),
        (Some(other), None) | (None, Some(other)) if other == u64::from(CURRENT_CONFIG_VERSION) => {
            if found_schema_version.is_some() {
                Err(UpgradeError::UnknownVersion {
                    artifact: "config",
                    found: Some(other),
                })
            } else {
                Ok(ConfigSchemaVersion::V1)
            }
        }
        (Some(other), None) | (None, Some(other)) => Err(UpgradeError::UnknownVersion {
            artifact: "config",
            found: Some(other),
        }),
        (None, None) => Err(UpgradeError::UnknownVersion {
            artifact: "config",
            found: None,
        }),
        (Some(_), Some(_)) => Err(UpgradeError::DuplicateField {
            artifact: "config",
            field: "version".to_owned(),
        }),
    }
}

#[derive(Clone, PartialEq, Eq)]
enum V0Section {
    Root,
    Features,
    Checks,
    CheckTable(String),
}

fn migrate_v0_config(input: &str) -> Result<MigratedConfig, UpgradeError> {
    let body = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut section = V0Section::Root;
    let mut seen_schema_version = false;
    let mut preset: Option<Preset> = None;
    let mut modules: BTreeMap<Module, bool> = BTreeMap::new();
    let mut rules: BTreeMap<String, String> = BTreeMap::new();
    let mut rule_tables: BTreeSet<String> = BTreeSet::new();
    let mut rule_settings: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut seen_features_table = false;
    let mut seen_dotted_features = false;
    let mut seen_checks_table = false;
    let mut seen_dotted_checks = false;
    let mut seen_scalar_checks: BTreeSet<String> = BTreeSet::new();

    for (idx, raw_line) in body.lines().enumerate() {
        let line_no = idx + 1;
        let code = strip_comment(raw_line, line_no)?;
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(header) = trimmed.strip_prefix('[') {
            if header.starts_with('[') {
                return Err(UpgradeError::Syntax {
                    artifact: "config",
                    message: format!("line {line_no}: array of tables is not supported"),
                });
            }
            let Some(name) = header.strip_suffix(']') else {
                return Err(UpgradeError::Syntax {
                    artifact: "config",
                    message: format!("line {line_no}: unterminated table header"),
                });
            };
            let table = name.trim();
            if table == "features" {
                if seen_features_table || seen_dotted_features {
                    return Err(UpgradeError::DuplicateField {
                        artifact: "config",
                        field: "features".to_owned(),
                    });
                }
                seen_features_table = true;
                section = V0Section::Features;
                continue;
            }
            if table == "checks" {
                if seen_checks_table || seen_dotted_checks {
                    return Err(UpgradeError::DuplicateField {
                        artifact: "config",
                        field: "checks".to_owned(),
                    });
                }
                seen_checks_table = true;
                section = V0Section::Checks;
                continue;
            }
            if let Some(rule_id) = parse_dotted_prefix(table, "checks", line_no)? {
                if seen_scalar_checks.contains(rule_id) || !rule_tables.insert(rule_id.to_owned()) {
                    return Err(UpgradeError::DuplicateField {
                        artifact: "config",
                        field: format!("checks.{rule_id}"),
                    });
                }
                section = V0Section::CheckTable(rule_id.to_owned());
                continue;
            }
            return Err(UpgradeError::UnknownField {
                artifact: "config",
                field: table.to_owned(),
            });
        }

        let Some(eq_pos) = code.find('=') else {
            return Err(UpgradeError::Syntax {
                artifact: "config",
                message: format!("line {line_no}: expected `key = value`"),
            });
        };
        let key = code[..eq_pos].trim();
        let value = code[eq_pos + 1..].trim();
        if key.is_empty() || value.is_empty() {
            return Err(UpgradeError::Syntax {
                artifact: "config",
                message: format!("line {line_no}: expected non-empty key and value"),
            });
        }

        match &section {
            V0Section::Root => {
                if key == "schema_version" {
                    if seen_schema_version {
                        return Err(UpgradeError::DuplicateField {
                            artifact: "config",
                            field: "schema_version".to_owned(),
                        });
                    }
                    let ver = parse_unsigned_int("schema_version", value, line_no)?;
                    if ver != u64::from(LEGACY_CONFIG_VERSION) {
                        return Err(UpgradeError::UnknownVersion {
                            artifact: "config",
                            found: Some(ver),
                        });
                    }
                    seen_schema_version = true;
                } else if key == "profile" {
                    if preset.is_some() {
                        return Err(UpgradeError::DuplicateField {
                            artifact: "config",
                            field: "profile".to_owned(),
                        });
                    }
                    let name = parse_string("profile", value, line_no)?;
                    let parsed =
                        name.parse::<Preset>()
                            .map_err(|_| UpgradeError::InvalidValue {
                                artifact: "config",
                                field: "profile".to_owned(),
                                expected: "one of `recommended`, `strict`, or `pedantic`",
                            })?;
                    preset = Some(parsed);
                } else if key == "advisory_mode" {
                    return Err(UpgradeError::LossyConversion {
                        artifact: "config",
                        field: "advisory_mode".to_owned(),
                        reason: "schema v1 has no global advisory mode",
                    });
                } else if let Some(module_key) = parse_dotted_prefix(key, "features", line_no)? {
                    if seen_features_table {
                        return Err(UpgradeError::DuplicateField {
                            artifact: "config",
                            field: "features".to_owned(),
                        });
                    }
                    seen_dotted_features = true;
                    insert_v0_module(&mut modules, module_key, value)?;
                } else if let Some(rule_key) = parse_dotted_prefix(key, "checks", line_no)? {
                    if seen_checks_table {
                        return Err(UpgradeError::DuplicateField {
                            artifact: "config",
                            field: "checks".to_owned(),
                        });
                    }
                    seen_dotted_checks = true;
                    insert_v0_scalar_rule(
                        &mut rules,
                        &rule_tables,
                        &mut seen_scalar_checks,
                        rule_key,
                        value,
                        line_no,
                    )?;
                } else {
                    return Err(UpgradeError::UnknownField {
                        artifact: "config",
                        field: key.to_owned(),
                    });
                }
            }
            V0Section::Features => {
                insert_v0_module(&mut modules, key, value)?;
            }
            V0Section::Checks => {
                insert_v0_scalar_rule(
                    &mut rules,
                    &rule_tables,
                    &mut seen_scalar_checks,
                    key,
                    value,
                    line_no,
                )?;
            }
            V0Section::CheckTable(rule_id) => {
                if !is_bare_key(key) {
                    return Err(UpgradeError::Syntax {
                        artifact: "config",
                        message: format!("line {line_no}: expected rule setting key"),
                    });
                }
                if key == "level" || key == "state" {
                    let raw = parse_string(&format!("checks.{rule_id}.{key}"), value, line_no)?;
                    let mapped = map_v0_rule_state(&format!("checks.{rule_id}.{key}"), &raw)?;
                    if rules.insert(rule_id.clone(), mapped.to_owned()).is_some() {
                        return Err(UpgradeError::DuplicateField {
                            artifact: "config",
                            field: format!("checks.{rule_id}.state"),
                        });
                    }
                } else {
                    let setting = parse_string(&format!("checks.{rule_id}.{key}"), value, line_no)?;
                    if rule_settings
                        .insert((rule_id.clone(), key.to_owned()), setting)
                        .is_some()
                    {
                        return Err(UpgradeError::DuplicateField {
                            artifact: "config",
                            field: format!("checks.{rule_id}.{key}"),
                        });
                    }
                }
            }
        }
    }

    if !seen_schema_version {
        return Err(UpgradeError::UnknownVersion {
            artifact: "config",
            found: None,
        });
    }

    let rendered = render_v1_toml(preset, &modules, &rules, &rule_tables, &rule_settings);
    let project = ProjectConfig::parse(&rendered).map_err(UpgradeError::ConfigValidation)?;
    Ok(MigratedConfig {
        source_version: ConfigSchemaVersion::V0,
        before: ConfigBefore::V0(LegacySemantics {
            preset,
            modules,
            rules,
            rule_settings,
        }),
        after: project,
        rendered_toml: rendered,
    })
}

fn insert_v0_module(
    modules: &mut BTreeMap<Module, bool>,
    key: &str,
    value: &str,
) -> Result<(), UpgradeError> {
    let module = key
        .parse::<Module>()
        .map_err(|_| UpgradeError::UnknownField {
            artifact: "config",
            field: format!("features.{key}"),
        })?;
    let enabled = match value {
        "true" => true,
        "false" => false,
        _ => {
            return Err(UpgradeError::InvalidValue {
                artifact: "config",
                field: format!("features.{key}"),
                expected: "a boolean",
            });
        }
    };
    if modules.insert(module, enabled).is_some() {
        return Err(UpgradeError::DuplicateField {
            artifact: "config",
            field: format!("features.{key}"),
        });
    }
    Ok(())
}

fn insert_v0_scalar_rule(
    rules: &mut BTreeMap<String, String>,
    rule_tables: &BTreeSet<String>,
    seen_scalar_checks: &mut BTreeSet<String>,
    rule_id: &str,
    value: &str,
    line_no: usize,
) -> Result<(), UpgradeError> {
    if !is_bare_key(rule_id) {
        return Err(UpgradeError::Syntax {
            artifact: "config",
            message: format!("line {line_no}: expected rule id"),
        });
    }
    let field = format!("checks.{rule_id}");
    let raw = parse_string(&field, value, line_no)?;
    let mapped = map_v0_rule_state(&field, &raw)?;
    if rule_tables.contains(rule_id)
        || !seen_scalar_checks.insert(rule_id.to_owned())
        || rules
            .insert(rule_id.to_owned(), mapped.to_owned())
            .is_some()
    {
        return Err(UpgradeError::DuplicateField {
            artifact: "config",
            field,
        });
    }
    Ok(())
}

fn map_v0_rule_state(field: &str, raw: &str) -> Result<&'static str, UpgradeError> {
    match raw {
        "off" => Ok("off"),
        "deny" | "blocking" => Ok("blocking"),
        "warn" | "warning" | "advisory" => Err(UpgradeError::LossyConversion {
            artifact: "config",
            field: field.to_owned(),
            reason: "schema v1 models only `blocking` and `off` rule states; advisory `warn` cannot be migrated losslessly",
        }),
        _ => Err(UpgradeError::InvalidValue {
            artifact: "config",
            field: field.to_owned(),
            expected: "one of `off`, `deny`, or `blocking`",
        }),
    }
}

fn render_v1_toml(
    preset: Option<Preset>,
    modules: &BTreeMap<Module, bool>,
    rules: &BTreeMap<String, String>,
    rule_tables: &BTreeSet<String>,
    rule_settings: &BTreeMap<(String, String), String>,
) -> String {
    let mut out = format!("version = {CURRENT_CONFIG_VERSION}\n");
    if let Some(preset) = preset {
        out.push_str(&format!("preset = \"{preset}\"\n"));
    }
    if !modules.is_empty() {
        out.push_str("\n[modules]\n");
        for (module, enabled) in modules {
            out.push_str(&format!("{module} = {enabled}\n"));
        }
    }

    let mut subtables: BTreeSet<&str> = rule_tables.iter().map(String::as_str).collect();
    for (rule, _) in rule_settings.keys() {
        subtables.insert(rule.as_str());
    }

    let mut wrote_rules = false;
    for (rule, state) in rules {
        if subtables.contains(rule.as_str()) {
            continue;
        }
        if !wrote_rules {
            out.push_str("\n[rules]\n");
            wrote_rules = true;
        }
        out.push_str(&format!("{rule} = {}\n", format_toml_string(state)));
    }

    for rule in subtables {
        out.push_str(&format!("\n[rules.{rule}]\n"));
        if let Some(state) = rules.get(rule) {
            out.push_str(&format!("state = {}\n", format_toml_string(state)));
        }
        for ((setting_rule, key), value) in rule_settings {
            if setting_rule == rule {
                out.push_str(&format!("{key} = {}\n", format_toml_string(value)));
            }
        }
    }
    out
}

fn format_toml_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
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

fn parse_dotted_prefix<'a>(
    key: &'a str,
    prefix: &str,
    line_no: usize,
) -> Result<Option<&'a str>, UpgradeError> {
    if !key.contains('.') {
        return Ok(None);
    }
    let mut parts = key.split('.');
    let first = parts.next().unwrap_or("").trim();
    if first != prefix {
        return Ok(None);
    }
    let second = parts.next().map_or("", str::trim);
    if parts.next().is_some() {
        return Err(UpgradeError::UnknownField {
            artifact: "config",
            field: key.to_owned(),
        });
    }
    if !is_bare_key(second) {
        return Err(UpgradeError::Syntax {
            artifact: "config",
            message: format!("line {line_no}: expected identifier after `{prefix}.`"),
        });
    }
    Ok(Some(second))
}

fn is_bare_key(raw: &str) -> bool {
    !raw.is_empty()
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn parse_unsigned_int(field: &str, raw: &str, line_no: usize) -> Result<u64, UpgradeError> {
    if raw.starts_with('"')
        || raw.starts_with('\'')
        || raw == "true"
        || raw == "false"
        || raw.starts_with('-')
    {
        return Err(UpgradeError::InvalidValue {
            artifact: "config",
            field: field.to_owned(),
            expected: "a non-negative integer",
        });
    }
    let valid = raw == "0"
        || (!raw.is_empty()
            && matches!(raw.as_bytes()[0], b'1'..=b'9')
            && raw.bytes().all(|b| b.is_ascii_digit()));
    if !valid {
        return Err(UpgradeError::Syntax {
            artifact: "config",
            message: format!("line {line_no}: invalid integer literal for `{field}`"),
        });
    }
    raw.parse::<u64>().map_err(|_| UpgradeError::Syntax {
        artifact: "config",
        message: format!("line {line_no}: integer out of range for `{field}`"),
    })
}

fn parse_string(field: &str, raw: &str, line_no: usize) -> Result<String, UpgradeError> {
    if let Some(inner) = raw.strip_prefix('"') {
        let Some(inner) = inner.strip_suffix('"') else {
            return Err(UpgradeError::Syntax {
                artifact: "config",
                message: format!("line {line_no}: unterminated string literal"),
            });
        };
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    _ => {
                        return Err(UpgradeError::Syntax {
                            artifact: "config",
                            message: format!("line {line_no}: unsupported escape sequence"),
                        });
                    }
                }
            } else if ch == '"' {
                return Err(UpgradeError::Syntax {
                    artifact: "config",
                    message: format!("line {line_no}: unexpected quote in string literal"),
                });
            } else {
                out.push(ch);
            }
        }
        return Ok(out);
    }
    if let Some(inner) = raw.strip_prefix('\'') {
        let Some(inner) = inner.strip_suffix('\'') else {
            return Err(UpgradeError::Syntax {
                artifact: "config",
                message: format!("line {line_no}: unterminated literal string"),
            });
        };
        if inner.contains('\'') {
            return Err(UpgradeError::Syntax {
                artifact: "config",
                message: format!("line {line_no}: unexpected quote in literal string"),
            });
        }
        return Ok(inner.to_owned());
    }
    Err(UpgradeError::InvalidValue {
        artifact: "config",
        field: field.to_owned(),
        expected: "a string",
    })
}

fn strip_comment(line: &str, line_no: usize) -> Result<&str, UpgradeError> {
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
        return Err(UpgradeError::Syntax {
            artifact: "config",
            message: format!("line {line_no}: unterminated string literal"),
        });
    }
    Ok(line)
}
