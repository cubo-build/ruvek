// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{self, Write as _};

use crate::check::report::PolicySummary;
use crate::sdk::init::{Preset as FrameworkPreset, ProjectConfig};

use super::aliases::RuleAlias;
use super::registry::{Preset, RuleState};

/// Precedence layer that determined a preset, rule state, or setting.
///
/// Ordered from lowest to highest precedence:
/// `Default < Preset < Project < Invocation`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Precedence {
    /// Built-in default declared on the rule descriptor.
    Default,
    /// Selected preset baseline.
    Preset,
    /// Project-level configuration values supplied by the configuration loader.
    Project,
    /// Per-invocation overrides supplied by the caller.
    Invocation,
}

impl Precedence {
    /// Lowercase label used in diagnostics and snapshots.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Preset => "preset",
            Self::Project => "project",
            Self::Invocation => "invocation",
        }
    }
}

impl fmt::Display for Precedence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explicit rule state override supplied in a project or invocation layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleOverride {
    /// Canonical rule ID or alias spelling.
    pub rule: String,
    /// Requested enforcement state (`Blocking` or `Off`).
    pub state: RuleState,
}

impl RuleOverride {
    /// Creates a rule state override.
    #[must_use]
    pub fn new(rule: impl Into<String>, state: RuleState) -> Self {
        Self {
            rule: rule.into(),
            state,
        }
    }
}

/// Explicit setting value supplied for a rule in a project or invocation layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingOverride {
    /// Canonical rule ID or alias spelling.
    pub rule: String,
    /// Declared setting key on the rule.
    pub key: String,
    /// Raw string value for the setting.
    pub value: String,
}

impl SettingOverride {
    /// Creates a rule setting override.
    #[must_use]
    pub fn new(rule: impl Into<String>, key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            rule: rule.into(),
            key: key.into(),
            value: value.into(),
        }
    }
}

/// Project-level profile values passed in from project configuration.
///
/// This type carries already-parsed data only; `check::profiles` does not read or parse files.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProjectProfile {
    /// Optional preset selected by the project.
    pub preset: Option<Preset>,
    /// Explicit `[rules.<id>]` subtables declared in the project configuration, even when empty.
    pub rule_tables: Vec<String>,
    /// Explicit per-rule state overrides from the project.
    pub rules: Vec<RuleOverride>,
    /// Explicit per-rule settings from the project.
    pub settings: Vec<SettingOverride>,
}

impl ProjectProfile {
    /// Creates an empty project profile.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a [`ProjectProfile`] from persisted `[rules]` and `[rules.<id>]` entries in
    /// [`ProjectConfig`], retaining empty `[rules.<id>]` subtables for rule ID validation and
    /// validating that every persisted rule state is `blocking` or `off`.
    ///
    /// # Errors
    /// Returns [`ResolutionError`] (exit code 2) if any persisted rule state is not `blocking` or `off`.
    pub fn from_project_config(config: &ProjectConfig) -> Result<Self, ResolutionError> {
        let mut profile = Self::new();
        profile
            .rule_tables
            .extend(config.rule_tables().iter().cloned());
        let mut errors = Vec::new();
        for (rule, raw_state) in config.rules() {
            match raw_state.parse::<RuleState>() {
                Ok(state) => profile.rules.push(RuleOverride::new(rule.clone(), state)),
                Err(_) => errors.push(ProfileError::InvalidRuleState {
                    layer: Precedence::Project,
                    rule: rule.clone(),
                    value: raw_state.clone(),
                }),
            }
        }
        for ((rule, key), value) in config.rule_settings() {
            profile.settings.push(SettingOverride::new(
                rule.clone(),
                key.clone(),
                value.clone(),
            ));
        }
        if !errors.is_empty() {
            return Err(ResolutionError::new(errors));
        }
        Ok(profile)
    }

    /// Sets the project preset.
    #[must_use]
    pub fn with_preset(mut self, preset: Preset) -> Self {
        self.preset = Some(preset);
        self
    }

    /// Appends a declared `[rules.<id>]` subtable name for validation even when empty.
    #[must_use]
    pub fn with_rule_table(mut self, rule: impl Into<String>) -> Self {
        self.rule_tables.push(rule.into());
        self
    }

    /// Appends a project rule state override.
    #[must_use]
    pub fn with_rule(mut self, rule: impl Into<String>, state: RuleState) -> Self {
        self.rules.push(RuleOverride::new(rule, state));
        self
    }

    /// Appends a project rule setting override.
    #[must_use]
    pub fn with_setting(
        mut self,
        rule: impl Into<String>,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.settings.push(SettingOverride::new(rule, key, value));
        self
    }

    pub(crate) fn merged_with(&self, extra: &Self) -> Self {
        let mut combined = self.clone();
        if extra.preset.is_some() {
            combined.preset = extra.preset;
        }
        combined
            .rule_tables
            .extend(extra.rule_tables.iter().cloned());
        combined.rules.extend(extra.rules.iter().cloned());
        combined.settings.extend(extra.settings.iter().cloned());
        combined
    }
}

/// Per-invocation overrides passed in from the caller (for example CLI flags or API options).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InvocationOverrides {
    /// Optional preset selected for this invocation.
    pub preset: Option<Preset>,
    /// Explicit per-rule state overrides for this invocation.
    pub rules: Vec<RuleOverride>,
    /// Explicit per-rule settings for this invocation.
    pub settings: Vec<SettingOverride>,
}

impl InvocationOverrides {
    /// Creates empty invocation overrides.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the invocation preset.
    #[must_use]
    pub fn with_preset(mut self, preset: Preset) -> Self {
        self.preset = Some(preset);
        self
    }

    /// Appends an invocation rule state override.
    #[must_use]
    pub fn with_rule(mut self, rule: impl Into<String>, state: RuleState) -> Self {
        self.rules.push(RuleOverride::new(rule, state));
        self
    }

    /// Appends an invocation rule setting override.
    #[must_use]
    pub fn with_setting(
        mut self,
        rule: impl Into<String>,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.settings.push(SettingOverride::new(rule, key, value));
        self
    }
}

/// Resolved setting value together with the precedence layer that provided it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveSetting {
    pub(crate) value: String,
    pub(crate) source: Precedence,
}

impl EffectiveSetting {
    /// Effective setting value.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }

    /// Precedence layer that supplied this value.
    #[must_use]
    pub const fn source(&self) -> Precedence {
        self.source
    }
}

/// Resolved state, scope, and settings of one registered rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveRule {
    pub(crate) id: &'static str,
    pub(crate) summary: &'static str,
    pub(crate) property: &'static str,
    pub(crate) supported_scope: &'static str,
    pub(crate) state: RuleState,
    pub(crate) state_source: Precedence,
    pub(crate) settings: BTreeMap<String, EffectiveSetting>,
}

impl EffectiveRule {
    /// Canonical rule ID.
    #[must_use]
    pub const fn id(&self) -> &'static str {
        self.id
    }

    /// Short rule summary.
    #[must_use]
    pub const fn summary(&self) -> &'static str {
        self.summary
    }

    /// Enforced property declared by the rule.
    #[must_use]
    pub const fn property(&self) -> &'static str {
        self.property
    }

    /// Exact supported scope of the rule.
    #[must_use]
    pub const fn supported_scope(&self) -> &'static str {
        self.supported_scope
    }

    /// Effective enforcement state.
    #[must_use]
    pub const fn state(&self) -> RuleState {
        self.state
    }

    /// Precedence layer that determined `state`.
    #[must_use]
    pub const fn state_source(&self) -> Precedence {
        self.state_source
    }

    /// Whether this rule is blocking and will run.
    #[must_use]
    pub const fn is_blocking(&self) -> bool {
        matches!(self.state, RuleState::Blocking)
    }

    /// Whether this rule is disabled and must not run or read inputs.
    #[must_use]
    pub const fn is_off(&self) -> bool {
        matches!(self.state, RuleState::Off)
    }

    /// Effective settings for this rule, ordered by key.
    #[must_use]
    pub const fn settings(&self) -> &BTreeMap<String, EffectiveSetting> {
        &self.settings
    }

    /// Looks up one effective setting by key.
    #[must_use]
    pub fn setting(&self, key: &str) -> Option<&EffectiveSetting> {
        self.settings.get(key)
    }
}

/// Complete, immutable, pre-execution check plan resolved from defaults, preset, project, and invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectivePlan {
    pub(crate) preset: Preset,
    pub(crate) preset_source: Precedence,
    pub(crate) framework_preset: Option<(FrameworkPreset, Precedence)>,
    pub(crate) check_module_enabled: bool,
    pub(crate) rules: Vec<EffectiveRule>,
    pub(crate) used_aliases: Vec<RuleAlias>,
}

impl EffectivePlan {
    /// Effective preset.
    #[must_use]
    pub const fn preset(&self) -> Preset {
        self.preset
    }

    /// Precedence layer that selected the preset.
    #[must_use]
    pub const fn preset_source(&self) -> Precedence {
        self.preset_source
    }

    /// Shared framework preset resolved by `sdk::init`, when resolved against `EffectiveConfig`.
    #[must_use]
    pub const fn framework_preset(&self) -> Option<FrameworkPreset> {
        match self.framework_preset {
            Some((preset, _)) => Some(preset),
            None => None,
        }
    }

    /// Precedence layer that selected [`Self::framework_preset`], when resolved against `EffectiveConfig`.
    #[must_use]
    pub const fn framework_preset_source(&self) -> Option<Precedence> {
        match self.framework_preset {
            Some((_, source)) => Some(source),
            None => None,
        }
    }

    /// Whether `Module::Check` was enabled in the shared project configuration.
    #[must_use]
    pub const fn check_module_enabled(&self) -> bool {
        self.check_module_enabled
    }

    /// Every registered rule in deterministic canonical ID order.
    #[must_use]
    pub fn rules(&self) -> &[EffectiveRule] {
        &self.rules
    }

    /// Rules that are enabled as blocking, in canonical ID order.
    pub fn blocking_rules(&self) -> impl Iterator<Item = &EffectiveRule> {
        self.rules.iter().filter(|rule| rule.is_blocking())
    }

    /// Rules that are turned off, in canonical ID order.
    pub fn off_rules(&self) -> impl Iterator<Item = &EffectiveRule> {
        self.rules.iter().filter(|rule| rule.is_off())
    }

    /// Looks up one resolved rule by canonical ID.
    #[must_use]
    pub fn rule(&self, canonical_id: &str) -> Option<&EffectiveRule> {
        self.rules.iter().find(|rule| rule.id == canonical_id)
    }

    /// Deprecated aliases encountered during resolution, sorted and deduplicated.
    #[must_use]
    pub fn used_aliases(&self) -> &[RuleAlias] {
        &self.used_aliases
    }

    /// Effective scope for all blocking rules as `(canonical_id, supported_scope)` pairs.
    #[must_use]
    pub fn effective_scope(&self) -> Vec<(&'static str, &'static str)> {
        self.blocking_rules()
            .map(|rule| (rule.id, rule.supported_scope))
            .collect()
    }

    pub(in crate::check) fn policy_summary(&self) -> PolicySummary {
        let preset = self
            .framework_preset()
            .map_or_else(|| self.preset().as_str(), |preset| preset.as_str());
        let blocking_rules = self.blocking_rules().map(EffectiveRule::id).collect();
        let off_rules = self.off_rules().map(EffectiveRule::id).collect();
        PolicySummary::new(
            preset,
            self.check_module_enabled(),
            blocking_rules,
            off_rules,
        )
    }

    /// Deterministic snapshot of the resolved preset, rule states, settings, and active scopes.
    #[must_use]
    pub fn snapshot(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "preset: {} ({})", self.preset, self.preset_source);
        if let Some((framework_preset, source)) = self.framework_preset {
            let _ = writeln!(out, "framework_preset: {framework_preset} ({source})");
            let state = if self.check_module_enabled {
                "enabled"
            } else {
                "disabled"
            };
            let _ = writeln!(out, "check_module: {state}");
        }
        for rule in &self.rules {
            let _ = writeln!(
                out,
                "rule: {} = {} ({})",
                rule.id, rule.state, rule.state_source
            );
            for (key, setting) in &rule.settings {
                let _ = writeln!(
                    out,
                    "  setting: {} = {} ({})",
                    key,
                    setting.value(),
                    setting.source()
                );
            }
            if rule.is_blocking() {
                let _ = writeln!(out, "  scope: {}", rule.supported_scope);
            }
        }
        for alias in &self.used_aliases {
            let _ = writeln!(out, "alias: {} -> {}", alias.former, alias.canonical);
        }
        out
    }
}

/// Difference between two resolved [`EffectivePlan`] values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanDiff {
    pub(crate) preset_changed: bool,
    pub(crate) changed_rules: Vec<&'static str>,
    pub(crate) removed_rules: Vec<&'static str>,
    pub(crate) unchanged_rules: Vec<&'static str>,
}

impl PlanDiff {
    /// Whether the effective preset, framework preset, or check module toggle changed.
    #[must_use]
    pub const fn preset_changed(&self) -> bool {
        self.preset_changed
    }

    /// Canonical IDs of rules added or modified since the previous plan.
    #[must_use]
    pub fn changed_rules(&self) -> &[&'static str] {
        &self.changed_rules
    }

    /// Canonical IDs of rules present in the previous plan that were removed from the registry.
    #[must_use]
    pub fn removed_rules(&self) -> &[&'static str] {
        &self.removed_rules
    }

    /// Canonical IDs of rules whose effective configuration stayed identical.
    #[must_use]
    pub fn unchanged_rules(&self) -> &[&'static str] {
        &self.unchanged_rules
    }

    /// Whether the plan is completely unchanged.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.preset_changed && self.changed_rules.is_empty() && self.removed_rules.is_empty()
    }
}

/// One pre-execution profile error that stops resolution with exit code 2.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProfileError {
    /// Persisted or supplied rule state is not `blocking` or `off`.
    InvalidRuleState {
        /// Precedence layer containing the invalid state.
        layer: Precedence,
        /// Rule ID spelling that carried the invalid state.
        rule: String,
        /// Rejected state value.
        value: String,
    },
    /// Rule ID matched neither a canonical ID nor a known alias.
    UnknownRule {
        /// Precedence layer containing the unknown ID.
        layer: Precedence,
        /// Unrecognized rule ID.
        id: String,
    },
    /// Alias mapped to multiple registered canonical rules.
    AmbiguousAlias {
        /// Precedence layer containing the ambiguous alias.
        layer: Precedence,
        /// Ambiguous alias spelling.
        alias: String,
        /// Candidate canonical IDs in sorted order.
        candidates: Vec<&'static str>,
    },
    /// Same rule was configured more than once in the same precedence layer.
    ConflictingOverride {
        /// Precedence layer containing the conflict.
        layer: Precedence,
        /// Canonical rule ID.
        rule: &'static str,
        /// First spelling encountered in the layer.
        first: String,
        /// Conflicting second spelling encountered in the layer.
        second: String,
    },
    /// Setting key is not declared on the target rule.
    UnknownSetting {
        /// Precedence layer containing the unknown setting.
        layer: Precedence,
        /// Canonical rule ID.
        rule: &'static str,
        /// Undeclared setting key.
        key: String,
    },
    /// Same `(rule, key)` setting was specified more than once in the same precedence layer.
    ConflictingSetting {
        /// Precedence layer containing the conflict.
        layer: Precedence,
        /// Canonical rule ID.
        rule: &'static str,
        /// Setting key.
        key: String,
        /// First rule spelling encountered in the layer.
        first_rule: String,
        /// Conflicting second rule spelling encountered in the layer.
        second_rule: String,
    },
    /// Blocking rule is missing a required setup key.
    MissingRequiredSetting {
        /// Canonical rule ID.
        rule: &'static str,
        /// Missing setting key.
        key: &'static str,
        /// Description of the missing setting.
        description: &'static str,
        /// Actionable step to configure the rule or turn it off.
        action: &'static str,
    },
    /// Blocking rule is unavailable in this environment.
    UnavailableRule {
        /// Canonical rule ID.
        rule: &'static str,
        /// Reason the rule cannot run.
        reason: &'static str,
        /// Actionable step to restore availability or turn the rule off.
        action: &'static str,
    },
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRuleState { layer, rule, value } => {
                write!(
                    f,
                    "{layer}: invalid state `{value}` for rule `{rule}` (expected `blocking` or `off`)"
                )
            }
            Self::UnknownRule { layer, id } => {
                write!(f, "{layer}: unknown rule `{id}`")
            }
            Self::AmbiguousAlias {
                layer,
                alias,
                candidates,
            } => {
                write!(
                    f,
                    "{layer}: ambiguous rule alias `{alias}` matches {}",
                    candidates.join(", ")
                )
            }
            Self::ConflictingOverride {
                layer,
                rule,
                first,
                second,
            } => {
                write!(
                    f,
                    "{layer}: conflicting settings for rule `{rule}` (`{first}` and `{second}`)"
                )
            }
            Self::UnknownSetting { layer, rule, key } => {
                write!(f, "{layer}: unknown setting `{key}` for rule `{rule}`")
            }
            Self::ConflictingSetting {
                layer,
                rule,
                key,
                first_rule,
                second_rule,
            } => {
                write!(
                    f,
                    "{layer}: conflicting setting `{key}` for rule `{rule}` (`{first_rule}` and `{second_rule}`)"
                )
            }
            Self::MissingRequiredSetting {
                rule,
                key,
                description,
                action,
            } => {
                write!(
                    f,
                    "rule `{rule}` requires setting `{key}` ({description}); action: {action}"
                )
            }
            Self::UnavailableRule {
                rule,
                reason,
                action,
            } => {
                write!(
                    f,
                    "required rule `{rule}` is unavailable ({reason}); action: {action}"
                )
            }
        }
    }
}

impl Error for ProfileError {}

/// Collection of pre-execution resolution errors. Always corresponds to exit code 2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolutionError {
    errors: Vec<ProfileError>,
}

impl ResolutionError {
    pub(crate) fn new(errors: Vec<ProfileError>) -> Self {
        Self { errors }
    }

    /// Exit code required for incomplete / invalid pre-execution profile resolution.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        2
    }

    /// Individual profile errors detected before execution.
    #[must_use]
    pub fn errors(&self) -> &[ProfileError] {
        &self.errors
    }
}

impl fmt::Display for ResolutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, error) in self.errors.iter().enumerate() {
            if index > 0 {
                f.write_str("\n")?;
            }
            write!(f, "{error}")?;
        }
        Ok(())
    }
}

impl Error for ResolutionError {}
