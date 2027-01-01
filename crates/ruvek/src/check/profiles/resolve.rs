// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{self, Write as _};
use std::path::Path;

use crate::check::{CheckOutcome, CheckReport};

use super::aliases::RuleAlias;
use super::registry::{
    LookupOutcome, Preset, RuleAvailability, RuleDescriptor, RuleRegistry, RuleState,
    TEST_CONDITIONAL_ASSERTION_ID,
};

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

    /// Sets the project preset.
    #[must_use]
    pub fn with_preset(mut self, preset: Preset) -> Self {
        self.preset = Some(preset);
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
    value: String,
    source: Precedence,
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
    id: &'static str,
    summary: &'static str,
    property: &'static str,
    supported_scope: &'static str,
    state: RuleState,
    state_source: Precedence,
    settings: BTreeMap<String, EffectiveSetting>,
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
    preset: Preset,
    preset_source: Precedence,
    rules: Vec<EffectiveRule>,
    used_aliases: Vec<RuleAlias>,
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

    /// Deterministic snapshot of the resolved preset, rule states, settings, and active scopes.
    #[must_use]
    pub fn snapshot(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "preset: {} ({})", self.preset, self.preset_source);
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
    preset_changed: bool,
    changed_rules: Vec<&'static str>,
    unchanged_rules: Vec<&'static str>,
}

impl PlanDiff {
    /// Whether the effective preset or its source changed.
    #[must_use]
    pub const fn preset_changed(&self) -> bool {
        self.preset_changed
    }

    /// Canonical IDs of rules whose effective state, source, or settings changed.
    #[must_use]
    pub fn changed_rules(&self) -> &[&'static str] {
        &self.changed_rules
    }

    /// Canonical IDs of rules whose effective configuration stayed identical.
    #[must_use]
    pub fn unchanged_rules(&self) -> &[&'static str] {
        &self.unchanged_rules
    }

    /// Whether the plan is completely unchanged.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.preset_changed && self.changed_rules.is_empty()
    }
}

/// One pre-execution profile error that stops resolution with exit code 2.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProfileError {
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

/// Aggregated result of resolving a profile and running its blocking rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionResult {
    plan: EffectivePlan,
    executed_rules: Vec<&'static str>,
    outcome: CheckOutcome,
}

impl ExecutionResult {
    /// Resolved plan used for execution.
    #[must_use]
    pub const fn plan(&self) -> &EffectivePlan {
        &self.plan
    }

    /// Canonical IDs of blocking rules that actually executed, in dispatch order.
    #[must_use]
    pub fn executed_rules(&self) -> &[&'static str] {
        &self.executed_rules
    }

    /// Aggregated check outcome (`Incomplete` > `Violation` > `Passed`).
    #[must_use]
    pub const fn outcome(&self) -> CheckOutcome {
        self.outcome
    }

    /// Process exit code matching Ruvek's contract: `0` passed, `1` violation, `2` incomplete.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self.outcome {
            CheckOutcome::Passed => 0,
            CheckOutcome::Violation => 1,
            _ => 2,
        }
    }
}

struct DraftRule {
    descriptor: RuleDescriptor,
    state: RuleState,
    state_source: Precedence,
    settings: BTreeMap<String, EffectiveSetting>,
}

/// Resolves built-in defaults, preset, project profile, and invocation overrides before discovery.
///
/// Precedence increases strictly as: `Default < Preset < Project < Invocation`.
///
/// # Errors
/// Returns [`ResolutionError`] (exit code 2) if any rule ID is unknown, any alias is ambiguous,
/// any layer contains conflicting overrides, any setting key is undeclared, or any blocking rule
/// is unavailable or missing a required setup key.
pub fn resolve(
    registry: &RuleRegistry,
    project: &ProjectProfile,
    invocation: &InvocationOverrides,
) -> Result<EffectivePlan, ResolutionError> {
    let (preset, preset_source) = match (invocation.preset, project.preset) {
        (Some(preset), _) => (preset, Precedence::Invocation),
        (None, Some(preset)) => (preset, Precedence::Project),
        (None, None) => (Preset::default(), Precedence::Preset),
    };

    let aliases = registry.alias_tracker();
    let mut drafts: BTreeMap<&'static str, DraftRule> = registry
        .rules()
        .map(|&descriptor| {
            let default_state = descriptor.default_state();
            let preset_state = descriptor.state_for_preset(preset);
            let (state, state_source) = if preset_state != default_state {
                (preset_state, Precedence::Preset)
            } else {
                (default_state, Precedence::Default)
            };
            (
                descriptor.id(),
                DraftRule {
                    descriptor,
                    state,
                    state_source,
                    settings: BTreeMap::new(),
                },
            )
        })
        .collect();

    let mut errors = Vec::new();
    apply_layer(
        registry,
        &aliases,
        Precedence::Project,
        &project.rules,
        &project.settings,
        &mut drafts,
        &mut errors,
    );
    apply_layer(
        registry,
        &aliases,
        Precedence::Invocation,
        &invocation.rules,
        &invocation.settings,
        &mut drafts,
        &mut errors,
    );

    for draft in drafts.values() {
        if draft.state != RuleState::Blocking {
            continue;
        }
        if let RuleAvailability::Unavailable { reason, action } = draft.descriptor.availability() {
            errors.push(ProfileError::UnavailableRule {
                rule: draft.descriptor.id(),
                reason,
                action,
            });
        }
        for requirement in draft.descriptor.required_settings() {
            let satisfied = draft
                .settings
                .get(requirement.key)
                .is_some_and(|setting| !setting.value().trim().is_empty());
            if !satisfied {
                errors.push(ProfileError::MissingRequiredSetting {
                    rule: draft.descriptor.id(),
                    key: requirement.key,
                    description: requirement.description,
                    action: requirement.action,
                });
            }
        }
    }

    if !errors.is_empty() {
        return Err(ResolutionError { errors });
    }

    let rules = drafts
        .into_values()
        .map(|draft| EffectiveRule {
            id: draft.descriptor.id(),
            summary: draft.descriptor.summary(),
            property: draft.descriptor.property(),
            supported_scope: draft.descriptor.supported_scope(),
            state: draft.state,
            state_source: draft.state_source,
            settings: draft.settings,
        })
        .collect();

    Ok(EffectivePlan {
        preset,
        preset_source,
        rules,
        used_aliases: aliases.used(),
    })
}

fn apply_layer(
    registry: &RuleRegistry,
    aliases: &super::aliases::RuleAliases,
    layer: Precedence,
    rule_overrides: &[RuleOverride],
    setting_overrides: &[SettingOverride],
    drafts: &mut BTreeMap<&'static str, DraftRule>,
    errors: &mut Vec<ProfileError>,
) {
    let mut seen_rules: BTreeMap<&'static str, String> = BTreeMap::new();
    for entry in rule_overrides {
        let Some(canonical) = resolve_rule_id(registry, aliases, layer, &entry.rule, errors) else {
            continue;
        };
        if let Some(first) = seen_rules.get(canonical) {
            errors.push(ProfileError::ConflictingOverride {
                layer,
                rule: canonical,
                first: first.clone(),
                second: entry.rule.clone(),
            });
            continue;
        }
        seen_rules.insert(canonical, entry.rule.clone());
        if let Some(draft) = drafts.get_mut(canonical) {
            draft.state = entry.state;
            draft.state_source = layer;
        }
    }

    let mut seen_settings: BTreeMap<(&'static str, String), String> = BTreeMap::new();
    for entry in setting_overrides {
        let Some(canonical) = resolve_rule_id(registry, aliases, layer, &entry.rule, errors) else {
            continue;
        };
        let Some(draft) = drafts.get_mut(canonical) else {
            continue;
        };
        if draft.descriptor.requirement(&entry.key).is_none() {
            errors.push(ProfileError::UnknownSetting {
                layer,
                rule: canonical,
                key: entry.key.clone(),
            });
            continue;
        }
        let setting_key = (canonical, entry.key.clone());
        if let Some(first_rule) = seen_settings.get(&setting_key) {
            errors.push(ProfileError::ConflictingSetting {
                layer,
                rule: canonical,
                key: entry.key.clone(),
                first_rule: first_rule.clone(),
                second_rule: entry.rule.clone(),
            });
            continue;
        }
        seen_settings.insert(setting_key, entry.rule.clone());
        draft.settings.insert(
            entry.key.clone(),
            EffectiveSetting {
                value: entry.value.clone(),
                source: layer,
            },
        );
    }
}

fn resolve_rule_id(
    registry: &RuleRegistry,
    aliases: &super::aliases::RuleAliases,
    layer: Precedence,
    raw_id: &str,
    errors: &mut Vec<ProfileError>,
) -> Option<&'static str> {
    match registry.lookup(raw_id) {
        LookupOutcome::Canonical(canonical) => Some(canonical),
        LookupOutcome::Alias(alias) => {
            aliases.record_use(alias.former);
            Some(alias.canonical)
        }
        LookupOutcome::Ambiguous(candidates) => {
            errors.push(ProfileError::AmbiguousAlias {
                layer,
                alias: raw_id.to_owned(),
                candidates,
            });
            None
        }
        LookupOutcome::Unknown => {
            errors.push(ProfileError::UnknownRule {
                layer,
                id: raw_id.to_owned(),
            });
            None
        }
    }
}

/// Computes the exact rule-level delta between an optional previous plan and a newly resolved plan.
#[must_use]
pub fn diff_plans(previous: Option<&EffectivePlan>, current: &EffectivePlan) -> PlanDiff {
    let Some(previous) = previous else {
        return PlanDiff {
            preset_changed: true,
            changed_rules: current.rules.iter().map(EffectiveRule::id).collect(),
            unchanged_rules: Vec::new(),
        };
    };

    let preset_changed =
        previous.preset != current.preset || previous.preset_source != current.preset_source;
    let mut changed_rules = Vec::new();
    let mut unchanged_rules = Vec::new();

    for rule in &current.rules {
        if previous.rule(rule.id) == Some(rule) {
            unchanged_rules.push(rule.id);
        } else {
            changed_rules.push(rule.id);
        }
    }

    PlanDiff {
        preset_changed,
        changed_rules,
        unchanged_rules,
    }
}

/// Resolves the profile first and executes only blocking rules.
///
/// If resolution fails, `run_rule` is never invoked and [`ResolutionError`] (exit code 2) is
/// returned. Disabled (`Off`) rules are never passed to `run_rule`.
///
/// # Errors
/// Returns [`ResolutionError`] (exit code 2) before executing any rule.
pub fn resolve_and_run<F>(
    registry: &RuleRegistry,
    project: &ProjectProfile,
    invocation: &InvocationOverrides,
    mut run_rule: F,
) -> Result<ExecutionResult, ResolutionError>
where
    F: FnMut(&EffectiveRule) -> CheckOutcome,
{
    let plan = resolve(registry, project, invocation)?;
    let mut executed_rules = Vec::new();
    let mut outcome = CheckOutcome::Passed;

    for rule in plan.blocking_rules() {
        executed_rules.push(rule.id());
        outcome = combine_outcome(outcome, run_rule(rule));
    }

    Ok(ExecutionResult {
        plan,
        executed_rules,
        outcome,
    })
}

/// Resolves the built-in framework profile before source discovery and runs the built-in check
/// only when [`TEST_CONDITIONAL_ASSERTION_ID`] is blocking.
///
/// # Errors
/// Returns [`ResolutionError`] (exit code 2) before any directory discovery or file read.
pub fn check_with_profile(
    root: &Path,
    project: &ProjectProfile,
    invocation: &InvocationOverrides,
) -> Result<(EffectivePlan, Option<CheckReport>), ResolutionError> {
    let registry = RuleRegistry::builtin();
    let plan = resolve(&registry, project, invocation)?;
    let report = plan
        .rule(TEST_CONDITIONAL_ASSERTION_ID)
        .is_some_and(EffectiveRule::is_blocking)
        .then(|| crate::check::check(root));
    Ok((plan, report))
}

/// Incremental planner that compares new plans against the last valid plan and never retains
/// a cached pass after an invalid or conflicting override.
#[derive(Clone, Debug, Default)]
pub struct PlanCache {
    last_plan: Option<EffectivePlan>,
    last_outcome: Option<CheckOutcome>,
}

impl PlanCache {
    /// Creates an empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Last valid resolved plan, if the most recent resolution succeeded.
    #[must_use]
    pub fn last_plan(&self) -> Option<&EffectivePlan> {
        self.last_plan.as_ref()
    }

    /// Last execution outcome, if the most recent run succeeded and was not invalidated.
    #[must_use]
    pub const fn cached_outcome(&self) -> Option<CheckOutcome> {
        self.last_outcome
    }

    /// Recomputes the effective plan and returns the affected scope diff.
    ///
    /// On any resolution error, any previously cached plan and outcome are immediately cleared.
    ///
    /// # Errors
    /// Returns [`ResolutionError`] (exit code 2) without retaining prior cached state.
    pub fn recompute(
        &mut self,
        registry: &RuleRegistry,
        project: &ProjectProfile,
        invocation: &InvocationOverrides,
    ) -> Result<(&EffectivePlan, PlanDiff), ResolutionError> {
        let plan = match resolve(registry, project, invocation) {
            Ok(plan) => plan,
            Err(error) => {
                self.last_plan = None;
                self.last_outcome = None;
                return Err(error);
            }
        };
        let diff = diff_plans(self.last_plan.as_ref(), &plan);
        if !diff.is_empty() {
            self.last_outcome = None;
        }
        self.last_plan = Some(plan);
        Ok((self.last_plan.as_ref().expect("just populated"), diff))
    }

    /// Recomputes the plan and executes only blocking rules, clearing cached state on error.
    ///
    /// # Errors
    /// Returns [`ResolutionError`] (exit code 2) before executing any rule and clears cached state.
    pub fn run<F>(
        &mut self,
        registry: &RuleRegistry,
        project: &ProjectProfile,
        invocation: &InvocationOverrides,
        mut run_rule: F,
    ) -> Result<(ExecutionResult, PlanDiff), ResolutionError>
    where
        F: FnMut(&EffectiveRule) -> CheckOutcome,
    {
        let (plan, diff) = self.recompute(registry, project, invocation)?;
        let plan = plan.clone();
        let mut executed_rules = Vec::new();
        let mut outcome = CheckOutcome::Passed;
        for rule in plan.blocking_rules() {
            executed_rules.push(rule.id());
            outcome = combine_outcome(outcome, run_rule(rule));
        }
        self.last_outcome = Some(outcome);
        Ok((
            ExecutionResult {
                plan,
                executed_rules,
                outcome,
            },
            diff,
        ))
    }
}

fn combine_outcome(current: CheckOutcome, next: CheckOutcome) -> CheckOutcome {
    match (current, next) {
        (CheckOutcome::Incomplete, _) | (_, CheckOutcome::Incomplete) => CheckOutcome::Incomplete,
        (CheckOutcome::Violation, _) | (_, CheckOutcome::Violation) => CheckOutcome::Violation,
        (CheckOutcome::Passed, CheckOutcome::Passed) => CheckOutcome::Passed,
        _ => CheckOutcome::Incomplete,
    }
}
