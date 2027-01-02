// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::check::sources::validate_requested_root;
use crate::sdk::init::{
    EffectiveConfig, InitError, InvocationOverrides as ConfigInvocationOverrides, LoadedProject,
    Module, ProjectConfig, ValueSource, load_project, resolve_effective,
};

use super::plan::{
    EffectivePlan, EffectiveRule, EffectiveSetting, InvocationOverrides, PlanDiff, Precedence,
    ProfileError, ProjectProfile, ResolutionError, RuleOverride, SettingOverride,
};
use super::registry::{
    LookupOutcome, Preset, RuleAvailability, RuleDescriptor, RuleRegistry, RuleState,
};
use super::runner::ProjectCheckError;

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
    resolve_internal(registry, None, project, invocation)
}

/// Resolves rules against an already-resolved shared [`EffectiveConfig`] from `sdk::init`.
///
/// This function does not re-parse `ruvek.toml` or duplicate framework preset / module
/// precedence decisions. When `Module::Check` is disabled in `effective_config`, rules start
/// as `Off` at `effective_config.module_source(Module::Check)` and higher-precedence layers
/// (for example invocation `--rule` overrides) can still selectively enable individual rules,
/// while invalid or conflicting overrides in any layer still stop with exit code 2.
///
/// # Errors
/// Returns [`ResolutionError`] (exit code 2) before discovery or rule execution.
pub fn resolve_with_config(
    registry: &RuleRegistry,
    effective_config: &EffectiveConfig,
    project: &ProjectProfile,
    invocation: &InvocationOverrides,
) -> Result<EffectivePlan, ResolutionError> {
    resolve_internal(registry, Some(effective_config), project, invocation)
}

/// Loads `ruvek.toml` once via `sdk::init::load_project`, resolves the shared [`EffectiveConfig`]
/// via `sdk::init::resolve_effective`, merges persisted `[rules]` overrides with `project_rules`,
/// and resolves rules against `registry` before discovery.
///
/// # Errors
/// Returns [`ProjectCheckError`] (exit code 2) if `ruvek.toml` is invalid or if rule resolution
/// fails before execution.
pub fn load_and_resolve(
    root: &Path,
    registry: &RuleRegistry,
    config_overrides: &ConfigInvocationOverrides,
    project_rules: &ProjectProfile,
    invocation_rules: &InvocationOverrides,
) -> Result<(LoadedProject, EffectiveConfig, EffectivePlan), ProjectCheckError> {
    validate_requested_root(root).map_err(|source| {
        ProjectCheckError::Config(InitError::Read {
            path: root.to_path_buf(),
            source,
        })
    })?;
    let loaded = load_project(root)?;
    let config = resolve_effective(project_config_ref(&loaded), config_overrides);
    let combined_project = combine_project_rules(&loaded, project_rules)?;
    let plan = resolve_with_config(registry, &config, &combined_project, invocation_rules)?;
    Ok((loaded, config, plan))
}

pub(crate) fn project_config_ref(loaded: &LoadedProject) -> Option<&ProjectConfig> {
    loaded.exists().then_some(loaded.config())
}

pub(crate) fn combine_project_rules(
    loaded: &LoadedProject,
    extra: &ProjectProfile,
) -> Result<ProjectProfile, ResolutionError> {
    if !loaded.exists() {
        return Ok(extra.clone());
    }
    let persisted = ProjectProfile::from_project_config(loaded.config())?;
    Ok(persisted.merged_with(extra))
}

fn resolve_internal(
    registry: &RuleRegistry,
    effective_config: Option<&EffectiveConfig>,
    project: &ProjectProfile,
    invocation: &InvocationOverrides,
) -> Result<EffectivePlan, ResolutionError> {
    let (preset, preset_source) = match (invocation.preset, project.preset) {
        (Some(preset), _) => (preset, Precedence::Invocation),
        (None, Some(preset)) => (preset, Precedence::Project),
        (None, None) => (Preset::default(), Precedence::Preset),
    };

    let framework_preset =
        effective_config.map(|cfg| (cfg.preset(), map_value_source(cfg.preset_source())));
    let check_module_enabled =
        effective_config.is_none_or(|cfg| cfg.is_module_enabled(Module::Check));
    let disabled_module_source = effective_config
        .filter(|cfg| !cfg.is_module_enabled(Module::Check))
        .map(|cfg| map_value_source(cfg.module_source(Module::Check)));

    let aliases = registry.alias_tracker();
    let mut drafts: BTreeMap<&'static str, DraftRule> = registry
        .rules()
        .map(|&descriptor| {
            let (state, state_source) = if let Some(module_source) = disabled_module_source {
                (RuleState::Off, module_source)
            } else {
                let default_state = descriptor.default_state();
                let preset_state = descriptor.state_for_preset(preset);
                if preset_state != default_state {
                    (preset_state, Precedence::Preset)
                } else {
                    (default_state, Precedence::Default)
                }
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
    let mut state = ResolutionState {
        registry,
        aliases: &aliases,
        disabled_module_source,
        drafts: &mut drafts,
        errors: &mut errors,
    };
    state.apply_layer(
        Precedence::Project,
        &project.rule_tables,
        &project.rules,
        &project.settings,
    );
    state.apply_layer(
        Precedence::Invocation,
        &[],
        &invocation.rules,
        &invocation.settings,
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
        return Err(ResolutionError::new(errors));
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
        framework_preset,
        check_module_enabled,
        rules,
        used_aliases: aliases.used(),
    })
}

fn map_value_source(source: ValueSource) -> Precedence {
    match source {
        ValueSource::BuiltinDefault => Precedence::Default,
        ValueSource::FrameworkPreset => Precedence::Preset,
        ValueSource::Project => Precedence::Project,
        ValueSource::InvocationOverride => Precedence::Invocation,
    }
}

struct ResolutionState<'a> {
    registry: &'a RuleRegistry,
    aliases: &'a super::aliases::RuleAliases,
    disabled_module_source: Option<Precedence>,
    drafts: &'a mut BTreeMap<&'static str, DraftRule>,
    errors: &'a mut Vec<ProfileError>,
}

impl ResolutionState<'_> {
    fn apply_layer(
        &mut self,
        layer: Precedence,
        rule_tables: &[String],
        rule_overrides: &[RuleOverride],
        setting_overrides: &[SettingOverride],
    ) {
        let layer_can_override_state = self
            .disabled_module_source
            .is_none_or(|module_source| layer > module_source);
        let mut reported_invalid_ids: BTreeSet<String> = BTreeSet::new();
        let mut seen_tables: BTreeMap<&'static str, String> = BTreeMap::new();

        for table_rule in rule_tables {
            let Some(canonical) = resolve_rule_id(
                self.registry,
                self.aliases,
                layer,
                table_rule,
                &mut reported_invalid_ids,
                self.errors,
            ) else {
                continue;
            };
            if let Some(first) = seen_tables.get(canonical) {
                if first != table_rule {
                    self.errors.push(ProfileError::ConflictingOverride {
                        layer,
                        rule: canonical,
                        first: first.clone(),
                        second: table_rule.clone(),
                    });
                }
            } else {
                seen_tables.insert(canonical, table_rule.clone());
            }
        }

        let mut seen_rules: BTreeMap<&'static str, String> = BTreeMap::new();
        for entry in rule_overrides {
            let Some(canonical) = resolve_rule_id(
                self.registry,
                self.aliases,
                layer,
                &entry.rule,
                &mut reported_invalid_ids,
                self.errors,
            ) else {
                continue;
            };
            if let Some(table_spelling) = seen_tables.get(canonical)
                && table_spelling != &entry.rule
            {
                self.errors.push(ProfileError::ConflictingOverride {
                    layer,
                    rule: canonical,
                    first: table_spelling.clone(),
                    second: entry.rule.clone(),
                });
                continue;
            }
            if let Some(first) = seen_rules.get(canonical) {
                self.errors.push(ProfileError::ConflictingOverride {
                    layer,
                    rule: canonical,
                    first: first.clone(),
                    second: entry.rule.clone(),
                });
                continue;
            }
            seen_rules.insert(canonical, entry.rule.clone());
            if layer_can_override_state && let Some(draft) = self.drafts.get_mut(canonical) {
                draft.state = entry.state;
                draft.state_source = layer;
            }
        }

        let mut seen_settings: BTreeMap<(&'static str, String), String> = BTreeMap::new();
        for entry in setting_overrides {
            let Some(canonical) = resolve_rule_id(
                self.registry,
                self.aliases,
                layer,
                &entry.rule,
                &mut reported_invalid_ids,
                self.errors,
            ) else {
                continue;
            };
            let Some(draft) = self.drafts.get_mut(canonical) else {
                continue;
            };
            if draft.descriptor.requirement(&entry.key).is_none() {
                self.errors.push(ProfileError::UnknownSetting {
                    layer,
                    rule: canonical,
                    key: entry.key.clone(),
                });
                continue;
            }
            let setting_key = (canonical, entry.key.clone());
            if let Some(first_rule) = seen_settings.get(&setting_key) {
                self.errors.push(ProfileError::ConflictingSetting {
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
}

fn resolve_rule_id(
    registry: &RuleRegistry,
    aliases: &super::aliases::RuleAliases,
    layer: Precedence,
    raw_id: &str,
    reported_invalid_ids: &mut BTreeSet<String>,
    errors: &mut Vec<ProfileError>,
) -> Option<&'static str> {
    match registry.lookup(raw_id) {
        LookupOutcome::Canonical(canonical) => Some(canonical),
        LookupOutcome::Alias(alias) => {
            aliases.record_use(alias.former);
            Some(alias.canonical)
        }
        LookupOutcome::Ambiguous(candidates) => {
            if reported_invalid_ids.insert(raw_id.to_owned()) {
                errors.push(ProfileError::AmbiguousAlias {
                    layer,
                    alias: raw_id.to_owned(),
                    candidates,
                });
            }
            None
        }
        LookupOutcome::Unknown => {
            if reported_invalid_ids.insert(raw_id.to_owned()) {
                errors.push(ProfileError::UnknownRule {
                    layer,
                    id: raw_id.to_owned(),
                });
            }
            None
        }
    }
}

/// Computes the exact rule-level delta (additions, modifications, and removals) between an
/// optional previous plan and a newly resolved plan.
#[must_use]
pub fn diff_plans(previous: Option<&EffectivePlan>, current: &EffectivePlan) -> PlanDiff {
    let Some(previous) = previous else {
        return PlanDiff {
            preset_changed: true,
            changed_rules: current.rules.iter().map(EffectiveRule::id).collect(),
            removed_rules: Vec::new(),
            unchanged_rules: Vec::new(),
        };
    };

    let preset_changed = previous.preset != current.preset
        || previous.preset_source != current.preset_source
        || previous.framework_preset != current.framework_preset
        || previous.check_module_enabled != current.check_module_enabled;
    let mut changed_rules = Vec::new();
    let mut unchanged_rules = Vec::new();
    let mut removed_rules = Vec::new();

    for rule in &current.rules {
        if previous.rule(rule.id) == Some(rule) {
            unchanged_rules.push(rule.id);
        } else {
            changed_rules.push(rule.id);
        }
    }

    for prev_rule in &previous.rules {
        if current.rule(prev_rule.id).is_none() {
            removed_rules.push(prev_rule.id);
        }
    }

    PlanDiff {
        preset_changed,
        changed_rules,
        removed_rules,
        unchanged_rules,
    }
}
