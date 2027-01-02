// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};

use super::RULE_ID;
use crate::check::profiles::{EffectiveRule, ProjectProfile};

/// Setting key for declared layers (`name=prefix1,prefix2->allowed1,allowed2;...`).
pub const LAYERS_SETTING_KEY: &str = "layers";
/// Setting key for exact scoped exceptions (`from_module->to_module:reason;...`).
pub const EXCEPTIONS_SETTING_KEY: &str = "exceptions";
/// Setting key for required local modules (`module1,module2`).
pub const REQUIRED_MODULES_SETTING_KEY: &str = "required_modules";

/// Consumer-supplied layer rules and exact scoped exceptions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LayerPolicy {
    layers: BTreeMap<String, LayerRule>,
    exceptions: BTreeSet<LayerException>,
    required_modules: BTreeSet<String>,
}

/// Module prefixes and allowed outgoing layers for one declared layer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LayerRule {
    prefixes: Vec<String>,
    allowed: BTreeSet<String>,
}

/// Exact scoped exception permitting one module to depend on one target module.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LayerException {
    from_module: String,
    to_module: String,
    reason: String,
}

impl LayerRule {
    /// Canonical module prefixes belonging to this layer.
    pub fn prefixes(&self) -> &[String] {
        &self.prefixes
    }

    /// Declared layers that modules in this layer may depend on.
    pub fn allowed(&self) -> &BTreeSet<String> {
        &self.allowed
    }
}

impl LayerException {
    /// Canonical source module permitted by this exception.
    pub fn from_module(&self) -> &str {
        &self.from_module
    }

    /// Canonical target module permitted by this exception.
    pub fn to_module(&self) -> &str {
        &self.to_module
    }

    /// Human-readable justification for the scoped exception.
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl LayerPolicy {
    /// Create an empty layer policy.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Declare a layer with its module prefixes and allowed target layers.
    #[must_use]
    pub fn with_layer<N, P, PI, A, AI>(mut self, name: N, prefixes: PI, allowed: AI) -> Self
    where
        N: Into<String>,
        P: Into<String>,
        PI: IntoIterator<Item = P>,
        A: Into<String>,
        AI: IntoIterator<Item = A>,
    {
        let prefixes = prefixes
            .into_iter()
            .map(|prefix| canonical_module(&prefix.into()))
            .collect();
        let allowed = allowed.into_iter().map(Into::into).collect();
        self.layers
            .insert(name.into(), LayerRule { prefixes, allowed });
        self
    }

    /// Allow one exact module-to-module edge across a forbidden layer boundary.
    #[must_use]
    pub fn with_exception(
        mut self,
        from_module: impl Into<String>,
        to_module: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        self.exceptions.insert(LayerException {
            from_module: canonical_module(&from_module.into()),
            to_module: canonical_module(&to_module.into()),
            reason: reason.into(),
        });
        self
    }

    /// Require a local module to exist in the analyzed module tree.
    #[must_use]
    pub fn with_required_module(mut self, module: impl Into<String>) -> Self {
        self.required_modules
            .insert(canonical_module(&module.into()));
        self
    }

    /// Declared layers keyed by layer name.
    pub fn layers(&self) -> &BTreeMap<String, LayerRule> {
        &self.layers
    }

    /// Exact scoped module exceptions.
    pub fn exceptions(&self) -> &BTreeSet<LayerException> {
        &self.exceptions
    }

    /// Local modules required to be present for a complete scan.
    pub fn required_modules(&self) -> &BTreeSet<String> {
        &self.required_modules
    }

    /// Encode this policy into canonical `(key, value)` rule settings for [`ProjectProfile`] or
    /// `ruvek.toml` `[rules.arch-layer-direction]`.
    #[must_use]
    pub fn to_rule_settings(&self) -> Vec<(&'static str, String)> {
        let mut settings = Vec::new();
        if !self.layers.is_empty() {
            let layers = self
                .layers
                .iter()
                .map(|(name, rule)| {
                    let prefixes = rule.prefixes.join(",");
                    if rule.allowed.is_empty() {
                        format!("{name}={prefixes}")
                    } else {
                        let allowed: Vec<&str> = rule.allowed.iter().map(String::as_str).collect();
                        format!("{name}={prefixes}->{}", allowed.join(","))
                    }
                })
                .collect::<Vec<_>>()
                .join(";");
            settings.push((LAYERS_SETTING_KEY, layers));
        }
        if !self.exceptions.is_empty() {
            let exceptions = self
                .exceptions
                .iter()
                .map(|exc| {
                    if exc.reason.is_empty() {
                        format!("{}->{}", exc.from_module, exc.to_module)
                    } else {
                        format!("{}->{}|{}", exc.from_module, exc.to_module, exc.reason)
                    }
                })
                .collect::<Vec<_>>()
                .join(";");
            settings.push((EXCEPTIONS_SETTING_KEY, exceptions));
        }
        if !self.required_modules.is_empty() {
            let required = self
                .required_modules
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(",");
            settings.push((REQUIRED_MODULES_SETTING_KEY, required));
        }
        settings
    }

    /// Apply this policy's canonical settings onto `profile` for [`RULE_ID`].
    #[must_use]
    pub fn apply_to_profile(&self, mut profile: ProjectProfile) -> ProjectProfile {
        for (key, value) in self.to_rule_settings() {
            profile = profile.with_setting(RULE_ID, key, value);
        }
        profile
    }

    /// Build a validated [`LayerPolicy`] from the resolved settings on `rule`.
    ///
    /// Supported setting keys under `[rules.arch-layer-direction]`:
    /// - `layers` (required): semicolon-separated `layer=prefix1,prefix2->allowed1,allowed2`
    /// - `exceptions` (optional): semicolon-separated `from_module->to_module[:reason]`
    /// - `required_modules` (optional): comma- or semicolon-separated module paths
    ///
    /// # Errors
    /// Returns a human-readable error if `layers` is missing, any setting key is unknown,
    /// any entry is malformed, or the resulting policy fails validation.
    pub fn from_effective_rule(rule: &EffectiveRule) -> Result<Self, String> {
        for key in rule.settings().keys() {
            if !matches!(
                key.as_str(),
                LAYERS_SETTING_KEY | EXCEPTIONS_SETTING_KEY | REQUIRED_MODULES_SETTING_KEY
            ) {
                return Err(format!("unknown setting `{key}` for `{}`", rule.id()));
            }
        }
        let Some(layers_setting) = rule.setting(LAYERS_SETTING_KEY) else {
            return Err(format!(
                "layer policy is required when `{RULE_ID}` is blocking (configure `{LAYERS_SETTING_KEY}` under `[rules.{RULE_ID}]`)"
            ));
        };
        let mut policy = Self::new();
        let raw_layers = layers_setting.value().trim();
        if raw_layers.is_empty() {
            return Err(format!(
                "`{LAYERS_SETTING_KEY}` setting for `{RULE_ID}` must not be empty"
            ));
        }
        for entry in raw_layers.split(';') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let Some((raw_name, rhs)) = entry.split_once('=') else {
                return Err(format!(
                    "invalid layer entry `{entry}`: expected `name=prefixes[->allowed]`"
                ));
            };
            let name = raw_name.trim();
            if name.is_empty() {
                return Err(format!("layer name must not be empty in `{entry}`"));
            }
            let (raw_prefixes, raw_allowed) = match rhs.split_once("->") {
                Some((prefixes, allowed)) => (prefixes, Some(allowed)),
                None => (rhs, None),
            };
            let prefixes: Vec<String> = raw_prefixes
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            if prefixes.is_empty() {
                return Err(format!(
                    "layer `{name}` must declare at least one module prefix"
                ));
            }
            let allowed: Vec<String> = raw_allowed
                .into_iter()
                .flat_map(|list| list.split(','))
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            policy = policy.with_layer(name, prefixes, allowed);
        }
        if policy.layers.is_empty() {
            return Err(format!(
                "`{LAYERS_SETTING_KEY}` setting for `{RULE_ID}` must declare at least one layer"
            ));
        }

        if let Some(exceptions_setting) = rule.setting(EXCEPTIONS_SETTING_KEY) {
            for entry in exceptions_setting.value().split(';') {
                let entry = entry.trim();
                if entry.is_empty() {
                    continue;
                }
                let Some((raw_from, rhs)) = entry.split_once("->") else {
                    return Err(format!(
                        "invalid exception entry `{entry}`: expected `from_module->to_module[|reason]`"
                    ));
                };
                let (raw_to, reason) = match rhs.split_once('|') {
                    Some((to, reason)) => (to.trim(), reason.trim()),
                    None => (rhs.trim(), ""),
                };
                let from = raw_from.trim();
                if from.is_empty() || raw_to.is_empty() {
                    return Err(format!(
                        "invalid exception entry `{entry}`: source and target modules must not be empty"
                    ));
                }
                policy = policy.with_exception(from, raw_to, reason);
            }
        }

        if let Some(required_setting) = rule.setting(REQUIRED_MODULES_SETTING_KEY) {
            for entry in required_setting.value().split([',', ';']) {
                let entry = entry.trim();
                if !entry.is_empty() {
                    policy = policy.with_required_module(entry);
                }
            }
        }

        policy.validate()?;
        Ok(policy)
    }

    pub(super) fn validate(&self) -> Result<(), String> {
        if self.layers.is_empty() {
            return Err(format!(
                "layer policy for `{RULE_ID}` must declare at least one layer"
            ));
        }
        let mut seen_prefixes: BTreeMap<&str, &str> = BTreeMap::new();
        for (layer, rule) in &self.layers {
            if layer.trim().is_empty() {
                return Err("layer name must not be empty".to_owned());
            }
            if rule.prefixes.is_empty() {
                return Err(format!(
                    "layer `{layer}` must declare at least one module prefix"
                ));
            }
            for prefix in &rule.prefixes {
                if let Some(other) = seen_prefixes.insert(prefix.as_str(), layer.as_str())
                    && other != layer.as_str()
                {
                    return Err(format!(
                        "module prefix `{prefix}` is assigned to both `{other}` and `{layer}`"
                    ));
                }
            }
            for target in &rule.allowed {
                if !self.layers.contains_key(target) {
                    return Err(format!(
                        "layer `{layer}` allows unknown target layer `{target}`"
                    ));
                }
            }
        }
        Ok(())
    }

    pub(super) fn layer_of(&self, module: &str) -> Option<&str> {
        let mut best: Option<(usize, &str)> = None;
        for (layer, rule) in &self.layers {
            for prefix in &rule.prefixes {
                if module_matches_prefix(module, prefix) {
                    let score = prefix.len();
                    if best.is_none_or(|(best_len, _)| score > best_len) {
                        best = Some((score, layer.as_str()));
                    }
                }
            }
        }
        best.map(|(_, layer)| layer)
    }

    pub(super) fn is_allowed(&self, from_layer: &str, to_layer: &str) -> bool {
        from_layer == to_layer
            || self
                .layers
                .get(from_layer)
                .is_some_and(|rule| rule.allowed.contains(to_layer))
    }

    pub(super) fn is_exempt(&self, from_module: &str, to_module: &str) -> bool {
        self.exceptions
            .iter()
            .any(|exc| exc.from_module == from_module && exc.to_module == to_module)
    }
}

fn canonical_module(raw: &str) -> String {
    let trimmed = raw.trim().trim_start_matches("::");
    if trimmed.is_empty() || trimmed == "crate" {
        "crate".to_owned()
    } else if trimmed.starts_with("crate::") {
        trimmed.to_owned()
    } else {
        format!("crate::{trimmed}")
    }
}

fn module_matches_prefix(module: &str, prefix: &str) -> bool {
    module == prefix
        || module
            .strip_prefix(prefix)
            .is_some_and(|tail| tail.starts_with("::"))
}
