// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};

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

    pub(super) fn validate(&self) -> Result<(), String> {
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
