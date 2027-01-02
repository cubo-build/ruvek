// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::str::FromStr;

use super::aliases::{RuleAlias, RuleAliases};

/// Canonical ID of the built-in conditional test assertion rule.
pub const TEST_CONDITIONAL_ASSERTION_ID: &str = "test-conditional-assertion";

/// Built-in deprecated rule ID aliases, sorted by former spelling.
pub const BUILTIN_RULE_ALIASES: &[RuleAlias] = &[RuleAlias::new(
    "conditional-only-assertion",
    TEST_CONDITIONAL_ASSERTION_ID,
)];

/// A string named no known [`Preset`] or [`RuleState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownNameError {
    kind: &'static str,
    name: String,
}

impl UnknownNameError {
    pub(crate) fn new(kind: &'static str, name: &str) -> Self {
        Self {
            kind,
            name: name.to_owned(),
        }
    }

    /// The string that failed to parse.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl fmt::Display for UnknownNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown {} `{}`", self.kind, self.name)
    }
}

impl Error for UnknownNameError {}

/// A rule ID or alias collided with an existing registration in the same [`RuleRegistry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicateRuleError {
    id: &'static str,
    alias_collision: bool,
}

impl DuplicateRuleError {
    pub(crate) const fn new(id: &'static str) -> Self {
        Self {
            id,
            alias_collision: false,
        }
    }

    pub(crate) const fn alias_collision(id: &'static str) -> Self {
        Self {
            id,
            alias_collision: true,
        }
    }

    /// The ID or alias that collided.
    #[must_use]
    pub const fn id(&self) -> &'static str {
        self.id
    }

    /// Whether the collision occurred between a canonical rule ID and an alias.
    #[must_use]
    pub const fn is_alias_collision(&self) -> bool {
        self.alias_collision
    }

    /// Process exit code associated with a registry configuration error (`2`).
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        2
    }
}

impl fmt::Display for DuplicateRuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.alias_collision {
            write!(
                f,
                "rule `{}` collides with an existing rule id or alias",
                self.id
            )
        } else {
            write!(f, "rule `{}` is already registered", self.id)
        }
    }
}

impl Error for DuplicateRuleError {}

/// Effective enforcement state of a rule. Ruvek models blocking and off only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RuleState {
    /// Rule runs and violations block the check (exit code 1).
    Blocking,
    /// Rule is disabled, starts no processes, and reads no rule-specific inputs.
    Off,
}

impl RuleState {
    /// Lowercase label used in configuration and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blocking => "blocking",
            Self::Off => "off",
        }
    }
}

impl fmt::Display for RuleState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RuleState {
    type Err = UnknownNameError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "blocking" => Ok(Self::Blocking),
            "off" => Ok(Self::Off),
            _ => Err(UnknownNameError::new("rule state", name)),
        }
    }
}

/// Named built-in rule preset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Preset {
    /// Curated framework self-check preset without importing a Clippy catalog.
    #[default]
    Framework,
}

impl Preset {
    /// Every built-in preset.
    pub const ALL: [Self; 1] = [Self::Framework];

    /// Lowercase name used in configuration and invocations.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Framework => "framework",
        }
    }
}

impl fmt::Display for Preset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Preset {
    type Err = UnknownNameError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|preset| preset.as_str() == name)
            .ok_or_else(|| UnknownNameError::new("preset", name))
    }
}

/// A pair of minimal examples demonstrating and preserving a rule's enforced property.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleExamples {
    /// Example that violates the enforced property.
    pub violating: &'static str,
    /// Example that preserves the enforced property.
    pub preserving: &'static str,
}

/// A required setup key that must be supplied when a rule is blocking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SetupRequirement {
    /// Setting key name.
    pub key: &'static str,
    /// Human-readable description of what the setting provides.
    pub description: &'static str,
    /// Actionable guidance when the setting is absent.
    pub action: &'static str,
}

/// Runtime availability of a registered rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum RuleAvailability {
    /// Rule can run in this environment.
    Available,
    /// Rule is required by policy but unavailable; produces an incomplete check (exit code 2).
    Unavailable {
        /// Why the rule cannot execute.
        reason: &'static str,
        /// Actionable step to restore availability or explicitly turn the rule off.
        action: &'static str,
    },
}

/// Static admission metadata and defaults for a single registered rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleDescriptor {
    id: &'static str,
    summary: &'static str,
    property: &'static str,
    supported_scope: &'static str,
    examples: RuleExamples,
    default_state: RuleState,
    framework_state: RuleState,
    required_settings: &'static [SetupRequirement],
    optional_settings: &'static [&'static str],
    availability: RuleAvailability,
}

impl RuleDescriptor {
    /// Declares a rule with its admission metadata and default/preset states.
    #[must_use]
    pub const fn new(
        id: &'static str,
        summary: &'static str,
        property: &'static str,
        supported_scope: &'static str,
        examples: RuleExamples,
        default_state: RuleState,
        framework_state: RuleState,
    ) -> Self {
        Self {
            id,
            summary,
            property,
            supported_scope,
            examples,
            default_state,
            framework_state,
            required_settings: &[],
            optional_settings: &[],
            availability: RuleAvailability::Available,
        }
    }

    /// Declares required setup keys for this rule when blocking.
    #[must_use]
    pub const fn with_required_settings(mut self, settings: &'static [SetupRequirement]) -> Self {
        self.required_settings = settings;
        self
    }

    /// Declares optional setting keys accepted by this rule without requiring them when blocking.
    #[must_use]
    pub const fn with_optional_settings(mut self, settings: &'static [&'static str]) -> Self {
        self.optional_settings = settings;
        self
    }

    /// Declares whether the rule is available to run.
    #[must_use]
    pub const fn with_availability(mut self, availability: RuleAvailability) -> Self {
        self.availability = availability;
        self
    }

    /// Canonical kebab-case rule ID.
    #[must_use]
    pub const fn id(&self) -> &'static str {
        self.id
    }

    /// Short summary of what the rule reports.
    #[must_use]
    pub const fn summary(&self) -> &'static str {
        self.summary
    }

    /// Exact property enforced by the rule.
    #[must_use]
    pub const fn property(&self) -> &'static str {
        self.property
    }

    /// Exact supported scope of the rule.
    #[must_use]
    pub const fn supported_scope(&self) -> &'static str {
        self.supported_scope
    }

    /// Pair of examples exercising and preserving the enforced property.
    #[must_use]
    pub const fn examples(&self) -> RuleExamples {
        self.examples
    }

    /// Built-in default state before any preset or override is applied.
    #[must_use]
    pub const fn default_state(&self) -> RuleState {
        self.default_state
    }

    /// State selected by `preset` before project or invocation overrides.
    #[must_use]
    pub const fn state_for_preset(&self, preset: Preset) -> RuleState {
        match preset {
            Preset::Framework => self.framework_state,
        }
    }

    /// Required setup keys that must be configured when the rule is blocking.
    #[must_use]
    pub const fn required_settings(&self) -> &'static [SetupRequirement] {
        self.required_settings
    }

    /// Whether the rule is available to run.
    #[must_use]
    pub const fn availability(&self) -> RuleAvailability {
        self.availability
    }

    /// Looks up a declared setup requirement by key.
    #[must_use]
    pub fn requirement(&self, key: &str) -> Option<&SetupRequirement> {
        self.required_settings
            .iter()
            .find(|requirement| requirement.key == key)
    }

    /// Whether `key` is declared as either a required or optional setting on this rule.
    #[must_use]
    pub fn accepts_setting(&self, key: &str) -> bool {
        self.requirement(key).is_some() || self.optional_settings.contains(&key)
    }
}

/// Built-in descriptor for [`TEST_CONDITIONAL_ASSERTION_ID`].
pub const TEST_CONDITIONAL_ASSERTION: RuleDescriptor = RuleDescriptor::new(
    TEST_CONDITIONAL_ASSERTION_ID,
    "Test can pass without running an assertion.",
    "Every successful execution path of a native #[test] function must execute an assertion.",
    "Native #[test] functions with one unresolved if or if let branch choice and explicit unit or Result returns; excludes expected panics, unsupported patterns, match, loops, callbacks, macro expansion, .git, target, fixtures, testdata, test-data, and symbolic links.",
    RuleExamples {
        violating: "#[test] fn subject() { if ready() { assert_eq!(2 + 2, 4); } }",
        preserving: "#[test] fn subject() { if ready() { assert_eq!(2 + 2, 4); } else { assert_eq!(3 + 3, 6); } }",
    },
    RuleState::Blocking,
    RuleState::Blocking,
);

/// Outcome of resolving a rule name against a [`RuleRegistry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LookupOutcome {
    Canonical(&'static str),
    Alias(RuleAlias),
    Ambiguous(Vec<&'static str>),
    Unknown,
}

/// Extension point for check modules (such as future layer checks) to register
/// their rule descriptors and aliases into a [`RuleRegistry`] without coupling
/// `check::profiles` to their implementation.
pub trait RuleModule {
    /// Registers this module's rule descriptors and aliases into `registry`.
    ///
    /// # Errors
    /// Returns [`DuplicateRuleError`] if a canonical rule ID is already registered.
    fn register(&self, registry: &mut RuleRegistry) -> Result<(), DuplicateRuleError>;
}

/// Registry of known rules, canonical IDs, and aliases (including ambiguity tracking).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleRegistry {
    rules: BTreeMap<&'static str, RuleDescriptor>,
    aliases: BTreeMap<&'static str, Vec<&'static str>>,
}

impl RuleRegistry {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates the built-in registry for the Ruvek framework preset.
    #[must_use]
    pub fn builtin() -> Self {
        let mut registry = Self::new();
        registry
            .register(TEST_CONDITIONAL_ASSERTION)
            .expect("built-in rule ids are unique");
        registry
            .register(crate::check::layers::RULE_DESCRIPTOR)
            .expect("built-in rule ids are unique");
        for &alias in BUILTIN_RULE_ALIASES {
            registry
                .register_alias(alias)
                .expect("built-in aliases do not collide with canonical rule ids");
        }
        registry
    }

    /// Registers a rule descriptor.
    ///
    /// # Errors
    /// Returns [`DuplicateRuleError`] (exit code 2) if a rule with the same canonical ID is
    /// already registered or if the ID collides with an existing alias.
    pub fn register(&mut self, rule: RuleDescriptor) -> Result<(), DuplicateRuleError> {
        if self.rules.contains_key(rule.id()) {
            return Err(DuplicateRuleError::new(rule.id()));
        }
        if self.aliases.contains_key(rule.id()) {
            return Err(DuplicateRuleError::alias_collision(rule.id()));
        }
        self.rules.insert(rule.id(), rule);
        Ok(())
    }

    /// Registers all rules and aliases provided by an external [`RuleModule`].
    ///
    /// # Errors
    /// Returns [`DuplicateRuleError`] if any canonical rule ID or alias collides.
    pub fn register_module(&mut self, module: &dyn RuleModule) -> Result<(), DuplicateRuleError> {
        module.register(self)
    }

    /// Registers an alias pointing a former spelling to a canonical rule ID.
    ///
    /// Registering the same former spelling for two distinct canonical IDs marks that alias as
    /// ambiguous so resolution rejects it before execution.
    ///
    /// # Errors
    /// Returns [`DuplicateRuleError`] (exit code 2) if `alias.former` collides with an already
    /// registered canonical rule ID or points to itself.
    pub fn register_alias(&mut self, alias: RuleAlias) -> Result<(), DuplicateRuleError> {
        if alias.former == alias.canonical || self.rules.contains_key(alias.former) {
            return Err(DuplicateRuleError::alias_collision(alias.former));
        }
        let targets = self.aliases.entry(alias.former).or_default();
        if !targets.contains(&alias.canonical) {
            targets.push(alias.canonical);
            targets.sort_unstable();
        }
        Ok(())
    }

    /// Every registered rule descriptor, in deterministic canonical ID order.
    pub fn rules(&self) -> impl Iterator<Item = &RuleDescriptor> {
        self.rules.values()
    }

    /// Looks up a rule by canonical ID or unambiguous alias.
    #[must_use]
    pub fn rule(&self, id: &str) -> Option<&RuleDescriptor> {
        match self.lookup(id) {
            LookupOutcome::Canonical(canonical) => self.rules.get(canonical),
            LookupOutcome::Alias(alias) => self.rules.get(alias.canonical),
            LookupOutcome::Ambiguous(_) | LookupOutcome::Unknown => None,
        }
    }

    /// Builds a [`RuleAliases`] tracker for every unambiguous alias targeting a registered rule.
    #[must_use]
    pub fn alias_tracker(&self) -> RuleAliases {
        let renames = self
            .aliases
            .iter()
            .filter_map(|(&former, targets)| match targets.as_slice() {
                [canonical] if self.rules.contains_key(canonical) => {
                    Some(RuleAlias::new(former, canonical))
                }
                _ => None,
            })
            .collect();
        RuleAliases::from_aliases(renames)
    }

    pub(crate) fn lookup(&self, id: &str) -> LookupOutcome {
        if let Some((&canonical, _)) = self.rules.get_key_value(id) {
            return LookupOutcome::Canonical(canonical);
        }
        let Some((&former, targets)) = self.aliases.get_key_value(id) else {
            return LookupOutcome::Unknown;
        };
        let registered: Vec<&'static str> = targets
            .iter()
            .copied()
            .filter(|&canonical| self.rules.contains_key(canonical))
            .collect();
        match registered.as_slice() {
            [] => LookupOutcome::Unknown,
            [canonical] => LookupOutcome::Alias(RuleAlias::new(former, canonical)),
            _ => LookupOutcome::Ambiguous(registered),
        }
    }
}
