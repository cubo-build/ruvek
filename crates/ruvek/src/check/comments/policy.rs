// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::error::Error;
use std::fmt;
use std::str::FromStr;

use crate::check::profiles::{
    DuplicateRuleError, EffectiveRule, RuleDescriptor, RuleExamples, RuleModule, RuleRegistry,
    RuleState, SetupRequirement,
};

/// Canonical ID of the opt-in Rust comment policy rule.
pub const COMMENT_POLICY_ID: &str = "rust-comment-policy";

/// Setting key used to configure [`CommentPolicy`] through `check::profiles` or `ruvek.toml`.
pub const COMMENT_POLICY_SETTING_KEY: &str = "policy";

const COMMENT_POLICY_SETTINGS: &[SetupRequirement] = &[SetupRequirement {
    key: COMMENT_POLICY_SETTING_KEY,
    description: "explicit opt-in comment policy clauses and exceptions",
    action: "Configure `policy` for `rust-comment-policy` (for example `restrict-private,allow-public-docs,allow-safety`) or set the rule to `off`.",
}];

/// Rule descriptor for [`COMMENT_POLICY_ID`]. Disabled by default in every preset (opt-in only).
pub const COMMENT_POLICY_RULE: RuleDescriptor = RuleDescriptor::new(
    COMMENT_POLICY_ID,
    "Comment is disallowed by the configured Rust comment policy.",
    "Rust comments outside configured documentation, safety, and directive exceptions must not appear when the project opts in.",
    "Lexed Rust line, block, and doc comments in UTF-8 source files after configured exceptions for public docs, SAFETY rationales, and tool directives; disabled by default with zero rule work when off.",
    RuleExamples {
        violating: "fn run() {\n    // temporary note\n    step();\n}",
        preserving: "/// Runs the step.\npub fn run() {\n    // SAFETY: pointer is valid for this scope.\n    unsafe { step(); }\n}",
    },
    RuleState::Off,
    RuleState::Off,
)
.with_required_settings(COMMENT_POLICY_SETTINGS);

/// Opt-in [`RuleModule`] that registers [`COMMENT_POLICY_RULE`] into a [`RuleRegistry`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CommentsModule;

impl CommentsModule {
    /// Creates the opt-in comments rule module.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl RuleModule for CommentsModule {
    fn register(&self, registry: &mut RuleRegistry) -> Result<(), DuplicateRuleError> {
        registry.register(COMMENT_POLICY_RULE)
    }
}

/// Error returned when a serialized [`CommentPolicy`] setting is invalid.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyParseError {
    /// Policy setting was empty or contained no recognized clauses.
    Empty,
    /// Policy setting contained an unknown clause.
    UnknownClause(String),
    /// An `allow-directive:<prefix>` clause had an empty prefix.
    EmptyDirective,
    /// Policy setting combined `off` with active mode or exception clauses.
    ConflictingClauses,
    /// Policy setting listed exception clauses without an enabling mode such as `restrict-private`.
    MissingMode,
    /// A blocking rule resolved to a disabled comment policy.
    DisabledInBlockingRule,
    /// An enabled rule had no `policy` setting configured.
    MissingPolicySetting,
}

impl fmt::Display for PolicyParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("comment policy setting must not be empty"),
            Self::UnknownClause(clause) => {
                write!(f, "unknown comment policy clause `{clause}`")
            }
            Self::EmptyDirective => {
                f.write_str("`allow-directive:` requires a non-empty directive prefix")
            }
            Self::ConflictingClauses => {
                f.write_str("comment policy cannot combine `off` with active clauses")
            }
            Self::MissingMode => f.write_str(
                "comment policy exception clauses require `restrict-private` to enable checking",
            ),
            Self::DisabledInBlockingRule => write!(
                f,
                "blocking rule `{COMMENT_POLICY_ID}` requires an enabled comment policy"
            ),
            Self::MissingPolicySetting => {
                write!(
                    f,
                    "blocking rule `{COMMENT_POLICY_ID}` requires a `{COMMENT_POLICY_SETTING_KEY}` setting"
                )
            }
        }
    }
}

impl Error for PolicyParseError {}

/// Explicit, opt-in Rust comment policy with configurable exceptions.
///
/// [`CommentPolicy::default`] and [`CommentPolicy::disabled`] leave the rule turned off so no
/// editorial default is imposed on projects.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommentPolicy {
    enabled: bool,
    allow_public_docs: bool,
    allow_private_docs: bool,
    allow_safety_comments: bool,
    allowed_directives: Vec<String>,
}

impl CommentPolicy {
    /// Creates a disabled policy that performs zero rule work.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            allow_public_docs: false,
            allow_private_docs: false,
            allow_safety_comments: false,
            allowed_directives: Vec::new(),
        }
    }

    /// Creates an opt-in policy restricting private comments with no implicit exceptions.
    ///
    /// Configure explicit exceptions with [`Self::allow_public_docs`],
    /// [`Self::allow_private_docs`], [`Self::allow_safety_comments`], and
    /// [`Self::allow_directive`].
    #[must_use]
    pub const fn restrict_private() -> Self {
        Self {
            enabled: true,
            allow_public_docs: false,
            allow_private_docs: false,
            allow_safety_comments: false,
            allowed_directives: Vec::new(),
        }
    }

    /// Permits outer doc comments on public API items and crate/public-module inner doc comments.
    #[must_use]
    pub const fn allow_public_docs(mut self, allow: bool) -> Self {
        self.allow_public_docs = allow;
        self
    }

    /// Permits doc comments on private or restricted-visibility items.
    #[must_use]
    pub const fn allow_private_docs(mut self, allow: bool) -> Self {
        self.allow_private_docs = allow;
        self
    }

    /// Permits `// SAFETY:` comments and aligned continuation lines.
    #[must_use]
    pub const fn allow_safety_comments(mut self, allow: bool) -> Self {
        self.allow_safety_comments = allow;
        self
    }

    /// Permits line comments whose trimmed body starts with `prefix` (for example
    /// `"SPDX-License-Identifier:"` or `"clippy:"`). Empty prefixes are ignored.
    #[must_use]
    pub fn allow_directive(mut self, prefix: impl Into<String>) -> Self {
        let prefix = prefix.into();
        if !prefix.is_empty() && !self.allowed_directives.contains(&prefix) {
            self.allowed_directives.push(prefix);
        }
        self
    }

    /// Permits multiple line-comment directive prefixes.
    #[must_use]
    pub fn allow_directives<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for prefix in prefixes {
            self = self.allow_directive(prefix);
        }
        self
    }

    /// Whether the comment policy is enabled. When `false`, checks perform zero rule work.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Whether public API doc comments are permitted.
    #[must_use]
    pub const fn allows_public_docs(&self) -> bool {
        self.allow_public_docs
    }

    /// Whether private doc comments are permitted.
    #[must_use]
    pub const fn allows_private_docs(&self) -> bool {
        self.allow_private_docs
    }

    /// Whether `// SAFETY:` rationales and aligned continuations are permitted.
    #[must_use]
    pub const fn allows_safety_comments(&self) -> bool {
        self.allow_safety_comments
    }

    /// Configured directive prefixes permitted in line comments.
    #[must_use]
    pub fn allowed_directives(&self) -> &[String] {
        &self.allowed_directives
    }

    /// Parses a comma-separated policy specification used in `check::profiles` settings.
    ///
    /// Supported clauses:
    /// - `off`: disabled policy (zero rule work)
    /// - `restrict-private`: enables private comment restriction
    /// - `allow-public-docs`: permits public API documentation comments
    /// - `allow-private-docs`: permits private documentation comments
    /// - `allow-safety`: permits `// SAFETY:` rationales and aligned continuations
    /// - `allow-directive:<prefix>`: permits line comments starting with `<prefix>`
    ///
    /// # Errors
    /// Returns [`PolicyParseError`] on empty input, empty directive prefix, conflicting clauses
    /// (`off` combined with active clauses), exception clauses without `restrict-private`, or any
    /// unknown clause.
    pub fn from_setting(raw: &str) -> Result<Self, PolicyParseError> {
        let mut policy = Self::disabled();
        let mut saw_off = false;
        let mut saw_restrict_private = false;
        let mut saw_exception = false;
        for part in raw.split(',') {
            let clause = part.trim();
            if clause.is_empty() {
                continue;
            }
            if clause == "off" {
                saw_off = true;
            } else if clause == "restrict-private" {
                saw_restrict_private = true;
                policy.enabled = true;
            } else if clause == "allow-public-docs" {
                saw_exception = true;
                policy.allow_public_docs = true;
            } else if clause == "allow-private-docs" {
                saw_exception = true;
                policy.allow_private_docs = true;
            } else if clause == "allow-safety" {
                saw_exception = true;
                policy.allow_safety_comments = true;
            } else if let Some(prefix) = clause.strip_prefix("allow-directive:") {
                let prefix = prefix.trim();
                if prefix.is_empty() {
                    return Err(PolicyParseError::EmptyDirective);
                }
                saw_exception = true;
                policy = policy.allow_directive(prefix);
            } else {
                return Err(PolicyParseError::UnknownClause(clause.to_owned()));
            }
        }
        if !saw_off && !saw_restrict_private && !saw_exception {
            return Err(PolicyParseError::Empty);
        }
        if saw_off && (saw_restrict_private || saw_exception) {
            return Err(PolicyParseError::ConflictingClauses);
        }
        if !saw_off && !saw_restrict_private {
            return Err(PolicyParseError::MissingMode);
        }
        Ok(policy)
    }

    /// Resolves a [`CommentPolicy`] from a resolved [`EffectiveRule`] in `check::profiles`.
    ///
    /// Returns [`CommentPolicy::disabled`] without inspecting settings when the rule is `Off`.
    ///
    /// # Errors
    /// Returns [`PolicyParseError`] when the rule is `Blocking` and its `policy` setting is
    /// missing, invalid, conflicting, or resolves to a disabled policy.
    pub fn from_effective_rule(rule: &EffectiveRule) -> Result<Self, PolicyParseError> {
        if rule.is_off() {
            return Ok(Self::disabled());
        }
        let setting = rule
            .setting(COMMENT_POLICY_SETTING_KEY)
            .ok_or(PolicyParseError::MissingPolicySetting)?;
        let policy = Self::from_setting(setting.value())?;
        if !policy.is_enabled() {
            return Err(PolicyParseError::DisabledInBlockingRule);
        }
        Ok(policy)
    }
}

impl FromStr for CommentPolicy {
    type Err = PolicyParseError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::from_setting(raw)
    }
}
