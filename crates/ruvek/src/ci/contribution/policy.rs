// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Opt-in contribution message rules and protected-base policy snapshots.

use std::fmt;

use crate::ci::changes::{ProtectedPolicyIdentity, Revision, ScopeError};

use super::digest::sha256_hex;

/// Identifies an individual opt-in contribution message rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ContributionRuleKind {
    /// Enforce Conventional Commits subject format (`<type>(<scope>)!: <description>`).
    ConventionalCommits,
    /// Require a closing or tracking issue reference (`Fixes`, `Closes`, `Resolves`, or `Part of #<n>`).
    IssueReference,
}

impl ContributionRuleKind {
    /// Returns a stable lowercase rule identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConventionalCommits => "conventional_commits",
            Self::IssueReference => "issue_reference",
        }
    }
}

impl fmt::Display for ContributionRuleKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Opt-in contribution check configuration.
///
/// Both checks default to disabled so repositories that do not enable a check incur no convention.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ContributionRules {
    require_conventional_commits: bool,
    require_issue_reference: bool,
}

impl ContributionRules {
    /// Creates an opt-in rule set with all checks disabled.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            require_conventional_commits: false,
            require_issue_reference: false,
        }
    }

    /// Enables or disables Conventional Commits subject validation independently.
    #[must_use]
    pub const fn with_conventional_commits(mut self, enabled: bool) -> Self {
        self.require_conventional_commits = enabled;
        self
    }

    /// Enables or disables required issue reference validation independently.
    #[must_use]
    pub const fn with_issue_reference(mut self, enabled: bool) -> Self {
        self.require_issue_reference = enabled;
        self
    }

    /// Returns `true` when Conventional Commits subjects are required.
    #[must_use]
    pub const fn require_conventional_commits(self) -> bool {
        self.require_conventional_commits
    }

    /// Returns `true` when an issue reference is required.
    #[must_use]
    pub const fn require_issue_reference(self) -> bool {
        self.require_issue_reference
    }

    /// Returns every rule enabled in `base` that `self` disables.
    #[must_use]
    pub fn relaxed_relative_to(self, base: Self) -> Vec<ContributionRuleKind> {
        let mut relaxed = Vec::new();
        if base.require_conventional_commits && !self.require_conventional_commits {
            relaxed.push(ContributionRuleKind::ConventionalCommits);
        }
        if base.require_issue_reference && !self.require_issue_reference {
            relaxed.push(ContributionRuleKind::IssueReference);
        }
        relaxed
    }
}

/// Protected-base contribution policy pinned to a [`ProtectedPolicyIdentity`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContributionPolicy {
    identity: ProtectedPolicyIdentity,
    rules: ContributionRules,
}

impl ContributionPolicy {
    /// Creates a base-pinned contribution policy bound to `identity` and `rules`.
    #[must_use]
    pub const fn new(identity: ProtectedPolicyIdentity, rules: ContributionRules) -> Self {
        Self { identity, rules }
    }

    /// Computes the canonical SHA-256 content digest (`sha256:<hex>`) of this policy's rules.
    ///
    /// Binding this digest into [`ProtectedPolicyIdentity::policy_digest`] prevents a copied
    /// identity from silently weakening enabled checks.
    #[must_use]
    pub fn content_digest(&self) -> String {
        let canonical = format!(
            "ruvek-contribution-policy-v1\nconventional_commits={}\nissue_reference={}\n",
            u8::from(self.rules.require_conventional_commits()),
            u8::from(self.rules.require_issue_reference()),
        );
        format!("sha256:{}", sha256_hex(canonical.as_bytes()))
    }

    /// Builds a [`ProtectedPolicyIdentity`] pinned to `policy_ref`, `base_revision`, and this
    /// policy's canonical [`Self::content_digest`].
    ///
    /// # Errors
    ///
    /// Returns [`ScopeError`] if `policy_ref` is empty or whitespace-only.
    pub fn pinned_identity(
        &self,
        policy_ref: impl Into<String>,
        base_revision: Revision,
    ) -> Result<ProtectedPolicyIdentity, ScopeError> {
        ProtectedPolicyIdentity::new(policy_ref, base_revision)?.with_digest(self.content_digest())
    }

    /// Replaces this policy's identity with one pinned to `policy_ref`, `base_revision`, and its
    /// current canonical [`Self::content_digest`].
    ///
    /// # Errors
    ///
    /// Returns [`ScopeError`] if `policy_ref` is empty or whitespace-only.
    pub fn with_pinned_identity(
        mut self,
        policy_ref: impl Into<String>,
        base_revision: Revision,
    ) -> Result<Self, ScopeError> {
        self.identity = self.pinned_identity(policy_ref, base_revision)?;
        Ok(self)
    }

    /// Returns the protected-base policy identity.
    #[must_use]
    pub fn identity(&self) -> &ProtectedPolicyIdentity {
        &self.identity
    }

    /// Returns the opt-in rules enforced by this policy.
    #[must_use]
    pub const fn rules(&self) -> ContributionRules {
        self.rules
    }
}
