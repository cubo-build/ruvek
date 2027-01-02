// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Opt-in contribution message checks bound to verified inventories and protected-base policy.
//!
//! This module evaluates optional Conventional Commits and issue-reference requirements against a
//! reconciled [`crate::ci::changes::InventoryDecision`] or
//! [`crate::ci::changes::VerifiedInventory`]. It enforces the protected-base policy snapshot even
//! when a candidate head-only edit attempts to weaken the rules, stops before content judgment on
//! truncated file or commit inventories, and reports only policy identity and offending 1-based
//! commit positions without copying message content. Approval and merge actions are excluded.

mod check;
mod conventional;
mod digest;
mod format;
mod issue_ref;
mod model;
mod policy;

pub use check::{ContributionChecker, ContributionOutcome};
pub use conventional::{CONVENTIONAL_TYPES, is_conventional_subject};
pub use model::{
    CandidatePolicyEdit, ContributionCounts, ContributionEvidence, ContributionFinding,
    ContributionIncompleteReason, ContributionReport, ContributionViolationKind,
    IncompleteContributionReport,
};
pub use policy::{ContributionPolicy, ContributionRuleKind, ContributionRules};

#[cfg(test)]
mod tests;
