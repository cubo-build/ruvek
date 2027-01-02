// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Paged pull request file and commit inventory reconciliation.
//!
//! This module discovers and reconciles changed files and commits independently through
//! read-only adapters pinned to the pull request base and head revisions. It preserves
//! the protected-base policy identity as an opaque contract for downstream event validation
//! without evaluating downstream policy rules or mutating pull requests.

mod adapter;
mod git;
mod model;
mod reconcile;

pub use adapter::{
    AdapterError, InventoryAdapter, LocalCommitComparison, LocalFileComparison, LocalGitError,
    LocalGitOracle,
};
pub use git::GitCommandOracle;
pub use model::{
    CommitRecord, Cursor, FileChange, FileChangeKind, InvalidRevision, Page,
    ProtectedPolicyIdentity, PullRequestScope, Revision, ScopeError,
};
pub use reconcile::{
    IncompleteInventory, IncompleteReason, IncompleteReport, InventoryDecision, InventoryKind,
    InventoryStatus, ReconcileLimits, ReconciledCommits, ReconciledFiles, Reconciler,
    VerifiedInventory,
};

#[cfg(test)]
mod tests;
