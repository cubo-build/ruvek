// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Verification of declared CI job time budget changes against versioned policy.
//!
//! This module resolves effective `timeout-minutes` deadlines across base and
//! proposed workflow snapshots, including YAML merge inheritance, workflow-level
//! defaults, and local reusable workflow calls. Budget increases are checked
//! against caller-supplied [`TimingEvidence`] and [`ApprovalRecord`] entries
//! according to [`BudgetPolicy`]. No automatic approvals, remote edits, or
//! workflow executions are performed.

mod check;
mod model;
mod resolve;

#[cfg(test)]
mod tests;

pub use check::BudgetChecker;
pub use model::{
    ApprovalRecord, BudgetChange, BudgetChangeKind, BudgetFinding, BudgetFindingKind,
    BudgetIncompleteKind, BudgetOutcome, BudgetPolicy, BudgetReport, BudgetStage,
    BudgetViolationKind, DeadlineSource, TimingEvidence,
};
pub use resolve::WorkflowSnapshot;
