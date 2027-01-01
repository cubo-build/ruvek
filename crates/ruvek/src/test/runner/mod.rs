// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Test catalog discovery, selection, runner routing, and completion-bound reconciliation.
//!
//! This module owns the qualified test identity (`package`, `target`, `test`) and reconciles
//! selected tests against harness observations and externally supplied target completion proofs.
//! JUnit XML validation and independent completion-proof generation remain in their own modules.

pub(crate) use catalog::{CatalogBuilder, CatalogEntry, TestCatalog};
pub(crate) use identity::{IdentityError, TargetId, TargetKind, TestId, parse_doctest_path};
pub(crate) use reconcile::{
    CompletionProof, NormalizedOutcome, ObservedOutcome, ObservedTest, OutcomeCounts,
    ReconciliationIssue, ReconciliationPolicy, ReconciliationSummary, RunStatus, TargetReceipt,
    reconcile,
};
pub(crate) use routing::{
    Phase, RoutingPlan, RunnerAvailability, RunnerEnvironment, RunnerKind, UnavailableRunner,
    route_plan,
};
pub(crate) use selection::{SelectedPlan, SelectionError, SelectionSpec, ShardExpectation};

mod catalog;
mod identity;
mod reconcile;
mod routing;
mod selection;
#[cfg(test)]
mod tests;
