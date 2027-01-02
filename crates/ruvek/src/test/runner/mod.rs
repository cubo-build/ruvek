// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Test catalog discovery, selection, runner routing, supervised execution, and
//! completion-bound reconciliation.
//!
//! This module owns the qualified test identity (`package`, `target`, `test`),
//! discovers catalogs from real Cargo targets, routes supported cases through
//! Cargo or configured nextest while handling doctests explicitly, binds
//! supervised target executions to [`crate::cache::completion`] receipts, and
//! exposes a concrete shard expectation contract compatible with JUnit shard
//! reconciliation.

pub use catalog::{CatalogBuilder, CatalogEntry, DiscoveredTarget, TestCatalog};
pub use discover::{DiscoveryError, discover_catalog};
pub use execute::{ExecutionError, ExecutionOptions, ExecutionReport, execute_plan};
pub use identity::{IdentityError, TargetId, TargetKind, TestId, parse_doctest_path};
pub use reconcile::{
    CompletionProof, NormalizedOutcome, ObservedOutcome, ObservedTest, OutcomeCounts,
    ReconciliationIssue, ReconciliationPolicy, ReconciliationSummary, RunStatus, TargetReceipt,
    reconcile, reconcile_completion_receipt,
};
pub use routing::{
    Phase, RoutingPlan, RunnerAvailability, RunnerEnvironment, RunnerKind, UnavailableRunner,
    route_plan,
};
pub use selection::{SelectedPlan, SelectionError, SelectionSpec, ShardExpectation};

mod catalog;
mod discover;
mod execute;
mod identity;
mod reconcile;
mod routing;
mod selection;
#[cfg(test)]
mod tests;
