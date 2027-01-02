// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Consumer-supplied opt-in reload adapter boundary and synthetic test adapters.
//!
//! Excludes binary patching, ABI guarantees, and protocol-specific behavior.

use crate::model::{EditKind, EditSpec, IncompatibilityReason};

/// Plan returned by a consumer-supplied [`ReloadAdapter`] before applying an edit.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdapterPlan {
    /// Adapter declares that the edit can be applied without restarting the process.
    CanReloadInProcess,
    /// Adapter requires an ordinary supervised restart for the stated reason.
    MustRestart(IncompatibilityReason),
}

/// Coherence behavior exhibited by a synthetic adapter during in-process reload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CoherenceBehavior {
    /// Pins in-flight requests to their starting generation while routing new requests to the new generation.
    SnapshotPerRequest,
    /// Faulty behavior: mutates shared state mid-flight so in-flight requests mix generations.
    MutateInPlaceWithoutPinning,
    /// Faulty behavior: drops in-flight requests during reload.
    DropInFlightOnSwap,
    /// Faulty behavior: claims reload succeeded on an incompatible edit while still serving stale output.
    ServeStaleAfterIncompatible,
}

/// Result of invoking [`ReloadAdapter::apply`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdapterApplyResult {
    /// Adapter applied the edit in-process.
    Applied {
        drained_in_flight: usize,
        apply_cost_ms: u64,
        coherence_behavior: CoherenceBehavior,
    },
    /// Adapter failed to apply the edit and requires ordinary restart fallback.
    Failed(String),
    /// Adapter exceeded its apply budget and requires ordinary restart fallback.
    TimedOut,
}

/// Consumer-supplied, protocol-neutral opt-in reload adapter boundary.
pub trait ReloadAdapter {
    /// Stable diagnostic name for the adapter.
    fn name(&self) -> &str;

    /// Classify whether `edit` can be applied in-process from `current_generation`.
    fn plan(&mut self, current_generation: u64, edit: &EditSpec) -> AdapterPlan;

    /// Attempt to apply `edit` in-process while `in_flight_count` requests are active.
    fn apply(&mut self, edit: &EditSpec, in_flight_count: usize) -> AdapterApplyResult;
}

/// Well-behaved opt-in adapter: reloads compatible edits with per-request generation snapshots
/// and falls back with an explicit reason on incompatible edits.
#[derive(Clone, Debug, Default)]
pub struct CoherentOptInAdapter;

impl ReloadAdapter for CoherentOptInAdapter {
    fn name(&self) -> &str {
        "coherent-opt-in"
    }

    fn plan(&mut self, _current_generation: u64, edit: &EditSpec) -> AdapterPlan {
        match edit.kind() {
            EditKind::Compatible => AdapterPlan::CanReloadInProcess,
            EditKind::Incompatible { reason } => AdapterPlan::MustRestart(reason.clone()),
        }
    }

    fn apply(&mut self, edit: &EditSpec, in_flight_count: usize) -> AdapterApplyResult {
        AdapterApplyResult::Applied {
            drained_in_flight: in_flight_count,
            apply_cost_ms: edit.adapter_apply_cost_ms(),
            coherence_behavior: CoherenceBehavior::SnapshotPerRequest,
        }
    }
}

/// Adapter that accepts the plan but returns a runtime apply error (fail-closed fallback control).
#[derive(Clone, Debug)]
pub struct FailingApplyAdapter {
    reason: String,
}

impl FailingApplyAdapter {
    /// Create an adapter that fails during `apply` with `reason`.
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

impl ReloadAdapter for FailingApplyAdapter {
    fn name(&self) -> &str {
        "failing-apply"
    }

    fn plan(&mut self, _current_generation: u64, edit: &EditSpec) -> AdapterPlan {
        match edit.kind() {
            EditKind::Compatible => AdapterPlan::CanReloadInProcess,
            EditKind::Incompatible { reason } => AdapterPlan::MustRestart(reason.clone()),
        }
    }

    fn apply(&mut self, _edit: &EditSpec, _in_flight_count: usize) -> AdapterApplyResult {
        AdapterApplyResult::Failed(self.reason.clone())
    }
}

/// Adapter that times out during `apply` (fail-closed fallback control).
#[derive(Clone, Debug, Default)]
pub struct TimeoutApplyAdapter;

impl ReloadAdapter for TimeoutApplyAdapter {
    fn name(&self) -> &str {
        "timeout-apply"
    }

    fn plan(&mut self, _current_generation: u64, edit: &EditSpec) -> AdapterPlan {
        match edit.kind() {
            EditKind::Compatible => AdapterPlan::CanReloadInProcess,
            EditKind::Incompatible { reason } => AdapterPlan::MustRestart(reason.clone()),
        }
    }

    fn apply(&mut self, _edit: &EditSpec, _in_flight_count: usize) -> AdapterApplyResult {
        AdapterApplyResult::TimedOut
    }
}

/// Faulty adapter that drops in-flight requests during swap (regression control).
#[derive(Clone, Debug, Default)]
pub struct DroppingAdapter;

impl ReloadAdapter for DroppingAdapter {
    fn name(&self) -> &str {
        "faulty-dropping"
    }

    fn plan(&mut self, _current_generation: u64, edit: &EditSpec) -> AdapterPlan {
        match edit.kind() {
            EditKind::Compatible => AdapterPlan::CanReloadInProcess,
            EditKind::Incompatible { reason } => AdapterPlan::MustRestart(reason.clone()),
        }
    }

    fn apply(&mut self, edit: &EditSpec, _in_flight_count: usize) -> AdapterApplyResult {
        AdapterApplyResult::Applied {
            drained_in_flight: 0,
            apply_cost_ms: edit.adapter_apply_cost_ms(),
            coherence_behavior: CoherenceBehavior::DropInFlightOnSwap,
        }
    }
}

/// Faulty adapter that mutates generation state mid-flight without pinning (regression control).
#[derive(Clone, Debug, Default)]
pub struct MidFlightMutatingAdapter;

impl ReloadAdapter for MidFlightMutatingAdapter {
    fn name(&self) -> &str {
        "faulty-mid-flight-mutating"
    }

    fn plan(&mut self, _current_generation: u64, edit: &EditSpec) -> AdapterPlan {
        match edit.kind() {
            EditKind::Compatible => AdapterPlan::CanReloadInProcess,
            EditKind::Incompatible { reason } => AdapterPlan::MustRestart(reason.clone()),
        }
    }

    fn apply(&mut self, edit: &EditSpec, _in_flight_count: usize) -> AdapterApplyResult {
        AdapterApplyResult::Applied {
            drained_in_flight: 0,
            apply_cost_ms: edit.adapter_apply_cost_ms(),
            coherence_behavior: CoherenceBehavior::MutateInPlaceWithoutPinning,
        }
    }
}

/// Faulty adapter that claims an incompatible edit can reload in-process while serving stale output.
#[derive(Clone, Debug, Default)]
pub struct StaleServingAdapter;

impl ReloadAdapter for StaleServingAdapter {
    fn name(&self) -> &str {
        "faulty-stale-serving"
    }

    fn plan(&mut self, _current_generation: u64, _edit: &EditSpec) -> AdapterPlan {
        AdapterPlan::CanReloadInProcess
    }

    fn apply(&mut self, edit: &EditSpec, in_flight_count: usize) -> AdapterApplyResult {
        AdapterApplyResult::Applied {
            drained_in_flight: in_flight_count,
            apply_cost_ms: edit.adapter_apply_cost_ms(),
            coherence_behavior: CoherenceBehavior::ServeStaleAfterIncompatible,
        }
    }
}
