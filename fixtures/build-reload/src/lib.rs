// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Isolated investigation fixture comparing ordinary supervised Cargo restart against a
//! consumer-supplied opt-in reload adapter on identical synthetic request streams.

pub mod adapter;
pub mod engine;
pub mod model;

use adapter::ReloadAdapter;
use engine::{run_candidate_with_adapter, run_control_cargo_restart};
use model::{RunMetrics, ScenarioInput};

/// Paired outcomes of Control (ordinary Cargo restart) and Candidate (opt-in adapter) on
/// identical [`ScenarioInput`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedComparison {
    control: RunMetrics,
    candidate: RunMetrics,
}

impl PairedComparison {
    /// Run both Control and Candidate on identical `input`.
    pub fn run<'a>(input: &ScenarioInput, adapter: Option<&mut (dyn ReloadAdapter + 'a)>) -> Self {
        let control = run_control_cargo_restart(input);
        let candidate = run_candidate_with_adapter(input, adapter);
        Self { control, candidate }
    }

    /// Control run metrics (ordinary supervised Cargo restart).
    pub fn control(&self) -> &RunMetrics {
        &self.control
    }

    /// Candidate run metrics (opt-in reload adapter or removed-adapter fallback).
    pub fn candidate(&self) -> &RunMetrics {
        &self.candidate
    }
}

/// Format a [`RunMetrics`] record as a Markdown table row.
pub fn format_metrics_row(metrics: &RunMetrics) -> String {
    let first_ok = metrics
        .first_correct_response_ms()
        .map_or_else(|| "none".to_string(), |ms| ms.to_string());
    let delta = metrics
        .edit_to_first_correct_ms()
        .map_or_else(|| "none".to_string(), |ms| ms.to_string());
    format!(
        "| `{}` | `{}` | `{}->{}` | {} | {} | {} | {} | {} | {} | {} | {} | {} | `{}` |",
        metrics.scenario_name(),
        metrics.strategy(),
        metrics.initial_process_id(),
        metrics.final_process_id(),
        metrics.process_restarts(),
        metrics.edit_timestamp_ms(),
        first_ok,
        delta,
        metrics.completed_coherent(),
        metrics.lost_requests(),
        metrics.inconsistent_outputs(),
        metrics.stale_served_as_current(),
        metrics.total_transition_cost_ms(),
        metrics.retention_accepted(),
    )
}
