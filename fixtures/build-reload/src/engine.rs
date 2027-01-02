// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Deterministic paired execution engine for Control (ordinary Cargo restart) vs. Candidate
//! (consumer-supplied opt-in reload adapter).

use crate::adapter::{AdapterApplyResult, AdapterPlan, CoherenceBehavior, ReloadAdapter};
use crate::model::{
    AdapterDecision, EditKind, FallbackReason, LossReason, RequestOutcome, RetentionRejection,
    RunMetrics, ScenarioInput, StrategyKind,
};

const INITIAL_PROCESS_ID: u64 = 1;

/// Execute ordinary supervised Cargo restart on `input` (no reload adapter).
pub fn run_control_cargo_restart(input: &ScenarioInput) -> RunMetrics {
    run_ordinary_restart(
        input,
        StrategyKind::ControlCargoRestart,
        |from_generation, to_generation, old_process_id, new_process_id| {
            AdapterDecision::NoAdapterConfigured {
                from_generation,
                to_generation,
                old_process_id,
                new_process_id,
            }
        },
        0,
    )
}

/// Execute the candidate strategy on `input` with an optional consumer-supplied [`ReloadAdapter`].
///
/// Removing the adapter (`None`) reproduces ordinary supervised Cargo restart identically.
pub fn run_candidate_with_adapter<'a>(
    input: &ScenarioInput,
    adapter: Option<&mut (dyn ReloadAdapter + 'a)>,
) -> RunMetrics {
    let Some(adapter) = adapter else {
        return run_ordinary_restart(
            input,
            StrategyKind::CandidateOptInAdapter,
            |from_generation, to_generation, old_process_id, new_process_id| {
                AdapterDecision::FallbackToRestart {
                    from_generation,
                    to_generation,
                    old_process_id,
                    new_process_id,
                    reason: FallbackReason::AdapterRemoved,
                }
            },
            0,
        );
    };

    let edit = input.edit();
    let initial_gen = input.initial_generation();
    let target_gen = edit.target_generation();

    match adapter.plan(initial_gen, edit) {
        AdapterPlan::MustRestart(reason) => run_ordinary_restart(
            input,
            StrategyKind::CandidateOptInAdapter,
            |from_generation, to_generation, old_process_id, new_process_id| {
                AdapterDecision::FallbackToRestart {
                    from_generation,
                    to_generation,
                    old_process_id,
                    new_process_id,
                    reason: FallbackReason::IncompatibleEdit(reason),
                }
            },
            0,
        ),
        AdapterPlan::CanReloadInProcess => {
            let in_flight_at_edit = count_in_flight_at(input, edit.edit_timestamp_ms());
            match adapter.apply(edit, in_flight_at_edit) {
                AdapterApplyResult::Failed(detail) => run_ordinary_restart(
                    input,
                    StrategyKind::CandidateOptInAdapter,
                    |from_generation, to_generation, old_process_id, new_process_id| {
                        AdapterDecision::FallbackToRestart {
                            from_generation,
                            to_generation,
                            old_process_id,
                            new_process_id,
                            reason: FallbackReason::AdapterApplyFailed(detail),
                        }
                    },
                    0,
                ),
                AdapterApplyResult::TimedOut => run_ordinary_restart(
                    input,
                    StrategyKind::CandidateOptInAdapter,
                    |from_generation, to_generation, old_process_id, new_process_id| {
                        AdapterDecision::FallbackToRestart {
                            from_generation,
                            to_generation,
                            old_process_id,
                            new_process_id,
                            reason: FallbackReason::AdapterTimedOut,
                        }
                    },
                    0,
                ),
                AdapterApplyResult::Applied {
                    drained_in_flight,
                    apply_cost_ms,
                    coherence_behavior,
                } => evaluate_in_process_reload(
                    input,
                    initial_gen,
                    target_gen,
                    drained_in_flight,
                    apply_cost_ms,
                    coherence_behavior,
                ),
            }
        }
    }
}

fn count_in_flight_at(input: &ScenarioInput, timestamp_ms: u64) -> usize {
    input
        .requests()
        .iter()
        .filter(|req| req.issued_at_ms() < timestamp_ms && req.natural_finish_ms() > timestamp_ms)
        .count()
}

fn evaluate_in_process_reload(
    input: &ScenarioInput,
    initial_gen: u64,
    target_gen: u64,
    drained_in_flight: usize,
    apply_cost_ms: u64,
    coherence_behavior: CoherenceBehavior,
) -> RunMetrics {
    let edit = input.edit();
    let edit_ts = edit.edit_timestamp_ms();
    let apply_ready_ms = edit_ts.saturating_add(apply_cost_ms);
    let edit_is_incompatible = matches!(edit.kind(), EditKind::Incompatible { .. });

    let mut outcomes = Vec::with_capacity(input.requests().len());
    let mut completed_coherent = 0usize;
    let mut lost_requests = 0usize;
    let mut inconsistent_outputs = 0usize;
    let mut stale_served_as_current = 0usize;
    let mut first_correct_response_ms: Option<u64> = None;

    for req in input.requests() {
        let issued = req.issued_at_ms();
        let finish = req.natural_finish_ms();

        if finish <= edit_ts {
            outcomes.push(RequestOutcome::Completed {
                request_id: req.request_id(),
                process_id: INITIAL_PROCESS_ID,
                start_generation: initial_gen,
                finish_generation: initial_gen,
                reply_tag: input.initial_reply_tag().to_string(),
                completed_at_ms: finish,
            });
            completed_coherent += 1;
            continue;
        }

        if issued < apply_ready_ms {
            // Request started before the reload became active.
            match coherence_behavior {
                CoherenceBehavior::SnapshotPerRequest
                | CoherenceBehavior::ServeStaleAfterIncompatible => {
                    outcomes.push(RequestOutcome::Completed {
                        request_id: req.request_id(),
                        process_id: INITIAL_PROCESS_ID,
                        start_generation: initial_gen,
                        finish_generation: initial_gen,
                        reply_tag: input.initial_reply_tag().to_string(),
                        completed_at_ms: finish,
                    });
                    completed_coherent += 1;
                }
                CoherenceBehavior::DropInFlightOnSwap => {
                    outcomes.push(RequestOutcome::Lost {
                        request_id: req.request_id(),
                        process_id: INITIAL_PROCESS_ID,
                        reason: LossReason::AdapterDroppedInFlight,
                        failed_at_ms: apply_ready_ms,
                    });
                    lost_requests += 1;
                }
                CoherenceBehavior::MutateInPlaceWithoutPinning => {
                    outcomes.push(RequestOutcome::Inconsistent {
                        request_id: req.request_id(),
                        process_id: INITIAL_PROCESS_ID,
                        start_generation: initial_gen,
                        finish_generation: target_gen,
                        reply_tag: format!(
                            "{}+{}",
                            input.initial_reply_tag(),
                            edit.expected_reply_tag()
                        ),
                        completed_at_ms: finish,
                    });
                    inconsistent_outputs += 1;
                }
            }
            continue;
        }

        // Request issued at or after the reload became active.
        if edit_is_incompatible
            || coherence_behavior == CoherenceBehavior::ServeStaleAfterIncompatible
        {
            outcomes.push(RequestOutcome::StaleServedAsCurrent {
                request_id: req.request_id(),
                process_id: INITIAL_PROCESS_ID,
                served_generation: initial_gen,
                expected_generation: target_gen,
                reply_tag: input.initial_reply_tag().to_string(),
                completed_at_ms: finish,
            });
            stale_served_as_current += 1;
        } else {
            outcomes.push(RequestOutcome::Completed {
                request_id: req.request_id(),
                process_id: INITIAL_PROCESS_ID,
                start_generation: target_gen,
                finish_generation: target_gen,
                reply_tag: edit.expected_reply_tag().to_string(),
                completed_at_ms: finish,
            });
            completed_coherent += 1;
            first_correct_response_ms =
                Some(first_correct_response_ms.map_or(finish, |earliest| earliest.min(finish)));
        }
    }

    // Fail-closed retention guard: reject process retention on incompatible edits (regardless of
    // traffic), lost requests, inconsistent output, or stale results served as current, and
    // trigger a recovery restart to a fresh process.
    let rejection = if stale_served_as_current > 0 {
        Some(RetentionRejection::StaleResultServedAsCurrent {
            stale_count: stale_served_as_current,
        })
    } else if edit_is_incompatible
        || coherence_behavior == CoherenceBehavior::ServeStaleAfterIncompatible
    {
        Some(RetentionRejection::IncompatibleEditNotReloadable)
    } else if lost_requests > 0 {
        Some(RetentionRejection::LostInFlightRequest {
            lost_count: lost_requests,
        })
    } else if inconsistent_outputs > 0 {
        Some(RetentionRejection::InconsistentGenerationOutput {
            inconsistent_count: inconsistent_outputs,
        })
    } else {
        None
    };

    if let Some(reason) = rejection {
        let new_process_id = INITIAL_PROCESS_ID + 1;
        let fallback_cost = apply_cost_ms
            .saturating_add(edit.compile_cost_ms())
            .saturating_add(edit.restart_cost_ms());
        return RunMetrics::new(
            input.name().to_string(),
            StrategyKind::CandidateOptInAdapter,
            INITIAL_PROCESS_ID,
            new_process_id,
            1,
            edit_ts,
            None,
            vec![AdapterDecision::RejectedRetention {
                from_generation: initial_gen,
                to_generation: target_gen,
                old_process_id: INITIAL_PROCESS_ID,
                new_process_id,
                reason,
            }],
            outcomes,
            completed_coherent,
            lost_requests,
            inconsistent_outputs,
            stale_served_as_current,
            fallback_cost,
            false,
        );
    }

    RunMetrics::new(
        input.name().to_string(),
        StrategyKind::CandidateOptInAdapter,
        INITIAL_PROCESS_ID,
        INITIAL_PROCESS_ID,
        0,
        edit_ts,
        first_correct_response_ms,
        vec![AdapterDecision::RetainedProcess {
            from_generation: initial_gen,
            to_generation: target_gen,
            process_id: INITIAL_PROCESS_ID,
            drained_in_flight,
        }],
        outcomes,
        completed_coherent,
        0,
        0,
        0,
        apply_cost_ms,
        true,
    )
}

fn run_ordinary_restart<F>(
    input: &ScenarioInput,
    strategy: StrategyKind,
    make_decision: F,
    extra_overhead_ms: u64,
) -> RunMetrics
where
    F: FnOnce(u64, u64, u64, u64) -> AdapterDecision,
{
    let edit = input.edit();
    let initial_gen = input.initial_generation();
    let target_gen = edit.target_generation();
    let edit_ts = edit.edit_timestamp_ms();
    let build_done_ms = edit_ts
        .saturating_add(extra_overhead_ms)
        .saturating_add(edit.compile_cost_ms());
    let restart_ready_ms = build_done_ms.saturating_add(edit.restart_cost_ms());
    let new_process_id = INITIAL_PROCESS_ID + 1;

    let mut outcomes = Vec::with_capacity(input.requests().len());
    let mut completed_coherent = 0usize;
    let mut lost_requests = 0usize;
    let mut first_correct_response_ms: Option<u64> = None;

    for req in input.requests() {
        let issued = req.issued_at_ms();
        let finish = req.natural_finish_ms();

        if finish <= build_done_ms {
            // Completed cleanly on the old process before stop/reap began.
            outcomes.push(RequestOutcome::Completed {
                request_id: req.request_id(),
                process_id: INITIAL_PROCESS_ID,
                start_generation: initial_gen,
                finish_generation: initial_gen,
                reply_tag: input.initial_reply_tag().to_string(),
                completed_at_ms: finish,
            });
            completed_coherent += 1;
        } else if issued < build_done_ms {
            // In-flight when the supervisor stopped and reaped the old process.
            outcomes.push(RequestOutcome::Lost {
                request_id: req.request_id(),
                process_id: INITIAL_PROCESS_ID,
                reason: LossReason::ProcessRestartedInFlight,
                failed_at_ms: build_done_ms,
            });
            lost_requests += 1;
        } else if issued < restart_ready_ms {
            // Arrived while the old process was stopped and the new process was starting.
            outcomes.push(RequestOutcome::Lost {
                request_id: req.request_id(),
                process_id: INITIAL_PROCESS_ID,
                reason: LossReason::ProcessUnavailableDuringRestart,
                failed_at_ms: issued,
            });
            lost_requests += 1;
        } else {
            // Served by the new supervised process on the target generation.
            outcomes.push(RequestOutcome::Completed {
                request_id: req.request_id(),
                process_id: new_process_id,
                start_generation: target_gen,
                finish_generation: target_gen,
                reply_tag: edit.expected_reply_tag().to_string(),
                completed_at_ms: finish,
            });
            completed_coherent += 1;
            first_correct_response_ms =
                Some(first_correct_response_ms.map_or(finish, |earliest| earliest.min(finish)));
        }
    }

    let decision = make_decision(initial_gen, target_gen, INITIAL_PROCESS_ID, new_process_id);
    let total_cost = extra_overhead_ms
        .saturating_add(edit.compile_cost_ms())
        .saturating_add(edit.restart_cost_ms());

    RunMetrics::new(
        input.name().to_string(),
        strategy,
        INITIAL_PROCESS_ID,
        new_process_id,
        1,
        edit_ts,
        first_correct_response_ms,
        vec![decision],
        outcomes,
        completed_coherent,
        lost_requests,
        0,
        0,
        total_cost,
        false,
    )
}
