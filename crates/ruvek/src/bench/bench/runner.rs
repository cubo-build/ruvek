// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Benchmark runner separating setup, warmup, balanced measured rounds, validation, and teardown.

use std::time::{Duration, Instant};

use super::model::{
    BenchConfig, BenchError, BenchReport, BenchStatus, EnvironmentMetadata, IncompleteReason,
    InterruptHandle, Phase, RawSample, RoundOrder, TeardownReport, ValidationOutcome, Variant,
};

/// Monotonic clock source for measuring workload durations.
pub trait Clock {
    /// Returns a monotonically non-decreasing timestamp relative to an arbitrary epoch.
    fn now(&self) -> Duration;
}

/// Default wall-clock monotonic source backed by [`std::time::Instant`].
#[derive(Debug)]
pub struct MonotonicClock {
    origin: Instant,
}

impl MonotonicClock {
    /// Creates a new monotonic clock anchored at the current instant.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for MonotonicClock {
    fn now(&self) -> Duration {
        self.origin.elapsed()
    }
}

/// Consumer-defined benchmark workload with explicit setup, execution, output validation,
/// and teardown hooks.
pub trait Workload {
    /// Per-variant state initialized by [`Self::setup`] and released by [`Self::teardown`].
    type State;
    /// Output produced by one execution of a variant, compared by [`Self::validate`].
    type Output;

    /// Prepares state for the given variant prior to warmup and measured rounds.
    ///
    /// # Errors
    /// Returns [`BenchError`] when preparation fails.
    fn setup(&mut self, variant: Variant) -> Result<Self::State, BenchError>;

    /// Executes one workload invocation for the given variant and lifecycle phase
    /// ([`Phase::Warmup`] or [`Phase::Measure`]).
    ///
    /// # Errors
    /// Returns [`BenchError`] when the invocation fails.
    fn run(
        &mut self,
        variant: Variant,
        phase: Phase,
        state: &mut Self::State,
    ) -> Result<Self::Output, BenchError>;

    /// Validates that candidate output is equivalent to control output before any timing
    /// summary is computed.
    fn validate(&self, control: &Self::Output, candidate: &Self::Output) -> ValidationOutcome;

    /// Releases resources created by [`Self::setup`]. Always called for initialized variants,
    /// even after validation failure, runtime error, or interruption.
    ///
    /// # Errors
    /// Returns [`BenchError`] when cleanup fails.
    fn teardown(&mut self, variant: Variant, state: Self::State) -> Result<(), BenchError>;
}

/// Runs a benchmark workload using [`MonotonicClock`].
#[must_use]
pub fn run<W: Workload>(
    config: &BenchConfig,
    workload: &mut W,
    interrupt: &InterruptHandle,
) -> BenchReport {
    let clock = MonotonicClock::new();
    run_with_clock(config, workload, interrupt, &clock)
}

/// Runs a benchmark workload using a caller-supplied [`Clock`].
#[must_use]
pub fn run_with_clock<W: Workload, C: Clock>(
    config: &BenchConfig,
    workload: &mut W,
    interrupt: &InterruptHandle,
    clock: &C,
) -> BenchReport {
    let metadata = EnvironmentMetadata::capture(config);
    let mut teardown = TeardownReport::default();
    let mut raw_samples = Vec::with_capacity(config.measured_rounds().min(1024));
    let mut warmup_completed = 0usize;

    if interrupt.is_interrupted() {
        return BenchReport::new(
            BenchStatus::Incomplete,
            warmup_completed,
            config.measured_rounds(),
            raw_samples,
            None,
            Some(IncompleteReason::Interrupted {
                phase: Phase::Setup,
                completed_rounds: 0,
            }),
            teardown,
            metadata,
        );
    }

    let mut control_state = match workload.setup(Variant::Control) {
        Ok(state) => Some(state),
        Err(error) => {
            return BenchReport::new(
                BenchStatus::Incomplete,
                warmup_completed,
                config.measured_rounds(),
                raw_samples,
                None,
                Some(IncompleteReason::SetupFailed {
                    variant: Variant::Control,
                    message: error.to_string(),
                }),
                teardown,
                metadata,
            );
        }
    };

    if interrupt.is_interrupted() {
        finish_teardown(workload, &mut control_state, &mut None, &mut teardown);
        return BenchReport::new(
            BenchStatus::Incomplete,
            warmup_completed,
            config.measured_rounds(),
            raw_samples,
            None,
            Some(IncompleteReason::Interrupted {
                phase: Phase::Setup,
                completed_rounds: 0,
            }),
            teardown,
            metadata,
        );
    }

    let mut candidate_state = match workload.setup(Variant::Candidate) {
        Ok(state) => Some(state),
        Err(error) => {
            finish_teardown(workload, &mut control_state, &mut None, &mut teardown);
            return BenchReport::new(
                BenchStatus::Incomplete,
                warmup_completed,
                config.measured_rounds(),
                raw_samples,
                None,
                Some(IncompleteReason::SetupFailed {
                    variant: Variant::Candidate,
                    message: error.to_string(),
                }),
                teardown,
                metadata,
            );
        }
    };

    let mut status = BenchStatus::Valid;
    let mut invalid_reason = None;
    let mut incomplete_reason = None;

    // Phase 2: Warmup (strictly excluded from raw_samples).
    for idx in 0..config.warmup_rounds() {
        let round = idx + 1;
        let order = RoundOrder::for_index(idx);
        let pair = run_pair(
            workload,
            control_state.as_mut(),
            candidate_state.as_mut(),
            order,
            Phase::Warmup,
            round,
            0,
            interrupt,
            clock,
        );
        match pair {
            Ok(_) => warmup_completed += 1,
            Err(reason) => {
                status = BenchStatus::Incomplete;
                incomplete_reason = Some(reason);
                break;
            }
        }
    }

    // Phase 3: Measured rounds (interleaved in balanced order, validated before timing).
    if status == BenchStatus::Valid {
        for idx in 0..config.measured_rounds() {
            let round = idx + 1;
            let order = RoundOrder::for_index(idx);
            let pair = run_pair(
                workload,
                control_state.as_mut(),
                candidate_state.as_mut(),
                order,
                Phase::Measure,
                round,
                raw_samples.len(),
                interrupt,
                clock,
            );
            match pair {
                Ok(((control_out, control_dur), (candidate_out, candidate_dur))) => {
                    let validation = workload.validate(&control_out, &candidate_out);
                    let mismatch = match &validation {
                        ValidationOutcome::Equivalent => None,
                        ValidationOutcome::Invalid(mismatch) => Some(mismatch.clone()),
                    };
                    if let Some(mismatch) = mismatch {
                        let completed_before_mismatch = raw_samples.len();
                        raw_samples.push(RawSample::new(
                            round,
                            order,
                            control_dur,
                            candidate_dur,
                            validation,
                        ));
                        invalid_reason = Some(mismatch);
                        if interrupt.is_interrupted() {
                            status = BenchStatus::Incomplete;
                            incomplete_reason = Some(IncompleteReason::Interrupted {
                                phase: Phase::Measure,
                                completed_rounds: completed_before_mismatch,
                            });
                        } else {
                            status = BenchStatus::InvalidComparison;
                        }
                        break;
                    }
                    if interrupt.is_interrupted() {
                        status = BenchStatus::Incomplete;
                        incomplete_reason = Some(IncompleteReason::Interrupted {
                            phase: Phase::Measure,
                            completed_rounds: raw_samples.len(),
                        });
                        break;
                    }
                    raw_samples.push(RawSample::new(
                        round,
                        order,
                        control_dur,
                        candidate_dur,
                        validation,
                    ));
                }
                Err(reason) => {
                    status = BenchStatus::Incomplete;
                    incomplete_reason = Some(reason);
                    break;
                }
            }
        }
    }

    // Phase 4: Guaranteed teardown for every initialized variant.
    finish_teardown(
        workload,
        &mut control_state,
        &mut candidate_state,
        &mut teardown,
    );

    if matches!(status, BenchStatus::Valid | BenchStatus::InvalidComparison) {
        if !teardown.all_succeeded() {
            status = BenchStatus::Incomplete;
            incomplete_reason = Some(IncompleteReason::TeardownFailed {
                message: teardown.errors().join("; "),
            });
        } else if interrupt.is_interrupted() {
            let completed_rounds = raw_samples
                .iter()
                .filter(|sample| sample.validation().is_equivalent())
                .count();
            status = BenchStatus::Incomplete;
            incomplete_reason = Some(IncompleteReason::Interrupted {
                phase: Phase::Teardown,
                completed_rounds,
            });
        }
    }

    BenchReport::new(
        status,
        warmup_completed,
        config.measured_rounds(),
        raw_samples,
        invalid_reason,
        incomplete_reason,
        teardown,
        metadata,
    )
}

type TimedPair<O> = ((O, Duration), (O, Duration));

#[allow(clippy::too_many_arguments)]
fn run_pair<W: Workload, C: Clock>(
    workload: &mut W,
    control_state: Option<&mut W::State>,
    candidate_state: Option<&mut W::State>,
    order: RoundOrder,
    phase: Phase,
    round: usize,
    completed_measured: usize,
    interrupt: &InterruptHandle,
    clock: &C,
) -> Result<TimedPair<W::Output>, IncompleteReason> {
    let Some(control) = control_state else {
        return Err(IncompleteReason::SetupFailed {
            variant: Variant::Control,
            message: "control state unavailable".to_owned(),
        });
    };
    let Some(candidate) = candidate_state else {
        return Err(IncompleteReason::SetupFailed {
            variant: Variant::Candidate,
            message: "candidate state unavailable".to_owned(),
        });
    };

    if interrupt.is_interrupted() {
        return Err(IncompleteReason::Interrupted {
            phase,
            completed_rounds: completed_measured,
        });
    }

    match order {
        RoundOrder::ControlFirst => {
            let first = timed_run(
                workload,
                Variant::Control,
                control,
                phase,
                round,
                completed_measured,
                interrupt,
                clock,
            )?;
            if interrupt.is_interrupted() {
                return Err(IncompleteReason::Interrupted {
                    phase,
                    completed_rounds: completed_measured,
                });
            }
            let second = timed_run(
                workload,
                Variant::Candidate,
                candidate,
                phase,
                round,
                completed_measured,
                interrupt,
                clock,
            )?;
            if interrupt.is_interrupted() {
                return Err(IncompleteReason::Interrupted {
                    phase,
                    completed_rounds: completed_measured,
                });
            }
            Ok((first, second))
        }
        RoundOrder::CandidateFirst => {
            let second = timed_run(
                workload,
                Variant::Candidate,
                candidate,
                phase,
                round,
                completed_measured,
                interrupt,
                clock,
            )?;
            if interrupt.is_interrupted() {
                return Err(IncompleteReason::Interrupted {
                    phase,
                    completed_rounds: completed_measured,
                });
            }
            let first = timed_run(
                workload,
                Variant::Control,
                control,
                phase,
                round,
                completed_measured,
                interrupt,
                clock,
            )?;
            if interrupt.is_interrupted() {
                return Err(IncompleteReason::Interrupted {
                    phase,
                    completed_rounds: completed_measured,
                });
            }
            Ok((first, second))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn timed_run<W: Workload, C: Clock>(
    workload: &mut W,
    variant: Variant,
    state: &mut W::State,
    phase: Phase,
    round: usize,
    completed_measured: usize,
    interrupt: &InterruptHandle,
    clock: &C,
) -> Result<(W::Output, Duration), IncompleteReason> {
    let start = clock.now();
    let output = workload.run(variant, phase, state).map_err(|error| {
        if interrupt.is_interrupted() {
            IncompleteReason::Interrupted {
                phase,
                completed_rounds: completed_measured,
            }
        } else {
            IncompleteReason::ExecutionFailed {
                phase,
                variant,
                round,
                message: error.to_string(),
            }
        }
    })?;
    let elapsed = clock.now().saturating_sub(start);
    Ok((output, elapsed))
}

fn finish_teardown<W: Workload>(
    workload: &mut W,
    control_state: &mut Option<W::State>,
    candidate_state: &mut Option<W::State>,
    teardown: &mut TeardownReport,
) {
    if let Some(state) = candidate_state.take() {
        let result = workload.teardown(Variant::Candidate, state);
        teardown.record(Variant::Candidate, result);
    }
    if let Some(state) = control_state.take() {
        let result = workload.teardown(Variant::Control, state);
        teardown.record(Variant::Control, result);
    }
}
