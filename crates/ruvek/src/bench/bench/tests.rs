// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::cell::Cell;
use std::time::Duration;

use super::{
    BenchConfig, BenchError, BenchStatus, CURRENT_BENCH_SCHEMA_VERSION, Clock, IncompleteReason,
    InterruptHandle, MAX_MEASURED_ROUNDS, MAX_WARMUP_ROUNDS, Phase, RoundOrder, ValidationOutcome,
    Variant, Workload, run_with_clock, validate_line_outputs,
};

struct StepClock {
    now_ns: Cell<u64>,
    step_ns: u64,
}

impl StepClock {
    fn new(step_ns: u64) -> Self {
        Self {
            now_ns: Cell::new(0),
            step_ns,
        }
    }

    fn advance(&self, delta_ns: u64) {
        self.now_ns.set(self.now_ns.get().saturating_add(delta_ns));
    }
}

impl Clock for StepClock {
    fn now(&self) -> Duration {
        let current = self.now_ns.get();
        self.now_ns.set(current.saturating_add(self.step_ns));
        Duration::from_nanos(current)
    }
}

struct QueryWorkload<'a> {
    clock: &'a StepClock,
    control_cost_ns: u64,
    candidate_cost_ns: u64,
    control_rows: Vec<String>,
    candidate_rows: Vec<String>,
    trace: Vec<(Phase, Variant)>,
    setups: Vec<Variant>,
    teardowns: Vec<Variant>,
    interrupt_on_call: Option<(usize, InterruptHandle)>,
    interrupt_on_validate: Option<(usize, InterruptHandle)>,
    interrupt_on_teardown: Option<InterruptHandle>,
    run_calls: usize,
    validate_calls: Cell<usize>,
    fail_setup: Option<Variant>,
    fail_teardown: Option<Variant>,
}

impl<'a> QueryWorkload<'a> {
    fn new(clock: &'a StepClock, control_rows: Vec<String>, candidate_rows: Vec<String>) -> Self {
        Self {
            clock,
            control_cost_ns: 500,
            candidate_cost_ns: 500,
            control_rows,
            candidate_rows,
            trace: Vec::new(),
            setups: Vec::new(),
            teardowns: Vec::new(),
            interrupt_on_call: None,
            interrupt_on_validate: None,
            interrupt_on_teardown: None,
            run_calls: 0,
            validate_calls: Cell::new(0),
            fail_setup: None,
            fail_teardown: None,
        }
    }
}

impl Workload for QueryWorkload<'_> {
    type State = Variant;
    type Output = Vec<String>;

    fn setup(&mut self, variant: Variant) -> Result<Self::State, BenchError> {
        if self.fail_setup == Some(variant) {
            return Err(BenchError::Setup(format!(
                "{} setup failed",
                variant.as_str()
            )));
        }
        self.setups.push(variant);
        self.trace.push((Phase::Setup, variant));
        Ok(variant)
    }

    fn run(
        &mut self,
        variant: Variant,
        phase: Phase,
        _state: &mut Self::State,
    ) -> Result<Self::Output, BenchError> {
        self.run_calls += 1;
        let cost = match variant {
            Variant::Control => self.control_cost_ns,
            Variant::Candidate => self.candidate_cost_ns,
        };
        self.clock.advance(cost);
        self.trace.push((phase, variant));
        if let Some((target_call, handle)) = &self.interrupt_on_call
            && self.run_calls == *target_call
        {
            handle.interrupt();
        }
        Ok(match variant {
            Variant::Control => self.control_rows.clone(),
            Variant::Candidate => self.candidate_rows.clone(),
        })
    }

    fn validate(&self, control: &Self::Output, candidate: &Self::Output) -> ValidationOutcome {
        let count = self.validate_calls.get() + 1;
        self.validate_calls.set(count);
        if let Some((target, handle)) = &self.interrupt_on_validate
            && count == *target
        {
            handle.interrupt();
        }
        validate_line_outputs(control, candidate)
    }

    fn teardown(&mut self, variant: Variant, _state: Self::State) -> Result<(), BenchError> {
        self.teardowns.push(variant);
        self.trace.push((Phase::Teardown, variant));
        if let Some(handle) = &self.interrupt_on_teardown {
            handle.interrupt();
        }
        if self.fail_teardown == Some(variant) {
            return Err(BenchError::Teardown(format!(
                "{} teardown failed",
                variant.as_str()
            )));
        }
        Ok(())
    }
}

#[test]
fn config_rejects_zero_and_oversized_rounds_without_panic() {
    assert!(matches!(
        BenchConfig::new(0),
        Err(BenchError::InvalidConfig(_))
    ));
    assert!(matches!(
        BenchConfig::new(usize::MAX),
        Err(BenchError::InvalidConfig(_))
    ));
    assert!(matches!(
        BenchConfig::new(MAX_MEASURED_ROUNDS + 1),
        Err(BenchError::InvalidConfig(_))
    ));
    let valid = BenchConfig::new(2).unwrap();
    assert!(matches!(
        valid.clone().try_with_warmup_rounds(usize::MAX),
        Err(BenchError::InvalidConfig(_))
    ));
    assert!(matches!(
        valid.try_with_warmup_rounds(MAX_WARMUP_ROUNDS + 1),
        Err(BenchError::InvalidConfig(_))
    ));
}

#[test]
fn control_separates_warmup_interleaves_balanced_rounds_and_runs_teardown() {
    let clock = StepClock::new(10);
    let rows = vec!["row-1".to_owned(), "row-2".to_owned(), "row-3".to_owned()];
    let mut workload = QueryWorkload::new(&clock, rows.clone(), rows);
    let config = BenchConfig::new(4)
        .unwrap()
        .with_warmup_rounds(2)
        .with_workload_name("unit-control")
        .with_label("suite", "core");
    let interrupt = InterruptHandle::new();

    let report = run_with_clock(&config, &mut workload, &interrupt, &clock);

    assert_eq!(report.schema_version(), CURRENT_BENCH_SCHEMA_VERSION);
    assert_eq!(report.status(), BenchStatus::Valid);
    assert_eq!(report.exit_code(), 0);
    assert_eq!(report.warmup_rounds_completed(), 2);
    assert_eq!(report.measured_rounds_requested(), 4);
    assert_eq!(report.raw_samples().len(), 4);
    assert_eq!(
        report
            .raw_samples()
            .iter()
            .map(super::RawSample::order)
            .collect::<Vec<_>>(),
        vec![
            RoundOrder::ControlFirst,
            RoundOrder::CandidateFirst,
            RoundOrder::ControlFirst,
            RoundOrder::CandidateFirst,
        ]
    );
    // Warmup calls must receive Phase::Warmup, and measured calls must receive Phase::Measure.
    let warmup_trace: Vec<_> = workload
        .trace
        .iter()
        .filter(|(phase, _)| *phase == Phase::Warmup)
        .copied()
        .collect();
    let measure_trace: Vec<_> = workload
        .trace
        .iter()
        .filter(|(phase, _)| *phase == Phase::Measure)
        .copied()
        .collect();
    assert_eq!(warmup_trace.len(), 4);
    assert_eq!(measure_trace.len(), 8);

    assert!(report.teardown().all_succeeded());
    assert!(report.teardown().control_succeeded());
    assert!(report.teardown().candidate_succeeded());
    assert!(!report.metadata().profiling_available());
    assert_eq!(report.metadata().workload_name(), Some("unit-control"));
    assert_eq!(
        report.metadata().labels().get("suite").map(String::as_str),
        Some("core")
    );
    let summary = report
        .timing_summary()
        .expect("valid run has timing summary");
    assert_eq!(summary.rounds(), 4);
    assert_eq!(workload.setups, vec![Variant::Control, Variant::Candidate]);
    assert_eq!(
        workload.teardowns,
        vec![Variant::Candidate, Variant::Control]
    );
}

#[test]
fn faster_candidate_dropping_one_result_invalidates_before_timing() {
    let clock = StepClock::new(1);
    let control_rows = vec!["row-1".to_owned(), "row-2".to_owned(), "row-3".to_owned()];
    let candidate_rows = vec!["row-1".to_owned(), "row-3".to_owned()];
    let mut workload = QueryWorkload::new(&clock, control_rows, candidate_rows);
    workload.control_cost_ns = 5_000;
    workload.candidate_cost_ns = 100;

    let config = BenchConfig::new(4).unwrap().with_warmup_rounds(1);
    let interrupt = InterruptHandle::new();

    let report = run_with_clock(&config, &mut workload, &interrupt, &clock);

    assert_eq!(report.status(), BenchStatus::InvalidComparison);
    assert_eq!(report.exit_code(), 1);
    assert!(
        report.timing_summary().is_none(),
        "invalid comparison must never emit timing summary or ranking"
    );
    assert!(!report.metadata().profiling_available());
    let mismatch = report.invalid_reason().expect("mismatch recorded");
    assert_eq!(mismatch.missing_outputs(), &["row-2".to_owned()]);
    assert!(mismatch.unexpected_outputs().is_empty());
    assert_eq!(report.raw_samples().len(), 1);
    assert!(
        report.raw_samples()[0].candidate_duration() < report.raw_samples()[0].control_duration()
    );
    assert!(report.teardown().all_succeeded());

    let json = report.to_json_string();
    assert!(json.contains("\"status\":\"invalid_comparison\""), "{json}");
    assert!(json.contains("\"timing_summary\":null"), "{json}");
    assert!(json.contains("\"missing_outputs\":[\"row-2\"]"), "{json}");
}

#[test]
fn interruption_mid_round_triggers_teardown_and_incomplete_status() {
    let clock = StepClock::new(10);
    let rows = vec!["row-1".to_owned(), "row-2".to_owned()];
    let mut workload = QueryWorkload::new(&clock, rows.clone(), rows);
    let interrupt = InterruptHandle::new();
    // 1 warmup round = 2 calls, measured round 1 = 2 calls (calls 3 & 4),
    // interrupt during measured round 2's first call (call 5).
    workload.interrupt_on_call = Some((5, interrupt.clone()));

    let config = BenchConfig::new(4).unwrap().with_warmup_rounds(1);
    let report = run_with_clock(&config, &mut workload, &interrupt, &clock);

    assert_eq!(report.status(), BenchStatus::Incomplete);
    assert_eq!(report.exit_code(), 2);
    assert!(report.timing_summary().is_none());
    assert_eq!(report.raw_samples().len(), 1);
    assert_eq!(
        report.incomplete_reason(),
        Some(&IncompleteReason::Interrupted {
            phase: Phase::Measure,
            completed_rounds: 1,
        })
    );
    assert!(report.teardown().control_succeeded());
    assert!(report.teardown().candidate_succeeded());
    assert!(report.teardown().all_succeeded());
}

#[test]
fn interrupt_during_final_equivalent_validate_prevents_valid_status_and_summary() {
    let clock = StepClock::new(10);
    let rows = vec!["row-1".to_owned(), "row-2".to_owned()];
    let mut workload = QueryWorkload::new(&clock, rows.clone(), rows);
    let interrupt = InterruptHandle::new();
    // 2 measured rounds: interrupt fires inside the 2nd (final) validate() returning Equivalent.
    workload.interrupt_on_validate = Some((2, interrupt.clone()));

    let config = BenchConfig::new(2).unwrap().with_warmup_rounds(0);
    let report = run_with_clock(&config, &mut workload, &interrupt, &clock);

    assert_eq!(report.status(), BenchStatus::Incomplete);
    assert_eq!(report.exit_code(), 2);
    assert!(
        report.timing_summary().is_none(),
        "interrupted final validate must never produce timing summary"
    );
    assert_eq!(report.raw_samples().len(), 1);
    assert_eq!(
        report.incomplete_reason(),
        Some(&IncompleteReason::Interrupted {
            phase: Phase::Measure,
            completed_rounds: 1,
        })
    );
    assert!(report.teardown().all_succeeded());
}

#[test]
fn candidate_setup_failure_still_tears_down_control() {
    let clock = StepClock::new(10);
    let rows = vec!["row-1".to_owned()];
    let mut workload = QueryWorkload::new(&clock, rows.clone(), rows);
    workload.fail_setup = Some(Variant::Candidate);

    let config = BenchConfig::new(2).unwrap().with_warmup_rounds(0);
    let interrupt = InterruptHandle::new();
    let report = run_with_clock(&config, &mut workload, &interrupt, &clock);

    assert_eq!(report.status(), BenchStatus::Incomplete);
    assert!(report.timing_summary().is_none());
    assert!(report.teardown().control_attempted());
    assert!(report.teardown().control_succeeded());
    assert!(!report.teardown().candidate_attempted());
    assert!(report.teardown().all_succeeded());
}

#[test]
fn interrupt_during_succeeding_teardown_prevents_valid_status_and_summary() {
    let clock = StepClock::new(10);
    let rows = vec!["row-1".to_owned(), "row-2".to_owned()];
    let mut workload = QueryWorkload::new(&clock, rows.clone(), rows);
    let interrupt = InterruptHandle::new();
    workload.interrupt_on_teardown = Some(interrupt.clone());

    let config = BenchConfig::new(2).unwrap().with_warmup_rounds(0);
    let report = run_with_clock(&config, &mut workload, &interrupt, &clock);

    assert_eq!(report.status(), BenchStatus::Incomplete);
    assert_eq!(report.exit_code(), 2);
    assert!(
        report.timing_summary().is_none(),
        "interruption during teardown must prevent Valid status and timing summary"
    );
    assert_eq!(
        report.incomplete_reason(),
        Some(&IncompleteReason::Interrupted {
            phase: Phase::Teardown,
            completed_rounds: 2,
        })
    );
    assert!(report.teardown().all_succeeded());
}

#[test]
fn pipe_read_failure_returns_error_instead_of_partial_output() {
    use std::io::{self, Read};

    struct PartialThenErrorReader {
        emitted: bool,
    }

    impl Read for PartialThenErrorReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.emitted {
                self.emitted = true;
                let data = b"row-1\n";
                buf[..data.len()].copy_from_slice(data);
                Ok(data.len())
            } else {
                Err(io::Error::other("simulated pipe read failure"))
            }
        }
    }

    let err = super::command::read_pipe_checked(PartialThenErrorReader { emitted: false })
        .expect_err("pipe read failure must not accept partial output");
    assert!(err.to_string().contains("simulated pipe read failure"));
}

#[test]
fn mismatch_followed_by_teardown_failure_reports_incomplete_and_preserves_invalid_reason() {
    let clock = StepClock::new(10);
    let control_rows = vec!["row-1".to_owned(), "row-2".to_owned()];
    let candidate_rows = vec!["row-1".to_owned()];
    let mut workload = QueryWorkload::new(&clock, control_rows, candidate_rows);
    workload.fail_teardown = Some(Variant::Candidate);

    let config = BenchConfig::new(2).unwrap().with_warmup_rounds(0);
    let interrupt = InterruptHandle::new();
    let report = run_with_clock(&config, &mut workload, &interrupt, &clock);

    assert_eq!(report.status(), BenchStatus::Incomplete);
    assert_eq!(report.exit_code(), 2);
    assert!(report.timing_summary().is_none());
    let mismatch = report
        .invalid_reason()
        .expect("mismatch details must be preserved on teardown failure");
    assert_eq!(mismatch.missing_outputs(), &["row-2".to_owned()]);
    assert!(matches!(
        report.incomplete_reason(),
        Some(IncompleteReason::TeardownFailed { message })
            if message.contains("candidate teardown failed")
    ));
    assert_eq!(
        workload.teardowns,
        vec![Variant::Candidate, Variant::Control]
    );
    assert!(report.teardown().candidate_attempted());
    assert!(!report.teardown().candidate_succeeded());
    assert!(report.teardown().control_attempted());
    assert!(report.teardown().control_succeeded());

    let json = report.to_json_string();
    assert!(json.contains("\"status\":\"incomplete\""), "{json}");
    assert!(json.contains("\"missing_outputs\":[\"row-2\"]"), "{json}");
    assert!(json.contains("\"kind\":\"teardown_failed\""), "{json}");
    assert!(json.contains("\"timing_summary\":null"), "{json}");
}

#[test]
fn mismatch_followed_by_teardown_interrupt_reports_incomplete_and_preserves_invalid_reason() {
    let clock = StepClock::new(10);
    let control_rows = vec!["row-1".to_owned(), "row-2".to_owned()];
    let candidate_rows = vec!["row-1".to_owned()];
    let mut workload = QueryWorkload::new(&clock, control_rows, candidate_rows);
    let interrupt = InterruptHandle::new();
    workload.interrupt_on_teardown = Some(interrupt.clone());

    let config = BenchConfig::new(2).unwrap().with_warmup_rounds(0);
    let report = run_with_clock(&config, &mut workload, &interrupt, &clock);

    assert_eq!(report.status(), BenchStatus::Incomplete);
    assert_eq!(report.exit_code(), 2);
    assert!(report.timing_summary().is_none());
    let mismatch = report
        .invalid_reason()
        .expect("mismatch details must be preserved on teardown interruption");
    assert_eq!(mismatch.missing_outputs(), &["row-2".to_owned()]);
    assert_eq!(
        report.incomplete_reason(),
        Some(&IncompleteReason::Interrupted {
            phase: Phase::Teardown,
            completed_rounds: 0,
        })
    );
}
