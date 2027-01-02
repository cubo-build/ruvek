// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Balanced alternating paired measurement harness.
//!
//! Alternates control-first (odd pairs) and candidate-first (even pairs) to
//! cancel ordering drift, and compares counter sets and percentage budgets
//! with overflow-safe integer arithmetic.

use std::collections::BTreeMap;
use std::time::Instant;

/// Default number of alternating pairs.
pub const DEFAULT_PAIRS: u8 = 5;
/// Threshold of pairs over budget before flagging a timing regression.
pub const FAILING_PAIRS: u8 = 3;

/// Which method executed first in a pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairOrder {
    ControlFirst,
    CandidateFirst,
}

/// One alternating pair of control vs. candidate timings in microseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairSample {
    pub pair_index: u8,
    pub order: PairOrder,
    pub control_us: u64,
    pub candidate_us: u64,
    pub over_budget: bool,
}

/// Aggregate result of a paired alternating measurement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedTimingReport {
    pub pairs: Vec<PairSample>,
    pub over_budget_pairs: u8,
    pub budget_percent: u8,
    pub regressed: bool,
    pub control_median_us: u64,
    pub candidate_median_us: u64,
}

/// Overflow-safe budget check: returns `true` when `candidate > control * (100 + percent) / 100`.
#[must_use]
pub fn exceeds(control: u64, candidate: u64, percent: u8) -> bool {
    u128::from(candidate) * 100 > u128::from(control) * (100 + u128::from(percent))
}

/// Executes `pair_count` alternating pairs of `control` and `candidate`,
/// returning raw per-pair timings and medians.
pub fn run_paired_us(
    pair_count: u8,
    budget_percent: u8,
    mut control: impl FnMut(),
    mut candidate: impl FnMut(),
) -> PairedTimingReport {
    let mut pairs = Vec::with_capacity(usize::from(pair_count));
    let mut control_samples = Vec::with_capacity(usize::from(pair_count));
    let mut candidate_samples = Vec::with_capacity(usize::from(pair_count));
    let mut over_budget_pairs: u8 = 0;

    for pair_index in 1..=pair_count {
        let (order, control_us, candidate_us) = if pair_index % 2 == 1 {
            let c_start = Instant::now();
            control();
            let c_us = u64::try_from(c_start.elapsed().as_micros()).unwrap_or(u64::MAX);
            let k_start = Instant::now();
            candidate();
            let k_us = u64::try_from(k_start.elapsed().as_micros()).unwrap_or(u64::MAX);
            (PairOrder::ControlFirst, c_us, k_us)
        } else {
            let k_start = Instant::now();
            candidate();
            let k_us = u64::try_from(k_start.elapsed().as_micros()).unwrap_or(u64::MAX);
            let c_start = Instant::now();
            control();
            let c_us = u64::try_from(c_start.elapsed().as_micros()).unwrap_or(u64::MAX);
            (PairOrder::CandidateFirst, c_us, k_us)
        };
        let over_budget = exceeds(control_us, candidate_us, budget_percent);
        if over_budget {
            over_budget_pairs = over_budget_pairs.saturating_add(1);
        }
        control_samples.push(control_us);
        candidate_samples.push(candidate_us);
        pairs.push(PairSample {
            pair_index,
            order,
            control_us,
            candidate_us,
            over_budget,
        });
    }

    PairedTimingReport {
        pairs,
        over_budget_pairs,
        budget_percent,
        regressed: over_budget_pairs >= FAILING_PAIRS,
        control_median_us: median(&mut control_samples),
        candidate_median_us: median(&mut candidate_samples),
    }
}

/// Evaluates pre-recorded alternating samples (used for deterministic unit testing).
#[must_use]
pub fn evaluate_recorded_pairs(recorded: &[(u64, u64)], budget_percent: u8) -> PairedTimingReport {
    let mut pairs = Vec::with_capacity(recorded.len());
    let mut control_samples = Vec::with_capacity(recorded.len());
    let mut candidate_samples = Vec::with_capacity(recorded.len());
    let mut over_budget_pairs: u8 = 0;

    for (idx, &(control_us, candidate_us)) in recorded.iter().enumerate() {
        let pair_index = u8::try_from(idx + 1).unwrap_or(u8::MAX);
        let order = if pair_index % 2 == 1 {
            PairOrder::ControlFirst
        } else {
            PairOrder::CandidateFirst
        };
        let over_budget = exceeds(control_us, candidate_us, budget_percent);
        if over_budget {
            over_budget_pairs = over_budget_pairs.saturating_add(1);
        }
        control_samples.push(control_us);
        candidate_samples.push(candidate_us);
        pairs.push(PairSample {
            pair_index,
            order,
            control_us,
            candidate_us,
            over_budget,
        });
    }

    PairedTimingReport {
        pairs,
        over_budget_pairs,
        budget_percent,
        regressed: over_budget_pairs >= FAILING_PAIRS,
        control_median_us: median(&mut control_samples),
        candidate_median_us: median(&mut candidate_samples),
    }
}

/// Verifies that control and candidate report identical named work-counter sets.
pub fn verify_counter_sets(
    control: &BTreeMap<String, u64>,
    candidate: &BTreeMap<String, u64>,
) -> Result<(), String> {
    if control.is_empty() || candidate.is_empty() {
        return Err("empty work counter set".to_owned());
    }
    if control.len() != candidate.len() || !control.keys().eq(candidate.keys()) {
        return Err("work counter sets differ".to_owned());
    }
    Ok(())
}

fn median(samples: &mut [u64]) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    samples.sort_unstable();
    samples[samples.len() / 2]
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    use super::{
        DEFAULT_PAIRS, PairOrder, evaluate_recorded_pairs, exceeds, run_paired_us,
        verify_counter_sets,
    };

    #[test]
    fn pairs_alternate_and_report_a_regression() {
        let log: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        let report = run_paired_us(
            DEFAULT_PAIRS,
            5,
            || log.borrow_mut().push("control"),
            || log.borrow_mut().push("candidate"),
        );
        assert_eq!(report.pairs.len(), usize::from(DEFAULT_PAIRS));
        assert_eq!(
            log.borrow().as_slice(),
            [
                "control",
                "candidate",
                "candidate",
                "control",
                "control",
                "candidate",
                "candidate",
                "control",
                "control",
                "candidate",
            ]
        );
        assert_eq!(report.pairs[0].order, PairOrder::ControlFirst);
        assert_eq!(report.pairs[1].order, PairOrder::CandidateFirst);

        let recorded = [(100, 106); 5];
        let over = evaluate_recorded_pairs(&recorded, 5);
        assert!(over.regressed);
        assert_eq!(over.over_budget_pairs, 5);

        let within = evaluate_recorded_pairs(&recorded, 6);
        assert!(!within.regressed);
        assert_eq!(within.over_budget_pairs, 0);
    }

    #[test]
    fn exceeds_is_inclusive_at_exact_budget() {
        assert!(!exceeds(100, 101, 1));
        assert!(exceeds(100, 102, 1));
        assert!(!exceeds(u64::MAX, u64::MAX, 0));
    }

    #[test]
    fn counter_set_mismatch_fails_closed() {
        let base = BTreeMap::from([("files".to_owned(), 5)]);
        let mismatch = BTreeMap::from([("queries".to_owned(), 5)]);
        assert!(verify_counter_sets(&base, &mismatch).is_err());
        assert!(verify_counter_sets(&base, &base).is_ok());
    }
}
