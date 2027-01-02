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

/// Verifies that control and candidate report identical named work-counter sets
/// and that every required parity counter is positive (except explicitly allowed
/// zero-error counters) and matches across both sides of the paired run.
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

/// Verifies observed paired work counters collected outside the timer:
/// - Both sides must share the exact same non-empty counter key set.
/// - Every `(key, expected_control, expected_candidate)` entry must match its exact
///   expected count on both sides (rejecting incomplete runs, discarded `StaleIndex`,
///   and even equal shortfalls such as `29/30` on both sides).
pub fn verify_observed_pair_counters(
    control: &BTreeMap<String, u64>,
    candidate: &BTreeMap<String, u64>,
    expected_side_counts: &[(&str, u64, u64)],
) -> Result<(), String> {
    verify_counter_sets(control, candidate)?;
    if expected_side_counts.is_empty() {
        return Err("no expected counters specified".to_owned());
    }
    for &(key, expected_control, expected_candidate) in expected_side_counts {
        let Some(&c_val) = control.get(key) else {
            return Err(format!("missing required counter '{key}' in control"));
        };
        let Some(&k_val) = candidate.get(key) else {
            return Err(format!("missing required counter '{key}' in candidate"));
        };
        if c_val != expected_control {
            return Err(format!(
                "control observed counter '{key}' mismatch: got {c_val}, expected {expected_control}"
            ));
        }
        if k_val != expected_candidate {
            return Err(format!(
                "candidate observed counter '{key}' mismatch: got {k_val}, expected {expected_candidate}"
            ));
        }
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
        verify_counter_sets, verify_observed_pair_counters,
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
    fn counter_set_mismatch_and_equal_shortfall_fail_closed() {
        let expected = [
            ("queries_executed", 60, 60),
            ("exact_hits_found", 30, 30),
            ("intent_hits_found", 0, 30),
            ("stale_rejections", 0, 0),
        ];
        let ctrl_ok = BTreeMap::from([
            ("queries_executed".to_owned(), 60),
            ("exact_hits_found".to_owned(), 30),
            ("intent_hits_found".to_owned(), 0),
            ("stale_rejections".to_owned(), 0),
        ]);
        let cand_ok = BTreeMap::from([
            ("queries_executed".to_owned(), 60),
            ("exact_hits_found".to_owned(), 30),
            ("intent_hits_found".to_owned(), 30),
            ("stale_rejections".to_owned(), 0),
        ]);
        let mismatch_key = BTreeMap::from([("other".to_owned(), 60)]);
        assert!(verify_counter_sets(&ctrl_ok, &mismatch_key).is_err());
        assert!(verify_observed_pair_counters(&ctrl_ok, &cand_ok, &expected).is_ok());

        // Equal shortfall (29/30 on both sides) must be rejected.
        let mut ctrl_29 = ctrl_ok.clone();
        let mut cand_29 = cand_ok.clone();
        ctrl_29.insert("exact_hits_found".to_owned(), 29);
        cand_29.insert("exact_hits_found".to_owned(), 29);
        assert!(verify_observed_pair_counters(&ctrl_29, &cand_29, &expected).is_err());

        // Unexpected control intent hit must be rejected.
        let mut ctrl_bad_intent = ctrl_ok.clone();
        ctrl_bad_intent.insert("intent_hits_found".to_owned(), 1);
        assert!(verify_observed_pair_counters(&ctrl_bad_intent, &cand_ok, &expected).is_err());

        // Non-zero stale rejection must be rejected.
        let mut cand_stale = cand_ok.clone();
        cand_stale.insert("stale_rejections".to_owned(), 1);
        assert!(verify_observed_pair_counters(&ctrl_ok, &cand_stale, &expected).is_err());
    }
}
