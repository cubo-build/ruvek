// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Evaluation metrics, stale-hit error accounting, and adoption decision gate
//! for `cubo-build/ruvek#49`.

use std::collections::BTreeMap;

use crate::corpus::{FrozenQuery, QueryKind};
use crate::exact::SearchHit;
use crate::paired::verify_observed_pair_counters;

/// Decision outcome enforcing issue #49 verification rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdoptionDecision {
    /// Candidate lost at least one required exact-name match; rejected even if faster.
    RejectLostExactMatches,
    /// Candidate served at least one stale hit (removed symbol or outdated line); rejected.
    RejectStaleHits,
    /// Controls passed on synthetic fixture, but real-workspace scale and navigation
    /// benefit remain unproven; defer production adoption.
    DeferInsufficientEvidence,
}

impl AdoptionDecision {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RejectLostExactMatches => "reject_lost_exact_matches",
            Self::RejectStaleHits => "reject_stale_hits",
            Self::DeferInsufficientEvidence => "defer_insufficient_evidence",
        }
    }
}

/// Per-query evaluation outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryOutcome {
    pub query_id: &'static str,
    pub kind: QueryKind,
    /// 1-indexed position of the first hit matching `(expected_path, expected_line)`.
    pub first_relevant_rank: Option<usize>,
    pub total_hits: usize,
}

/// Summary of exact-match and intent-query accuracy plus stale-hit errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccuracySummary {
    pub exact_total: usize,
    pub exact_found: usize,
    pub exact_rank1: usize,
    pub intent_total: usize,
    pub intent_found: usize,
    pub intent_rank1: usize,
    pub stale_hit_errors: usize,
    pub outcomes: Vec<QueryOutcome>,
}

/// Computes 1-indexed position of the first hit matching `(expected_path, expected_line)`.
#[must_use]
pub fn first_relevant_rank(
    hits: &[SearchHit],
    expected_path: &str,
    expected_line: usize,
) -> Option<usize> {
    hits.iter()
        .position(|hit| hit.path == expected_path && hit.line == expected_line)
        .map(|idx| idx + 1)
}

/// Counts hits that reference a removed symbol (any hit for a deleted symbol is a stale error).
#[must_use]
pub fn count_stale_hits_for_removed_symbol(hits: &[SearchHit], removed_symbol: &str) -> usize {
    hits.iter()
        .filter(|hit| hit.symbol_name == removed_symbol)
        .count()
}

/// Counts hits that still report an outdated declaration line after a source edit.
#[must_use]
pub fn count_stale_hits_for_edited_line(hits: &[SearchHit], path: &str, old_line: usize) -> usize {
    hits.iter()
        .filter(|hit| hit.path == path && hit.line == old_line)
        .count()
}

/// Summarizes outcomes over a frozen query set.
#[must_use]
pub fn summarize_queries(
    queries: &[FrozenQuery],
    mut run_query: impl FnMut(&FrozenQuery) -> Vec<SearchHit>,
    stale_hit_errors: usize,
) -> AccuracySummary {
    let mut exact_total = 0;
    let mut exact_found = 0;
    let mut exact_rank1 = 0;
    let mut intent_total = 0;
    let mut intent_found = 0;
    let mut intent_rank1 = 0;
    let mut outcomes = Vec::with_capacity(queries.len());

    for q in queries {
        let hits = run_query(q);
        let rank = first_relevant_rank(&hits, q.expected_path, q.expected_line);
        match q.kind {
            QueryKind::ExactSymbol => {
                exact_total += 1;
                if let Some(r) = rank {
                    exact_found += 1;
                    if r == 1 {
                        exact_rank1 += 1;
                    }
                }
            }
            QueryKind::Intent => {
                intent_total += 1;
                if let Some(r) = rank {
                    intent_found += 1;
                    if r == 1 {
                        intent_rank1 += 1;
                    }
                }
            }
        }
        outcomes.push(QueryOutcome {
            query_id: q.id,
            kind: q.kind,
            first_relevant_rank: rank,
            total_hits: hits.len(),
        });
    }

    AccuracySummary {
        exact_total,
        exact_found,
        exact_rank1,
        intent_total,
        intent_found,
        intent_rank1,
        stale_hit_errors,
        outcomes,
    }
}

/// Applies issue #49's decision rule:
/// - Reject if any required exact match is lost (regardless of speed).
/// - Reject if any stale hit error occurred.
/// - Defer adoption on synthetic-only evidence.
#[must_use]
pub fn decide(summary: &AccuracySummary) -> AdoptionDecision {
    if summary.exact_found < summary.exact_total {
        return AdoptionDecision::RejectLostExactMatches;
    }
    if summary.stale_hit_errors > 0 {
        return AdoptionDecision::RejectStaleHits;
    }
    AdoptionDecision::DeferInsufficientEvidence
}

/// Observed counter maps for control and candidate sides of a paired run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairCounterSummary {
    pub control: BTreeMap<String, u64>,
    pub candidate: BTreeMap<String, u64>,
}

/// Search hits captured for every frozen query in one paired batch (`queries -> hits`).
pub type QueryBatchHits = Vec<Vec<SearchHit>>;

/// Validates every measured pair of control (`ExactSearch`) vs. `LossyExactDrop`
/// strictly outside the timer.
///
/// Enforces:
/// - Control: `Some(1)` on every `ExactSymbol` query (`30/30` for 5 pairs × 6)
///   and `None` on every `Intent` query (`0/30`).
/// - Candidate (`LossyExactDrop`): `None` on every `ExactSymbol` query (`0/30`,
///   rejecting partial hits and lower-ranked hits) and `Some(1)` on every `Intent`
///   query (`30/30`, rejecting missed intents and lower-ranked hits).
pub fn validate_lossy_pair_runs(
    queries: &[FrozenQuery],
    ctrl_runs: &[QueryBatchHits],
    cand_runs: &[QueryBatchHits],
    expected_pairs: usize,
) -> Result<PairCounterSummary, String> {
    if ctrl_runs.len() != expected_pairs || cand_runs.len() != expected_pairs {
        return Err(format!(
            "pair count mismatch: ctrl={}, cand={}, expected={expected_pairs}",
            ctrl_runs.len(),
            cand_runs.len()
        ));
    }

    let exact_per_pair = queries
        .iter()
        .filter(|q| q.kind == QueryKind::ExactSymbol)
        .count() as u64;
    let intent_per_pair = queries
        .iter()
        .filter(|q| q.kind == QueryKind::Intent)
        .count() as u64;
    let expected_total = (expected_pairs as u64) * (queries.len() as u64);
    let expected_exact = (expected_pairs as u64) * exact_per_pair;
    let expected_intent = (expected_pairs as u64) * intent_per_pair;

    let mut ctrl_queries: u64 = 0;
    let mut ctrl_exact_found: u64 = 0;
    let ctrl_intent_found: u64 = 0;
    let mut cand_queries: u64 = 0;
    let cand_exact_found: u64 = 0;
    let mut cand_intent_found: u64 = 0;

    for (pair_idx, (ctrl_batch, cand_batch)) in ctrl_runs.iter().zip(cand_runs.iter()).enumerate() {
        if ctrl_batch.len() != queries.len() || cand_batch.len() != queries.len() {
            return Err(format!(
                "pair {pair_idx} batch length mismatch: ctrl={}, cand={}, expected={}",
                ctrl_batch.len(),
                cand_batch.len(),
                queries.len()
            ));
        }

        for (q, (ctrl_hits, cand_hits)) in
            queries.iter().zip(ctrl_batch.iter().zip(cand_batch.iter()))
        {
            ctrl_queries += 1;
            let ctrl_rank = first_relevant_rank(ctrl_hits, q.expected_path, q.expected_line);
            match q.kind {
                QueryKind::ExactSymbol => match ctrl_rank {
                    Some(1) => ctrl_exact_found += 1,
                    Some(rank) => {
                        return Err(format!(
                            "pair {pair_idx} control lower-ranked exact hit on {} at rank {rank}",
                            q.id
                        ));
                    }
                    None => {
                        return Err(format!(
                            "pair {pair_idx} control missed exact query {}",
                            q.id
                        ));
                    }
                },
                QueryKind::Intent => match ctrl_rank {
                    None => {}
                    Some(rank) => {
                        return Err(format!(
                            "pair {pair_idx} control unexpectedly matched intent query {} at rank {rank}",
                            q.id
                        ));
                    }
                },
            }

            cand_queries += 1;
            let cand_rank = first_relevant_rank(cand_hits, q.expected_path, q.expected_line);
            match q.kind {
                QueryKind::ExactSymbol => match cand_rank {
                    None => {}
                    Some(1) => {
                        return Err(format!(
                            "pair {pair_idx} lossy candidate partial exact hit on {} at rank 1",
                            q.id
                        ));
                    }
                    Some(rank) => {
                        return Err(format!(
                            "pair {pair_idx} lossy candidate lower-ranked exact hit on {} at rank {rank}",
                            q.id
                        ));
                    }
                },
                QueryKind::Intent => match cand_rank {
                    Some(1) => cand_intent_found += 1,
                    Some(rank) => {
                        return Err(format!(
                            "pair {pair_idx} lossy candidate lower-ranked intent hit on {} at rank {rank}",
                            q.id
                        ));
                    }
                    None => {
                        return Err(format!(
                            "pair {pair_idx} lossy candidate missed intent query {}",
                            q.id
                        ));
                    }
                },
            }
        }
    }

    let ctrl_counters = BTreeMap::from([
        ("queries_executed".to_owned(), ctrl_queries),
        ("exact_hits_found".to_owned(), ctrl_exact_found),
        ("intent_hits_found".to_owned(), ctrl_intent_found),
    ]);
    let cand_counters = BTreeMap::from([
        ("queries_executed".to_owned(), cand_queries),
        ("exact_hits_found".to_owned(), cand_exact_found),
        ("intent_hits_found".to_owned(), cand_intent_found),
    ]);
    verify_observed_pair_counters(
        &ctrl_counters,
        &cand_counters,
        &[
            ("queries_executed", expected_total, expected_total),
            ("exact_hits_found", expected_exact, 0),
            ("intent_hits_found", 0, expected_intent),
        ],
    )?;
    Ok(PairCounterSummary {
        control: ctrl_counters,
        candidate: cand_counters,
    })
}

#[cfg(test)]
mod tests {
    use crate::corpus::{FROZEN_QUERIES, QueryKind};
    use crate::exact::SearchHit;
    use crate::paired::DEFAULT_PAIRS;

    use super::{QueryBatchHits, validate_lossy_pair_runs};

    type PairedLossyRuns = (Vec<QueryBatchHits>, Vec<QueryBatchHits>);

    fn hit(path: &str, line: usize, score_milli: u64) -> SearchHit {
        SearchHit {
            path: path.to_owned(),
            line,
            symbol_name: "sym".to_owned(),
            score_milli,
        }
    }

    fn clean_lossy_runs() -> PairedLossyRuns {
        let pairs = usize::from(DEFAULT_PAIRS);
        let mut ctrl_runs = Vec::with_capacity(pairs);
        let mut cand_runs = Vec::with_capacity(pairs);
        for _ in 0..pairs {
            let mut ctrl_batch = Vec::with_capacity(FROZEN_QUERIES.len());
            let mut cand_batch = Vec::with_capacity(FROZEN_QUERIES.len());
            for q in FROZEN_QUERIES {
                match q.kind {
                    QueryKind::ExactSymbol => {
                        ctrl_batch.push(vec![hit(q.expected_path, q.expected_line, 2_000)]);
                        cand_batch.push(Vec::new());
                    }
                    QueryKind::Intent => {
                        ctrl_batch.push(Vec::new());
                        cand_batch.push(vec![hit(q.expected_path, q.expected_line, 1_500)]);
                    }
                }
            }
            ctrl_runs.push(ctrl_batch);
            cand_runs.push(cand_batch);
        }
        (ctrl_runs, cand_runs)
    }

    #[test]
    fn lossy_pair_validation_accepts_exact_0_of_30_and_intent_30_of_30() {
        let (ctrl, cand) = clean_lossy_runs();
        let summary =
            validate_lossy_pair_runs(FROZEN_QUERIES, &ctrl, &cand, usize::from(DEFAULT_PAIRS))
                .expect("valid lossy pair runs");
        assert_eq!(summary.control.get("exact_hits_found"), Some(&30));
        assert_eq!(summary.control.get("intent_hits_found"), Some(&0));
        assert_eq!(summary.candidate.get("exact_hits_found"), Some(&0));
        assert_eq!(summary.candidate.get("intent_hits_found"), Some(&30));
    }

    #[test]
    fn lossy_pair_validation_rejects_partial_exact_hit() {
        let (ctrl, mut cand) = clean_lossy_runs();
        let q0 = &FROZEN_QUERIES[0];
        cand[2][0] = vec![hit(q0.expected_path, q0.expected_line, 1_000)];
        let err =
            validate_lossy_pair_runs(FROZEN_QUERIES, &ctrl, &cand, usize::from(DEFAULT_PAIRS))
                .expect_err("partial exact hit must fail");
        assert!(err.contains("partial exact hit"), "unexpected error: {err}");
    }

    #[test]
    fn lossy_pair_validation_rejects_lower_rank_on_exact_and_intent() {
        let (ctrl, mut cand_exact_rank2) = clean_lossy_runs();
        let q0 = &FROZEN_QUERIES[0];
        cand_exact_rank2[1][0] = vec![
            hit("src/lib.rs", 1, 2_000),
            hit(q0.expected_path, q0.expected_line, 1_000),
        ];
        let err_exact = validate_lossy_pair_runs(
            FROZEN_QUERIES,
            &ctrl,
            &cand_exact_rank2,
            usize::from(DEFAULT_PAIRS),
        )
        .expect_err("lower-ranked exact hit must fail");
        assert!(
            err_exact.contains("lower-ranked exact hit"),
            "unexpected error: {err_exact}"
        );

        let (ctrl, mut cand_intent_rank2) = clean_lossy_runs();
        let qi = &FROZEN_QUERIES[6];
        cand_intent_rank2[3][6] = vec![
            hit("src/lib.rs", 1, 2_000),
            hit(qi.expected_path, qi.expected_line, 1_000),
        ];
        let err_intent = validate_lossy_pair_runs(
            FROZEN_QUERIES,
            &ctrl,
            &cand_intent_rank2,
            usize::from(DEFAULT_PAIRS),
        )
        .expect_err("lower-ranked intent hit must fail");
        assert!(
            err_intent.contains("lower-ranked intent hit"),
            "unexpected error: {err_intent}"
        );
    }

    #[test]
    fn lossy_pair_validation_rejects_missed_intent() {
        let (ctrl, mut cand) = clean_lossy_runs();
        cand[4][6].clear();
        let err =
            validate_lossy_pair_runs(FROZEN_QUERIES, &ctrl, &cand, usize::from(DEFAULT_PAIRS))
                .expect_err("missed intent query must fail");
        assert!(err.contains("missed intent"), "unexpected error: {err}");
    }
}
