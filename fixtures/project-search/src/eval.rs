// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Evaluation metrics, stale-hit error accounting, and adoption decision gate
//! for `cubo-build/ruvek#49`.

use crate::corpus::{FrozenQuery, QueryKind};
use crate::exact::SearchHit;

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
