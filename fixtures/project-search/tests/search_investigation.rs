// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::time::Instant;

use ruvek::project::symbols::{LookupStatus, SymbolQuery, index as index_symbols};
use ruvek_project_search_fixture::alloc_tracker::TrackingAllocator;
use ruvek_project_search_fixture::corpus::{
    FROZEN_QUERIES, QueryKind, SyntheticWorkspace, expected_line_after_edit,
};
use ruvek_project_search_fixture::eval::{
    AdoptionDecision, count_stale_hits_for_edited_line, count_stale_hits_for_removed_symbol,
    decide, first_relevant_rank, summarize_queries, validate_lossy_pair_runs,
};
use ruvek_project_search_fixture::exact::{
    SearchHit, discover_rust_sources, exact_search, exact_search_in_sources, wire_rel_path,
};
use ruvek_project_search_fixture::paired::{
    DEFAULT_PAIRS, run_paired_us, verify_observed_pair_counters,
};
use ruvek_project_search_fixture::ranked::{
    RankedIndex, RankedLookup, RankingVariant, StalenessMode,
};

#[global_allocator]
static ALLOC: TrackingAllocator = TrackingAllocator::new();

#[test]
fn control_frozen_locations_match_issue47_symbol_index() {
    let ws = SyntheticWorkspace::create_clean("oracle").expect("create workspace");
    let snapshot = index_symbols(ws.root());
    assert!(
        snapshot.coverage().is_complete(),
        "issue #47 symbol index should achieve complete coverage on synth_nav: {:?}",
        snapshot.coverage().gaps()
    );

    for frozen in FROZEN_QUERIES {
        let query = SymbolQuery::by_qualified_name(frozen.expected_qualified_name);
        let result = snapshot.query(&query);
        assert_eq!(
            result.status(),
            LookupStatus::Found,
            "frozen query {} expected {} in issue #47 symbol index",
            frozen.id,
            frozen.expected_qualified_name
        );
        assert_eq!(
            result.matches().len(),
            1,
            "frozen query {} should resolve uniquely in issue #47 symbol index",
            frozen.id
        );
        let loc = result.matches()[0].symbol().location();
        assert_eq!(
            wire_rel_path(loc.path()),
            frozen.expected_path,
            "path mismatch for {}",
            frozen.id
        );
        assert_eq!(
            loc.line(),
            frozen.expected_line,
            "line mismatch for {}",
            frozen.id
        );
    }
}

#[test]
fn control_exact_names_resolve_under_both_methods() {
    let ws = SyntheticWorkspace::create_clean("exact-control").expect("create workspace");
    let (ranked, disk_bytes) =
        RankedIndex::build_and_persist(ws.root(), &ws.index_file(), RankingVariant::FullLocalBm25)
            .expect("build ranked index");
    assert!(disk_bytes > 0);

    let exact_queries: Vec<_> = FROZEN_QUERIES
        .iter()
        .copied()
        .filter(|q| q.kind == QueryKind::ExactSymbol)
        .collect();

    let exact_summary = summarize_queries(
        &exact_queries,
        |q| exact_search(ws.root(), q.query).expect("exact search"),
        0,
    );
    let ranked_summary = summarize_queries(
        &exact_queries,
        |q| match ranked
            .query(ws.root(), q.query, StalenessMode::RevisionChecked)
            .expect("ranked query")
        {
            RankedLookup::Hits(hits) => hits,
            RankedLookup::StaleIndex { .. } => panic!("fresh index must not be stale"),
        },
        0,
    );

    assert_eq!(exact_summary.exact_found, exact_summary.exact_total);
    assert_eq!(exact_summary.exact_rank1, exact_summary.exact_total);
    assert_eq!(ranked_summary.exact_found, ranked_summary.exact_total);
    assert_eq!(ranked_summary.exact_rank1, ranked_summary.exact_total);
    assert_eq!(
        decide(&ranked_summary),
        AdoptionDecision::DeferInsufficientEvidence
    );
}

#[test]
fn single_factor_intent_queries_compare_first_relevant_rank() {
    let ws = SyntheticWorkspace::create_clean("intent-rank").expect("create workspace");
    let (ranked, _disk_bytes) =
        RankedIndex::build_and_persist(ws.root(), &ws.index_file(), RankingVariant::FullLocalBm25)
            .expect("build ranked index");

    let exact_summary = summarize_queries(
        FROZEN_QUERIES,
        |q| exact_search(ws.root(), q.query).expect("exact search"),
        0,
    );
    let ranked_summary = summarize_queries(FROZEN_QUERIES, |q| ranked.search_in_memory(q.query), 0);

    // Exact search resolves all exact-name queries at rank 1, but finds 0 multi-term intent queries.
    assert_eq!(exact_summary.exact_found, exact_summary.exact_total);
    assert_eq!(exact_summary.intent_found, 0);

    // Local full-text ranking preserves all exact-name queries at rank 1 and ranks all intent queries.
    assert_eq!(ranked_summary.exact_found, ranked_summary.exact_total);
    assert_eq!(ranked_summary.exact_rank1, ranked_summary.exact_total);
    assert_eq!(ranked_summary.intent_found, ranked_summary.intent_total);
    assert_eq!(ranked_summary.intent_rank1, ranked_summary.intent_total);
}

#[test]
fn negative_removed_symbol_counts_stale_hits_as_errors_and_recovers_control() {
    let ws = SyntheticWorkspace::create_clean("removed-symbol").expect("create workspace");
    let before_symbols = index_symbols(ws.root());
    let (mut ranked, _disk_before) =
        RankedIndex::build_and_persist(ws.root(), &ws.index_file(), RankingVariant::FullLocalBm25)
            .expect("build ranked index");

    // Single-factor negative mutation: remove `compute_snapshot_digest`.
    ws.remove_compute_snapshot_digest().expect("remove symbol");

    // Issue #47 oracle confirms old snapshot is stale and fresh snapshot reports NotFound.
    let stale_oracle =
        before_symbols.query_fresh(ws.root(), &SymbolQuery::by_name("compute_snapshot_digest"));
    assert_eq!(stale_oracle.status(), LookupStatus::Stale);
    let fresh_oracle = index_symbols(ws.root());
    assert_eq!(
        fresh_oracle
            .query(&SymbolQuery::by_name("compute_snapshot_digest"))
            .status(),
        LookupStatus::NotFound
    );

    // Control (stateless exact scan) sees live files immediately: 0 hits, 0 stale errors.
    let control_hits = exact_search(ws.root(), "compute_snapshot_digest").expect("exact search");
    assert!(control_hits.is_empty());
    assert_eq!(
        count_stale_hits_for_removed_symbol(&control_hits, "compute_snapshot_digest"),
        0
    );

    // Unchecked stale ranked index still returns the removed symbol -> counted as stale-hit error!
    let unchecked_hits = match ranked
        .query(
            ws.root(),
            "compute_snapshot_digest",
            StalenessMode::Unchecked,
        )
        .expect("unchecked query")
    {
        RankedLookup::Hits(hits) => hits,
        RankedLookup::StaleIndex { .. } => panic!("unchecked mode does not check staleness"),
    };
    let stale_errors =
        count_stale_hits_for_removed_symbol(&unchecked_hits, "compute_snapshot_digest");
    assert_eq!(
        stale_errors, 1,
        "removed symbol returned by stale index must count as error"
    );

    let stale_summary = summarize_queries(
        &FROZEN_QUERIES[0..1],
        |q| ranked.search_in_memory(q.query),
        stale_errors,
    );
    assert_eq!(decide(&stale_summary), AdoptionDecision::RejectStaleHits);

    // Revision-checked ranked index withholds stale hits until updated.
    let checked = ranked
        .query(
            ws.root(),
            "compute_snapshot_digest",
            StalenessMode::RevisionChecked,
        )
        .expect("checked query");
    assert!(matches!(checked, RankedLookup::StaleIndex { .. }));

    // Updating the index removes the deleted symbol cleanly (0 stale hits).
    ranked
        .update_from_workspace(ws.root(), &ws.index_file())
        .expect("update ranked index");
    let after_update_hits = match ranked
        .query(
            ws.root(),
            "compute_snapshot_digest",
            StalenessMode::RevisionChecked,
        )
        .expect("post-update query")
    {
        RankedLookup::Hits(hits) => hits,
        RankedLookup::StaleIndex { .. } => panic!("updated index must be fresh"),
    };
    assert_eq!(
        count_stale_hits_for_removed_symbol(&after_update_hits, "compute_snapshot_digest"),
        0
    );

    // Control recovery: restore clean workspace and verify clean baseline passes again.
    ws.restore_clean().expect("restore clean");
    ranked
        .update_from_workspace(ws.root(), &ws.index_file())
        .expect("update after restore");
    let recovered_exact = exact_search(ws.root(), "compute_snapshot_digest").expect("exact");
    let recovered_ranked = ranked.search_in_memory("compute_snapshot_digest");
    assert_eq!(
        first_relevant_rank(&recovered_exact, "src/revision.rs", 25),
        Some(1)
    );
    assert_eq!(
        first_relevant_rank(&recovered_ranked, "src/revision.rs", 25),
        Some(1)
    );
}

#[test]
fn regression_post_edit_update_cost_and_fresh_locations() {
    let ws = SyntheticWorkspace::create_clean("post-edit").expect("create workspace");
    let (mut ranked, _disk_before) =
        RankedIndex::build_and_persist(ws.root(), &ws.index_file(), RankingVariant::FullLocalBm25)
            .expect("build ranked index");

    // Single-factor edit: shift `verify_revision_freshness` (10 -> 13) and
    // `compute_snapshot_digest` (25 -> 28) in `src/revision.rs`.
    ws.edit_verify_revision_freshness()
        .expect("edit revision.rs");

    // Issue #47 fresh symbol index confirms all 12 frozen queries, including both shifted lines.
    let fresh_oracle = index_symbols(ws.root());
    assert!(fresh_oracle.coverage().is_complete());
    for frozen in FROZEN_QUERIES {
        let expected_line = expected_line_after_edit(frozen);
        let oracle_res = fresh_oracle.query(&SymbolQuery::by_qualified_name(
            frozen.expected_qualified_name,
        ));
        assert_eq!(oracle_res.status(), LookupStatus::Found);
        assert_eq!(
            oracle_res.matches()[0].symbol().location().line(),
            expected_line,
            "oracle post-edit line mismatch for {}",
            frozen.id
        );
    }

    // Unchecked stale index still reports old lines (10 and 25) -> counted as stale-hit errors.
    let stale_freshness_hits = ranked.search_in_memory("verify_revision_freshness");
    let stale_digest_hits = ranked.search_in_memory("compute_snapshot_digest");
    assert_eq!(
        count_stale_hits_for_edited_line(&stale_freshness_hits, "src/revision.rs", 10),
        1
    );
    assert_eq!(
        count_stale_hits_for_edited_line(&stale_digest_hits, "src/revision.rs", 25),
        1
    );

    // Cold-reopen the pre-edit persisted index BEFORE updating: RevisionChecked must refuse
    // to serve stale hits for both shifted symbols.
    let reopened_pre_update = RankedIndex::open_cold(&ws.index_file()).expect("cold reopen");
    for query in ["verify_revision_freshness", "compute_snapshot_digest"] {
        let checked = reopened_pre_update
            .query(ws.root(), query, StalenessMode::RevisionChecked)
            .expect("revision-checked query on reopened stale index");
        assert!(
            matches!(checked, RankedLookup::StaleIndex { .. }),
            "reopened pre-edit index must refuse stale query '{query}' before update"
        );
    }

    // Measure update cost (latency + heap peak + disk bytes).
    let ((update_res, update_us), update_alloc) = ALLOC.measure(|| {
        let start = Instant::now();
        let res = ranked.update_from_workspace(ws.root(), &ws.index_file());
        (res, start.elapsed().as_micros())
    });
    let disk_after = update_res.expect("update after edit");
    assert!(disk_after > 0);
    assert!(update_alloc.peak_live_bytes > 0);
    let _ = update_us;

    // Repeat ALL controls (exact + intent, including 10->13 and 25->28) after edit.
    for frozen in FROZEN_QUERIES {
        let expected_line = expected_line_after_edit(frozen);
        let exact_hits = exact_search(ws.root(), frozen.query).expect("exact");
        let ranked_hits = match ranked
            .query(ws.root(), frozen.query, StalenessMode::RevisionChecked)
            .expect("ranked")
        {
            RankedLookup::Hits(hits) => hits,
            RankedLookup::StaleIndex { .. } => panic!("updated index must be fresh"),
        };
        assert_eq!(
            first_relevant_rank(&ranked_hits, frozen.expected_path, expected_line),
            Some(1),
            "post-edit ranked query {} should resolve at rank 1 on line {}",
            frozen.id,
            expected_line
        );
        if frozen.kind == QueryKind::ExactSymbol {
            assert_eq!(
                first_relevant_rank(&exact_hits, frozen.expected_path, expected_line),
                Some(1),
                "post-edit exact query {} should resolve at rank 1 on line {}",
                frozen.id,
                expected_line
            );
        }
    }
    assert_eq!(
        count_stale_hits_for_edited_line(
            &ranked.search_in_memory("verify_revision_freshness"),
            "src/revision.rs",
            10
        ),
        0
    );
    assert_eq!(
        count_stale_hits_for_edited_line(
            &ranked.search_in_memory("compute_snapshot_digest"),
            "src/revision.rs",
            25
        ),
        0
    );

    // Recover clean control and verify all 12 frozen queries return to baseline lines.
    ws.restore_clean().expect("restore clean");
    ranked
        .update_from_workspace(ws.root(), &ws.index_file())
        .expect("restore index");
    for frozen in FROZEN_QUERIES {
        let exact_hits = exact_search(ws.root(), frozen.query).expect("exact restore");
        let ranked_hits = match ranked
            .query(ws.root(), frozen.query, StalenessMode::RevisionChecked)
            .expect("ranked restore")
        {
            RankedLookup::Hits(hits) => hits,
            RankedLookup::StaleIndex { .. } => panic!("restored index must be fresh"),
        };
        assert_eq!(
            first_relevant_rank(&ranked_hits, frozen.expected_path, frozen.expected_line),
            Some(1),
            "restored ranked query {} should return to baseline line {}",
            frozen.id,
            frozen.expected_line
        );
        if frozen.kind == QueryKind::ExactSymbol {
            assert_eq!(
                first_relevant_rank(&exact_hits, frozen.expected_path, frozen.expected_line),
                Some(1),
                "restored exact query {} should return to baseline line {}",
                frozen.id,
                frozen.expected_line
            );
        }
    }
}

#[test]
fn regression_cold_start_reproduces_identical_results_and_measures_cost() {
    let ws = SyntheticWorkspace::create_clean("cold-start").expect("create workspace");
    let (warm_index, disk_bytes) =
        RankedIndex::build_and_persist(ws.root(), &ws.index_file(), RankingVariant::FullLocalBm25)
            .expect("build ranked index");
    let warm_summary =
        summarize_queries(FROZEN_QUERIES, |q| warm_index.search_in_memory(q.query), 0);
    drop(warm_index);

    // Cold-start reload from persisted disk file (no warm in-memory structures).
    let (cold_res, cold_alloc) = ALLOC.measure(|| RankedIndex::open_cold(&ws.index_file()));
    let cold_index = cold_res.expect("cold open");
    assert!(disk_bytes > 0);
    assert!(cold_alloc.peak_live_bytes > 0);

    let cold_summary = summarize_queries(
        FROZEN_QUERIES,
        |q| match cold_index
            .query(ws.root(), q.query, StalenessMode::RevisionChecked)
            .expect("cold query")
        {
            RankedLookup::Hits(hits) => hits,
            RankedLookup::StaleIndex { .. } => panic!("cold index must match clean workspace"),
        },
        0,
    );

    assert_eq!(warm_summary, cold_summary);
    assert_eq!(cold_summary.exact_found, cold_summary.exact_total);
    assert_eq!(cold_summary.intent_found, cold_summary.intent_total);
}

#[test]
fn regression_rejects_faster_method_that_loses_required_exact_matches() {
    let ws = SyntheticWorkspace::create_clean("lossy-reject").expect("create workspace");
    let (lossy_index, lossy_disk) =
        RankedIndex::build_and_persist(ws.root(), &ws.index_file(), RankingVariant::LossyExactDrop)
            .expect("build lossy index");
    assert!(lossy_disk > 0);

    let lossy_summary =
        summarize_queries(FROZEN_QUERIES, |q| lossy_index.search_in_memory(q.query), 0);
    assert!(
        lossy_summary.exact_found < lossy_summary.exact_total,
        "lossy variant must lose at least one required exact match"
    );
    assert_eq!(
        decide(&lossy_summary),
        AdoptionDecision::RejectLostExactMatches,
        "a faster/smaller method that loses required exact matches must be rejected"
    );
}

#[test]
fn observed_paired_comparison_summary() {
    let ws = SyntheticWorkspace::create_clean("paired-summary").expect("create workspace");

    // 1. Cold build cost for RankedIndex vs stateless exact discovery.
    let ((ranked_build, build_us), build_alloc) = ALLOC.measure(|| {
        let start = Instant::now();
        let res = RankedIndex::build_and_persist(
            ws.root(),
            &ws.index_file(),
            RankingVariant::FullLocalBm25,
        );
        (res, start.elapsed().as_micros())
    });
    let (mut ranked, disk_bytes) = ranked_build.expect("build ranked index");
    let build_full_docs = ranked.doc_count();

    let ((lossy_build, lossy_build_us), lossy_build_alloc) = ALLOC.measure(|| {
        let start = Instant::now();
        let res = RankedIndex::build_and_persist(
            ws.root(),
            &ws.index_file().with_extension("lossy.tsv"),
            RankingVariant::LossyExactDrop,
        );
        (res, start.elapsed().as_micros())
    });
    let (lossy, lossy_disk_bytes) = lossy_build.expect("build lossy index");
    let build_lossy_docs = lossy.doc_count();

    // 2. Cold-start reload cost from persisted disk file.
    let ((cold_open_res, cold_open_us), cold_open_alloc) = ALLOC.measure(|| {
        let start = Instant::now();
        let res = RankedIndex::open_cold(&ws.index_file());
        (res, start.elapsed().as_micros())
    });
    let cold_ranked = cold_open_res.expect("cold open");

    // 3. Per-query accuracy & memory for exact (disk-read) vs ranked (in-memory & revision-checked).
    let (exact_summary, exact_query_alloc) = ALLOC.measure(|| {
        summarize_queries(
            FROZEN_QUERIES,
            |q| exact_search(ws.root(), q.query).expect("exact"),
            0,
        )
    });
    let preloaded_sources = discover_rust_sources(ws.root()).expect("discover");
    let (exact_mem_summary, exact_mem_alloc) = ALLOC.measure(|| {
        summarize_queries(
            FROZEN_QUERIES,
            |q| exact_search_in_sources(&preloaded_sources, q.query),
            0,
        )
    });
    let (ranked_warm_summary, ranked_warm_alloc) = ALLOC
        .measure(|| summarize_queries(FROZEN_QUERIES, |q| ranked.search_in_memory(q.query), 0));
    let (ranked_checked_summary, ranked_checked_alloc) = ALLOC.measure(|| {
        summarize_queries(
            FROZEN_QUERIES,
            |q| match cold_ranked
                .query(ws.root(), q.query, StalenessMode::RevisionChecked)
                .expect("checked")
            {
                RankedLookup::Hits(hits) => hits,
                RankedLookup::StaleIndex { .. } => {
                    panic!("cold-opened index must not be stale on clean workspace")
                }
            },
            0,
        )
    });
    let (lossy_summary, lossy_query_alloc) =
        ALLOC.measure(|| summarize_queries(FROZEN_QUERIES, |q| lossy.search_in_memory(q.query), 0));

    // 4. Balanced alternating paired latency (R11 discipline):
    //    Only query execution runs inside the timer; every query of every pair on both sides
    //    is validated against the frozen expected answer strictly OUTSIDE the timer.
    let expected_total_queries = u64::from(DEFAULT_PAIRS) * (FROZEN_QUERIES.len() as u64);
    let expected_exact_total = u64::from(DEFAULT_PAIRS) * 6;
    let expected_intent_total = u64::from(DEFAULT_PAIRS) * 6;

    //    (a) Exact disk-scan vs Ranked revision-checked across all 12 frozen queries.
    let mut ctrl_checked_runs = Vec::with_capacity(usize::from(DEFAULT_PAIRS));
    let mut cand_checked_runs = Vec::with_capacity(usize::from(DEFAULT_PAIRS));
    let paired_checked = run_paired_us(
        DEFAULT_PAIRS,
        5,
        || {
            let mut batch = Vec::with_capacity(FROZEN_QUERIES.len());
            for q in FROZEN_QUERIES {
                batch.push(exact_search(ws.root(), q.query).expect("exact"));
            }
            ctrl_checked_runs.push(batch);
        },
        || {
            let mut batch = Vec::with_capacity(FROZEN_QUERIES.len());
            for q in FROZEN_QUERIES {
                batch.push(
                    cold_ranked
                        .query(ws.root(), q.query, StalenessMode::RevisionChecked)
                        .expect("checked"),
                );
            }
            cand_checked_runs.push(batch);
        },
    );

    // Validate every query of every pair outside the timer.
    assert_eq!(ctrl_checked_runs.len(), usize::from(DEFAULT_PAIRS));
    assert_eq!(cand_checked_runs.len(), usize::from(DEFAULT_PAIRS));
    let mut ctrl_checked_queries: u64 = 0;
    let mut ctrl_checked_exact_found: u64 = 0;
    let mut ctrl_checked_intent_found: u64 = 0;
    let ctrl_checked_stale: u64 = 0;
    let mut cand_checked_queries: u64 = 0;
    let mut cand_checked_exact_found: u64 = 0;
    let mut cand_checked_intent_found: u64 = 0;
    let mut cand_checked_stale: u64 = 0;

    for (pair_idx, (ctrl_batch, cand_batch)) in ctrl_checked_runs
        .iter()
        .zip(cand_checked_runs.iter())
        .enumerate()
    {
        assert_eq!(ctrl_batch.len(), FROZEN_QUERIES.len());
        assert_eq!(cand_batch.len(), FROZEN_QUERIES.len());
        for (q, (ctrl_hits, cand_lookup)) in FROZEN_QUERIES
            .iter()
            .zip(ctrl_batch.iter().zip(cand_batch.iter()))
        {
            ctrl_checked_queries += 1;
            let ctrl_rank = first_relevant_rank(ctrl_hits, q.expected_path, q.expected_line);
            match q.kind {
                QueryKind::ExactSymbol => {
                    assert_eq!(
                        ctrl_rank,
                        Some(1),
                        "pair {pair_idx} control exact query {} failed",
                        q.id
                    );
                    ctrl_checked_exact_found += 1;
                }
                QueryKind::Intent => {
                    assert_eq!(
                        ctrl_rank, None,
                        "pair {pair_idx} control intent query {} unexpectedly matched",
                        q.id
                    );
                    if ctrl_rank.is_some() {
                        ctrl_checked_intent_found += 1;
                    }
                }
            }

            cand_checked_queries += 1;
            match cand_lookup {
                RankedLookup::Hits(hits) => {
                    let cand_rank = first_relevant_rank(hits, q.expected_path, q.expected_line);
                    assert_eq!(
                        cand_rank,
                        Some(1),
                        "pair {pair_idx} candidate checked query {} failed",
                        q.id
                    );
                    match q.kind {
                        QueryKind::ExactSymbol => cand_checked_exact_found += 1,
                        QueryKind::Intent => cand_checked_intent_found += 1,
                    }
                }
                RankedLookup::StaleIndex { .. } => {
                    cand_checked_stale += 1;
                }
            }
        }
    }
    verify_observed_pair_counters(
        &BTreeMap::from([
            ("queries_executed".to_owned(), ctrl_checked_queries),
            ("exact_hits_found".to_owned(), ctrl_checked_exact_found),
            ("intent_hits_found".to_owned(), ctrl_checked_intent_found),
            ("stale_rejections".to_owned(), ctrl_checked_stale),
        ]),
        &BTreeMap::from([
            ("queries_executed".to_owned(), cand_checked_queries),
            ("exact_hits_found".to_owned(), cand_checked_exact_found),
            ("intent_hits_found".to_owned(), cand_checked_intent_found),
            ("stale_rejections".to_owned(), cand_checked_stale),
        ]),
        &[
            (
                "queries_executed",
                expected_total_queries,
                expected_total_queries,
            ),
            (
                "exact_hits_found",
                expected_exact_total,
                expected_exact_total,
            ),
            ("intent_hits_found", 0, expected_intent_total),
            ("stale_rejections", 0, 0),
        ],
    )
    .expect("observed checked pair counter parity");

    //    (b) Exact in-memory scan vs Ranked warm in-memory across all 12 frozen queries.
    let mut ctrl_warm_runs = Vec::with_capacity(usize::from(DEFAULT_PAIRS));
    let mut cand_warm_runs = Vec::with_capacity(usize::from(DEFAULT_PAIRS));
    let paired_warm = run_paired_us(
        DEFAULT_PAIRS,
        5,
        || {
            let mut batch = Vec::with_capacity(FROZEN_QUERIES.len());
            for q in FROZEN_QUERIES {
                batch.push(exact_search_in_sources(&preloaded_sources, q.query));
            }
            ctrl_warm_runs.push(batch);
        },
        || {
            let mut batch = Vec::with_capacity(FROZEN_QUERIES.len());
            for q in FROZEN_QUERIES {
                batch.push(ranked.search_in_memory(q.query));
            }
            cand_warm_runs.push(batch);
        },
    );
    assert_eq!(ctrl_warm_runs.len(), usize::from(DEFAULT_PAIRS));
    assert_eq!(cand_warm_runs.len(), usize::from(DEFAULT_PAIRS));
    let mut ctrl_warm_queries: u64 = 0;
    let mut ctrl_warm_exact_found: u64 = 0;
    let mut ctrl_warm_intent_found: u64 = 0;
    let mut cand_warm_queries: u64 = 0;
    let mut cand_warm_exact_found: u64 = 0;
    let mut cand_warm_intent_found: u64 = 0;
    for (pair_idx, (ctrl_batch, cand_batch)) in
        ctrl_warm_runs.iter().zip(cand_warm_runs.iter()).enumerate()
    {
        assert_eq!(ctrl_batch.len(), FROZEN_QUERIES.len());
        assert_eq!(cand_batch.len(), FROZEN_QUERIES.len());
        for (q, (ctrl_hits, cand_hits)) in FROZEN_QUERIES
            .iter()
            .zip(ctrl_batch.iter().zip(cand_batch.iter()))
        {
            ctrl_warm_queries += 1;
            let ctrl_rank = first_relevant_rank(ctrl_hits, q.expected_path, q.expected_line);
            match q.kind {
                QueryKind::ExactSymbol => {
                    assert_eq!(
                        ctrl_rank,
                        Some(1),
                        "pair {pair_idx} control warm exact query {} failed",
                        q.id
                    );
                    ctrl_warm_exact_found += 1;
                }
                QueryKind::Intent => {
                    assert_eq!(
                        ctrl_rank, None,
                        "pair {pair_idx} control warm intent query {} unexpectedly matched",
                        q.id
                    );
                    if ctrl_rank.is_some() {
                        ctrl_warm_intent_found += 1;
                    }
                }
            }

            cand_warm_queries += 1;
            let cand_rank = first_relevant_rank(cand_hits, q.expected_path, q.expected_line);
            assert_eq!(
                cand_rank,
                Some(1),
                "pair {pair_idx} candidate warm query {} failed",
                q.id
            );
            match q.kind {
                QueryKind::ExactSymbol => cand_warm_exact_found += 1,
                QueryKind::Intent => cand_warm_intent_found += 1,
            }
        }
    }
    verify_observed_pair_counters(
        &BTreeMap::from([
            ("queries_executed".to_owned(), ctrl_warm_queries),
            ("exact_hits_found".to_owned(), ctrl_warm_exact_found),
            ("intent_hits_found".to_owned(), ctrl_warm_intent_found),
        ]),
        &BTreeMap::from([
            ("queries_executed".to_owned(), cand_warm_queries),
            ("exact_hits_found".to_owned(), cand_warm_exact_found),
            ("intent_hits_found".to_owned(), cand_warm_intent_found),
        ]),
        &[
            (
                "queries_executed",
                expected_total_queries,
                expected_total_queries,
            ),
            (
                "exact_hits_found",
                expected_exact_total,
                expected_exact_total,
            ),
            ("intent_hits_found", 0, expected_intent_total),
        ],
    )
    .expect("observed warm pair counter parity");

    //    (c) Exact in-memory scan vs LossyExactDrop across all 12 frozen queries.
    let mut ctrl_lossy_runs = Vec::with_capacity(usize::from(DEFAULT_PAIRS));
    let mut cand_lossy_runs = Vec::with_capacity(usize::from(DEFAULT_PAIRS));
    let paired_lossy = run_paired_us(
        DEFAULT_PAIRS,
        5,
        || {
            let mut batch = Vec::with_capacity(FROZEN_QUERIES.len());
            for q in FROZEN_QUERIES {
                batch.push(exact_search_in_sources(&preloaded_sources, q.query));
            }
            ctrl_lossy_runs.push(batch);
        },
        || {
            let mut batch = Vec::with_capacity(FROZEN_QUERIES.len());
            for q in FROZEN_QUERIES {
                batch.push(lossy.search_in_memory(q.query));
            }
            cand_lossy_runs.push(batch);
        },
    );
    let lossy_counters = validate_lossy_pair_runs(
        FROZEN_QUERIES,
        &ctrl_lossy_runs,
        &cand_lossy_runs,
        usize::from(DEFAULT_PAIRS),
    )
    .expect("observed lossy pair validation (0/30 exact, 30/30 intent)");
    assert_eq!(lossy_counters.control.get("exact_hits_found"), Some(&30));
    assert_eq!(lossy_counters.control.get("intent_hits_found"), Some(&0));
    assert_eq!(lossy_counters.candidate.get("exact_hits_found"), Some(&0));
    assert_eq!(lossy_counters.candidate.get("intent_hits_found"), Some(&30));

    // 5. Single-factor update costs: each mutation starts strictly from the clean baseline.
    //    (a) UPDATE_EDIT from clean baseline (verify_revision_freshness 10->13, digest 25->28).
    ws.restore_clean().expect("clean before edit");
    ranked
        .update_from_workspace(ws.root(), &ws.index_file())
        .expect("baseline index before edit");
    assert_eq!(
        first_relevant_rank(
            &ranked.search_in_memory("verify_revision_freshness"),
            "src/revision.rs",
            10
        ),
        Some(1)
    );
    ws.edit_verify_revision_freshness().expect("edit");
    let ((edit_upd, edit_upd_us), edit_upd_alloc) = ALLOC.measure(|| {
        let start = Instant::now();
        let res = ranked.update_from_workspace(ws.root(), &ws.index_file());
        (res, start.elapsed().as_micros())
    });
    let edit_disk_bytes = edit_upd.expect("edit update");
    let edit_upd_docs = ranked.doc_count();
    assert_eq!(edit_upd_docs, build_full_docs);
    assert_eq!(
        first_relevant_rank(
            &ranked.search_in_memory("verify_revision_freshness"),
            "src/revision.rs",
            13
        ),
        Some(1)
    );
    assert_eq!(
        first_relevant_rank(
            &ranked.search_in_memory("compute_snapshot_digest"),
            "src/revision.rs",
            28
        ),
        Some(1)
    );

    //    (b) UPDATE_REMOVE from a fresh clean baseline (verify_revision_freshness stays at line 10;
    //        only compute_snapshot_digest is removed).
    ws.restore_clean().expect("clean before remove");
    ranked
        .update_from_workspace(ws.root(), &ws.index_file())
        .expect("baseline index before remove");
    assert_eq!(
        first_relevant_rank(
            &ranked.search_in_memory("verify_revision_freshness"),
            "src/revision.rs",
            10
        ),
        Some(1)
    );
    ws.remove_compute_snapshot_digest().expect("remove");
    let stale_hits_before_update = count_stale_hits_for_removed_symbol(
        &ranked.search_in_memory("compute_snapshot_digest"),
        "compute_snapshot_digest",
    );
    let ((rm_upd, rm_upd_us), rm_upd_alloc) = ALLOC.measure(|| {
        let start = Instant::now();
        let res = ranked.update_from_workspace(ws.root(), &ws.index_file());
        (res, start.elapsed().as_micros())
    });
    let rm_disk_bytes = rm_upd.expect("remove update");
    let rm_upd_docs = ranked.doc_count();
    assert_eq!(rm_upd_docs + 1, build_full_docs);
    assert_eq!(
        first_relevant_rank(
            &ranked.search_in_memory("verify_revision_freshness"),
            "src/revision.rs",
            10
        ),
        Some(1),
        "UPDATE_REMOVE must preserve verify_revision_freshness at clean line 10"
    );

    // Print raw observations for ADR 0012 transcription.
    println!("=== ISSUE #49 RAW OBSERVATIONS ===");
    println!(
        "BUILD_FULL: docs={} us={} disk_bytes={} peak_live_bytes={} alloc_bytes={} alloc_count={}",
        build_full_docs,
        build_us,
        disk_bytes,
        build_alloc.peak_live_bytes,
        build_alloc.alloc_bytes,
        build_alloc.alloc_count
    );
    println!(
        "BUILD_LOSSY: docs={} us={} disk_bytes={} peak_live_bytes={} alloc_bytes={} alloc_count={}",
        build_lossy_docs,
        lossy_build_us,
        lossy_disk_bytes,
        lossy_build_alloc.peak_live_bytes,
        lossy_build_alloc.alloc_bytes,
        lossy_build_alloc.alloc_count
    );
    println!(
        "COLD_OPEN_FULL: docs={} us={} disk_bytes={} peak_live_bytes={} alloc_bytes={} alloc_count={}",
        cold_ranked.doc_count(),
        cold_open_us,
        disk_bytes,
        cold_open_alloc.peak_live_bytes,
        cold_open_alloc.alloc_bytes,
        cold_open_alloc.alloc_count
    );
    println!(
        "UPDATE_EDIT: docs={} us={} disk_bytes={} peak_live_bytes={} alloc_bytes={} alloc_count={}",
        edit_upd_docs,
        edit_upd_us,
        edit_disk_bytes,
        edit_upd_alloc.peak_live_bytes,
        edit_upd_alloc.alloc_bytes,
        edit_upd_alloc.alloc_count
    );
    println!(
        "UPDATE_REMOVE: docs={} us={} disk_bytes={} peak_live_bytes={} alloc_bytes={} alloc_count={} stale_before_update={}",
        rm_upd_docs,
        rm_upd_us,
        rm_disk_bytes,
        rm_upd_alloc.peak_live_bytes,
        rm_upd_alloc.alloc_bytes,
        rm_upd_alloc.alloc_count,
        stale_hits_before_update
    );
    println!(
        "QUERY_ALLOC_12Q: exact_disk_peak={} exact_mem_peak={} ranked_warm_peak={} ranked_checked_peak={} lossy_peak={}",
        exact_query_alloc.peak_live_bytes,
        exact_mem_alloc.peak_live_bytes,
        ranked_warm_alloc.peak_live_bytes,
        ranked_checked_alloc.peak_live_bytes,
        lossy_query_alloc.peak_live_bytes
    );
    println!(
        "PAIRED_DISK_VS_CHECKED_12Q: control_median_us={} candidate_median_us={} over_budget={}/{} pairs={:?}",
        paired_checked.control_median_us,
        paired_checked.candidate_median_us,
        paired_checked.over_budget_pairs,
        DEFAULT_PAIRS,
        paired_checked
            .pairs
            .iter()
            .map(|p| (p.pair_index, p.control_us, p.candidate_us))
            .collect::<Vec<_>>()
    );
    println!(
        "PAIRED_MEM_VS_WARM_12Q: control_median_us={} candidate_median_us={} over_budget={}/{} pairs={:?}",
        paired_warm.control_median_us,
        paired_warm.candidate_median_us,
        paired_warm.over_budget_pairs,
        DEFAULT_PAIRS,
        paired_warm
            .pairs
            .iter()
            .map(|p| (p.pair_index, p.control_us, p.candidate_us))
            .collect::<Vec<_>>()
    );
    println!(
        "PAIRED_MEM_VS_LOSSY_12Q: control_median_us={} candidate_median_us={} over_budget={}/{} pairs={:?}",
        paired_lossy.control_median_us,
        paired_lossy.candidate_median_us,
        paired_lossy.over_budget_pairs,
        DEFAULT_PAIRS,
        paired_lossy
            .pairs
            .iter()
            .map(|p| (p.pair_index, p.control_us, p.candidate_us))
            .collect::<Vec<_>>()
    );
    println!(
        "ACCURACY: exact_disk=({}/{} exact, {}/{} intent) exact_mem=({}/{} exact, {}/{} intent) ranked_warm=({}/{} exact, {}/{} intent) ranked_checked=({}/{} exact, {}/{} intent) lossy=({}/{} exact, {}/{} intent)",
        exact_summary.exact_found,
        exact_summary.exact_total,
        exact_summary.intent_found,
        exact_summary.intent_total,
        exact_mem_summary.exact_found,
        exact_mem_summary.exact_total,
        exact_mem_summary.intent_found,
        exact_mem_summary.intent_total,
        ranked_warm_summary.exact_found,
        ranked_warm_summary.exact_total,
        ranked_warm_summary.intent_found,
        ranked_warm_summary.intent_total,
        ranked_checked_summary.exact_found,
        ranked_checked_summary.exact_total,
        ranked_checked_summary.intent_found,
        ranked_checked_summary.intent_total,
        lossy_summary.exact_found,
        lossy_summary.exact_total,
        lossy_summary.intent_found,
        lossy_summary.intent_total,
    );
    for (idx, q) in FROZEN_QUERIES.iter().enumerate() {
        println!(
            "ROW\t{}\t{}\texact_rank={:?}\tranked_rank={:?}\tlossy_rank={:?}",
            q.id,
            q.kind.as_str(),
            exact_summary.outcomes[idx].first_relevant_rank,
            ranked_warm_summary.outcomes[idx].first_relevant_rank,
            lossy_summary.outcomes[idx].first_relevant_rank,
        );
    }

    assert_eq!(exact_summary, exact_mem_summary);
    assert_eq!(ranked_warm_summary, ranked_checked_summary);
    assert_eq!(
        decide(&ranked_checked_summary),
        AdoptionDecision::DeferInsufficientEvidence
    );
    assert_eq!(
        decide(&lossy_summary),
        AdoptionDecision::RejectLostExactMatches
    );
}

#[test]
fn negative_lossy_pair_validation_rejects_partial_lower_rank_and_missed_intent() {
    let pairs = usize::from(DEFAULT_PAIRS);
    let make_hit = |path: &str, line: usize, score_milli: u64| SearchHit {
        path: path.to_owned(),
        line,
        symbol_name: "sym".to_owned(),
        score_milli,
    };
    let build_valid = || {
        let mut ctrl_runs = Vec::with_capacity(pairs);
        let mut cand_runs = Vec::with_capacity(pairs);
        for _ in 0..pairs {
            let mut ctrl_batch = Vec::with_capacity(FROZEN_QUERIES.len());
            let mut cand_batch = Vec::with_capacity(FROZEN_QUERIES.len());
            for q in FROZEN_QUERIES {
                match q.kind {
                    QueryKind::ExactSymbol => {
                        ctrl_batch.push(vec![make_hit(q.expected_path, q.expected_line, 2_000)]);
                        cand_batch.push(Vec::new());
                    }
                    QueryKind::Intent => {
                        ctrl_batch.push(Vec::new());
                        cand_batch.push(vec![make_hit(q.expected_path, q.expected_line, 1_500)]);
                    }
                }
            }
            ctrl_runs.push(ctrl_batch);
            cand_runs.push(cand_batch);
        }
        (ctrl_runs, cand_runs)
    };

    // 1. Partial exact hit (1/30 instead of 0/30) must be rejected.
    let (ctrl, mut cand_partial) = build_valid();
    let q0 = &FROZEN_QUERIES[0];
    cand_partial[0][0] = vec![make_hit(q0.expected_path, q0.expected_line, 1_000)];
    let err = validate_lossy_pair_runs(FROZEN_QUERIES, &ctrl, &cand_partial, pairs)
        .expect_err("partial exact hit must be rejected");
    assert!(err.contains("partial exact hit"), "unexpected error: {err}");

    // 2. Lower-ranked exact hit (Some(2) instead of None) must be rejected.
    let (ctrl, mut cand_lower_exact) = build_valid();
    cand_lower_exact[1][0] = vec![
        make_hit("src/lib.rs", 1, 2_000),
        make_hit(q0.expected_path, q0.expected_line, 1_000),
    ];
    let err = validate_lossy_pair_runs(FROZEN_QUERIES, &ctrl, &cand_lower_exact, pairs)
        .expect_err("lower-ranked exact hit must be rejected");
    assert!(
        err.contains("lower-ranked exact hit"),
        "unexpected error: {err}"
    );

    // 3. Lower-ranked intent hit (Some(2) instead of Some(1)) must be rejected.
    let (ctrl, mut cand_lower_intent) = build_valid();
    let qi = &FROZEN_QUERIES[6];
    cand_lower_intent[2][6] = vec![
        make_hit("src/lib.rs", 1, 2_000),
        make_hit(qi.expected_path, qi.expected_line, 1_000),
    ];
    let err = validate_lossy_pair_runs(FROZEN_QUERIES, &ctrl, &cand_lower_intent, pairs)
        .expect_err("lower-ranked intent hit must be rejected");
    assert!(
        err.contains("lower-ranked intent hit"),
        "unexpected error: {err}"
    );

    // 4. Missed intent query (29/30 instead of 30/30) must be rejected.
    let (ctrl, mut cand_missed_intent) = build_valid();
    cand_missed_intent[3][6].clear();
    let err = validate_lossy_pair_runs(FROZEN_QUERIES, &ctrl, &cand_missed_intent, pairs)
        .expect_err("missed intent query must be rejected");
    assert!(err.contains("missed intent"), "unexpected error: {err}");
}
