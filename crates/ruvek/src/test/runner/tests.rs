// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use super::discover::{extract_target_artifact, parse_compiled_targets};
use super::execute::{build_doctest_filter_args, parse_nextest_output};
use super::{
    CatalogBuilder, CatalogEntry, CompletionProof, DiscoveryError, NormalizedOutcome,
    ObservedOutcome, ObservedTest, OutcomeCounts, Phase, ReconciliationIssue, ReconciliationPolicy,
    RunStatus, RunnerEnvironment, RunnerKind, SelectionError, SelectionSpec, ShardExpectation,
    TargetId, TargetKind, TargetReceipt, TestCatalog, TestId, parse_doctest_path, reconcile,
    reconcile_completion_receipt, route_plan,
};

fn mixed_fixture_catalog() -> (TestCatalog, TargetId, TargetId, TargetId, TargetId) {
    let lib = TargetId::lib("core").unwrap();
    let it = TargetId::integration("core", "it").unwrap();
    let bin = TargetId::bin("core", "cli").unwrap();
    let doc = TargetId::doctest("core").unwrap();

    let mut builder = CatalogBuilder::default();
    builder
        .add_libtest_listing(
            &lib,
            "parser::parses_valid: test\nsmoke: test\nbench_parse: benchmark\n2 tests, 1 benchmark\n",
        )
        .unwrap()
        .add_libtest_listing(&it, "smoke: test\n")
        .unwrap()
        .add_libtest_listing(&bin, "smoke: test\n")
        .unwrap()
        .add_libtest_listing(&doc, "crates/core/src/lib.rs - parse (line 12): test\n")
        .unwrap();

    (builder.build(), lib, it, bin, doc)
}

fn verified_receipt_with(
    invocation: &str,
    target: TargetId,
    runner: RunnerKind,
    exit_code: i32,
    certified: &[(&str, NormalizedOutcome)],
) -> TargetReceipt {
    let outcomes: BTreeMap<String, NormalizedOutcome> = certified
        .iter()
        .map(|&(name, outcome)| (name.to_owned(), outcome))
        .collect();
    let executable =
        (!target.is_doctest()).then(|| PathBuf::from(format!("/fake/bin/{}", target.package())));
    TargetReceipt {
        target: target.clone(),
        runner,
        exit_code: Some(exit_code),
        completion: CompletionProof::verified_execution(
            invocation.to_owned(),
            target,
            runner,
            executable,
            Some(exit_code),
            outcomes,
            true,
        ),
    }
}

fn verified_receipt(
    target: TargetId,
    runner: RunnerKind,
    exit_code: i32,
    certified_tests: &[&str],
) -> TargetReceipt {
    let pairs: Vec<(&str, NormalizedOutcome)> = certified_tests
        .iter()
        .map(|&name| (name, NormalizedOutcome::Completed))
        .collect();
    verified_receipt_with("proof-1", target, runner, exit_code, &pairs)
}

fn completed(id: TestId) -> ObservedTest {
    ObservedTest {
        id,
        outcome: ObservedOutcome::Completed,
    }
}

#[test]
fn control_mixed_library_integration_bin_and_doctest_reconcile_completely() {
    let (catalog, lib, it, bin, doc) = mixed_fixture_catalog();
    assert_eq!(catalog.len(), 5);
    assert!(catalog.duplicates().is_empty());

    let plan = SelectionSpec::all().select(&catalog).unwrap();
    let routing = route_plan(
        &plan,
        RunnerKind::Nextest,
        &RunnerEnvironment::both_available(),
    );
    assert!(routing.is_runnable());
    assert_eq!(routing.phases().len(), 2);
    assert!(matches!(
        &routing.phases()[0],
        Phase::Harness {
            runner: RunnerKind::Nextest,
            tests,
            ..
        } if tests.len() == 4
    ));
    assert!(matches!(
        &routing.phases()[1],
        Phase::Doctest {
            runner: RunnerKind::Cargo,
            tests,
            ..
        } if tests.len() == 1
    ));

    let receipts = vec![
        verified_receipt(
            lib,
            RunnerKind::Nextest,
            0,
            &["parser::parses_valid", "smoke"],
        ),
        verified_receipt(it, RunnerKind::Nextest, 0, &["smoke"]),
        verified_receipt(bin, RunnerKind::Nextest, 0, &["smoke"]),
        verified_receipt(
            doc,
            RunnerKind::Cargo,
            0,
            &["crates/core/src/lib.rs - parse (line 12)"],
        ),
    ];
    let observations: Vec<ObservedTest> = plan.selected().iter().cloned().map(completed).collect();

    let summary = reconcile(
        &plan,
        &routing,
        &receipts,
        &observations,
        ReconciliationPolicy::default(),
    );
    assert_eq!(summary.status(), RunStatus::Passed);
    assert!(summary.issues().is_empty());
    assert_eq!(
        summary.counts(),
        OutcomeCounts {
            selected: 5,
            completed: 5,
            failed: 0,
            ignored: 0,
            missing: 0,
        }
    );
}

#[test]
fn filtering_out_one_selected_test_with_zero_exit_marks_run_incomplete_and_control_recovers() {
    let (catalog, lib, it, bin, doc) = mixed_fixture_catalog();
    let plan = SelectionSpec::all().select(&catalog).unwrap();
    let routing = route_plan(
        &plan,
        RunnerKind::Cargo,
        &RunnerEnvironment::both_available(),
    );
    let receipts = vec![
        verified_receipt(
            lib.clone(),
            RunnerKind::Cargo,
            0,
            &["parser::parses_valid", "smoke"],
        ),
        verified_receipt(it.clone(), RunnerKind::Cargo, 0, &["smoke"]),
        verified_receipt(bin.clone(), RunnerKind::Cargo, 0, &["smoke"]),
        verified_receipt(
            doc.clone(),
            RunnerKind::Cargo,
            0,
            &["crates/core/src/lib.rs - parse (line 12)"],
        ),
    ];

    let dropped = TestId::new(it.clone(), "smoke").unwrap();
    let filtered_observations: Vec<ObservedTest> = plan
        .selected()
        .iter()
        .filter(|id| *id != &dropped)
        .cloned()
        .map(completed)
        .collect();

    let negative = reconcile(
        &plan,
        &routing,
        &receipts,
        &filtered_observations,
        ReconciliationPolicy::default(),
    );
    assert_eq!(negative.status(), RunStatus::Incomplete);
    assert_eq!(
        negative.outcome_of(&dropped),
        Some(NormalizedOutcome::Missing)
    );
    assert_eq!(negative.counts().completed, 4);
    assert_eq!(negative.counts().missing, 1);
    assert!(
        negative
            .issues()
            .contains(&ReconciliationIssue::MissingTest {
                id: dropped,
                exit_code: Some(0),
            })
    );

    // Repeat the control after the negative case to verify no leaked state.
    let full_observations: Vec<ObservedTest> =
        plan.selected().iter().cloned().map(completed).collect();
    let control = reconcile(
        &plan,
        &routing,
        &receipts,
        &full_observations,
        ReconciliationPolicy::default(),
    );
    assert_eq!(control.status(), RunStatus::Passed);
    assert!(control.issues().is_empty());
    assert_eq!(control.counts().completed, 5);
    assert_eq!(control.counts().missing, 0);
}

#[test]
fn opaque_proof_rejects_missing_mixed_invocation_wrong_route_and_outcome_tampering() {
    let (catalog, lib, it, bin, doc) = mixed_fixture_catalog();
    let plan = SelectionSpec::all().select(&catalog).unwrap();
    let routing = route_plan(
        &plan,
        RunnerKind::Nextest,
        &RunnerEnvironment::both_available(),
    );
    let observations: Vec<ObservedTest> = plan.selected().iter().cloned().map(completed).collect();

    // 1. Missing completion proof.
    let missing_receipts = vec![
        verified_receipt(
            lib.clone(),
            RunnerKind::Nextest,
            0,
            &["parser::parses_valid", "smoke"],
        ),
        TargetReceipt {
            target: it.clone(),
            runner: RunnerKind::Nextest,
            exit_code: Some(0),
            completion: CompletionProof::missing("terminal completion signal absent"),
        },
        verified_receipt(bin.clone(), RunnerKind::Nextest, 0, &["smoke"]),
        verified_receipt(
            doc.clone(),
            RunnerKind::Cargo,
            0,
            &["crates/core/src/lib.rs - parse (line 12)"],
        ),
    ];
    let missing = reconcile(
        &plan,
        &routing,
        &missing_receipts,
        &observations,
        ReconciliationPolicy::default(),
    );
    assert_eq!(missing.status(), RunStatus::Incomplete);
    assert!(
        missing
            .issues()
            .contains(&ReconciliationIssue::MissingCompletionProof {
                target: it.clone(),
                reason: "terminal completion signal absent".to_owned(),
            })
    );

    // 2. Mixed invocation IDs across targets must be rejected.
    let mixed_inv_receipts = vec![
        verified_receipt_with(
            "inv-1",
            lib.clone(),
            RunnerKind::Nextest,
            0,
            &[
                ("parser::parses_valid", NormalizedOutcome::Completed),
                ("smoke", NormalizedOutcome::Completed),
            ],
        ),
        verified_receipt_with(
            "inv-2",
            it.clone(),
            RunnerKind::Nextest,
            0,
            &[("smoke", NormalizedOutcome::Completed)],
        ),
        verified_receipt_with(
            "inv-1",
            bin.clone(),
            RunnerKind::Nextest,
            0,
            &[("smoke", NormalizedOutcome::Completed)],
        ),
        verified_receipt_with(
            "inv-1",
            doc.clone(),
            RunnerKind::Cargo,
            0,
            &[(
                "crates/core/src/lib.rs - parse (line 12)",
                NormalizedOutcome::Completed,
            )],
        ),
    ];
    let mixed_inv = reconcile(
        &plan,
        &routing,
        &mixed_inv_receipts,
        &observations,
        ReconciliationPolicy::default(),
    );
    assert_eq!(mixed_inv.status(), RunStatus::Incomplete);
    assert!(mixed_inv.issues().iter().any(|issue| matches!(
        issue,
        ReconciliationIssue::MissingCompletionProof { target, .. } if target == &it
    )));

    // 3. Receipt claiming Cargo when routing assigned Nextest must be rejected.
    let wrong_route_receipts = vec![
        verified_receipt(
            lib.clone(),
            RunnerKind::Nextest,
            0,
            &["parser::parses_valid", "smoke"],
        ),
        verified_receipt(it.clone(), RunnerKind::Cargo, 0, &["smoke"]),
        verified_receipt(bin.clone(), RunnerKind::Nextest, 0, &["smoke"]),
        verified_receipt(
            doc.clone(),
            RunnerKind::Cargo,
            0,
            &["crates/core/src/lib.rs - parse (line 12)"],
        ),
    ];
    let wrong_route = reconcile(
        &plan,
        &routing,
        &wrong_route_receipts,
        &observations,
        ReconciliationPolicy::default(),
    );
    assert_eq!(wrong_route.status(), RunStatus::Incomplete);
    assert!(wrong_route.issues().iter().any(|issue| matches!(
        issue,
        ReconciliationIssue::MissingCompletionProof { target, .. } if target == &it
    )));

    // 4. Turning a bound Failed outcome into Completed with exit_code 0 must be rejected.
    let tampered_receipts = vec![
        verified_receipt(
            lib,
            RunnerKind::Nextest,
            0,
            &["parser::parses_valid", "smoke"],
        ),
        TargetReceipt {
            target: it.clone(),
            runner: RunnerKind::Nextest,
            exit_code: Some(0),
            completion: CompletionProof::verified_execution(
                "proof-1".to_owned(),
                it.clone(),
                RunnerKind::Nextest,
                Some(PathBuf::from("/fake/bin/core")),
                Some(101),
                BTreeMap::from([("smoke".to_owned(), NormalizedOutcome::Failed)]),
                true,
            ),
        },
        verified_receipt(bin, RunnerKind::Nextest, 0, &["smoke"]),
        verified_receipt(
            doc,
            RunnerKind::Cargo,
            0,
            &["crates/core/src/lib.rs - parse (line 12)"],
        ),
    ];
    let tampered = reconcile(
        &plan,
        &routing,
        &tampered_receipts,
        &observations,
        ReconciliationPolicy::default(),
    );
    assert_eq!(tampered.status(), RunStatus::Incomplete);
    assert!(tampered.issues().iter().any(|issue| matches!(
        issue,
        ReconciliationIssue::MissingCompletionProof { target, .. } if target == &it
    )));
}

#[test]
fn duplicate_names_in_separate_targets_stay_distinct_while_exact_duplicates_are_incomplete() {
    let lib = TargetId::lib("pkg").unwrap();
    let it = TargetId::integration("pkg", "it").unwrap();
    let lib_smoke = TestId::new(lib.clone(), "smoke").unwrap();
    let it_smoke = TestId::new(it.clone(), "smoke").unwrap();
    assert_ne!(lib_smoke, it_smoke);
    assert_eq!(lib_smoke.to_string(), "pkg::lib::smoke");
    assert_eq!(it_smoke.to_string(), "pkg::test/it::smoke");

    let mut builder = CatalogBuilder::default();
    builder.add(lib_smoke.clone()).add(it_smoke.clone());
    builder.add(lib_smoke.clone());
    let catalog = builder.build();
    assert_eq!(catalog.len(), 2);
    assert_eq!(catalog.duplicates(), std::slice::from_ref(&lib_smoke));

    let plan = SelectionSpec::all().select(&catalog).unwrap();
    let routing = route_plan(
        &plan,
        RunnerKind::Cargo,
        &RunnerEnvironment::both_available(),
    );
    let receipts = vec![
        verified_receipt(lib, RunnerKind::Cargo, 0, &["smoke"]),
        verified_receipt(it, RunnerKind::Cargo, 0, &["smoke"]),
    ];
    let observations = vec![
        completed(lib_smoke.clone()),
        completed(it_smoke.clone()),
        completed(it_smoke.clone()),
    ];

    let summary = reconcile(
        &plan,
        &routing,
        &receipts,
        &observations,
        ReconciliationPolicy::default(),
    );
    assert_eq!(summary.status(), RunStatus::Incomplete);
    assert!(
        summary
            .issues()
            .contains(&ReconciliationIssue::DuplicateCatalogEntry { id: lib_smoke })
    );
    assert!(
        summary
            .issues()
            .contains(&ReconciliationIssue::DuplicateObservation { id: it_smoke })
    );
}

#[test]
fn unavailable_runner_and_unexpected_skips_are_recorded_without_changing_scope() {
    let (catalog, lib, it, bin, doc) = mixed_fixture_catalog();
    let plan = SelectionSpec::all().select(&catalog).unwrap();
    let env = RunnerEnvironment::cargo_only("cargo-nextest is not installed");
    let routing = route_plan(&plan, RunnerKind::Nextest, &env);

    assert!(!routing.is_runnable());
    assert_eq!(routing.unavailable().len(), 1);
    assert_eq!(routing.unavailable()[0].runner, RunnerKind::Nextest);
    assert_eq!(routing.unavailable()[0].tests.len(), 4);
    assert_eq!(routing.phases().len(), 1);
    assert!(matches!(
        &routing.phases()[0],
        Phase::Doctest {
            runner: RunnerKind::Cargo,
            ..
        }
    ));

    let unavailable_summary = reconcile(
        &plan,
        &routing,
        &[verified_receipt(
            doc.clone(),
            RunnerKind::Cargo,
            0,
            &["crates/core/src/lib.rs - parse (line 12)"],
        )],
        &[completed(
            TestId::new(doc.clone(), "crates/core/src/lib.rs - parse (line 12)").unwrap(),
        )],
        ReconciliationPolicy::default(),
    );
    assert_eq!(unavailable_summary.status(), RunStatus::Incomplete);
    assert!(
        unavailable_summary
            .issues()
            .contains(&ReconciliationIssue::UnavailableRunner {
                runner: RunnerKind::Nextest,
                reason: "cargo-nextest is not installed".to_owned(),
                affected_tests: 4,
            })
    );

    let cargo_routing = route_plan(
        &plan,
        RunnerKind::Cargo,
        &RunnerEnvironment::both_available(),
    );
    let skipped = TestId::new(lib.clone(), "smoke").unwrap();
    let observations: Vec<ObservedTest> = plan
        .selected()
        .iter()
        .cloned()
        .map(|id| {
            if id == skipped {
                ObservedTest {
                    id,
                    outcome: ObservedOutcome::Ignored,
                }
            } else {
                completed(id)
            }
        })
        .collect();
    let receipts = vec![
        verified_receipt_with(
            "proof-1",
            lib,
            RunnerKind::Cargo,
            0,
            &[
                ("parser::parses_valid", NormalizedOutcome::Completed),
                ("smoke", NormalizedOutcome::Ignored),
            ],
        ),
        verified_receipt(it, RunnerKind::Cargo, 0, &["smoke"]),
        verified_receipt(bin, RunnerKind::Cargo, 0, &["smoke"]),
        verified_receipt(
            doc,
            RunnerKind::Cargo,
            0,
            &["crates/core/src/lib.rs - parse (line 12)"],
        ),
    ];

    let skip_summary = reconcile(
        &plan,
        &cargo_routing,
        &receipts,
        &observations,
        ReconciliationPolicy::default(),
    );
    assert_eq!(skip_summary.status(), RunStatus::Incomplete);
    assert_eq!(
        skip_summary.outcome_of(&skipped),
        Some(NormalizedOutcome::Ignored)
    );
    assert!(
        skip_summary
            .issues()
            .contains(&ReconciliationIssue::UnexpectedSkip {
                id: skipped.clone(),
            })
    );

    // `skipped` (`core::lib::smoke`) is active in `mixed_fixture_catalog()`, so `allow_ignored`
    // must NOT authorize skipping it.
    assert!(!plan.is_catalog_ignored(&skipped));
    let active_skip_with_allow = reconcile(
        &plan,
        &cargo_routing,
        &receipts,
        &observations,
        ReconciliationPolicy {
            allow_ignored: true,
        },
    );
    assert_eq!(active_skip_with_allow.status(), RunStatus::Incomplete);
    assert!(
        active_skip_with_allow
            .issues()
            .contains(&ReconciliationIssue::UnexpectedSkip { id: skipped })
    );

    // Positive control: a test genuinely marked `#[ignore]` in the catalog is rejected by
    // default (`allow_ignored: false`) and authorized when `allow_ignored: true`.
    let cat_lib = TargetId::lib("core").unwrap();
    let active_alpha = TestId::new(cat_lib.clone(), "alpha").unwrap();
    let catalog_ignored_case = TestId::new(cat_lib.clone(), "ignored_case").unwrap();
    let mut ignored_builder = CatalogBuilder::default();
    ignored_builder
        .add_entry(CatalogEntry::new(active_alpha.clone()))
        .add_entry(CatalogEntry::ignored(catalog_ignored_case.clone()));
    let ignored_catalog = ignored_builder.build();
    let ignored_plan = SelectionSpec::all()
        .include_ignored(true)
        .select(&ignored_catalog)
        .unwrap();
    assert!(!ignored_plan.is_catalog_ignored(&active_alpha));
    assert!(ignored_plan.is_catalog_ignored(&catalog_ignored_case));
    let ignored_routing = route_plan(
        &ignored_plan,
        RunnerKind::Cargo,
        &RunnerEnvironment::both_available(),
    );
    let ignored_receipts = vec![verified_receipt_with(
        "proof-ign-1",
        cat_lib,
        RunnerKind::Cargo,
        0,
        &[
            ("alpha", NormalizedOutcome::Completed),
            ("ignored_case", NormalizedOutcome::Ignored),
        ],
    )];
    let ignored_observations = vec![
        completed(active_alpha),
        ObservedTest {
            id: catalog_ignored_case.clone(),
            outcome: ObservedOutcome::Ignored,
        },
    ];

    let disallowed_catalog_ignored = reconcile(
        &ignored_plan,
        &ignored_routing,
        &ignored_receipts,
        &ignored_observations,
        ReconciliationPolicy::default(),
    );
    assert_eq!(disallowed_catalog_ignored.status(), RunStatus::Incomplete);
    assert!(
        disallowed_catalog_ignored
            .issues()
            .contains(&ReconciliationIssue::UnexpectedSkip {
                id: catalog_ignored_case,
            })
    );

    let allowed_summary = reconcile(
        &ignored_plan,
        &ignored_routing,
        &ignored_receipts,
        &ignored_observations,
        ReconciliationPolicy {
            allow_ignored: true,
        },
    );
    assert_eq!(allowed_summary.status(), RunStatus::Passed);
    assert_eq!(allowed_summary.counts().completed, 1);
    assert_eq!(allowed_summary.counts().ignored, 1);
    assert!(allowed_summary.issues().is_empty());
}

#[test]
fn failure_is_distinct_from_incomplete_and_contradictory_exits_are_incomplete() {
    let lib = TargetId::lib("core").unwrap();
    let ok = TestId::new(lib.clone(), "ok").unwrap();
    let bad = TestId::new(lib.clone(), "bad").unwrap();

    let mut builder = CatalogBuilder::default();
    builder.add(ok.clone()).add(bad.clone());
    let catalog = builder.build();
    let plan = SelectionSpec::all().select(&catalog).unwrap();
    let routing = route_plan(
        &plan,
        RunnerKind::Cargo,
        &RunnerEnvironment::both_available(),
    );

    let observations = vec![
        completed(ok.clone()),
        ObservedTest {
            id: bad.clone(),
            outcome: ObservedOutcome::Failed {
                message: Some("assertion failed".to_owned()),
            },
        },
    ];

    let failed = reconcile(
        &plan,
        &routing,
        &[verified_receipt_with(
            "proof-1",
            lib.clone(),
            RunnerKind::Cargo,
            101,
            &[
                ("ok", NormalizedOutcome::Completed),
                ("bad", NormalizedOutcome::Failed),
            ],
        )],
        &observations,
        ReconciliationPolicy::default(),
    );
    assert_eq!(failed.status(), RunStatus::Failed);
    assert!(failed.issues().is_empty());
    assert_eq!(failed.counts().failed, 1);
    assert_eq!(failed.outcome_of(&bad), Some(NormalizedOutcome::Failed));

    let zero_with_failure = reconcile(
        &plan,
        &routing,
        &[verified_receipt_with(
            "proof-1",
            lib.clone(),
            RunnerKind::Cargo,
            0,
            &[
                ("ok", NormalizedOutcome::Completed),
                ("bad", NormalizedOutcome::Failed),
            ],
        )],
        &observations,
        ReconciliationPolicy::default(),
    );
    assert_eq!(zero_with_failure.status(), RunStatus::Incomplete);
    assert!(
        zero_with_failure
            .issues()
            .contains(&ReconciliationIssue::ZeroExitWithFailure {
                target: lib.clone(),
            })
    );

    let unexplained_nonzero = reconcile(
        &plan,
        &routing,
        &[verified_receipt(
            lib.clone(),
            RunnerKind::Cargo,
            101,
            &["ok", "bad"],
        )],
        &[completed(ok), completed(bad)],
        ReconciliationPolicy::default(),
    );
    assert_eq!(unexplained_nonzero.status(), RunStatus::Incomplete);
    assert!(
        unexplained_nonzero
            .issues()
            .contains(&ReconciliationIssue::UnexplainedNonZeroExit {
                target: lib,
                exit_code: Some(101),
            })
    );
}

#[test]
fn nextest_parser_separates_filtered_siblings_from_selected_ignored_and_rejects_malformed_summaries()
 {
    let it = TargetId::integration("core", "it").unwrap();
    let sel_smoke = BTreeSet::from(["smoke".to_owned()]);
    let no_ignored = BTreeSet::new();
    let one_ignored = BTreeSet::from(["ignored_sel".to_owned()]);
    let no_siblings = BTreeSet::new();
    let one_sibling = BTreeSet::from(["sibling".to_owned()]);

    // 1. Valid single-test nextest output (plus right-aligned multi-digit progress counter).
    for line in [
        "        PASS [   0.012s] (1/1) core::it smoke\n     Summary [   0.015s] 1 test run: 1 passed, 0 skipped\n",
        "        PASS [   0.012s] ( 1/12) core::it smoke\n     Summary [   0.015s] 1 test run: 1 passed, 0 skipped\n",
    ] {
        let valid = parse_nextest_output(&it, &sel_smoke, &no_ignored, &no_siblings, line);
        assert!(valid.validation_error(&sel_smoke, &no_siblings).is_none());
        assert_eq!(valid.observations.len(), 1);
        assert_eq!(valid.observations[0].id.name(), "smoke");
    }

    // 2. Zero tests executed and only-SKIP runs must be rejected unconditionally.
    let zero = parse_nextest_output(
        &it,
        &sel_smoke,
        &no_ignored,
        &no_siblings,
        "     Summary [   0.001s] 0 tests run: 0 passed, 0 skipped\n",
    );
    assert!(zero.validation_error(&sel_smoke, &no_siblings).is_some());

    let only_skip = parse_nextest_output(
        &it,
        &sel_smoke,
        &BTreeSet::from(["smoke".to_owned()]),
        &no_siblings,
        "        SKIP [   0.001s] (1/1) core::it smoke\n     Summary [   0.002s] 0 tests run: 0 passed, 1 skipped\n",
    );
    assert!(
        only_skip
            .validation_error(&sel_smoke, &no_siblings)
            .is_some()
    );

    // 3. Contradictory raw summary, wrong binary label, count mismatch, and repeated Summary.
    let deceptive_zero_run = parse_nextest_output(
        &it,
        &sel_smoke,
        &no_ignored,
        &no_siblings,
        "        PASS [   0.012s] (1/1) core::it smoke\n     Summary [   0.015s] 0 tests run: 1 passed, 0 skipped\n",
    );
    assert!(
        deceptive_zero_run
            .validation_error(&sel_smoke, &no_siblings)
            .is_some()
    );

    let wrong_bin = parse_nextest_output(
        &it,
        &sel_smoke,
        &no_ignored,
        &no_siblings,
        "        PASS [   0.012s] (1/1) core smoke\n     Summary [   0.015s] 1 test run: 1 passed, 0 skipped\n",
    );
    assert!(wrong_bin.observations.is_empty());
    assert!(
        wrong_bin
            .validation_error(&sel_smoke, &no_siblings)
            .is_some()
    );

    let sel_two = BTreeSet::from(["smoke".to_owned(), "other".to_owned()]);
    let bad_counts = parse_nextest_output(
        &it,
        &sel_two,
        &no_ignored,
        &no_siblings,
        "        PASS [   0.012s] (1/2) core::it smoke\n     Summary [   0.015s] 2 tests run: 2 passed, 0 skipped\n",
    );
    assert!(
        bad_counts
            .validation_error(&sel_two, &no_siblings)
            .is_some()
    );

    let repeated_summary = parse_nextest_output(
        &it,
        &sel_smoke,
        &no_ignored,
        &no_siblings,
        "        PASS [   0.012s] (1/1) core::it smoke\n     Summary [   0.015s] 1 test run: 1 passed, 0 skipped\n     Summary [   0.016s] 1 test run: 1 passed, 0 skipped\n",
    );
    assert!(
        repeated_summary
            .validation_error(&sel_smoke, &no_siblings)
            .is_some()
    );

    // 4. Malformed Summary lines (brackets, run grammar, fractions, signs, trailing words,
    //    duplicates, and truncated summaries omitting Nextest 0.9.155's final `skipped` count).
    for bad_summary in [
        "Summary [] 1 test run: 1 passed, 0 skipped",
        "Summary [bogus] 1 test run: 1 passed, 0 skipped",
        "Summary [   0.015s] 1 test run: bogus",
        "Summary [   0.015s] 1 bogus tests run: 1 passed, 0 skipped",
        "Summary [   0.015s] 1 tests run: 1 passed, 0 skipped",
        "Summary [   0.015s] 2 test run: 2 passed, 0 skipped",
        "Summary [   0.015s] 1/2 tests run: 1 passed, 0 skipped",
        "Summary [   0.015s] 1/abc tests run: 1 passed, 0 skipped",
        "Summary [   0.015s] +1 test run: 1 passed, 0 skipped",
        "Summary [   0.015s] 1 test run: +1 passed, 0 skipped",
        "Summary [   0.015s] 1 test run: 1 passed",
        "Summary [   0.015s] 1 test run: 0 passed, 1 failed",
        "Summary [   1.002s] 1 test run: 0 passed, 1 timed out",
        "Summary [   0.015s] 1 test run: 0 skipped, 1 passed",
        "Summary [   0.015s] 1 test run: 1 passed, 0 skipped, 0 failed",
        "Summary [   0.015s] 1 test run: 1 passed trailing",
        "Summary [   0.015s] 1 test run: 0 passed, 1 timed",
        "Summary [   0.015s] 1 test run: 0 passed, 1 timed bogus",
        "Summary [   0.015s] 1 test run: 0 passed, 1 timed out extra",
        "Summary [   0.015s] 1 test run: 1 passed, 0 passed",
        "Summary [   0.015s] 1 test run: 0 skipped",
        "Summary [   0.015s] 1 test run: 1 passed,",
    ] {
        let stderr = format!("        PASS [   0.012s] (1/1) core::it smoke\n     {bad_summary}\n");
        let parsed = parse_nextest_output(&it, &sel_smoke, &no_ignored, &no_siblings, &stderr);
        assert!(
            parsed.validation_error(&sel_smoke, &no_siblings).is_some(),
            "expected malformed summary rejection for: {bad_summary}"
        );
    }

    // Valid `1 timed out` summary with mandatory trailing `0 skipped` counts as 1 failure.
    let timeout_ok = parse_nextest_output(
        &it,
        &sel_smoke,
        &no_ignored,
        &no_siblings,
        "     TIMEOUT [   1.001s] (1/1) core::it smoke\n     Summary [   1.002s] 1 test run: 0 passed, 1 timed out, 0 skipped\n",
    );
    assert!(
        timeout_ok
            .validation_error(&sel_smoke, &no_siblings)
            .is_none()
    );
    assert_eq!(timeout_ok.observed_failed, 1);

    // 5. Filtered-out sibling SKIP (both omitted and `--status-level=all` explicit SKIP) is
    //    separated from selected ignored tests without polluting `observations` or accepting
    //    arbitrary `skipped` counts.
    for filtered_stderr in [
        "        PASS [   0.012s] (1/1) core::it smoke\n     Summary [   0.015s] 1 test run: 1 passed, 1 skipped\n",
        "        PASS [   0.012s] (1/1) core::it smoke\n        SKIP [          ] core::it sibling\n     Summary [   0.015s] 1 test run: 1 passed, 1 skipped\n",
    ] {
        let parsed =
            parse_nextest_output(&it, &sel_smoke, &no_ignored, &one_sibling, filtered_stderr);
        assert!(parsed.validation_error(&sel_smoke, &one_sibling).is_none());
        assert_eq!(parsed.observations.len(), 1);
        assert_eq!(parsed.observations[0].id.name(), "smoke");
        assert_eq!(parsed.observed_selected_skipped, 0);
    }

    // Selected catalog-ignored test + filtered-out sibling together: ONLY the genuinely
    // catalog-ignored selected test enters `observations` as `ObservedOutcome::Ignored`.
    let sel_active_and_ignored = BTreeSet::from(["smoke".to_owned(), "ignored_sel".to_owned()]);
    let both_skips = parse_nextest_output(
        &it,
        &sel_active_and_ignored,
        &one_ignored,
        &one_sibling,
        concat!(
            "        PASS [   0.012s] (1/1) core::it smoke\n",
            "        SKIP [          ] core::it ignored_sel\n",
            "        SKIP [          ] core::it sibling\n",
            "     Summary [   0.015s] 1 test run: 1 passed, 2 skipped\n",
        ),
    );
    assert!(
        both_skips
            .validation_error(&sel_active_and_ignored, &one_sibling)
            .is_none()
    );
    assert_eq!(both_skips.observed_selected_skipped, 1);
    assert_eq!(both_skips.observed_filtered_skipped, 1);
    assert_eq!(
        both_skips.observations,
        vec![
            ObservedTest {
                id: TestId::new(it.clone(), "smoke").unwrap(),
                outcome: ObservedOutcome::Completed,
            },
            ObservedTest {
                id: TestId::new(it.clone(), "ignored_sel").unwrap(),
                outcome: ObservedOutcome::Ignored,
            },
        ]
    );

    // Filtered sibling SKIP must never mask a missing selected test.
    let masked_missing = parse_nextest_output(
        &it,
        &sel_active_and_ignored,
        &one_ignored,
        &one_sibling,
        concat!(
            "        PASS [   0.012s] (1/1) core::it smoke\n",
            "        SKIP [          ] core::it sibling\n",
            "     Summary [   0.015s] 1 test run: 1 passed, 1 skipped\n",
        ),
    );
    assert!(
        masked_missing
            .validation_error(&sel_active_and_ignored, &one_sibling)
            .is_some()
    );

    // Arbitrary skipped counts and unknown SKIP identities must be rejected.
    let arbitrary_no_siblings = parse_nextest_output(
        &it,
        &sel_smoke,
        &no_ignored,
        &no_siblings,
        "        PASS [   0.012s] (1/1) core::it smoke\n     Summary [   0.015s] 1 test run: 1 passed, 1 skipped\n",
    );
    assert!(
        arbitrary_no_siblings
            .validation_error(&sel_smoke, &no_siblings)
            .is_some()
    );

    for bad_skipped in [2u64, 99u64] {
        let stderr = format!(
            "        PASS [   0.012s] (1/1) core::it smoke\n     Summary [   0.015s] 1 test run: 1 passed, {bad_skipped} skipped\n"
        );
        let arbitrary = parse_nextest_output(&it, &sel_smoke, &no_ignored, &one_sibling, &stderr);
        assert!(
            arbitrary
                .validation_error(&sel_smoke, &one_sibling)
                .is_some(),
            "expected arbitrary skipped={bad_skipped} rejection"
        );
    }

    let unknown_skip = parse_nextest_output(
        &it,
        &sel_smoke,
        &no_ignored,
        &one_sibling,
        concat!(
            "        PASS [   0.012s] (1/1) core::it smoke\n",
            "        SKIP [          ] core::it ghost_case\n",
            "     Summary [   0.015s] 1 test run: 1 passed, 1 skipped\n",
        ),
    );
    assert!(
        unknown_skip
            .validation_error(&sel_smoke, &one_sibling)
            .is_some()
    );
}

#[test]
fn filtered_active_test_skip_is_rejected_under_allow_ignored_live_and_on_reconstruction() {
    let it = TargetId::integration("core", "it").unwrap();
    let alpha = TestId::new(it.clone(), "alpha").unwrap();
    let smoke = TestId::new(it.clone(), "smoke").unwrap();

    // Both `alpha` and `smoke` are active (not marked `#[ignore]`) in the catalog.
    let mut builder = CatalogBuilder::default();
    builder.add(alpha.clone()).add(smoke.clone());
    let catalog = builder.build();
    let plan = SelectionSpec::all().select(&catalog).unwrap();
    assert_eq!(plan.selected(), &[alpha.clone(), smoke.clone()]);
    assert!(plan.catalog_ignored().is_empty());

    let selected_names = BTreeSet::from(["alpha".to_owned(), "smoke".to_owned()]);
    let no_ignored = BTreeSet::new();
    let no_siblings = BTreeSet::new();
    let parsed = parse_nextest_output(
        &it,
        &selected_names,
        &no_ignored,
        &no_siblings,
        concat!(
            "        PASS [   0.012s] (1/1) core::it alpha\n",
            "        SKIP [          ] core::it smoke\n",
            "     Summary [   0.015s] 1 test run: 1 passed, 1 skipped\n",
        ),
    );
    let err = parsed
        .validation_error(&selected_names, &no_siblings)
        .expect("SKIP of active non-ignored test must fail validation");
    assert!(err.contains("active non-ignored test 'smoke'"), "err={err}");
    // Never convert `SKIP` of a filtered active test into `ObservedOutcome::Ignored`.
    assert_eq!(parsed.observed_selected_skipped, 0);
    assert_eq!(parsed.observations, vec![completed(alpha.clone())]);

    let routing = route_plan(
        &plan,
        RunnerKind::Nextest,
        &RunnerEnvironment::both_available(),
    );
    let allow_policy = ReconciliationPolicy {
        allow_ignored: true,
    };
    let live_summary = reconcile(
        &plan,
        &routing,
        &[TargetReceipt {
            target: it.clone(),
            runner: RunnerKind::Nextest,
            exit_code: Some(0),
            completion: CompletionProof::missing(err),
        }],
        &parsed.observations,
        allow_policy,
    );
    assert_eq!(live_summary.status(), RunStatus::Incomplete);
    assert_eq!(live_summary.counts().ignored, 0);
    assert_eq!(live_summary.counts().missing, 1);
    assert!(
        live_summary
            .issues()
            .contains(&ReconciliationIssue::MissingTest {
                id: smoke.clone(),
                exit_code: Some(0),
            })
    );

    // Even if `ObservedOutcome::Ignored` is presented directly for active `smoke` with
    // `allow_ignored: true`, reconciliation still rejects it with `UnexpectedSkip`.
    let forged_ignored_summary = reconcile(
        &plan,
        &routing,
        &[verified_receipt_with(
            "proof-forged-ign",
            it,
            RunnerKind::Nextest,
            0,
            &[
                ("alpha", NormalizedOutcome::Completed),
                ("smoke", NormalizedOutcome::Ignored),
            ],
        )],
        &[
            completed(alpha),
            ObservedTest {
                id: smoke.clone(),
                outcome: ObservedOutcome::Ignored,
            },
        ],
        allow_policy,
    );
    assert_eq!(forged_ignored_summary.status(), RunStatus::Incomplete);
    assert!(
        forged_ignored_summary
            .issues()
            .contains(&ReconciliationIssue::UnexpectedSkip { id: smoke })
    );
}

#[test]
fn discovery_rejects_duplicate_target_artifacts_and_empty_executables() {
    let members = BTreeMap::from([
        ("path+file:///ws/alpha#0.1.0".to_owned(), "alpha".to_owned()),
        ("path+file:///ws/beta#0.1.0".to_owned(), "beta".to_owned()),
    ]);
    let clean_stdout = concat!(
        r#"{"reason":"compiler-artifact","package_id":"path+file:///ws/alpha#0.1.0","profile":{"test":true},"target":{"kind":["lib"],"name":"alpha","doctest":true},"executable":"/ws/target/alpha-lib","fresh":true}"#,
        "\n",
        r#"{"reason":"compiler-artifact","package_id":"path+file:///ws/alpha#0.1.0","profile":{"test":true},"target":{"kind":["test"],"name":"it","doctest":false},"executable":"/ws/target/alpha-it","fresh":true}"#,
        "\n",
        r#"{"reason":"compiler-artifact","package_id":"path+file:///ws/beta#0.1.0","profile":{"test":true},"target":{"kind":["lib"],"name":"beta","doctest":false},"executable":"/ws/target/beta-lib","fresh":false}"#,
        "\n",
    );
    let discovered = parse_compiled_targets(clean_stdout, &members).expect("unique targets parse");
    assert_eq!(discovered.len(), 3);

    // Duplicate target artifact with distinct executable must fail closed.
    let dup_distinct = format!(
        "{clean_stdout}{}\n",
        r#"{"reason":"compiler-artifact","package_id":"path+file:///ws/alpha#0.1.0","profile":{"test":true},"target":{"kind":["lib"],"name":"alpha","doctest":true},"executable":"/ws/target/alpha-lib-2","fresh":false}"#
    );
    assert!(matches!(
        parse_compiled_targets(&dup_distinct, &members),
        Err(DiscoveryError::MalformedOutput { detail }) if detail.contains("duplicate compiler-artifact")
    ));

    // Duplicate target artifact repeating the same executable must also fail closed.
    let dup_same = format!(
        "{clean_stdout}{}\n",
        r#"{"reason":"compiler-artifact","package_id":"path+file:///ws/alpha#0.1.0","profile":{"test":true},"target":{"kind":["lib"],"name":"alpha","doctest":true},"executable":"/ws/target/alpha-lib","fresh":true}"#
    );
    assert!(matches!(
        parse_compiled_targets(&dup_same, &members),
        Err(DiscoveryError::MalformedOutput { detail }) if detail.contains("duplicate compiler-artifact")
    ));
    assert!(extract_target_artifact(&dup_same, &TargetId::lib("alpha").unwrap()).is_none());

    // Empty executable path must fail closed.
    let empty_exe = r#"{"reason":"compiler-artifact","package_id":"path+file:///ws/alpha#0.1.0","profile":{"test":true},"target":{"kind":["lib"],"name":"alpha","doctest":true},"executable":"   ","fresh":true}"#;
    assert!(matches!(
        parse_compiled_targets(empty_exe, &members),
        Err(DiscoveryError::MalformedOutput { detail }) if detail.contains("empty test executable")
    ));
}

#[test]
fn persisted_supervisor_only_receipt_is_never_inferred_as_nextest_or_cargo() {
    use std::process::Command;

    use crate::build::process::{CancellationToken, ProcessPolicy};
    use crate::cache::completion::{
        ArtifactRecord, CompletionTracker, ExpectedTarget, InvocationId, ReceiptStore,
        run_bound_target,
    };

    let lib = TargetId::lib("core").unwrap();
    let smoke = TestId::new(lib.clone(), "smoke").unwrap();
    let mut builder = CatalogBuilder::default();
    builder.add(smoke);
    let catalog = builder.build();
    let plan = SelectionSpec::all().select(&catalog).unwrap();

    // Empty certified_outcomes in a proof must fail `validate_target_proof` even with empty observations.
    let nextest_routing = route_plan(
        &plan,
        RunnerKind::Nextest,
        &RunnerEnvironment::both_available(),
    );
    let empty_proof_receipt = TargetReceipt {
        target: lib.clone(),
        runner: RunnerKind::Nextest,
        exit_code: Some(0),
        completion: CompletionProof::verified_execution(
            "empty-proof".to_owned(),
            lib.clone(),
            RunnerKind::Nextest,
            Some(PathBuf::from("/fake/bin/core")),
            Some(0),
            BTreeMap::new(),
            true,
        ),
    };
    let empty_summary = reconcile(
        &plan,
        &nextest_routing,
        &[empty_proof_receipt],
        &[],
        ReconciliationPolicy::default(),
    );
    assert_eq!(empty_summary.status(), RunStatus::Incomplete);
    assert!(empty_summary.issues().iter().any(|issue| matches!(
        issue,
        ReconciliationIssue::MissingCompletionProof { target, .. } if target == &lib
    )));

    // Persist a real `supervisor_only` receipt (no harness origin, empty batches) to ReceiptStore
    // and confirm neither Nextest nor Cargo accepts it after reload.
    let temp_dir = std::env::temp_dir().join(format!(
        "ruvek-sup-only-receipt-{}-{}",
        std::process::id(),
        line!()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let store = ReceiptStore::new(&temp_dir);
    let inv = InvocationId::new("inv-sup-only").unwrap();
    let ct = lib.to_completion_target();
    let exe = std::env::current_exe().unwrap();

    let mut tracker = CompletionTracker::new(
        inv.clone(),
        [ExpectedTarget::supervisor_only(ct.clone()).with_require_artifact(true)],
    )
    .unwrap();
    tracker
        .record_artifact(
            &inv,
            ArtifactRecord::new(ct.clone(), Some(exe.clone()), true, false),
        )
        .unwrap();
    tracker.record_supervisor_start(&inv, &ct).unwrap();
    let mut cmd = Command::new(&exe);
    cmd.arg("--help");
    let bound = run_bound_target(
        inv.clone(),
        ct.clone(),
        cmd,
        &ProcessPolicy::new(),
        &CancellationToken::new(),
    )
    .unwrap();
    tracker.record_supervisor_outcome(&ct, &bound).unwrap();
    let committed = tracker.commit(&store).unwrap();
    let loaded = ReceiptStore::new(&temp_dir)
        .read(&inv)
        .unwrap()
        .expect("persisted receipt");
    assert_eq!(loaded, committed);
    assert_eq!(loaded.targets()[&ct].harness_kind(), None);
    assert!(loaded.targets()[&ct].batch_targets().is_empty());

    assert!(
        !CompletionProof::from_completion_receipt(&loaded, &lib, RunnerKind::Nextest).is_verified()
    );
    assert!(
        !CompletionProof::from_completion_receipt(&loaded, &lib, RunnerKind::Cargo).is_verified()
    );

    let persisted_reconcile = reconcile_completion_receipt(
        &plan,
        &nextest_routing,
        &loaded,
        ReconciliationPolicy::default(),
    );
    assert_eq!(persisted_reconcile.status(), RunStatus::Incomplete);
    assert!(persisted_reconcile.issues().iter().any(|issue| matches!(
        issue,
        ReconciliationIssue::MissingCompletionProof { target, .. } if target == &lib
    )));

    // Legacy `ruvek-completion-receipt-v1` files (1-column `passed`, no `harness` line) remain
    // readable via `ReceiptStore::read` with `harness_kind() == None`, and are explicitly
    // rejected during runner reconciliation instead of silently inferring Cargo or Nextest.
    let hex = |s: &str| -> String { s.bytes().map(|b| format!("{b:02x}")).collect() };
    let v1_inv = InvocationId::new("inv-legacy-v1").unwrap();
    let exe_hex = hex(&exe.to_string_lossy());
    let ct_label_hex = hex(&ct.to_string());
    let v1_payload = format!(
        concat!(
            "ruvek-completion-receipt-v1\n",
            "invocation\t{}\n",
            "summary\t1\t1\t1\t1\t0\t0\t0\n",
            "target_count\t1\n",
            "target\t{}\tlib\t{}\t0\t1\t1\t1\t1\t0\t0\t0\n",
            "target_req\t1\t1\t0\t1\t1\n",
            "artifact\t{}\t1\t0\n",
            "batch_target\t{}\n",
            "expected\t{}\n",
            "passed\t{}\n",
            "END\n",
        ),
        hex(v1_inv.as_str()),
        hex("core"),
        hex("core"),
        exe_hex,
        ct_label_hex,
        hex("smoke"),
        hex("smoke"),
    );
    std::fs::write(store.receipt_path(&v1_inv), v1_payload).unwrap();
    let v1_loaded = ReceiptStore::new(&temp_dir)
        .read(&v1_inv)
        .expect("legacy v1 receipt decodes without breaking read")
        .expect("legacy v1 receipt present");
    let _ = std::fs::remove_dir_all(&temp_dir);
    assert_eq!(v1_loaded.targets()[&ct].harness_kind(), None);
    assert_eq!(
        v1_loaded.targets()[&ct].completed_tests(),
        &BTreeSet::from(["smoke".to_owned()])
    );
    let nextest_v1_proof =
        CompletionProof::from_completion_receipt(&v1_loaded, &lib, RunnerKind::Nextest);
    let cargo_v1_proof =
        CompletionProof::from_completion_receipt(&v1_loaded, &lib, RunnerKind::Cargo);
    assert!(!nextest_v1_proof.is_verified());
    assert!(!cargo_v1_proof.is_verified());
    assert!(
        cargo_v1_proof
            .missing_reason()
            .is_some_and(|r| r.contains("no recorded test harness origin"))
    );
    let cargo_routing = route_plan(
        &plan,
        RunnerKind::Cargo,
        &RunnerEnvironment::both_available(),
    );
    for r_plan in [&nextest_routing, &cargo_routing] {
        let v1_summary = reconcile_completion_receipt(
            &plan,
            r_plan,
            &v1_loaded,
            ReconciliationPolicy::default(),
        );
        assert_eq!(v1_summary.status(), RunStatus::Incomplete);
        assert!(v1_summary.issues().iter().any(|issue| matches!(
            issue,
            ReconciliationIssue::MissingCompletionProof { target, .. } if target == &lib
        )));
    }
}

#[test]
fn artifact_extraction_scopes_by_package_and_target_and_rejects_ambiguity() {
    let alpha_lib = TargetId::lib("alpha").unwrap();
    let stdout = concat!(
        r#"{"reason":"compiler-artifact","package_id":"path+file:///ws/beta#0.1.0","profile":{"test":true},"target":{"kind":["lib"],"name":"beta","doctest":true},"executable":"/ws/target/beta-1","fresh":true}"#,
        "\n",
        r#"{"reason":"compiler-artifact","package_id":"path+file:///ws/alpha#0.1.0","profile":{"test":true},"target":{"kind":["lib"],"name":"alpha","doctest":true},"executable":"/ws/target/alpha-1","fresh":true}"#,
        "\n",
    );
    let extracted = extract_target_artifact(stdout, &alpha_lib).expect("unique alpha lib");
    assert_eq!(
        extracted.executable(),
        Some(std::path::Path::new("/ws/target/alpha-1"))
    );

    let ambiguous = format!(
        "{stdout}{}\n",
        r#"{"reason":"compiler-artifact","package_id":"path+file:///ws/alpha#0.1.0","profile":{"test":true},"target":{"kind":["lib"],"name":"alpha","doctest":true},"executable":"/ws/target/alpha-2","fresh":false}"#
    );
    assert!(extract_target_artifact(&ambiguous, &alpha_lib).is_none());

    // Whitespace-free doctest filter synthesis avoids rustdoc `--test-args` word splitting.
    let add_doc = "src/lib.rs - add (line 3)".to_owned();
    let sub_doc = "src/lib.rs - sub (line 12)".to_owned();
    assert_eq!(
        build_doctest_filter_args(
            &BTreeSet::from([add_doc.clone(), sub_doc.clone()]),
            &BTreeSet::new(),
        )
        .unwrap(),
        Vec::<String>::new()
    );
    let partial_args =
        build_doctest_filter_args(&BTreeSet::from([add_doc]), &BTreeSet::from([sub_doc])).unwrap();
    assert!(!partial_args.is_empty());
    assert!(
        partial_args
            .iter()
            .all(|arg| !arg.chars().any(char::is_whitespace))
    );
    let suffix_line_args = build_doctest_filter_args(
        &BTreeSet::from(["src/lib.rs - add (line 112)".to_owned()]),
        &BTreeSet::from(["src/lib.rs - add (line 12)".to_owned()]),
    )
    .unwrap();
    assert_eq!(suffix_line_args, vec!["112)".to_owned()]);
}

#[test]
fn catalog_distinguishes_ignored_tests_and_explicit_requests_reconcile_both() {
    let lib = TargetId::lib("core").unwrap();
    let mut builder = CatalogBuilder::default();
    builder
        .add_libtest_listing_with_ignored(
            &lib,
            "alpha: test\nskipped_unit: test\n",
            "skipped_unit: test\n",
        )
        .unwrap();
    let catalog = builder.build();
    let alpha = TestId::new(lib.clone(), "alpha").unwrap();
    let skipped = TestId::new(lib, "skipped_unit").unwrap();

    assert!(!catalog.get(&alpha).unwrap().ignored);
    assert!(catalog.get(&skipped).unwrap().ignored);

    // Default wildcard selection excludes `#[ignore]` tests.
    let default_plan = SelectionSpec::all().select(&catalog).unwrap();
    assert_eq!(default_plan.selected(), std::slice::from_ref(&alpha));
    assert_eq!(default_plan.excluded(), std::slice::from_ref(&skipped));
    assert!(default_plan.catalog_ignored().is_empty());

    // Explicitly requesting both active and ignored tests keeps BOTH in `selected` for reconciliation
    // while recording only `skipped` in `catalog_ignored`.
    let explicit_both = SelectionSpec::all()
        .with_tests([alpha.clone(), skipped.clone()])
        .select(&catalog)
        .unwrap();
    assert_eq!(explicit_both.selected(), &[alpha.clone(), skipped.clone()]);
    assert!(explicit_both.missing_requested().is_empty());
    assert_eq!(
        explicit_both.catalog_ignored(),
        &BTreeSet::from([skipped.clone()])
    );

    let with_ignored = SelectionSpec::all()
        .include_ignored(true)
        .select(&catalog)
        .unwrap();
    assert!(with_ignored.is_catalog_ignored(&skipped));
    assert!(!with_ignored.is_catalog_ignored(&alpha));
    assert_eq!(with_ignored.selected(), &[alpha, skipped]);
}

#[test]
fn binary_ids_doctest_paths_and_empty_package_selections_are_validated() {
    for raw in [
        "my-app::",
        "::my-app",
        "solo::it::extra",
        "solo::weird/x",
        "solo::bin/",
        "solo::bin/a b",
        "so lo",
        "-bad",
    ] {
        assert!(TargetId::parse_binary_id(raw).is_err(), "{raw}");
    }

    assert_eq!(
        TargetId::parse_binary_id("solo::bin/solo-cli").unwrap(),
        TargetId::new("solo", TargetKind::Bin("solo-cli".to_owned())).unwrap()
    );
    assert_eq!(
        TargetId::parse_binary_id("solo::example/demo").unwrap(),
        TargetId::new("solo", TargetKind::Example("demo".to_owned())).unwrap()
    );
    assert_eq!(
        TargetId::parse_binary_id("solo::bench/speed").unwrap(),
        TargetId::new("solo", TargetKind::Bench("speed".to_owned())).unwrap()
    );
    assert_eq!(
        TargetId::parse_binary_id("my-app::it").unwrap(),
        TargetId::integration("my-app", "it").unwrap()
    );
    assert_eq!(
        TargetId::parse_binary_id("my-app::doctest").unwrap(),
        TargetId::doctest("my-app").unwrap()
    );

    assert_eq!(
        parse_doctest_path("crates/solo/src/lib.rs - parse (line 3)"),
        Some("crates/solo/src/lib.rs")
    );
    for unsafe_path in [
        "/abs/src/lib.rs - x (line 1)",
        "../other/src/lib.rs - x (line 1)",
        "crates//src/lib.rs - x (line 1)",
        "not_a_doctest",
    ] {
        assert_eq!(parse_doctest_path(unsafe_path), None, "{unsafe_path}");
    }

    assert_eq!(
        SelectionSpec::all().with_packages(std::iter::empty::<&str>()),
        Err(SelectionError::EmptyPackageSelection)
    );
}

#[test]
fn shard_contract_aligns_with_junit_qualified_case_ids() {
    let (catalog, lib, it, bin, doc) = mixed_fixture_catalog();
    let plan = SelectionSpec::all().select(&catalog).unwrap();
    let routing = route_plan(
        &plan,
        RunnerKind::Nextest,
        &RunnerEnvironment::both_available(),
    );

    let non_doctest_ids = plan.expected_shard_ids(false);
    assert_eq!(
        non_doctest_ids,
        vec![
            "core::lib::parser::parses_valid",
            "core::lib::smoke",
            "core::bin/cli::smoke",
            "core::test/it::smoke",
        ]
    );

    let with_classname = TestId::new(lib.clone(), "one")
        .unwrap()
        .junit_qualified_id(Some("alpha"));
    assert_eq!(with_classname, "core::lib::alpha::one");

    let shards = plan.shard_expectations(&routing);
    assert_eq!(
        shards,
        vec![
            ShardExpectation {
                shard_key: "core::lib".to_owned(),
                target: lib,
                runner: RunnerKind::Nextest,
                expected_ids: vec![
                    "core::lib::parser::parses_valid".to_owned(),
                    "core::lib::smoke".to_owned(),
                ],
            },
            ShardExpectation {
                shard_key: "core::bin/cli".to_owned(),
                target: bin,
                runner: RunnerKind::Nextest,
                expected_ids: vec!["core::bin/cli::smoke".to_owned()],
            },
            ShardExpectation {
                shard_key: "core::test/it".to_owned(),
                target: it,
                runner: RunnerKind::Nextest,
                expected_ids: vec!["core::test/it::smoke".to_owned()],
            },
            ShardExpectation {
                shard_key: "core::doctest".to_owned(),
                target: doc,
                runner: RunnerKind::Cargo,
                expected_ids: vec![
                    "core::doctest::crates/core/src/lib.rs - parse (line 12)".to_owned(),
                ],
            },
        ]
    );
}
