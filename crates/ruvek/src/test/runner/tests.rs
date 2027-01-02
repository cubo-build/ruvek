// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::path::PathBuf;

use super::discover::extract_target_artifact;
use super::execute::parse_nextest_output;
use super::{
    CatalogBuilder, CompletionProof, NormalizedOutcome, ObservedOutcome, ObservedTest,
    OutcomeCounts, Phase, ReconciliationIssue, ReconciliationPolicy, RunStatus, RunnerEnvironment,
    RunnerKind, SelectionError, SelectionSpec, ShardExpectation, TargetId, TargetKind,
    TargetReceipt, TestCatalog, TestId, parse_doctest_path, reconcile, route_plan,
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
    assert_eq!(catalog.duplicates(), &[lib_smoke.clone()]);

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
            .contains(&ReconciliationIssue::UnexpectedSkip { id: skipped })
    );

    let allowed_summary = reconcile(
        &plan,
        &cargo_routing,
        &receipts,
        &observations,
        ReconciliationPolicy {
            allow_ignored: true,
        },
    );
    assert_eq!(allowed_summary.status(), RunStatus::Passed);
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
fn nextest_parser_validates_binary_raw_counts_only_skip_and_zero_executed() {
    let it = TargetId::integration("core", "it").unwrap();

    // Valid nextest output for `core::it`.
    let valid = parse_nextest_output(
        &it,
        "        PASS [   0.012s] (1/1) core::it smoke\n     Summary [   0.015s] 1 test run: 1 passed, 0 skipped\n",
    );
    assert!(valid.validation_error(1).is_none());
    assert_eq!(valid.observations.len(), 1);
    assert_eq!(valid.observations[0].id.name(), "smoke");

    // Zero tests executed must be rejected unconditionally.
    let zero = parse_nextest_output(
        &it,
        "     Summary [   0.001s] 0 tests run: 0 passed, 0 skipped\n",
    );
    assert!(zero.validation_error(1).is_some());

    // Only SKIP (0 executed, 1 skipped) must also be rejected (no exception).
    let only_skip = parse_nextest_output(
        &it,
        "        SKIP [   0.001s] (1/1) core::it smoke\n     Summary [   0.002s] 0 tests run: 0 passed, 1 skipped\n",
    );
    assert!(only_skip.validation_error(1).is_some());

    // Contradictory raw summary `0 tests run: 1 passed` must be rejected (no max-clamping).
    let deceptive_zero_run = parse_nextest_output(
        &it,
        "        PASS [   0.012s] (1/1) core::it smoke\n     Summary [   0.015s] 0 tests run: 1 passed, 0 skipped\n",
    );
    assert!(deceptive_zero_run.validation_error(1).is_some());

    // Mismatched binary label (`core` lib instead of `core::it`) must be rejected.
    let wrong_bin = parse_nextest_output(
        &it,
        "        PASS [   0.012s] (1/1) core smoke\n     Summary [   0.015s] 1 test run: 1 passed, 0 skipped\n",
    );
    assert!(wrong_bin.observations.is_empty());
    assert!(wrong_bin.validation_error(1).is_some());

    // Summary count disagreement must be rejected.
    let bad_counts = parse_nextest_output(
        &it,
        "        PASS [   0.012s] (1/2) core::it smoke\n     Summary [   0.015s] 2 tests run: 2 passed, 0 skipped\n",
    );
    assert!(bad_counts.validation_error(2).is_some());

    // Repeated Summary lines must be rejected.
    let repeated_summary = parse_nextest_output(
        &it,
        "        PASS [   0.012s] (1/1) core::it smoke\n     Summary [   0.015s] 1 test run: 1 passed, 0 skipped\n     Summary [   0.016s] 1 test run: 1 passed, 0 skipped\n",
    );
    assert!(repeated_summary.validation_error(1).is_some());

    // Malformed Summary line must be rejected.
    let malformed_summary = parse_nextest_output(
        &it,
        "        PASS [   0.012s] (1/1) core::it smoke\n     Summary [   0.015s] 1 test run: bogus\n",
    );
    assert!(malformed_summary.validation_error(1).is_some());

    // Partial selection with a filtered-out sibling (nextest omits SKIP line by default)
    // remains valid when every expected test ran and was observed.
    let filtered_sibling = parse_nextest_output(
        &it,
        "        PASS [   0.012s] (1/1) core::it smoke\n     Summary [   0.015s] 1 test run: 1 passed, 1 skipped\n",
    );
    assert!(filtered_sibling.validation_error(1).is_none());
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
    assert_eq!(default_plan.selected(), &[alpha.clone()]);
    assert_eq!(default_plan.excluded(), &[skipped.clone()]);

    // Explicitly requesting both active and ignored tests keeps BOTH in `selected` for reconciliation.
    let explicit_both = SelectionSpec::all()
        .with_tests([alpha.clone(), skipped.clone()])
        .select(&catalog)
        .unwrap();
    assert_eq!(explicit_both.selected(), &[alpha.clone(), skipped.clone()]);
    assert!(explicit_both.missing_requested().is_empty());

    let with_ignored = SelectionSpec::all()
        .include_ignored(true)
        .select(&catalog)
        .unwrap();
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
