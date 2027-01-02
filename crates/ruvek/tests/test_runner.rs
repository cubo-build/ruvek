// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "cache")]

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ruvek::build::process::{CancellationToken, ProcessPolicy};
use ruvek::cache::completion::InvocationId;
use ruvek::test::runner::{
    CompletionProof, ExecutionOptions, NormalizedOutcome, ObservedOutcome, ObservedTest, Phase,
    ReconciliationIssue, ReconciliationPolicy, RunStatus, RunnerAvailability, RunnerEnvironment,
    RunnerKind, SelectionSpec, TargetId, TargetReceipt, TestId, discover_catalog, execute_plan,
    reconcile,
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempFixture {
    root: PathBuf,
    target_dir: PathBuf,
}

impl TempFixture {
    fn new(label: &str, include_ignored_unit: bool) -> Self {
        let base = env::temp_dir();
        let root = loop {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!(
                "ruvek-test-runner-{label}-{}-{seq}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => break path,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!(
                    "failed to create temp fixture '{}': {error}",
                    path.display()
                ),
            }
        };

        let target_dir = root.join("target");
        fs::create_dir_all(root.join("src")).expect("create src dir");
        fs::create_dir_all(root.join("tests")).expect("create tests dir");

        fs::write(
            root.join("Cargo.toml"),
            r#"[package]
name = "fixture_pkg"
version = "0.1.0"
edition = "2024"
publish = false
"#,
        )
        .expect("write Cargo.toml");

        let ignored_block = if include_ignored_unit {
            r#"
    #[test]
    #[ignore = "intentional skip regression"]
    fn skipped_unit() {
        assert_eq!(add(2, 2), 4);
    }
"#
        } else {
            ""
        };

        fs::write(
            root.join("src/lib.rs"),
            format!(
                r#"/// Adds two numbers.
///
/// ```
/// assert_eq!(fixture_pkg::add(2, 3), 5);
/// ```
pub fn add(a: i32, b: i32) -> i32 {{
    a + b
}}

/// Subtracts two numbers.
///
/// ```
/// assert_eq!(fixture_pkg::sub(5, 2), 3);
/// ```
pub fn sub(a: i32, b: i32) -> i32 {{
    a - b
}}

#[cfg(test)]
mod tests {{
    use super::{{add, sub}};

    #[test]
    fn alpha() {{
        assert_eq!(add(1, 1), 2);
    }}

    #[test]
    fn smoke() {{
        assert_eq!(sub(2, 2), 0);
    }}
{ignored_block}}}
"#
            ),
        )
        .expect("write src/lib.rs");

        fs::write(
            root.join("src/main.rs"),
            r#"fn main() {
    let _ = fixture_pkg::add(1, 2);
}

#[cfg(test)]
mod tests {
    #[test]
    fn smoke() {
        assert_eq!(fixture_pkg::add(3, 4), 7);
    }
}
"#,
        )
        .expect("write src/main.rs");

        fs::write(
            root.join("tests/it.rs"),
            r#"#[test]
fn beta() {
    assert_eq!(fixture_pkg::add(10, 5), 15);
}

#[test]
fn smoke() {
    assert_eq!(fixture_pkg::add(2, 2), 4);
}
"#,
        )
        .expect("write tests/it.rs");

        Self { root, target_dir }
    }

    fn root(&self) -> &Path {
        &self.root
    }

    fn target_dir(&self) -> &Path {
        &self.target_dir
    }
}

impl Drop for TempFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn inv(id: &str) -> InvocationId {
    InvocationId::new(id).expect("non-empty invocation id")
}

fn policy() -> ProcessPolicy {
    ProcessPolicy::new().with_max_output_bytes(4 * 1024 * 1024)
}

#[test]
fn control_partial_selection_two_doctests_homonym_total_filter_and_nextest() {
    let fixture = TempFixture::new("control-partial-negative", false);
    let cancel = CancellationToken::new();
    let cargo = Path::new("cargo");
    let catalog = discover_catalog(
        fixture.root(),
        cargo,
        Some(fixture.target_dir()),
        &policy(),
        &cancel,
    )
    .expect("discover mixed fixture catalog");

    let lib = TargetId::lib("fixture_pkg").unwrap();
    let bin = TargetId::bin("fixture_pkg", "fixture_pkg").unwrap();
    let it = TargetId::integration("fixture_pkg", "it").unwrap();
    let doc = TargetId::doctest("fixture_pkg").unwrap();

    let lib_alpha = TestId::new(lib.clone(), "tests::alpha").unwrap();
    let lib_smoke = TestId::new(lib.clone(), "tests::smoke").unwrap();
    let bin_smoke = TestId::new(bin.clone(), "tests::smoke").unwrap();
    let it_smoke = TestId::new(it.clone(), "smoke").unwrap();
    let it_beta = TestId::new(it.clone(), "beta").unwrap();
    let doctests: Vec<TestId> = catalog
        .ids()
        .filter(|id| id.target() == &doc)
        .cloned()
        .collect();

    // Homonymous `smoke` tests across lib, bin, and integration targets remain distinct,
    // and both doctests (`add` and `sub`) are discovered explicitly.
    assert!(catalog.contains(&lib_alpha));
    assert!(catalog.contains(&lib_smoke));
    assert!(catalog.contains(&bin_smoke));
    assert!(catalog.contains(&it_smoke));
    assert!(catalog.contains(&it_beta));
    assert_eq!(doctests.len(), 2, "expected two doctests in catalog");
    assert_eq!(catalog.len(), 7);
    assert!(catalog.duplicates().is_empty());

    let env = RunnerEnvironment::both_available();
    let full_plan = SelectionSpec::all().select(&catalog).unwrap();

    // 1. Control run: all 7 mixed tests (lib, bin, integration, 2 doctests) pass with #25 receipts.
    let mut control_opts = ExecutionOptions::new(fixture.root(), inv("control-1"));
    control_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    control_opts.runner = RunnerKind::Cargo;
    let control = execute_plan(&full_plan, &env, &control_opts, &cancel).expect("execute control");
    assert_eq!(control.summary().status(), RunStatus::Passed);
    assert!(control.summary().issues().is_empty());
    assert_eq!(control.summary().counts().selected, 7);
    assert_eq!(control.summary().counts().completed, 7);
    assert!(control.completion_receipt().is_some());
    assert!(control.completion_rejection().is_none());

    // Reconstruct real TargetReceipts directly from the immutable CompletionReceipt and
    // re-run reconcile, confirming round-trip revalidation and rejecting Cargo->Nextest relabeling.
    let real_receipt = control
        .completion_receipt()
        .expect("verified completion receipt");
    assert_eq!(real_receipt.invocation().as_str(), "control-1");
    assert!(
        !CompletionProof::from_completion_receipt(real_receipt, &lib, RunnerKind::Nextest)
            .is_verified(),
        "must reject relabeling a Cargo libtest receipt as Nextest"
    );
    let reconstructed_receipts: Vec<TargetReceipt> = [lib.clone(), bin.clone(), it.clone(), doc]
        .into_iter()
        .map(|target| {
            let proof =
                CompletionProof::from_completion_receipt(real_receipt, &target, RunnerKind::Cargo);
            assert!(proof.is_verified(), "expected verified proof for {target}");
            TargetReceipt {
                target,
                runner: RunnerKind::Cargo,
                exit_code: Some(0),
                completion: proof,
            }
        })
        .collect();
    let reconstructed_obs: Vec<ObservedTest> = full_plan
        .selected()
        .iter()
        .cloned()
        .map(|id| ObservedTest {
            id,
            outcome: ObservedOutcome::Completed,
        })
        .collect();
    let revalidated = reconcile(
        &full_plan,
        control.routing(),
        &reconstructed_receipts,
        &reconstructed_obs,
        ReconciliationPolicy::default(),
    );
    assert_eq!(revalidated.status(), RunStatus::Passed);
    assert!(revalidated.issues().is_empty());

    // 2. Partial selection: selecting ONLY `lib::tests::alpha` executes ONLY `alpha` (not `smoke`).
    let partial_plan = SelectionSpec::all()
        .with_tests([lib_alpha.clone()])
        .select(&catalog)
        .unwrap();
    let mut partial_opts = ExecutionOptions::new(fixture.root(), inv("partial-1"));
    partial_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    partial_opts.runner = RunnerKind::Cargo;
    let partial =
        execute_plan(&partial_plan, &env, &partial_opts, &cancel).expect("execute partial");
    assert_eq!(partial.summary().status(), RunStatus::Passed);
    assert!(partial.summary().issues().is_empty());
    assert_eq!(partial.summary().counts().selected, 1);
    assert_eq!(partial.summary().counts().completed, 1);
    assert_eq!(
        partial.summary().outcome_of(&lib_alpha),
        Some(NormalizedOutcome::Completed)
    );
    assert!(partial.completion_receipt().is_some());

    // 3. Partial doctest selection: selecting 1 of 2 doctests executes only that doctest.
    let one_doc_plan = SelectionSpec::all()
        .with_tests([doctests[0].clone()])
        .select(&catalog)
        .unwrap();
    let mut one_doc_opts = ExecutionOptions::new(fixture.root(), inv("one-doc-1"));
    one_doc_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    one_doc_opts.runner = RunnerKind::Cargo;
    let one_doc =
        execute_plan(&one_doc_plan, &env, &one_doc_opts, &cancel).expect("execute single doctest");
    assert_eq!(one_doc.summary().status(), RunStatus::Passed);
    assert_eq!(one_doc.summary().counts().selected, 1);
    assert_eq!(one_doc.summary().counts().completed, 1);
    assert!(one_doc.completion_receipt().is_some());

    // 4. Homonym selection: selecting ONLY `it::smoke` executes only the integration target's `smoke`.
    let homonym_plan = SelectionSpec::all()
        .with_tests([it_smoke.clone()])
        .select(&catalog)
        .unwrap();
    let mut homonym_opts = ExecutionOptions::new(fixture.root(), inv("homonym-1"));
    homonym_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    homonym_opts.runner = RunnerKind::Cargo;
    let homonym =
        execute_plan(&homonym_plan, &env, &homonym_opts, &cancel).expect("execute homonym");
    assert_eq!(homonym.summary().status(), RunStatus::Passed);
    assert_eq!(homonym.summary().counts().selected, 1);
    assert_eq!(homonym.summary().counts().completed, 1);
    assert!(homonym.completion_receipt().is_some());

    // 5. Negative case (total filter with zero exit): filtering out the selected test while
    //    preserving exit code 0 marks the run Incomplete and prevents a completion receipt.
    let mut total_filter_opts = ExecutionOptions::new(fixture.root(), inv("total-filter-1"));
    total_filter_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    total_filter_opts.runner = RunnerKind::Cargo;
    total_filter_opts.extra_harness_args = vec!["--skip".to_owned(), "tests::alpha".to_owned()];
    let total_filter = execute_plan(&partial_plan, &env, &total_filter_opts, &cancel)
        .expect("execute total filter");
    assert_eq!(total_filter.summary().status(), RunStatus::Incomplete);
    assert_eq!(
        total_filter.summary().outcome_of(&lib_alpha),
        Some(NormalizedOutcome::Missing)
    );
    assert!(
        total_filter
            .summary()
            .issues()
            .contains(&ReconciliationIssue::MissingTest {
                id: lib_alpha.clone(),
                exit_code: Some(0),
            })
    );
    assert!(total_filter.completion_receipt().is_none());

    // 6. Negative case (partial filter with zero exit on full plan): drops `tests::alpha`, exits 0.
    let mut negative_opts = ExecutionOptions::new(fixture.root(), inv("negative-1"));
    negative_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    negative_opts.runner = RunnerKind::Cargo;
    negative_opts.extra_harness_args = vec!["--skip".to_owned(), "tests::alpha".to_owned()];
    let negative =
        execute_plan(&full_plan, &env, &negative_opts, &cancel).expect("execute negative");
    assert_eq!(negative.summary().status(), RunStatus::Incomplete);
    assert_eq!(
        negative.summary().outcome_of(&lib_alpha),
        Some(NormalizedOutcome::Missing)
    );
    assert!(
        negative
            .summary()
            .issues()
            .contains(&ReconciliationIssue::MissingTest {
                id: lib_alpha,
                exit_code: Some(0),
            })
    );
    assert!(negative.completion_receipt().is_none());
    assert!(negative.completion_rejection().is_some());

    // 7. Repeat control after negative cases to verify zero leaked state.
    let mut repeat_opts = ExecutionOptions::new(fixture.root(), inv("control-2"));
    repeat_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    repeat_opts.runner = RunnerKind::Cargo;
    let repeat = execute_plan(&full_plan, &env, &repeat_opts, &cancel).expect("repeat control");
    assert_eq!(repeat.summary().status(), RunStatus::Passed);
    assert!(repeat.summary().issues().is_empty());
    assert_eq!(repeat.summary().counts().completed, 7);
    assert!(repeat.completion_receipt().is_some());

    // Shard contract compatibility for JUnit consumers (#38).
    let shard_ids = full_plan.expected_shard_ids(false);
    assert_eq!(shard_ids.len(), 5);
    assert!(shard_ids.contains(&"fixture_pkg::lib::tests::smoke".to_owned()));
    assert!(shard_ids.contains(&"fixture_pkg::bin/fixture_pkg::tests::smoke".to_owned()));
    assert!(shard_ids.contains(&"fixture_pkg::test/it::smoke".to_owned()));

    // 8. Nextest full round-trip and Nextest partial selection when cargo-nextest is available.
    let probed = RunnerEnvironment::probe(cargo, &policy(), &cancel);
    if matches!(probed.nextest, RunnerAvailability::Available) {
        let mut nextest_opts = ExecutionOptions::new(fixture.root(), inv("nextest-full-1"));
        nextest_opts.target_dir = Some(fixture.target_dir().to_path_buf());
        nextest_opts.runner = RunnerKind::Nextest;
        let nextest =
            execute_plan(&full_plan, &probed, &nextest_opts, &cancel).expect("execute nextest");
        assert!(matches!(
            &nextest.routing().phases()[0],
            Phase::Harness {
                runner: RunnerKind::Nextest,
                ..
            }
        ));
        assert!(matches!(
            &nextest.routing().phases()[1],
            Phase::Doctest {
                runner: RunnerKind::Cargo,
                ..
            }
        ));
        assert_eq!(nextest.summary().status(), RunStatus::Passed);
        assert_eq!(nextest.summary().counts().completed, 7);
        let nextest_receipt = nextest
            .completion_receipt()
            .expect("verified nextest completion receipt");
        assert!(
            CompletionProof::from_completion_receipt(nextest_receipt, &lib, RunnerKind::Nextest)
                .is_verified()
        );
        assert!(
            !CompletionProof::from_completion_receipt(nextest_receipt, &lib, RunnerKind::Cargo)
                .is_verified(),
            "must reject relabeling a Nextest receipt as Cargo"
        );

        let mut nextest_partial_opts =
            ExecutionOptions::new(fixture.root(), inv("nextest-partial-1"));
        nextest_partial_opts.target_dir = Some(fixture.target_dir().to_path_buf());
        nextest_partial_opts.runner = RunnerKind::Nextest;
        let nextest_partial = execute_plan(&partial_plan, &probed, &nextest_partial_opts, &cancel)
            .expect("execute nextest partial");
        assert_eq!(nextest_partial.summary().status(), RunStatus::Passed);
        assert_eq!(nextest_partial.summary().counts().selected, 1);
        assert_eq!(nextest_partial.summary().counts().completed, 1);
        assert!(nextest_partial.completion_receipt().is_some());
    }
}

#[test]
fn regression_ignored_discovery_explicit_request_unexpected_skip_and_unavailable_runner() {
    let fixture = TempFixture::new("ignored-and-unavailable", true);
    let cancel = CancellationToken::new();
    let cargo = Path::new("cargo");
    let catalog = discover_catalog(
        fixture.root(),
        cargo,
        Some(fixture.target_dir()),
        &policy(),
        &cancel,
    )
    .expect("discover fixture with ignored test");

    let lib = TargetId::lib("fixture_pkg").unwrap();
    let alpha = TestId::new(lib.clone(), "tests::alpha").unwrap();
    let skipped = TestId::new(lib, "tests::skipped_unit").unwrap();
    assert!(
        catalog
            .get(&skipped)
            .expect("ignored test discovered")
            .ignored
    );

    // Default selection excludes `#[ignore]` tests.
    let default_plan = SelectionSpec::all().select(&catalog).unwrap();
    assert!(!default_plan.selected().contains(&skipped));
    assert!(default_plan.excluded().contains(&skipped));

    // Explicitly requesting both an active and an ignored test reconciles BOTH and marks
    // the run Incomplete when the ignored test is skipped.
    let explicit_both_plan = SelectionSpec::all()
        .with_tests([alpha.clone(), skipped.clone()])
        .select(&catalog)
        .unwrap();
    assert!(explicit_both_plan.selected().contains(&alpha));
    assert!(explicit_both_plan.selected().contains(&skipped));

    let mut opts = ExecutionOptions::new(fixture.root(), inv("skip-1"));
    opts.target_dir = Some(fixture.target_dir().to_path_buf());
    opts.runner = RunnerKind::Cargo;
    let skip_report = execute_plan(
        &explicit_both_plan,
        &RunnerEnvironment::both_available(),
        &opts,
        &cancel,
    )
    .expect("execute skip regression");
    assert_eq!(skip_report.summary().status(), RunStatus::Incomplete);
    assert_eq!(
        skip_report.summary().outcome_of(&alpha),
        Some(NormalizedOutcome::Completed)
    );
    assert_eq!(
        skip_report.summary().outcome_of(&skipped),
        Some(NormalizedOutcome::Ignored)
    );
    assert!(
        skip_report
            .summary()
            .issues()
            .contains(&ReconciliationIssue::UnexpectedSkip { id: skipped })
    );
    assert!(skip_report.completion_receipt().is_none());

    // Unavailable nextest runner is recorded explicitly without silently falling back to Cargo.
    let unavailable_env = RunnerEnvironment::cargo_only("cargo-nextest not installed");
    let mut unavail_opts = ExecutionOptions::new(fixture.root(), inv("unavail-1"));
    unavail_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    unavail_opts.runner = RunnerKind::Nextest;
    unavail_opts.reconciliation_policy = ReconciliationPolicy {
        allow_ignored: false,
    };
    let unavail_report = execute_plan(&default_plan, &unavailable_env, &unavail_opts, &cancel)
        .expect("execute unavailable runner regression");
    assert_eq!(unavail_report.summary().status(), RunStatus::Incomplete);
    assert!(unavail_report.completion_receipt().is_none());
    assert!(
        unavail_report
            .summary()
            .issues()
            .iter()
            .any(|issue| matches!(
                issue,
                ReconciliationIssue::UnavailableRunner {
                    runner: RunnerKind::Nextest,
                    ..
                }
            ))
    );
}
