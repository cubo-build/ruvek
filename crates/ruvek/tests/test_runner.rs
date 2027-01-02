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
    ExecutionOptions, NormalizedOutcome, Phase, ReconciliationIssue, ReconciliationPolicy,
    RunStatus, RunnerAvailability, RunnerEnvironment, RunnerKind, SelectionSpec, TargetId, TestId,
    discover_catalog, execute_plan,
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

#[cfg(test)]
mod tests {{
    use super::add;

    #[test]
    fn alpha() {{
        assert_eq!(add(1, 1), 2);
    }}

    #[test]
    fn smoke() {{
        assert_eq!(add(0, 0), 0);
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
fn control_negative_zero_exit_filter_and_repeat_control_on_real_fixture() {
    let fixture = TempFixture::new("control-and-negative", false);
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

    // Homonymous `smoke` tests across lib, bin, and integration targets remain distinct.
    assert!(catalog.contains(&TestId::new(lib.clone(), "tests::smoke").unwrap()));
    assert!(catalog.contains(&TestId::new(bin.clone(), "tests::smoke").unwrap()));
    assert!(catalog.contains(&TestId::new(it.clone(), "smoke").unwrap()));
    assert!(catalog.contains(&TestId::new(lib.clone(), "tests::alpha").unwrap()));
    assert!(catalog.contains(&TestId::new(it.clone(), "beta").unwrap()));
    assert!(
        catalog.ids().any(|id| id.target() == &doc),
        "expected discovered doctest target in catalog"
    );
    assert_eq!(catalog.len(), 6);
    assert!(catalog.duplicates().is_empty());

    let plan = SelectionSpec::all().select(&catalog).unwrap();
    let env = RunnerEnvironment::both_available();

    // 1. Control run: all mixed targets (lib, bin, integration, doctest) pass with #25 receipts.
    let mut control_opts = ExecutionOptions::new(fixture.root(), inv("control-1"));
    control_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    control_opts.runner = RunnerKind::Cargo;
    let control = execute_plan(&plan, &env, &control_opts, &cancel).expect("execute control");
    assert_eq!(control.summary().status(), RunStatus::Passed);
    assert!(control.summary().issues().is_empty());
    assert_eq!(control.summary().counts().selected, 6);
    assert_eq!(control.summary().counts().completed, 6);
    assert!(control.completion_receipt().is_some());
    assert!(control.completion_rejection().is_none());

    // Shard contract compatibility for JUnit consumers (#38).
    let shard_ids = plan.expected_shard_ids(false);
    assert_eq!(shard_ids.len(), 5);
    assert!(shard_ids.contains(&"fixture_pkg::lib::tests::smoke".to_owned()));
    assert!(shard_ids.contains(&"fixture_pkg::bin/fixture_pkg::tests::smoke".to_owned()));
    assert!(shard_ids.contains(&"fixture_pkg::test/it::smoke".to_owned()));

    // 2. Negative case: filter out one selected test while preserving exit code 0.
    let mut negative_opts = ExecutionOptions::new(fixture.root(), inv("negative-1"));
    negative_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    negative_opts.runner = RunnerKind::Cargo;
    negative_opts.extra_harness_args = vec!["--skip".to_owned(), "tests::alpha".to_owned()];
    let negative = execute_plan(&plan, &env, &negative_opts, &cancel).expect("execute negative");
    let dropped = TestId::new(lib.clone(), "tests::alpha").unwrap();
    assert_eq!(negative.summary().status(), RunStatus::Incomplete);
    assert_eq!(
        negative.summary().outcome_of(&dropped),
        Some(NormalizedOutcome::Missing)
    );
    assert!(
        negative
            .summary()
            .issues()
            .contains(&ReconciliationIssue::MissingTest {
                id: dropped,
                exit_code: Some(0),
            })
    );
    assert!(negative.completion_receipt().is_none());
    assert!(negative.completion_rejection().is_some());

    // 3. Repeat control after negative case to verify zero leaked state.
    let mut repeat_opts = ExecutionOptions::new(fixture.root(), inv("control-2"));
    repeat_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    repeat_opts.runner = RunnerKind::Cargo;
    let repeat = execute_plan(&plan, &env, &repeat_opts, &cancel).expect("repeat control");
    assert_eq!(repeat.summary().status(), RunStatus::Passed);
    assert!(repeat.summary().issues().is_empty());
    assert_eq!(repeat.summary().counts().completed, 6);
    assert!(repeat.completion_receipt().is_some());

    // 4. Nextest path when cargo-nextest is already available in the environment.
    let probed = RunnerEnvironment::probe(cargo, &policy(), &cancel);
    if matches!(probed.nextest, RunnerAvailability::Available) {
        let mut nextest_opts = ExecutionOptions::new(fixture.root(), inv("nextest-1"));
        nextest_opts.target_dir = Some(fixture.target_dir().to_path_buf());
        nextest_opts.runner = RunnerKind::Nextest;
        let nextest =
            execute_plan(&plan, &probed, &nextest_opts, &cancel).expect("execute nextest");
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
        assert_eq!(nextest.summary().counts().completed, 6);
    }
}

#[test]
fn regression_unexpected_skip_and_unavailable_runner_mark_run_incomplete() {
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

    let plan = SelectionSpec::all().select(&catalog).unwrap();
    let skipped =
        TestId::new(TargetId::lib("fixture_pkg").unwrap(), "tests::skipped_unit").unwrap();

    // Unexpected skip under default policy marks the run Incomplete without silently changing scope.
    let mut opts = ExecutionOptions::new(fixture.root(), inv("skip-1"));
    opts.target_dir = Some(fixture.target_dir().to_path_buf());
    opts.runner = RunnerKind::Cargo;
    let skip_report = execute_plan(&plan, &RunnerEnvironment::both_available(), &opts, &cancel)
        .expect("execute skip regression");
    assert_eq!(skip_report.summary().status(), RunStatus::Incomplete);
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

    // Unavailable nextest runner is recorded explicitly without silently falling back to Cargo.
    let unavailable_env = RunnerEnvironment::cargo_only("cargo-nextest not installed");
    let mut unavail_opts = ExecutionOptions::new(fixture.root(), inv("unavail-1"));
    unavail_opts.target_dir = Some(fixture.target_dir().to_path_buf());
    unavail_opts.runner = RunnerKind::Nextest;
    unavail_opts.reconciliation_policy = ReconciliationPolicy {
        allow_ignored: false,
    };
    let unavail_report = execute_plan(&plan, &unavailable_env, &unavail_opts, &cancel)
        .expect("execute unavailable runner regression");
    assert_eq!(unavail_report.summary().status(), RunStatus::Incomplete);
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
