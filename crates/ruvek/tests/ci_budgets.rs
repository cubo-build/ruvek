// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "ci")]

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ruvek::ci::budgets::{
    ApprovalRecord, BudgetChangeKind, BudgetChecker, BudgetFindingKind, BudgetIncompleteKind,
    BudgetOutcome, BudgetPolicy, BudgetViolationKind, DeadlineSource, TimingEvidence,
    WorkflowSnapshot,
};
use ruvek::ci::workflows::Limits;

struct TempRepo {
    root: PathBuf,
}

impl TempRepo {
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::temp_dir().canonicalize().unwrap();
        let root = loop {
            let candidate = base.join(format!(
                "ruvek-ci-budgets-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&candidate) {
                Ok(()) => break candidate,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("failed to create temp fixture dir: {error}"),
            }
        };
        Self { root }
    }

    fn write(&self, rel: &str, contents: &str) {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, contents).unwrap();
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn mins(m: u64) -> Duration {
    Duration::from_secs(m * 60)
}

#[test]
fn repository_fixture_control_negative_regression_and_post_failure_control_repeat() {
    let policy = BudgetPolicy::new().with_min_evidence_samples(3);
    let checker = BudgetChecker::new(policy.clone());

    let base_repo = TempRepo::new("base");
    base_repo.write(
        ".github/workflows/ci.yml",
        "\
on: pull_request
x-job: &base_job
  runs-on: ubuntu-latest
  timeout-minutes: 10
jobs:
  lint:
    <<: *base_job
  verify:
    uses: ./.github/workflows/reusable.yml
    with:
      timeout-minutes: 12
",
    );
    base_repo.write(
        ".github/workflows/reusable.yml",
        "\
on:
  workflow_call:
    inputs:
      timeout-minutes:
        default: 10
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: ${{ inputs.timeout-minutes }}
",
    );

    let head_control_repo = TempRepo::new("head-control");
    head_control_repo.write(
        ".github/workflows/ci.yml",
        "\
on: pull_request
x-job: &base_job
  runs-on: ubuntu-latest
  timeout-minutes: 10
jobs:
  lint:
    <<: *base_job
  verify:
    uses: ./.github/workflows/reusable.yml
    with:
      timeout-minutes: 20
",
    );
    head_control_repo.write(
        ".github/workflows/reusable.yml",
        "\
on:
  workflow_call:
    inputs:
      timeout-minutes:
        default: 10
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: ${{ inputs.timeout-minutes }}
",
    );

    let base_snapshot =
        WorkflowSnapshot::from_repository("rev-base-001", base_repo.path(), policy.limits());
    let head_control_snapshot = WorkflowSnapshot::from_repository(
        "rev-head-002",
        head_control_repo.path(),
        policy.limits(),
    );

    let matching_evidence = [TimingEvidence::new(
        ".github/workflows/ci.yml",
        "verify/test",
        "rev-head-002",
        mins(16),
        4,
        "synthetic-ci-timings",
    )];
    let matching_approval = [ApprovalRecord::new(
        ".github/workflows/ci.yml",
        "verify/test",
        "rev-head-002",
        "reviewer-1",
        mins(20),
        "verified regression-free timing increase",
    )];

    // 1. Control: unchanged `lint` (10m -> 10m) and increased `verify/test` (12m -> 20m)
    //    with matching evidence and approval satisfy the declared policy.
    let first_control = checker.check(
        Some(&base_snapshot),
        &head_control_snapshot,
        &matching_evidence,
        &matching_approval,
    );
    assert_eq!(
        first_control.outcome(),
        BudgetOutcome::Passed,
        "{:?}",
        first_control.findings()
    );
    assert_eq!(first_control.changes().len(), 2);
    assert_eq!(first_control.changes()[0].stage().job(), "lint");
    assert_eq!(
        first_control.changes()[0].kind(),
        BudgetChangeKind::Unchanged
    );
    assert_eq!(first_control.changes()[1].stage().job(), "verify/test");
    assert_eq!(
        first_control.changes()[1].kind(),
        BudgetChangeKind::Increased
    );
    assert_eq!(first_control.changes()[1].previous_limit(), Some(mins(12)));
    assert_eq!(first_control.changes()[1].proposed_limit(), Some(mins(20)));

    // 2. Negative: larger inherited limit (via anchor + reusable workflow) without evidence
    //    identifies the affected jobs and reports previous vs proposed limits.
    let head_unproven_repo = TempRepo::new("head-unproven");
    head_unproven_repo.write(
        ".github/workflows/ci.yml",
        "\
on: pull_request
x-job: &base_job
  runs-on: ubuntu-latest
  timeout-minutes: 18
jobs:
  lint:
    <<: *base_job
  verify:
    uses: ./.github/workflows/reusable.yml
    with:
      timeout-minutes: 25
",
    );
    head_unproven_repo.write(
        ".github/workflows/reusable.yml",
        "\
on:
  workflow_call:
    inputs:
      timeout-minutes:
        default: 10
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: ${{ inputs.timeout-minutes }}
",
    );
    let head_unproven = WorkflowSnapshot::from_repository(
        "rev-head-003",
        head_unproven_repo.path(),
        policy.limits(),
    );
    let negative = checker.check(Some(&base_snapshot), &head_unproven, &[], &[]);
    assert_eq!(negative.outcome(), BudgetOutcome::Violation);
    assert!(negative.findings().iter().any(|f| {
        f.stage().map(ruvek::ci::budgets::BudgetStage::job) == Some("lint")
            && f.previous_limit() == Some(mins(10))
            && f.proposed_limit() == Some(mins(18))
            && f.kind() == &BudgetFindingKind::Violation(BudgetViolationKind::MissingTimingEvidence)
    }));
    assert!(negative.findings().iter().any(|f| {
        f.stage().map(ruvek::ci::budgets::BudgetStage::job) == Some("verify/test")
            && f.previous_limit() == Some(mins(12))
            && f.proposed_limit() == Some(mins(25))
            && f.stage().map(ruvek::ci::budgets::BudgetStage::source)
                == Some(&DeadlineSource::ReusableWorkflow {
                    workflow: Path::new(".github/workflows/reusable.yml").to_path_buf(),
                    job: "test".to_owned(),
                })
            && f.kind() == &BudgetFindingKind::Violation(BudgetViolationKind::MissingTimingEvidence)
    }));

    // 3. Regression: approval for a different revision is rejected.
    let stale_approval = [ApprovalRecord::new(
        ".github/workflows/ci.yml",
        "verify/test",
        "rev-other-999",
        "reviewer-1",
        mins(20),
        "stale approval from earlier commit",
    )];
    let divergent = checker.check(
        Some(&base_snapshot),
        &head_control_snapshot,
        &matching_evidence,
        &stale_approval,
    );
    assert_eq!(divergent.outcome(), BudgetOutcome::Violation);
    assert_eq!(
        divergent.findings()[0].kind(),
        &BudgetFindingKind::Violation(BudgetViolationKind::ApprovalRevisionMismatch {
            expected_revision: "rev-head-002".to_owned(),
            approved_revision: "rev-other-999".to_owned(),
        })
    );

    // 4. Regression: missing base snapshot yields incomplete analysis.
    let missing_base = checker.check(
        None,
        &head_control_snapshot,
        &matching_evidence,
        &matching_approval,
    );
    assert_eq!(missing_base.outcome(), BudgetOutcome::Incomplete);
    assert_eq!(
        missing_base.findings()[0].kind(),
        &BudgetFindingKind::Incomplete(BudgetIncompleteKind::MissingBase)
    );

    // 5. Regression: dynamic unresolved timeout yields incomplete analysis.
    let dynamic_repo = TempRepo::new("head-dynamic");
    dynamic_repo.write(
        ".github/workflows/ci.yml",
        "\
on: pull_request
jobs:
  lint:
    runs-on: ubuntu-latest
    timeout-minutes: ${{ vars.LINT_TIMEOUT }}
",
    );
    let dynamic_snapshot =
        WorkflowSnapshot::from_repository("rev-head-004", dynamic_repo.path(), policy.limits());
    let dynamic = checker.check(Some(&base_snapshot), &dynamic_snapshot, &[], &[]);
    assert_eq!(dynamic.outcome(), BudgetOutcome::Incomplete);
    assert!(dynamic.findings().iter().any(|f| matches!(
        f.kind(),
        BudgetFindingKind::Incomplete(BudgetIncompleteKind::DynamicTimeout { expression })
            if expression == "${{ vars.LINT_TIMEOUT }}"
    )));

    // 6. Post-failure control repeat: identical passed outcome, zero leaked state.
    let repeated_control = checker.check(
        Some(&base_snapshot),
        &head_control_snapshot,
        &matching_evidence,
        &matching_approval,
    );
    assert_eq!(repeated_control, first_control);
}

#[test]
fn bounded_limits_fail_closed_on_oversized_and_recursive_alias_workflows() {
    let limits = Limits::new().with_max_file_bytes(128);
    let policy = BudgetPolicy::new().with_limits(limits);
    let checker = BudgetChecker::new(policy);

    let small_wf = "\
on: pull_request
jobs:
  a:
    runs-on: ubuntu-latest
    timeout-minutes: 5
";
    let huge_wf = format!("{small_wf}{}", "# padding line\n".repeat(20));

    let base = WorkflowSnapshot::from_files(
        "rev-base",
        &[(Path::new(".github/workflows/ci.yml"), small_wf)],
    );
    let head = WorkflowSnapshot::from_files(
        "rev-head",
        &[(Path::new(".github/workflows/ci.yml"), &huge_wf)],
    );

    let oversized = checker.check(Some(&base), &head, &[], &[]);
    assert_eq!(oversized.outcome(), BudgetOutcome::Incomplete);
    assert!(oversized.findings().iter().any(|f| matches!(
        f.kind(),
        BudgetFindingKind::Incomplete(BudgetIncompleteKind::FileSizeLimit { max_bytes: 128 })
    )));

    let recursive_wf = "\
on: pull_request
x-loop: &loop
  next: *loop
jobs:
  a:
    runs-on: ubuntu-latest
    timeout-minutes: 5
";
    let recursive = WorkflowSnapshot::from_files(
        "rev-head",
        &[(Path::new(".github/workflows/ci.yml"), recursive_wf)],
    );
    let recursive_report = BudgetChecker::default().check(Some(&base), &recursive, &[], &[]);
    assert_eq!(recursive_report.outcome(), BudgetOutcome::Incomplete);
    assert!(recursive_report.findings().iter().any(|f| matches!(
        f.kind(),
        BudgetFindingKind::Incomplete(BudgetIncompleteKind::RecursiveAlias { name }) if name == "loop"
    )));
}

#[test]
fn uncalled_workflow_call_root_and_dispatch_dynamic_inputs_regressions() {
    let checker = BudgetChecker::new(BudgetPolicy::new().with_require_approval(false));

    // 1. Uncalled workflow_call increase (10m -> 30m) is not hidden when an
    //    independent push workflow is added in head.
    let base_repo = TempRepo::new("p1-base");
    base_repo.write(
        ".github/workflows/reusable.yml",
        "\
on: workflow_call
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: 10
",
    );
    let head_control_repo = TempRepo::new("p1-head-control");
    head_control_repo.write(
        ".github/workflows/reusable.yml",
        "\
on: workflow_call
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: 10
",
    );
    head_control_repo.write(
        ".github/workflows/push.yml",
        "\
on: push
jobs:
  smoke:
    runs-on: ubuntu-latest
    timeout-minutes: 5
",
    );
    let head_hidden_increase_repo = TempRepo::new("p1-head-increase");
    head_hidden_increase_repo.write(
        ".github/workflows/reusable.yml",
        "\
on: workflow_call
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: 30
",
    );
    head_hidden_increase_repo.write(
        ".github/workflows/push.yml",
        "\
on: push
jobs:
  smoke:
    runs-on: ubuntu-latest
    timeout-minutes: 5
",
    );

    let limits = checker.policy().limits();
    let base = WorkflowSnapshot::from_repository("rev-base", base_repo.path(), limits);
    let head_control =
        WorkflowSnapshot::from_repository("rev-head-ctrl", head_control_repo.path(), limits);
    let head_increase =
        WorkflowSnapshot::from_repository("rev-head-inc", head_hidden_increase_repo.path(), limits);

    let control_before = checker.check(Some(&base), &head_control, &[], &[]);
    assert_eq!(control_before.outcome(), BudgetOutcome::Passed);

    let increase_report = checker.check(Some(&base), &head_increase, &[], &[]);
    assert_eq!(increase_report.outcome(), BudgetOutcome::Violation);
    assert!(increase_report.findings().iter().any(|f| {
        f.stage()
            .map(ruvek::ci::budgets::BudgetStage::workflow_path)
            == Some(Path::new(".github/workflows/reusable.yml"))
            && f.stage().map(ruvek::ci::budgets::BudgetStage::job) == Some("suite")
            && f.previous_limit() == Some(mins(10))
            && f.proposed_limit() == Some(mins(30))
            && f.kind() == &BudgetFindingKind::Violation(BudgetViolationKind::MissingTimingEvidence)
    }));

    // 2. workflow_dispatch with dynamic inputs.limit fails closed as Incomplete
    //    even when workflow_call declares a default for limit.
    let head_dispatch_repo = TempRepo::new("p1-head-dispatch");
    head_dispatch_repo.write(
        ".github/workflows/reusable.yml",
        "\
on:
  workflow_dispatch:
    inputs:
      limit:
        default: 10
  workflow_call:
    inputs:
      limit:
        default: 10
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: ${{ inputs.limit }}
",
    );
    let head_dispatch =
        WorkflowSnapshot::from_repository("rev-head-disp", head_dispatch_repo.path(), limits);
    let dispatch_report = checker.check(Some(&base), &head_dispatch, &[], &[]);
    assert_eq!(dispatch_report.outcome(), BudgetOutcome::Incomplete);
    assert!(dispatch_report.findings().iter().any(|f| matches!(
        f.kind(),
        BudgetFindingKind::Incomplete(BudgetIncompleteKind::DynamicTimeout { expression })
            if expression == "${{ inputs.limit }}"
    )));

    // 3. Post-failure control repeat confirms zero leaked state.
    let control_after = checker.check(Some(&base), &head_control, &[], &[]);
    assert_eq!(control_after, control_before);
}

#[test]
fn caller_addition_removal_and_ambiguity_preserve_declaration_identity() {
    let checker = BudgetChecker::new(BudgetPolicy::new().with_require_approval(false));
    let limits = checker.policy().limits();

    let uncalled_10 = TempRepo::new("p2-uncalled-10");
    uncalled_10.write(
        ".github/workflows/reusable.yml",
        "\
on: workflow_call
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: 10
",
    );

    let called_10 = TempRepo::new("p2-called-10");
    called_10.write(
        ".github/workflows/reusable.yml",
        "\
on: workflow_call
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: 10
",
    );
    called_10.write(
        ".github/workflows/push.yml",
        "\
on: push
jobs:
  verify:
    uses: ./.github/workflows/reusable.yml
",
    );

    let called_30 = TempRepo::new("p2-called-30");
    called_30.write(
        ".github/workflows/reusable.yml",
        "\
on: workflow_call
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: 30
",
    );
    called_30.write(
        ".github/workflows/push.yml",
        "\
on: push
jobs:
  verify:
    uses: ./.github/workflows/reusable.yml
",
    );

    let uncalled_30 = TempRepo::new("p2-uncalled-30");
    uncalled_30.write(
        ".github/workflows/reusable.yml",
        "\
on: workflow_call
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: 30
",
    );

    let s_uncalled_10 = WorkflowSnapshot::from_repository("rev-1", uncalled_10.path(), limits);
    let s_called_10 = WorkflowSnapshot::from_repository("rev-2", called_10.path(), limits);
    let s_called_30 = WorkflowSnapshot::from_repository("rev-3", called_30.path(), limits);
    let s_uncalled_30 = WorkflowSnapshot::from_repository("rev-4", uncalled_30.path(), limits);

    // Control before failures.
    let ctrl_add = checker.check(Some(&s_uncalled_10), &s_called_10, &[], &[]);
    assert_eq!(ctrl_add.outcome(), BudgetOutcome::Passed);
    let ctrl_rm = checker.check(Some(&s_called_10), &s_uncalled_10, &[], &[]);
    assert_eq!(ctrl_rm.outcome(), BudgetOutcome::Passed);

    // First caller added + 10m -> 30m increase without evidence -> Violation.
    let inc_add = checker.check(Some(&s_uncalled_10), &s_called_30, &[], &[]);
    assert_eq!(inc_add.outcome(), BudgetOutcome::Violation);
    assert!(inc_add.findings().iter().any(|f| {
        f.stage().map(ruvek::ci::budgets::BudgetStage::job) == Some("verify/suite")
            && f.previous_limit() == Some(mins(10))
            && f.proposed_limit() == Some(mins(30))
            && f.kind() == &BudgetFindingKind::Violation(BudgetViolationKind::MissingTimingEvidence)
    }));

    // Last caller removed + 10m -> 30m increase without evidence -> Violation.
    let inc_rm = checker.check(Some(&s_called_10), &s_uncalled_30, &[], &[]);
    assert_eq!(inc_rm.outcome(), BudgetOutcome::Violation);
    assert!(inc_rm.findings().iter().any(|f| {
        f.stage().map(ruvek::ci::budgets::BudgetStage::job) == Some("suite")
            && f.previous_limit() == Some(mins(10))
            && f.proposed_limit() == Some(mins(30))
            && f.kind() == &BudgetFindingKind::Violation(BudgetViolationKind::MissingTimingEvidence)
    }));

    // Post-failure control repeat.
    assert_eq!(
        checker.check(Some(&s_uncalled_10), &s_called_10, &[], &[]),
        ctrl_add
    );
    assert_eq!(
        checker.check(Some(&s_called_10), &s_uncalled_10, &[], &[]),
        ctrl_rm
    );
}

#[test]
fn persistent_verify_stage_target_swap_between_two_reusable_workflows() {
    let checker = BudgetChecker::new(BudgetPolicy::new().with_require_approval(false));
    let limits = checker.policy().limits();

    let write_pair = |repo: &TempRepo, a_mins: u64, b_mins: u64, target: &str| {
        repo.write(
            ".github/workflows/a.yml",
            &format!(
                "on: workflow_call\njobs:\n  suite:\n    runs-on: ubuntu-latest\n    timeout-minutes: {a_mins}\n"
            ),
        );
        repo.write(
            ".github/workflows/b.yml",
            &format!(
                "on: workflow_call\njobs:\n  suite:\n    runs-on: ubuntu-latest\n    timeout-minutes: {b_mins}\n"
            ),
        );
        repo.write(
            ".github/workflows/push.yml",
            &format!("on: push\njobs:\n  verify:\n    uses: ./.github/workflows/{target}\n"),
        );
    };

    let base_b = TempRepo::new("p3-base-b");
    write_pair(&base_b, 10, 30, "b.yml");
    let ctrl_a = TempRepo::new("p3-ctrl-a");
    write_pair(&ctrl_a, 10, 30, "a.yml");
    let inc_a = TempRepo::new("p3-inc-a");
    write_pair(&inc_a, 30, 30, "a.yml");
    let inc_b = TempRepo::new("p3-inc-b");
    write_pair(&inc_b, 30, 30, "b.yml");

    let s_base_b = WorkflowSnapshot::from_repository("rev-base-b", base_b.path(), limits);
    let s_ctrl_a = WorkflowSnapshot::from_repository("rev-ctrl-a", ctrl_a.path(), limits);
    let s_inc_a = WorkflowSnapshot::from_repository("rev-inc-a", inc_a.path(), limits);
    let s_inc_b = WorkflowSnapshot::from_repository("rev-inc-b", inc_b.path(), limits);

    // Controls before failures.
    let before_1 = checker.check(Some(&s_base_b), &s_ctrl_a, &[], &[]);
    assert_eq!(before_1.outcome(), BudgetOutcome::Passed);
    let before_2 = checker.check(Some(&s_ctrl_a), &s_base_b, &[], &[]);
    assert_eq!(before_2.outcome(), BudgetOutcome::Passed);

    // B(30m) -> A(10m -> 30m) must flag Violation on verify/suite (10m -> 30m).
    let rev_1 = checker.check(Some(&s_base_b), &s_inc_a, &[], &[]);
    assert_eq!(rev_1.outcome(), BudgetOutcome::Violation);
    assert!(rev_1.findings().iter().any(|f| {
        f.stage().map(ruvek::ci::budgets::BudgetStage::job) == Some("verify/suite")
            && f.previous_limit() == Some(mins(10))
            && f.proposed_limit() == Some(mins(30))
            && f.kind() == &BudgetFindingKind::Violation(BudgetViolationKind::MissingTimingEvidence)
    }));

    // Reverse: A(10m) -> B(30m) while A(now uncalled) increases 10m -> 30m.
    let rev_2 = checker.check(Some(&s_ctrl_a), &s_inc_b, &[], &[]);
    assert_eq!(rev_2.outcome(), BudgetOutcome::Violation);
    assert!(rev_2.findings().iter().any(|f| {
        f.stage()
            .map(ruvek::ci::budgets::BudgetStage::workflow_path)
            == Some(Path::new(".github/workflows/a.yml"))
            && f.stage().map(ruvek::ci::budgets::BudgetStage::job) == Some("suite")
            && f.previous_limit() == Some(mins(10))
            && f.proposed_limit() == Some(mins(30))
            && f.kind() == &BudgetFindingKind::Violation(BudgetViolationKind::MissingTimingEvidence)
    }));

    // Post-failure control repeat.
    assert_eq!(
        checker.check(Some(&s_base_b), &s_ctrl_a, &[], &[]),
        before_1
    );
    assert_eq!(
        checker.check(Some(&s_ctrl_a), &s_base_b, &[], &[]),
        before_2
    );
}

#[test]
fn simultaneous_target_swap_and_nightly_removal_retains_removed_stage() {
    let checker = BudgetChecker::new(BudgetPolicy::new().with_require_approval(false));
    let limits = checker.policy().limits();

    // Base: push.yml::verify, push.yml::nightly, and nightly.yml::nightly call b.yml::suite (10m).
    let base_repo = TempRepo::new("p4-base");
    base_repo.write(
        ".github/workflows/b.yml",
        "\
on: workflow_call
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: 10
",
    );
    base_repo.write(
        ".github/workflows/push.yml",
        "\
on: push
jobs:
  verify:
    uses: ./.github/workflows/b.yml
  nightly:
    uses: ./.github/workflows/b.yml
",
    );
    base_repo.write(
        ".github/workflows/nightly.yml",
        "\
on: schedule
jobs:
  nightly:
    uses: ./.github/workflows/b.yml
",
    );

    // Head control: excludes b.yml, nightly.yml, and push.yml::nightly; adds new a.yml::suite (10m) for verify.
    let head_ctrl_repo = TempRepo::new("p4-head-ctrl");
    head_ctrl_repo.write(
        ".github/workflows/a.yml",
        "\
on: workflow_call
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: 10
",
    );
    head_ctrl_repo.write(
        ".github/workflows/push.yml",
        "\
on: push
jobs:
  verify:
    uses: ./.github/workflows/a.yml
",
    );

    // Head negative: excludes b.yml, nightly.yml, and push.yml::nightly; adds new a.yml::suite (30m) for verify.
    let head_inc_repo = TempRepo::new("p4-head-inc");
    head_inc_repo.write(
        ".github/workflows/a.yml",
        "\
on: workflow_call
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: 30
",
    );
    head_inc_repo.write(
        ".github/workflows/push.yml",
        "\
on: push
jobs:
  verify:
    uses: ./.github/workflows/a.yml
",
    );

    let s_base = WorkflowSnapshot::from_repository("rev-p4-base", base_repo.path(), limits);
    let s_ctrl = WorkflowSnapshot::from_repository("rev-p4-ctrl", head_ctrl_repo.path(), limits);
    let s_inc = WorkflowSnapshot::from_repository("rev-p4-inc", head_inc_repo.path(), limits);

    // 1. Control before failure: Passed, with Removed preserved for both nightly/suite stages
    //    and Unchanged for push.yml::verify/suite.
    let before = checker.check(Some(&s_base), &s_ctrl, &[], &[]);
    assert_eq!(
        before.outcome(),
        BudgetOutcome::Passed,
        "{:?}",
        before.findings()
    );
    assert_eq!(before.changes().len(), 3, "{:?}", before.changes());
    assert_eq!(
        before.changes()[0].stage().workflow_path(),
        Path::new(".github/workflows/nightly.yml")
    );
    assert_eq!(before.changes()[0].stage().job(), "nightly/suite");
    assert_eq!(before.changes()[0].kind(), BudgetChangeKind::Removed);
    assert_eq!(before.changes()[0].previous_limit(), Some(mins(10)));
    assert_eq!(before.changes()[0].proposed_limit(), None);

    assert_eq!(
        before.changes()[1].stage().workflow_path(),
        Path::new(".github/workflows/push.yml")
    );
    assert_eq!(before.changes()[1].stage().job(), "nightly/suite");
    assert_eq!(before.changes()[1].kind(), BudgetChangeKind::Removed);
    assert_eq!(before.changes()[1].previous_limit(), Some(mins(10)));
    assert_eq!(before.changes()[1].proposed_limit(), None);

    assert_eq!(
        before.changes()[2].stage().workflow_path(),
        Path::new(".github/workflows/push.yml")
    );
    assert_eq!(before.changes()[2].stage().job(), "verify/suite");
    assert_eq!(before.changes()[2].kind(), BudgetChangeKind::Unchanged);
    assert_eq!(before.changes()[2].previous_limit(), Some(mins(10)));
    assert_eq!(before.changes()[2].proposed_limit(), Some(mins(10)));

    // 2. Negative: unproven 10m -> 30m increase on verify/suite flags Violation while preserving Removed entries.
    let failed = checker.check(Some(&s_base), &s_inc, &[], &[]);
    assert_eq!(
        failed.outcome(),
        BudgetOutcome::Violation,
        "{:?}",
        failed.findings()
    );
    assert!(failed.findings().iter().any(|f| {
        f.stage()
            .map(ruvek::ci::budgets::BudgetStage::workflow_path)
            == Some(Path::new(".github/workflows/push.yml"))
            && f.stage().map(ruvek::ci::budgets::BudgetStage::job) == Some("verify/suite")
            && f.previous_limit() == Some(mins(10))
            && f.proposed_limit() == Some(mins(30))
            && f.kind() == &BudgetFindingKind::Violation(BudgetViolationKind::MissingTimingEvidence)
    }));
    assert_eq!(failed.changes().len(), 3, "{:?}", failed.changes());
    assert_eq!(failed.changes()[0].kind(), BudgetChangeKind::Removed);
    assert_eq!(failed.changes()[1].kind(), BudgetChangeKind::Removed);
    assert_eq!(failed.changes()[2].kind(), BudgetChangeKind::Increased);

    // 3. Post-failure control repeat.
    assert_eq!(checker.check(Some(&s_base), &s_ctrl, &[], &[]), before);
}
