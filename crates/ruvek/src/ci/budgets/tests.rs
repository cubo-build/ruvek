// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::path::Path;
use std::time::Duration;

use super::{
    ApprovalRecord, BudgetChangeKind, BudgetChecker, BudgetFindingKind, BudgetIncompleteKind,
    BudgetOutcome, BudgetPolicy, BudgetViolationKind, DeadlineSource, TimingEvidence,
    WorkflowSnapshot,
};

fn mins(m: u64) -> Duration {
    Duration::from_secs(m * 60)
}

#[test]
fn unchanged_and_decreased_limits_pass_without_evidence_or_approval() {
    let base_wf = "\
on: pull_request
jobs:
  lint:
    runs-on: ubuntu-latest
    timeout-minutes: 10
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 20
";
    let head_wf = "\
on: pull_request
jobs:
  lint:
    runs-on: ubuntu-latest
    timeout-minutes: 10
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 15
";
    let base = WorkflowSnapshot::from_files(
        "rev-base",
        &[(Path::new(".github/workflows/ci.yml"), base_wf)],
    );
    let head = WorkflowSnapshot::from_files(
        "rev-head",
        &[(Path::new(".github/workflows/ci.yml"), head_wf)],
    );

    let checker = BudgetChecker::default();
    let report = checker.check(Some(&base), &head, &[], &[]);
    assert_eq!(
        report.outcome(),
        BudgetOutcome::Passed,
        "{:?}",
        report.findings()
    );
    assert!(report.is_passed());
    assert!(report.findings().is_empty());
    assert_eq!(report.changes().len(), 2);
    assert_eq!(report.changes()[0].kind(), BudgetChangeKind::Unchanged);
    assert_eq!(report.changes()[1].kind(), BudgetChangeKind::Decreased);
    assert_eq!(report.changes()[1].previous_limit(), Some(mins(20)));
    assert_eq!(report.changes()[1].proposed_limit(), Some(mins(15)));
}

#[test]
fn increase_with_matching_evidence_and_approval_passes() {
    let base_wf = "\
on: pull_request
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
";
    let head_wf = "\
on: pull_request
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 18
";
    let base = WorkflowSnapshot::from_files(
        "rev-base",
        &[(Path::new(".github/workflows/ci.yml"), base_wf)],
    );
    let head = WorkflowSnapshot::from_files(
        "rev-head-42",
        &[(Path::new(".github/workflows/ci.yml"), head_wf)],
    );
    let evidence = [TimingEvidence::new(
        ".github/workflows/ci.yml",
        "test",
        "rev-head-42",
        mins(14),
        5,
        "local-synthetic-p95",
    )];
    let approvals = [ApprovalRecord::new(
        ".github/workflows/ci.yml",
        "test",
        "rev-head-42",
        "maintainer-a",
        mins(20),
        "new integration matrix adds 4m",
    )];

    let checker = BudgetChecker::default();
    let report = checker.check(Some(&base), &head, &evidence, &approvals);
    assert_eq!(
        report.outcome(),
        BudgetOutcome::Passed,
        "{:?}",
        report.findings()
    );
    assert_eq!(report.changes().len(), 1);
    assert_eq!(report.changes()[0].kind(), BudgetChangeKind::Increased);
    assert_eq!(report.changes()[0].previous_limit(), Some(mins(10)));
    assert_eq!(report.changes()[0].proposed_limit(), Some(mins(18)));
}

#[test]
fn inherited_yaml_merge_increase_without_evidence_identifies_affected_job() {
    let base_wf = "\
on: pull_request
x-defaults: &job_defaults
  runs-on: ubuntu-latest
  timeout-minutes: 10
jobs:
  unit:
    <<: *job_defaults
";
    let head_wf = "\
on: pull_request
x-defaults: &job_defaults
  runs-on: ubuntu-latest
  timeout-minutes: 25
jobs:
  unit:
    <<: *job_defaults
";
    let base = WorkflowSnapshot::from_files(
        "rev-base",
        &[(Path::new(".github/workflows/ci.yml"), base_wf)],
    );
    let head = WorkflowSnapshot::from_files(
        "rev-head",
        &[(Path::new(".github/workflows/ci.yml"), head_wf)],
    );

    let checker = BudgetChecker::new(BudgetPolicy::new().with_require_approval(false));
    let report = checker.check(Some(&base), &head, &[], &[]);
    assert_eq!(report.outcome(), BudgetOutcome::Violation);
    assert_eq!(report.findings().len(), 1);
    let finding = &report.findings()[0];
    assert_eq!(
        finding.stage().map(super::model::BudgetStage::job),
        Some("unit")
    );
    assert_eq!(finding.previous_limit(), Some(mins(10)));
    assert_eq!(finding.proposed_limit(), Some(mins(25)));
    assert_eq!(
        finding.kind(),
        &BudgetFindingKind::Violation(BudgetViolationKind::MissingTimingEvidence)
    );
}

#[test]
fn inherited_workflow_default_increase_without_evidence_identifies_affected_job() {
    let base_wf = "\
on: pull_request
defaults:
  timeout-minutes: 12
jobs:
  check:
    runs-on: ubuntu-latest
";
    let head_wf = "\
on: pull_request
defaults:
  timeout-minutes: 24
jobs:
  check:
    runs-on: ubuntu-latest
";
    let base = WorkflowSnapshot::from_files(
        "rev-base",
        &[(Path::new(".github/workflows/ci.yml"), base_wf)],
    );
    let head = WorkflowSnapshot::from_files(
        "rev-head",
        &[(Path::new(".github/workflows/ci.yml"), head_wf)],
    );

    let checker = BudgetChecker::new(BudgetPolicy::new().with_require_approval(false));
    let report = checker.check(Some(&base), &head, &[], &[]);
    assert_eq!(report.outcome(), BudgetOutcome::Violation);
    assert_eq!(report.findings().len(), 1);
    let stage = report.findings()[0].stage().expect("stage");
    assert_eq!(stage.job(), "check");
    assert_eq!(stage.source(), &DeadlineSource::WorkflowDefault);
    assert_eq!(report.findings()[0].previous_limit(), Some(mins(12)));
    assert_eq!(report.findings()[0].proposed_limit(), Some(mins(24)));
}

#[test]
fn inherited_reusable_workflow_increase_without_evidence_identifies_affected_stage() {
    let caller = "\
on: pull_request
jobs:
  verify:
    uses: ./.github/workflows/reusable.yml
";
    let reusable_base = "\
on:
  workflow_call:
    inputs:
      limit:
        default: 10
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: ${{ inputs.limit }}
";
    let reusable_head = "\
on:
  workflow_call:
    inputs:
      limit:
        default: 30
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: ${{ inputs.limit }}
";
    let base = WorkflowSnapshot::from_files(
        "rev-base",
        &[
            (Path::new(".github/workflows/ci.yml"), caller),
            (Path::new(".github/workflows/reusable.yml"), reusable_base),
        ],
    );
    let head = WorkflowSnapshot::from_files(
        "rev-head",
        &[
            (Path::new(".github/workflows/ci.yml"), caller),
            (Path::new(".github/workflows/reusable.yml"), reusable_head),
        ],
    );

    let checker = BudgetChecker::new(BudgetPolicy::new().with_require_approval(false));
    let report = checker.check(Some(&base), &head, &[], &[]);
    assert_eq!(report.outcome(), BudgetOutcome::Violation);
    assert_eq!(report.findings().len(), 1);
    let finding = &report.findings()[0];
    let stage = finding.stage().expect("stage");
    assert_eq!(stage.job(), "verify/suite");
    assert_eq!(
        stage.source(),
        &DeadlineSource::ReusableWorkflow {
            workflow: Path::new(".github/workflows/reusable.yml").to_path_buf(),
            job: "suite".to_owned(),
        }
    );
    assert_eq!(finding.previous_limit(), Some(mins(10)));
    assert_eq!(finding.proposed_limit(), Some(mins(30)));
}

#[test]
fn rejects_approval_for_different_revision() {
    let base_wf = "\
on: pull_request
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
";
    let head_wf = "\
on: pull_request
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 20
";
    let base = WorkflowSnapshot::from_files(
        "rev-base",
        &[(Path::new(".github/workflows/ci.yml"), base_wf)],
    );
    let head = WorkflowSnapshot::from_files(
        "rev-head-2",
        &[(Path::new(".github/workflows/ci.yml"), head_wf)],
    );
    let evidence = [TimingEvidence::new(
        ".github/workflows/ci.yml",
        "build",
        "rev-head-2",
        mins(16),
        3,
        "local-log",
    )];
    let stale_approval = [ApprovalRecord::new(
        ".github/workflows/ci.yml",
        "build",
        "rev-head-1",
        "maintainer-a",
        mins(20),
        "approved for previous commit",
    )];

    let checker = BudgetChecker::default();
    let report = checker.check(Some(&base), &head, &evidence, &stale_approval);
    assert_eq!(report.outcome(), BudgetOutcome::Violation);
    assert_eq!(report.findings().len(), 1);
    assert_eq!(
        report.findings()[0].kind(),
        &BudgetFindingKind::Violation(BudgetViolationKind::ApprovalRevisionMismatch {
            expected_revision: "rev-head-2".to_owned(),
            approved_revision: "rev-head-1".to_owned(),
        })
    );
}

#[test]
fn missing_base_and_dynamic_unresolved_timeout_yield_incomplete() {
    let head_wf = "\
on: pull_request
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 15
";
    let head = WorkflowSnapshot::from_files(
        "rev-head",
        &[(Path::new(".github/workflows/ci.yml"), head_wf)],
    );
    let checker = BudgetChecker::default();

    let missing_base = checker.check(None, &head, &[], &[]);
    assert_eq!(missing_base.outcome(), BudgetOutcome::Incomplete);
    assert_eq!(
        missing_base.findings()[0].kind(),
        &BudgetFindingKind::Incomplete(BudgetIncompleteKind::MissingBase)
    );

    let dynamic_wf = "\
on: pull_request
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: ${{ vars.BUILD_TIMEOUT }}
";
    let base = WorkflowSnapshot::from_files(
        "rev-base",
        &[(Path::new(".github/workflows/ci.yml"), head_wf)],
    );
    let dynamic_head = WorkflowSnapshot::from_files(
        "rev-head",
        &[(Path::new(".github/workflows/ci.yml"), dynamic_wf)],
    );
    let dynamic_report = checker.check(Some(&base), &dynamic_head, &[], &[]);
    assert_eq!(dynamic_report.outcome(), BudgetOutcome::Incomplete);
    assert!(dynamic_report.findings().iter().any(|finding| matches!(
        finding.kind(),
        BudgetFindingKind::Incomplete(BudgetIncompleteKind::DynamicTimeout { expression })
            if expression == "${{ vars.BUILD_TIMEOUT }}"
    )));
}

#[test]
fn invalid_timeout_and_cyclic_reusable_workflow_fail_closed() {
    let base_wf = "\
on: pull_request
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
";
    let invalid_wf = "\
on: pull_request
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 0
";
    let base = WorkflowSnapshot::from_files(
        "rev-base",
        &[(Path::new(".github/workflows/ci.yml"), base_wf)],
    );
    let invalid = WorkflowSnapshot::from_files(
        "rev-head",
        &[(Path::new(".github/workflows/ci.yml"), invalid_wf)],
    );
    let checker = BudgetChecker::default();

    let report = checker.check(Some(&base), &invalid, &[], &[]);
    assert_eq!(report.outcome(), BudgetOutcome::Incomplete);
    assert!(report.findings().iter().any(|finding| matches!(
        finding.kind(),
        BudgetFindingKind::Incomplete(BudgetIncompleteKind::InvalidTimeout { value }) if value == "0"
    )));

    let cycle_a = "\
on: pull_request
jobs:
  a:
    uses: ./.github/workflows/b.yml
";
    let cycle_b = "\
on: workflow_call
jobs:
  b:
    uses: ./.github/workflows/ci.yml
";
    let cyclic = WorkflowSnapshot::from_files(
        "rev-head",
        &[
            (Path::new(".github/workflows/ci.yml"), cycle_a),
            (Path::new(".github/workflows/b.yml"), cycle_b),
        ],
    );
    let cyclic_report = checker.check(Some(&base), &cyclic, &[], &[]);
    assert_eq!(cyclic_report.outcome(), BudgetOutcome::Incomplete);
    assert!(cyclic_report.findings().iter().any(|finding| matches!(
        finding.kind(),
        BudgetFindingKind::Incomplete(BudgetIncompleteKind::CyclicReusableWorkflow { .. })
    )));
}

#[test]
fn policy_default_timeout_catches_removed_explicit_timeout_and_allows_post_failure_repeat() {
    let base_wf = "\
on: pull_request
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 15
";
    let head_removed_wf = "\
on: pull_request
jobs:
  test:
    runs-on: ubuntu-latest
";
    let base = WorkflowSnapshot::from_files(
        "rev-base",
        &[(Path::new(".github/workflows/ci.yml"), base_wf)],
    );
    let head_removed = WorkflowSnapshot::from_files(
        "rev-head",
        &[(Path::new(".github/workflows/ci.yml"), head_removed_wf)],
    );

    let checker = BudgetChecker::new(BudgetPolicy::new().with_default_job_timeout(mins(360)));

    // 1. Control before failure.
    let before = checker.check(Some(&base), &base, &[], &[]);
    assert_eq!(before.outcome(), BudgetOutcome::Passed);

    // 2. Negative: removing timeout-minutes inherits 360m default -> violation.
    let failed = checker.check(Some(&base), &head_removed, &[], &[]);
    assert_eq!(failed.outcome(), BudgetOutcome::Violation);
    assert_eq!(failed.findings()[0].previous_limit(), Some(mins(15)));
    assert_eq!(failed.findings()[0].proposed_limit(), Some(mins(360)));
    assert_eq!(
        failed.findings()[0]
            .stage()
            .map(super::model::BudgetStage::source),
        Some(&DeadlineSource::PolicyDefault)
    );

    // 3. Control repeated after failure: zero leaked state.
    let after = checker.check(Some(&base), &base, &[], &[]);
    assert_eq!(after, before);
}

#[test]
fn rejects_stale_or_insufficient_evidence_and_exceeded_or_invalid_approval() {
    let base_wf = "\
on: pull_request
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
";
    let head_wf = "\
on: pull_request
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 25
";
    let base = WorkflowSnapshot::from_files(
        "rev-base",
        &[(Path::new(".github/workflows/ci.yml"), base_wf)],
    );
    let head = WorkflowSnapshot::from_files(
        "rev-head-5",
        &[(Path::new(".github/workflows/ci.yml"), head_wf)],
    );
    let checker = BudgetChecker::new(BudgetPolicy::new().with_min_evidence_samples(3));

    // Stale evidence + approval cap below proposed limit.
    let stale_ev = [TimingEvidence::new(
        ".github/workflows/ci.yml",
        "build",
        "rev-head-4",
        mins(20),
        4,
        "local-log",
    )];
    let low_cap = [ApprovalRecord::new(
        ".github/workflows/ci.yml",
        "build",
        "rev-head-5",
        "maintainer-a",
        mins(15),
        "only approved up to 15m",
    )];
    let r1 = checker.check(Some(&base), &head, &stale_ev, &low_cap);
    assert_eq!(r1.outcome(), BudgetOutcome::Violation);
    assert!(r1.findings().iter().any(|f| {
        f.kind()
            == &BudgetFindingKind::Violation(BudgetViolationKind::EvidenceRevisionMismatch {
                expected_revision: "rev-head-5".to_owned(),
                evidence_revision: "rev-head-4".to_owned(),
            })
    }));
    assert!(r1.findings().iter().any(|f| {
        f.kind()
            == &BudgetFindingKind::Violation(BudgetViolationKind::ApprovalLimitExceeded {
                approved_limit: mins(15),
                proposed_limit: mins(25),
            })
    }));

    // Insufficient samples + empty approver.
    let few_samples = [TimingEvidence::new(
        ".github/workflows/ci.yml",
        "build",
        "rev-head-5",
        mins(20),
        1,
        "local-log",
    )];
    let bad_approval = [ApprovalRecord::new(
        ".github/workflows/ci.yml",
        "build",
        "rev-head-5",
        "   ",
        mins(30),
        "missing approver",
    )];
    let r2 = checker.check(Some(&base), &head, &few_samples, &bad_approval);
    assert_eq!(r2.outcome(), BudgetOutcome::Violation);
    assert!(r2.findings().iter().any(|f| {
        f.kind()
            == &BudgetFindingKind::Violation(BudgetViolationKind::InsufficientTimingEvidence {
                observed_samples: 1,
                required_samples: 3,
            })
    }));
    assert!(r2.findings().iter().any(|f| matches!(
        f.kind(),
        BudgetFindingKind::Violation(BudgetViolationKind::InvalidApproval { .. })
    )));

    // Zero observed duration.
    let zero_ev = [TimingEvidence::new(
        ".github/workflows/ci.yml",
        "build",
        "rev-head-5",
        Duration::ZERO,
        5,
        "local-log",
    )];
    let valid_approval = [ApprovalRecord::new(
        ".github/workflows/ci.yml",
        "build",
        "rev-head-5",
        "maintainer-a",
        mins(30),
        "approved",
    )];
    let r3 = checker.check(Some(&base), &head, &zero_ev, &valid_approval);
    assert_eq!(r3.outcome(), BudgetOutcome::Violation);
    assert!(r3.findings().iter().any(|f| matches!(
        f.kind(),
        BudgetFindingKind::Violation(BudgetViolationKind::InvalidTimingEvidence { .. })
    )));
}

#[test]
fn adding_independent_push_workflow_does_not_hide_uncalled_workflow_call_increase() {
    let reusable_base = "\
on: workflow_call
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: 10
";
    let reusable_head = "\
on: workflow_call
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: 30
";
    let independent_push = "\
on: push
jobs:
  smoke:
    runs-on: ubuntu-latest
    timeout-minutes: 5
";
    let base = WorkflowSnapshot::from_files(
        "rev-base",
        &[(Path::new(".github/workflows/reusable.yml"), reusable_base)],
    );
    let head_unchanged = WorkflowSnapshot::from_files(
        "rev-head-ok",
        &[
            (Path::new(".github/workflows/reusable.yml"), reusable_base),
            (Path::new(".github/workflows/push.yml"), independent_push),
        ],
    );
    let head_increased = WorkflowSnapshot::from_files(
        "rev-head-bad",
        &[
            (Path::new(".github/workflows/reusable.yml"), reusable_head),
            (Path::new(".github/workflows/push.yml"), independent_push),
        ],
    );

    let checker = BudgetChecker::new(BudgetPolicy::new().with_require_approval(false));

    // Control: adding push.yml with unchanged reusable.yml passes.
    let control = checker.check(Some(&base), &head_unchanged, &[], &[]);
    assert_eq!(
        control.outcome(),
        BudgetOutcome::Passed,
        "{:?}",
        control.findings()
    );

    // Negative: adding push.yml must not hide 10m -> 30m increase in uncalled reusable.yml.
    let report = checker.check(Some(&base), &head_increased, &[], &[]);
    assert_eq!(
        report.outcome(),
        BudgetOutcome::Violation,
        "{:?}",
        report.findings()
    );
    assert!(report.findings().iter().any(|f| {
        f.stage().map(super::model::BudgetStage::workflow_path)
            == Some(Path::new(".github/workflows/reusable.yml"))
            && f.stage().map(super::model::BudgetStage::job) == Some("suite")
            && f.previous_limit() == Some(mins(10))
            && f.proposed_limit() == Some(mins(30))
            && f.kind() == &BudgetFindingKind::Violation(BudgetViolationKind::MissingTimingEvidence)
    }));

    // Post-failure control repeat.
    let repeated = checker.check(Some(&base), &head_unchanged, &[], &[]);
    assert_eq!(repeated, control);
}

#[test]
fn workflow_dispatch_with_inputs_limit_is_incomplete_even_with_workflow_call_default() {
    let base_wf = "\
on:
  workflow_dispatch:
  workflow_call:
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: 10
";
    let dual_trigger_dynamic = "\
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
";
    let dispatch_only_dynamic = "\
on:
  workflow_dispatch:
    inputs:
      limit:
        default: 10
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: ${{ inputs.limit }}
";
    let base = WorkflowSnapshot::from_files(
        "rev-base",
        &[(Path::new(".github/workflows/ci.yml"), base_wf)],
    );
    let dual_head = WorkflowSnapshot::from_files(
        "rev-head-dual",
        &[(Path::new(".github/workflows/ci.yml"), dual_trigger_dynamic)],
    );
    let dispatch_head = WorkflowSnapshot::from_files(
        "rev-head-dispatch",
        &[(Path::new(".github/workflows/ci.yml"), dispatch_only_dynamic)],
    );

    let checker = BudgetChecker::default();
    let control = checker.check(Some(&base), &base, &[], &[]);
    assert_eq!(control.outcome(), BudgetOutcome::Passed);

    for (label, head) in [("dual", &dual_head), ("dispatch-only", &dispatch_head)] {
        let report = checker.check(Some(&base), head, &[], &[]);
        assert_eq!(
            report.outcome(),
            BudgetOutcome::Incomplete,
            "{label}: {:?}",
            report.findings()
        );
        assert!(
            report.findings().iter().any(|f| matches!(
                f.kind(),
                BudgetFindingKind::Incomplete(BudgetIncompleteKind::DynamicTimeout { expression })
                    if expression == "${{ inputs.limit }}"
            )),
            "{label}: {:?}",
            report.findings()
        );
    }

    // Post-failure control repeat.
    assert_eq!(checker.check(Some(&base), &base, &[], &[]), control);
}

#[test]
fn preserves_declaration_identity_on_first_caller_add_and_last_caller_remove() {
    let reusable_10 = "\
on: workflow_call
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: 10
";
    let reusable_30 = "\
on: workflow_call
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: 30
";
    let push_caller = "\
on: push
jobs:
  verify:
    uses: ./.github/workflows/reusable.yml
";

    let uncalled_10 = WorkflowSnapshot::from_files(
        "rev-uncalled-10",
        &[(Path::new(".github/workflows/reusable.yml"), reusable_10)],
    );
    let called_10 = WorkflowSnapshot::from_files(
        "rev-called-10",
        &[
            (Path::new(".github/workflows/reusable.yml"), reusable_10),
            (Path::new(".github/workflows/push.yml"), push_caller),
        ],
    );
    let called_30 = WorkflowSnapshot::from_files(
        "rev-called-30",
        &[
            (Path::new(".github/workflows/reusable.yml"), reusable_30),
            (Path::new(".github/workflows/push.yml"), push_caller),
        ],
    );
    let uncalled_30 = WorkflowSnapshot::from_files(
        "rev-uncalled-30",
        &[(Path::new(".github/workflows/reusable.yml"), reusable_30)],
    );

    let checker = BudgetChecker::new(BudgetPolicy::new().with_require_approval(false));

    // Direction 1 control: gaining first local caller with unchanged 10m passes.
    let add_ctrl = checker.check(Some(&uncalled_10), &called_10, &[], &[]);
    assert_eq!(
        add_ctrl.outcome(),
        BudgetOutcome::Passed,
        "{:?}",
        add_ctrl.findings()
    );

    // Direction 1 negative: gaining push.yml::verify while raising reusable.yml::suite 10m -> 30m
    // must NOT pass as Removed + Added; it must report Increased (10m -> 30m) Violation.
    let add_inc = checker.check(Some(&uncalled_10), &called_30, &[], &[]);
    assert_eq!(
        add_inc.outcome(),
        BudgetOutcome::Violation,
        "{:?}",
        add_inc.findings()
    );
    assert!(add_inc.findings().iter().any(|f| {
        f.stage().map(super::model::BudgetStage::workflow_path)
            == Some(Path::new(".github/workflows/push.yml"))
            && f.stage().map(super::model::BudgetStage::job) == Some("verify/suite")
            && f.previous_limit() == Some(mins(10))
            && f.proposed_limit() == Some(mins(30))
            && f.kind() == &BudgetFindingKind::Violation(BudgetViolationKind::MissingTimingEvidence)
    }));

    // Direction 2 control: removing last local caller with unchanged 10m passes.
    let rm_ctrl = checker.check(Some(&called_10), &uncalled_10, &[], &[]);
    assert_eq!(
        rm_ctrl.outcome(),
        BudgetOutcome::Passed,
        "{:?}",
        rm_ctrl.findings()
    );

    // Direction 2 negative: removing push.yml::verify while raising reusable.yml::suite 10m -> 30m
    // must report Increased (10m -> 30m) Violation.
    let rm_inc = checker.check(Some(&called_10), &uncalled_30, &[], &[]);
    assert_eq!(
        rm_inc.outcome(),
        BudgetOutcome::Violation,
        "{:?}",
        rm_inc.findings()
    );
    assert!(rm_inc.findings().iter().any(|f| {
        f.stage().map(super::model::BudgetStage::workflow_path)
            == Some(Path::new(".github/workflows/reusable.yml"))
            && f.stage().map(super::model::BudgetStage::job) == Some("suite")
            && f.previous_limit() == Some(mins(10))
            && f.proposed_limit() == Some(mins(30))
            && f.kind() == &BudgetFindingKind::Violation(BudgetViolationKind::MissingTimingEvidence)
    }));

    // Post-failure control repeat in both directions.
    assert_eq!(
        checker.check(Some(&uncalled_10), &called_10, &[], &[]),
        add_ctrl
    );
    assert_eq!(
        checker.check(Some(&called_10), &uncalled_10, &[], &[]),
        rm_ctrl
    );
}

#[test]
fn ambiguous_caller_removal_with_divergent_base_limits_yields_incomplete() {
    let reusable_input = "\
on:
  workflow_call:
    inputs:
      limit:
        default: 10
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: ${{ inputs.limit }}
";
    let reusable_literal_15 = "\
on: workflow_call
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: 15
";
    let fast_caller = "\
on: push
jobs:
  fast:
    uses: ./.github/workflows/reusable.yml
    with:
      limit: 10
";
    let slow_caller = "\
on: pull_request
jobs:
  slow:
    uses: ./.github/workflows/reusable.yml
    with:
      limit: 20
";

    let base = WorkflowSnapshot::from_files(
        "rev-base",
        &[
            (Path::new(".github/workflows/reusable.yml"), reusable_input),
            (Path::new(".github/workflows/fast.yml"), fast_caller),
            (Path::new(".github/workflows/slow.yml"), slow_caller),
        ],
    );
    let head = WorkflowSnapshot::from_files(
        "rev-head",
        &[(
            Path::new(".github/workflows/reusable.yml"),
            reusable_literal_15,
        )],
    );

    let checker = BudgetChecker::default();
    let report = checker.check(Some(&base), &head, &[], &[]);
    assert_eq!(
        report.outcome(),
        BudgetOutcome::Incomplete,
        "{:?}",
        report.findings()
    );
    assert!(report.findings().iter().any(|f| {
        f.kind()
            == &BudgetFindingKind::Incomplete(BudgetIncompleteKind::AmbiguousStageIdentity {
                workflow: Path::new(".github/workflows/reusable.yml").to_path_buf(),
                job: "suite".to_owned(),
            })
    }));
}

#[test]
fn persistent_stage_key_target_swap_reconciles_declarations_in_both_directions() {
    let wf_a_10 = "\
on: workflow_call
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: 10
";
    let wf_a_30 = "\
on: workflow_call
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: 30
";
    let wf_b_30 = "\
on: workflow_call
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: 30
";
    let push_calls_b = "\
on: push
jobs:
  verify:
    uses: ./.github/workflows/b.yml
";
    let push_calls_a = "\
on: push
jobs:
  verify:
    uses: ./.github/workflows/a.yml
";

    let base_calls_b = WorkflowSnapshot::from_files(
        "rev-base-b",
        &[
            (Path::new(".github/workflows/a.yml"), wf_a_10),
            (Path::new(".github/workflows/b.yml"), wf_b_30),
            (Path::new(".github/workflows/push.yml"), push_calls_b),
        ],
    );
    let head_calls_a_unchanged = WorkflowSnapshot::from_files(
        "rev-head-a-ok",
        &[
            (Path::new(".github/workflows/a.yml"), wf_a_10),
            (Path::new(".github/workflows/b.yml"), wf_b_30),
            (Path::new(".github/workflows/push.yml"), push_calls_a),
        ],
    );
    let head_calls_a_increased = WorkflowSnapshot::from_files(
        "rev-head-a-inc",
        &[
            (Path::new(".github/workflows/a.yml"), wf_a_30),
            (Path::new(".github/workflows/b.yml"), wf_b_30),
            (Path::new(".github/workflows/push.yml"), push_calls_a),
        ],
    );
    let head_calls_b_with_uncalled_a_increased = WorkflowSnapshot::from_files(
        "rev-head-b-inc",
        &[
            (Path::new(".github/workflows/a.yml"), wf_a_30),
            (Path::new(".github/workflows/b.yml"), wf_b_30),
            (Path::new(".github/workflows/push.yml"), push_calls_b),
        ],
    );

    let checker = BudgetChecker::new(BudgetPolicy::new().with_require_approval(false));

    // Controls before failures: swapping target between B(30m) and A(10m) with unchanged limits passes.
    let ctrl_b_to_a = checker.check(Some(&base_calls_b), &head_calls_a_unchanged, &[], &[]);
    assert_eq!(
        ctrl_b_to_a.outcome(),
        BudgetOutcome::Passed,
        "{:?}",
        ctrl_b_to_a.findings()
    );
    let ctrl_a_to_b = checker.check(Some(&head_calls_a_unchanged), &base_calls_b, &[], &[]);
    assert_eq!(
        ctrl_a_to_b.outcome(),
        BudgetOutcome::Passed,
        "{:?}",
        ctrl_a_to_b.findings()
    );

    // Direction 1: push.yml::verify swaps B.yml(30m) -> A.yml(10m -> 30m) while both remain present.
    // Must NOT consume verify/suite as 30 -> 30; must report A.yml::suite 10m -> 30m Violation.
    let swap_b_to_a = checker.check(Some(&base_calls_b), &head_calls_a_increased, &[], &[]);
    assert_eq!(
        swap_b_to_a.outcome(),
        BudgetOutcome::Violation,
        "{:?}",
        swap_b_to_a.findings()
    );
    assert!(swap_b_to_a.findings().iter().any(|f| {
        f.stage().map(super::model::BudgetStage::workflow_path)
            == Some(Path::new(".github/workflows/push.yml"))
            && f.stage().map(super::model::BudgetStage::job) == Some("verify/suite")
            && f.previous_limit() == Some(mins(10))
            && f.proposed_limit() == Some(mins(30))
            && f.kind() == &BudgetFindingKind::Violation(BudgetViolationKind::MissingTimingEvidence)
    }));

    // Direction 2 (reverse): push.yml::verify swaps A.yml(10m) -> B.yml(30m) while now-uncalled
    // A.yml::suite increases 10m -> 30m. Must report A.yml::suite 10m -> 30m Violation.
    let swap_a_to_b = checker.check(
        Some(&head_calls_a_unchanged),
        &head_calls_b_with_uncalled_a_increased,
        &[],
        &[],
    );
    assert_eq!(
        swap_a_to_b.outcome(),
        BudgetOutcome::Violation,
        "{:?}",
        swap_a_to_b.findings()
    );
    assert!(swap_a_to_b.findings().iter().any(|f| {
        f.stage().map(super::model::BudgetStage::workflow_path)
            == Some(Path::new(".github/workflows/a.yml"))
            && f.stage().map(super::model::BudgetStage::job) == Some("suite")
            && f.previous_limit() == Some(mins(10))
            && f.proposed_limit() == Some(mins(30))
            && f.kind() == &BudgetFindingKind::Violation(BudgetViolationKind::MissingTimingEvidence)
    }));

    // Post-failure control repeat in both directions.
    assert_eq!(
        checker.check(Some(&base_calls_b), &head_calls_a_unchanged, &[], &[]),
        ctrl_b_to_a
    );
    assert_eq!(
        checker.check(Some(&head_calls_a_unchanged), &base_calls_b, &[], &[]),
        ctrl_a_to_b
    );
}

#[test]
fn simultaneous_target_swap_and_caller_removal_preserves_removed_stage_change() {
    let wf_b_10 = "\
on: workflow_call
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: 10
";
    let wf_a_10 = "\
on: workflow_call
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: 10
";
    let wf_a_25 = "\
on: workflow_call
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: 25
";
    let wf_a_30 = "\
on: workflow_call
jobs:
  suite:
    runs-on: ubuntu-latest
    timeout-minutes: 30
";
    let base_push_verify_and_nightly = "\
on: push
jobs:
  verify:
    uses: ./.github/workflows/b.yml
  nightly:
    uses: ./.github/workflows/b.yml
";
    let base_push_verify_only = "\
on: push
jobs:
  verify:
    uses: ./.github/workflows/b.yml
";
    let base_separate_nightly = "\
on: schedule
jobs:
  nightly:
    uses: ./.github/workflows/b.yml
";
    let head_push_verify_calls_a = "\
on: push
jobs:
  verify:
    uses: ./.github/workflows/a.yml
";

    let base_same_wf = WorkflowSnapshot::from_files(
        "rev-base-same",
        &[
            (Path::new(".github/workflows/b.yml"), wf_b_10),
            (
                Path::new(".github/workflows/push.yml"),
                base_push_verify_and_nightly,
            ),
        ],
    );
    let base_split_wf = WorkflowSnapshot::from_files(
        "rev-base-split",
        &[
            (Path::new(".github/workflows/b.yml"), wf_b_10),
            (
                Path::new(".github/workflows/push.yml"),
                base_push_verify_only,
            ),
            (
                Path::new(".github/workflows/nightly.yml"),
                base_separate_nightly,
            ),
        ],
    );
    let base_single_caller = WorkflowSnapshot::from_files(
        "rev-base-single",
        &[
            (Path::new(".github/workflows/b.yml"), wf_b_10),
            (
                Path::new(".github/workflows/push.yml"),
                base_push_verify_only,
            ),
        ],
    );

    // Proposed head excludes b.yml and nightly, and points verify to brand-new a.yml::suite.
    let head_unchanged = WorkflowSnapshot::from_files(
        "rev-head-ok",
        &[
            (Path::new(".github/workflows/a.yml"), wf_a_10),
            (
                Path::new(".github/workflows/push.yml"),
                head_push_verify_calls_a,
            ),
        ],
    );
    let head_approved_inc = WorkflowSnapshot::from_files(
        "rev-head-approved",
        &[
            (Path::new(".github/workflows/a.yml"), wf_a_25),
            (
                Path::new(".github/workflows/push.yml"),
                head_push_verify_calls_a,
            ),
        ],
    );
    let head_unproven_inc = WorkflowSnapshot::from_files(
        "rev-head-unproven",
        &[
            (Path::new(".github/workflows/a.yml"), wf_a_30),
            (
                Path::new(".github/workflows/push.yml"),
                head_push_verify_calls_a,
            ),
        ],
    );
    let head_ambiguous_b_kept = WorkflowSnapshot::from_files(
        "rev-head-ambiguous",
        &[
            (Path::new(".github/workflows/a.yml"), wf_a_10),
            (Path::new(".github/workflows/b.yml"), wf_b_10),
            (
                Path::new(".github/workflows/push.yml"),
                head_push_verify_calls_a,
            ),
        ],
    );

    let checker = BudgetChecker::default();

    // 1. Control (same caller workflow): verify swaps B -> new A (10m -> 10m), B and nightly removed.
    //    Must consume only verify/suite and preserve Removed for push.yml::nightly/suite.
    let ctrl_same = checker.check(Some(&base_same_wf), &head_unchanged, &[], &[]);
    assert_eq!(
        ctrl_same.outcome(),
        BudgetOutcome::Passed,
        "{:?}",
        ctrl_same.findings()
    );
    assert_eq!(ctrl_same.changes().len(), 2, "{:?}", ctrl_same.changes());
    assert_eq!(
        ctrl_same.changes()[0].stage().workflow_path(),
        Path::new(".github/workflows/push.yml")
    );
    assert_eq!(ctrl_same.changes()[0].stage().job(), "nightly/suite");
    assert_eq!(ctrl_same.changes()[0].kind(), BudgetChangeKind::Removed);
    assert_eq!(ctrl_same.changes()[0].previous_limit(), Some(mins(10)));
    assert_eq!(ctrl_same.changes()[0].proposed_limit(), None);
    assert_eq!(
        ctrl_same.changes()[1].stage().workflow_path(),
        Path::new(".github/workflows/push.yml")
    );
    assert_eq!(ctrl_same.changes()[1].stage().job(), "verify/suite");
    assert_eq!(ctrl_same.changes()[1].kind(), BudgetChangeKind::Unchanged);
    assert_eq!(ctrl_same.changes()[1].previous_limit(), Some(mins(10)));
    assert_eq!(ctrl_same.changes()[1].proposed_limit(), Some(mins(10)));

    // 2. Control (separate nightly.yml workflow): verify swaps B -> new A (10m -> 10m), B and nightly.yml removed.
    let ctrl_split = checker.check(Some(&base_split_wf), &head_unchanged, &[], &[]);
    assert_eq!(
        ctrl_split.outcome(),
        BudgetOutcome::Passed,
        "{:?}",
        ctrl_split.findings()
    );
    assert_eq!(ctrl_split.changes().len(), 2, "{:?}", ctrl_split.changes());
    assert_eq!(
        ctrl_split.changes()[0].stage().workflow_path(),
        Path::new(".github/workflows/nightly.yml")
    );
    assert_eq!(ctrl_split.changes()[0].stage().job(), "nightly/suite");
    assert_eq!(ctrl_split.changes()[0].kind(), BudgetChangeKind::Removed);
    assert_eq!(ctrl_split.changes()[0].previous_limit(), Some(mins(10)));
    assert_eq!(ctrl_split.changes()[0].proposed_limit(), None);
    assert_eq!(
        ctrl_split.changes()[1].stage().workflow_path(),
        Path::new(".github/workflows/push.yml")
    );
    assert_eq!(ctrl_split.changes()[1].stage().job(), "verify/suite");
    assert_eq!(ctrl_split.changes()[1].kind(), BudgetChangeKind::Unchanged);

    // 3. Control (previous single-caller swap + old target deleted): only verify/suite reported, no duplicate Removed.
    let ctrl_single = checker.check(Some(&base_single_caller), &head_unchanged, &[], &[]);
    assert_eq!(
        ctrl_single.outcome(),
        BudgetOutcome::Passed,
        "{:?}",
        ctrl_single.findings()
    );
    assert_eq!(
        ctrl_single.changes().len(),
        1,
        "{:?}",
        ctrl_single.changes()
    );
    assert_eq!(ctrl_single.changes()[0].stage().job(), "verify/suite");
    assert_eq!(ctrl_single.changes()[0].kind(), BudgetChangeKind::Unchanged);

    // 4. Control (authorized increase 10m -> 25m on verify/suite + nightly/suite Removed).
    let evidence = [TimingEvidence::new(
        ".github/workflows/push.yml",
        "verify/suite",
        "rev-head-approved",
        mins(20),
        3,
        "synthetic-p95",
    )];
    let approvals = [ApprovalRecord::new(
        ".github/workflows/push.yml",
        "verify/suite",
        "rev-head-approved",
        "maintainer-a",
        mins(25),
        "new suite target includes extra checks",
    )];
    let ctrl_approved = checker.check(
        Some(&base_same_wf),
        &head_approved_inc,
        &evidence,
        &approvals,
    );
    assert_eq!(
        ctrl_approved.outcome(),
        BudgetOutcome::Passed,
        "{:?}",
        ctrl_approved.findings()
    );
    assert_eq!(ctrl_approved.changes().len(), 2);
    assert_eq!(ctrl_approved.changes()[0].stage().job(), "nightly/suite");
    assert_eq!(ctrl_approved.changes()[0].kind(), BudgetChangeKind::Removed);
    assert_eq!(ctrl_approved.changes()[1].stage().job(), "verify/suite");
    assert_eq!(
        ctrl_approved.changes()[1].kind(),
        BudgetChangeKind::Increased
    );
    assert_eq!(ctrl_approved.changes()[1].previous_limit(), Some(mins(10)));
    assert_eq!(ctrl_approved.changes()[1].proposed_limit(), Some(mins(25)));

    // 5. Negative: simultaneous swap to new A (10m -> 30m) without evidence while excluding B and nightly
    //    must flag Violation on verify/suite AND still record Removed for nightly/suite.
    let violation = checker.check(Some(&base_same_wf), &head_unproven_inc, &[], &[]);
    assert_eq!(
        violation.outcome(),
        BudgetOutcome::Violation,
        "{:?}",
        violation.findings()
    );
    assert!(violation.findings().iter().any(|f| {
        f.stage().map(super::model::BudgetStage::workflow_path)
            == Some(Path::new(".github/workflows/push.yml"))
            && f.stage().map(super::model::BudgetStage::job) == Some("verify/suite")
            && f.previous_limit() == Some(mins(10))
            && f.proposed_limit() == Some(mins(30))
            && f.kind() == &BudgetFindingKind::Violation(BudgetViolationKind::MissingTimingEvidence)
    }));
    assert_eq!(violation.changes().len(), 2, "{:?}", violation.changes());
    assert_eq!(violation.changes()[0].stage().job(), "nightly/suite");
    assert_eq!(violation.changes()[0].kind(), BudgetChangeKind::Removed);
    assert_eq!(violation.changes()[0].previous_limit(), Some(mins(10)));
    assert_eq!(violation.changes()[0].proposed_limit(), None);
    assert_eq!(violation.changes()[1].stage().job(), "verify/suite");
    assert_eq!(violation.changes()[1].kind(), BudgetChangeKind::Increased);

    // 6. Ambiguous guard preserved when B remains present as uncalled while verify switches to new A.
    let ambiguous = checker.check(Some(&base_same_wf), &head_ambiguous_b_kept, &[], &[]);
    assert_eq!(
        ambiguous.outcome(),
        BudgetOutcome::Incomplete,
        "{:?}",
        ambiguous.findings()
    );
    assert!(ambiguous.findings().iter().any(|f| {
        f.kind()
            == &BudgetFindingKind::Incomplete(BudgetIncompleteKind::AmbiguousStageIdentity {
                workflow: Path::new(".github/workflows/a.yml").to_path_buf(),
                job: "suite".to_owned(),
            })
    }));

    // 7. Post-failure control repeat confirms zero leaked state.
    assert_eq!(
        checker.check(Some(&base_same_wf), &head_unchanged, &[], &[]),
        ctrl_same
    );
    assert_eq!(
        checker.check(Some(&base_split_wf), &head_unchanged, &[], &[]),
        ctrl_split
    );
    assert_eq!(
        checker.check(Some(&base_single_caller), &head_unchanged, &[], &[]),
        ctrl_single
    );
    assert_eq!(
        checker.check(
            Some(&base_same_wf),
            &head_approved_inc,
            &evidence,
            &approvals
        ),
        ctrl_approved
    );
}
