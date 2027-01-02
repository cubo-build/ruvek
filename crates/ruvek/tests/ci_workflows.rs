#![cfg(feature = "ci")]

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use ruvek::ci::workflows::{
    FindingKind, IncompleteKind, Limits, Outcome, Policy, Rule, ViolationKind, WorkflowChecker,
};

const PINNED_CHECKOUT: &str = "actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11";
const PINNED_REF: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct TempRepo {
    root: PathBuf,
}

impl TempRepo {
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::temp_dir().canonicalize().unwrap();
        let root = loop {
            let candidate = base.join(format!(
                "ruvek-ci-workflows-{label}-{}-{}",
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

fn control_workflow() -> String {
    format!(
        "\
name: Control CI
on:
  pull_request:
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - name: Least-privilege checkout
        uses: {PINNED_CHECKOUT}
        with:
          persist-credentials: false
      - name: Inert heredoc and safe command
        env:
          BUILD_REF: {PINNED_REF}
        run: |
          cat <<'EXAMPLE'
          # Documentation sample (unbalanced paren
          uses: actions/checkout@v4
          BUILD_REF=main
          echo \"${{{{ github.event.pull_request.title }}}}\"
          set -n
          EXAMPLE
          echo \"running on ${{{{ github.sha }}}}\"
"
    )
}

#[test]
fn repository_fixture_control_negative_and_post_failure_control_repeat() {
    let checker = WorkflowChecker::default();

    // 1. Control: least-privilege checkout + inert heredoc passes.
    let control_repo = TempRepo::new("control");
    control_repo.write(".github/workflows/ci.yml", &control_workflow());
    let first_control = checker.check_repository(control_repo.path());
    assert_eq!(
        first_control.outcome(),
        Outcome::Passed,
        "{:?}",
        first_control.findings()
    );
    assert_eq!(first_control.files_checked(), 1);
    assert_eq!(first_control.reachable_steps(), 2);

    // 2. Negative: active checkout missing persist-credentials: false and untrusted expression.
    let negative_repo = TempRepo::new("negative");
    negative_repo.write(
        ".github/workflows/ci.yml",
        &format!(
            "\
on: pull_request
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout with default credentials
        uses: {PINNED_CHECKOUT}
      - name: Active untrusted expression
        run: echo \"${{{{ github.event.pull_request.title }}}}\"
"
        ),
    );
    let negative = checker.check_repository(negative_repo.path());
    assert_eq!(negative.outcome(), Outcome::Violation);
    assert_eq!(negative.findings().len(), 2);
    assert!(
        negative
            .findings()
            .iter()
            .any(|f| f.rule() == Some(Rule::CheckoutCredentials))
    );
    assert!(
        negative
            .findings()
            .iter()
            .any(|f| f.rule() == Some(Rule::UntrustedExpressions))
    );

    // 3. Incomplete: recursive YAML alias must fail closed as Incomplete.
    let recursive_repo = TempRepo::new("recursive");
    recursive_repo.write(".github/workflows/ci.yml", "loop: &loop\n  next: *loop\n");
    let recursive = checker.check_repository(recursive_repo.path());
    assert_eq!(recursive.outcome(), Outcome::Incomplete);
    assert!(matches!(
        recursive.findings()[0].kind(),
        FindingKind::Incomplete(IncompleteKind::RecursiveAlias { name }) if name == "loop"
    ));

    // 4. Repeat control after failures to verify zero leaked state.
    let repeated_control = checker.check_repository(control_repo.path());
    assert_eq!(repeated_control, first_control);
}

#[test]
fn repository_fixture_overridden_ref_noexec_and_local_action_regression() {
    let checker = WorkflowChecker::new(Policy::new().with_limits(Limits::new()));
    let repo = TempRepo::new("regression");
    repo.write(
        ".github/workflows/ci.yml",
        &format!(
            "\
on: push
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - name: Local composite action
        uses: ./.github/actions/verify
      - name: Noexec protects inert block but not outer reassignment
        env:
          FETCH_REF: {PINNED_REF}
        run: |
          (set -n; FETCH_REF=ignored; echo \"${{{{ github.event.issue.title }}}}\")
          FETCH_REF=main
"
        ),
    );
    repo.write(
        ".github/actions/verify/action.yml",
        &format!(
            "\
name: Verify
runs:
  using: composite
  steps:
    - name: Safe checkout
      uses: {PINNED_CHECKOUT}
      with:
        persist-credentials: false
"
        ),
    );

    let report = checker.check_repository(repo.path());
    assert_eq!(report.outcome(), Outcome::Violation);
    assert_eq!(report.files_checked(), 2);
    assert_eq!(report.findings().len(), 1);
    assert_eq!(
        report.findings()[0].rule(),
        Some(Rule::OverriddenReferences)
    );
    assert_eq!(report.findings()[0].location().line(), 15);
    assert_eq!(
        report.findings()[0].kind(),
        &FindingKind::Violation(ViolationKind::OverriddenReference {
            name: "FETCH_REF".to_owned(),
            previous: PINNED_REF.to_owned(),
            current: "main".to_owned(),
        })
    );
}

#[test]
fn repository_fixture_empty_yaml_executable_heredoc_and_shell_inheritance() {
    let checker = WorkflowChecker::default();

    let empty_repo = TempRepo::new("empty-yaml");
    empty_repo.write(".github/workflows/empty.yml", "# only a comment\n");
    let empty_report = checker.check_repository(empty_repo.path());
    assert_eq!(empty_report.outcome(), Outcome::Incomplete);
    assert!(matches!(
        empty_report.findings()[0].kind(),
        FindingKind::Incomplete(IncompleteKind::ParseError { .. })
    ));

    let shell_repo = TempRepo::new("shell-inherit");
    shell_repo.write(
        ".github/workflows/ci.yml",
        "\
on: issues
permissions: write-all
defaults:
  run:
    shell: bash -n {0}
jobs:
  checked:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - name: Inherited noexec ignores command
        run: echo ${{ github.event.issue.title }}
      - name: Explicit bash executes heredoc
        shell: bash
        run: |
          bash <<'EOF'
          echo ${{ github.event.issue.title }}
          EOF
",
    );
    let report = checker.check_repository(shell_repo.path());
    assert_eq!(report.outcome(), Outcome::Violation);
    assert_eq!(report.findings().len(), 1);
    assert_eq!(
        report.findings()[0].rule(),
        Some(Rule::UntrustedExpressions)
    );
    assert_eq!(report.findings()[0].location().line(), 18);
    assert_eq!(
        report.findings()[0].location().step(),
        Some("Explicit bash executes heredoc")
    );
}

#[test]
fn repository_fixture_script_position_dynamic_runs_on_missing_jobs_and_checkout_only_policy() {
    let default_checker = WorkflowChecker::default();
    let checkout_only = WorkflowChecker::new(Policy::empty().with_rule(Rule::CheckoutCredentials));

    // 1. `{}` and missing-jobs workflows fail closed as Incomplete; valid jobs pass.
    for (label, yaml) in [
        ("empty-brace", "{}\n"),
        ("missing-jobs", "on: push\npermissions:\n  contents: read\n"),
        (
            "empty-jobs-map",
            "on: push\npermissions:\n  contents: read\njobs: {}\n",
        ),
    ] {
        let repo = TempRepo::new(label);
        repo.write(".github/workflows/ci.yml", yaml);
        let report = default_checker.check_repository(repo.path());
        assert_eq!(report.outcome(), Outcome::Incomplete);
        assert!(matches!(
            report.findings()[0].kind(),
            FindingKind::Incomplete(IncompleteKind::ParseError { .. })
        ));
    }
    let valid_jobs_repo = TempRepo::new("valid-jobs");
    valid_jobs_repo.write(".github/workflows/ci.yml", &control_workflow());
    assert_eq!(
        default_checker
            .check_repository(valid_jobs_repo.path())
            .outcome(),
        Outcome::Passed
    );

    // 2. `bash {0} -n` executes and flags violations, while `bash -n {0}` skips execution.
    let script_pos_repo = TempRepo::new("script-pos");
    script_pos_repo.write(
        ".github/workflows/ci.yml",
        "\
on: issues
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - name: Noexec flag before placeholder
        shell: bash -n {0}
        run: echo ${{ github.event.issue.title }}
      - name: Trailing -n passed to script
        shell: bash {0} -n
        run: echo ${{ github.event.issue.title }}
",
    );
    let script_pos_report = default_checker.check_repository(script_pos_repo.path());
    assert_eq!(script_pos_report.outcome(), Outcome::Violation);
    assert_eq!(script_pos_report.findings().len(), 1);
    assert_eq!(
        script_pos_report.findings()[0].location().step(),
        Some("Trailing -n passed to script")
    );
    assert_eq!(script_pos_report.findings()[0].location().line(), 13);

    // 3. Dynamic `runs-on` that may select Windows is Incomplete without `shell:`,
    //    passes with `defaults.run.shell: bash` (inverse control), and skips shell
    //    analysis when only `CheckoutCredentials` is active (case 4 + inverse control).
    let dynamic_unproven_repo = TempRepo::new("dynamic-unproven");
    dynamic_unproven_repo.write(
        ".github/workflows/ci.yml",
        &format!(
            "\
on: pull_request
permissions:
  contents: read
jobs:
  matrix:
    runs-on: ${{{{ matrix.os }}}}
    strategy:
      matrix:
        os: [ubuntu-latest, windows-latest]
    steps:
      - name: Safe checkout
        uses: {PINNED_CHECKOUT}
        with:
          persist-credentials: false
      - name: Unproven default shell on matrix
        run: echo ok
"
        ),
    );
    let full_policy_report = default_checker.check_repository(dynamic_unproven_repo.path());
    assert_eq!(full_policy_report.outcome(), Outcome::Incomplete);
    assert_eq!(
        full_policy_report.findings()[0].kind(),
        &FindingKind::Incomplete(IncompleteKind::UnsupportedShell {
            shell: "unproven".to_owned(),
        })
    );

    let checkout_only_report = checkout_only.check_repository(dynamic_unproven_repo.path());
    assert_eq!(
        checkout_only_report.outcome(),
        Outcome::Passed,
        "{:?}",
        checkout_only_report.findings()
    );

    let dynamic_proven_repo = TempRepo::new("dynamic-proven");
    dynamic_proven_repo.write(
        ".github/workflows/ci.yml",
        &format!(
            "\
on: pull_request
permissions:
  contents: read
jobs:
  matrix:
    runs-on: ${{{{ matrix.os }}}}
    strategy:
      matrix:
        os: [ubuntu-latest, windows-latest]
    defaults:
      run:
        shell: bash
    steps:
      - name: Safe checkout
        uses: {PINNED_CHECKOUT}
        with:
          persist-credentials: false
      - name: Proven bash across matrix
        run: echo ok
"
        ),
    );
    let proven_report = default_checker.check_repository(dynamic_proven_repo.path());
    assert_eq!(
        proven_report.outcome(),
        Outcome::Passed,
        "{:?}",
        proven_report.findings()
    );
}

#[test]
fn repository_fixture_positive_platform_evidence_and_evaluable_job_steps_or_uses() {
    let checker = WorkflowChecker::default();

    // 1. `ubuntu-latest + self-hosted` matrix without `shell:` is Incomplete;
    //    explicit `shell: bash` or positive `[self-hosted, linux]` passes.
    let mixed_self_hosted_repo = TempRepo::new("mixed-self-hosted");
    mixed_self_hosted_repo.write(
        ".github/workflows/ci.yml",
        "\
on: pull_request
permissions:
  contents: read
jobs:
  verify:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-latest, self-hosted]
    steps:
      - run: echo ok
",
    );
    let mixed_report = checker.check_repository(mixed_self_hosted_repo.path());
    assert_eq!(mixed_report.outcome(), Outcome::Incomplete);
    assert_eq!(
        mixed_report.findings()[0].kind(),
        &FindingKind::Incomplete(IncompleteKind::UnsupportedShell {
            shell: "unproven".to_owned(),
        })
    );

    let positive_os_repo = TempRepo::new("positive-os");
    positive_os_repo.write(
        ".github/workflows/ci.yml",
        "\
on: pull_request
permissions:
  contents: read
jobs:
  mixed_with_bash:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-latest, self-hosted]
    defaults:
      run:
        shell: bash
    steps:
      - run: echo ok
  linux_self_hosted:
    runs-on: [self-hosted, linux]
    steps:
      - run: echo ok
",
    );
    let positive_os_report = checker.check_repository(positive_os_repo.path());
    assert_eq!(
        positive_os_report.outcome(),
        Outcome::Passed,
        "{:?}",
        positive_os_report.findings()
    );

    // 2. Reachable jobs with map-formatted `steps:` or without valid `uses` / `steps` fail closed;
    //    valid local reusable workflow `uses:` and sequence `steps:` pass.
    for (label, yaml) in [
        (
            "map-steps-job",
            "\
on: push
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      first:
        run: echo ${{ github.event.issue.title }}
",
        ),
        (
            "missing-uses-and-steps-job",
            "\
on: push
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
",
        ),
        (
            "invalid-job-uses",
            "\
on: push
permissions:
  contents: read
jobs:
  verify:
    uses: not-a-reusable-workflow
",
        ),
    ] {
        let repo = TempRepo::new(label);
        repo.write(".github/workflows/ci.yml", yaml);
        let report = checker.check_repository(repo.path());
        assert_eq!(
            report.outcome(),
            Outcome::Incomplete,
            "{label}: {:?}",
            report.findings()
        );
        assert!(matches!(
            report.findings()[0].kind(),
            FindingKind::Incomplete(IncompleteKind::ParseError { .. })
        ));
    }

    let valid_reusable_repo = TempRepo::new("valid-reusable-and-steps");
    valid_reusable_repo.write(
        ".github/workflows/caller.yml",
        "\
on: push
permissions:
  contents: read
jobs:
  call_local:
    uses: ./.github/workflows/reusable.yml
",
    );
    valid_reusable_repo.write(
        ".github/workflows/reusable.yml",
        &format!(
            "\
on: workflow_call
permissions:
  contents: read
jobs:
  exec:
    runs-on: ubuntu-latest
    steps:
      - uses: {PINNED_CHECKOUT}
        with:
          persist-credentials: false
      - run: echo ok
"
        ),
    );
    let valid_reusable_report = checker.check_repository(valid_reusable_repo.path());
    assert_eq!(
        valid_reusable_report.outcome(),
        Outcome::Passed,
        "{:?}",
        valid_reusable_report.findings()
    );
    assert_eq!(valid_reusable_report.files_checked(), 2);
    assert_eq!(valid_reusable_report.reachable_steps(), 2);
}

#[test]
fn repository_fixture_job_uses_requires_analyzed_local_workflow_and_strict_external_path() {
    let checker = WorkflowChecker::default();

    // 1a. `reusable.YML` existing on disk without analysis must NOT satisfy `uses: ./.github/workflows/reusable.YML`.
    let upper_ref_repo = TempRepo::new("reusable-upper-ref");
    upper_ref_repo.write(
        ".github/workflows/caller.yml",
        "\
on: push
permissions:
  contents: read
jobs:
  call:
    uses: ./.github/workflows/reusable.YML
",
    );
    upper_ref_repo.write(
        ".github/workflows/reusable.YML",
        "\
on: workflow_call
permissions:
  contents: read
jobs:
  exec:
    runs-on: ubuntu-latest
    steps:
      - run: echo ${{ github.event.issue.title }}
",
    );
    let upper_ref_report = checker.check_repository(upper_ref_repo.path());
    assert_eq!(upper_ref_report.outcome(), Outcome::Incomplete);

    // 1b. Even when caller writes lowercase `uses: ./.github/workflows/reusable.yml` on a
    //     case-insensitive filesystem where only `reusable.YML` exists on disk, `reusable.YML`
    //     was not discovered into `parsed_workflows`, so evaluation must be `Incomplete`.
    let case_mismatch_repo = TempRepo::new("reusable-case-mismatch");
    case_mismatch_repo.write(
        ".github/workflows/caller.yml",
        "\
on: push
permissions:
  contents: read
jobs:
  call:
    uses: ./.github/workflows/reusable.yml
",
    );
    case_mismatch_repo.write(
        ".github/workflows/reusable.YML",
        "\
on: workflow_call
permissions:
  contents: read
jobs:
  exec:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
",
    );
    let case_mismatch_report = checker.check_repository(case_mismatch_repo.path());
    assert_eq!(case_mismatch_report.outcome(), Outcome::Incomplete);
    assert!(matches!(
        case_mismatch_report.findings()[0].kind(),
        FindingKind::Incomplete(IncompleteKind::UnresolvedLocalReference { reference })
            if reference == "./.github/workflows/reusable.yml"
    ));

    // 1c. Inverse control: discovered `.yml` and `.yaml` local callees are effectively analyzed
    //     across inline, literal-with-newline (`|`), and literal-without-newline (`|-`) `job.uses`
    //     forms (violations inside the callee block as `Violation`; multi-line/unmatched literal
    //     forms fail closed as `Incomplete`).
    for (label, uses_block) in [
        ("inline", "    uses: ./.github/workflows/reusable.yaml"),
        (
            "literal-with-newline",
            "    uses: |\n      ./.github/workflows/reusable.yaml",
        ),
        (
            "literal-without-newline",
            "    uses: |-\n      ./.github/workflows/reusable.yaml",
        ),
    ] {
        let analyzed_violation_repo = TempRepo::new(&format!("reusable-violation-{label}"));
        analyzed_violation_repo.write(
            ".github/workflows/caller.yml",
            &format!(
                "\
on: issues
permissions:
  contents: read
jobs:
  call:
{uses_block}
"
            ),
        );
        analyzed_violation_repo.write(
            ".github/workflows/reusable.yaml",
            "\
on: workflow_call
permissions:
  contents: read
jobs:
  exec:
    runs-on: ubuntu-latest
    steps:
      - run: echo ${{ github.event.issue.title }}
",
        );
        let analyzed_violation = checker.check_repository(analyzed_violation_repo.path());
        assert_eq!(
            analyzed_violation.outcome(),
            Outcome::Violation,
            "{label}: {:?}",
            analyzed_violation.findings()
        );
        assert_eq!(analyzed_violation.reachable_steps(), 1, "{label}");
        assert_eq!(
            analyzed_violation.findings()[0].rule(),
            Some(Rule::UntrustedExpressions),
            "{label}"
        );
    }

    let multiline_literal_repo = TempRepo::new("reusable-multiline-literal");
    multiline_literal_repo.write(
        ".github/workflows/caller.yml",
        "\
on: issues
permissions:
  contents: read
jobs:
  call:
    uses: |
      ./.github/workflows/reusable.yaml
      ./.github/workflows/extra.yaml
",
    );
    multiline_literal_repo.write(
        ".github/workflows/reusable.yaml",
        "\
on: workflow_call
permissions:
  contents: read
jobs:
  exec:
    runs-on: ubuntu-latest
    steps:
      - run: echo ${{ github.event.issue.title }}
",
    );
    let multiline_report = checker.check_repository(multiline_literal_repo.path());
    assert_eq!(multiline_report.outcome(), Outcome::Incomplete);

    // 2. `owner/repo/foo.yml@SHA40` is rejected as `Incomplete` on a job, whereas
    //    `owner/repo/.github/workflows/foo.{yml,yaml}@SHA40` on jobs and standard
    //    action references in `steps` pass (and `@v1` on a job triggers `ActionPinning`).
    let invalid_ext_job_repo = TempRepo::new("invalid-external-job-uses");
    invalid_ext_job_repo.write(
        ".github/workflows/ci.yml",
        &format!(
            "\
on: push
permissions:
  contents: read
jobs:
  bad_external:
    uses: owner/repo/foo.yml@{PINNED_REF}
"
        ),
    );
    let invalid_ext_report = checker.check_repository(invalid_ext_job_repo.path());
    assert_eq!(invalid_ext_report.outcome(), Outcome::Incomplete);
    assert!(matches!(
        invalid_ext_report.findings()[0].kind(),
        FindingKind::Incomplete(IncompleteKind::ParseError { .. })
    ));

    let valid_ext_and_steps_repo = TempRepo::new("valid-external-job-and-step-actions");
    valid_ext_and_steps_repo.write(
        ".github/workflows/ci.yml",
        &format!(
            "\
on: push
permissions:
  contents: read
jobs:
  reusable_yml:
    uses: owner/repo/.github/workflows/build.yml@{PINNED_REF}
  reusable_yaml:
    uses: owner/repo/.github/workflows/release.yaml@{PINNED_REF}
  step_actions:
    runs-on: ubuntu-latest
    steps:
      - uses: {PINNED_CHECKOUT}
        with:
          persist-credentials: false
      - uses: owner/repo/sub-action@{PINNED_REF}
"
        ),
    );
    let valid_ext_report = checker.check_repository(valid_ext_and_steps_repo.path());
    assert_eq!(
        valid_ext_report.outcome(),
        Outcome::Passed,
        "{:?}",
        valid_ext_report.findings()
    );
    assert_eq!(valid_ext_report.reachable_steps(), 2);
}
