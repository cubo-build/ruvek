use std::path::Path;

use super::{
    FindingKind, IncompleteKind, Limits, Outcome, Policy, Rule, ViolationKind, WorkflowChecker,
};

const PINNED_CHECKOUT: &str = "actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11";
const PINNED_SHA: &str = "0123456789abcdef0123456789abcdef01234567";

const CONTROL_WORKFLOW: &str = "\
name: CI
on: [push, pull_request]
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        with:
          persist-credentials: false
      - name: Inert heredoc sample
        env:
          TOOL_REF: 0123456789abcdef0123456789abcdef01234567
        run: |
          cat <<'NOTE'
          example (unbalanced paren
          TOOL_REF=main
          echo \"${{ github.event.issue.title }}\"
          set -n
          NOTE
          # comment mentioning ${{ github.event.pull_request.body }}
          echo \"safe ${{ github.sha }}\"
";

#[test]
fn control_least_privilege_checkout_and_inert_heredoc_pass() {
    let checker = WorkflowChecker::default();
    let report = checker.check_str(".github/workflows/ci.yml", CONTROL_WORKFLOW);
    assert_eq!(report.outcome(), Outcome::Passed, "{:?}", report.findings());
    assert!(report.is_passed());
    assert_eq!(report.files_checked(), 1);
    assert_eq!(report.reachable_steps(), 2);
    assert_eq!(report.skipped_steps(), 0);
    assert!(report.findings().is_empty());
}

#[test]
fn active_checkout_without_persist_credentials_false_blocks() {
    let workflow = format!(
        "\
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: Default checkout
        uses: {PINNED_CHECKOUT}
      - name: Explicit true checkout
        uses: {PINNED_CHECKOUT}
        with:
          persist-credentials: true
"
    );
    let checker = WorkflowChecker::default();
    let report = checker.check_str(".github/workflows/ci.yml", &workflow);
    assert_eq!(report.outcome(), Outcome::Violation);
    assert_eq!(report.findings().len(), 2);

    let first = &report.findings()[0];
    assert_eq!(first.rule(), Some(Rule::CheckoutCredentials));
    assert_eq!(first.location().line(), 9);
    assert_eq!(first.location().job(), Some("build"));
    assert_eq!(first.location().step(), Some("Default checkout"));
    assert_eq!(
        first.kind(),
        &FindingKind::Violation(ViolationKind::DisallowedCheckoutCredentials {
            action: PINNED_CHECKOUT.to_owned(),
            persist_credentials: None,
        })
    );

    let second = &report.findings()[1];
    assert_eq!(second.rule(), Some(Rule::CheckoutCredentials));
    assert_eq!(second.location().line(), 13);
    assert_eq!(second.location().step(), Some("Explicit true checkout"));
    assert_eq!(
        second.kind(),
        &FindingKind::Violation(ViolationKind::DisallowedCheckoutCredentials {
            action: PINNED_CHECKOUT.to_owned(),
            persist_credentials: Some("true".to_owned()),
        })
    );
}

#[test]
fn untrusted_expression_in_active_command_blocks() {
    let workflow = "\
on: issues
permissions:
  contents: read
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - name: Print title
        run: |
          echo \"safe\"
          echo \"${{ github.event.issue.title }}\"
          bash -ec 'echo \"${{ github.head_ref }}\"'
";
    let checker = WorkflowChecker::default();
    let report = checker.check_str(".github/workflows/triage.yml", workflow);
    assert_eq!(report.outcome(), Outcome::Violation);
    assert!(report.findings().iter().any(|f| {
        f.rule() == Some(Rule::UntrustedExpressions)
            && f.location().line() == 11
            && matches!(
                f.kind(),
                FindingKind::Violation(ViolationKind::UntrustedExpression { expression })
                    if expression == "github.event.issue.title"
            )
    }));
    assert!(report.findings().iter().any(|f| {
        f.rule() == Some(Rule::UntrustedExpressions)
            && f.location().line() == 12
            && matches!(
                f.kind(),
                FindingKind::Violation(ViolationKind::UntrustedExpression { expression })
                    if expression == "github.head_ref"
            )
    }));
}

#[test]
fn permissions_inheritance_and_override_are_resolved() {
    let missing = "\
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
";
    let checker = WorkflowChecker::default();
    let report = checker.check_str(".github/workflows/missing.yml", missing);
    assert_eq!(report.outcome(), Outcome::Violation);
    assert_eq!(report.findings().len(), 1);
    assert_eq!(
        report.findings()[0].kind(),
        &FindingKind::Violation(ViolationKind::MissingPermissions)
    );
    assert_eq!(report.findings()[0].location().job(), Some("build"));

    let overridden_write_all = "\
on: push
permissions:
  contents: read
jobs:
  safe:
    runs-on: ubuntu-latest
    steps:
      - run: echo safe
  broad:
    runs-on: ubuntu-latest
    permissions: write-all
    steps:
      - run: echo broad
";
    let report = checker.check_str(".github/workflows/override.yml", overridden_write_all);
    assert_eq!(report.outcome(), Outcome::Violation);
    assert_eq!(report.findings().len(), 1);
    assert_eq!(report.findings()[0].location().job(), Some("broad"));
    assert_eq!(
        report.findings()[0].kind(),
        &FindingKind::Violation(ViolationKind::ExcessivePermissions {
            value: "write-all".to_owned(),
        })
    );
}

#[test]
fn overridden_shell_reference_blocks_only_when_executable() {
    let workflow = format!(
        "\
on: push
permissions:
  contents: read
jobs:
  fetch:
    runs-on: ubuntu-latest
    env:
      TOOL_REF: {PINNED_SHA}
    steps:
      - name: Reassign after subshell noexec
        run: |
          (set -n; TOOL_REF=ignored)
          TOOL_REF=main
          echo \"$TOOL_REF\"
"
    );
    let checker = WorkflowChecker::default();
    let report = checker.check_str(".github/workflows/fetch.yml", &workflow);
    assert_eq!(report.outcome(), Outcome::Violation);
    assert_eq!(report.findings().len(), 1);
    let finding = &report.findings()[0];
    assert_eq!(finding.rule(), Some(Rule::OverriddenReferences));
    assert_eq!(finding.location().line(), 13);
    assert_eq!(
        finding.kind(),
        &FindingKind::Violation(ViolationKind::OverriddenReference {
            name: "TOOL_REF".to_owned(),
            previous: PINNED_SHA.to_owned(),
            current: "main".to_owned(),
        })
    );
}

#[test]
fn yaml_alias_merge_override_is_enforced() {
    let workflow = format!(
        "\
on: push
permissions:
  contents: read
x-defaults: &checkout_defaults
  persist-credentials: false
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: Safe alias checkout
        uses: {PINNED_CHECKOUT}
        with: *checkout_defaults
      - name: Overridden alias checkout
        uses: {PINNED_CHECKOUT}
        with:
          <<: *checkout_defaults
          persist-credentials: true
"
    );
    let checker = WorkflowChecker::default();
    let report = checker.check_str(".github/workflows/alias.yml", &workflow);
    assert_eq!(report.outcome(), Outcome::Violation);
    assert_eq!(report.findings().len(), 1);
    assert_eq!(
        report.findings()[0].location().step(),
        Some("Overridden alias checkout")
    );
    assert_eq!(
        report.findings()[0].kind(),
        &FindingKind::Violation(ViolationKind::DisallowedCheckoutCredentials {
            action: PINNED_CHECKOUT.to_owned(),
            persist_credentials: Some("true".to_owned()),
        })
    );
}

#[test]
fn shell_noexec_mode_is_scoped_to_its_shell() {
    let inert = "\
on: issues
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - name: Syntax check only
        run: |
          bash -n -c 'echo \"${{ github.event.issue.title }}\"'
          sh -o noexec -c 'echo \"${{ github.head_ref }}\"'
          set -n
          echo \"${{ github.event.issue.body }}\"
";
    let checker = WorkflowChecker::default();
    let report = checker.check_str(".github/workflows/noexec.yml", inert);
    assert_eq!(report.outcome(), Outcome::Passed, "{:?}", report.findings());

    let escaped_subshell = "\
on: issues
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - name: Subshell noexec then active command
        run: |
          (set -o noexec; echo \"${{ github.event.issue.body }}\")
          echo \"${{ github.event.issue.title }}\"
";
    let report = checker.check_str(".github/workflows/subshell.yml", escaped_subshell);
    assert_eq!(report.outcome(), Outcome::Violation);
    assert_eq!(report.findings().len(), 1);
    assert_eq!(report.findings()[0].location().line(), 11);
}

#[test]
fn recursive_aliases_and_alias_bombs_are_incomplete() {
    let checker = WorkflowChecker::default();

    let direct = "\
on: push
a: &a
  self: *a
";
    let report = checker.check_str(".github/workflows/direct.yml", direct);
    assert_eq!(report.outcome(), Outcome::Incomplete);
    assert!(matches!(
        report.findings()[0].kind(),
        FindingKind::Incomplete(IncompleteKind::RecursiveAlias { name }) if name == "a"
    ));

    let flow_recursive = "a: &a [*a]\n";
    let report = checker.check_str(".github/workflows/flow.yml", flow_recursive);
    assert_eq!(report.outcome(), Outcome::Incomplete);
    assert!(matches!(
        report.findings()[0].kind(),
        FindingKind::Incomplete(IncompleteKind::RecursiveAlias { name }) if name == "a"
    ));

    let mutual = "\
a: &a
  b: *b
b: &b
  a: *a
";
    let report = checker.check_str(".github/workflows/mutual.yml", mutual);
    assert_eq!(report.outcome(), Outcome::Incomplete);
    assert!(matches!(
        report.findings()[0].kind(),
        FindingKind::Incomplete(IncompleteKind::RecursiveAlias { .. })
    ));

    let bomb = "\
a: &a [x, x]
b: &b [*a, *a]
c: &c [*b, *b]
d: &d [*c, *c]
e: &e [*d, *d]
f: &f [*e, *e]
g: &g [*f, *f]
";
    let tight = WorkflowChecker::new(Policy::new().with_limits(Limits::new().with_max_aliases(10)));
    let report = tight.check_str(".github/workflows/bomb.yml", bomb);
    assert_eq!(report.outcome(), Outcome::Incomplete);
    assert!(matches!(
        report.findings()[0].kind(),
        FindingKind::Incomplete(
            IncompleteKind::AliasLimit { .. } | IncompleteKind::AliasDepthLimit { .. }
        )
    ));
}

#[test]
fn size_and_depth_limits_fail_closed_as_incomplete() {
    let small_limit = WorkflowChecker::new(
        Policy::new().with_limits(Limits::new().with_max_file_bytes(64).with_max_depth(4)),
    );
    let report = small_limit.check_str(".github/workflows/big.yml", CONTROL_WORKFLOW);
    assert_eq!(report.outcome(), Outcome::Incomplete);
    assert_eq!(
        report.findings()[0].kind(),
        &FindingKind::Incomplete(IncompleteKind::FileSizeLimit { max_bytes: 64 })
    );

    let deep = "a: [[[[[1]]]]]\n";
    let report = small_limit.check_str(".github/workflows/deep.yml", deep);
    assert_eq!(report.outcome(), Outcome::Incomplete);
    assert_eq!(
        report.findings()[0].kind(),
        &FindingKind::Incomplete(IncompleteKind::DepthLimit { max_depth: 4 })
    );
}

#[test]
fn unreachable_steps_jobs_and_callable_workflows_are_skipped() {
    let workflow = "\
on: push
permissions:
  contents: read
jobs:
  disabled:
    if: false
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo \"${{ github.event.issue.title }}\"
  downstream:
    needs: disabled
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
  active:
    runs-on: ubuntu-latest
    steps:
      - if: ${{ false }}
        uses: actions/checkout@v4
      - run: echo ok
";
    let checker = WorkflowChecker::default();
    let report = checker.check_str(".github/workflows/reach.yml", workflow);
    assert_eq!(report.outcome(), Outcome::Passed, "{:?}", report.findings());
    assert_eq!(report.reachable_steps(), 1);
    assert_eq!(report.skipped_steps(), 4);
}

#[test]
fn unresolved_local_reference_is_incomplete() {
    let workflow = "\
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/actions/missing
";
    let checker = WorkflowChecker::default();
    let report = checker.check_str(".github/workflows/local.yml", workflow);
    assert_eq!(report.outcome(), Outcome::Incomplete);
    assert!(matches!(
        report.findings()[0].kind(),
        FindingKind::Incomplete(IncompleteKind::UnresolvedLocalReference { reference })
            if reference == "./.github/actions/missing"
    ));
}

#[test]
fn declared_policy_rules_only_enforce_selected_rules() {
    let workflow = "\
on: issues
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo \"${{ github.event.issue.title }}\"
";
    let checker = WorkflowChecker::new(Policy::empty().with_rule(Rule::UntrustedExpressions));
    let report = checker.check_str(".github/workflows/selective.yml", workflow);
    assert_eq!(report.outcome(), Outcome::Violation);
    assert_eq!(report.findings().len(), 1);
    assert_eq!(
        report.findings()[0].rule(),
        Some(Rule::UntrustedExpressions)
    );
}

#[test]
fn repeat_control_after_violation_and_incomplete_detects_no_leaked_state() {
    let checker = WorkflowChecker::default();

    let first_control = checker.check_str(".github/workflows/ci.yml", CONTROL_WORKFLOW);
    assert_eq!(first_control.outcome(), Outcome::Passed);

    let violation = checker.check_str(
        ".github/workflows/bad.yml",
        "on: issues\npermissions: write-all\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"${{ github.event.issue.title }}\"\n",
    );
    assert_eq!(violation.outcome(), Outcome::Violation);

    let incomplete = checker.check_str(".github/workflows/cycle.yml", "a: &a [*a]\n");
    assert_eq!(incomplete.outcome(), Outcome::Incomplete);

    let second_control = checker.check_str(".github/workflows/ci.yml", CONTROL_WORKFLOW);
    assert_eq!(second_control, first_control);
}

#[test]
fn in_memory_multi_file_callable_workflow_and_local_action_resolution() {
    let caller = Path::new(".github/workflows/caller.yml");
    let callee = Path::new(".github/workflows/reusable.yml");
    let action = Path::new(".github/actions/prep/action.yml");

    let caller_text = "\
on: push
permissions:
  contents: read
jobs:
  call:
    uses: ./.github/workflows/reusable.yml
";
    let callee_text = "\
on: workflow_call
permissions:
  contents: read
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/actions/prep
";
    let action_text = format!(
        "\
name: Prep
runs:
  using: composite
  steps:
    - name: Checkout
      uses: {PINNED_CHECKOUT}
      with:
        persist-credentials: false
"
    );

    let checker = WorkflowChecker::default();
    let report = checker.check_files(&[
        (caller, caller_text),
        (callee, callee_text),
        (action, &action_text),
    ]);
    assert_eq!(report.outcome(), Outcome::Passed, "{:?}", report.findings());
    assert_eq!(report.files_checked(), 3);
    assert_eq!(report.reachable_steps(), 2);
}

#[test]
fn unquoted_event_expressions_with_spaces_do_not_fragment() {
    let workflow = "\
on: issues
permissions:
  contents: read
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - name: Unquoted spaced expression
        run: |
          echo ${{ github.event.issue.title }}
          echo ${{ format('}}', github.event.pull_request.title) }}
";
    let checker = WorkflowChecker::default();
    let report = checker.check_str(".github/workflows/unquoted.yml", workflow);
    assert_eq!(report.outcome(), Outcome::Violation);
    assert_eq!(report.findings().len(), 2);
    assert_eq!(
        report.findings()[0].rule(),
        Some(Rule::UntrustedExpressions)
    );
    assert_eq!(report.findings()[0].location().line(), 10);
    assert_eq!(
        report.findings()[0].kind(),
        &FindingKind::Violation(ViolationKind::UntrustedExpression {
            expression: "github.event.issue.title".to_owned(),
        })
    );
    assert_eq!(
        report.findings()[1].rule(),
        Some(Rule::UntrustedExpressions)
    );
    assert_eq!(report.findings()[1].location().line(), 11);
    assert_eq!(
        report.findings()[1].kind(),
        &FindingKind::Violation(ViolationKind::UntrustedExpression {
            expression: "github.event.pull_request.title".to_owned(),
        })
    );
}

#[test]
fn executable_heredoc_input_blocks_while_inert_heredoc_passes() {
    let workflow = format!(
        "\
on: issues
permissions:
  contents: read
jobs:
  heredocs:
    runs-on: ubuntu-latest
    env:
      TOOL_REF: {PINNED_SHA}
    steps:
      - name: Inert cat heredoc and semicolon shell
        run: |
          cat <<'NOTE'; bash -n
          TOOL_REF=main
          echo \"${{{{ github.event.issue.title }}}}\"
          NOTE
      - name: Direct bash heredoc
        run: |
          bash <<'EOF'
          echo ${{{{ github.event.issue.title }}}}
          EOF
      - name: Piped sh heredoc
        run: |
          cat <<'EOF' | sh
          TOOL_REF=main
          EOF
      - name: Noexec bash heredoc
        run: |
          bash -n <<'EOF'
          echo ${{{{ github.event.issue.body }}}}
          EOF
"
    );
    let checker = WorkflowChecker::default();
    let report = checker.check_str(".github/workflows/heredocs.yml", &workflow);
    assert_eq!(report.outcome(), Outcome::Violation);
    assert_eq!(report.findings().len(), 2);

    assert_eq!(
        report.findings()[0].rule(),
        Some(Rule::UntrustedExpressions)
    );
    assert_eq!(report.findings()[0].location().line(), 19);
    assert_eq!(
        report.findings()[0].location().step(),
        Some("Direct bash heredoc")
    );

    assert_eq!(
        report.findings()[1].rule(),
        Some(Rule::OverriddenReferences)
    );
    assert_eq!(report.findings()[1].location().line(), 24);
    assert_eq!(
        report.findings()[1].location().step(),
        Some("Piped sh heredoc")
    );
}

#[test]
fn explicit_and_inherited_shell_settings_are_respected() {
    let checker = WorkflowChecker::default();

    let inherited_noexec = "\
on: issues
permissions:
  contents: read
defaults:
  run:
    shell: bash -n {0}
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - name: Inherits workflow noexec shell
        run: echo ${{ github.event.issue.title }}
      - name: Explicit step override executes
        shell: bash -e {0}
        run: echo ${{ github.event.issue.title }}
";
    let report = checker.check_str(".github/workflows/shells.yml", inherited_noexec);
    assert_eq!(report.outcome(), Outcome::Violation);
    assert_eq!(report.findings().len(), 1);
    assert_eq!(
        report.findings()[0].location().step(),
        Some("Explicit step override executes")
    );
    assert_eq!(report.findings()[0].location().line(), 15);

    let unsupported_shell = "\
on: push
permissions:
  contents: read
jobs:
  win:
    runs-on: windows-latest
    steps:
      - name: Default pwsh on Windows
        run: Write-Output ok
";
    let report = checker.check_str(".github/workflows/win.yml", unsupported_shell);
    assert_eq!(report.outcome(), Outcome::Incomplete);
    assert_eq!(report.findings().len(), 1);
    assert_eq!(
        report.findings()[0].kind(),
        &FindingKind::Incomplete(IncompleteKind::UnsupportedShell {
            shell: "pwsh".to_owned(),
        })
    );

    let job_bash_on_windows = "\
on: push
permissions:
  contents: read
jobs:
  win:
    runs-on: windows-latest
    defaults:
      run:
        shell: bash
    steps:
      - name: Inherited bash on Windows
        run: echo ok
";
    let report = checker.check_str(".github/workflows/win-bash.yml", job_bash_on_windows);
    assert_eq!(report.outcome(), Outcome::Passed, "{:?}", report.findings());
}

#[test]
fn empty_and_non_mapping_yaml_documents_are_incomplete() {
    let checker = WorkflowChecker::default();
    for (name, content) in [
        ("empty.yml", ""),
        ("comments.yml", "   \n# only comments\n"),
        ("scalar.yml", "not-a-workflow\n"),
        ("seq.yml", "- item\n"),
    ] {
        let report = checker.check_str(format!(".github/workflows/{name}"), content);
        assert_eq!(
            report.outcome(),
            Outcome::Incomplete,
            "{name}: {:?}",
            report.findings()
        );
        assert!(matches!(
            report.findings()[0].kind(),
            FindingKind::Incomplete(IncompleteKind::ParseError { .. })
        ));
    }
}

#[test]
fn workflow_write_all_overridden_by_all_reachable_jobs_passes() {
    let checker = WorkflowChecker::default();

    let all_overridden = "\
on: push
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - run: echo ok
  disabled:
    if: false
    runs-on: ubuntu-latest
    steps:
      - run: echo skipped
";
    let report = checker.check_str(".github/workflows/overridden-perms.yml", all_overridden);
    assert_eq!(report.outcome(), Outcome::Passed, "{:?}", report.findings());

    let one_inherits = "\
on: push
permissions: write-all
jobs:
  restricted:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - run: echo ok
  inherited:
    runs-on: ubuntu-latest
    steps:
      - run: echo broad
";
    let report = checker.check_str(".github/workflows/inherited-perms.yml", one_inherits);
    assert_eq!(report.outcome(), Outcome::Violation);
    assert_eq!(report.findings().len(), 1);
    assert_eq!(report.findings()[0].location().job(), Some("inherited"));
    assert_eq!(
        report.findings()[0].kind(),
        &FindingKind::Violation(ViolationKind::ExcessivePermissions {
            value: "write-all".to_owned(),
        })
    );
}

#[test]
fn nested_shell_depth_limit_fails_closed_as_incomplete() {
    let mut script = String::from("echo ok\n");
    for level in (0..18).rev() {
        script = format!("bash <<'L{level}'\n{script}L{level}\n");
    }
    let indented = script
        .lines()
        .map(|line| format!("          {line}"))
        .collect::<Vec<_>>()
        .join("\n");
    let workflow = format!(
        "\
on: push
permissions:
  contents: read
jobs:
  deep:
    runs-on: ubuntu-latest
    steps:
      - name: Deeply nested shell
        run: |
{indented}
"
    );
    let checker = WorkflowChecker::default();
    let report = checker.check_str(".github/workflows/deep-shell.yml", &workflow);
    assert_eq!(report.outcome(), Outcome::Incomplete);
    assert_eq!(report.findings().len(), 1);
    assert_eq!(
        report.findings()[0].kind(),
        &FindingKind::Incomplete(IncompleteKind::ShellDepthLimit { max_depth: 16 })
    );
}

#[test]
fn script_operand_position_distinguishes_bash_arg_n_from_noexec() {
    let checker = WorkflowChecker::default();

    let trailing_n_executes = format!(
        "\
on: issues
permissions:
  contents: read
jobs:
  executes:
    runs-on: ubuntu-latest
    env:
      TOOL_REF: {PINNED_SHA}
    steps:
      - name: Script before -n executes
        shell: bash {{0}} -n
        run: |
          TOOL_REF=main
          echo ${{{{ github.event.issue.title }}}}
      - name: Double-dash script before -o noexec executes
        shell: bash -- {{0}} -o noexec
        run: echo ${{{{ github.head_ref }}}}
"
    );
    let report = checker.check_str(
        ".github/workflows/script-pos-exec.yml",
        &trailing_n_executes,
    );
    assert_eq!(report.outcome(), Outcome::Violation);
    assert_eq!(report.findings().len(), 3);
    assert_eq!(
        report.findings()[0].rule(),
        Some(Rule::OverriddenReferences)
    );
    assert_eq!(report.findings()[0].location().line(), 13);
    assert_eq!(
        report.findings()[1].rule(),
        Some(Rule::UntrustedExpressions)
    );
    assert_eq!(report.findings()[1].location().line(), 14);
    assert_eq!(
        report.findings()[2].rule(),
        Some(Rule::UntrustedExpressions)
    );
    assert_eq!(report.findings()[2].location().line(), 17);

    // Inverse control: `-n` / `-o noexec` before `{0}` puts bash in noexec mode.
    let leading_n_noexec = format!(
        "\
on: issues
permissions:
  contents: read
jobs:
  syntax_only:
    runs-on: ubuntu-latest
    env:
      TOOL_REF: {PINNED_SHA}
    steps:
      - name: Flag -n before script does not execute
        shell: bash -n {{0}}
        run: |
          TOOL_REF=main
          echo ${{{{ github.event.issue.title }}}}
      - name: Flag -o noexec before script does not execute
        shell: bash -o noexec {{0}}
        run: echo ${{{{ github.head_ref }}}}
"
    );
    let control = checker.check_str(".github/workflows/script-pos-noexec.yml", &leading_n_noexec);
    assert_eq!(
        control.outcome(),
        Outcome::Passed,
        "{:?}",
        control.findings()
    );
}

#[test]
fn dynamic_runs_on_that_may_select_windows_requires_proven_shell() {
    let checker = WorkflowChecker::default();

    let matrix_with_windows = "\
on: push
permissions:
  contents: read
jobs:
  verify:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-latest, windows-latest]
    steps:
      - name: Unproven default shell
        run: echo ok
";
    let report = checker.check_str(".github/workflows/matrix-win.yml", matrix_with_windows);
    assert_eq!(report.outcome(), Outcome::Incomplete);
    assert_eq!(report.findings().len(), 1);
    assert_eq!(
        report.findings()[0].kind(),
        &FindingKind::Incomplete(IncompleteKind::UnsupportedShell {
            shell: "unproven".to_owned(),
        })
    );

    let unconstrained_dynamic = "\
on: workflow_dispatch
permissions:
  contents: read
jobs:
  dynamic:
    runs-on: ${{ inputs.runner }}
    steps:
      - name: Dynamic runner without shell
        run: echo ok
";
    let report = checker.check_str(".github/workflows/dynamic-input.yml", unconstrained_dynamic);
    assert_eq!(report.outcome(), Outcome::Incomplete);
    assert_eq!(report.findings().len(), 1);
    assert!(matches!(
        report.findings()[0].kind(),
        FindingKind::Incomplete(IncompleteKind::UnsupportedShell { .. })
    ));

    let matrix_include_windows = "\
on: push
permissions:
  contents: read
jobs:
  verify:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-latest]
        include:
          - os: windows-latest
    steps:
      - run: echo ok
";
    let report = checker.check_str(
        ".github/workflows/matrix-include.yml",
        matrix_include_windows,
    );
    assert_eq!(report.outcome(), Outcome::Incomplete);

    // Inverse control 1: dynamic `runs-on` with Windows in matrix + explicit POSIX `shell: bash`.
    let matrix_with_bash_default = "\
on: push
permissions:
  contents: read
jobs:
  verify:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-latest, windows-latest]
    defaults:
      run:
        shell: bash
    steps:
      - name: Proven bash across matrix
        run: echo ok
";
    let control_explicit = checker.check_str(
        ".github/workflows/matrix-win-bash.yml",
        matrix_with_bash_default,
    );
    assert_eq!(
        control_explicit.outcome(),
        Outcome::Passed,
        "{:?}",
        control_explicit.findings()
    );

    // Inverse control 2: dynamic `runs-on` whose static matrix only selects non-Windows runners.
    let matrix_posix_only = "\
on: push
permissions:
  contents: read
jobs:
  verify:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-latest, macos-latest]
    steps:
      - name: Proven non-Windows matrix
        run: echo ok
";
    let control_posix_matrix =
        checker.check_str(".github/workflows/matrix-posix.yml", matrix_posix_only);
    assert_eq!(
        control_posix_matrix.outcome(),
        Outcome::Passed,
        "{:?}",
        control_posix_matrix.findings()
    );
}

#[test]
fn empty_mapping_and_workflows_without_jobs_are_incomplete() {
    let default_checker = WorkflowChecker::default();
    let checkout_only_checker =
        WorkflowChecker::new(Policy::empty().with_rule(Rule::CheckoutCredentials));

    for (name, content) in [
        ("empty-map.yml", "{}\n"),
        ("no-jobs.yml", "on: push\npermissions:\n  contents: read\n"),
        (
            "empty-jobs.yml",
            "on: push\npermissions:\n  contents: read\njobs: {}\n",
        ),
        (
            "seq-jobs.yml",
            "on: push\npermissions:\n  contents: read\njobs: []\n",
        ),
        (
            "null-job-entry.yml",
            "on: push\npermissions:\n  contents: read\njobs:\n  build: null\n",
        ),
    ] {
        for checker in [&default_checker, &checkout_only_checker] {
            let report = checker.check_str(format!(".github/workflows/{name}"), content);
            assert_eq!(
                report.outcome(),
                Outcome::Incomplete,
                "{name}: {:?}",
                report.findings()
            );
            assert!(matches!(
                report.findings()[0].kind(),
                FindingKind::Incomplete(IncompleteKind::ParseError { .. })
            ));
        }
    }

    // Inverse control: workflow declares a non-empty `jobs` mapping (even when gated `if: false`).
    let gated_job_workflow = "\
on: push
permissions:
  contents: read
jobs:
  disabled:
    if: false
    runs-on: ubuntu-latest
    steps:
      - run: echo inert
";
    let gated_report =
        default_checker.check_str(".github/workflows/gated-job.yml", gated_job_workflow);
    assert_eq!(
        gated_report.outcome(),
        Outcome::Passed,
        "{:?}",
        gated_report.findings()
    );
    assert_eq!(gated_report.skipped_steps(), 1);
}

#[test]
fn checkout_credentials_only_policy_skips_shell_analysis() {
    let mut deep_script = String::from("echo ok\n");
    for level in (0..18).rev() {
        deep_script = format!("bash <<'D{level}'\n{deep_script}D{level}\n");
    }
    let indented_deep = deep_script
        .lines()
        .map(|line| format!("          {line}"))
        .collect::<Vec<_>>()
        .join("\n");

    let compliant_checkout_with_unproven_shells = format!(
        "\
on: workflow_dispatch
jobs:
  win_and_dynamic:
    runs-on: ${{{{ inputs.os }}}}
    steps:
      - name: Safe checkout
        uses: {PINNED_CHECKOUT}
        with:
          persist-credentials: false
      - name: Unproven default shell step
        run: Write-Output ok
      - name: Explicit pwsh step
        shell: pwsh
        run: Write-Output ${{{{ github.event.issue.title }}}}
      - name: Deep bash heredoc step
        shell: bash
        run: |
{indented_deep}
"
    );

    let checkout_only = WorkflowChecker::new(Policy::empty().with_rule(Rule::CheckoutCredentials));
    let passed = checkout_only.check_str(
        ".github/workflows/checkout-only-pass.yml",
        &compliant_checkout_with_unproven_shells,
    );
    assert_eq!(passed.outcome(), Outcome::Passed, "{:?}", passed.findings());
    assert!(passed.findings().is_empty());

    // Violation must not be masked by `Incomplete` from `runs-on: windows-latest` `pwsh` steps.
    let unsafe_checkout_on_windows = format!(
        "\
on: push
jobs:
  win:
    runs-on: windows-latest
    steps:
      - name: Unsafe checkout
        uses: {PINNED_CHECKOUT}
      - name: Windows default pwsh step
        run: Write-Output ok
"
    );
    let violation = checkout_only.check_str(
        ".github/workflows/checkout-only-violation.yml",
        &unsafe_checkout_on_windows,
    );
    assert_eq!(violation.outcome(), Outcome::Violation);
    assert_eq!(violation.findings().len(), 1);
    assert_eq!(
        violation.findings()[0].rule(),
        Some(Rule::CheckoutCredentials)
    );

    // Inverse control: enabling a shell-dependent rule restores `Incomplete` on unproven/pwsh shells.
    for shell_rule in [Rule::UntrustedExpressions, Rule::OverriddenReferences] {
        let with_shell_rule = WorkflowChecker::new(
            Policy::empty()
                .with_rule(Rule::CheckoutCredentials)
                .with_rule(shell_rule),
        );
        let incomplete = with_shell_rule.check_str(
            ".github/workflows/checkout-plus-shell.yml",
            &compliant_checkout_with_unproven_shells,
        );
        assert_eq!(incomplete.outcome(), Outcome::Incomplete);
        assert!(incomplete.findings().iter().any(|finding| matches!(
            finding.kind(),
            FindingKind::Incomplete(
                IncompleteKind::UnsupportedShell { .. } | IncompleteKind::ShellDepthLimit { .. }
            )
        )));
    }
}

#[test]
fn unproven_runner_labels_and_mixed_self_hosted_matrices_require_explicit_shell() {
    let checker = WorkflowChecker::default();

    // Matrix combining `ubuntu-latest` + `self-hosted` without explicit `shell:` does not prove NonWindows.
    let mixed_self_hosted_matrix = "\
on: push
permissions:
  contents: read
jobs:
  verify:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-latest, self-hosted]
    steps:
      - name: Unproven self-hosted branch
        run: echo ok
";
    let report = checker.check_str(
        ".github/workflows/matrix-self-hosted.yml",
        mixed_self_hosted_matrix,
    );
    assert_eq!(report.outcome(), Outcome::Incomplete);
    assert_eq!(report.findings().len(), 1);
    assert_eq!(
        report.findings()[0].kind(),
        &FindingKind::Incomplete(IncompleteKind::UnsupportedShell {
            shell: "unproven".to_owned(),
        })
    );

    // Static `self-hosted`, `[self-hosted, x64]`, and custom labels without OS evidence also fail closed.
    for (name, runs_on) in [
        ("self-hosted-scalar.yml", "self-hosted"),
        ("self-hosted-arch.yml", "[self-hosted, x64]"),
        ("custom-label.yml", "custom-runner-pool"),
    ] {
        let workflow = format!(
            "\
on: push
permissions:
  contents: read
jobs:
  run_job:
    runs-on: {runs_on}
    steps:
      - run: echo ok
"
        );
        let report = checker.check_str(format!(".github/workflows/{name}"), &workflow);
        assert_eq!(
            report.outcome(),
            Outcome::Incomplete,
            "{name}: {:?}",
            report.findings()
        );
        assert_eq!(
            report.findings()[0].kind(),
            &FindingKind::Incomplete(IncompleteKind::UnsupportedShell {
                shell: "unproven".to_owned(),
            })
        );
    }

    // Inverse control 1: explicit POSIX `shell:` on `ubuntu-latest + self-hosted` matrix and bare `self-hosted`.
    let mixed_matrix_with_explicit_shell = "\
on: push
permissions:
  contents: read
jobs:
  matrix_job:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-latest, self-hosted]
    defaults:
      run:
        shell: bash
    steps:
      - run: echo ok
  step_shell_job:
    runs-on: self-hosted
    steps:
      - shell: bash
        run: echo ok
";
    let explicit_shell_report = checker.check_str(
        ".github/workflows/self-hosted-explicit-shell.yml",
        mixed_matrix_with_explicit_shell,
    );
    assert_eq!(
        explicit_shell_report.outcome(),
        Outcome::Passed,
        "{:?}",
        explicit_shell_report.findings()
    );

    // Inverse control 2: positive non-Windows OS label (`[self-hosted, linux]`, `[self-hosted, macOS]`).
    let positive_os_labels = "\
on: push
permissions:
  contents: read
jobs:
  self_hosted_linux:
    runs-on: [self-hosted, linux]
    steps:
      - run: echo ok
  self_hosted_macos:
    runs-on: [self-hosted, macOS]
    steps:
      - run: echo ok
";
    let positive_os_report = checker.check_str(
        ".github/workflows/self-hosted-positive-os.yml",
        positive_os_labels,
    );
    assert_eq!(
        positive_os_report.outcome(),
        Outcome::Passed,
        "{:?}",
        positive_os_report.findings()
    );
}

#[test]
fn reachable_jobs_without_valid_uses_or_evaluable_steps_sequence_are_incomplete() {
    let default_checker = WorkflowChecker::default();
    let checkout_only = WorkflowChecker::new(Policy::empty().with_rule(Rule::CheckoutCredentials));

    let malformed_cases: &[(&str, &str)] = &[
        (
            "job-without-uses-or-steps.yml",
            "\
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
",
        ),
        (
            "steps-as-map.yml",
            "\
on: issues
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      first:
        run: echo ${{ github.event.issue.title }}
",
        ),
        (
            "steps-empty-seq.yml",
            "\
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps: []
",
        ),
        (
            "steps-scalar.yml",
            "\
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps: echo ok
",
        ),
        (
            "step-item-not-map.yml",
            "\
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - echo ok
",
        ),
        (
            "step-without-uses-or-run.yml",
            "\
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: Empty step
",
        ),
        (
            "step-run-as-map.yml",
            "\
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run:
          cmd: echo ok
",
        ),
        (
            "job-blank-uses.yml",
            "\
on: push
permissions:
  contents: read
jobs:
  call:
    uses:
",
        ),
        (
            "job-map-uses.yml",
            "\
on: push
permissions:
  contents: read
jobs:
  call:
    uses:
      workflow: ./.github/workflows/reusable.yml
",
        ),
        (
            "job-action-instead-of-workflow-uses.yml",
            "\
on: push
permissions:
  contents: read
jobs:
  call:
    uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
",
        ),
        (
            "job-both-uses-and-steps.yml",
            "\
on: push
permissions:
  contents: read
jobs:
  call:
    uses: octo/repo/.github/workflows/reusable.yml@0123456789abcdef0123456789abcdef01234567
    steps:
      - run: echo ok
",
        ),
    ];

    for (name, yaml) in malformed_cases {
        for checker in [&default_checker, &checkout_only] {
            let report = checker.check_str(format!(".github/workflows/{name}"), yaml);
            assert_eq!(
                report.outcome(),
                Outcome::Incomplete,
                "{name}: {:?}",
                report.findings()
            );
            assert!(
                report.findings().iter().any(|finding| matches!(
                    finding.kind(),
                    FindingKind::Incomplete(IncompleteKind::ParseError { .. })
                )),
                "{name}: {:?}",
                report.findings()
            );
        }
    }

    // Composite action with map-formatted `runs.steps` also fails closed as Incomplete.
    let caller_of_bad_action = "\
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/actions/map-steps
";
    let bad_action = "\
name: MapSteps
runs:
  using: composite
  steps:
    first:
      run: echo ${{ github.event.issue.title }}
      shell: bash
";
    let bad_action_report = default_checker.check_files(&[
        (Path::new(".github/workflows/ci.yml"), caller_of_bad_action),
        (
            Path::new(".github/actions/map-steps/action.yml"),
            bad_action,
        ),
    ]);
    assert_eq!(bad_action_report.outcome(), Outcome::Incomplete);
    assert!(matches!(
        bad_action_report.findings()[0].kind(),
        FindingKind::Incomplete(IncompleteKind::ParseError { .. })
    ));

    // Inverse controls:
    // 1. Reachable job with valid `steps` sequence, plus unreachable (`if: false`) job without `steps`,
    //    plus reachable job with valid pinned external reusable workflow `uses`.
    let valid_controls = format!(
        "\
on: push
permissions:
  contents: read
jobs:
  skipped_stub:
    if: false
    runs-on: ubuntu-latest
  call_external:
    uses: octo/repo/.github/workflows/reusable.yml@{PINNED_SHA}
  run_steps:
    runs-on: ubuntu-latest
    steps:
      - name: Safe checkout
        uses: {PINNED_CHECKOUT}
        with:
          persist-credentials: false
      - name: Safe command
        run: echo ok
"
    );
    let control_report =
        default_checker.check_str(".github/workflows/valid-job-controls.yml", &valid_controls);
    assert_eq!(
        control_report.outcome(),
        Outcome::Passed,
        "{:?}",
        control_report.findings()
    );
    assert_eq!(control_report.reachable_steps(), 2);
}

#[test]
fn external_job_uses_requires_workflows_directory_and_pin_policy_without_affecting_step_actions() {
    let default_checker = WorkflowChecker::default();
    let checkout_only = WorkflowChecker::new(Policy::empty().with_rule(Rule::CheckoutCredentials));

    // External job `uses` outside `owner/repo/.github/workflows/<file>.{yml,yaml}@<ref>` cannot
    // substitute for `steps`, even when pinned to a 40-character SHA.
    for (name, bad_uses) in [
        ("root-yml.yml", format!("owner/repo/foo.yml@{PINNED_SHA}")),
        (
            "dot-github-root.yml",
            format!("owner/repo/.github/foo.yml@{PINNED_SHA}"),
        ),
        (
            "nested-workflows-subdir.yml",
            format!("owner/repo/.github/workflows/sub/foo.yml@{PINNED_SHA}"),
        ),
        (
            "uppercase-ext.yml",
            format!("owner/repo/.github/workflows/foo.YML@{PINNED_SHA}"),
        ),
        (
            "empty-stem.yml",
            format!("owner/repo/.github/workflows/.yml@{PINNED_SHA}"),
        ),
    ] {
        let workflow = format!(
            "\
on: push
permissions:
  contents: read
jobs:
  call:
    uses: {bad_uses}
"
        );
        for checker in [&default_checker, &checkout_only] {
            let report = checker.check_str(format!(".github/workflows/{name}"), &workflow);
            assert_eq!(
                report.outcome(),
                Outcome::Incomplete,
                "{name}: {:?}",
                report.findings()
            );
            assert!(matches!(
                report.findings()[0].kind(),
                FindingKind::Incomplete(IncompleteKind::ParseError { .. })
            ));
        }
    }

    // Valid external reusable workflow path still enforces `ActionPinning` on non-SHA refs.
    let unpinned_external_workflow = "\
on: push
permissions:
  contents: read
jobs:
  call:
    uses: owner/repo/.github/workflows/reusable.yml@v1
";
    let unpinned_report = default_checker.check_str(
        ".github/workflows/unpinned-job-uses.yml",
        unpinned_external_workflow,
    );
    assert_eq!(unpinned_report.outcome(), Outcome::Violation);
    assert_eq!(unpinned_report.findings().len(), 1);
    assert_eq!(
        unpinned_report.findings()[0].rule(),
        Some(Rule::ActionPinning)
    );
    assert_eq!(
        unpinned_report.findings()[0].kind(),
        &FindingKind::Violation(ViolationKind::UnpinnedReference {
            reference: "owner/repo/.github/workflows/reusable.yml@v1".to_owned(),
        })
    );

    // Local in-memory `reusable.YML` is not a valid `.yml`/`.yaml` analyzed workflow target.
    let bad_local_case = default_checker.check_files(&[
        (
            Path::new(".github/workflows/caller.yml"),
            "on: push\npermissions:\n  contents: read\njobs:\n  call:\n    uses: ./.github/workflows/reusable.YML\n",
        ),
        (
            Path::new(".github/workflows/reusable.YML"),
            "on: workflow_call\npermissions:\n  contents: read\njobs:\n  run:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
        ),
    ]);
    assert_eq!(bad_local_case.outcome(), Outcome::Incomplete);

    // Inverse controls:
    // 1. Pinned external `.yml` and `.yaml` reusable workflows under `.github/workflows/` pass.
    // 2. Step-level action `uses` (`owner/repo@sha`, `owner/repo/subpath@sha`, `docker://...@sha256:...`)
    //    keep action rules and are NOT required to match job workflow paths.
    let digest64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let inverse_controls = format!(
        "\
on: push
permissions:
  contents: read
jobs:
  call_yml:
    uses: owner/repo/.github/workflows/reusable.yml@{PINNED_SHA}
  call_yaml:
    uses: owner/repo/.github/workflows/reusable.yaml@{PINNED_SHA}
  step_actions:
    runs-on: ubuntu-latest
    steps:
      - name: Safe checkout action
        uses: {PINNED_CHECKOUT}
        with:
          persist-credentials: false
      - name: Subpath repository action
        uses: github/codeql-action/init@{PINNED_SHA}
      - name: Pinned docker action
        uses: docker://alpine@sha256:{digest64}
"
    );
    let inverse_report = default_checker.check_str(
        ".github/workflows/job-vs-step-uses-controls.yml",
        &inverse_controls,
    );
    assert_eq!(
        inverse_report.outcome(),
        Outcome::Passed,
        "{:?}",
        inverse_report.findings()
    );
    assert_eq!(inverse_report.reachable_steps(), 3);
}
