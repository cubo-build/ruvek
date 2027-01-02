use std::collections::BTreeMap;
use std::path::PathBuf;

use ruvek_ci_routing_fixture::audit::run_audit;
use ruvek_ci_routing_fixture::model::{
    AuditInput, InvocationRecord, RoutingPolicy, ScopedExemption, StepVerdict, Strategy,
    WrapperKind,
};
use ruvek_ci_routing_fixture::workflow::Limits;

const WORKFLOW_PATH: &str = ".github/workflows/ci.yml";

fn base_policy() -> RoutingPolicy {
    let mut wrappers = BTreeMap::new();
    wrappers.insert(
        "scripts/build-wrapper.sh".to_owned(),
        WrapperKind::DeclaredScript,
    );
    wrappers.insert(
        "tools/custom-wrapper".to_owned(),
        WrapperKind::OpaqueWrapper,
    );

    let mut cargo_aliases = BTreeMap::new();
    cargo_aliases.insert(
        "ci-test".to_owned(),
        vec!["test".to_owned(), "--workspace".to_owned()],
    );

    RoutingPolicy {
        route_prefixes: vec![vec!["ruvek".to_owned(), "build".to_owned()]],
        wrappers,
        exemptions: vec![ScopedExemption {
            workflow: WORKFLOW_PATH.to_owned(),
            job: "docs".to_owned(),
            step: "build-docs".to_owned(),
            allowed_subcommands: vec!["doc".to_owned()],
            reason: "rustdoc-only step documented as exempt from build wrapper".to_owned(),
        }],
        cargo_aliases,
    }
}

fn input_with_workflow(yaml: &str) -> AuditInput {
    let mut workflows = BTreeMap::new();
    workflows.insert(WORKFLOW_PATH.to_owned(), yaml.to_owned());
    AuditInput {
        workflows,
        scripts: BTreeMap::new(),
        policy: base_policy(),
        invocations: Vec::new(),
    }
}

fn record(
    job: &str,
    matrix_cell: Option<&str>,
    step: &str,
    argv: &[&str],
    via_route: bool,
) -> InvocationRecord {
    InvocationRecord {
        workflow: WORKFLOW_PATH.to_owned(),
        job: job.to_owned(),
        matrix_cell: matrix_cell.map(str::to_owned),
        step: step.to_owned(),
        declared_command: None,
        argv: argv.iter().map(|s| (*s).to_owned()).collect(),
        via_route,
        wrapper: None,
    }
}

fn record_for_command(
    job: &str,
    matrix_cell: Option<&str>,
    step: &str,
    declared_command: &str,
    argv: &[&str],
    via_route: bool,
) -> InvocationRecord {
    let mut rec = record(job, matrix_cell, step, argv, via_route);
    rec.declared_command = Some(declared_command.to_owned());
    rec
}

fn scenario_baseline_control() -> AuditInput {
    let mut input = input_with_workflow(
        r#"name: CI
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - id: compile
        name: Build workspace
        run: ruvek build --workspace --locked
      - id: fmt
        name: Format check
        run: cargo fmt --all -- --check
  docs:
    runs-on: ubuntu-latest
    steps:
      - id: build-docs
        name: Build documentation
        run: cargo doc --workspace --no-deps --locked
"#,
    );
    input.invocations.push(record(
        "build",
        None,
        "compile",
        &["ruvek", "build", "--workspace", "--locked"],
        true,
    ));
    input.invocations.push(record(
        "docs",
        None,
        "build-docs",
        &["cargo", "doc", "--workspace", "--no-deps", "--locked"],
        false,
    ));
    input
}

fn scenario_unrouted_test_step() -> AuditInput {
    let mut input = input_with_workflow(
        r#"name: CI
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - id: compile
        run: ruvek build --workspace --locked
  test:
    runs-on: ubuntu-latest
    steps:
      - id: run-tests
        name: Run workspace tests
        run: cargo test --workspace --locked
"#,
    );
    input.invocations.push(record(
        "build",
        None,
        "compile",
        &["ruvek", "build", "--workspace", "--locked"],
        true,
    ));
    input.invocations.push(record(
        "test",
        None,
        "run-tests",
        &["cargo", "test", "--workspace", "--locked"],
        false,
    ));
    input
}

fn scenario_matrix_override_deviation() -> AuditInput {
    let mut input = input_with_workflow(
        r#"name: Matrix CI
on: [push]
jobs:
  package:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        target: [x86_64-unknown-linux-gnu, aarch64-apple-darwin]
        include:
          - target: x86_64-unknown-linux-gnu
            build_cmd: ruvek build --release --locked
          - target: aarch64-apple-darwin
            build_cmd: cargo build --release --locked
    steps:
      - id: build-release
        run: ${{ matrix.build_cmd }}
"#,
    );
    input.invocations.push(record(
        "package",
        Some("build_cmd=ruvek build --release --locked,target=x86_64-unknown-linux-gnu"),
        "build-release",
        &["ruvek", "build", "--release", "--locked"],
        true,
    ));
    input.invocations.push(record(
        "package",
        Some("build_cmd=cargo build --release --locked,target=aarch64-apple-darwin"),
        "build-release",
        &["cargo", "build", "--release", "--locked"],
        false,
    ));
    input
}

fn scenario_project_wrapper(drifted: bool) -> AuditInput {
    let mut input = input_with_workflow(
        r#"name: Wrapper CI
on: [push]
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - id: wrapped-build
        run: ./scripts/build-wrapper.sh
"#,
    );
    let script = if drifted {
        "#!/usr/bin/env bash\nset -euo pipefail\ncargo test --workspace --locked\n"
    } else {
        "#!/usr/bin/env bash\nset -euo pipefail\nruvek build --workspace --locked\n"
    };
    input
        .scripts
        .insert(PathBuf::from("scripts/build-wrapper.sh"), script.to_owned());
    // Keep captured invocation fixed across both variants so only the wrapper body varies.
    input.invocations.push(record(
        "verify",
        None,
        "wrapped-build",
        &["ruvek", "build", "--workspace", "--locked"],
        true,
    ));
    input
}

fn scenario_opaque_wrapper(with_evidence: bool) -> AuditInput {
    let mut input = input_with_workflow(
        r#"name: Opaque Wrapper
on: [push]
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - id: call-opaque
        run: ./tools/custom-wrapper --check
"#,
    );
    if with_evidence {
        input.invocations.push(record(
            "verify",
            None,
            "call-opaque",
            &["ruvek", "build", "--workspace"],
            true,
        ));
    }
    input
}

fn scenario_nested_script_and_noexec() -> AuditInput {
    let mut input = input_with_workflow(
        r#"name: Nested Script CI
on: [push]
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - id: syntax-check
        run: |
          bash -n scripts/inner-test.sh
          (set -n; cargo test --workspace --locked)
      - id: run-nested
        run: bash -e scripts/verify.sh
"#,
    );
    input.scripts.insert(
        PathBuf::from("scripts/verify.sh"),
        "#!/usr/bin/env bash\nset -euo pipefail\n./scripts/inner-test.sh\n".to_owned(),
    );
    input.scripts.insert(
        PathBuf::from("scripts/inner-test.sh"),
        "#!/usr/bin/env bash\ncargo test --locked\n".to_owned(),
    );
    input.invocations.push(record(
        "verify",
        None,
        "run-nested",
        &["cargo", "test", "--locked"],
        false,
    ));
    input
}

fn scenario_dynamic_matrix(with_evidence: Option<bool>) -> AuditInput {
    let mut input = input_with_workflow(
        r#"name: Dynamic Matrix CI
on: [push]
jobs:
  dynamic-build:
    runs-on: ubuntu-latest
    strategy:
      matrix: ${{ fromJson(needs.plan.outputs.matrix) }}
    steps:
      - id: compile
        run: ruvek build --package ${{ matrix.crate }}
"#,
    );
    if let Some(routed) = with_evidence {
        input.invocations.push(if routed {
            record(
                "dynamic-build",
                Some("crate=core"),
                "compile",
                &["ruvek", "build", "--package", "core"],
                true,
            )
        } else {
            record(
                "dynamic-build",
                Some("crate=core"),
                "compile",
                &["cargo", "build", "--package", "core"],
                false,
            )
        });
    }
    input
}

fn scenario_unknown_commands(with_xtask_evidence: bool) -> AuditInput {
    let mut input = input_with_workflow(
        r#"name: Unknown Commands CI
on: [push]
jobs:
  opaque:
    runs-on: ubuntu-latest
    steps:
      - id: xtask-step
        run: cargo xtask package
      - id: dynamic-bin
        run: $CUSTOM_BUILD test --locked
      - id: missing-script
        run: ./scripts/missing.sh
"#,
    );
    if with_xtask_evidence {
        input.invocations.push(record(
            "opaque",
            None,
            "xtask-step",
            &["ruvek", "build", "--package", "xtask"],
            true,
        ));
    }
    input
}

fn scenario_observed_mismatch() -> AuditInput {
    let mut input = input_with_workflow(
        r#"name: Mismatch CI
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - id: compile
        run: ruvek build --workspace --locked
"#,
    );
    // Static declaration looks routed, but captured invocation observed an unrouted cargo build.
    input.invocations.push(record(
        "build",
        None,
        "compile",
        &["cargo", "build", "--workspace", "--locked"],
        false,
    ));
    input
}

#[test]
fn control_routed_build_and_scoped_exemption_reconcile() {
    let input = scenario_baseline_control();
    let limits = Limits::default();

    let control = run_audit(&input, Strategy::ControlSurface, &limits);
    let candidate = run_audit(&input, Strategy::CandidateReconciled, &limits);

    for report in [&control, &candidate] {
        assert_eq!(report.deviations, 0);
        assert_eq!(report.unknowns, 0);
        assert!(report.full_coverage);
        assert_eq!(
            report.find_step("build", "compile").map(|s| &s.verdict),
            Some(&StepVerdict::Routed)
        );
        assert_eq!(
            report.find_step("build", "fmt").map(|s| &s.verdict),
            Some(&StepVerdict::Unrelated)
        );
        assert!(matches!(
            report.find_step("docs", "build-docs").map(|s| &s.verdict),
            Some(StepVerdict::Exempt { .. })
        ));
    }
    assert_eq!(candidate.cost.invocations_reconciled, 2);
    assert!(candidate.unmatched_invocations.is_empty());

    // Cross-check that our fixture workflow is accepted as valid bounded YAML by `ruvek::ci::workflows`.
    let wf_text = input.workflows.get(WORKFLOW_PATH).expect("workflow text");
    let check = ruvek::ci::workflows::WorkflowChecker::new(ruvek::ci::workflows::Policy::empty())
        .check_str(WORKFLOW_PATH, wf_text);
    assert_eq!(check.files_checked(), 1);
    assert_eq!(check.outcome(), ruvek::ci::workflows::Outcome::Passed);
}

#[test]
fn negative_unrouted_test_step_identified_by_job_and_step() {
    let input = scenario_unrouted_test_step();
    let limits = Limits::default();

    let control = run_audit(&input, Strategy::ControlSurface, &limits);
    let candidate = run_audit(&input, Strategy::CandidateReconciled, &limits);

    for report in [&control, &candidate] {
        assert_eq!(report.deviations, 1);
        assert!(!report.full_coverage);
        let test_step = report
            .find_step("test", "run-tests")
            .expect("test/run-tests entry");
        assert!(
            matches!(&test_step.verdict, StepVerdict::Deviation { command, .. } if command.contains("cargo test"))
        );
    }
}

#[test]
fn factor_static_matrix_override_caught_by_candidate() {
    let input = scenario_matrix_override_deviation();
    let limits = Limits::default();

    let control = run_audit(&input, Strategy::ControlSurface, &limits);
    let candidate = run_audit(&input, Strategy::CandidateReconciled, &limits);

    // Control misses the matrix override (false green).
    assert_eq!(control.deviations, 0);
    assert!(control.full_coverage);

    // Candidate expands both matrix cells and identifies the unrouted override cell.
    assert_eq!(candidate.cost.matrix_cells_expanded, 2);
    assert_eq!(candidate.routed, 1);
    assert_eq!(candidate.deviations, 1);
    assert!(!candidate.full_coverage);

    let linux = candidate
        .find_cell_step(
            "package",
            Some("build_cmd=ruvek build --release --locked,target=x86_64-unknown-linux-gnu"),
            "build-release",
        )
        .expect("linux cell");
    assert_eq!(linux.verdict, StepVerdict::Routed);

    let macos = candidate
        .find_cell_step(
            "package",
            Some("build_cmd=cargo build --release --locked,target=aarch64-apple-darwin"),
            "build-release",
        )
        .expect("macos cell");
    assert!(matches!(
        &macos.verdict,
        StepVerdict::Deviation { command, .. } if command == "cargo build --release --locked"
    ));
}

#[test]
fn factor_project_wrapper_clean_and_drift() {
    let limits = Limits::default();

    // Positive control: wrapper delegates to configured route.
    let clean = scenario_project_wrapper(false);
    let clean_candidate = run_audit(&clean, Strategy::CandidateReconciled, &limits);
    assert_eq!(clean_candidate.routed, 1);
    assert_eq!(clean_candidate.deviations, 0);
    assert!(clean_candidate.full_coverage);
    assert_eq!(clean_candidate.cost.scripts_followed, 1);

    // Negative variant: wrapper silently drifts to raw `cargo test`.
    let drifted = scenario_project_wrapper(true);
    let drift_control = run_audit(&drifted, Strategy::ControlSurface, &limits);
    let drift_candidate = run_audit(&drifted, Strategy::CandidateReconciled, &limits);

    assert_eq!(drift_control.deviations, 0);
    assert!(drift_control.full_coverage);

    assert_eq!(drift_candidate.deviations, 1);
    assert!(!drift_candidate.full_coverage);
    let step = drift_candidate
        .find_step("verify", "wrapped-build")
        .expect("wrapped-build");
    assert!(matches!(
        &step.verdict,
        StepVerdict::Deviation { source, .. } if source.contains("scripts/build-wrapper.sh")
    ));

    // Opaque wrapper compared against control: Control reports false green without evidence,
    // while Candidate fails closed as Unknown until conclusive routed evidence is supplied.
    let opaque_no_ev_input = scenario_opaque_wrapper(false);
    let opaque_ctrl_no_ev = run_audit(&opaque_no_ev_input, Strategy::ControlSurface, &limits);
    let opaque_cand_no_ev = run_audit(&opaque_no_ev_input, Strategy::CandidateReconciled, &limits);
    assert_eq!(opaque_ctrl_no_ev.unknowns, 0);
    assert_eq!(opaque_ctrl_no_ev.deviations, 0);
    assert!(opaque_ctrl_no_ev.full_coverage);
    assert_eq!(opaque_cand_no_ev.unknowns, 1);
    assert!(!opaque_cand_no_ev.full_coverage);

    let opaque_with_ev_input = scenario_opaque_wrapper(true);
    let opaque_ctrl_with_ev = run_audit(&opaque_with_ev_input, Strategy::ControlSurface, &limits);
    let opaque_cand_with_ev = run_audit(
        &opaque_with_ev_input,
        Strategy::CandidateReconciled,
        &limits,
    );
    assert_eq!(opaque_ctrl_with_ev.routed, 0);
    assert_eq!(opaque_ctrl_with_ev.unrelated, 1);
    assert_eq!(opaque_cand_with_ev.unknowns, 0);
    assert_eq!(opaque_cand_with_ev.routed, 1);
    assert!(opaque_cand_with_ev.full_coverage);
}

#[test]
fn factor_nested_script_and_noexec_control() {
    let input = scenario_nested_script_and_noexec();
    let limits = Limits::default();

    let control = run_audit(&input, Strategy::ControlSurface, &limits);
    let candidate = run_audit(&input, Strategy::CandidateReconciled, &limits);

    // Control misses the nested script deviation (and mis-flags or skips syntax-check).
    assert_eq!(
        control
            .find_step("verify", "run-nested")
            .map(|s| &s.verdict),
        Some(&StepVerdict::Unrelated)
    );

    // Candidate keeps syntax-check (bash -n and subshell set -n) clean as Unrelated,
    // while following verify.sh -> inner-test.sh and flagging the deviation.
    assert_eq!(
        candidate
            .find_step("verify", "syntax-check")
            .map(|s| &s.verdict),
        Some(&StepVerdict::Unrelated)
    );
    assert_eq!(candidate.cost.scripts_followed, 2);
    assert_eq!(candidate.deviations, 1);
    assert!(!candidate.full_coverage);

    let nested = candidate
        .find_step("verify", "run-nested")
        .expect("run-nested");
    assert!(matches!(
        &nested.verdict,
        StepVerdict::Deviation { source, command, .. }
            if source.contains("scripts/verify.sh -> scripts/inner-test.sh")
                && command == "cargo test --locked"
    ));
}

#[test]
fn factor_dynamic_matrix_requires_evidence() {
    let limits = Limits::default();

    // Without captured invocation evidence: Candidate fails closed as Unknown.
    let no_ev = scenario_dynamic_matrix(None);
    let control = run_audit(&no_ev, Strategy::ControlSurface, &limits);
    let candidate = run_audit(&no_ev, Strategy::CandidateReconciled, &limits);

    assert_eq!(control.unknowns, 0);
    assert!(control.full_coverage);

    assert_eq!(candidate.unknowns, 1);
    assert!(!candidate.full_coverage);

    // Varying ONLY evidence: routed invocation evidence reconciles cleanly.
    let routed_ev = scenario_dynamic_matrix(Some(true));
    let cand_routed = run_audit(&routed_ev, Strategy::CandidateReconciled, &limits);
    assert_eq!(cand_routed.unknowns, 0);
    assert_eq!(cand_routed.routed, 1);
    assert!(cand_routed.full_coverage);

    // Varying ONLY evidence: unrouted invocation evidence is flagged as Deviation.
    let unrouted_ev = scenario_dynamic_matrix(Some(false));
    let cand_dev = run_audit(&unrouted_ev, Strategy::CandidateReconciled, &limits);
    assert_eq!(cand_dev.deviations, 1);
    assert!(!cand_dev.full_coverage);

    // Per-cell isolation: routed evidence in `crate=core` cannot mask an opaque `cargo xtask`
    // invocation in `crate=cli`, and an invocation missing `matrix_cell` stays Unknown.
    let mut mixed = scenario_dynamic_matrix(Some(true));
    mixed.invocations.push(record(
        "dynamic-build",
        Some("crate=cli"),
        "compile",
        &["cargo", "xtask", "package"],
        false,
    ));
    mixed.invocations.push(record(
        "dynamic-build",
        None,
        "compile",
        &["ruvek", "build", "--package", "orphan"],
        true,
    ));
    let cand_mixed = run_audit(&mixed, Strategy::CandidateReconciled, &limits);
    assert_eq!(cand_mixed.routed, 1);
    assert_eq!(cand_mixed.unknowns, 2);
    assert!(!cand_mixed.full_coverage);
    assert_eq!(
        cand_mixed
            .find_cell_step("dynamic-build", Some("crate=core"), "compile")
            .map(|s| &s.verdict),
        Some(&StepVerdict::Routed)
    );
    assert!(matches!(
        cand_mixed
            .find_cell_step("dynamic-build", Some("crate=cli"), "compile")
            .map(|s| &s.verdict),
        Some(StepVerdict::Unknown { .. })
    ));

    // Cross-step cell completeness: if Step A (`build`) only has evidence in `crate=core`
    // and Step B (`test`) only has evidence in `crate=cli`, both missing `(cell, step)` pairs
    // stay Unknown and prevent full coverage until every applicable step is covered in every known cell.
    let mut cross_step = input_with_workflow(
        r#"name: Dynamic Multi-Step Matrix
on: [push]
jobs:
  dynamic-verify:
    runs-on: ubuntu-latest
    strategy:
      matrix: ${{ fromJson(needs.plan.outputs.matrix) }}
    steps:
      - id: build
        run: ruvek build --package ${{ matrix.crate }}
      - id: test
        run: ruvek build test --package ${{ matrix.crate }}
"#,
    );
    cross_step.invocations.push(record(
        "dynamic-verify",
        Some("crate=core"),
        "build",
        &["ruvek", "build", "--package", "core"],
        true,
    ));
    cross_step.invocations.push(record(
        "dynamic-verify",
        Some("crate=cli"),
        "test",
        &["ruvek", "build", "test", "--package", "cli"],
        true,
    ));
    let partial_cross = run_audit(&cross_step, Strategy::CandidateReconciled, &limits);
    assert_eq!(partial_cross.routed, 2);
    assert_eq!(partial_cross.unknowns, 2);
    assert!(!partial_cross.full_coverage);
    assert!(matches!(
        partial_cross
            .find_cell_step("dynamic-verify", Some("crate=cli"), "build")
            .map(|s| &s.verdict),
        Some(StepVerdict::Unknown { .. })
    ));
    assert!(matches!(
        partial_cross
            .find_cell_step("dynamic-verify", Some("crate=core"), "test")
            .map(|s| &s.verdict),
        Some(StepVerdict::Unknown { .. })
    ));

    // Supplying the missing `(crate=cli, build)` and `(crate=core, test)` routed records
    // completes all known cells for both steps.
    cross_step.invocations.push(record(
        "dynamic-verify",
        Some("crate=cli"),
        "build",
        &["ruvek", "build", "--package", "cli"],
        true,
    ));
    cross_step.invocations.push(record(
        "dynamic-verify",
        Some("crate=core"),
        "test",
        &["ruvek", "build", "test", "--package", "core"],
        true,
    ));
    let complete_cross = run_audit(&cross_step, Strategy::CandidateReconciled, &limits);
    assert_eq!(complete_cross.routed, 4);
    assert_eq!(complete_cross.unknowns, 0);
    assert!(complete_cross.full_coverage);

    // Dynamic matrix cell with routed + repeated opaque command occurrences:
    // an unattributed capture from `ruvek build` or only one `cargo xtask verify` capture
    // must keep the cell Unknown until each opaque occurrence has its own bound capture.
    let mut dyn_opaque = input_with_workflow(
        r#"name: Dynamic Cell Opaque Occurrences
on: [push]
jobs:
  dynamic-verify:
    runs-on: ubuntu-latest
    strategy:
      matrix: ${{ fromJson(needs.plan.outputs.matrix) }}
    steps:
      - id: verify
        run: |
          ruvek build --package ${{ matrix.crate }}
          cargo xtask verify
          cargo xtask verify
"#,
    );
    dyn_opaque.invocations.push(record(
        "dynamic-verify",
        Some("crate=core"),
        "verify",
        &["ruvek", "build", "--package", "core"],
        true,
    ));
    let dyn_unattributed = run_audit(&dyn_opaque, Strategy::CandidateReconciled, &limits);
    assert_eq!(dyn_unattributed.unknowns, 1);
    assert!(!dyn_unattributed.full_coverage);

    dyn_opaque.invocations.push(record_for_command(
        "dynamic-verify",
        Some("crate=core"),
        "verify",
        "cargo xtask verify",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    let dyn_one_opaque = run_audit(&dyn_opaque, Strategy::CandidateReconciled, &limits);
    assert_eq!(dyn_one_opaque.unknowns, 1);
    assert!(!dyn_one_opaque.full_coverage);

    // Inverse control: binding a second distinct capture for the second `cargo xtask verify`
    // occurrence clears the cell.
    dyn_opaque.invocations.push(record_for_command(
        "dynamic-verify",
        Some("crate=core"),
        "verify",
        "cargo xtask verify",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    let dyn_both_opaque = run_audit(&dyn_opaque, Strategy::CandidateReconciled, &limits);
    assert_eq!(dyn_both_opaque.unknowns, 0);
    assert_eq!(dyn_both_opaque.routed, 1);
    assert!(dyn_both_opaque.full_coverage);

    // Unresolved matrix axis in dynamic cell (`os=linux` where `matrix.crate` cannot be resolved):
    // must scan all 3 commands in the block, reject an unattributed capture, and remain Unknown
    // even if captures are attached while `matrix.crate` stays unresolved.
    let mut dyn_unresolved = input_with_workflow(
        r#"name: Dynamic Cell Unresolved Matrix Axis
on: [push]
jobs:
  dynamic-verify:
    runs-on: ubuntu-latest
    strategy:
      matrix: ${{ fromJson(needs.plan.outputs.matrix) }}
    steps:
      - id: verify
        run: |
          ruvek build --package ${{ matrix.crate }}
          cargo xtask verify
          cargo xtask verify
"#,
    );
    dyn_unresolved.invocations.push(record(
        "dynamic-verify",
        Some("os=linux"),
        "verify",
        &["ruvek", "build", "--package", "core"],
        true,
    ));
    let dyn_linux_unattributed = run_audit(&dyn_unresolved, Strategy::CandidateReconciled, &limits);
    assert_eq!(dyn_linux_unattributed.routed, 0);
    assert_eq!(dyn_linux_unattributed.unknowns, 1);
    assert!(!dyn_linux_unattributed.full_coverage);
    let linux_step = dyn_linux_unattributed
        .find_cell_step("dynamic-verify", Some("os=linux"), "verify")
        .expect("os=linux step");
    assert_eq!(
        linux_step.declared_commands,
        vec![
            "ruvek build --package ${{ matrix.crate }}".to_owned(),
            "cargo xtask verify".to_owned(),
            "cargo xtask verify".to_owned(),
        ]
    );
    assert!(matches!(linux_step.verdict, StepVerdict::Unknown { .. }));

    dyn_unresolved.invocations.push(record_for_command(
        "dynamic-verify",
        Some("os=linux"),
        "verify",
        "cargo xtask verify",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    dyn_unresolved.invocations.push(record_for_command(
        "dynamic-verify",
        Some("os=linux"),
        "verify",
        "cargo xtask verify",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    dyn_unresolved.invocations.push(record_for_command(
        "dynamic-verify",
        Some("os=linux"),
        "verify",
        "ruvek build --package ${{ matrix.crate }}",
        &["ruvek", "build", "--package", "core"],
        true,
    ));
    let dyn_linux_still_unresolved =
        run_audit(&dyn_unresolved, Strategy::CandidateReconciled, &limits);
    assert_eq!(dyn_linux_still_unresolved.routed, 0);
    assert_eq!(dyn_linux_still_unresolved.unknowns, 1);
    assert!(!dyn_linux_still_unresolved.full_coverage);

    // Inverse control: once the dynamic cell includes `crate=core,os=linux` so `matrix.crate`
    // resolves statically, unattributed or single bound xtask evidence still stays Unknown and
    // two distinct bound xtask captures reconcile cleanly.
    let mut dyn_resolved_linux = input_with_workflow(
        r#"name: Dynamic Cell Resolved Multi-Axis
on: [push]
jobs:
  dynamic-verify:
    runs-on: ubuntu-latest
    strategy:
      matrix: ${{ fromJson(needs.plan.outputs.matrix) }}
    steps:
      - id: verify
        run: |
          ruvek build --package ${{ matrix.crate }}
          cargo xtask verify
          cargo xtask verify
"#,
    );
    dyn_resolved_linux.invocations.push(record(
        "dynamic-verify",
        Some("crate=core,os=linux"),
        "verify",
        &["ruvek", "build", "--package", "core"],
        true,
    ));
    assert_eq!(
        run_audit(&dyn_resolved_linux, Strategy::CandidateReconciled, &limits).unknowns,
        1
    );
    dyn_resolved_linux.invocations.push(record_for_command(
        "dynamic-verify",
        Some("crate=core,os=linux"),
        "verify",
        "cargo xtask verify",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    assert_eq!(
        run_audit(&dyn_resolved_linux, Strategy::CandidateReconciled, &limits).unknowns,
        1
    );
    dyn_resolved_linux.invocations.push(record_for_command(
        "dynamic-verify",
        Some("crate=core,os=linux"),
        "verify",
        "cargo xtask verify",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    let dyn_resolved_ok = run_audit(&dyn_resolved_linux, Strategy::CandidateReconciled, &limits);
    assert_eq!(dyn_resolved_ok.unknowns, 0);
    assert_eq!(dyn_resolved_ok.routed, 1);
    assert!(dyn_resolved_ok.full_coverage);
}

#[test]
fn factor_unknown_commands_require_evidence() {
    let limits = Limits::default();

    let no_ev = scenario_unknown_commands(false);
    let control = run_audit(&no_ev, Strategy::ControlSurface, &limits);
    let candidate = run_audit(&no_ev, Strategy::CandidateReconciled, &limits);

    // Control reports false green on opaque/dynamic/missing commands.
    assert_eq!(control.unknowns, 0);
    assert_eq!(control.deviations, 0);
    assert!(control.full_coverage);

    // Candidate fails closed on all three until evidence is provided.
    assert_eq!(candidate.unknowns, 3);
    assert!(!candidate.full_coverage);

    // Supplying routed evidence for xtask reconciles only that step; the other two remain Unknown.
    let partial_ev = scenario_unknown_commands(true);
    let cand_partial = run_audit(&partial_ev, Strategy::CandidateReconciled, &limits);
    assert_eq!(cand_partial.routed, 1);
    assert_eq!(cand_partial.unknowns, 2);
    assert!(!cand_partial.full_coverage);

    // Capturing the opaque `cargo xtask package` call itself (via_route: false) is NOT
    // conclusive routing evidence and must preserve Unknown rather than becoming Unrelated/Routed.
    let mut self_xtask = scenario_unknown_commands(false);
    self_xtask.invocations.push(record(
        "opaque",
        None,
        "xtask-step",
        &["cargo", "xtask", "package"],
        false,
    ));
    let cand_self = run_audit(&self_xtask, Strategy::CandidateReconciled, &limits);
    assert_eq!(cand_self.routed, 0);
    assert_eq!(cand_self.unknowns, 3);
    assert!(!cand_self.full_coverage);

    // Two unknown commands in one step require conclusive evidence bound to EACH command:
    // repeating the `cargo xtask package` capture twice (or supplying unattributed captures)
    // must NOT prove `$CUSTOM_BUILD test --locked`.
    let mut multi_unknown = input_with_workflow(
        r#"name: Multi Unknown
on: [push]
jobs:
  opaque:
    runs-on: ubuntu-latest
    steps:
      - id: two-unknowns
        run: |
          cargo xtask package
          $CUSTOM_BUILD test --locked
"#,
    );
    multi_unknown.invocations.push(record_for_command(
        "opaque",
        None,
        "two-unknowns",
        "cargo xtask package",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    multi_unknown.invocations.push(record_for_command(
        "opaque",
        None,
        "two-unknowns",
        "cargo xtask package",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    let cand_multi_dup = run_audit(&multi_unknown, Strategy::CandidateReconciled, &limits);
    assert_eq!(cand_multi_dup.unknowns, 1);
    assert!(!cand_multi_dup.full_coverage);

    // Binding conclusive routed evidence to the second command clears both.
    multi_unknown.invocations.push(record_for_command(
        "opaque",
        None,
        "two-unknowns",
        "$CUSTOM_BUILD test --locked",
        &["ruvek", "build", "test", "--locked"],
        true,
    ));
    let cand_multi_both = run_audit(&multi_unknown, Strategy::CandidateReconciled, &limits);
    assert_eq!(cand_multi_both.unknowns, 0);
    assert_eq!(cand_multi_both.routed, 1);
    assert!(cand_multi_both.full_coverage);

    // Mixed routed + opaque step (`ruvek build` followed by `cargo xtask package`):
    // an unattributed routed capture from `ruvek build` must NOT prove `cargo xtask package`.
    let mut mixed_routed_opaque = input_with_workflow(
        r#"name: Mixed Routed And Opaque
on: [push]
jobs:
  opaque:
    runs-on: ubuntu-latest
    steps:
      - id: build-and-xtask
        run: |
          ruvek build --workspace --locked
          cargo xtask package
"#,
    );
    mixed_routed_opaque.invocations.push(record(
        "opaque",
        None,
        "build-and-xtask",
        &["ruvek", "build", "--workspace", "--locked"],
        true,
    ));
    let mixed_unattr = run_audit(&mixed_routed_opaque, Strategy::CandidateReconciled, &limits);
    assert_eq!(mixed_unattr.unknowns, 1);
    assert!(!mixed_unattr.full_coverage);

    // Inverse control: explicitly binding conclusive routed evidence to `cargo xtask package`
    // reconciles the step.
    mixed_routed_opaque.invocations.push(record_for_command(
        "opaque",
        None,
        "build-and-xtask",
        "cargo xtask package",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    let mixed_bound = run_audit(&mixed_routed_opaque, Strategy::CandidateReconciled, &limits);
    assert_eq!(mixed_bound.unknowns, 0);
    assert_eq!(mixed_bound.routed, 1);
    assert!(mixed_bound.full_coverage);

    // Two identical opaque occurrences (`cargo xtask package` twice) require two distinct
    // bound captures (1-to-1 consumption); one bound capture leaves the second occurrence Unknown.
    let mut identical_twice = input_with_workflow(
        r#"name: Identical Opaque Twice
on: [push]
jobs:
  opaque:
    runs-on: ubuntu-latest
    steps:
      - id: double-xtask
        run: |
          cargo xtask package
          cargo xtask package
"#,
    );
    identical_twice.invocations.push(record_for_command(
        "opaque",
        None,
        "double-xtask",
        "cargo xtask package",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    let one_of_two = run_audit(&identical_twice, Strategy::CandidateReconciled, &limits);
    assert_eq!(one_of_two.unknowns, 1);
    assert!(!one_of_two.full_coverage);

    // Inverse control: adding a second distinct bound capture clears both occurrences.
    identical_twice.invocations.push(record_for_command(
        "opaque",
        None,
        "double-xtask",
        "cargo xtask package",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    let two_of_two = run_audit(&identical_twice, Strategy::CandidateReconciled, &limits);
    assert_eq!(two_of_two.unknowns, 0);
    assert_eq!(two_of_two.routed, 1);
    assert!(two_of_two.full_coverage);
}

#[test]
fn factor_exemption_scope_and_observed_mismatch() {
    let limits = Limits::default();

    // 1. Exemption scoped to `doc` does not allow `cargo test` in the same step.
    let mut scope_drift = input_with_workflow(
        r#"name: Exemption Scope
on: [push]
jobs:
  docs:
    runs-on: ubuntu-latest
    steps:
      - id: build-docs
        run: |
          cargo doc --workspace --no-deps --locked
          cargo test --doc --locked
"#,
    );
    scope_drift.invocations.push(record(
        "docs",
        None,
        "build-docs",
        &["cargo", "doc", "--workspace", "--no-deps", "--locked"],
        false,
    ));
    let scope_report = run_audit(&scope_drift, Strategy::CandidateReconciled, &limits);
    assert_eq!(scope_report.deviations, 1);
    assert!(!scope_report.full_coverage);

    // 2. Declared-vs-observed mismatch: static declaration looks routed, captured invocation is unrouted.
    let mismatch = scenario_observed_mismatch();
    let control = run_audit(&mismatch, Strategy::ControlSurface, &limits);
    let candidate = run_audit(&mismatch, Strategy::CandidateReconciled, &limits);

    assert_eq!(control.deviations, 0);
    assert!(control.full_coverage);
    assert_eq!(candidate.deviations, 1);
    assert!(!candidate.full_coverage);

    // 3. Unmatched invocation record targeting an undeclared step prevents claiming full coverage.
    let mut unmatched = scenario_baseline_control();
    unmatched.invocations.push(record(
        "ghost-job",
        None,
        "ghost-step",
        &["cargo", "build"],
        false,
    ));
    let unmatched_report = run_audit(&unmatched, Strategy::CandidateReconciled, &limits);
    assert_eq!(unmatched_report.unmatched_invocations.len(), 1);
    assert!(!unmatched_report.full_coverage);
}

#[test]
fn post_failure_recovery_control() {
    let limits = Limits::default();

    // Failing state: unrouted test step + unverified opaque xtask step.
    let failing = input_with_workflow(
        r#"name: Recovery CI
on: [push]
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - id: run-tests
        run: cargo ci-test --locked
      - id: package
        run: cargo xtask package
"#,
    );
    let fail_report = run_audit(&failing, Strategy::CandidateReconciled, &limits);
    assert_eq!(fail_report.deviations, 1);
    assert_eq!(fail_report.unknowns, 1);
    assert!(!fail_report.full_coverage);

    // Remediated state: both steps route through `ruvek build` and reconcile with observed invocations.
    let mut recovered = input_with_workflow(
        r#"name: Recovery CI
on: [push]
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - id: run-tests
        run: ruvek build test --workspace --locked
      - id: package
        run: ruvek build package --locked
"#,
    );
    recovered.invocations.push(record(
        "verify",
        None,
        "run-tests",
        &["ruvek", "build", "test", "--workspace", "--locked"],
        true,
    ));
    recovered.invocations.push(record(
        "verify",
        None,
        "package",
        &["ruvek", "build", "package", "--locked"],
        true,
    ));
    let pass_report = run_audit(&recovered, Strategy::CandidateReconciled, &limits);
    assert_eq!(pass_report.deviations, 0);
    assert_eq!(pass_report.unknowns, 0);
    assert_eq!(pass_report.routed, 2);
    assert!(pass_report.full_coverage);
}

#[test]
fn bounded_parser_fails_closed_on_limits_and_malformed_yaml() {
    // Tab indentation fails closed.
    let tabbed = input_with_workflow("jobs:\n\tbuild:\n\t\tsteps:\n\t\t\t- run: cargo test\n");
    let tab_report = run_audit(&tabbed, Strategy::CandidateReconciled, &Limits::default());
    assert_eq!(tab_report.parse_errors.len(), 1);
    assert!(!tab_report.full_coverage);

    // Matrix expansion exceeding `max_matrix_cells` fails closed.
    let big_matrix = input_with_workflow(
        r#"name: Big Matrix
on: [push]
jobs:
  build:
    strategy:
      matrix:
        a: [1, 2, 3, 4]
        b: [1, 2, 3, 4]
    steps:
      - id: compile
        run: ruvek build
"#,
    );
    let tight = Limits {
        max_matrix_cells: 8,
        ..Limits::default()
    };
    let tight_report = run_audit(&big_matrix, Strategy::CandidateReconciled, &tight);
    assert_eq!(tight_report.parse_errors.len(), 1);
    assert!(!tight_report.full_coverage);
}

#[test]
fn regression_unresolved_expression_blocks_unattributed_and_scans_siblings() {
    let limits = Limits::default();

    // Static matrix cell (`os=linux`) referencing undefined `matrix.crate` alongside two
    // `cargo xtask verify` commands: exercises `evaluate_step_candidate` and must keep Unknown
    // (never accepting an unattributed capture or bound xtask captures while `matrix.crate`
    // remains unresolved).
    let mut static_unresolved = input_with_workflow(
        r#"name: Static Matrix Unresolved Axis
on: [push]
jobs:
  verify-job:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        os: [linux]
    steps:
      - id: verify
        run: |
          ruvek build --package ${{ matrix.crate }}
          cargo xtask verify
          cargo xtask verify
"#,
    );
    static_unresolved.invocations.push(record(
        "verify-job",
        Some("os=linux"),
        "verify",
        &["ruvek", "build", "--package", "core"],
        true,
    ));
    let static_unattr = run_audit(&static_unresolved, Strategy::CandidateReconciled, &limits);
    assert_eq!(static_unattr.routed, 0);
    assert_eq!(static_unattr.unknowns, 1);
    assert!(!static_unattr.full_coverage);
    let step = static_unattr
        .find_cell_step("verify-job", Some("os=linux"), "verify")
        .expect("static os=linux step");
    assert_eq!(step.declared_commands.len(), 3);
    assert!(matches!(step.verdict, StepVerdict::Unknown { .. }));

    static_unresolved.invocations.push(record_for_command(
        "verify-job",
        Some("os=linux"),
        "verify",
        "cargo xtask verify",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    static_unresolved.invocations.push(record_for_command(
        "verify-job",
        Some("os=linux"),
        "verify",
        "cargo xtask verify",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    let static_with_xtasks = run_audit(&static_unresolved, Strategy::CandidateReconciled, &limits);
    assert_eq!(static_with_xtasks.routed, 0);
    assert_eq!(static_with_xtasks.unknowns, 1);
    assert!(!static_with_xtasks.full_coverage);

    // Per-command scanning preservation: a sibling static deviation (`cargo test --locked`) in the
    // same `run:` block after an unresolved `${{ matrix.crate }}` line must still be caught as a
    // Deviation rather than masked by an early bailout.
    let mut unresolved_plus_dev = input_with_workflow(
        r#"name: Unresolved Plus Sibling Deviation
on: [push]
jobs:
  dynamic-verify:
    runs-on: ubuntu-latest
    strategy:
      matrix: ${{ fromJson(needs.plan.outputs.matrix) }}
    steps:
      - id: verify
        run: |
          ruvek build --package ${{ matrix.crate }}
          cargo test --locked
"#,
    );
    unresolved_plus_dev.invocations.push(record(
        "dynamic-verify",
        Some("os=linux"),
        "verify",
        &["ruvek", "build", "--package", "core"],
        true,
    ));
    let sibling_dev = run_audit(&unresolved_plus_dev, Strategy::CandidateReconciled, &limits);
    assert_eq!(sibling_dev.deviations, 1);
    assert_eq!(sibling_dev.unknowns, 0);
    assert!(!sibling_dev.full_coverage);
}

#[test]
fn regression_active_stack_preserves_sequential_script_calls_and_rejects_cycles() {
    let limits = Limits::default();

    // 1. Two sequential calls to the same local script (`./scripts/xtask-helper.sh` twice):
    // active-stack tracking must follow both calls (`scripts_followed == 2`) and record two
    // distinct opaque occurrences so a single bound capture cannot clear both calls.
    let mut sequential = input_with_workflow(
        r#"name: Sequential Script Reuse
on: [push]
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - id: twice
        run: |
          ./scripts/xtask-helper.sh
          ./scripts/xtask-helper.sh
"#,
    );
    sequential.scripts.insert(
        PathBuf::from("scripts/xtask-helper.sh"),
        "#!/usr/bin/env bash\nset -euo pipefail\ncargo xtask package\n".to_owned(),
    );

    let seq_no_ev = run_audit(&sequential, Strategy::CandidateReconciled, &limits);
    assert_eq!(seq_no_ev.cost.scripts_followed, 2);
    assert_eq!(seq_no_ev.unknowns, 1);
    assert!(!seq_no_ev.full_coverage);

    sequential.invocations.push(record_for_command(
        "verify",
        None,
        "twice",
        "cargo xtask package",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    let seq_one_ev = run_audit(&sequential, Strategy::CandidateReconciled, &limits);
    assert_eq!(seq_one_ev.cost.scripts_followed, 2);
    assert_eq!(seq_one_ev.unknowns, 1);
    assert!(!seq_one_ev.full_coverage);

    // Inverse control: second distinct bound capture clears the second script call.
    sequential.invocations.push(record_for_command(
        "verify",
        None,
        "twice",
        "cargo xtask package",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    let seq_two_ev = run_audit(&sequential, Strategy::CandidateReconciled, &limits);
    assert_eq!(seq_two_ev.cost.scripts_followed, 2);
    assert_eq!(seq_two_ev.unknowns, 0);
    assert_eq!(seq_two_ev.routed, 1);
    assert!(seq_two_ev.full_coverage);

    // 2. Diamond script reuse (`stage-a.sh -> shared.sh` and `stage-b.sh -> shared.sh`):
    // both branches follow `shared.sh` (`scripts_followed == 4`) and require two distinct proofs.
    let mut diamond = input_with_workflow(
        r#"name: Diamond Script Reuse
on: [push]
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - id: diamond-step
        run: |
          ./scripts/stage-a.sh
          ./scripts/stage-b.sh
"#,
    );
    diamond.scripts.insert(
        PathBuf::from("scripts/stage-a.sh"),
        "#!/usr/bin/env bash\n./scripts/shared.sh\n".to_owned(),
    );
    diamond.scripts.insert(
        PathBuf::from("scripts/stage-b.sh"),
        "#!/usr/bin/env bash\n./scripts/shared.sh\n".to_owned(),
    );
    diamond.scripts.insert(
        PathBuf::from("scripts/shared.sh"),
        "#!/usr/bin/env bash\ncargo xtask package\n".to_owned(),
    );
    diamond.invocations.push(record_for_command(
        "verify",
        None,
        "diamond-step",
        "cargo xtask package",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    let diamond_one = run_audit(&diamond, Strategy::CandidateReconciled, &limits);
    assert_eq!(diamond_one.cost.scripts_followed, 4);
    assert_eq!(diamond_one.unknowns, 1);
    assert!(!diamond_one.full_coverage);

    diamond.invocations.push(record_for_command(
        "verify",
        None,
        "diamond-step",
        "cargo xtask package",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    let diamond_two = run_audit(&diamond, Strategy::CandidateReconciled, &limits);
    assert_eq!(diamond_two.cost.scripts_followed, 4);
    assert_eq!(diamond_two.unknowns, 0);
    assert_eq!(diamond_two.routed, 1);
    assert!(diamond_two.full_coverage);

    // 3. Active-stack cycle rejection: mutual cycle (`cycle-a.sh -> cycle-b.sh -> cycle-a.sh`
    // via normalized path) and direct self-cycle (`self-loop.sh -> self-loop.sh`) fail closed as
    // Unknown even if a routed `ruvek build` capture is supplied.
    let mut cyclic = input_with_workflow(
        r#"name: Cyclic Scripts
on: [push]
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - id: mutual-cycle
        run: ./scripts/cycle-a.sh
      - id: self-cycle
        run: bash scripts/self-loop.sh
"#,
    );
    cyclic.scripts.insert(
        PathBuf::from("scripts/cycle-a.sh"),
        "#!/usr/bin/env bash\nruvek build --workspace --locked\n./scripts/cycle-b.sh\n".to_owned(),
    );
    cyclic.scripts.insert(
        PathBuf::from("scripts/cycle-b.sh"),
        "#!/usr/bin/env bash\n./scripts/../scripts/cycle-a.sh\n".to_owned(),
    );
    cyclic.scripts.insert(
        PathBuf::from("scripts/self-loop.sh"),
        "#!/usr/bin/env bash\nbash scripts/self-loop.sh\n".to_owned(),
    );
    cyclic.invocations.push(record(
        "verify",
        None,
        "mutual-cycle",
        &["ruvek", "build", "--workspace", "--locked"],
        true,
    ));
    let cyclic_report = run_audit(&cyclic, Strategy::CandidateReconciled, &limits);
    assert_eq!(cyclic_report.routed, 0);
    assert_eq!(cyclic_report.unknowns, 2);
    assert!(!cyclic_report.full_coverage);
    for step_id in ["mutual-cycle", "self-cycle"] {
        let step = cyclic_report
            .find_step("verify", step_id)
            .expect("cycle step");
        assert!(matches!(
            &step.verdict,
            StepVerdict::Unknown { reason, .. } if reason.contains("cycle")
        ));
    }

    // 4. Deviation precedence after cycle edge: an unrouted `cargo test` following a rejected
    // recursive call is still scanned and flagged as Deviation.
    let mut cycle_then_dev = input_with_workflow(
        r#"name: Cycle Then Deviation
on: [push]
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - id: cycle-dev
        run: ./scripts/cycle-a.sh
"#,
    );
    cycle_then_dev.scripts.insert(
        PathBuf::from("scripts/cycle-a.sh"),
        "#!/usr/bin/env bash\n./scripts/cycle-b.sh\n".to_owned(),
    );
    cycle_then_dev.scripts.insert(
        PathBuf::from("scripts/cycle-b.sh"),
        "#!/usr/bin/env bash\n./scripts/cycle-a.sh\ncargo test --locked\n".to_owned(),
    );
    let cycle_dev_report = run_audit(&cycle_then_dev, Strategy::CandidateReconciled, &limits);
    assert_eq!(cycle_dev_report.deviations, 1);
    assert_eq!(cycle_dev_report.unknowns, 0);
    assert!(!cycle_dev_report.full_coverage);
}

#[test]
fn regression_duplicate_unnamed_step_labels_and_single_evidence_consumption() {
    let limits = Limits::default();
    let dup_name_yaml = r#"name: Duplicate Unnamed Step Names
on: [push]
jobs:
  opaque:
    runs-on: ubuntu-latest
    steps:
      - name: Package
        run: cargo xtask package
      - name: Package
        run: cargo xtask package
"#;

    // 1. Ambiguous single capture (`step: "Package"`): rejected as ambiguous rather than reused
    // across both `name: Package` steps.
    let mut one_ambiguous = input_with_workflow(dup_name_yaml);
    one_ambiguous.invocations.push(record(
        "opaque",
        None,
        "Package",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    let ambig_one_report = run_audit(&one_ambiguous, Strategy::CandidateReconciled, &limits);
    assert_eq!(ambig_one_report.routed, 0);
    assert_eq!(ambig_one_report.unknowns, 2);
    assert_eq!(ambig_one_report.unmatched_invocations.len(), 1);
    assert!(!ambig_one_report.full_coverage);

    // Even two captures carrying the ambiguous bare `step: "Package"` label are rejected because
    // they do not disambiguate whether both captures came from one step or one from each.
    one_ambiguous.invocations.push(record(
        "opaque",
        None,
        "Package",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    let ambig_two_report = run_audit(&one_ambiguous, Strategy::CandidateReconciled, &limits);
    assert_eq!(ambig_two_report.routed, 0);
    assert_eq!(ambig_two_report.unknowns, 2);
    assert_eq!(ambig_two_report.unmatched_invocations.len(), 2);
    assert!(!ambig_two_report.full_coverage);

    // 2. Insufficient single disambiguated capture (`step: "Package#1"`): reconciles only the
    // first step occurrence and cannot be reused by `Package#2` (single consumption).
    let mut one_disambiguated = input_with_workflow(dup_name_yaml);
    one_disambiguated.invocations.push(record_for_command(
        "opaque",
        None,
        "Package#1",
        "cargo xtask package",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    let one_disambig_report = run_audit(&one_disambiguated, Strategy::CandidateReconciled, &limits);
    assert_eq!(one_disambig_report.routed, 1);
    assert_eq!(one_disambig_report.unknowns, 1);
    assert!(one_disambig_report.unmatched_invocations.is_empty());
    assert!(!one_disambig_report.full_coverage);
    assert_eq!(
        one_disambig_report
            .find_step("opaque", "Package#1")
            .map(|s| &s.verdict),
        Some(&StepVerdict::Routed)
    );
    assert!(matches!(
        one_disambig_report
            .find_step("opaque", "Package#2")
            .map(|s| &s.verdict),
        Some(StepVerdict::Unknown { .. })
    ));

    // 3. Positive control: two distinct evidences unambiguously attributed to `Package#1` and
    // `Package#2` reconcile both occurrences 1-to-1.
    one_disambiguated.invocations.push(record_for_command(
        "opaque",
        None,
        "Package#2",
        "cargo xtask package",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    let two_disambig_report = run_audit(&one_disambiguated, Strategy::CandidateReconciled, &limits);
    assert_eq!(two_disambig_report.routed, 2);
    assert_eq!(two_disambig_report.unknowns, 0);
    assert!(two_disambig_report.unmatched_invocations.is_empty());
    assert!(two_disambig_report.full_coverage);

    // 4. Positive control via explicit distinct `id:` fields (`package-a`, `package-b`) sharing
    // the same display `name: Package`, plus fail-closed parse rejection on duplicate `id:`.
    let mut explicit_ids = input_with_workflow(
        r#"name: Explicit Distinct Step IDs
on: [push]
jobs:
  opaque:
    runs-on: ubuntu-latest
    steps:
      - id: package-a
        name: Package
        run: cargo xtask package
      - id: package-b
        name: Package
        run: cargo xtask package
"#,
    );
    explicit_ids.invocations.push(record_for_command(
        "opaque",
        None,
        "package-a",
        "cargo xtask package",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    let explicit_one = run_audit(&explicit_ids, Strategy::CandidateReconciled, &limits);
    assert_eq!(explicit_one.routed, 1);
    assert_eq!(explicit_one.unknowns, 1);
    assert!(!explicit_one.full_coverage);

    explicit_ids.invocations.push(record_for_command(
        "opaque",
        None,
        "package-b",
        "cargo xtask package",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    let explicit_two = run_audit(&explicit_ids, Strategy::CandidateReconciled, &limits);
    assert_eq!(explicit_two.routed, 2);
    assert_eq!(explicit_two.unknowns, 0);
    assert!(explicit_two.full_coverage);

    let duplicate_explicit_id = input_with_workflow(
        r#"name: Duplicate Explicit Step IDs
on: [push]
jobs:
  opaque:
    runs-on: ubuntu-latest
    steps:
      - id: dup-step
        run: cargo xtask package
      - id: dup-step
        run: cargo xtask package
"#,
    );
    let dup_id_report = run_audit(
        &duplicate_explicit_id,
        Strategy::CandidateReconciled,
        &limits,
    );
    assert_eq!(dup_id_report.parse_errors.len(), 1);
    assert!(!dup_id_report.full_coverage);
}

#[test]
fn regression_non_posix_cmd_compound_does_not_certify_ambiguous_coverage() {
    let limits = Limits::default();

    // `shell: cmd` with two commands joined by `&&`: must never certify `Routed` / `full_coverage`
    // from a single (or even bound) capture because non-POSIX `cmd`/`pwsh` statement splitting is
    // not implemented in this fixture.
    let mut cmd_compound = input_with_workflow(
        r#"name: Windows Cmd Compound
on: [push]
jobs:
  win-build:
    runs-on: windows-latest
    steps:
      - id: compound-cmd
        shell: cmd
        run: ruvek build --workspace && cargo xtask package
"#,
    );
    let cmd_no_ev = run_audit(&cmd_compound, Strategy::CandidateReconciled, &limits);
    assert_eq!(cmd_no_ev.routed, 0);
    assert_eq!(cmd_no_ev.unknowns, 1);
    assert!(!cmd_no_ev.full_coverage);

    cmd_compound.invocations.push(record(
        "win-build",
        None,
        "compound-cmd",
        &["ruvek", "build", "--workspace"],
        true,
    ));
    let cmd_with_routed_ev = run_audit(&cmd_compound, Strategy::CandidateReconciled, &limits);
    assert_eq!(cmd_with_routed_ev.routed, 0);
    assert_eq!(cmd_with_routed_ev.unknowns, 1);
    assert!(!cmd_with_routed_ev.full_coverage);

    cmd_compound.invocations.push(record_for_command(
        "win-build",
        None,
        "compound-cmd",
        "ruvek build --workspace && cargo xtask package",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    let cmd_with_bound_ev = run_audit(&cmd_compound, Strategy::CandidateReconciled, &limits);
    assert_eq!(cmd_with_bound_ev.routed, 0);
    assert_eq!(cmd_with_bound_ev.unknowns, 1);
    assert!(!cmd_with_bound_ev.full_coverage);

    // Observed unrouted build-capable Cargo capture under `shell: cmd` still surfaces as Deviation.
    let mut cmd_observed_dev = input_with_workflow(
        r#"name: Windows Cmd Observed Deviation
on: [push]
jobs:
  win-build:
    runs-on: windows-latest
    steps:
      - id: compound-cmd
        shell: cmd
        run: ruvek build --workspace && cargo test --workspace
"#,
    );
    cmd_observed_dev.invocations.push(record(
        "win-build",
        None,
        "compound-cmd",
        &["cargo", "test", "--workspace"],
        false,
    ));
    let cmd_dev_report = run_audit(&cmd_observed_dev, Strategy::CandidateReconciled, &limits);
    assert_eq!(cmd_dev_report.deviations, 1);
    assert_eq!(cmd_dev_report.unknowns, 0);
    assert!(!cmd_dev_report.full_coverage);

    // POSIX comparison control (`shell: bash`) on the exact same `&&`-joined command line:
    // splits both commands, rejects an unattributed `ruvek build` capture alone, and reconciles
    // once `cargo xtask package` receives its own explicitly bound routed capture.
    let mut posix_compound = input_with_workflow(
        r#"name: POSIX Bash Compound Control
on: [push]
jobs:
  linux-build:
    runs-on: ubuntu-latest
    steps:
      - id: compound-bash
        shell: bash
        run: ruvek build --workspace && cargo xtask package
"#,
    );
    posix_compound.invocations.push(record(
        "linux-build",
        None,
        "compound-bash",
        &["ruvek", "build", "--workspace"],
        true,
    ));
    let posix_unattr = run_audit(&posix_compound, Strategy::CandidateReconciled, &limits);
    assert_eq!(posix_unattr.routed, 0);
    assert_eq!(posix_unattr.unknowns, 1);
    assert!(!posix_unattr.full_coverage);

    posix_compound.invocations.push(record_for_command(
        "linux-build",
        None,
        "compound-bash",
        "cargo xtask package",
        &["ruvek", "build", "--package", "xtask"],
        true,
    ));
    let posix_bound = run_audit(&posix_compound, Strategy::CandidateReconciled, &limits);
    assert_eq!(posix_bound.routed, 1);
    assert_eq!(posix_bound.unknowns, 0);
    assert!(posix_bound.full_coverage);
}

#[test]
fn observed_comparison_summary() {
    let limits = Limits::default();
    let scenarios: Vec<(&str, AuditInput)> = vec![
        ("baseline-routed+exempt", scenario_baseline_control()),
        ("unrouted-test-step", scenario_unrouted_test_step()),
        ("matrix-override-dev", scenario_matrix_override_deviation()),
        ("wrapper-routed", scenario_project_wrapper(false)),
        ("wrapper-drift", scenario_project_wrapper(true)),
        ("opaque-wrapper-no-ev", scenario_opaque_wrapper(false)),
        ("opaque-wrapper-routed", scenario_opaque_wrapper(true)),
        ("nested-script+noexec", scenario_nested_script_and_noexec()),
        ("dynamic-matrix-no-ev", scenario_dynamic_matrix(None)),
        ("dynamic-matrix-routed", scenario_dynamic_matrix(Some(true))),
        ("dynamic-matrix-dev", scenario_dynamic_matrix(Some(false))),
        ("unknown-cmds-no-ev", scenario_unknown_commands(false)),
        ("unknown-cmds-partial", scenario_unknown_commands(true)),
        ("observed-mismatch", scenario_observed_mismatch()),
    ];

    println!(
        "| Scenario | Strategy | Routed | Exempt | Dev | Unk | Unrel | FullCov | Cells | Scripts | Cmds | Reconciled | Elapsed_us |"
    );
    println!(
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: |"
    );
    for (name, input) in &scenarios {
        for strategy in [Strategy::ControlSurface, Strategy::CandidateReconciled] {
            let r = run_audit(input, strategy, &limits);
            println!(
                "| `{name}` | `{}` | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
                strategy.as_str(),
                r.routed,
                r.exempt,
                r.deviations,
                r.unknowns,
                r.unrelated,
                r.full_coverage,
                r.cost.matrix_cells_expanded,
                r.cost.scripts_followed,
                r.cost.commands_inspected,
                r.cost.invocations_reconciled,
                r.cost.elapsed_us
            );
        }
    }
}
