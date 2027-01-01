// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Issue 10 control, format, target-coverage, disabled-tool, lockfile and Clippy regression tests.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::runner::fake::FakeCommandRunner;
use super::{
    ClippyConfig, DiagnosticLevel, FormatConfig, RequiredRule, RuleLevel, RuleSelection,
    TargetRequest, ToolId, ToolStatus, ToolsConfig, check_tools_with_runner,
};
use crate::check::{CheckErrorKind, CheckOutcome};

const LIB_AND_EXAMPLE_METADATA: &str = r#"{
  "workspace_root": ".",
  "workspace_members": ["demo 0.1.0"],
  "packages": [
    {
      "id": "demo 0.1.0",
      "name": "demo",
      "manifest_path": "Cargo.toml",
      "targets": [
        {"name": "demo", "kind": ["lib"]},
        {"name": "feature_demo", "kind": ["example"], "required-features": ["extra"]}
      ]
    }
  ]
}"#;

const LIB_ARTIFACT: &str = r#"{"reason":"compiler-artifact","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"}}"#;
const EXAMPLE_ARTIFACT: &str = r#"{"reason":"compiler-artifact","package_id":"demo 0.1.0","target":{"kind":["example"],"name":"feature_demo"}}"#;
const BUILD_OK: &str = r#"{"reason":"build-finished","success":true}"#;
const BUILD_FAIL: &str = r#"{"reason":"build-finished","success":false}"#;

fn clippy_only_config() -> ToolsConfig {
    ToolsConfig {
        format: FormatConfig { enabled: false },
        clippy: ClippyConfig { enabled: true },
        ..ToolsConfig::default()
    }
}

fn format_only_config() -> ToolsConfig {
    ToolsConfig {
        format: FormatConfig { enabled: true },
        clippy: ClippyConfig { enabled: false },
        ..ToolsConfig::default()
    }
}

#[test]
fn disabled_tools_never_start() {
    let runner = FakeCommandRunner::new();
    let config = ToolsConfig {
        format: FormatConfig { enabled: false },
        clippy: ClippyConfig { enabled: false },
        ..ToolsConfig::default()
    };
    let result = check_tools_with_runner(Path::new("."), &config, &runner);
    assert_eq!(result.outcome(), CheckOutcome::Passed);
    assert_eq!(result.exit_code(), 0);
    assert!(runner.calls.borrow().is_empty());
    assert_eq!(result.tools().len(), 2);
    assert_eq!(result.tools()[0].status, ToolStatus::Disabled);
    assert_eq!(result.tools()[1].status, ToolStatus::Disabled);
}

#[test]
fn control_clean_library_and_feature_gated_example_both_appear_when_requested() {
    let runner = FakeCommandRunner::new()
        .respond("cargo fmt --version", 0, "rustfmt 1.11.0-stable")
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .respond("cargo fmt --all -- --check", 0, "")
        .respond(
            "cargo clippy --message-format=json --package demo --lib",
            0,
            &format!("{LIB_ARTIFACT}\n{BUILD_OK}\n"),
        )
        .respond(
            "cargo clippy --message-format=json --package demo --example feature_demo --features extra",
            0,
            &format!("{EXAMPLE_ARTIFACT}\n{BUILD_OK}\n"),
        );

    let config = ToolsConfig {
        format: FormatConfig { enabled: true },
        clippy: ClippyConfig { enabled: true },
        targets: TargetRequest {
            features: BTreeSet::from(["extra".to_owned()]),
            locked: Some(false),
            ..TargetRequest::default()
        },
        rules: RuleSelection::default(),
    };

    let result = check_tools_with_runner(Path::new("."), &config, &runner);
    assert_eq!(result.outcome(), CheckOutcome::Passed);
    assert_eq!(result.exit_code(), 0);
    assert!(result.report().is_complete());

    let clippy = result
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Clippy)
        .unwrap();
    assert_eq!(clippy.status, ToolStatus::Passed);
    assert!(clippy.coverage.is_complete());
    let checked_names: Vec<&str> = clippy
        .coverage
        .checked
        .iter()
        .map(|target| target.name.as_str())
        .collect();
    assert_eq!(checked_names, vec!["demo", "feature_demo"]);

    let mut summary_out = Vec::new();
    let mut summary_err = Vec::new();
    result
        .report()
        .write_summary(Path::new("."), &mut summary_out, &mut summary_err)
        .unwrap();
    assert_eq!(
        String::from_utf8(summary_out).unwrap(),
        "passed [check-tools] — all enabled Cargo quality tools passed\n"
    );
    assert!(summary_err.is_empty());

    let mut json = Vec::new();
    result.report().write_json(&mut json).unwrap();
    let json = String::from_utf8(json).unwrap();
    assert!(json.contains(r#""schema_version":1"#), "{json}");
    assert!(
        json.contains(r#""outcome":"passed","complete":true"#),
        "{json}"
    );
}

#[test]
fn format_check_distinguishes_clean_diff_missing_and_execution_error() {
    let clean_runner = FakeCommandRunner::new()
        .respond("cargo fmt --version", 0, "rustfmt 1.11.0-stable")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .respond("cargo fmt --all -- --check", 0, "");
    let clean = check_tools_with_runner(Path::new("."), &format_only_config(), &clean_runner);
    assert_eq!(clean.outcome(), CheckOutcome::Passed);
    assert_eq!(clean.exit_code(), 0);

    let diff_stdout = "Diff in /repo/src/lib.rs at line 4:\n-fn a(){}\n+fn a() {}\n";
    let diff_runner = FakeCommandRunner::new()
        .respond("cargo fmt --version", 0, "rustfmt 1.11.0-stable")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .output("cargo fmt --all -- --check", Some(1), diff_stdout, "");
    let diff = check_tools_with_runner(Path::new("/repo"), &format_only_config(), &diff_runner);
    assert_eq!(diff.outcome(), CheckOutcome::Violation);
    assert_eq!(diff.exit_code(), 1);
    let fmt = diff
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Rustfmt)
        .unwrap();
    assert_eq!(fmt.diagnostics.len(), 1);
    assert_eq!(fmt.diagnostics[0].tool, ToolId::Rustfmt);
    assert_eq!(fmt.diagnostics[0].rule, "rustfmt::format");
    assert_eq!(fmt.diagnostics[0].path, Path::new("src/lib.rs"));
    assert_eq!(fmt.diagnostics[0].line, Some(4));

    let missing_runner = FakeCommandRunner::new().respond_err(
        "cargo fmt --version",
        101,
        "error: no such command: `fmt`",
    );
    let missing = check_tools_with_runner(Path::new("."), &format_only_config(), &missing_runner);
    assert_eq!(missing.outcome(), CheckOutcome::Incomplete);
    assert_eq!(missing.exit_code(), 2);
    assert!(
        missing
            .report()
            .diagnostics()
            .iter()
            .any(|item| item.error_kind() == Some(CheckErrorKind::ToolMissing))
    );

    let failed_runner = FakeCommandRunner::new()
        .respond("cargo fmt --version", 0, "rustfmt 1.11.0-stable")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .output(
            "cargo fmt --all -- --check",
            Some(2),
            "",
            "error: failed to parse src/lib.rs",
        );
    let failed = check_tools_with_runner(Path::new("."), &format_only_config(), &failed_runner);
    assert_eq!(failed.outcome(), CheckOutcome::Incomplete);
    assert_eq!(failed.exit_code(), 2);
    assert!(
        failed
            .report()
            .diagnostics()
            .iter()
            .any(|item| item.error_kind() == Some(CheckErrorKind::ToolExecution))
    );
}

#[test]
fn workspace_without_lockfile_omits_locked_and_preserves_deterministic_ordering() {
    let temp = std::env::temp_dir().join(format!("ruvek-tools-nolock-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&temp);
    let _ = std::fs::remove_file(temp.join("Cargo.lock"));

    let metadata = r#"{
      "workspace_root": ".",
      "workspace_members": ["b_pkg 0.1.0", "a_pkg 0.1.0"],
      "packages": [
        {"id": "b_pkg 0.1.0", "name": "b_pkg", "manifest_path": "b/Cargo.toml", "targets": [{"name": "b_pkg", "kind": ["lib"]}]},
        {"id": "a_pkg 0.1.0", "name": "a_pkg", "manifest_path": "a/Cargo.toml", "targets": [{"name": "a_pkg", "kind": ["lib"]}]}
      ]
    }"#;
    let stream = concat!(
        r#"{"reason":"compiler-message","package_id":"b_pkg 0.1.0","target":{"kind":["lib"],"name":"b_pkg"},"message":{"message":"msg b","code":{"code":"clippy::needless_return"},"level":"error","spans":[{"file_name":"b/src/lib.rs","line_start":1,"column_start":1,"is_primary":true}]}}"#,
        "\n",
        r#"{"reason":"compiler-message","package_id":"a_pkg 0.1.0","target":{"kind":["lib"],"name":"a_pkg"},"message":{"message":"msg a","code":{"code":"clippy::needless_return"},"level":"error","spans":[{"file_name":"a/src/lib.rs","line_start":1,"column_start":1,"is_primary":true}]}}"#,
        "\n",
        r#"{"reason":"build-finished","success":false}"#,
        "\n",
    );
    let stderr = "error: could not compile `b_pkg` (lib) due to 1 previous error\nerror: could not compile `a_pkg` (lib) due to 1 previous error\n";

    let run_once = || {
        let runner = FakeCommandRunner::new()
            .respond("cargo clippy --version", 0, "clippy 0.1.101")
            .respond("cargo metadata", 0, metadata)
            .output(
                "cargo clippy --message-format=json",
                Some(101),
                stream,
                stderr,
            );
        let result = check_tools_with_runner(&temp, &clippy_only_config(), &runner);
        for call in runner.calls.borrow().iter() {
            assert!(
                !call.contains("--locked"),
                "unexpected --locked in `{call}`"
            );
        }
        let mut json = Vec::new();
        result.report().write_json(&mut json).unwrap();
        (result.exit_code(), String::from_utf8(json).unwrap())
    };

    let first = run_once();
    let second = run_once();
    let _ = std::fs::remove_dir_all(&temp);

    assert_eq!(first.0, 1);
    assert_eq!(first, second);
    let a_pos = first.1.find("a/src/lib.rs").unwrap();
    let b_pos = first.1.find("b/src/lib.rs").unwrap();
    assert!(
        a_pos < b_pos,
        "expected deterministic path ordering: {}",
        first.1
    );
}

#[test]
fn warning_alone_or_absent_required_blocking_rule_is_incomplete() {
    let warning_stream = concat!(
        r#"{"reason":"compiler-message","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"},"message":{"message":"function is too complex","code":{"code":"clippy::cognitive_complexity"},"level":"warning","spans":[{"file_name":"src/lib.rs","line_start":10,"column_start":1,"is_primary":true}]}}"#,
        "\n",
        r#"{"reason":"compiler-artifact","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"}}"#,
        "\n",
        r#"{"reason":"build-finished","success":true}"#,
        "\n",
    );

    let config = ToolsConfig {
        format: FormatConfig { enabled: false },
        clippy: ClippyConfig { enabled: true },
        targets: TargetRequest {
            locked: Some(false),
            ..TargetRequest::default()
        },
        rules: RuleSelection {
            required_rules: vec![RequiredRule {
                id: "clippy::cognitive_complexity".to_owned(),
                level: RuleLevel::Deny,
            }],
            active_rules: BTreeMap::new(),
            extra_args: Vec::new(),
        },
    };

    let runner = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .respond("cargo clippy --message-format=json", 0, warning_stream);

    let result = check_tools_with_runner(Path::new("."), &config, &runner);
    assert_eq!(result.outcome(), CheckOutcome::Incomplete);
    assert_eq!(result.exit_code(), 2);
    assert!(!result.report().is_complete());
    assert!(result.report().diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::ToolCoverage)
            && item.rule() == "clippy::cognitive_complexity"
            && item.id() == "check-tool-coverage"
            && item
                .message()
                .contains("observed as a warning instead of deny")
    }));
    let clippy = result
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Clippy)
        .unwrap();
    assert_eq!(clippy.status, ToolStatus::Incomplete);
    assert_eq!(clippy.diagnostics.len(), 1);
    assert_eq!(clippy.diagnostics[0].rule, "clippy::cognitive_complexity");
    assert_eq!(clippy.diagnostics[0].level, DiagnosticLevel::Warning);
    assert_eq!(clippy.diagnostics[0].path, Path::new("src/lib.rs"));
    assert_eq!(clippy.diagnostics[0].line, Some(10));
    assert_eq!(clippy.diagnostics[0].column, Some(1));

    let mut text = Vec::new();
    result.report().write_text(&mut text).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("Check report v1 — incomplete"), "{text}");
    assert!(
        text.contains("incomplete [clippy::cognitive_complexity]"),
        "{text}"
    );
    assert!(
        text.contains("observed as a warning instead of deny"),
        "{text}"
    );
    assert!(text.contains("  id: check-tool-coverage"), "{text}");
    assert!(text.contains("  error: tool_coverage"), "{text}");

    let mut json = Vec::new();
    result.report().write_json(&mut json).unwrap();
    let json = String::from_utf8(json).unwrap();
    assert!(
        json.contains(r#""outcome":"incomplete","complete":false"#),
        "{json}"
    );
    assert!(
        json.contains(
            r#""id":"check-tool-coverage","rule":"clippy::cognitive_complexity","status":"incomplete""#
        ),
        "{json}"
    );
    assert!(
        json.contains(r#""error_category":"tool_coverage""#),
        "{json}"
    );

    // Configured below deny on a clean exit-0 run is also incomplete with a specific reason.
    let clean_stream = format!("{LIB_ARTIFACT}\n{BUILD_OK}\n");
    let mut below_deny = config.clone();
    below_deny
        .rules
        .active_rules
        .insert("clippy::cognitive_complexity".to_owned(), RuleLevel::Warn);
    let below_runner = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .respond("cargo clippy --message-format=json", 0, &clean_stream);
    let below_result = check_tools_with_runner(Path::new("."), &below_deny, &below_runner);
    assert_eq!(below_result.outcome(), CheckOutcome::Incomplete);
    assert_eq!(below_result.exit_code(), 2);
    assert!(below_result.report().diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::ToolCoverage)
            && item.rule() == "clippy::cognitive_complexity"
            && item.message().contains("configured below deny")
    }));

    // Absent required blocking rule on a clean exit-0 run is incomplete with a specific reason.
    let absent_runner = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .respond("cargo clippy --message-format=json", 0, &clean_stream);
    let absent_result = check_tools_with_runner(Path::new("."), &config, &absent_runner);
    assert_eq!(absent_result.outcome(), CheckOutcome::Incomplete);
    assert_eq!(absent_result.exit_code(), 2);
    assert!(absent_result.report().diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::ToolCoverage)
            && item.rule() == "clippy::cognitive_complexity"
            && item
                .message()
                .contains("was not verified as enabled at deny level")
    }));
}

#[test]
fn collapsible_branch_diagnostic_cannot_establish_complexity_rule_coverage() {
    let branch_only_denied = concat!(
        r#"{"reason":"compiler-message","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"},"message":{"message":"this `if` statement can be collapsed","code":{"code":"clippy::collapsible_if"},"level":"error","spans":[{"file_name":"src/lib.rs","line_start":4,"column_start":5,"is_primary":true}]}}"#,
        "\n",
        r#"{"reason":"build-finished","success":false}"#,
        "\n",
    );
    let complexity_denied = concat!(
        r#"{"reason":"compiler-message","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"},"message":{"message":"the function has a cognitive complexity of (30/25)","code":{"code":"clippy::cognitive_complexity"},"level":"error","spans":[{"file_name":"src/lib.rs","line_start":12,"column_start":1,"is_primary":true}]}}"#,
        "\n",
        r#"{"reason":"build-finished","success":false}"#,
        "\n",
    );
    let stderr = "error: could not compile `demo` (lib) due to 1 previous error\n";

    let config = ToolsConfig {
        format: FormatConfig { enabled: false },
        clippy: ClippyConfig { enabled: true },
        targets: TargetRequest {
            locked: Some(false),
            ..TargetRequest::default()
        },
        rules: RuleSelection {
            required_rules: vec![RequiredRule {
                id: "clippy::cognitive_complexity".to_owned(),
                level: RuleLevel::Deny,
            }],
            active_rules: BTreeMap::from([("clippy::collapsible_if".to_owned(), RuleLevel::Deny)]),
            extra_args: Vec::new(),
        },
    };

    let runner_branch = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .output(
            "cargo clippy --message-format=json",
            Some(101),
            branch_only_denied,
            stderr,
        );

    let incomplete = check_tools_with_runner(Path::new("."), &config, &runner_branch);
    assert_eq!(incomplete.outcome(), CheckOutcome::Incomplete);
    assert_eq!(incomplete.exit_code(), 2);
    // Confirmed collapsible_if finding is preserved even though complexity coverage is incomplete.
    assert!(
        incomplete
            .report()
            .diagnostics()
            .iter()
            .any(|item| item.is_violation() && item.rule() == "clippy::collapsible_if")
    );
    assert!(incomplete.report().diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::ToolCoverage)
            && item.rule() == "clippy::cognitive_complexity"
            && item
                .message()
                .contains("was not verified as enabled at deny level")
    }));

    // Repeat with only the complexity violation enabled at deny.
    let mut config_complexity = config;
    config_complexity
        .rules
        .active_rules
        .insert("clippy::cognitive_complexity".to_owned(), RuleLevel::Deny);
    let runner_complexity = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .output(
            "cargo clippy --message-format=json",
            Some(101),
            complexity_denied,
            stderr,
        );

    let violation = check_tools_with_runner(Path::new("."), &config_complexity, &runner_complexity);
    assert_eq!(violation.outcome(), CheckOutcome::Violation);
    assert_eq!(violation.exit_code(), 1);
    assert!(
        violation
            .report()
            .diagnostics()
            .iter()
            .any(|item| item.is_violation() && item.rule() == "clippy::cognitive_complexity")
    );
}

#[test]
fn missing_required_target_is_incomplete_while_preserving_confirmed_findings() {
    let lib_denied = concat!(
        r#"{"reason":"compiler-message","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"},"message":{"message":"unneeded `return` statement","code":{"code":"clippy::needless_return"},"level":"error","spans":[{"file_name":"src/lib.rs","line_start":2,"column_start":5,"is_primary":true}]}}"#,
        "\n",
        r#"{"reason":"build-finished","success":false}"#,
        "\n",
    );
    let stderr = "error: could not compile `demo` (lib) due to 1 previous error\n";

    let runner = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .output(
            "cargo clippy --message-format=json --package demo --lib",
            Some(101),
            lib_denied,
            stderr,
        )
        // Feature-gated example produces build-finished without its compiler-artifact!
        .respond(
            "cargo clippy --message-format=json --package demo --example feature_demo --features extra",
            0,
            &format!("{BUILD_OK}\n"),
        );

    let config = ToolsConfig {
        format: FormatConfig { enabled: false },
        clippy: ClippyConfig { enabled: true },
        targets: TargetRequest {
            features: BTreeSet::from(["extra".to_owned()]),
            locked: Some(false),
            ..TargetRequest::default()
        },
        rules: RuleSelection::default(),
    };

    let result = check_tools_with_runner(Path::new("."), &config, &runner);
    assert_eq!(result.outcome(), CheckOutcome::Incomplete);
    assert_eq!(result.exit_code(), 2);
    assert!(
        result
            .report()
            .diagnostics()
            .iter()
            .any(|item| item.is_violation() && item.rule() == "clippy::needless_return")
    );
    assert!(result.report().diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::ToolCoverage)
            && item.rule() == "clippy"
            && item.message().contains("feature_demo")
    }));

    let mut text = Vec::new();
    result.report().write_text(&mut text).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("Check report v1 — incomplete"), "{text}");
    assert!(text.contains("  id: clippy::needless_return"), "{text}");
    assert!(text.contains("  id: check-tool-coverage"), "{text}");
    assert!(text.contains("  error: tool_coverage"), "{text}");
    assert!(text.contains("feature_demo"), "{text}");

    let mut json = Vec::new();
    result.report().write_json(&mut json).unwrap();
    let json = String::from_utf8(json).unwrap();
    assert!(
        json.contains(r#""outcome":"incomplete","complete":false"#),
        "{json}"
    );
    assert!(json.contains(r#""id":"clippy::needless_return""#), "{json}");
    assert!(json.contains(r#""id":"check-tool-coverage""#), "{json}");
}

#[test]
fn unrelated_tool_warning_preserves_original_lint_identity_level_and_location() {
    let known = r#"{"reason":"compiler-message","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"},"message":{"message":"unneeded `return` statement","code":{"code":"clippy::needless_return"},"level":"error","spans":[{"file_name":"src/lib.rs","line_start":7,"column_start":9,"byte_start":120,"byte_end":128,"is_primary":true}]}}"#;
    let unrelated = r#"{"reason":"compiler-message","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"},"message":{"message":"function `unused` is never used","code":{"code":"dead_code"},"level":"warning","spans":[{"file_name":"src/lib.rs","line_start":1,"column_start":4,"is_primary":true}]}}"#;
    let stderr = "warning: unrelated workspace notice\nerror: could not compile `demo` (lib) due to 1 previous error; 1 warning emitted\n";

    let run = |stdout: &str, stderr: &str| {
        let runner = FakeCommandRunner::new()
            .respond("cargo clippy --version", 0, "clippy 0.1.101")
            .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
            .output(
                "cargo clippy --message-format=json",
                Some(101),
                stdout,
                stderr,
            );
        check_tools_with_runner(Path::new("."), &clippy_only_config(), &runner)
    };

    let baseline = run(
        &format!("{known}\n{BUILD_FAIL}\n"),
        "error: could not compile `demo` (lib) due to 1 previous error\n",
    );
    let with_warning = run(&format!("{unrelated}\n{known}\n{BUILD_FAIL}\n"), stderr);

    assert_eq!(baseline.outcome(), CheckOutcome::Violation);
    assert_eq!(with_warning.outcome(), CheckOutcome::Violation);

    let baseline_clippy = baseline
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Clippy)
        .unwrap();
    let warning_clippy = with_warning
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Clippy)
        .unwrap();
    assert_eq!(baseline_clippy.diagnostics, warning_clippy.diagnostics);
    assert_eq!(
        warning_clippy.diagnostics[0].rule,
        "clippy::needless_return"
    );
    assert_eq!(warning_clippy.diagnostics[0].level, DiagnosticLevel::Error);
    assert_eq!(warning_clippy.diagnostics[0].path, Path::new("src/lib.rs"));
    assert_eq!(warning_clippy.diagnostics[0].line, Some(7));
    assert_eq!(warning_clippy.diagnostics[0].column, Some(9));
}

#[test]
fn deduplicates_within_target_while_preserving_coverage_across_targets() {
    let dup_lib = concat!(
        r#"{"reason":"compiler-message","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"},"message":{"message":"unneeded `return`","code":{"code":"clippy::needless_return"},"level":"error","spans":[{"file_name":"src/shared.rs","line_start":3,"column_start":5,"is_primary":true}]}}"#,
        "\n",
        r#"{"reason":"compiler-message","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"},"message":{"message":"unneeded `return`","code":{"code":"clippy::needless_return"},"level":"error","spans":[{"file_name":"src/shared.rs","line_start":3,"column_start":5,"is_primary":true}]}}"#,
        "\n",
        r#"{"reason":"build-finished","success":false}"#,
        "\n",
    );
    let example_msg = concat!(
        r#"{"reason":"compiler-message","package_id":"demo 0.1.0","target":{"kind":["example"],"name":"feature_demo"},"message":{"message":"unneeded `return`","code":{"code":"clippy::needless_return"},"level":"error","spans":[{"file_name":"src/shared.rs","line_start":3,"column_start":5,"is_primary":true}]}}"#,
        "\n",
        r#"{"reason":"build-finished","success":false}"#,
        "\n",
    );
    let stderr = "error: could not compile `demo` (lib) due to 1 previous error\n";

    let runner = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .output(
            "cargo clippy --message-format=json --package demo --lib",
            Some(101),
            dup_lib,
            stderr,
        )
        .output(
            "cargo clippy --message-format=json --package demo --example feature_demo --features extra",
            Some(101),
            example_msg,
            stderr,
        );

    let config = ToolsConfig {
        format: FormatConfig { enabled: false },
        clippy: ClippyConfig { enabled: true },
        targets: TargetRequest {
            features: BTreeSet::from(["extra".to_owned()]),
            locked: Some(false),
            ..TargetRequest::default()
        },
        rules: RuleSelection::default(),
    };

    let result = check_tools_with_runner(Path::new("."), &config, &runner);
    assert_eq!(result.outcome(), CheckOutcome::Violation);
    let clippy = result
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Clippy)
        .unwrap();
    assert!(clippy.coverage.is_complete());
    assert_eq!(clippy.coverage.checked.len(), 2);
    // 2 observations in `lib` collapsed to 1; 1 observation in `feature_demo` preserved = 2 total.
    assert_eq!(clippy.diagnostics.len(), 2);
    let targets: BTreeSet<&str> = clippy
        .diagnostics
        .iter()
        .filter_map(|diag| diag.target.as_ref().map(|t| t.name.as_str()))
        .collect();
    assert_eq!(targets, BTreeSet::from(["demo", "feature_demo"]));
}
