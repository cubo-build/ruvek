// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Issue 10 control, format, target-coverage, disabled-tool, lockfile and Clippy regression tests.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::clippy::{LintCatalog, load_lint_catalog, load_lint_catalog_with_paths};
use super::json::Json;
use super::runner::fake::FakeCommandRunner;
use super::{
    ClippyConfig, CommandRunner, DiagnosticLevel, FormatConfig, OsCommandRunner, RequiredRule,
    RuleLevel, RuleSelection, TargetIdentity, TargetRequest, ToolId, ToolStatus, ToolsConfig,
    check_tools_with_runner, normalize_path_with_roots, strip_windows_verbatim,
};
use crate::check::layers::RULE_ID as ARCH_LAYER_DIRECTION_ID;
use crate::check::profiles::{
    InvocationOverrides, Preset, ProjectProfile, RuleRegistry, RuleState,
    TEST_CONDITIONAL_ASSERTION_ID, resolve_with_config,
};
use crate::check::{CheckErrorKind, CheckOutcome, CheckReport};
use crate::sdk::init::{
    InvocationOverrides as ConfigInvocationOverrides, Module, Preset as FrameworkPreset,
    resolve_effective,
};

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

const LIB_ARTIFACT: &str = r#"{"reason":"compiler-artifact","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"},"features":[]}"#;
const LIB_EXTRA_ARTIFACT: &str = r#"{"reason":"compiler-artifact","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"},"features":["extra"]}"#;
const EXAMPLE_ARTIFACT: &str = r#"{"reason":"compiler-artifact","package_id":"demo 0.1.0","target":{"kind":["example"],"name":"feature_demo"},"features":["extra"]}"#;
const BUILD_OK: &str = r#"{"reason":"build-finished","success":true}"#;
const BUILD_FAIL: &str = r#"{"reason":"build-finished","success":false}"#;

const FAKE_CLIPPY_VERSION: &str = "clippy 0.1.101 (20ddd01716 2026-11-25)";

const FAKE_CLIPPY_HELP: &str = "\
Available lint options:
    -W <foo>           Warn about <foo>

Lint checks provided by rustc:

    name  default  meaning
    ----  -------  -------
    unknown-lints  warn  unknown lint
    unused-imports  warn  unused imports

Lint groups provided by rustc:

    name  sub-lints
    ----  ---------
    warnings  all lints that are set to issue warnings
    unused  unused-imports

Lint checks loaded by this crate:

    name  default  meaning
    ----  -------  -------
    clippy::absurd-extreme-comparisons  deny  extreme comparison
    clippy::almost-complete-range  warn  almost complete range
    clippy::box-collection  warn  box collection
    clippy::cargo-common-metadata  allow  missing cargo metadata
    clippy::cognitive-complexity  allow  cognitive complexity
    clippy::collapsible-if  warn  collapsible if
    clippy::doc-markdown  allow  doc markdown
    clippy::map-identity  warn  unnecessary map of identity
    clippy::needless-return  warn  unneeded return
    clippy::redundant-clone  allow  redundant clone

Lint groups loaded by this crate:

    name  sub-lints
    ----  ---------
    clippy::cargo  clippy::cargo-common-metadata
    clippy::complexity  clippy::map-identity
    clippy::correctness  clippy::absurd-extreme-comparisons
    clippy::default  clippy::absurd-extreme-comparisons, clippy::almost-complete-range, clippy::box-collection, clippy::collapsible-if, clippy::map-identity, clippy::needless-return
    clippy::nursery  clippy::redundant-clone
    clippy::pedantic  clippy::doc-markdown
    clippy::perf  clippy::box-collection
    clippy::restriction  clippy::cognitive-complexity
    clippy::style  clippy::collapsible-if, clippy::needless-return
    clippy::suspicious  clippy::almost-complete-range
";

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

    let mut summary_out = Vec::new();
    let mut summary_err = Vec::new();
    result
        .report()
        .write_summary(Path::new("."), &mut summary_out, &mut summary_err)
        .unwrap();
    assert_eq!(
        String::from_utf8(summary_out).unwrap(),
        concat!(
            "passed [check-tools] — all Cargo quality tools disabled (0 targets checked)\n",
            "  tool rustfmt: disabled (invocations: 0, targets: 0/0 checked, 0 missing)\n",
            "  tool clippy: disabled (invocations: 0, targets: 0/0 checked, 0 missing)\n",
        )
    );
    assert!(summary_err.is_empty());

    let mut text = Vec::new();
    result.report().write_text(&mut text).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("rustfmt: disabled"), "{text}");
    assert!(text.contains("clippy: disabled"), "{text}");

    let mut json = Vec::new();
    result.report().write_json(&mut json).unwrap();
    let json = String::from_utf8(json).unwrap();
    assert!(
        json.contains(r#""name":"rustfmt","status":"disabled""#),
        "{json}"
    );
    assert!(
        json.contains(r#""name":"clippy","status":"disabled""#),
        "{json}"
    );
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
            &format!("{LIB_EXTRA_ARTIFACT}\n{BUILD_OK}\n"),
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
        concat!(
            "passed [check-tools] — checked 2 required target(s)\n",
            "  tool rustfmt: passed (invocations: 1, targets: 2/2 checked, 0 missing) — checked: demo:demo (lib), demo:feature_demo (example)\n",
            "  tool clippy: passed (invocations: 2, targets: 2/2 checked, 0 missing) — checked: demo:demo (lib), demo:feature_demo (example)\n",
        )
    );
    assert!(summary_err.is_empty());

    let mut text = Vec::new();
    result.report().write_text(&mut text).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("Tools:"), "{text}");
    assert!(
        text.contains("clippy: passed (invocations: 2, targets: 2/2 checked, 0 missing)"),
        "{text}"
    );
    assert!(text.contains("demo:demo (lib)"), "{text}");
    assert!(text.contains("demo:feature_demo (example)"), "{text}");
    assert!(
        text.contains("clippy:1:pkg=demo:target=feature_demo:kind=example:features=extra"),
        "{text}"
    );

    let mut json = Vec::new();
    result.report().write_json(&mut json).unwrap();
    let json = String::from_utf8(json).unwrap();
    assert!(json.contains(r#""schema_version":1"#), "{json}");
    assert!(
        json.contains(r#""outcome":"passed","complete":true"#),
        "{json}"
    );
    assert!(
        json.contains(r#""tools":[{"name":"rustfmt","status":"passed""#),
        "{json}"
    );
    assert!(
        json.contains(r#""name":"clippy","status":"passed""#),
        "{json}"
    );
    assert!(
        json.contains(r#""checked":["demo:demo (lib)","demo:feature_demo (example)"]"#),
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

    let diff_stdout = concat!(
        "Diff in /dev/fd/11:1:\n-fn a(){}\n+fn a() {}\n",
        "Diff in /repo/dir with spaces/src/lib.rs:4:\n-fn b(){}\n+fn b() {}\n",
        "Diff in C:\\repo\\my crate\\src\\win.rs:12:\n-fn c(){}\n+fn c() {}\n",
        "Diff in /repo/src/legacy.rs at line 7:\n-fn d(){}\n+fn d() {}\n",
    );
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
    assert_eq!(fmt.diagnostics.len(), 4);
    assert_eq!(fmt.diagnostics[0].path, Path::new("/dev/fd/11"));
    assert_eq!(fmt.diagnostics[0].line, Some(1));
    assert_eq!(
        fmt.diagnostics[1].path,
        Path::new("dir with spaces/src/lib.rs")
    );
    assert_eq!(fmt.diagnostics[1].line, Some(4));
    assert_eq!(
        fmt.diagnostics[2].path,
        Path::new("C:\\repo\\my crate\\src\\win.rs")
    );
    assert_eq!(fmt.diagnostics[2].line, Some(12));
    assert_eq!(fmt.diagnostics[3].path, Path::new("src/legacy.rs"));
    assert_eq!(fmt.diagnostics[3].line, Some(7));

    // Simultaneous diff + syntax error exits 1: preserve diff, do not presume coverage, incomplete.
    let mixed_runner = FakeCommandRunner::new()
        .respond("cargo fmt --version", 0, "rustfmt 1.11.0-stable")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .output(
            "cargo fmt --all -- --check",
            Some(1),
            "Diff in /repo/src/lib.rs:3:\n-fn a(){}\n+fn a() {}\n",
            "error: expected item, found `}`\n --> src/broken.rs:2:1\n",
        );
    let mixed = check_tools_with_runner(Path::new("/repo"), &format_only_config(), &mixed_runner);
    assert_eq!(mixed.outcome(), CheckOutcome::Incomplete);
    assert_eq!(mixed.exit_code(), 2);
    let mixed_fmt = mixed
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Rustfmt)
        .unwrap();
    assert_eq!(mixed_fmt.status, ToolStatus::Incomplete);
    assert!(mixed_fmt.coverage.checked.is_empty());
    assert!(!mixed_fmt.coverage.is_complete());
    assert!(
        mixed
            .report()
            .diagnostics()
            .iter()
            .any(|item| item.is_violation() && item.rule() == "rustfmt::format")
    );
    assert!(mixed.report().diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::ToolExecution)
            && item.message().contains("expected item")
    }));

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
    let lib_stderr = "error: could not compile `demo` (lib) due to 1 previous error\nerror: could not compile `demo` (lib test) due to 1 previous error\n";
    let example_stderr =
        "error: could not compile `demo` (example \"feature_demo\") due to 1 previous error\n";

    let runner = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .output(
            "cargo clippy --message-format=json --package demo --lib",
            Some(101),
            dup_lib,
            lib_stderr,
        )
        .output(
            "cargo clippy --message-format=json --package demo --example feature_demo --features extra",
            Some(101),
            example_msg,
            example_stderr,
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

    let mut text = Vec::new();
    result.report().write_text(&mut text).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("  tool: clippy"), "{text}");
    assert!(text.contains("  target: demo:demo (lib)"), "{text}");
    assert!(
        text.contains("  target: demo:feature_demo (example)"),
        "{text}"
    );
}

#[test]
fn nonexistent_requested_target_or_package_cannot_pass_with_valid_lib() {
    let runner = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .respond(
            "cargo clippy --message-format=json --package demo --lib",
            0,
            &format!("{LIB_EXTRA_ARTIFACT}\n{BUILD_OK}\n"),
        );

    let config = ToolsConfig {
        format: FormatConfig { enabled: false },
        clippy: ClippyConfig { enabled: true },
        targets: TargetRequest {
            target_names: BTreeSet::from(["demo".to_owned(), "nonexistent".to_owned()]),
            locked: Some(false),
            ..TargetRequest::default()
        },
        rules: RuleSelection::default(),
    };

    let result = check_tools_with_runner(Path::new("."), &config, &runner);
    assert_eq!(result.outcome(), CheckOutcome::Incomplete);
    assert_eq!(result.exit_code(), 2);
    assert!(result.report().diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::ToolCoverage)
            && item.message().contains("nonexistent")
    }));
}

#[test]
fn library_dependency_artifact_does_not_prove_empty_lib_invocation() {
    let runner = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        // `--lib` finishes without emitting its own compiler-artifact.
        .respond(
            "cargo clippy --message-format=json --package demo --lib",
            0,
            &format!("{BUILD_OK}\n"),
        )
        // `--example feature_demo` compiles `demo` (lib) as a dependency before the example.
        .respond(
            "cargo clippy --message-format=json --package demo --example feature_demo --features extra",
            0,
            &format!("{LIB_EXTRA_ARTIFACT}\n{EXAMPLE_ARTIFACT}\n{BUILD_OK}\n"),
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
    let clippy = result
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Clippy)
        .unwrap();
    assert!(clippy.coverage.missing.iter().any(|t| t.name == "demo"));
    assert!(result.report().diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::ToolCoverage) && item.message().contains("demo")
    }));
}

#[test]
fn cli_allow_or_cap_lints_cannot_neutralize_required_deny_rule() {
    let clean_stream = format!("{LIB_ARTIFACT}\n{BUILD_OK}\n");
    for (rule_id, extra_args, expected_reason) in [
        (
            "clippy::cognitive_complexity",
            vec!["-A".to_owned(), "clippy::cognitive_complexity".to_owned()],
            "neutralized or weakened by CLI arguments",
        ),
        (
            "clippy::cognitive_complexity",
            vec!["-Aclippy::restriction".to_owned()],
            "neutralized or weakened by CLI arguments",
        ),
        (
            "clippy::redundant_clone",
            vec!["-Aclippy::nursery".to_owned()],
            "neutralized or weakened by CLI arguments",
        ),
        (
            "clippy::map_identity",
            vec!["-Aclippy::complexity".to_owned()],
            "neutralized or weakened by CLI arguments",
        ),
        (
            "clippy::needless_return",
            vec!["-Aclippy::all".to_owned()],
            "neutralized or weakened by CLI arguments",
        ),
        (
            "clippy::cognitive_complexity",
            vec!["--cap-lints".to_owned(), "warn".to_owned()],
            "capped below deny by `--cap-lints`",
        ),
    ] {
        let runner = FakeCommandRunner::new()
            .respond("cargo clippy --version", 0, FAKE_CLIPPY_VERSION)
            .respond("clippy-driver --version", 0, FAKE_CLIPPY_VERSION)
            .respond("clippy-driver -W help", 0, FAKE_CLIPPY_HELP)
            .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
            .respond("cargo clippy --message-format=json", 0, &clean_stream);
        let config = ToolsConfig {
            format: FormatConfig { enabled: false },
            clippy: ClippyConfig { enabled: true },
            targets: TargetRequest {
                locked: Some(false),
                ..TargetRequest::default()
            },
            rules: RuleSelection {
                required_rules: vec![RequiredRule {
                    id: rule_id.to_owned(),
                    level: RuleLevel::Deny,
                }],
                active_rules: BTreeMap::from([(rule_id.to_owned(), RuleLevel::Deny)]),
                extra_args,
            },
        };
        let result = check_tools_with_runner(Path::new("."), &config, &runner);
        assert_eq!(result.outcome(), CheckOutcome::Incomplete);
        assert_eq!(result.exit_code(), 2);
        assert!(result.report().diagnostics().iter().any(|item| {
            item.error_kind() == Some(CheckErrorKind::ToolCoverage)
                && item.rule() == rule_id
                && item.message().contains(expected_reason)
        }));
    }
}

#[test]
fn clippy_parse_rejects_missing_target_wrong_summary_target_and_error_count_mismatch() {
    // 1. Missing target identity in compiler-message -> ToolMalformed.
    let missing_target = concat!(
        r#"{"reason":"compiler-message","message":{"message":"unneeded `return`","code":{"code":"clippy::needless_return"},"level":"error","spans":[{"file_name":"src/lib.rs","line_start":2,"column_start":5,"is_primary":true}]}}"#,
        "\n",
        r#"{"reason":"build-finished","success":false}"#,
        "\n",
    );
    let runner_missing = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .output(
            "cargo clippy --message-format=json",
            Some(101),
            missing_target,
            "error: could not compile `demo` (lib) due to 1 previous error\n",
        );
    let res_missing =
        check_tools_with_runner(Path::new("."), &clippy_only_config(), &runner_missing);
    assert_eq!(res_missing.outcome(), CheckOutcome::Incomplete);
    assert!(res_missing.report().diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::ToolMalformed)
            && item.message().contains("target identity")
    }));

    // 2. Summary naming another target (`lib` when only `example "feature_demo"` had denied lint).
    let example_denied = concat!(
        r#"{"reason":"compiler-message","package_id":"demo 0.1.0","target":{"kind":["example"],"name":"feature_demo"},"message":{"message":"unneeded `return`","code":{"code":"clippy::needless_return"},"level":"error","spans":[{"file_name":"examples/feature_demo.rs","line_start":2,"column_start":5,"is_primary":true}]}}"#,
        "\n",
        r#"{"reason":"build-finished","success":false}"#,
        "\n",
    );
    let runner_wrong_target = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .output(
            "cargo clippy --message-format=json --package demo --example feature_demo --features extra",
            Some(101),
            example_denied,
            "error: could not compile `demo` (lib) due to 1 previous error\n",
        );
    let example_only = ToolsConfig {
        format: FormatConfig { enabled: false },
        clippy: ClippyConfig { enabled: true },
        targets: TargetRequest {
            target_names: BTreeSet::from(["feature_demo".to_owned()]),
            features: BTreeSet::from(["extra".to_owned()]),
            locked: Some(false),
            ..TargetRequest::default()
        },
        rules: RuleSelection::default(),
    };
    let res_wrong = check_tools_with_runner(Path::new("."), &example_only, &runner_wrong_target);
    assert_eq!(res_wrong.outcome(), CheckOutcome::Incomplete);
    assert_eq!(res_wrong.exit_code(), 2);
    assert!(
        res_wrong
            .report()
            .diagnostics()
            .iter()
            .any(|item| item.is_violation() && item.rule() == "clippy::needless_return")
    );

    // 3. Error count mismatch (`due to 2 previous errors` when only 1 denied lint was emitted).
    let lib_denied = concat!(
        r#"{"reason":"compiler-message","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"},"message":{"message":"unneeded `return`","code":{"code":"clippy::needless_return"},"level":"error","spans":[{"file_name":"src/lib.rs","line_start":2,"column_start":5,"is_primary":true}]}}"#,
        "\n",
        r#"{"reason":"build-finished","success":false}"#,
        "\n",
    );
    let runner_count_mismatch = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .output(
            "cargo clippy --message-format=json",
            Some(101),
            lib_denied,
            "error: could not compile `demo` (lib) due to 2 previous errors\n",
        );
    let res_count = check_tools_with_runner(
        Path::new("."),
        &clippy_only_config(),
        &runner_count_mismatch,
    );
    assert_eq!(res_count.outcome(), CheckOutcome::Incomplete);
    assert_eq!(res_count.exit_code(), 2);
    assert!(
        res_count
            .report()
            .diagnostics()
            .iter()
            .any(|item| item.is_violation() && item.rule() == "clippy::needless_return")
    );
}

#[test]
fn report_parity_preserves_position_without_bytes_and_unstripped_wire_paths() {
    let diff_stdout = concat!(
        "Diff in /dev/fd/11:1:\n-fn a(){}\n+fn a() {}\n",
        "Diff in /repo/src/lib.rs:9:\n-fn b(){}\n+fn b() {}\n",
    );
    let runner = FakeCommandRunner::new()
        .respond("cargo fmt --version", 0, "rustfmt 1.11.0-stable")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .output("cargo fmt --all -- --check", Some(1), diff_stdout, "");

    let result = check_tools_with_runner(Path::new("/repo"), &format_only_config(), &runner);
    assert_eq!(result.outcome(), CheckOutcome::Violation);

    let mut json = Vec::new();
    result.report().write_json(&mut json).unwrap();
    let json = String::from_utf8(json).unwrap();
    assert!(
        json.contains(
            r#""location":{"path":"/dev/fd/11","position":{"line":1,"column":1,"byte_start":null,"byte_end":null}}"#
        ),
        "{json}"
    );
    assert!(
        json.contains(
            r#""location":{"path":"src/lib.rs","position":{"line":9,"column":1,"byte_start":null,"byte_end":null}}"#
        ),
        "{json}"
    );

    let mut text = Vec::new();
    result.report().write_text(&mut text).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains(r#""/dev/fd/11":1:1"#), "{text}");
    assert!(text.contains(r#""src/lib.rs":9:1"#), "{text}");
    assert!(text.contains("    required: demo:demo (lib)"), "{text}");
    assert!(text.contains("    checked: demo:demo (lib)"), "{text}");
}

#[test]
fn windows_verbatim_and_raw_workspace_prefixes_normalize_to_relative_paths() {
    assert_eq!(
        strip_windows_verbatim(r"\\?\C:\Users\runner\Temp\ws").as_ref(),
        r"C:\Users\runner\Temp\ws"
    );
    assert_eq!(
        strip_windows_verbatim(r"\\?\UNC\server\share\ws").as_ref(),
        r"\\server\share\ws"
    );
    assert_eq!(
        normalize_path_with_roots(
            "/tmp/symlink-ws/crates/beta/src/lib.rs",
            &[
                Path::new("/private/tmp/symlink-ws"),
                Path::new("/tmp/symlink-ws"),
            ],
            Path::new("/private/tmp/symlink-ws"),
        ),
        Path::new("crates/beta/src/lib.rs")
    );
    assert_eq!(
        normalize_path_with_roots("./crates/alpha/src/lib.rs", &[], Path::new(".")),
        Path::new("crates/alpha/src/lib.rs")
    );
    #[cfg(windows)]
    assert_eq!(
        normalize_path_with_roots(
            r"C:\Users\runner\Temp\ws\crates\beta\src\lib.rs",
            &[Path::new(r"\\?\C:\Users\runner\Temp\ws")],
            Path::new(r"\\?\C:\Users\runner\Temp\ws"),
        ),
        Path::new(r"crates\beta\src\lib.rs")
    );
}

#[test]
fn rustc_abort_summary_allows_denied_clippy_violation_and_per_target_counts_reconcile() {
    let real_denied_with_abort = concat!(
        r#"{"reason":"compiler-message","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"},"message":{"message":"unneeded `return` statement","code":{"code":"clippy::needless_return"},"level":"error","spans":[{"file_name":"src/lib.rs","line_start":3,"column_start":5,"byte_start":59,"byte_end":68,"is_primary":true}]}}"#,
        "\n",
        r#"{"reason":"compiler-message","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"},"message":{"message":"aborting due to 1 previous error","code":null,"level":"error","spans":[]}}"#,
        "\n",
        r#"{"reason":"build-finished","success":false}"#,
        "\n",
    );
    let runner_ok = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .output(
            "cargo clippy --message-format=json",
            Some(101),
            real_denied_with_abort,
            "error: could not compile `demo` (lib) due to 1 previous error\n",
        );
    let violation = check_tools_with_runner(Path::new("."), &clippy_only_config(), &runner_ok);
    assert_eq!(violation.outcome(), CheckOutcome::Violation);
    assert_eq!(violation.exit_code(), 1);
    let clippy = violation
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Clippy)
        .unwrap();
    assert!(clippy.coverage.is_complete());

    // Two packages: total errors (3) matches, but per-target breakdown does not (`a_pkg` says 3, `b_pkg` missing).
    let two_pkg_metadata = r#"{
      "workspace_root": ".",
      "workspace_members": ["a_pkg 0.1.0", "b_pkg 0.1.0"],
      "packages": [
        {"id": "a_pkg 0.1.0", "name": "a_pkg", "manifest_path": "a/Cargo.toml", "targets": [{"name": "a_pkg", "kind": ["lib"]}]},
        {"id": "b_pkg 0.1.0", "name": "b_pkg", "manifest_path": "b/Cargo.toml", "targets": [{"name": "b_pkg", "kind": ["lib"]}]}
      ]
    }"#;
    let two_pkg_stream = concat!(
        r#"{"reason":"compiler-message","package_id":"a_pkg 0.1.0","target":{"kind":["lib"],"name":"a_pkg"},"message":{"message":"msg a","code":{"code":"clippy::needless_return"},"level":"error","spans":[{"file_name":"a/src/lib.rs","line_start":1,"column_start":1,"is_primary":true}]}}"#,
        "\n",
        r#"{"reason":"compiler-message","package_id":"b_pkg 0.1.0","target":{"kind":["lib"],"name":"b_pkg"},"message":{"message":"msg b1","code":{"code":"clippy::needless_return"},"level":"error","spans":[{"file_name":"b/src/lib.rs","line_start":1,"column_start":1,"is_primary":true}]}}"#,
        "\n",
        r#"{"reason":"compiler-message","package_id":"b_pkg 0.1.0","target":{"kind":["lib"],"name":"b_pkg"},"message":{"message":"msg b2","code":{"code":"clippy::collapsible_if"},"level":"error","spans":[{"file_name":"b/src/lib.rs","line_start":5,"column_start":1,"is_primary":true}]}}"#,
        "\n",
        r#"{"reason":"build-finished","success":false}"#,
        "\n",
    );
    let runner_skewed = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, two_pkg_metadata)
        .output(
            "cargo clippy --message-format=json",
            Some(101),
            two_pkg_stream,
            "error: could not compile `a_pkg` (lib) due to 3 previous errors\n",
        );
    let skewed = check_tools_with_runner(Path::new("."), &clippy_only_config(), &runner_skewed);
    assert_eq!(skewed.outcome(), CheckOutcome::Incomplete);
    assert_eq!(skewed.exit_code(), 2);
    let skewed_clippy = skewed
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Clippy)
        .unwrap();
    assert!(skewed_clippy.coverage.checked.is_empty());
}

#[test]
fn per_invocation_rule_level_and_issue_identity_do_not_bleed_across_targets() {
    let metadata_with_peer = r#"{
      "workspace_root": ".",
      "workspace_members": ["demo 0.1.0", "peer 0.1.0"],
      "packages": [
        {
          "id": "demo 0.1.0",
          "name": "demo",
          "manifest_path": "demo/Cargo.toml",
          "features": {"extra": []},
          "targets": [
            {"name": "demo", "kind": ["lib"]},
            {"name": "feature_demo", "kind": ["example"], "required-features": ["extra"]}
          ]
        },
        {
          "id": "peer 0.1.0",
          "name": "peer",
          "manifest_path": "peer/Cargo.toml",
          "features": {},
          "targets": [
            {"name": "peer", "kind": ["lib"]}
          ]
        }
      ]
    }"#;
    let peer_artifact = r#"{"reason":"compiler-artifact","package_id":"peer 0.1.0","target":{"kind":["lib"],"name":"peer"}}"#;
    let lib_complexity_denied = concat!(
        r#"{"reason":"compiler-message","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"},"message":{"message":"the function has a cognitive complexity of (30/25)","code":{"code":"clippy::cognitive_complexity"},"level":"error","spans":[{"file_name":"src/lib.rs","line_start":12,"column_start":1,"is_primary":true}]}}"#,
        "\n",
        r#"{"reason":"build-finished","success":false}"#,
        "\n",
    );
    let runner = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, metadata_with_peer)
        .output(
            "cargo clippy --message-format=json --package demo --lib --features extra",
            Some(101),
            lib_complexity_denied,
            "error: could not compile `demo` (lib) due to 1 previous error\n",
        )
        .respond(
            "cargo clippy --message-format=json --package demo --example feature_demo --features extra",
            0,
            &format!("{EXAMPLE_ARTIFACT}\n{BUILD_OK}\n"),
        )
        .respond(
            "cargo clippy --message-format=json --package peer --lib",
            0,
            &format!("{peer_artifact}\n{BUILD_OK}\n"),
        );

    let config = ToolsConfig {
        format: FormatConfig { enabled: false },
        clippy: ClippyConfig { enabled: true },
        targets: TargetRequest {
            features: BTreeSet::from(["extra".to_owned()]),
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

    let result = check_tools_with_runner(Path::new("."), &config, &runner);
    assert_eq!(result.outcome(), CheckOutcome::Incomplete);
    assert_eq!(result.exit_code(), 2);
    let clippy = result
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Clippy)
        .unwrap();
    assert_eq!(
        clippy.invocations,
        vec![
            "clippy:0:pkg=demo:target=demo:kind=lib:features=extra".to_owned(),
            "clippy:1:pkg=demo:target=feature_demo:kind=example:features=extra".to_owned(),
            "clippy:2:pkg=peer:target=peer:kind=lib".to_owned(),
        ]
    );
    assert!(result.report().diagnostics().iter().any(|item| {
        item.is_violation()
            && item.rule() == "clippy::cognitive_complexity"
            && item.invocation() == Some("clippy:0:pkg=demo:target=demo:kind=lib:features=extra")
            && item.target() == Some("demo:demo (lib)")
    }));
    assert!(result.report().diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::ToolCoverage)
            && item.rule() == "clippy::cognitive_complexity"
            && item.invocation()
                == Some("clippy:1:pkg=demo:target=feature_demo:kind=example:features=extra")
            && item.target() == Some("demo:feature_demo (example)")
    }));

    // Also verify `LIB_AND_EXAMPLE_METADATA` (omitted `features` map forwards requested features).
    let runner_omitted_features = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .output(
            "cargo clippy --message-format=json --package demo --lib --features extra",
            Some(101),
            lib_complexity_denied,
            "error: could not compile `demo` (lib) due to 1 previous error\n",
        )
        .respond(
            "cargo clippy --message-format=json --package demo --example feature_demo --features extra",
            0,
            &format!("{EXAMPLE_ARTIFACT}\n{BUILD_OK}\n"),
        );
    let omitted_res = check_tools_with_runner(Path::new("."), &config, &runner_omitted_features);
    assert_eq!(omitted_res.outcome(), CheckOutcome::Incomplete);
    assert!(omitted_res.report().diagnostics().iter().any(|item| {
        item.is_violation()
            && item.rule() == "clippy::cognitive_complexity"
            && item.invocation() == Some("clippy:0:pkg=demo:target=demo:kind=lib:features=extra")
            && item.target() == Some("demo:demo (lib)")
    }));
}

#[test]
fn format_ignores_benign_cargo_warnings_and_fails_closed_when_metadata_fails() {
    let warn_stderr = "warning: unused manifest key: package.foo\n  --> Cargo.toml:2:1\n   |\n2  | foo = 1\n   | ^^^^^^^\n";
    let runner_warn = FakeCommandRunner::new()
        .respond("cargo fmt --version", 0, "rustfmt 1.11.0-stable")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .output("cargo fmt --all -- --check", Some(0), "", warn_stderr);
    let clean = check_tools_with_runner(Path::new("."), &format_only_config(), &runner_warn);
    assert_eq!(clean.outcome(), CheckOutcome::Passed);
    assert_eq!(clean.exit_code(), 0);

    // Negative control: a real parse error immediately after a warning block (with no blank line)
    // must still fail closed (Incomplete, exit 2), avoid presuming coverage, and keep diffs.
    let warn_then_error =
        format!("{warn_stderr}error: expected item, found `}}`\n --> src/broken.rs:2:1\n");
    let runner_warn_err = FakeCommandRunner::new()
        .respond("cargo fmt --version", 0, "rustfmt 1.11.0-stable")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .output(
            "cargo fmt --all -- --check",
            Some(1),
            "Diff in /repo/src/lib.rs:3:\n-fn a(){}\n+fn a() {}\n",
            &warn_then_error,
        );
    let warn_err =
        check_tools_with_runner(Path::new("/repo"), &format_only_config(), &runner_warn_err);
    assert_eq!(warn_err.outcome(), CheckOutcome::Incomplete);
    assert_eq!(warn_err.exit_code(), 2);
    let warn_err_fmt = warn_err
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Rustfmt)
        .unwrap();
    assert!(warn_err_fmt.coverage.checked.is_empty());
    assert!(
        warn_err
            .report()
            .diagnostics()
            .iter()
            .any(|item| item.is_violation() && item.rule() == "rustfmt::format")
    );
    assert!(warn_err.report().diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::ToolExecution)
            && item.message().contains("expected item")
    }));

    let runner_bad_meta = FakeCommandRunner::new()
        .respond("cargo fmt --version", 0, "rustfmt 1.11.0-stable")
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond_err("cargo metadata", 101, "error: failed to parse manifest")
        .respond("cargo fmt --all -- --check", 0, "");
    let bad_meta =
        check_tools_with_runner(Path::new("."), &ToolsConfig::default(), &runner_bad_meta);
    assert_eq!(bad_meta.outcome(), CheckOutcome::Incomplete);
    assert_eq!(bad_meta.exit_code(), 2);
    assert!(
        bad_meta
            .tools()
            .iter()
            .all(|tool| tool.status == ToolStatus::Incomplete),
        "{:?}",
        bad_meta.tools()
    );
}

#[test]
fn format_scopes_requested_packages_and_sources_and_rejects_truncated_diff_headers() {
    let scoped_metadata = r#"{
      "workspace_root": "/repo",
      "workspace_members": ["alpha 0.1.0", "beta 0.1.0"],
      "packages": [
        {
          "id": "alpha 0.1.0",
          "name": "alpha",
          "manifest_path": "/repo/crates/alpha/Cargo.toml",
          "targets": [
            {"name": "alpha", "kind": ["lib"], "src_path": "/repo/crates/alpha/src/lib.rs"},
            {"name": "gated", "kind": ["example"], "src_path": "/repo/crates/alpha/examples/gated.rs", "required-features": ["extra"]}
          ]
        },
        {
          "id": "beta 0.1.0",
          "name": "beta",
          "manifest_path": "/repo/crates/beta/Cargo.toml",
          "targets": [
            {"name": "beta", "kind": ["lib"], "src_path": "/repo/crates/beta/src/lib.rs"}
          ]
        }
      ]
    }"#;

    // Requesting only `target_names = ["alpha"]` (without setting `packages`) must run
    // `--package alpha` (never `--all`) and delimit sources via metadata (excluding `beta` and `gated`).
    let scoped_diff = concat!(
        "Diff in /repo/crates/alpha/src/lib.rs:2:\n-fn a(){}\n+fn a() {}\n",
        "Diff in /repo/crates/alpha/examples/gated.rs:1:\n-fn g(){}\n+fn g() {}\n",
        "Diff in /repo/crates/beta/src/lib.rs:1:\n-fn b(){}\n+fn b() {}\n",
    );
    let scoped_runner = FakeCommandRunner::new()
        .respond("cargo fmt --version", 0, "rustfmt 1.11.0-stable")
        .respond("cargo metadata", 0, scoped_metadata)
        .output(
            "cargo fmt --package alpha -- --check",
            Some(1),
            scoped_diff,
            "",
        );
    let alpha_target_only = ToolsConfig {
        format: FormatConfig { enabled: true },
        clippy: ClippyConfig { enabled: false },
        targets: TargetRequest {
            target_names: BTreeSet::from(["alpha".to_owned()]),
            locked: Some(false),
            ..TargetRequest::default()
        },
        rules: RuleSelection::default(),
    };
    let scoped_res =
        check_tools_with_runner(Path::new("/repo"), &alpha_target_only, &scoped_runner);
    assert_eq!(scoped_res.outcome(), CheckOutcome::Violation);
    assert_eq!(scoped_res.exit_code(), 1);
    for call in scoped_runner.calls.borrow().iter() {
        assert!(!call.contains("--all"), "unexpected --all in `{call}`");
    }
    let fmt = scoped_res
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Rustfmt)
        .unwrap();
    assert_eq!(fmt.invocations, vec!["rustfmt:0:packages=alpha".to_owned()]);
    assert_eq!(fmt.diagnostics.len(), 1, "{:?}", fmt.diagnostics);
    assert_eq!(
        fmt.diagnostics[0].path,
        Path::new("crates/alpha/src/lib.rs")
    );
    assert_eq!(fmt.coverage.checked.len(), 1);
    assert!(
        fmt.coverage
            .checked
            .iter()
            .all(|t| t.package_name == "alpha" && t.name == "alpha")
    );

    // Truncated diff headers without hunk body must fail closed (`Incomplete`, exit 2) with zero checked targets,
    // while preserving any earlier complete diff block in the stream.
    for (stdout, expected_violations) in [
        ("Diff in /repo/src/lib.rs:3:\n", 0usize),
        (
            "Diff in /repo/src/a.rs:1:\n-fn a(){}\n+fn a() {}\nDiff in /repo/src/b.rs:4:\n",
            1usize,
        ),
        ("Diff in /repo/src/broken_header_without_colon\n", 0usize),
    ] {
        let trunc_runner = FakeCommandRunner::new()
            .respond("cargo fmt --version", 0, "rustfmt 1.11.0-stable")
            .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
            .output("cargo fmt --all -- --check", Some(1), stdout, "");
        let trunc =
            check_tools_with_runner(Path::new("/repo"), &format_only_config(), &trunc_runner);
        assert_eq!(trunc.outcome(), CheckOutcome::Incomplete, "{stdout}");
        assert_eq!(trunc.exit_code(), 2);
        let trunc_fmt = trunc
            .tools()
            .iter()
            .find(|tool| tool.tool == ToolId::Rustfmt)
            .unwrap();
        assert!(trunc_fmt.coverage.checked.is_empty(), "{stdout}");
        assert_eq!(trunc_fmt.diagnostics.len(), expected_violations, "{stdout}");
        assert!(
            trunc
                .report()
                .diagnostics()
                .iter()
                .any(|item| { item.error_kind() == Some(CheckErrorKind::ToolMalformed) })
        );
    }
}

#[test]
fn featureless_artifact_does_not_satisfy_feature_gated_target_invocation() {
    let empty_features_example = r#"{"reason":"compiler-artifact","package_id":"demo 0.1.0","target":{"kind":["example"],"name":"feature_demo"},"features":[]}"#;
    let omitted_features_example = r#"{"reason":"compiler-artifact","package_id":"demo 0.1.0","target":{"kind":["example"],"name":"feature_demo"}}"#;

    for bad_example_artifact in [empty_features_example, omitted_features_example] {
        let runner = FakeCommandRunner::new()
            .respond("cargo clippy --version", 0, "clippy 0.1.101")
            .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
            .respond(
                "cargo clippy --message-format=json --package demo --lib --features extra",
                0,
                &format!("{LIB_EXTRA_ARTIFACT}\n{BUILD_OK}\n"),
            )
            .respond(
                "cargo clippy --message-format=json --package demo --example feature_demo --features extra",
                0,
                &format!("{bad_example_artifact}\n{BUILD_OK}\n"),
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
        let clippy = result
            .tools()
            .iter()
            .find(|tool| tool.tool == ToolId::Clippy)
            .unwrap();
        assert!(clippy.coverage.checked.iter().any(|t| t.name == "demo"));
        assert!(
            clippy
                .coverage
                .missing
                .iter()
                .any(|t| t.name == "feature_demo")
        );
        assert!(result.report().diagnostics().iter().any(|item| {
            item.error_kind() == Some(CheckErrorKind::ToolCoverage)
                && item.invocation()
                    == Some("clippy:1:pkg=demo:target=feature_demo:kind=example:features=extra")
                && item.target() == Some("demo:feature_demo (example)")
        }));
    }
}

#[test]
fn unknown_lints_fails_closed_and_non_pertinent_group_allow_respects_precedence() {
    // 1. `-Dclippy::inexistente` triggers rustc `unknown_lints` warning and exit 0 -> must fail closed (2).
    let unknown_stream = concat!(
        r#"{"reason":"compiler-message","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"},"message":{"message":"unknown lint: `clippy::inexistente`","code":{"code":"unknown_lints","explanation":null},"level":"warning","spans":[]}}"#,
        "\n",
        r#"{"reason":"compiler-artifact","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"},"features":[]}"#,
        "\n",
        r#"{"reason":"build-finished","success":true}"#,
        "\n",
    );
    for required_rules in [
        Vec::new(),
        vec![RequiredRule {
            id: "clippy::inexistente".to_owned(),
            level: RuleLevel::Deny,
        }],
    ] {
        let runner = FakeCommandRunner::new()
            .respond("cargo clippy --version", 0, "clippy 0.1.101")
            .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
            .respond("cargo clippy --message-format=json", 0, unknown_stream);
        let config = ToolsConfig {
            format: FormatConfig { enabled: false },
            clippy: ClippyConfig { enabled: true },
            targets: TargetRequest {
                locked: Some(false),
                ..TargetRequest::default()
            },
            rules: RuleSelection {
                required_rules,
                active_rules: BTreeMap::new(),
                extra_args: vec!["-Dclippy::inexistente".to_owned()],
            },
        };
        let res = check_tools_with_runner(Path::new("."), &config, &runner);
        assert_eq!(res.outcome(), CheckOutcome::Incomplete);
        assert_eq!(res.exit_code(), 2);
        assert!(res.report().diagnostics().iter().any(|item| {
            item.error_kind() == Some(CheckErrorKind::ToolCoverage)
                && item.rule() == "clippy::inexistente"
        }));
    }

    // 2. Non-pertinent group allow (`-Aclippy::cargo`, `-Aclippy::pedantic`, `-Awarnings`) after
    // `-Dclippy::needless_return` must pass (0), and precedence (`-A` before `-D`) must also pass (0).
    let clean_stream = format!("{LIB_ARTIFACT}\n{BUILD_OK}\n");
    for (rule_id, extra_args, expected_outcome, expected_code) in [
        (
            "clippy::needless_return",
            vec!["-Dclippy::needless_return", "-Aclippy::cargo"],
            CheckOutcome::Passed,
            0u8,
        ),
        (
            "clippy::needless_return",
            vec!["-Dclippy::needless_return", "-Aclippy::pedantic"],
            CheckOutcome::Passed,
            0u8,
        ),
        (
            "clippy::needless_return",
            vec!["-Dclippy::needless_return", "-Awarnings"],
            CheckOutcome::Passed,
            0u8,
        ),
        (
            "clippy::needless_return",
            vec!["-Aclippy::style", "-Dclippy::needless_return"],
            CheckOutcome::Passed,
            0u8,
        ),
        (
            "clippy::needless-return",
            vec!["--deny=clippy::needless-return", "-A=clippy::cargo"],
            CheckOutcome::Passed,
            0u8,
        ),
        (
            "clippy::needless_return",
            vec!["-A", "clippy::all", "-D", "clippy::needless_return"],
            CheckOutcome::Passed,
            0u8,
        ),
        (
            "clippy::cargo_common_metadata",
            vec!["-Aclippy::cargo", "-Dclippy::cargo_common_metadata"],
            CheckOutcome::Passed,
            0u8,
        ),
        (
            "clippy::map_identity",
            vec!["-Dclippy::map_identity", "-Aclippy::style"],
            CheckOutcome::Passed,
            0u8,
        ),
        (
            "clippy::map_identity",
            vec!["-Aclippy::style", "-Dclippy::map_identity"],
            CheckOutcome::Passed,
            0u8,
        ),
        (
            "clippy::map_identity",
            vec!["-Aclippy::complexity", "-Dclippy::map_identity"],
            CheckOutcome::Passed,
            0u8,
        ),
        // Pertinent group allow AFTER `-D` genuinely weakens the rule -> Incomplete (2).
        (
            "clippy::map_identity",
            vec!["-Dclippy::map_identity", "-Aclippy::complexity"],
            CheckOutcome::Incomplete,
            2u8,
        ),
        (
            "clippy::needless_return",
            vec!["-Dclippy::needless_return", "-Aclippy::style"],
            CheckOutcome::Incomplete,
            2u8,
        ),
        (
            "clippy::cargo_common_metadata",
            vec!["-Dclippy::cargo_common_metadata", "-Aclippy::cargo"],
            CheckOutcome::Incomplete,
            2u8,
        ),
    ] {
        let runner = FakeCommandRunner::new()
            .respond("cargo clippy --version", 0, FAKE_CLIPPY_VERSION)
            .respond("clippy-driver --version", 0, FAKE_CLIPPY_VERSION)
            .respond("clippy-driver -W help", 0, FAKE_CLIPPY_HELP)
            .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
            .respond("cargo clippy --message-format=json", 0, &clean_stream);
        let config = ToolsConfig {
            format: FormatConfig { enabled: false },
            clippy: ClippyConfig { enabled: true },
            targets: TargetRequest {
                locked: Some(false),
                ..TargetRequest::default()
            },
            rules: RuleSelection {
                required_rules: vec![RequiredRule {
                    id: rule_id.to_owned(),
                    level: RuleLevel::Deny,
                }],
                active_rules: BTreeMap::new(),
                extra_args: extra_args.into_iter().map(str::to_owned).collect(),
            },
        };
        let res = check_tools_with_runner(Path::new("."), &config, &runner);
        assert_eq!(res.outcome(), expected_outcome, "{rule_id}");
        assert_eq!(res.exit_code(), expected_code, "{rule_id}");
    }
}

#[test]
fn out_of_scope_dependency_warning_does_not_invalidate_requested_target_deny() {
    let dep_warning_and_clean_example = concat!(
        r#"{"reason":"compiler-message","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"},"message":{"message":"unneeded `return`","code":{"code":"clippy::needless_return"},"level":"warning","spans":[{"file_name":"src/lib.rs","line_start":2,"column_start":5,"is_primary":true}]}}"#,
        "\n",
        r#"{"reason":"compiler-artifact","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"},"features":["extra"]}"#,
        "\n",
        r#"{"reason":"compiler-artifact","package_id":"demo 0.1.0","target":{"kind":["example"],"name":"feature_demo"},"features":["extra"]}"#,
        "\n",
        r#"{"reason":"build-finished","success":true}"#,
        "\n",
    );
    let runner = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, FAKE_CLIPPY_VERSION)
        .respond("clippy-driver --version", 0, FAKE_CLIPPY_VERSION)
        .respond("clippy-driver -W help", 0, FAKE_CLIPPY_HELP)
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .respond(
            "cargo clippy --message-format=json --package demo --example feature_demo --features extra",
            0,
            dep_warning_and_clean_example,
        );
    let config = ToolsConfig {
        format: FormatConfig { enabled: false },
        clippy: ClippyConfig { enabled: true },
        targets: TargetRequest {
            target_names: BTreeSet::from(["feature_demo".to_owned()]),
            features: BTreeSet::from(["extra".to_owned()]),
            locked: Some(false),
            ..TargetRequest::default()
        },
        rules: RuleSelection {
            required_rules: vec![RequiredRule {
                id: "clippy::needless_return".to_owned(),
                level: RuleLevel::Deny,
            }],
            active_rules: BTreeMap::from([("clippy::needless_return".to_owned(), RuleLevel::Deny)]),
            extra_args: Vec::new(),
        },
    };
    let passed = check_tools_with_runner(Path::new("."), &config, &runner);
    assert_eq!(passed.outcome(), CheckOutcome::Passed);
    assert_eq!(passed.exit_code(), 0);
    let clippy = passed
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Clippy)
        .unwrap();
    assert!(clippy.diagnostics.is_empty());

    // Negative control: a warning emitted by the requested `feature_demo` target itself DOES invalidate Deny.
    let in_scope_warning = dep_warning_and_clean_example.replace(
        r#""target":{"kind":["lib"],"name":"demo"},"message""#,
        r#""target":{"kind":["example"],"name":"feature_demo"},"message""#,
    );
    let runner_in_scope = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .respond(
            "cargo clippy --message-format=json --package demo --example feature_demo --features extra",
            0,
            &in_scope_warning,
        );
    let failed = check_tools_with_runner(Path::new("."), &config, &runner_in_scope);
    assert_eq!(failed.outcome(), CheckOutcome::Incomplete);
    assert_eq!(failed.exit_code(), 2);
}

#[test]
fn driver_status_one_with_fatal_or_panic_stderr_returns_incomplete_preserving_lint() {
    let denied_stream = concat!(
        r#"{"reason":"compiler-message","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"},"message":{"message":"unneeded `return`","code":{"code":"clippy::needless_return"},"level":"error","spans":[{"file_name":"src/lib.rs","line_start":2,"column_start":5,"is_primary":true}]}}"#,
        "\n",
        r#"{"reason":"build-finished","success":false}"#,
        "\n",
    );
    for (stderr, marker) in [
        ("fatal: failed to write dep-info\n", "fatal:"),
        (
            "thread 'rustc' panicked at compiler/rustc_lint/src/levels.rs:42:9:\nunexpected state\n",
            "panicked at",
        ),
    ] {
        let runner = FakeCommandRunner::new()
            .respond("cargo clippy --version", 0, "clippy 0.1.101")
            .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
            .output(
                "cargo clippy --message-format=json",
                Some(1),
                denied_stream,
                stderr,
            );
        let res = check_tools_with_runner(Path::new("."), &clippy_only_config(), &runner);
        assert_eq!(res.outcome(), CheckOutcome::Incomplete, "{stderr}");
        assert_eq!(res.exit_code(), 2);
        let clippy = res
            .tools()
            .iter()
            .find(|tool| tool.tool == ToolId::Clippy)
            .unwrap();
        assert!(clippy.coverage.checked.is_empty(), "{stderr}");
        assert!(
            res.report()
                .diagnostics()
                .iter()
                .any(|item| { item.is_violation() && item.rule() == "clippy::needless_return" })
        );
        assert!(res.report().diagnostics().iter().any(|item| {
            item.error_kind() == Some(CheckErrorKind::ToolExecution)
                && item.message().contains(marker)
        }));
    }
}

#[test]
fn summary_distinguishes_identical_diagnostics_by_target_and_invocation_and_matches_json_coverage()
{
    let lib_msg = concat!(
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
    let runner = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .output(
            "cargo clippy --message-format=json --package demo --lib --features extra",
            Some(101),
            lib_msg,
            "error: could not compile `demo` (lib) due to 1 previous error\n",
        )
        .output(
            "cargo clippy --message-format=json --package demo --example feature_demo --features extra",
            Some(101),
            example_msg,
            "error: could not compile `demo` (example \"feature_demo\") due to 1 previous error\n",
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

    let violation_res = check_tools_with_runner(Path::new("."), &config, &runner);
    assert_eq!(violation_res.outcome(), CheckOutcome::Violation);

    let mut summary_out = Vec::new();
    let mut summary_err = Vec::new();
    violation_res
        .report()
        .write_summary(Path::new("."), &mut summary_out, &mut summary_err)
        .unwrap();
    assert!(summary_out.is_empty());
    let summary_err = String::from_utf8(summary_err).unwrap();

    let mut json_bytes = Vec::new();
    violation_res.report().write_json(&mut json_bytes).unwrap();
    let parsed_json = Json::parse(&String::from_utf8(json_bytes).unwrap()).unwrap();

    for diag in parsed_json.get("diagnostics").unwrap().items() {
        let target = diag.get("target").and_then(Json::text).unwrap();
        let invocation = diag.get("invocation").and_then(Json::text).unwrap();
        assert!(
            summary_err.contains(&format!(
                "  tool: clippy, target: {target}, invocation: {invocation}\n"
            )),
            "{summary_err}"
        );
    }
    for tool_entry in parsed_json.get("tools").unwrap().items() {
        let name = tool_entry.get("name").and_then(Json::text).unwrap();
        let status = tool_entry.get("status").and_then(Json::text).unwrap();
        let inv_len = tool_entry.get("invocations").unwrap().items().len();
        let cov = tool_entry.get("coverage").unwrap();
        let req_len = cov.get("required").unwrap().items().len();
        let chk_len = cov.get("checked").unwrap().items().len();
        let mis_len = cov.get("missing").unwrap().items().len();
        assert!(
            summary_err.contains(&format!(
                "  tool {name}: {status} (invocations: {inv_len}, targets: {chk_len}/{req_len} checked, {mis_len} missing)"
            )),
            "{summary_err}"
        );
    }

    // Also verify clean run with rustfmt disabled and clippy passed: summary stdout has per-tool coverage matching JSON.
    let clean_runner = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .respond(
            "cargo clippy --message-format=json --package demo --lib --features extra",
            0,
            &format!("{LIB_EXTRA_ARTIFACT}\n{BUILD_OK}\n"),
        )
        .respond(
            "cargo clippy --message-format=json --package demo --example feature_demo --features extra",
            0,
            &format!("{EXAMPLE_ARTIFACT}\n{BUILD_OK}\n"),
        );
    let clean_res = check_tools_with_runner(Path::new("."), &config, &clean_runner);
    assert_eq!(clean_res.outcome(), CheckOutcome::Passed);
    let mut clean_out = Vec::new();
    let mut clean_err = Vec::new();
    clean_res
        .report()
        .write_summary(Path::new("."), &mut clean_out, &mut clean_err)
        .unwrap();
    assert!(clean_err.is_empty());
    let clean_out = String::from_utf8(clean_out).unwrap();
    let mut clean_json_bytes = Vec::new();
    clean_res
        .report()
        .write_json(&mut clean_json_bytes)
        .unwrap();
    let clean_json = Json::parse(&String::from_utf8(clean_json_bytes).unwrap()).unwrap();
    for tool_entry in clean_json.get("tools").unwrap().items() {
        let name = tool_entry.get("name").and_then(Json::text).unwrap();
        let status = tool_entry.get("status").and_then(Json::text).unwrap();
        let inv_len = tool_entry.get("invocations").unwrap().items().len();
        let cov = tool_entry.get("coverage").unwrap();
        let req_len = cov.get("required").unwrap().items().len();
        let chk_len = cov.get("checked").unwrap().items().len();
        let mis_len = cov.get("missing").unwrap().items().len();
        assert!(
            clean_out.contains(&format!(
                "  tool {name}: {status} (invocations: {inv_len}, targets: {chk_len}/{req_len} checked, {mis_len} missing)"
            )),
            "{clean_out}"
        );
    }
}

#[test]
fn format_passes_color_never_and_parses_only_valid_ansi_sgr_diffs_with_escaped_diagnostics() {
    let xterm_diff = concat!(
        "Diff in /repo/crates/beta/src/lib.rs:1:\n",
        "\x1b[31m-pub fn greet()->&'static str{\"ok\"}\n",
        "\x1b(B\x1b[m\x1b[32m+pub fn greet() -> &'static str {\n",
        "\x1b(B\x1b[m\x1b[32m+    \"ok\"\n",
        "\x1b(B\x1b[m\x1b[32m+}\n",
        "\x1b(B\x1b[m \n",
    );
    let cygwin_crlf_diff = concat!(
        "Diff in C:\\repo\\crates\\beta\\src\\lib.rs:1:\r\n",
        "\x1b[31m-pub fn greet()->&'static str{\"ok\"}\r\n",
        "\x1b[0;10m\x1b[32m+pub fn greet() -> &'static str {\r\n",
        "\x1b[0;10m\x1b[32m+    \"ok\"\r\n",
        "\x1b[0;10m\x1b[32m+}\r\n",
        "\x1b[0;10m \r\n",
    );

    for (root, stdout, expected_path) in [
        ("/repo", xterm_diff, "crates/beta/src/lib.rs"),
        (
            "C:\\repo",
            cygwin_crlf_diff,
            "C:\\repo\\crates\\beta\\src\\lib.rs",
        ),
    ] {
        let runner = FakeCommandRunner::new()
            .respond("cargo fmt --version", 0, "rustfmt 1.11.0-stable")
            .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
            .output(
                "cargo fmt --all -- --check --color=never",
                Some(1),
                stdout,
                "",
            );
        let res = check_tools_with_runner(Path::new(root), &format_only_config(), &runner);
        assert_eq!(res.outcome(), CheckOutcome::Violation, "{res:?}");
        assert_eq!(res.exit_code(), 1);
        assert!(
            runner
                .calls
                .borrow()
                .iter()
                .any(|call| call == "cargo fmt --all -- --check --color=never")
        );
        let fmt = res
            .tools()
            .iter()
            .find(|tool| tool.tool == ToolId::Rustfmt)
            .unwrap();
        assert_eq!(fmt.diagnostics.len(), 1);
        assert_eq!(fmt.diagnostics[0].line, Some(1));
        let expected_on_host = if cfg!(windows) {
            "crates/beta/src/lib.rs"
        } else {
            expected_path
        };
        assert_eq!(fmt.diagnostics[0].path, Path::new(expected_on_host));
    }

    // Negative controls: arbitrary text wrapped in SGR, non-SGR CSI control codes, and
    // header-only SGR reset without `+`/`-` body must all fail closed as ToolMalformed (exit 2).
    for (bad_stdout, expected_snippet) in [
        (
            "Diff in /repo/src/lib.rs:1:\r\n\x1b[31mnot a diff line\r\n",
            "\\u{1b}[31mnot a diff line",
        ),
        (
            "Diff in /repo/src/lib.rs:1:\n\x1b[2J-fn a(){}\n+fn a() {}\n",
            "\\u{1b}[2J-fn a(){}",
        ),
        (
            "Diff in /repo/src/lib.rs:1:\r\n\x1b[0;10m\r\n",
            "diff header ended without diff body",
        ),
    ] {
        let runner = FakeCommandRunner::new()
            .respond("cargo fmt --version", 0, "rustfmt 1.11.0-stable")
            .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
            .output(
                "cargo fmt --all -- --check --color=never",
                Some(1),
                bad_stdout,
                "",
            );
        let res = check_tools_with_runner(Path::new("/repo"), &format_only_config(), &runner);
        assert_eq!(res.outcome(), CheckOutcome::Incomplete, "{res:?}");
        assert_eq!(res.exit_code(), 2);
        let fmt = res
            .tools()
            .iter()
            .find(|tool| tool.tool == ToolId::Rustfmt)
            .unwrap();
        assert!(fmt.coverage.checked.is_empty());
        assert!(res.report().diagnostics().iter().any(|item| {
            item.error_kind() == Some(CheckErrorKind::ToolMalformed)
                && item.message().contains(expected_snippet)
        }));
    }
}

#[test]
fn warnings_pseudo_group_resolves_on_final_warn_rules_without_freezing_earlier_promotion() {
    let clean_stream = format!("{LIB_ARTIFACT}\n{BUILD_OK}\n");

    for (configured, extra_args, expected_outcome, expected_code) in [
        // `-W` followed by `-Dwarnings` then `-Awarnings` resolves `warnings` to `Allow` on final `Warn` -> Incomplete (2).
        (
            None,
            vec!["-Wclippy::needless_return", "-Dwarnings", "-Awarnings"],
            CheckOutcome::Incomplete,
            2u8,
        ),
        // Official rustc control: `-Dwarnings` followed by `-Wclippy::needless_return` promotes final `Warn` to `Deny` -> Passed (0).
        (
            None,
            vec!["-Dwarnings", "-Wclippy::needless_return"],
            CheckOutcome::Passed,
            0u8,
        ),
        // `-Dwarnings` does not promote an explicitly allowed rule (`-A`) -> Incomplete (2).
        (
            None,
            vec!["-Dwarnings", "-Aclippy::needless_return"],
            CheckOutcome::Incomplete,
            2u8,
        ),
        // `--force-warn` locks the rule at warning level even when `-Dwarnings` is present -> Incomplete (2).
        (
            None,
            vec!["-Dwarnings", "--force-warn", "clippy::needless_return"],
            CheckOutcome::Incomplete,
            2u8,
        ),
        // Configured `Warn` with `-Dwarnings -Awarnings` -> Incomplete (2); with `-Dwarnings` -> Passed (0).
        (
            Some(RuleLevel::Warn),
            vec!["-Dwarnings", "-Awarnings"],
            CheckOutcome::Incomplete,
            2u8,
        ),
        (
            Some(RuleLevel::Warn),
            vec!["-Dwarnings"],
            CheckOutcome::Passed,
            0u8,
        ),
    ] {
        let runner = FakeCommandRunner::new()
            .respond("cargo clippy --version", 0, FAKE_CLIPPY_VERSION)
            .respond("clippy-driver --version", 0, FAKE_CLIPPY_VERSION)
            .respond("clippy-driver -W help", 0, FAKE_CLIPPY_HELP)
            .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
            .respond("cargo clippy --message-format=json", 0, &clean_stream);
        let mut active_rules = BTreeMap::new();
        if let Some(level) = configured {
            active_rules.insert("clippy::needless_return".to_owned(), level);
        }
        let config = ToolsConfig {
            format: FormatConfig { enabled: false },
            clippy: ClippyConfig { enabled: true },
            targets: TargetRequest {
                locked: Some(false),
                ..TargetRequest::default()
            },
            rules: RuleSelection {
                required_rules: vec![RequiredRule {
                    id: "clippy::needless_return".to_owned(),
                    level: RuleLevel::Deny,
                }],
                active_rules,
                extra_args: extra_args.iter().copied().map(str::to_owned).collect(),
            },
        };
        let res = check_tools_with_runner(Path::new("."), &config, &runner);
        assert_eq!(res.outcome(), expected_outcome, "{extra_args:?}");
        assert_eq!(res.exit_code(), expected_code, "{extra_args:?}");
    }
}

#[test]
fn format_scope_proves_selected_explicit_src_path_outside_manifest_dir_and_excludes_foreign_package()
 {
    let external_src_metadata = r#"{
      "workspace_root": "/repo",
      "workspace_members": ["a 0.1.0", "b 0.1.0", "c 0.1.0"],
      "packages": [
        {
          "id": "a 0.1.0",
          "name": "a",
          "manifest_path": "/repo/crates/a/Cargo.toml",
          "targets": [
            {"name": "a", "kind": ["lib"], "src_path": "/repo/shared/a_ext/custom_lib.rs"}
          ]
        },
        {
          "id": "b 0.1.0",
          "name": "b",
          "manifest_path": "/repo/crates/b/Cargo.toml",
          "targets": [
            {"name": "b", "kind": ["lib"], "src_path": "/repo/crates/b/src/lib.rs"}
          ]
        },
        {
          "id": "c 0.1.0",
          "name": "c",
          "manifest_path": "/repo/crates/c/Cargo.toml",
          "targets": [
            {"name": "c", "kind": ["lib"], "src_path": "/repo/shared/c_ext/lib.rs"}
          ]
        }
      ]
    }"#;

    let only_a_cfg = ToolsConfig {
        format: FormatConfig { enabled: true },
        clippy: ClippyConfig { enabled: false },
        targets: TargetRequest {
            packages: BTreeSet::from(["a".to_owned()]),
            locked: Some(false),
            ..TargetRequest::default()
        },
        rules: RuleSelection::default(),
    };

    // 1. Single diff in `a`'s explicit external `src_path` outside `crates/a/` must NOT be discarded.
    let single_ext_diff =
        "Diff in /repo/shared/a_ext/custom_lib.rs:3:\n-pub fn a(){}\n+pub fn a() {}\n";
    let runner_a_only = FakeCommandRunner::new()
        .respond("cargo fmt --version", 0, "rustfmt 1.11.0-stable")
        .respond("cargo metadata", 0, external_src_metadata)
        .output(
            "cargo fmt --package a -- --check",
            Some(1),
            single_ext_diff,
            "",
        );
    let res_a = check_tools_with_runner(Path::new("/repo"), &only_a_cfg, &runner_a_only);
    assert_eq!(res_a.outcome(), CheckOutcome::Violation, "{res_a:?}");
    assert_eq!(res_a.exit_code(), 1);
    let fmt_a = res_a
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Rustfmt)
        .unwrap();
    assert_eq!(fmt_a.diagnostics.len(), 1);
    assert_eq!(
        fmt_a.diagnostics[0].path,
        Path::new("shared/a_ext/custom_lib.rs")
    );
    assert_eq!(fmt_a.diagnostics[0].line, Some(3));

    // 2. Mixed diffs across `a`'s external source and foreign packages `b` and `c`: only `a` is reported.
    let mixed_diffs = concat!(
        "Diff in /repo/shared/a_ext/custom_lib.rs:3:\n-pub fn a(){}\n+pub fn a() {}\n",
        "Diff in /repo/crates/b/src/lib.rs:1:\n-pub fn b(){}\n+pub fn b() {}\n",
        "Diff in /repo/shared/c_ext/lib.rs:2:\n-pub fn c(){}\n+pub fn c() {}\n",
    );
    let runner_mixed = FakeCommandRunner::new()
        .respond("cargo fmt --version", 0, "rustfmt 1.11.0-stable")
        .respond("cargo metadata", 0, external_src_metadata)
        .output("cargo fmt --package a -- --check", Some(1), mixed_diffs, "");
    let res_mixed = check_tools_with_runner(Path::new("/repo"), &only_a_cfg, &runner_mixed);
    assert_eq!(res_mixed.outcome(), CheckOutcome::Violation);
    let fmt_mixed = res_mixed
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Rustfmt)
        .unwrap();
    assert_eq!(fmt_mixed.diagnostics.len(), 1);
    assert_eq!(
        fmt_mixed.diagnostics[0].path,
        Path::new("shared/a_ext/custom_lib.rs")
    );

    // 3. Requesting foreign package `b` excludes `a`'s external source and reports only `b`.
    let only_b_cfg = ToolsConfig {
        format: FormatConfig { enabled: true },
        clippy: ClippyConfig { enabled: false },
        targets: TargetRequest {
            packages: BTreeSet::from(["b".to_owned()]),
            locked: Some(false),
            ..TargetRequest::default()
        },
        rules: RuleSelection::default(),
    };
    let runner_b = FakeCommandRunner::new()
        .respond("cargo fmt --version", 0, "rustfmt 1.11.0-stable")
        .respond("cargo metadata", 0, external_src_metadata)
        .output("cargo fmt --package b -- --check", Some(1), mixed_diffs, "");
    let res_b = check_tools_with_runner(Path::new("/repo"), &only_b_cfg, &runner_b);
    assert_eq!(res_b.outcome(), CheckOutcome::Violation);
    let fmt_b = res_b
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Rustfmt)
        .unwrap();
    assert_eq!(fmt_b.diagnostics.len(), 1);
    assert_eq!(fmt_b.diagnostics[0].path, Path::new("crates/b/src/lib.rs"));

    // 4. An unmapped diff path outside all known package/target sources on a scoped check fails closed (exit 2).
    let unmapped_diff = "Diff in /repo/unmapped_unknown/mystery.rs:1:\n-fn m(){}\n+fn m() {}\n";
    let runner_unmapped = FakeCommandRunner::new()
        .respond("cargo fmt --version", 0, "rustfmt 1.11.0-stable")
        .respond("cargo metadata", 0, external_src_metadata)
        .output(
            "cargo fmt --package a -- --check",
            Some(1),
            unmapped_diff,
            "",
        );
    let res_unmapped = check_tools_with_runner(Path::new("/repo"), &only_a_cfg, &runner_unmapped);
    assert_eq!(res_unmapped.outcome(), CheckOutcome::Incomplete);
    assert_eq!(res_unmapped.exit_code(), 2);
    let fmt_unmapped = res_unmapped
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Rustfmt)
        .unwrap();
    assert!(fmt_unmapped.coverage.checked.is_empty());
}

#[test]
fn unrequested_dependency_unknown_lints_does_not_fail_clean_example_while_requested_unknown_rule_fails()
 {
    let dep_unknown_lint_and_clean_example = concat!(
        r#"{"reason":"compiler-message","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"},"message":{"message":"unknown lint: `clippy::antigo`","code":{"code":"unknown_lints","explanation":null},"level":"warning","spans":[]}}"#,
        "\n",
        r#"{"reason":"compiler-artifact","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"},"features":["extra"]}"#,
        "\n",
        r#"{"reason":"compiler-artifact","package_id":"demo 0.1.0","target":{"kind":["example"],"name":"feature_demo"},"features":["extra"]}"#,
        "\n",
        r#"{"reason":"build-finished","success":true}"#,
        "\n",
    );

    let base_targets = TargetRequest {
        target_names: BTreeSet::from(["feature_demo".to_owned()]),
        features: BTreeSet::from(["extra".to_owned()]),
        locked: Some(false),
        ..TargetRequest::default()
    };

    // 1. Out-of-scope dependency (`demo` lib) emitting `unknown_lints` for unrequested `clippy::antigo`
    // does NOT make the clean `feature_demo` example incomplete.
    let runner_clean = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .respond(
            "cargo clippy --message-format=json --package demo --example feature_demo --features extra",
            0,
            dep_unknown_lint_and_clean_example,
        );
    let clean_cfg = ToolsConfig {
        format: FormatConfig { enabled: false },
        clippy: ClippyConfig { enabled: true },
        targets: base_targets.clone(),
        rules: RuleSelection::default(),
    };
    let passed = check_tools_with_runner(Path::new("."), &clean_cfg, &runner_clean);
    assert_eq!(passed.outcome(), CheckOutcome::Passed, "{passed:?}");
    assert_eq!(passed.exit_code(), 0);

    // 2. If `clippy::antigo` IS required or requested via CLI, it still fails closed (Incomplete, exit 2).
    for rules in [
        RuleSelection {
            required_rules: vec![RequiredRule {
                id: "clippy::antigo".to_owned(),
                level: RuleLevel::Deny,
            }],
            active_rules: BTreeMap::new(),
            extra_args: Vec::new(),
        },
        RuleSelection {
            required_rules: Vec::new(),
            active_rules: BTreeMap::new(),
            extra_args: vec!["-Dclippy::antigo".to_owned()],
        },
    ] {
        let runner_req = FakeCommandRunner::new()
            .respond("cargo clippy --version", 0, "clippy 0.1.101")
            .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
            .respond(
                "cargo clippy --message-format=json --package demo --example feature_demo --features extra",
                0,
                dep_unknown_lint_and_clean_example,
            );
        let cfg = ToolsConfig {
            format: FormatConfig { enabled: false },
            clippy: ClippyConfig { enabled: true },
            targets: base_targets.clone(),
            rules,
        };
        let failed = check_tools_with_runner(Path::new("."), &cfg, &runner_req);
        assert_eq!(failed.outcome(), CheckOutcome::Incomplete);
        assert_eq!(failed.exit_code(), 2);
        assert!(failed.report().diagnostics().iter().any(|item| {
            item.error_kind() == Some(CheckErrorKind::ToolCoverage)
                && item.rule() == "clippy::antigo"
        }));
    }

    // 3. In-scope target (`feature_demo` itself) emitting `unknown_lints` for `clippy::antigo` still fails closed.
    let in_scope_unknown = dep_unknown_lint_and_clean_example.replace(
        r#""target":{"kind":["lib"],"name":"demo"},"message""#,
        r#""target":{"kind":["example"],"name":"feature_demo"},"message""#,
    );
    let runner_in_scope = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .respond(
            "cargo clippy --message-format=json --package demo --example feature_demo --features extra",
            0,
            &in_scope_unknown,
        );
    let in_scope_res = check_tools_with_runner(Path::new("."), &clean_cfg, &runner_in_scope);
    assert_eq!(in_scope_res.outcome(), CheckOutcome::Incomplete);
    assert_eq!(in_scope_res.exit_code(), 2);
}

#[test]
fn custom_build_present_in_first_invocation_and_missing_in_second_points_to_second_invocation() {
    let metadata_with_build_script = r#"{
      "workspace_root": ".",
      "workspace_members": ["demo 0.1.0"],
      "packages": [
        {
          "id": "demo 0.1.0",
          "name": "demo",
          "manifest_path": "Cargo.toml",
          "features": {"extra": []},
          "targets": [
            {"name": "build-script-build", "kind": ["custom-build"]},
            {"name": "demo", "kind": ["lib"]},
            {"name": "feature_demo", "kind": ["example"], "required-features": ["extra"]}
          ]
        }
      ]
    }"#;
    let build_script_artifact = r#"{"reason":"compiler-artifact","package_id":"demo 0.1.0","target":{"kind":["custom-build"],"name":"build-script-build"},"features":["extra"]}"#;

    // `build-script-build` is present in the first invocation (`--lib`) and absent in the second (`--example feature_demo`).
    let runner = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, metadata_with_build_script)
        .respond(
            "cargo clippy --message-format=json --package demo --lib --features extra",
            0,
            &format!("{build_script_artifact}\n{LIB_EXTRA_ARTIFACT}\n{BUILD_OK}\n"),
        )
        .respond(
            "cargo clippy --message-format=json --package demo --example feature_demo --features extra",
            0,
            &format!("{EXAMPLE_ARTIFACT}\n{BUILD_OK}\n"),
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

    let inv0 = "clippy:0:pkg=demo:target=demo:kind=lib:features=extra";
    let inv1 = "clippy:1:pkg=demo:target=feature_demo:kind=example:features=extra";
    let clippy = result
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Clippy)
        .unwrap();

    // Exact `checked_slots` identity: `(inv0, build-script-build)`, `(inv0, demo)`, `(inv1, feature_demo)` — without `(inv1, build-script-build)`.
    let expected_checked_slots = BTreeSet::from([
        (
            inv0.to_owned(),
            TargetIdentity {
                package_id: "demo 0.1.0".to_owned(),
                name: "build-script-build".to_owned(),
                kinds: vec!["custom-build".to_owned()],
            },
        ),
        (
            inv0.to_owned(),
            TargetIdentity {
                package_id: "demo 0.1.0".to_owned(),
                name: "demo".to_owned(),
                kinds: vec!["lib".to_owned()],
            },
        ),
        (
            inv1.to_owned(),
            TargetIdentity {
                package_id: "demo 0.1.0".to_owned(),
                name: "feature_demo".to_owned(),
                kinds: vec!["example".to_owned()],
            },
        ),
    ]);
    assert_eq!(clippy.checked_slots, expected_checked_slots);

    // Diagnostic must point to the SECOND invocation (`inv1`), never the first (`inv0`).
    assert_eq!(result.report().diagnostics().len(), 1);
    let diag = &result.report().diagnostics()[0];
    assert_eq!(diag.error_kind(), Some(CheckErrorKind::ToolCoverage));
    assert_eq!(diag.invocation(), Some(inv1));
    assert_eq!(
        diag.target(),
        Some("demo:build-script-build (custom-build)")
    );

    // Verify full parity across summary, text, and JSON outputs.
    let mut summary_out = Vec::new();
    let mut summary_err = Vec::new();
    result
        .report()
        .write_summary(Path::new("."), &mut summary_out, &mut summary_err)
        .unwrap();
    assert!(summary_out.is_empty());
    let summary_err = String::from_utf8(summary_err).unwrap();
    assert!(
        summary_err.contains(&format!(
            "  tool: clippy, target: demo:build-script-build (custom-build), invocation: {inv1}\n"
        )),
        "{summary_err}"
    );
    assert!(
        summary_err.contains(
            "  tool clippy: incomplete (invocations: 2, targets: 2/3 checked, 1 missing) — checked: demo:demo (lib), demo:feature_demo (example) — missing: demo:build-script-build (custom-build)\n"
        ),
        "{summary_err}"
    );

    let mut text_bytes = Vec::new();
    result.report().write_text(&mut text_bytes).unwrap();
    let text = String::from_utf8(text_bytes).unwrap();
    assert!(text.contains(&format!("  invocation: {inv1}\n")), "{text}");
    assert!(
        text.contains("  target: demo:build-script-build (custom-build)\n"),
        "{text}"
    );
    assert!(
        text.contains("    checked: demo:demo (lib), demo:feature_demo (example)\n"),
        "{text}"
    );
    assert!(
        text.contains("    missing: demo:build-script-build (custom-build)\n"),
        "{text}"
    );

    let mut json_bytes = Vec::new();
    result.report().write_json(&mut json_bytes).unwrap();
    let parsed_json = Json::parse(&String::from_utf8(json_bytes).unwrap()).unwrap();
    let json_diag = &parsed_json.get("diagnostics").unwrap().items()[0];
    assert_eq!(json_diag.get("invocation").and_then(Json::text), Some(inv1));
    assert_eq!(
        json_diag.get("target").and_then(Json::text),
        Some("demo:build-script-build (custom-build)")
    );
    let json_clippy = parsed_json
        .get("tools")
        .unwrap()
        .items()
        .iter()
        .find(|entry| entry.get("name").and_then(Json::text) == Some("clippy"))
        .unwrap();
    let json_cov = json_clippy.get("coverage").unwrap();
    let checked_labels: Vec<&str> = json_cov
        .get("checked")
        .unwrap()
        .items()
        .iter()
        .filter_map(Json::text)
        .collect();
    let missing_labels: Vec<&str> = json_cov
        .get("missing")
        .unwrap()
        .items()
        .iter()
        .filter_map(Json::text)
        .collect();
    assert_eq!(
        checked_labels,
        vec!["demo:demo (lib)", "demo:feature_demo (example)"]
    );
    assert_eq!(
        missing_labels,
        vec!["demo:build-script-build (custom-build)"]
    );

    // Also verify non-selectable companion targets placed both BEFORE (`a_build`) and BETWEEN
    // (`e_mid_build`) selectable targets (`demo`, `feature_demo`, `z_helper`): invocation IDs
    // must stay contiguous (`0`, `1`, `2`) and missing `e_mid_build` in the second invocation
    // must point specifically to `clippy:1:...`.
    let metadata_before_and_between = r#"{
      "workspace_root": ".",
      "workspace_members": ["demo 0.1.0"],
      "packages": [
        {
          "id": "demo 0.1.0",
          "name": "demo",
          "manifest_path": "Cargo.toml",
          "features": {"extra": []},
          "targets": [
            {"name": "a_build", "kind": ["custom-build"]},
            {"name": "demo", "kind": ["lib"]},
            {"name": "e_mid_build", "kind": ["custom-build"]},
            {"name": "feature_demo", "kind": ["example"], "required-features": ["extra"]},
            {"name": "z_helper", "kind": ["bin"]}
          ]
        }
      ]
    }"#;
    let a_build_artifact = r#"{"reason":"compiler-artifact","package_id":"demo 0.1.0","target":{"kind":["custom-build"],"name":"a_build"},"features":["extra"]}"#;
    let e_mid_artifact = r#"{"reason":"compiler-artifact","package_id":"demo 0.1.0","target":{"kind":["custom-build"],"name":"e_mid_build"},"features":["extra"]}"#;
    let z_helper_artifact = r#"{"reason":"compiler-artifact","package_id":"demo 0.1.0","target":{"kind":["bin"],"name":"z_helper"},"features":["extra"]}"#;

    let runner_interleaved = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, metadata_before_and_between)
        .respond(
            "cargo clippy --message-format=json --package demo --lib --features extra",
            0,
            &format!("{a_build_artifact}\n{e_mid_artifact}\n{LIB_EXTRA_ARTIFACT}\n{BUILD_OK}\n"),
        )
        .respond(
            "cargo clippy --message-format=json --package demo --example feature_demo --features extra",
            0,
            &format!("{a_build_artifact}\n{EXAMPLE_ARTIFACT}\n{BUILD_OK}\n"),
        )
        .respond(
            "cargo clippy --message-format=json --package demo --bin z_helper --features extra",
            0,
            &format!("{a_build_artifact}\n{e_mid_artifact}\n{z_helper_artifact}\n{BUILD_OK}\n"),
        );

    let interleaved_res = check_tools_with_runner(Path::new("."), &config, &runner_interleaved);
    assert_eq!(interleaved_res.outcome(), CheckOutcome::Incomplete);
    assert_eq!(interleaved_res.exit_code(), 2);
    let inv2 = "clippy:2:pkg=demo:target=z_helper:kind=bin:features=extra";
    let interleaved_clippy = interleaved_res
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Clippy)
        .unwrap();
    assert_eq!(
        interleaved_clippy.invocations,
        vec![inv0.to_owned(), inv1.to_owned(), inv2.to_owned()]
    );
    assert_eq!(interleaved_clippy.checked_slots.len(), 8);
    assert!(!interleaved_clippy.checked_slots.contains(&(
        inv1.to_owned(),
        TargetIdentity {
            package_id: "demo 0.1.0".to_owned(),
            name: "e_mid_build".to_owned(),
            kinds: vec!["custom-build".to_owned()],
        },
    )));
    assert_eq!(interleaved_res.report().diagnostics().len(), 1);
    let interleaved_diag = &interleaved_res.report().diagnostics()[0];
    assert_eq!(
        interleaved_diag.error_kind(),
        Some(CheckErrorKind::ToolCoverage)
    );
    assert_eq!(interleaved_diag.invocation(), Some(inv1));
    assert_eq!(
        interleaved_diag.target(),
        Some("demo:e_mid_build (custom-build)")
    );
}

#[test]
fn live_clippy_driver_help_catalog_matches_active_toolchain_with_zero_divergences() {
    let probe = OsCommandRunner
        .run(Path::new("."), "cargo", &["clippy", "--version"])
        .expect("active toolchain cargo clippy --version must run");
    assert!(probe.succeeded(), "{probe:?}");
    let live = load_lint_catalog(Path::new("."), &probe.stdout, &OsCommandRunner)
        .expect("active toolchain clippy-driver -W help must load");

    // Independently fetch raw `clippy-driver -W help` output from the active toolchain.
    let raw_help = match OsCommandRunner.run(Path::new("."), "clippy-driver", &["-W", "help"]) {
        Ok(out) if out.succeeded() => out.stdout,
        _ => {
            let sys = OsCommandRunner
                .run(Path::new("."), "rustc", &["--print", "sysroot"])
                .unwrap();
            let bin = if cfg!(windows) {
                "clippy-driver.exe"
            } else {
                "clippy-driver"
            };
            let driver = Path::new(sys.stdout.trim()).join("bin").join(bin);
            OsCommandRunner
                .run(Path::new("."), &driver.to_string_lossy(), &["-W", "help"])
                .unwrap()
                .stdout
        }
    };

    let mut expected_clippy_lints = BTreeSet::new();
    let mut expected_groups: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut section = "";
    for raw_line in raw_help.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') && trimmed.ends_with(':') {
            section = trimmed;
            continue;
        }
        if section.starts_with("Lint checks") {
            if trimmed.starts_with("name ") || trimmed.starts_with("----") {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 2 && matches!(parts[1], "allow" | "warn" | "deny" | "forbid") {
                let norm = parts[0].to_ascii_lowercase().replace('-', "_");
                if norm.starts_with("clippy::") {
                    expected_clippy_lints.insert(norm);
                }
            }
        } else if section.starts_with("Lint groups") {
            if trimmed.starts_with("name ") || trimmed.starts_with("----") {
                continue;
            }
            if let Some(idx) = trimmed.find(char::is_whitespace) {
                let group = trimmed[..idx].to_ascii_lowercase().replace('-', "_");
                if group == "warnings" {
                    continue;
                }
                let members: BTreeSet<String> = trimmed[idx..]
                    .split(',')
                    .map(|item| item.trim().to_ascii_lowercase().replace('-', "_"))
                    .filter(|item| !item.is_empty())
                    .collect();
                expected_groups.insert(group, members);
            }
        }
    }

    assert!(
        !expected_clippy_lints.is_empty(),
        "expected Clippy lints in help output"
    );
    let actual_clippy_lints: BTreeSet<String> = live
        .lints()
        .keys()
        .filter(|name| name.starts_with("clippy::"))
        .cloned()
        .collect();
    assert_eq!(actual_clippy_lints, expected_clippy_lints);

    for (group, members) in &expected_groups {
        assert_eq!(
            live.groups().get(group),
            Some(members),
            "group divergence for `{group}`"
        );
    }
    assert_eq!(
        live.groups().get("clippy::all"),
        live.groups().get("clippy::default")
    );
    assert_eq!(
        live.group_contains("clippy::complexity", "clippy::map_identity"),
        Some(true)
    );
    assert_eq!(
        live.group_contains("clippy::style", "clippy::map_identity"),
        Some(false)
    );
    assert_eq!(
        live.group_contains("clippy::restriction", "clippy::cognitive_complexity"),
        Some(true)
    );
    assert_eq!(
        live.group_contains("clippy::nursery", "clippy::cognitive_complexity"),
        Some(false)
    );

    // Ensure the compact `FAKE_CLIPPY_HELP` fixture used by fake-runner unit tests has zero
    // membership divergences from the active toolchain across all of its sample lints and groups.
    let fake = LintCatalog::parse_clippy_help(FAKE_CLIPPY_HELP).unwrap();
    for lint in fake.lints().keys() {
        assert!(
            live.contains_lint(lint),
            "fake help lint `{lint}` missing from active toolchain"
        );
    }
    for group in fake.groups().keys() {
        for lint in fake.lints().keys() {
            assert_eq!(
                fake.group_contains(group, lint),
                live.group_contains(group, lint),
                "fake vs live membership mismatch for ({group}, {lint})"
            );
        }
    }
}

#[test]
fn unprovable_required_rule_fails_explicitly_when_catalog_missing_or_rule_unknown() {
    let clean_stream = format!("{LIB_ARTIFACT}\n{BUILD_OK}\n");

    // 1. When `required_rules` is empty, `clippy-driver -W help` is never spawned.
    let no_req_runner = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .respond("cargo clippy --message-format=json", 0, &clean_stream);
    let no_req_res = check_tools_with_runner(Path::new("."), &clippy_only_config(), &no_req_runner);
    assert_eq!(no_req_res.outcome(), CheckOutcome::Passed);
    assert!(
        !no_req_runner
            .calls
            .borrow()
            .iter()
            .any(|call| call.contains("clippy-driver"))
    );

    let req_cfg = |rule_id: &str, extra_args: Vec<&str>, with_active: bool| ToolsConfig {
        format: FormatConfig { enabled: false },
        clippy: ClippyConfig { enabled: true },
        targets: TargetRequest {
            locked: Some(false),
            ..TargetRequest::default()
        },
        rules: RuleSelection {
            required_rules: vec![RequiredRule {
                id: rule_id.to_owned(),
                level: RuleLevel::Deny,
            }],
            active_rules: if with_active {
                BTreeMap::from([(rule_id.to_owned(), RuleLevel::Deny)])
            } else {
                BTreeMap::new()
            },
            extra_args: extra_args.into_iter().map(str::to_owned).collect(),
        },
    };

    // 2. Missing `clippy-driver -W help` (and missing sysroot fallback) fails explicitly with ToolCoverage.
    let missing_catalog_runner = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, FAKE_CLIPPY_VERSION)
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .respond("cargo clippy --message-format=json", 0, &clean_stream);
    let missing_cat = check_tools_with_runner(
        Path::new("."),
        &req_cfg(
            "clippy::map_identity",
            vec!["-Dclippy::map_identity"],
            false,
        ),
        &missing_catalog_runner,
    );
    assert_eq!(missing_cat.outcome(), CheckOutcome::Incomplete);
    assert_eq!(missing_cat.exit_code(), 2);
    assert!(missing_cat.report().diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::ToolCoverage)
            && item
                .message()
                .contains("could not be proven from active Clippy lint catalog")
    }));

    // 3. Malformed / non-Clippy `-W help` output fails explicitly with ToolCoverage.
    let non_clippy_help_runner = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, FAKE_CLIPPY_VERSION)
        .respond("clippy-driver --version", 0, FAKE_CLIPPY_VERSION)
        .respond(
            "clippy-driver -W help",
            0,
            "Lint checks provided by rustc:\n  name default meaning\n  dead-code warn unused\n",
        )
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .respond("cargo clippy --message-format=json", 0, &clean_stream);
    let non_clippy_res = check_tools_with_runner(
        Path::new("."),
        &req_cfg(
            "clippy::map_identity",
            vec!["-Dclippy::map_identity"],
            false,
        ),
        &non_clippy_help_runner,
    );
    assert_eq!(non_clippy_res.outcome(), CheckOutcome::Incomplete);
    assert_eq!(non_clippy_res.exit_code(), 2);

    // 4. Sysroot driver succeeds when `clippy-driver` is absent from PATH.
    let sysroot_bin = Path::new("/fake/sysroot")
        .join("bin")
        .join(if cfg!(windows) {
            "clippy-driver.exe"
        } else {
            "clippy-driver"
        });
    let sysroot_ver_cmd = format!("{} --version", sysroot_bin.to_string_lossy());
    let sysroot_cmd = format!("{} -W help", sysroot_bin.to_string_lossy());
    let sysroot_runner = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, FAKE_CLIPPY_VERSION)
        .missing("clippy-driver --version")
        .missing("clippy-driver -W help")
        .respond("rustc --print sysroot", 0, "/fake/sysroot\n")
        .respond(&sysroot_ver_cmd, 0, FAKE_CLIPPY_VERSION)
        .respond(&sysroot_cmd, 0, FAKE_CLIPPY_HELP)
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .respond("cargo clippy --message-format=json", 0, &clean_stream);
    let sysroot_ok = check_tools_with_runner(
        Path::new("."),
        &req_cfg(
            "clippy::map_identity",
            vec!["-Dclippy::map_identity", "-Aclippy::style"],
            false,
        ),
        &sysroot_runner,
    );
    assert_eq!(sysroot_ok.outcome(), CheckOutcome::Passed);
    assert_eq!(sysroot_ok.exit_code(), 0);

    // 5. Unregistered required rule or unrecognized CLI group/lint flag fails explicitly with ToolCoverage.
    for (cfg, expected_msg) in [
        (
            req_cfg("clippy::not_a_real_lint", Vec::new(), true),
            "is not registered in the active Clippy toolchain",
        ),
        (
            req_cfg(
                "clippy::not_a_real_lint",
                vec!["-Dclippy::not_a_real_lint", "-Awarnings"],
                false,
            ),
            "is not registered in the active Clippy toolchain",
        ),
        (
            req_cfg(
                "clippy::map_identity",
                vec!["-Dclippy::map_identity", "-Aclippy::unknown_group_xyz"],
                false,
            ),
            "unrecognized CLI lint or group argument",
        ),
    ] {
        let runner = FakeCommandRunner::new()
            .respond("cargo clippy --version", 0, FAKE_CLIPPY_VERSION)
            .respond("clippy-driver --version", 0, FAKE_CLIPPY_VERSION)
            .respond("clippy-driver -W help", 0, FAKE_CLIPPY_HELP)
            .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
            .respond("cargo clippy --message-format=json", 0, &clean_stream);
        let res = check_tools_with_runner(Path::new("."), &cfg, &runner);
        assert_eq!(res.outcome(), CheckOutcome::Incomplete);
        assert_eq!(res.exit_code(), 2);
        assert!(res.report().diagnostics().iter().any(|item| {
            item.error_kind() == Some(CheckErrorKind::ToolCoverage)
                && item.message().contains(expected_msg)
        }));
    }
}

#[test]
fn report_preserves_coexistence_of_policy_summary_and_tool_evidence_across_all_formats() {
    // Built-in registry exposes both admitted framework rules in canonical order.
    let registry = RuleRegistry::builtin();
    let rule_ids: Vec<&str> = registry
        .rules()
        .map(crate::check::profiles::RuleDescriptor::id)
        .collect();
    assert_eq!(
        rule_ids,
        vec![ARCH_LAYER_DIRECTION_ID, TEST_CONDITIONAL_ASSERTION_ID]
    );
    assert_eq!(Preset::Framework.as_str(), "framework");

    // 1. Plain `CheckReport::new()` carries neither `policy` nor `tools`.
    let plain = CheckReport::new();
    let mut plain_json = Vec::new();
    plain.write_json(&mut plain_json).unwrap();
    let plain_parsed = Json::parse(&String::from_utf8(plain_json).unwrap()).unwrap();
    assert!(plain_parsed.get("policy").is_none());
    assert!(plain_parsed.get("tools").is_none());

    // 2. `CheckReport::disabled(policy)` carries both disabled rules in `policy.off` and no `tools`.
    let disabled_config = resolve_effective(
        None,
        &ConfigInvocationOverrides::new()
            .with_preset(FrameworkPreset::Strict)
            .unwrap()
            .with_module(Module::Check, false)
            .unwrap(),
    );
    let disabled_policy = resolve_with_config(
        &registry,
        &disabled_config,
        &ProjectProfile::new(),
        &InvocationOverrides::new(),
    )
    .unwrap()
    .policy_summary();
    assert_eq!(disabled_policy.blocking_rules(), &[] as &[&str]);
    assert_eq!(
        disabled_policy.off_rules(),
        &[ARCH_LAYER_DIRECTION_ID, TEST_CONDITIONAL_ASSERTION_ID]
    );
    let disabled_rep = CheckReport::disabled(disabled_policy);
    let mut dis_json = Vec::new();
    disabled_rep.write_json(&mut dis_json).unwrap();
    let dis_parsed = Json::parse(&String::from_utf8(dis_json).unwrap()).unwrap();
    assert!(dis_parsed.get("policy").is_some());
    assert!(dis_parsed.get("tools").is_none());
    let dis_off: Vec<&str> = dis_parsed
        .at(&["policy", "off"])
        .unwrap()
        .items()
        .iter()
        .map(|item| item.text().unwrap())
        .collect();
    assert_eq!(
        dis_off,
        vec![ARCH_LAYER_DIRECTION_ID, TEST_CONDITIONAL_ASSERTION_ID]
    );
    let mut dis_text = Vec::new();
    disabled_rep.write_text(&mut dis_text).unwrap();
    assert!(
        String::from_utf8(dis_text).unwrap().contains(
            "Policy: preset=strict, check_module=disabled, blocking=[], off=[arch-layer-direction, test-conditional-assertion]\n"
        )
    );
    let mut dis_out = Vec::new();
    let mut dis_err = Vec::new();
    disabled_rep
        .write_summary(Path::new("."), &mut dis_out, &mut dis_err)
        .unwrap();
    assert!(dis_err.is_empty());
    assert_eq!(
        String::from_utf8(dis_out).unwrap(),
        "passed [check] — all rules disabled (0 Rust source file(s) examined)\n"
    );

    // 3. `CheckReport::new_tools()` combined via `with_policy(...)` preserves BOTH `PolicySummary`
    // (derived from real profile resolution with both built-in rules) and `tool_evidence` across
    // JSON, text, and summary on both Passed and Violation runs, with `arch-layer-direction`
    // disabled (`off`) AND active (`blocking`).
    let strict_config = resolve_effective(
        None,
        &ConfigInvocationOverrides::new()
            .with_preset(FrameworkPreset::Strict)
            .unwrap(),
    );
    let layers_off_policy = resolve_with_config(
        &registry,
        &strict_config,
        &ProjectProfile::new(),
        &InvocationOverrides::new(),
    )
    .unwrap()
    .policy_summary();
    assert_eq!(
        layers_off_policy.blocking_rules(),
        &[TEST_CONDITIONAL_ASSERTION_ID]
    );
    assert_eq!(layers_off_policy.off_rules(), &[ARCH_LAYER_DIRECTION_ID]);

    let layers_active_policy = resolve_with_config(
        &registry,
        &strict_config,
        &ProjectProfile::new().with_rule(ARCH_LAYER_DIRECTION_ID, RuleState::Blocking),
        &InvocationOverrides::new(),
    )
    .unwrap()
    .policy_summary();
    assert_eq!(
        layers_active_policy.blocking_rules(),
        &[ARCH_LAYER_DIRECTION_ID, TEST_CONDITIONAL_ASSERTION_ID]
    );
    assert_eq!(layers_active_policy.off_rules(), &[] as &[&str]);

    for (policy, expected_blocking, expected_off, expected_policy_clause) in [
        (
            &layers_off_policy,
            vec![TEST_CONDITIONAL_ASSERTION_ID],
            vec![ARCH_LAYER_DIRECTION_ID],
            "preset=strict, check_module=enabled, blocking=[test-conditional-assertion], off=[arch-layer-direction]",
        ),
        (
            &layers_active_policy,
            vec![ARCH_LAYER_DIRECTION_ID, TEST_CONDITIONAL_ASSERTION_ID],
            Vec::new(),
            "preset=strict, check_module=enabled, blocking=[arch-layer-direction, test-conditional-assertion], off=[]",
        ),
    ] {
        let expected_text_policy = format!("Policy: {expected_policy_clause}\n");
        let expected_summary_policy = format!("  policy: {expected_policy_clause}\n");

        let clean_runner = FakeCommandRunner::new()
            .respond("cargo fmt --version", 0, "rustfmt 1.11.0-stable")
            .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
            .respond("cargo fmt --all -- --check --color=never", 0, "");
        let passed_coexist =
            check_tools_with_runner(Path::new("."), &format_only_config(), &clean_runner)
                .into_report()
                .with_policy(policy.clone());
        assert_eq!(passed_coexist.outcome(), CheckOutcome::Passed);

        let mut pass_json_buf = Vec::new();
        passed_coexist.write_json(&mut pass_json_buf).unwrap();
        let pass_json = Json::parse(&String::from_utf8(pass_json_buf).unwrap()).unwrap();
        assert_eq!(
            pass_json.at(&["policy", "preset"]).and_then(Json::text),
            Some("strict")
        );
        let pass_blocking: Vec<&str> = pass_json
            .at(&["policy", "blocking"])
            .unwrap()
            .items()
            .iter()
            .map(|item| item.text().unwrap())
            .collect();
        let pass_off: Vec<&str> = pass_json
            .at(&["policy", "off"])
            .unwrap()
            .items()
            .iter()
            .map(|item| item.text().unwrap())
            .collect();
        assert_eq!(pass_blocking, expected_blocking);
        assert_eq!(pass_off, expected_off);
        assert_eq!(pass_json.get("tools").unwrap().items().len(), 2);

        let mut pass_text_buf = Vec::new();
        passed_coexist.write_text(&mut pass_text_buf).unwrap();
        let pass_text = String::from_utf8(pass_text_buf).unwrap();
        assert!(pass_text.contains(&expected_text_policy), "{pass_text}");
        assert!(
            pass_text.contains("Tools:\n  rustfmt: passed"),
            "{pass_text}"
        );

        let mut pass_sum_out = Vec::new();
        let mut pass_sum_err = Vec::new();
        passed_coexist
            .write_summary(Path::new("."), &mut pass_sum_out, &mut pass_sum_err)
            .unwrap();
        assert!(pass_sum_err.is_empty());
        let pass_sum_out = String::from_utf8(pass_sum_out).unwrap();
        assert!(
            pass_sum_out.contains("passed [check-tools] — checked 1 required target(s)\n"),
            "{pass_sum_out}"
        );
        assert!(
            pass_sum_out.contains("  tool rustfmt: passed"),
            "{pass_sum_out}"
        );
        assert!(
            pass_sum_out.contains(&expected_summary_policy),
            "{pass_sum_out}"
        );

        let diff_runner = FakeCommandRunner::new()
            .respond("cargo fmt --version", 0, "rustfmt 1.11.0-stable")
            .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
            .output(
                "cargo fmt --all -- --check --color=never",
                Some(1),
                "Diff in /repo/src/lib.rs:1:\n-fn a(){}\n+fn a() {}\n",
                "",
            );
        let violation_coexist =
            check_tools_with_runner(Path::new("/repo"), &format_only_config(), &diff_runner)
                .into_report()
                .with_policy(policy.clone());
        assert_eq!(violation_coexist.outcome(), CheckOutcome::Violation);
        let native_rel = Path::new("src").join("lib.rs");
        assert_eq!(violation_coexist.diagnostics().len(), 1);
        let viol_diag = &violation_coexist.diagnostics()[0];
        assert_eq!(viol_diag.rule(), "rustfmt::format");
        assert_eq!(viol_diag.location().path(), native_rel.as_path());
        assert_eq!(viol_diag.location().position(), Some((1, 1)));
        assert_eq!(viol_diag.tool(), Some("rustfmt"));
        assert_eq!(viol_diag.invocation(), Some("rustfmt:0:all"));

        let mut viol_json_buf = Vec::new();
        violation_coexist.write_json(&mut viol_json_buf).unwrap();
        let viol_json_raw = String::from_utf8(viol_json_buf).unwrap();
        assert!(
            viol_json_raw.contains(
                r#""location":{"path":"src/lib.rs","position":{"line":1,"column":1,"byte_start":null,"byte_end":null}}"#
            ),
            "{viol_json_raw}"
        );
        let viol_json = Json::parse(&viol_json_raw).unwrap();
        assert_eq!(
            viol_json.at(&["policy", "preset"]).and_then(Json::text),
            Some("strict")
        );
        let viol_blocking: Vec<&str> = viol_json
            .at(&["policy", "blocking"])
            .unwrap()
            .items()
            .iter()
            .map(|item| item.text().unwrap())
            .collect();
        let viol_off: Vec<&str> = viol_json
            .at(&["policy", "off"])
            .unwrap()
            .items()
            .iter()
            .map(|item| item.text().unwrap())
            .collect();
        assert_eq!(viol_blocking, expected_blocking);
        assert_eq!(viol_off, expected_off);
        assert_eq!(viol_json.get("tools").unwrap().items().len(), 2);
        let viol_json_diag = &viol_json.get("diagnostics").unwrap().items()[0];
        let viol_loc = viol_json_diag.get("location").unwrap();
        let viol_pos = viol_loc.get("position").unwrap();
        let path_val = viol_loc.get("path").and_then(Json::text);
        let line_val = viol_pos.get("line").and_then(Json::usize_number);
        let col_val = viol_pos.get("column").and_then(Json::usize_number);
        let tool_val = viol_json_diag.get("tool").and_then(Json::text);
        let inv_val = viol_json_diag.get("invocation").and_then(Json::text);
        assert_eq!(path_val, Some("src/lib.rs"));
        assert_eq!(line_val, Some(1));
        assert_eq!(col_val, Some(1));
        assert_eq!(tool_val, Some("rustfmt"));
        assert_eq!(inv_val, Some("rustfmt:0:all"));

        let mut viol_text_buf = Vec::new();
        violation_coexist.write_text(&mut viol_text_buf).unwrap();
        let viol_text = String::from_utf8(viol_text_buf).unwrap();
        assert!(viol_text.contains(&expected_text_policy), "{viol_text}");
        assert!(
            viol_text.contains(
                "Tools:\n  rustfmt: violation (invocations: 1, targets: 1/1 checked, 0 missing)\n"
            ),
            "{viol_text}"
        );
        assert!(
            viol_text.contains(
                r#"violation [rustfmt::format] "src/lib.rs":1:1 — "file is not formatted according to rustfmt""#
            ),
            "{viol_text}"
        );
        assert!(viol_text.contains("  tool: rustfmt\n"), "{viol_text}");
        assert!(
            viol_text.contains("  invocation: rustfmt:0:all\n"),
            "{viol_text}"
        );

        let mut viol_sum_out = Vec::new();
        let mut viol_sum_err = Vec::new();
        violation_coexist
            .write_summary(Path::new("/repo"), &mut viol_sum_out, &mut viol_sum_err)
            .unwrap();
        assert!(viol_sum_out.is_empty());
        let viol_sum_err = String::from_utf8(viol_sum_err).unwrap();
        let expected_sum_headline = format!(
            "violation [rustfmt::format] {}:1:1 — file is not formatted according to rustfmt\n",
            native_rel.display()
        );
        assert!(
            viol_sum_err.contains(&expected_sum_headline),
            "{viol_sum_err}"
        );
        assert!(
            viol_sum_err.contains("  tool: rustfmt, invocation: rustfmt:0:all\n"),
            "{viol_sum_err}"
        );
        assert!(
            viol_sum_err.contains(
                "  tool rustfmt: violation (invocations: 1, targets: 1/1 checked, 0 missing) — checked: demo:demo (lib)\n"
            ),
            "{viol_sum_err}"
        );
        assert!(
            viol_sum_err.contains(
                "  tool clippy: disabled (invocations: 0, targets: 0/0 checked, 0 missing)\n"
            ),
            "{viol_sum_err}"
        );
        assert!(
            viol_sum_err.contains(&expected_summary_policy),
            "{viol_sum_err}"
        );
    }

    // 4. Unstripped backslash / UNC path preserves JSON escaping, wire quoting in text,
    // and native path display in summary alongside policy and tool evidence.
    let unc_runner = FakeCommandRunner::new()
        .respond("cargo fmt --version", 0, "rustfmt 1.11.0-stable")
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .output(
            "cargo fmt --all -- --check --color=never",
            Some(1),
            "Diff in \\\\server\\share\\outside.rs:7:\n-fn x(){}\n+fn x() {}\n",
            "",
        );
    let unc_coexist =
        check_tools_with_runner(Path::new("/repo"), &format_only_config(), &unc_runner)
            .into_report()
            .with_policy(layers_active_policy);
    assert_eq!(unc_coexist.outcome(), CheckOutcome::Violation);
    let unc_raw_path = r"\\server\share\outside.rs";
    let unc_diag = &unc_coexist.diagnostics()[0];
    assert_eq!(unc_diag.location().path(), Path::new(unc_raw_path));
    assert_eq!(unc_diag.location().position(), Some((7, 1)));
    let expected_unc_wire = if cfg!(windows) {
        r"\\server\share/outside.rs"
    } else {
        r"\\server\share\outside.rs"
    };
    let expected_unc_escaped = if cfg!(windows) {
        r#""\\\\server\\share/outside.rs""#
    } else {
        r#""\\\\server\\share\\outside.rs""#
    };

    let mut unc_json_buf = Vec::new();
    unc_coexist.write_json(&mut unc_json_buf).unwrap();
    let unc_json_raw = String::from_utf8(unc_json_buf).unwrap();
    let expected_json_path = format!(r#""path":{expected_unc_escaped}"#);
    assert!(unc_json_raw.contains(&expected_json_path), "{unc_json_raw}");
    let unc_json = Json::parse(&unc_json_raw).unwrap();
    let unc_json_diag = &unc_json.get("diagnostics").unwrap().items()[0];
    let unc_json_loc = unc_json_diag.get("location").unwrap();
    let unc_decoded = unc_json_loc.get("path").and_then(Json::text);
    assert_eq!(unc_decoded, Some(expected_unc_wire));

    let mut unc_text_buf = Vec::new();
    unc_coexist.write_text(&mut unc_text_buf).unwrap();
    let unc_text = String::from_utf8(unc_text_buf).unwrap();
    let expected_text_head = format!("violation [rustfmt::format] {expected_unc_escaped}:7:1");
    assert!(unc_text.contains(&expected_text_head), "{unc_text}");

    let mut unc_sum_out = Vec::new();
    let mut unc_sum_err = Vec::new();
    unc_coexist
        .write_summary(Path::new("/repo"), &mut unc_sum_out, &mut unc_sum_err)
        .unwrap();
    assert!(unc_sum_out.is_empty());
    let unc_sum_err = String::from_utf8(unc_sum_err).unwrap();
    let expected_unc_sum = format!("violation [rustfmt::format] {unc_raw_path}:7:1");
    assert!(unc_sum_err.contains(&expected_unc_sum), "{unc_sum_err}");
}

#[test]
fn real_truncated_clippy_help_at_complexity_map_iden_fails_closed_across_orders_and_repeats_complete_controls()
 {
    let probe = OsCommandRunner
        .run(Path::new("."), "cargo", &["clippy", "--version"])
        .expect("active cargo clippy --version must run");
    assert!(probe.succeeded(), "{probe:?}");
    let real_version = probe.stdout;

    let real_help = match OsCommandRunner.run(Path::new("."), "clippy-driver", &["-W", "help"]) {
        Ok(out) if out.succeeded() => out.stdout,
        _ => {
            let sys = OsCommandRunner
                .run(Path::new("."), "rustc", &["--print", "sysroot"])
                .unwrap();
            let bin = if cfg!(windows) {
                "clippy-driver.exe"
            } else {
                "clippy-driver"
            };
            let driver = Path::new(sys.stdout.trim()).join("bin").join(bin);
            OsCommandRunner
                .run(Path::new("."), &driver.to_string_lossy(), &["-W", "help"])
                .unwrap()
                .stdout
        }
    };

    let clean_stream = format!("{LIB_ARTIFACT}\n{BUILD_OK}\n");
    let map_cfg = |extra_args: &[&str]| ToolsConfig {
        format: FormatConfig { enabled: false },
        clippy: ClippyConfig { enabled: true },
        targets: TargetRequest {
            locked: Some(false),
            ..TargetRequest::default()
        },
        rules: RuleSelection {
            required_rules: vec![RequiredRule {
                id: "clippy::map_identity".to_owned(),
                level: RuleLevel::Deny,
            }],
            active_rules: BTreeMap::new(),
            extra_args: extra_args.iter().copied().map(str::to_owned).collect(),
        },
    };
    let run_with_help = |help_stdout: &str, extra_args: &[&str]| {
        let runner = FakeCommandRunner::new()
            .respond("cargo clippy --version", 0, &real_version)
            .respond("clippy-driver --version", 0, &real_version)
            .respond("clippy-driver -W help", 0, help_stdout)
            .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
            .respond("cargo clippy --message-format=json", 0, &clean_stream);
        check_tools_with_runner(Path::new("."), &map_cfg(extra_args), &runner)
    };

    // 1. Pre-failure complete controls (both group orders) on the full real `-W help` stream.
    let pre_neutralized = run_with_help(
        &real_help,
        &["-Dclippy::map_identity", "-Aclippy::complexity"],
    );
    assert_eq!(pre_neutralized.outcome(), CheckOutcome::Incomplete);
    assert_eq!(pre_neutralized.exit_code(), 2);

    let pre_inverted = run_with_help(
        &real_help,
        &["-Aclippy::complexity", "-Dclippy::map_identity"],
    );
    assert_eq!(pre_inverted.outcome(), CheckOutcome::Passed);
    assert_eq!(pre_inverted.exit_code(), 0);
    let mut pre_inverted_json = Vec::new();
    pre_inverted
        .report()
        .write_json(&mut pre_inverted_json)
        .unwrap();

    let pre_style = run_with_help(&real_help, &["-Dclippy::map_identity", "-Aclippy::style"]);
    assert_eq!(pre_style.outcome(), CheckOutcome::Passed);
    assert_eq!(pre_style.exit_code(), 0);
    let mut pre_style_json = Vec::new();
    pre_style.report().write_json(&mut pre_style_json).unwrap();

    // 2. Real `-W help` truncated mid-`clippy::complexity` after `manual-find` at `map-iden`
    // (after `clippy::map-identity` was already listed in `Lint checks loaded by this crate:`),
    // even when the subprocess exits with status 0.
    let checks_header = real_help
        .find("Lint checks loaded by this crate:")
        .expect("real help must contain Clippy checks section");
    let groups_header = real_help
        .find("Lint groups loaded by this crate:")
        .expect("real help must contain Clippy groups section");
    assert!(checks_header < groups_header);
    assert!(real_help[checks_header..groups_header].contains("clippy::map-identity"));

    let complexity_offset = groups_header
        + real_help[groups_header..]
            .find("clippy::complexity")
            .expect("real help must list clippy::complexity group");
    let manual_find_offset = complexity_offset
        + real_help[complexity_offset..]
            .find("clippy::manual-find")
            .expect("clippy::complexity must contain clippy::manual-find");
    let map_id_offset = complexity_offset
        + real_help[complexity_offset..]
            .find("clippy::map-identity")
            .expect("clippy::complexity must contain clippy::map-identity");
    assert!(manual_find_offset < map_id_offset);

    let truncated_no_nl = &real_help[..map_id_offset + "clippy::map-iden".len()];
    let truncated_with_nl = format!("{truncated_no_nl}\n");
    let truncated_after_manual_find = format!(
        "{}\n",
        &real_help[..manual_find_offset + "clippy::manual-find".len()]
    );

    for truncated in [
        truncated_no_nl,
        truncated_with_nl.as_str(),
        truncated_after_manual_find.as_str(),
    ] {
        assert!(
            LintCatalog::parse_clippy_help(truncated).is_err(),
            "truncated catalog must be rejected"
        );
        for flags in [
            ["-Dclippy::map_identity", "-Aclippy::complexity"],
            ["-Aclippy::complexity", "-Dclippy::map_identity"],
            ["-Dclippy::map_identity", "-Aclippy::style"],
        ] {
            let res = run_with_help(truncated, &flags);
            assert_eq!(res.outcome(), CheckOutcome::Incomplete, "flags={flags:?}");
            assert_eq!(res.exit_code(), 2, "flags={flags:?}");
            assert!(res.report().diagnostics().iter().any(|item| {
                item.error_kind() == Some(CheckErrorKind::ToolCoverage)
                    && item.rule() == "clippy::map_identity"
            }));
        }
    }

    // 3. Inverted section order (`Lint groups` before `Lint checks`) validates members against
    // independent checks: complete inverted catalog succeeds, while truncated `map-iden` fails.
    let inverted_complete = "\
Lint groups provided by rustc:

    name  sub-lints
    ----  ---------
    warnings  all lints that are set to issue warnings
    unused  unused-imports

Lint groups loaded by this crate:

    name  sub-lints
    ----  ---------
    clippy::complexity  clippy::manual-find, clippy::map-identity
    clippy::style  clippy::needless-return

Lint checks provided by rustc:

    name  default  meaning
    ----  -------  -------
    unused-imports  warn  unused imports

Lint checks loaded by this crate:

    name  default  meaning
    ----  -------  -------
    clippy::manual-find  warn  manual find
    clippy::map-identity  warn  map identity
    clippy::needless-return  warn  needless return
";
    let parsed_inverted = LintCatalog::parse_clippy_help(inverted_complete).unwrap();
    assert!(!parsed_inverted.contains_lint("clippy::map_iden"));
    assert_eq!(
        parsed_inverted.group_contains("clippy::complexity", "clippy::map_identity"),
        Some(true)
    );
    let inverted_truncated =
        inverted_complete.replace("clippy::map-identity\n", "clippy::map-iden\n");
    assert!(LintCatalog::parse_clippy_help(&inverted_truncated).is_err());

    // 4. Repeat complete controls on the full real `-W help` stream and verify byte-for-byte parity.
    let post_inverted = run_with_help(
        &real_help,
        &["-Aclippy::complexity", "-Dclippy::map_identity"],
    );
    assert_eq!(post_inverted.outcome(), CheckOutcome::Passed);
    assert_eq!(post_inverted.exit_code(), 0);
    let mut post_inverted_json = Vec::new();
    post_inverted
        .report()
        .write_json(&mut post_inverted_json)
        .unwrap();
    assert_eq!(pre_inverted_json, post_inverted_json);

    let post_style = run_with_help(&real_help, &["-Dclippy::map_identity", "-Aclippy::style"]);
    assert_eq!(post_style.outcome(), CheckOutcome::Passed);
    assert_eq!(post_style.exit_code(), 0);
    let mut post_style_json = Vec::new();
    post_style
        .report()
        .write_json(&mut post_style_json)
        .unwrap();
    assert_eq!(pre_style_json, post_style_json);

    let post_neutralized = run_with_help(
        &real_help,
        &["-Dclippy::map_identity", "-Aclippy::complexity"],
    );
    assert_eq!(post_neutralized.outcome(), CheckOutcome::Incomplete);
    assert_eq!(post_neutralized.exit_code(), 2);
}

#[test]
fn catalog_binds_to_effective_cargo_clippy_driver_version_and_commit_with_single_query_per_run() {
    let exe = if cfg!(windows) {
        "clippy-driver.exe"
    } else {
        "clippy-driver"
    };
    let clean_stream = format!("{LIB_ARTIFACT}\n{BUILD_OK}\n");

    // Poisoned catalog for an unrelated driver on PATH that misplaces `map-identity` under `style`.
    let poisoned_path_help = FAKE_CLIPPY_HELP
        .replace(
            "    clippy::complexity  clippy::map-identity\n",
            "    clippy::complexity  clippy::collapsible-if\n",
        )
        .replace(
            "    clippy::style  clippy::collapsible-if, clippy::needless-return\n",
            "    clippy::style  clippy::map-identity, clippy::needless-return\n",
        );

    // 1. First `clippy-driver` on PATH diverges (`0.1.99`), while active sysroot driver matches
    // `cargo clippy --version` (`0.1.101 (20ddd01716)`): Ruvek binds to sysroot and never queries
    // `-W help` on the shadowed PATH driver.
    let sysroot_driver = Path::new("/active/sysroot").join("bin").join(exe);
    let sysroot_ver_cmd = format!("{} --version", sysroot_driver.to_string_lossy());
    let sysroot_help_cmd = format!("{} -W help", sysroot_driver.to_string_lossy());

    for (flags, expected_outcome, expected_code) in [
        (
            vec!["-Dclippy::map_identity", "-Aclippy::complexity"],
            CheckOutcome::Incomplete,
            2u8,
        ),
        (
            vec!["-Aclippy::complexity", "-Dclippy::map_identity"],
            CheckOutcome::Passed,
            0u8,
        ),
    ] {
        let shadowed_runner = FakeCommandRunner::new()
            .respond("cargo clippy --version", 0, FAKE_CLIPPY_VERSION)
            .respond(
                "clippy-driver --version",
                0,
                "clippy 0.1.99 (1111111111 2026-06-01)",
            )
            .respond("clippy-driver -W help", 0, &poisoned_path_help)
            .respond("rustc --print sysroot", 0, "/active/sysroot\n")
            .respond(&sysroot_ver_cmd, 0, FAKE_CLIPPY_VERSION)
            .respond(&sysroot_help_cmd, 0, FAKE_CLIPPY_HELP)
            .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
            .respond("cargo clippy --message-format=json", 0, &clean_stream);
        let cfg = ToolsConfig {
            format: FormatConfig { enabled: false },
            clippy: ClippyConfig { enabled: true },
            targets: TargetRequest {
                locked: Some(false),
                ..TargetRequest::default()
            },
            rules: RuleSelection {
                required_rules: vec![RequiredRule {
                    id: "clippy::map_identity".to_owned(),
                    level: RuleLevel::Deny,
                }],
                active_rules: BTreeMap::new(),
                extra_args: flags.into_iter().map(str::to_owned).collect(),
            },
        };
        let res = check_tools_with_runner(Path::new("."), &cfg, &shadowed_runner);
        assert_eq!(res.outcome(), expected_outcome);
        assert_eq!(res.exit_code(), expected_code);
        assert!(
            !shadowed_runner
                .calls
                .borrow()
                .iter()
                .any(|call| call == "clippy-driver -W help")
        );
        let help_queries = shadowed_runner
            .calls
            .borrow()
            .iter()
            .filter(|call| call.ends_with(" -W help"))
            .count();
        assert_eq!(help_queries, 1);
    }

    // 2. Even if both sysroot and first PATH entry have the same version `0.1.101` with a different
    // commit (`aaaaaaaaaa`), `load_lint_catalog_with_paths` rejects both without running `-W help`
    // on them and binds to the secondary PATH directory whose version AND commit match.
    let shadow_sysroot_bin = Path::new("/shadow/sysroot").join("bin").join(exe);
    let shadow_path_dir = PathBuf::from("/shadow/path/bin");
    let active_path_dir = PathBuf::from("/active/path/bin");
    let shadow_path_bin = shadow_path_dir.join(exe);
    let active_path_bin = active_path_dir.join(exe);

    let multi_path_runner = FakeCommandRunner::new()
        .respond("rustc --print sysroot", 0, "/shadow/sysroot\n")
        .respond(
            &format!("{} --version", shadow_sysroot_bin.to_string_lossy()),
            0,
            "clippy 0.1.101 (aaaaaaaaaa 2026-11-25)",
        )
        .respond(
            "clippy-driver --version",
            0,
            "clippy 0.1.101 (aaaaaaaaaa 2026-11-25)",
        )
        .respond(
            &format!("{} --version", shadow_path_bin.to_string_lossy()),
            0,
            "clippy 0.1.101 (aaaaaaaaaa 2026-11-25)",
        )
        .respond(
            &format!("{} --version", active_path_bin.to_string_lossy()),
            0,
            FAKE_CLIPPY_VERSION,
        )
        .respond(
            &format!("{} -W help", active_path_bin.to_string_lossy()),
            0,
            FAKE_CLIPPY_HELP,
        );
    let bound_cat = load_lint_catalog_with_paths(
        Path::new("."),
        FAKE_CLIPPY_VERSION,
        &[shadow_path_dir, active_path_dir],
        &multi_path_runner,
    )
    .expect("must bind to secondary PATH driver with matching version and commit");
    assert_eq!(
        bound_cat.group_contains("clippy::complexity", "clippy::map_identity"),
        Some(true)
    );
    let multi_help_calls = multi_path_runner
        .calls
        .borrow()
        .iter()
        .filter(|call| call.ends_with(" -W help"))
        .count();
    assert_eq!(multi_help_calls, 1);

    // 3. Deliberate version mismatch, commit-only mismatch, or missing commit metadata fails closed
    // (`Incomplete`, exit 2, `ToolCoverage`) and caches the single probe across multiple required rules.
    for (cargo_ver, driver_ver, expected_snippet) in [
        (
            FAKE_CLIPPY_VERSION,
            "clippy 0.1.100 (20ddd01716 2026-11-25)",
            "does not match active `cargo clippy`",
        ),
        (
            FAKE_CLIPPY_VERSION,
            "clippy 0.1.101 (9999999999 2026-11-25)",
            "does not match active `cargo clippy`",
        ),
        (
            FAKE_CLIPPY_VERSION,
            "clippy 0.1.101",
            "missing commit hash metadata",
        ),
        (
            "clippy 0.1.101",
            FAKE_CLIPPY_VERSION,
            "could not verify active `cargo clippy` version",
        ),
    ] {
        let mismatch_runner = FakeCommandRunner::new()
            .respond("cargo clippy --version", 0, cargo_ver)
            .respond("clippy-driver --version", 0, driver_ver)
            .respond("clippy-driver -W help", 0, FAKE_CLIPPY_HELP)
            .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
            .respond("cargo clippy --message-format=json", 0, &clean_stream);
        let multi_rule_cfg = ToolsConfig {
            format: FormatConfig { enabled: false },
            clippy: ClippyConfig { enabled: true },
            targets: TargetRequest {
                locked: Some(false),
                ..TargetRequest::default()
            },
            rules: RuleSelection {
                required_rules: vec![
                    RequiredRule {
                        id: "clippy::map_identity".to_owned(),
                        level: RuleLevel::Deny,
                    },
                    RequiredRule {
                        id: "clippy::needless_return".to_owned(),
                        level: RuleLevel::Deny,
                    },
                ],
                active_rules: BTreeMap::new(),
                extra_args: vec![
                    "-Dclippy::map_identity".to_owned(),
                    "-Dclippy::needless_return".to_owned(),
                ],
            },
        };
        let res = check_tools_with_runner(Path::new("."), &multi_rule_cfg, &mismatch_runner);
        assert_eq!(res.outcome(), CheckOutcome::Incomplete);
        assert_eq!(res.exit_code(), 2);
        assert!(res.report().diagnostics().iter().any(|item| {
            item.error_kind() == Some(CheckErrorKind::ToolCoverage)
                && item.message().contains(expected_snippet)
        }));
        assert!(
            !mismatch_runner
                .calls
                .borrow()
                .iter()
                .any(|call| call.ends_with(" -W help")),
            "mismatched driver must never have `-W help` queried"
        );
        let driver_ver_calls = mismatch_runner
            .calls
            .borrow()
            .iter()
            .filter(|call| call.as_str() == "clippy-driver --version")
            .count();
        assert!(
            driver_ver_calls <= 1,
            "catalog failure must be cached across required rules"
        );
    }

    // 4. Multi-target (lib + feature-gated example) and multi-rule execution queries `-W help`
    // and `cargo clippy --version` strictly once for the entire run.
    let multi_target_runner = FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, FAKE_CLIPPY_VERSION)
        .respond("rustc --print sysroot", 0, "/active/sysroot\n")
        .respond(&sysroot_ver_cmd, 0, FAKE_CLIPPY_VERSION)
        .respond(&sysroot_help_cmd, 0, FAKE_CLIPPY_HELP)
        .respond("cargo metadata", 0, LIB_AND_EXAMPLE_METADATA)
        .respond(
            "cargo clippy --message-format=json --package demo --lib --features extra",
            0,
            &format!("{LIB_EXTRA_ARTIFACT}\n{BUILD_OK}\n"),
        )
        .respond(
            "cargo clippy --message-format=json --package demo --example feature_demo --features extra",
            0,
            &format!("{EXAMPLE_ARTIFACT}\n{BUILD_OK}\n"),
        );
    let multi_target_cfg = ToolsConfig {
        format: FormatConfig { enabled: false },
        clippy: ClippyConfig { enabled: true },
        targets: TargetRequest {
            features: BTreeSet::from(["extra".to_owned()]),
            locked: Some(false),
            ..TargetRequest::default()
        },
        rules: RuleSelection {
            required_rules: vec![
                RequiredRule {
                    id: "clippy::map_identity".to_owned(),
                    level: RuleLevel::Deny,
                },
                RequiredRule {
                    id: "clippy::needless_return".to_owned(),
                    level: RuleLevel::Deny,
                },
            ],
            active_rules: BTreeMap::new(),
            extra_args: vec![
                "-Dclippy::map_identity".to_owned(),
                "-Dclippy::needless_return".to_owned(),
                "-Aclippy::cargo".to_owned(),
            ],
        },
    };
    let multi_ok = check_tools_with_runner(Path::new("."), &multi_target_cfg, &multi_target_runner);
    assert_eq!(multi_ok.outcome(), CheckOutcome::Passed);
    assert_eq!(multi_ok.exit_code(), 0);
    let calls = multi_target_runner.calls.borrow();
    assert_eq!(
        calls
            .iter()
            .filter(|call| call.as_str() == "cargo clippy --version")
            .count(),
        1
    );
    assert_eq!(
        calls
            .iter()
            .filter(|call| call.ends_with(" -W help"))
            .count(),
        1
    );
}
