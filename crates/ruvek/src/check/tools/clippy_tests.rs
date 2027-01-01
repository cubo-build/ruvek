// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Adapted Clippy ingestion and failure-mode tests transported from W05.

use std::path::Path;

use super::runner::fake::FakeCommandRunner;
use super::{
    ClippyConfig, DiagnosticLevel, FormatConfig, ToolId, ToolStatus, ToolsConfig,
    check_tools_with_runner,
};
use crate::check::{CheckErrorKind, CheckOutcome};

const CHECK: &str = "cargo clippy --message-format=json";
const SUMMARY: &str = include_str!("fixtures/denied.stderr");
const FINISHED: &str = r#"{"reason":"build-finished","success":true}"#;

const METADATA: &str = r#"{
  "workspace_root": ".",
  "workspace_members": ["clippy_probe 0.1.0"],
  "packages": [
    {
      "id": "clippy_probe 0.1.0",
      "name": "clippy_probe",
      "manifest_path": "Cargo.toml",
      "targets": [
        {"name": "clippy_probe", "kind": ["lib"]}
      ]
    }
  ]
}"#;

const WARNING: &str = concat!(
    r#"{"reason":"compiler-message","package_id":"clippy_probe 0.1.0","manifest_path":"/workspace/Cargo.toml","target":{"kind":["lib"],"name":"clippy_probe"},"message":{"message":"unneeded `return` statement","code":{"code":"clippy::needless_return","explanation":null},"level":"warning","spans":[{"file_name":"src/lib.rs","line_start":2,"column_start":5,"byte_start":27,"byte_end":35,"is_primary":true}]}}"#,
    "\n",
    r#"{"reason":"compiler-artifact","package_id":"clippy_probe 0.1.0","target":{"kind":["lib"],"name":"clippy_probe"}}"#,
    "\n",
    r#"{"reason":"compiler-message","package_id":"clippy_probe 0.1.0","manifest_path":"/workspace/Cargo.toml","target":{"kind":["lib"],"name":"clippy_probe"},"message":{"message":"unneeded `return` statement","code":{"code":"clippy::needless_return","explanation":null},"level":"warning","spans":[{"file_name":"src/lib.rs","line_start":2,"column_start":5,"byte_start":27,"byte_end":35,"is_primary":true}]}}"#,
    "\n",
    r#"{"reason":"build-finished","success":true}"#,
    "\n",
);

const DENIED: &str = concat!(
    r#"{"reason":"compiler-message","package_id":"clippy_probe 0.1.0","manifest_path":"/workspace/Cargo.toml","target":{"kind":["lib"],"name":"clippy_probe"},"message":{"message":"unneeded `return` statement","code":{"code":"clippy::needless_return","explanation":null},"level":"error","spans":[{"file_name":"src/lib.rs","line_start":2,"column_start":5,"byte_start":27,"byte_end":35,"is_primary":true}]}}"#,
    "\n",
    r#"{"reason":"compiler-message","package_id":"clippy_probe 0.1.0","manifest_path":"/workspace/Cargo.toml","target":{"kind":["lib"],"name":"clippy_probe"},"message":{"message":"unneeded `return` statement","code":{"code":"clippy::needless_return","explanation":null},"level":"error","spans":[{"file_name":"src/lib.rs","line_start":2,"column_start":5,"byte_start":27,"byte_end":35,"is_primary":true}]}}"#,
    "\n",
    r#"{"reason":"build-finished","success":false}"#,
    "\n",
);

fn clippy_only() -> ToolsConfig {
    ToolsConfig {
        format: FormatConfig { enabled: false },
        clippy: ClippyConfig { enabled: true },
        ..ToolsConfig::default()
    }
}

fn installed() -> FakeCommandRunner {
    FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, METADATA)
}

#[test]
fn complete_cargo_streams_keep_project_severity_and_primary_location() {
    let mixed = SUMMARY.replace("previous error", "previous error; 1 warning emitted");
    for (status, stdout, stderr, level, expected_outcome) in [
        (
            0,
            WARNING,
            "",
            DiagnosticLevel::Warning,
            CheckOutcome::Passed,
        ),
        (
            101,
            DENIED,
            SUMMARY,
            DiagnosticLevel::Error,
            CheckOutcome::Violation,
        ),
        (
            101,
            DENIED,
            mixed.as_str(),
            DiagnosticLevel::Error,
            CheckOutcome::Violation,
        ),
        (
            1,
            DENIED,
            "",
            DiagnosticLevel::Error,
            CheckOutcome::Violation,
        ),
    ] {
        let runner = installed().output(CHECK, Some(status), stdout, stderr);
        let result = check_tools_with_runner(Path::new("."), &clippy_only(), &runner);
        assert_eq!(result.outcome(), expected_outcome);
        let clippy = result
            .tools()
            .iter()
            .find(|tool| tool.tool == ToolId::Clippy)
            .unwrap();
        assert_eq!(clippy.diagnostics.len(), 1, "{:?}", clippy.diagnostics);
        let diag = &clippy.diagnostics[0];
        assert_eq!(diag.rule, "clippy::needless_return");
        assert_eq!(diag.level, level);
        assert_eq!(diag.path, Path::new("src/lib.rs"));
        assert_eq!(diag.line, Some(2));
        assert_eq!(diag.column, Some(5));
        assert_eq!(diag.message, "unneeded `return` statement");
    }
}

#[test]
fn cargo_lints_without_source_spans_use_the_manifest() {
    let lint = r#"{"reason":"compiler-message","package_id":"clippy_probe 0.1.0","manifest_path":"/workspace/Cargo.toml","target":{"kind":["lib"],"name":"clippy_probe"},"message":{"message":"package `demo` is missing `description` metadata","code":{"code":"clippy::cargo_common_metadata"},"level":"warning","spans":[]}}"#;
    let artifact = r#"{"reason":"compiler-artifact","package_id":"clippy_probe 0.1.0","target":{"kind":["lib"],"name":"clippy_probe"}}"#;
    let runner = installed().respond(CHECK, 0, &format!("{lint}\n{artifact}\n{FINISHED}\n"));
    let result = check_tools_with_runner(Path::new("/workspace"), &clippy_only(), &runner);
    assert_eq!(result.outcome(), CheckOutcome::Passed);
    let clippy = result
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Clippy)
        .unwrap();
    assert_eq!(clippy.diagnostics.len(), 1);
    let diag = &clippy.diagnostics[0];
    assert_eq!(diag.rule, "clippy::cargo_common_metadata");
    assert_eq!(diag.path, Path::new("Cargo.toml"));
    assert_eq!(diag.line, Some(1));
    assert_eq!(diag.column, Some(1));
}

#[test]
fn invalid_and_truncated_streams_fail_closed() {
    let truncated = WARNING.lines().next().unwrap();
    for (stream, reason) in [
        ("not JSON", "invalid JSON at byte"),
        ("{}", "Cargo JSON record has no `reason`"),
        (truncated, "build-finished"),
    ] {
        let runner = installed().respond(CHECK, 0, stream);
        let result = check_tools_with_runner(Path::new("."), &clippy_only(), &runner);
        assert_eq!(result.outcome(), CheckOutcome::Incomplete);
        assert_eq!(result.exit_code(), 2);
        assert!(
            result
                .report()
                .diagnostics()
                .iter()
                .any(|item| item.message().contains(reason)),
            "{:?}",
            result.report().diagnostics()
        );
    }
}

#[test]
fn crashes_fail_even_if_clippy_reported_a_denied_lint_first() {
    let signaled = installed().signaled(CHECK, DENIED);
    let result = check_tools_with_runner(Path::new("."), &clippy_only(), &signaled);
    assert_eq!(result.outcome(), CheckOutcome::Incomplete);
    assert_eq!(result.exit_code(), 2);
    assert!(
        result
            .report()
            .diagnostics()
            .iter()
            .any(|item| item.is_violation() && item.rule() == "clippy::needless_return")
    );
    assert!(
        result
            .report()
            .diagnostics()
            .iter()
            .any(|item| item.message().contains("terminated by a signal"))
    );

    let stderr = format!(
        "{SUMMARY}error: could not compile `clippy_probe` (bin)\n\nCaused by:\n  process didn't exit successfully (signal: 9, SIGKILL)\n"
    );
    let crashed = installed().output(CHECK, Some(101), DENIED, &stderr);
    let result = check_tools_with_runner(Path::new("."), &clippy_only(), &crashed);
    assert_eq!(result.outcome(), CheckOutcome::Incomplete);
    assert!(
        result
            .report()
            .diagnostics()
            .iter()
            .any(|item| item.message().contains("signal: 9, SIGKILL"))
    );

    let ice = r#"{"reason":"compiler-message","message":{"message":"compiler panicked","level":"error: internal compiler error"}}"#;
    let crashed = installed().output(CHECK, Some(101), &format!("{ice}\n{DENIED}"), SUMMARY);
    let result = check_tools_with_runner(Path::new("."), &clippy_only(), &crashed);
    assert_eq!(result.outcome(), CheckOutcome::Incomplete);
    assert!(
        result
            .report()
            .diagnostics()
            .iter()
            .any(|item| item.message().contains("compiler panicked"))
    );
}

#[test]
fn rust_compiler_errors_cannot_be_accepted_as_debt() {
    let error = r#"{"reason":"compiler-message","message":{"message":"cannot find value `missing` in this scope","code":{"code":"E0425"},"level":"error","spans":[]}}"#;
    let runner = installed().output(CHECK, Some(101), &format!("{error}\n{DENIED}"), SUMMARY);
    let result = check_tools_with_runner(Path::new("."), &clippy_only(), &runner);
    assert_eq!(result.outcome(), CheckOutcome::Incomplete);
    assert_eq!(result.exit_code(), 2);
    assert!(
        result
            .report()
            .diagnostics()
            .iter()
            .any(|item| item.message().contains("cannot find value `missing`"))
    );
    assert!(
        result
            .report()
            .diagnostics()
            .iter()
            .any(|item| item.is_violation() && item.rule() == "clippy::needless_return")
    );
}

#[test]
fn missing_clippy_has_an_installation_error() {
    let runner = FakeCommandRunner::new().missing("cargo clippy --version");
    let result = check_tools_with_runner(Path::new("."), &clippy_only(), &runner);
    assert_eq!(result.outcome(), CheckOutcome::Incomplete);
    assert_eq!(result.exit_code(), 2);
    let clippy = result
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Clippy)
        .unwrap();
    assert_eq!(clippy.status, ToolStatus::Incomplete);
    assert!(
        result
            .report()
            .diagnostics()
            .iter()
            .any(|item| item.error_kind() == Some(CheckErrorKind::ToolMissing))
    );
}
