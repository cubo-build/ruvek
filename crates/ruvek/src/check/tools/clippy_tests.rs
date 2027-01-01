use std::path::Path;

use super::scan_clippy;
use crate::tools::runner_fake::FakeCommandRunner;

const CHECK: &str = "cargo clippy --message-format=json";
const WARNING: &str = include_str!("../../../../tests/fixtures/clippy/warning.jsonl");
const DENIED: &str = include_str!("../../../../tests/fixtures/clippy/denied.jsonl");
const SUMMARY: &str = include_str!("../../../../tests/fixtures/clippy/denied.stderr");
const METADATA: &str = include_str!("../../../../tests/fixtures/clippy/metadata.json");
const FINISHED: &str = r#"{"reason":"build-finished","success":true}"#;

fn installed() -> FakeCommandRunner {
    FakeCommandRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, METADATA)
}

#[test]
fn complete_cargo_streams_keep_project_severity_and_primary_location() {
    let mixed = SUMMARY.replace("previous error", "previous error; 1 warning emitted");
    for (status, stdout, stderr, level) in [
        (0, WARNING, "", "warning"),
        (101, DENIED, SUMMARY, "error"),
        (101, DENIED, mixed.as_str(), "error"),
    ] {
        let runner = installed().output(CHECK, Some(status), stdout, stderr);
        let findings = scan_clippy(Path::new("."), &runner, &crate::test_host())
            .unwrap()
            .findings;
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(
            findings[0].to_string(),
            format!(
                "src/lib.rs:2:5: {level}[clippy::needless_return]: unneeded `return` statement"
            )
        );
    }
}

#[test]
fn cargo_lints_without_source_spans_use_the_manifest() {
    let lint = r#"{"reason":"compiler-message","manifest_path":"/workspace/Cargo.toml","message":{"message":"package `demo` is missing `description` metadata","code":{"code":"clippy::cargo_common_metadata"},"level":"warning","spans":[]}}"#;
    let runner = installed().respond(CHECK, 0, &format!("{lint}\n{FINISHED}\n"));
    let findings = scan_clippy(Path::new("/workspace"), &runner, &crate::test_host())
        .unwrap()
        .findings;
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].to_string(),
        "Cargo.toml:1:1: warning[clippy::cargo_common_metadata]: package `demo` is missing `description` metadata"
    );
}

#[test]
fn invalid_and_truncated_streams_fail_closed() {
    let truncated = WARNING.lines().next().unwrap();
    for (stream, reason) in [
        ("not JSON", "invalid JSON at byte"),
        ("{}", "Cargo JSON record has no `reason`"),
        (truncated, "did not report a successful build"),
    ] {
        let runner = installed().respond(CHECK, 0, stream);
        let failure = scan_clippy(Path::new("."), &runner, &crate::test_host())
            .unwrap_err()
            .to_string();
        assert!(failure.contains(reason), "{failure}");
    }
}

#[test]
fn crashes_fail_even_if_clippy_reported_a_denied_lint_first() {
    let signaled = installed().signaled(CHECK, DENIED);
    let failure = scan_clippy(Path::new("."), &signaled, &crate::test_host())
        .unwrap_err()
        .to_string();
    assert!(failure.contains("terminated by a signal"), "{failure}");

    let stderr = format!(
        "{SUMMARY}error: could not compile `clippy_probe` (bin)\n\nCaused by:\n  process didn't exit successfully (signal: 9, SIGKILL)\n"
    );
    let crashed = installed().output(CHECK, Some(101), DENIED, &stderr);
    let failure = scan_clippy(Path::new("."), &crashed, &crate::test_host())
        .unwrap_err()
        .to_string();
    assert!(failure.contains("signal: 9, SIGKILL"), "{failure}");

    let ice = r#"{"reason":"compiler-message","message":{"message":"compiler panicked","level":"error: internal compiler error"}}"#;
    let crashed = installed().output(CHECK, Some(101), &format!("{ice}\n{DENIED}"), SUMMARY);
    let failure = scan_clippy(Path::new("."), &crashed, &crate::test_host())
        .unwrap_err()
        .to_string();
    assert!(failure.contains("compiler panicked"), "{failure}");
}

#[test]
fn rust_compiler_errors_cannot_be_accepted_as_debt() {
    let error = r#"{"reason":"compiler-message","message":{"message":"cannot find value `missing` in this scope","code":{"code":"E0425"},"level":"error","spans":[]}}"#;
    let runner = installed().output(CHECK, Some(101), &format!("{error}\n{DENIED}"), SUMMARY);
    let failure = scan_clippy(Path::new("."), &runner, &crate::test_host())
        .unwrap_err()
        .to_string();
    assert!(failure.contains("cannot find value `missing`"), "{failure}");
}

#[test]
fn missing_clippy_has_an_installation_error() {
    let runner = FakeCommandRunner::new().missing("cargo clippy --version");
    let failure = scan_clippy(Path::new("."), &runner, &crate::test_host())
        .unwrap_err()
        .to_string();
    assert!(
        failure.contains("install the Clippy component"),
        "{failure}"
    );
}
