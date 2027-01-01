// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::path::Path;

use ruvek::check::{CheckErrorKind, CheckOutcome, CheckReport, check};

use super::{BYPASS, Project, command, stderr, stdout};

fn sdk_text(report: &CheckReport) -> String {
    let mut bytes = Vec::new();
    report.write_text(&mut bytes).unwrap();
    String::from_utf8(bytes).unwrap()
}

fn sdk_json(report: &CheckReport) -> String {
    let mut bytes = Vec::new();
    report.write_json(&mut bytes).unwrap();
    String::from_utf8(bytes).unwrap()
}

fn assert_cli_formats(project: &Project, report: &CheckReport, code: i32) {
    for (format, expected) in [("text", sdk_text(report)), ("json", sdk_json(report))] {
        let output = command()
            .arg(&project.0)
            .args(["--format", format])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code));
        assert_eq!(stderr(&output), "");
        assert_eq!(stdout(&output), expected);
    }
    let shorthand = command().arg("--json").arg(&project.0).output().unwrap();
    assert_eq!(shorthand.status.code(), Some(code));
    assert_eq!(stderr(&shorthand), "");
    assert_eq!(stdout(&shorthand), sdk_json(report));
}

#[test]
fn cli_and_sdk_share_versioned_evidence_and_required_errors() {
    let project = Project::new();
    project.write("clean.rs", "fn main() {}\n");
    let clean = check(&project.0);
    assert_cli_formats(&project, &clean, 0);
    assert!(clean.is_complete());
    assert_eq!(clean.schema_version(), 1);
    assert_eq!(clean.scope(), ".");
    assert_eq!(clean.revision(), None);
    assert_eq!(clean.tool(), "ruvek");
    assert_eq!(clean.tool_version(), env!("CARGO_PKG_VERSION"));
    assert_eq!(clean.outcome(), CheckOutcome::Passed);
    assert_eq!(
        sdk_json(&clean),
        concat!(
            "{\"schema_version\":1,\"scope\":\".\",\"revision\":\"unavailable\",",
            "\"tool\":{\"name\":\"ruvek\",\"version\":\"",
            env!("CARGO_PKG_VERSION"),
            "\"},",
            "\"outcome\":\"passed\",\"complete\":true,\"coverage\":{\"selected\":1,",
            "\"examined\":1,\"read_errors\":0,\"parse_errors\":0,\"discovery_errors\":0},",
            "\"diagnostics\":[]}\n"
        )
    );

    project.write("a.rs", BYPASS);
    let violation = check(&project.0);
    assert_cli_formats(&project, &violation, 1);
    assert!(violation.is_complete());
    assert_eq!(violation.outcome(), CheckOutcome::Violation);

    project.write("z.rs", "fn broken(\n");
    let incomplete = check(&project.0);
    assert_cli_formats(&project, &incomplete, 2);
    assert_eq!(project.check().status.code(), Some(2));
    assert_eq!(incomplete.outcome(), CheckOutcome::Incomplete);
    assert!(!incomplete.is_complete());
    let coverage = incomplete.coverage();
    assert_eq!(coverage.selected(), 3);
    assert_eq!(coverage.examined(), 2);
    assert_eq!(coverage.read_errors(), 0);
    assert_eq!(coverage.parse_errors(), 1);
    assert_eq!(coverage.discovery_errors(), 0);
    let [finding, error] = incomplete.diagnostics() else {
        panic!("expected a violation and a required parse error");
    };
    assert!(finding.is_violation());
    assert_eq!(finding.id(), "test-conditional-assertion");
    assert_eq!(finding.rule(), finding.id());
    assert_eq!(finding.location().path(), Path::new("a.rs"));
    assert_eq!(finding.location().position(), Some((3, 4)));
    assert_eq!(finding.excerpt().unwrap().text(), "fn subject() {");
    assert_eq!(
        finding.action(),
        "Verify an outcome on every successful path."
    );
    assert_eq!(error.id(), "check-parse-error");
    assert_eq!(error.error_kind(), Some(CheckErrorKind::Parse));
    assert_eq!(error.location().path(), Path::new("z.rs"));
    assert_eq!(error.action(), "Fix the Rust syntax and retry.");

    let json = sdk_json(&incomplete);
    for evidence in [
        r#""outcome":"incomplete","complete":false"#,
        r#""selected":3,"examined":2,"read_errors":0,"parse_errors":1,"discovery_errors":0"#,
        r#""id":"test-conditional-assertion","rule":"test-conditional-assertion","status":"violation""#,
        r#""id":"check-parse-error","rule":"test-conditional-assertion","status":"incomplete""#,
        r#""action":"Fix the Rust syntax and retry.","error_category":"parse""#,
    ] {
        assert!(json.contains(evidence), "{json}");
    }
    let text = sdk_text(&incomplete);
    for evidence in [
        "Check report v1 — incomplete",
        "Scope: .",
        "Revision: unavailable",
        concat!("Tool: ruvek ", env!("CARGO_PKG_VERSION")),
        "Complete: false",
        "Coverage: 3 selected, 2 examined, 0 read errors, 1 parse errors, 0 discovery errors",
        "  id: test-conditional-assertion",
        "  id: check-parse-error",
        "  error: parse",
        "  action: Fix the Rust syntax and retry.",
    ] {
        assert!(text.contains(evidence), "{text}");
    }

    project.write("a.rs", "fn edited() {}\n");
    assert_eq!(sdk_json(&incomplete), json);
    assert_eq!(sdk_text(&incomplete), text);

    std::fs::remove_file(project.0.join("z.rs")).unwrap();
    std::fs::remove_file(project.0.join("a.rs")).unwrap();
    assert_cli_formats(&project, &clean, 0);
    assert_eq!(sdk_json(&clean), sdk_json(&check(&project.0)));
}

#[test]
fn report_keeps_relative_paths_and_categories_for_unavailable_inputs() {
    let project = Project::new();
    let missing = check(&project.0.join("missing"));
    assert_eq!(missing.coverage().discovery_errors(), 1);
    let error = &missing.diagnostics()[0];
    assert_eq!(error.location().path(), Path::new("."));
    assert_eq!(error.error_kind(), Some(CheckErrorKind::Discovery));
    assert!(error.excerpt().is_none());

    let empty = check(&project.0);
    assert_cli_formats(&project, &empty, 2);
    assert_eq!(
        empty.diagnostics()[0].error_kind(),
        Some(CheckErrorKind::Empty)
    );
    assert_eq!(empty.coverage().selected(), 0);

    project.write("unreadable.rs", [0xff]);
    let unreadable = check(&project.0);
    assert_cli_formats(&project, &unreadable, 2);
    assert_eq!(unreadable.coverage().selected(), 1);
    assert_eq!(unreadable.coverage().read_errors(), 1);
    let error = &unreadable.diagnostics()[0];
    assert_eq!(error.location().position(), None);
    assert_eq!(error.error_kind(), Some(CheckErrorKind::Read));
}

#[test]
fn conflicting_or_unknown_formats_fail_before_scanning() {
    for flags in [
        &["--format", "text", "--json"][..],
        &["--json", "--format", "json"],
        &["--json", "--json"],
        &["--format", "xml"],
        &["--format"],
    ] {
        let output = command().args(flags).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{flags:?}");
        assert_eq!(stdout(&output), "");
        assert!(stderr(&output).starts_with("Usage: ruvek check"));
    }
}
