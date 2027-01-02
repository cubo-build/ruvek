// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! End-to-end disposable workspace tests for `ruvek::check::tools` executed by CI.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use ruvek::check::tools::{
    ClippyConfig, FormatConfig, RequiredRule, RuleLevel, RuleSelection, TargetRequest, ToolId,
    ToolStatus, ToolsConfig, check_tools,
};
use ruvek::check::{CheckErrorKind, CheckOutcome, CheckReport};

fn sanitized_diagnostics_preview(report: &CheckReport) -> String {
    const MAX_CHARS: usize = 240;
    let joined = report
        .diagnostics()
        .iter()
        .map(|item| format!("[{}] {}", item.id(), item.message()))
        .collect::<Vec<_>>()
        .join(" | ");
    let mut out = String::new();
    for (count, ch) in joined.chars().enumerate() {
        if count >= MAX_CHARS {
            out.push_str("...");
            break;
        }
        for escaped in ch.escape_default() {
            out.push(escaped);
        }
    }
    out
}

struct DisposableWorkspace(PathBuf);

impl DisposableWorkspace {
    fn new(label: &str) -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static NEXT: AtomicUsize = AtomicUsize::new(0);
        #[cfg(windows)]
        let temp = std::env::temp_dir();
        #[cfg(not(windows))]
        let temp = std::env::temp_dir().canonicalize().unwrap();
        loop {
            let path = temp.join(format!(
                "ruvek-tools-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("could not create disposable workspace: {error}"),
            }
        }
    }

    fn write(&self, rel: &str, contents: &str) {
        let path = self.0.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for DisposableWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn seed_lockfileless_workspace(ws: &DisposableWorkspace) {
    ws.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/alpha", "crates/beta"]
resolver = "3"
"#,
    );
    ws.write(
        "crates/alpha/Cargo.toml",
        r#"[package]
name = "alpha"
version = "0.1.0"
edition = "2024"

[features]
extra = []

[[example]]
name = "gated"
required-features = ["extra"]
"#,
    );
    ws.write(
        "crates/alpha/src/lib.rs",
        "pub fn value() -> usize {\n    42\n}\n",
    );
    ws.write(
        "crates/alpha/examples/gated.rs",
        "fn main() {\n    let _ = alpha::value();\n}\n",
    );
    ws.write(
        "crates/beta/Cargo.toml",
        r#"[package]
name = "beta"
version = "0.1.0"
edition = "2024"
"#,
    );
    ws.write(
        "crates/beta/src/lib.rs",
        "pub fn greet() -> &'static str {\n    \"ok\"\n}\n",
    );
}

#[test]
fn real_disposable_workspace_without_lockfile_is_repeatable_and_isolates_rules() {
    let ws = DisposableWorkspace::new("real");
    seed_lockfileless_workspace(&ws);
    assert!(!ws.path().join("Cargo.lock").exists());

    // 1. Disabled tools never start and are distinct from clean checked targets.
    let disabled_cfg = ToolsConfig {
        format: FormatConfig { enabled: false },
        clippy: ClippyConfig { enabled: false },
        ..ToolsConfig::default()
    };
    let disabled = check_tools(ws.path(), &disabled_cfg);
    assert_eq!(disabled.outcome(), CheckOutcome::Passed);
    assert_eq!(disabled.exit_code(), 0);
    let mut disabled_summary = Vec::new();
    let mut err_buf = Vec::new();
    disabled
        .report()
        .write_summary(ws.path(), &mut disabled_summary, &mut err_buf)
        .unwrap();
    assert_eq!(
        String::from_utf8(disabled_summary).unwrap(),
        concat!(
            "passed [check-tools] — all Cargo quality tools disabled (0 targets checked)\n",
            "  tool rustfmt: disabled (invocations: 0, targets: 0/0 checked, 0 missing)\n",
            "  tool clippy: disabled (invocations: 0, targets: 0/0 checked, 0 missing)\n",
        )
    );

    // 2. Clean control: library + feature-gated example both covered and repeatable without Cargo.lock.
    let control_cfg = ToolsConfig {
        format: FormatConfig { enabled: true },
        clippy: ClippyConfig { enabled: true },
        targets: TargetRequest {
            features: BTreeSet::from(["extra".to_owned()]),
            ..TargetRequest::default()
        },
        rules: RuleSelection::default(),
    };
    let first = check_tools(ws.path(), &control_cfg);
    assert_eq!(first.outcome(), CheckOutcome::Passed, "{first:?}");
    assert_eq!(first.exit_code(), 0);
    let clippy = first
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Clippy)
        .unwrap();
    assert!(clippy.coverage.is_complete());
    let checked_names: BTreeSet<&str> = clippy
        .coverage
        .checked
        .iter()
        .map(|target| target.name.as_str())
        .collect();
    assert!(checked_names.contains("alpha"), "{checked_names:?}");
    assert!(checked_names.contains("gated"), "{checked_names:?}");
    assert!(checked_names.contains("beta"), "{checked_names:?}");

    let mut first_json = Vec::new();
    first.report().write_json(&mut first_json).unwrap();
    let _ = fs::remove_file(ws.path().join("Cargo.lock"));
    let second = check_tools(ws.path(), &control_cfg);
    let mut second_json = Vec::new();
    second.report().write_json(&mut second_json).unwrap();
    assert_eq!(first_json, second_json);

    // 3. Real rustfmt diff regression (isolated formatting violation).
    ws.write(
        "crates/beta/src/lib.rs",
        "pub fn greet()->&'static str{\"ok\"}\n",
    );
    let fmt_only = ToolsConfig {
        format: FormatConfig { enabled: true },
        clippy: ClippyConfig { enabled: false },
        ..ToolsConfig::default()
    };
    let fmt_violation = check_tools(ws.path(), &fmt_only);
    assert_eq!(
        fmt_violation.outcome(),
        CheckOutcome::Violation,
        "diagnostics={}",
        sanitized_diagnostics_preview(fmt_violation.report())
    );
    assert_eq!(fmt_violation.exit_code(), 1);
    assert!(fmt_violation.report().diagnostics().iter().any(|item| {
        item.is_violation()
            && item.rule() == "rustfmt::format"
            && item.location().path() == Path::new("crates/beta/src/lib.rs")
            && item.location().position() == Some((1, 1))
    }));
    let mut fmt_json = Vec::new();
    fmt_violation.report().write_json(&mut fmt_json).unwrap();
    let fmt_json = String::from_utf8(fmt_json).unwrap();
    assert!(
        fmt_json.contains(
            r#""location":{"path":"crates/beta/src/lib.rs","position":{"line":1,"column":1,"byte_start":null,"byte_end":null}}"#
        ),
        "{fmt_json}"
    );

    // 3b. Requesting only `alpha` via `target_names` does not run `--all` or report `beta`'s diff.
    let fmt_alpha_only = ToolsConfig {
        format: FormatConfig { enabled: true },
        clippy: ClippyConfig { enabled: false },
        targets: TargetRequest {
            target_names: BTreeSet::from(["alpha".to_owned()]),
            ..TargetRequest::default()
        },
        rules: RuleSelection::default(),
    };
    let fmt_alpha_clean = check_tools(ws.path(), &fmt_alpha_only);
    assert_eq!(
        fmt_alpha_clean.outcome(),
        CheckOutcome::Passed,
        "diagnostics={}",
        sanitized_diagnostics_preview(fmt_alpha_clean.report())
    );
    assert_eq!(fmt_alpha_clean.exit_code(), 0);

    // 4. Real rustfmt simultaneous diff + syntax error -> Incomplete (exit 2) preserving diff.
    ws.write("crates/alpha/src/lib.rs", "pub fn value()->usize{42}\n");
    ws.write("crates/beta/src/lib.rs", "pub fn broken(\n");
    let fmt_incomplete = check_tools(ws.path(), &fmt_only);
    assert_eq!(
        fmt_incomplete.outcome(),
        CheckOutcome::Incomplete,
        "diagnostics={}",
        sanitized_diagnostics_preview(fmt_incomplete.report())
    );
    assert_eq!(fmt_incomplete.exit_code(), 2);
    let fmt_summary = fmt_incomplete
        .tools()
        .iter()
        .find(|tool| tool.tool == ToolId::Rustfmt)
        .unwrap();
    assert_eq!(fmt_summary.status, ToolStatus::Incomplete);
    assert!(fmt_summary.coverage.checked.is_empty());
    assert!(fmt_incomplete.report().diagnostics().iter().any(|item| {
        item.is_violation()
            && item.rule() == "rustfmt::format"
            && item.location().path() == Path::new("crates/alpha/src/lib.rs")
    }));
    assert!(
        fmt_incomplete
            .report()
            .diagnostics()
            .iter()
            .any(|item| item.error_kind() == Some(CheckErrorKind::ToolExecution))
    );

    // 5. Restore clean formatting and isolate a single denied Clippy rule.
    ws.write(
        "crates/alpha/src/lib.rs",
        "#[deny(clippy::needless_return)]\npub fn value() -> usize {\n    return 42;\n}\n",
    );
    ws.write(
        "crates/beta/src/lib.rs",
        "pub fn greet() -> &'static str {\n    \"ok\"\n}\n",
    );
    let clippy_only = ToolsConfig {
        format: FormatConfig { enabled: false },
        clippy: ClippyConfig { enabled: true },
        targets: TargetRequest {
            packages: BTreeSet::from(["alpha".to_owned()]),
            target_names: BTreeSet::from(["alpha".to_owned()]),
            ..TargetRequest::default()
        },
        rules: RuleSelection::default(),
    };
    let denied = check_tools(ws.path(), &clippy_only);
    assert_eq!(denied.outcome(), CheckOutcome::Violation, "{denied:?}");
    assert_eq!(denied.exit_code(), 1);
    assert!(denied.report().diagnostics().iter().any(|item| {
        item.is_violation()
            && item.rule() == "clippy::needless_return"
            && item.tool() == Some("clippy")
            && item.target() == Some("alpha:alpha (lib)")
    }));

    // 5b. Real `clippy-driver` group classification on `x.map(|i| i)`: `clippy::map_identity`
    // belongs to `clippy::complexity` (not `clippy::style`). Verify both groups and both orders.
    ws.write(
        "crates/alpha/src/lib.rs",
        "pub fn id_map(x: Option<usize>) -> Option<usize> {\n    x.map(|i| i)\n}\n",
    );
    let map_identity_cfg = |extra_args: &[&str]| ToolsConfig {
        format: FormatConfig { enabled: false },
        clippy: ClippyConfig { enabled: true },
        targets: TargetRequest {
            packages: BTreeSet::from(["alpha".to_owned()]),
            target_names: BTreeSet::from(["alpha".to_owned()]),
            ..TargetRequest::default()
        },
        rules: RuleSelection {
            required_rules: vec![RequiredRule {
                id: "clippy::map_identity".to_owned(),
                level: RuleLevel::Deny,
            }],
            active_rules: std::collections::BTreeMap::new(),
            extra_args: extra_args.iter().copied().map(str::to_owned).collect(),
        },
    };

    // `-Dclippy::map_identity` followed by `-Aclippy::complexity`: driver exits 0, Ruvek must fail closed (Incomplete, exit 2).
    let neutralized_complexity = check_tools(
        ws.path(),
        &map_identity_cfg(&["-Dclippy::map_identity", "-Aclippy::complexity"]),
    );
    assert_eq!(
        neutralized_complexity.outcome(),
        CheckOutcome::Incomplete,
        "diagnostics={}",
        sanitized_diagnostics_preview(neutralized_complexity.report())
    );
    assert_eq!(neutralized_complexity.exit_code(), 2);
    assert!(
        neutralized_complexity
            .report()
            .diagnostics()
            .iter()
            .any(|item| {
                item.error_kind() == Some(CheckErrorKind::ToolCoverage)
                    && item.rule() == "clippy::map_identity"
            })
    );

    // Reverse order (`-Aclippy::complexity` then `-Dclippy::map_identity`), and both orders with `-Aclippy::style`:
    // real driver denies `clippy::map_identity`, Ruvek reports Violation (exit 1).
    for flags in [
        ["-Aclippy::complexity", "-Dclippy::map_identity"],
        ["-Dclippy::map_identity", "-Aclippy::style"],
        ["-Aclippy::style", "-Dclippy::map_identity"],
    ] {
        let map_violation = check_tools(ws.path(), &map_identity_cfg(&flags));
        assert_eq!(
            map_violation.outcome(),
            CheckOutcome::Violation,
            "flags={flags:?} diagnostics={}",
            sanitized_diagnostics_preview(map_violation.report())
        );
        assert_eq!(map_violation.exit_code(), 1, "flags={flags:?}");
        assert!(map_violation.report().diagnostics().iter().any(|item| {
            item.is_violation()
                && item.rule() == "clippy::map_identity"
                && item.target() == Some("alpha:alpha (lib)")
        }));
    }

    // Clean source (`alpha` has no `map(|i| i)`): `-Dclippy::map_identity -Aclippy::style` must pass (0),
    // while `-Dclippy::map_identity -Aclippy::complexity` must still fail closed (`Incomplete`, exit 2).
    ws.write(
        "crates/alpha/src/lib.rs",
        "pub fn id_map(x: Option<usize>) -> Option<usize> {\n    x\n}\n",
    );
    let clean_style_allowed = check_tools(
        ws.path(),
        &map_identity_cfg(&["-Dclippy::map_identity", "-Aclippy::style"]),
    );
    assert_eq!(
        clean_style_allowed.outcome(),
        CheckOutcome::Passed,
        "diagnostics={}",
        sanitized_diagnostics_preview(clean_style_allowed.report())
    );
    assert_eq!(clean_style_allowed.exit_code(), 0);

    let clean_complexity_allowed = check_tools(
        ws.path(),
        &map_identity_cfg(&["-Dclippy::map_identity", "-Aclippy::complexity"]),
    );
    assert_eq!(
        clean_complexity_allowed.outcome(),
        CheckOutcome::Incomplete,
        "diagnostics={}",
        sanitized_diagnostics_preview(clean_complexity_allowed.report())
    );
    assert_eq!(clean_complexity_allowed.exit_code(), 2);

    // 6. Restore the disposable lockfile-less workspace and repeat the clean control after failures.
    seed_lockfileless_workspace(&ws);
    let _ = fs::remove_file(ws.path().join("Cargo.lock"));
    assert!(!ws.path().join("Cargo.lock").exists());
    let post_failure = check_tools(ws.path(), &control_cfg);
    assert_eq!(
        post_failure.outcome(),
        CheckOutcome::Passed,
        "{post_failure:?}"
    );
    assert_eq!(post_failure.exit_code(), 0);
    let mut post_failure_json = Vec::new();
    post_failure
        .report()
        .write_json(&mut post_failure_json)
        .unwrap();
    assert_eq!(first_json, post_failure_json);
}
