// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fs;
#[cfg(all(feature = "check", feature = "build"))]
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use ruvek::sdk::contract::{
    CURRENT_CHECK_SCHEMA_VERSION, CommandInventory, ContractError, DirectorySnapshot,
    OperationSafety, RetiredStatus, parse_check_report_json, verify_migrated_report,
};
#[cfg(feature = "check")]
use ruvek::sdk::contract::{WalkthroughPhase, WalkthroughStep};
use ruvek::sdk::upgrade::{ReportSchemaVersion, UpgradeError, migrate_report_str};

struct TempFixture(PathBuf);

impl TempFixture {
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let temp = std::env::temp_dir().canonicalize().unwrap();
        loop {
            let path = temp.join(format!(
                "ruvek-contract-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("cannot create temp dir {}: {error}", path.display()),
            }
        }
    }

    fn write(&self, relative: &str, contents: &str) {
        let path = self.0.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, contents).unwrap();
    }
}

impl Drop for TempFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(feature = "check")]
const CLEAN_SOURCE: &str = r#"
#[test]
fn adds_numbers() {
    assert_eq!(2 + 2, 4);
}
"#;

#[cfg(feature = "check")]
const VIOLATING_SOURCE: &str = r#"
#[test]
fn conditional_bypass() {
    if std::env::var_os("RUN_EXTRA_ASSERTION").is_some() {
        assert_eq!(2 + 2, 4);
    }
}
"#;

#[test]
fn extracts_documented_commands_and_validates_markdown_spans() {
    let markdown = concat!(
        "# Guide\n\n",
        "Run `ruvek init --preset recommended` to preview.\n",
        "Multi-backtick ``ruvek init --module check`` works too.\n\n",
        "```sh\n",
        "$ ruvek init --override-preset strict\n",
        "# ruvek ignored-comment\n",
        "```\n\n",
        "```rust\n",
        "// ruvek not-a-shell-command\n",
        "```\n",
    );

    let commands = CommandInventory::extract_documented_commands(markdown);
    assert_eq!(commands.len(), 3);
    assert_eq!(commands[0].line(), 3);
    assert_eq!(commands[0].raw(), "ruvek init --preset recommended");
    assert_eq!(commands[1].line(), 4);
    assert_eq!(commands[1].raw(), "ruvek init --module check");
    assert_eq!(commands[2].line(), 7);
    assert_eq!(commands[2].raw(), "ruvek init --override-preset strict");

    let inventory = CommandInventory::installed();
    for cmd in &commands {
        let parsed = inventory.validate_safe_replay(cmd.tokens()).unwrap();
        assert_eq!(parsed.safety(), OperationSafety::SafeReadOnly);
    }
}

#[test]
fn retired_commands_report_replacement_or_explicit_unsupported_state() {
    let inventory = CommandInventory::installed();

    // `configure` always suggests `init` (available in every feature set).
    let err = inventory
        .parse_invocation(&["ruvek", "configure"])
        .unwrap_err();
    assert_eq!(
        err,
        ContractError::RetiredCommand {
            command: "configure".to_owned(),
            status: RetiredStatus::ReplacedBy("init"),
            example: "ruvek configure".to_owned(),
        }
    );

    // `scan` and `lint` suggest `check` only when the `check` feature is enabled.
    for cmd in ["scan", "lint"] {
        let err = inventory.parse_invocation(&["ruvek", cmd]).unwrap_err();
        #[cfg(feature = "check")]
        {
            assert_eq!(
                err,
                ContractError::RetiredCommand {
                    command: cmd.to_owned(),
                    status: RetiredStatus::ReplacedBy("check"),
                    example: format!("ruvek {cmd}"),
                }
            );
            assert!(err.to_string().contains("check"), "{err}");
        }
        #[cfg(not(feature = "check"))]
        {
            assert!(
                matches!(
                    err,
                    ContractError::RetiredCommand {
                        status: RetiredStatus::Unsupported(_),
                        ..
                    }
                ),
                "{err}"
            );
            assert!(err.to_string().contains("unsupported"), "{err}");
        }
    }

    for cmd in ["upgrade", "format"] {
        let err = inventory.parse_invocation(&["ruvek", cmd]).unwrap_err();
        assert!(matches!(
            err,
            ContractError::RetiredCommand {
                status: RetiredStatus::Unsupported(_),
                ..
            }
        ));
        assert!(err.to_string().contains("unsupported"), "{err}");
    }

    // Exercise a retired command against the real binary and confirm zero fixture mutation.
    #[cfg(feature = "check")]
    {
        let fixture = TempFixture::new("retired-cli");
        fixture.write("src/lib.rs", CLEAN_SOURCE);
        let before = DirectorySnapshot::capture(&fixture.0).unwrap();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_ruvek"))
            .args(["scan"])
            .arg(&fixture.0)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        let after = DirectorySnapshot::capture(&fixture.0).unwrap();
        assert!(before.diff(&after).is_empty());
    }
}

#[test]
fn negative_cases_reject_stale_flags_and_incompatible_report_versions() {
    let inventory = CommandInventory::installed();

    // Stale flag on init fails closed with the affected example.
    let stale_init = ["ruvek", "init", "--legacy-flag"];
    let err = inventory.validate_safe_replay(&stale_init).unwrap_err();
    assert_eq!(
        err,
        ContractError::StaleFlag {
            command: "init".to_owned(),
            flag: "--legacy-flag".to_owned(),
            example: "ruvek init --legacy-flag".to_owned(),
        }
    );

    // Unsupported format value (`--format yaml`) fails closed on both inventory and real CLI.
    #[cfg(feature = "check")]
    {
        let bad_format = ["ruvek", "check", "--format", "yaml"];
        let err = inventory.validate_safe_replay(&bad_format).unwrap_err();
        assert!(
            matches!(err, ContractError::InvalidUsage { .. }),
            "expected InvalidUsage for `--format yaml`, got {err:?}"
        );

        let output = std::process::Command::new(env!("CARGO_BIN_EXE_ruvek"))
            .args(["check", "--format", "yaml"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
    }

    // Incompatible report schema versions fail closed with the affected example.
    let v0_report = concat!(
        r#"{"schema_version":0,"scope":".","revision":"unavailable","#,
        r#""tool":{"name":"ruvek","version":"0.1.0"},"outcome":"passed","complete":true,"#,
        r#""coverage":{"selected":1,"examined":1,"read_errors":0,"parse_errors":0,"discovery_errors":0},"#,
        r#""diagnostics":[]}"#
    );
    let err = parse_check_report_json(v0_report, "ruvek check . --json").unwrap_err();
    assert_eq!(
        err,
        ContractError::UnsupportedReportVersion {
            found: 0,
            expected: CURRENT_CHECK_SCHEMA_VERSION,
            example: "ruvek check . --json".to_owned(),
        }
    );

    let v99_report = v0_report.replace("\"schema_version\":0", "\"schema_version\":99");
    let err = parse_check_report_json(&v99_report, "future-report").unwrap_err();
    assert_eq!(
        err,
        ContractError::UnsupportedReportVersion {
            found: 99,
            expected: CURRENT_CHECK_SCHEMA_VERSION,
            example: "future-report".to_owned(),
        }
    );

    // Leading-zero JSON integer (`01`) fails closed per RFC 8259.
    let leading_zero = v0_report.replace("\"schema_version\":0", "\"schema_version\":01");
    let err = parse_check_report_json(&leading_zero, "leading-zero-version").unwrap_err();
    assert!(
        matches!(err, ContractError::InvalidReportJson { .. }),
        "{err}"
    );

    // Duplicate object keys fail closed so a trailing key cannot shadow an earlier one.
    let duplicate_key = v0_report.replace(
        "\"schema_version\":0",
        "\"schema_version\":99,\"schema_version\":1",
    );
    let err = parse_check_report_json(&duplicate_key, "duplicate-key-version").unwrap_err();
    assert!(
        matches!(err, ContractError::InvalidReportJson { .. }),
        "{err}"
    );

    // Malformed JSON fails closed.
    let err = parse_check_report_json("{not-json", "broken-report").unwrap_err();
    assert!(matches!(err, ContractError::InvalidReportJson { .. }));
}

#[test]
fn migrated_reports_must_preserve_scope_findings_and_completion() {
    let previous_v0 = concat!(
        "{",
        "\"format_version\":0,",
        "\"root\":\"crates/sample\",",
        "\"commit\":null,",
        "\"runner\":{\"name\":\"ruvek\",\"version\":\"0.0.9\"},",
        "\"status\":\"failed\",",
        "\"completed\":true,",
        "\"files\":{\"total\":2,\"checked\":2,\"read_failures\":0,\"parse_failures\":0,\"walk_failures\":0},",
        "\"findings\":[{",
        "\"code\":\"test-conditional-assertion\",",
        "\"rule_id\":\"test-conditional-assertion\",",
        "\"kind\":\"violation\",",
        "\"summary\":\"test can pass without running an assertion\",",
        "\"hint\":\"Verify an outcome on every successful path.\",",
        "\"error_kind\":null,",
        "\"file\":\"src/lib.rs\",",
        "\"span\":{\"line\":3,\"column\":4,\"start\":12,\"end\":30},",
        "\"snippet\":{\"line_text\":\"fn conditional_bypass() {\",\"start_col\":1,\"clipped\":false}",
        "}],",
        "\"profile\":{\"name\":\"strict\",\"enabled\":true,\"active_rules\":[\"test-conditional-assertion\"],\"disabled_rules\":[]}",
        "}",
    );

    let migrated = migrate_report_str(previous_v0).unwrap();
    assert_eq!(migrated.source_version(), ReportSchemaVersion::V0);
    assert_eq!(migrated.target_version(), ReportSchemaVersion::V1);
    assert!(migrated.changed());
    let migrated_v1 = migrated.rendered_json();

    // Real v0 (`format_version: 0`) and migrated v1 (`schema_version: 1`) pass `verify_migrated_report`.
    let comparison = verify_migrated_report(previous_v0, migrated_v1, "v0->v1 fixture").unwrap();
    assert_eq!(comparison.previous_version(), 0);
    assert_eq!(comparison.migrated_version(), 1);
    assert_eq!(comparison.scope(), "crates/sample");
    assert!(comparison.is_complete());
    assert_eq!(comparison.finding_count(), 1);

    // Negative: unknown schema version with v1 format fails closed with UnsupportedReportVersion.
    let unknown_v1_format = migrated_v1.replace("\"schema_version\":1", "\"schema_version\":99");
    let err =
        verify_migrated_report(&unknown_v1_format, migrated_v1, "unknown v1 format").unwrap_err();
    assert_eq!(
        err,
        ContractError::UnsupportedReportVersion {
            found: 99,
            expected: CURRENT_CHECK_SCHEMA_VERSION,
            example: "unknown v1 format".to_owned(),
        }
    );

    // Negative: losing or altering scope, revision, tool, coverage, policy, completion, or findings fails closed.
    for (label, mutated) in [
        (
            "scope drift",
            migrated_v1.replace("\"scope\":\"crates/sample\"", "\"scope\":\".\""),
        ),
        (
            "revision drift",
            migrated_v1.replace("\"revision\":\"unavailable\"", "\"revision\":\"deadbeef\""),
        ),
        (
            "tool name drift",
            migrated_v1.replace("\"name\":\"ruvek\"", "\"name\":\"other\""),
        ),
        (
            "tool version drift",
            migrated_v1.replace("\"version\":\"0.0.9\"", "\"version\":\"9.9.9\""),
        ),
        (
            "coverage drift",
            migrated_v1.replace("\"selected\":2,\"examined\":2", "\"selected\":3,\"examined\":3"),
        ),
        (
            "policy loss",
            migrated_v1.replace(
                ",\"policy\":{\"preset\":\"strict\",\"check_module\":true,\"blocking\":[\"test-conditional-assertion\"],\"off\":[]}",
                "",
            ),
        ),
        (
            "policy preset drift",
            migrated_v1.replace("\"preset\":\"strict\"", "\"preset\":\"recommended\""),
        ),
        (
            "completion and outcome drift",
            migrated_v1
                .replace(
                    "\"outcome\":\"violation\",\"complete\":true,\"coverage\":{\"selected\":2,\"examined\":2,\"read_errors\":0,\"parse_errors\":0,\"discovery_errors\":0}",
                    "\"outcome\":\"incomplete\",\"complete\":false,\"coverage\":{\"selected\":2,\"examined\":1,\"read_errors\":0,\"parse_errors\":1,\"discovery_errors\":0}",
                )
                .replace(
                    "\"status\":\"violation\",\"message\":\"test can pass without running an assertion\",\"action\":\"Verify an outcome on every successful path.\",\"error_category\":null",
                    "\"status\":\"incomplete\",\"message\":\"test can pass without running an assertion\",\"action\":\"Verify an outcome on every successful path.\",\"error_category\":\"parse\"",
                ),
        ),
        (
            "dropped finding",
            migrated_v1
                .replace("\"outcome\":\"violation\"", "\"outcome\":\"passed\"")
                .replace(
                    r#""diagnostics":[{"id":"test-conditional-assertion","rule":"test-conditional-assertion","status":"violation","message":"test can pass without running an assertion","action":"Verify an outcome on every successful path.","error_category":null,"location":{"path":"src/lib.rs","position":{"line":3,"column":4,"byte_start":12,"byte_end":30}},"excerpt":{"text":"fn conditional_bypass() {","column":1,"truncated":false}}]"#,
                    r#""diagnostics":[]"#,
                ),
        ),
        (
            "position drift",
            migrated_v1.replace("\"line\":3", "\"line\":9"),
        ),
        (
            "message drift",
            migrated_v1.replace(
                "test can pass without running an assertion",
                "altered message",
            ),
        ),
        (
            "action drift",
            migrated_v1.replace(
                "Verify an outcome on every successful path.",
                "altered action",
            ),
        ),
        (
            "excerpt loss",
            migrated_v1.replace(
                r#"{"text":"fn conditional_bypass() {","column":1,"truncated":false}"#,
                "null",
            ),
        ),
    ] {
        let err = verify_migrated_report(previous_v0, &mutated, label).unwrap_err();
        assert!(
            matches!(err, ContractError::MigrationDrift { .. }),
            "{label}: expected MigrationDrift, got {err:?}"
        );
    }
}

#[test]
fn previous_report_migrates_through_sdk_upgrade_and_preserves_contract() {
    let v0_violation = concat!(
        "{",
        "\"format_version\":0,",
        "\"root\":\"crates/sample\",",
        "\"commit\":null,",
        "\"runner\":{\"name\":\"ruvek\",\"version\":\"0.0.9\"},",
        "\"status\":\"failed\",",
        "\"completed\":true,",
        "\"files\":{\"total\":2,\"checked\":2,\"read_failures\":0,\"parse_failures\":0,\"walk_failures\":0},",
        "\"findings\":[{",
        "\"code\":\"test-conditional-assertion\",",
        "\"rule_id\":\"test-conditional-assertion\",",
        "\"kind\":\"violation\",",
        "\"summary\":\"test can pass without running an assertion\",",
        "\"hint\":\"Verify an outcome on every successful path.\",",
        "\"error_kind\":null,",
        "\"file\":\"src/lib.rs\",",
        "\"span\":{\"line\":12,\"column\":5,\"start\":180,\"end\":212},",
        "\"snippet\":{\"line_text\":\"if ok { assert!(true); }\",\"start_col\":1,\"clipped\":false}",
        "}]}",
    );

    let migrated = migrate_report_str(v0_violation).unwrap();
    assert_eq!(migrated.source_version(), ReportSchemaVersion::V0);
    assert_eq!(migrated.target_version(), ReportSchemaVersion::V1);
    assert!(migrated.changed());

    let comparison =
        verify_migrated_report(v0_violation, migrated.rendered_json(), "v0 violation -> v1")
            .unwrap();
    assert_eq!(comparison.previous_version(), 0);
    assert_eq!(comparison.migrated_version(), 1);
    assert_eq!(comparison.scope(), "crates/sample");
    assert!(comparison.is_complete());
    assert_eq!(comparison.finding_count(), 1);

    let parsed = parse_check_report_json(migrated.rendered_json(), "v0 violation -> v1").unwrap();
    assert_eq!(
        parsed.schema_version(),
        u64::from(CURRENT_CHECK_SCHEMA_VERSION)
    );
    assert_eq!(parsed.scope(), "crates/sample");
    assert_eq!(parsed.scope(), migrated.summary().scope());
    assert_eq!(parsed.outcome(), "violation");
    assert!(parsed.is_complete());
    assert_eq!(parsed.selected(), 2);
    assert_eq!(parsed.examined(), 2);
    assert_eq!(parsed.diagnostics().len(), 1);

    let diag = &parsed.diagnostics()[0];
    assert_eq!(diag.id(), "test-conditional-assertion");
    assert_eq!(diag.rule(), "test-conditional-assertion");
    assert_eq!(diag.status(), "violation");
    assert_eq!(diag.message(), "test can pass without running an assertion");
    assert_eq!(diag.action(), "Verify an outcome on every successful path.");
    assert_eq!(diag.error_category(), None);
    assert_eq!(diag.path(), "src/lib.rs");
    let pos = diag.position().unwrap();
    assert_eq!(pos.line(), 12);
    assert_eq!(pos.column(), 5);
    assert_eq!(pos.byte_start(), Some(180));
    assert_eq!(pos.byte_end(), Some(212));
    let excerpt = diag.excerpt().unwrap();
    assert_eq!(excerpt.text(), "if ok { assert!(true); }");
    assert_eq!(excerpt.column(), 1);
    assert!(!excerpt.is_truncated());

    // Incomplete v0 fixture preserves incomplete outcome, false completion, and parse category.
    let v0_incomplete = concat!(
        "{",
        "\"format_version\":0,",
        "\"root\":\".\",",
        "\"commit\":\"abc1234\",",
        "\"runner\":{\"name\":\"ruvek\",\"version\":\"0.0.9\"},",
        "\"status\":\"incomplete\",",
        "\"completed\":false,",
        "\"files\":{\"total\":2,\"checked\":1,\"read_failures\":0,\"parse_failures\":1,\"walk_failures\":0},",
        "\"findings\":[{",
        "\"code\":\"check-parse-error\",",
        "\"rule_id\":\"test-conditional-assertion\",",
        "\"kind\":\"incomplete\",",
        "\"summary\":\"unexpected token\",",
        "\"hint\":\"Fix the Rust syntax and retry.\",",
        "\"error_kind\":\"parse\",",
        "\"file\":\"src/broken.rs\",",
        "\"span\":null,",
        "\"snippet\":null",
        "}]}",
    );

    let migrated_inc = migrate_report_str(v0_incomplete).unwrap();
    let inc_cmp = verify_migrated_report(
        v0_incomplete,
        migrated_inc.rendered_json(),
        "v0 incomplete -> v1",
    )
    .unwrap();
    assert_eq!(inc_cmp.previous_version(), 0);
    assert_eq!(inc_cmp.migrated_version(), 1);
    assert!(!inc_cmp.is_complete());
    assert_eq!(inc_cmp.finding_count(), 1);

    let parsed_inc =
        parse_check_report_json(migrated_inc.rendered_json(), "v0 incomplete -> v1").unwrap();
    assert_eq!(parsed_inc.scope(), ".");
    assert_eq!(parsed_inc.outcome(), "incomplete");
    assert!(!parsed_inc.is_complete());
    assert_eq!(parsed_inc.parse_errors(), 1);
    assert_eq!(parsed_inc.diagnostics().len(), 1);
    assert_eq!(parsed_inc.diagnostics()[0].error_category(), Some("parse"));
    assert!(parsed_inc.diagnostics()[0].position().is_none());
    assert!(parsed_inc.diagnostics()[0].excerpt().is_none());

    // Negative: unknown prior report version fails closed in sdk::upgrade.
    let unknown_version = v0_violation.replace("\"format_version\":0", "\"format_version\":99");
    assert!(matches!(
        migrate_report_str(&unknown_version),
        Err(UpgradeError::UnknownVersion {
            artifact: "report",
            found: Some(99),
        })
    ));

    // Negative: lossy v0 report (report-level suppressions) fails closed in sdk::upgrade.
    let lossy = v0_violation.replace(
        "\"findings\":[",
        "\"suppressions\":[\"ignored-finding\"],\"findings\":[",
    );
    assert!(matches!(
        migrate_report_str(&lossy),
        Err(UpgradeError::LossyConversion {
            artifact: "report",
            ..
        })
    ));
}

#[test]
fn opt_in_and_unknown_operations_are_blocked_and_leave_fixture_unchanged() {
    let fixture = TempFixture::new("non-mutating");
    fixture.write(
        "Cargo.toml",
        "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    let before = DirectorySnapshot::capture(&fixture.0).unwrap();

    let inventory = CommandInventory::installed();

    // Unknown command fails closed.
    let unknown = ["ruvek", "nuke-workspace", "."];
    assert!(matches!(
        inventory.validate_safe_replay(&unknown),
        Err(ContractError::UnknownCommand { .. })
    ));

    // Destructive / mutating `init --confirm` is excluded from automatic safe replay.
    let confirm = ["ruvek", "init", "--preset", "strict", "--confirm"];
    assert!(matches!(
        inventory.validate_safe_replay(&confirm),
        Err(ContractError::DestructiveOptInRequired { .. })
    ));

    // Literal `[--help]` directory with `--confirm` must never be mistaken for `--help`.
    let bracketed_dir = ["ruvek", "init", "[--help]", "--confirm"];
    let parsed = inventory.parse_invocation(&bracketed_dir).unwrap();
    assert!(!parsed.is_help());
    assert_eq!(parsed.safety(), OperationSafety::RequiresOptIn);
    assert!(matches!(
        inventory.validate_safe_replay(&bracketed_dir),
        Err(ContractError::DestructiveOptInRequired { .. })
    ));

    // Mixing `--help` with `--confirm` fails closed as invalid usage, never as safe help.
    for mixed in [
        ["ruvek", "init", "--confirm", "--help"],
        ["ruvek", "init", "--help", "--confirm"],
    ] {
        assert!(matches!(
            inventory.validate_safe_replay(&mixed),
            Err(ContractError::InvalidUsage { .. })
        ));
    }

    #[cfg(feature = "build")]
    {
        let cargo_build = ["ruvek", "cargo", "build"];
        assert!(matches!(
            inventory.validate_safe_replay(&cargo_build),
            Err(ContractError::DestructiveOptInRequired { .. })
        ));
    }

    // Safe init preview executes via CLI entry point without mutating the fixture.
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = ruvek::sdk::init::cli::run_args(
        [
            fixture.0.as_os_str().to_os_string(),
            "--preset".into(),
            "recommended".into(),
            "--module".into(),
            "check".into(),
        ],
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));

    let after = DirectorySnapshot::capture(&fixture.0).unwrap();
    assert!(before.diff(&after).is_empty());
}

#[cfg(feature = "check")]
#[test]
fn control_clean_and_violating_examples_agree_across_cli_and_sdk() {
    use std::process::Command;

    use ruvek::sdk::contract::compare_check_surfaces;

    let inventory = CommandInventory::installed();

    // Verify installed --help covers every command in the derived inventory.
    let help = Command::new(env!("CARGO_BIN_EXE_ruvek"))
        .arg("--help")
        .output()
        .unwrap();
    assert_eq!(help.status.code(), Some(0));
    let help_text = String::from_utf8(help.stdout).unwrap();
    inventory.verify_help_text(&help_text).unwrap();

    // Negative: help text mentioning commands only in prose or missing a parser flag fails closed.
    assert!(matches!(
        inventory.verify_help_text("Run ruvek check and ruvek init for help.\n"),
        Err(ContractError::HelpDrift { .. })
    ));
    let missing_flag_help = help_text.replace("--confirm", "");
    assert!(matches!(
        inventory.verify_help_text(&missing_flag_help),
        Err(ContractError::HelpDrift { .. })
    ));

    // 1. Clean example agrees across CLI and SDK.
    let clean = TempFixture::new("clean");
    clean.write("src/lib.rs", CLEAN_SOURCE);
    let clean_before = DirectorySnapshot::capture(&clean.0).unwrap();

    let clean_cmd = ["ruvek", "check", ".", "--json"];
    assert_eq!(
        inventory.validate_safe_replay(&clean_cmd).unwrap().safety(),
        OperationSafety::SafeReadOnly
    );
    let cli_clean = Command::new(env!("CARGO_BIN_EXE_ruvek"))
        .args(["check", "--json"])
        .arg(&clean.0)
        .output()
        .unwrap();
    let clean_code = u8::try_from(cli_clean.status.code().unwrap()).unwrap();
    let clean_json = String::from_utf8(cli_clean.stdout).unwrap();
    let sdk_clean = ruvek::check::check(&clean.0);
    let agreement =
        compare_check_surfaces(&sdk_clean, clean_code, &clean_json, "ruvek check . --json")
            .unwrap();
    assert_eq!(agreement.exit_code(), 0);
    assert_eq!(agreement.schema_version(), CURRENT_CHECK_SCHEMA_VERSION);
    assert_eq!(agreement.outcome(), "passed");
    assert!(agreement.is_complete());
    assert_eq!(agreement.diagnostic_count(), 0);
    assert!(
        clean_before
            .diff(&DirectorySnapshot::capture(&clean.0).unwrap())
            .is_empty()
    );

    // 2. Violating example agrees across CLI and SDK (including position, message, action, excerpt).
    let violating = TempFixture::new("violating");
    violating.write("src/lib.rs", VIOLATING_SOURCE);
    let cli_viol = Command::new(env!("CARGO_BIN_EXE_ruvek"))
        .args(["check", "--json"])
        .arg(&violating.0)
        .output()
        .unwrap();
    let viol_code = u8::try_from(cli_viol.status.code().unwrap()).unwrap();
    let viol_json = String::from_utf8(cli_viol.stdout).unwrap();
    let sdk_viol = ruvek::check::check(&violating.0);
    let agreement =
        compare_check_surfaces(&sdk_viol, viol_code, &viol_json, "ruvek check . --json").unwrap();
    assert_eq!(agreement.exit_code(), 1);
    assert_eq!(agreement.schema_version(), CURRENT_CHECK_SCHEMA_VERSION);
    assert_eq!(agreement.outcome(), "violation");
    assert!(agreement.is_complete());
    assert_eq!(agreement.diagnostic_count(), 1);

    // Negative: evidence loss in CLI JSON fails closed with SurfaceMismatch.
    for (label, tampered) in [
        (
            "message mismatch",
            viol_json.replace("test can pass without running an assertion", "wrong"),
        ),
        (
            "action mismatch",
            viol_json.replace("Verify an outcome on every successful path.", "wrong"),
        ),
        (
            "position mismatch",
            viol_json.replace("\"line\":3", "\"line\":99"),
        ),
        (
            "excerpt mismatch",
            viol_json.replace("\"truncated\":false", "\"truncated\":true"),
        ),
        (
            "category mismatch",
            viol_json.replace("\"error_category\":null", "\"error_category\":\"parse\""),
        ),
    ] {
        let err = compare_check_surfaces(&sdk_viol, viol_code, &tampered, label).unwrap_err();
        assert!(
            matches!(err, ContractError::SurfaceMismatch { .. }),
            "{label}: expected SurfaceMismatch, got {err:?}"
        );
    }

    // 3. Incomplete report agrees across CLI and SDK with exit code 2.
    let incomplete = TempFixture::new("incomplete");
    incomplete.write("src/broken.rs", "fn broken(\n");
    let cli_inc = Command::new(env!("CARGO_BIN_EXE_ruvek"))
        .args(["check", "--json"])
        .arg(&incomplete.0)
        .output()
        .unwrap();
    let inc_code = u8::try_from(cli_inc.status.code().unwrap()).unwrap();
    let inc_json = String::from_utf8(cli_inc.stdout).unwrap();
    let sdk_inc = ruvek::check::check(&incomplete.0);
    let inc_agreement =
        compare_check_surfaces(&sdk_inc, inc_code, &inc_json, "incomplete fixture").unwrap();
    assert_eq!(inc_agreement.exit_code(), 2);
    assert_eq!(inc_agreement.outcome(), "incomplete");
    assert!(!inc_agreement.is_complete());
    assert_eq!(inc_agreement.diagnostic_count(), 1);
}

#[cfg(feature = "check")]
#[test]
fn predict_run_correct_walkthrough_and_post_failure_control_repeat() {
    use std::process::Command;

    use ruvek::sdk::contract::compare_check_surfaces;

    let inventory = CommandInventory::installed();
    let fixture = TempFixture::new("walkthrough");
    fixture.write("src/lib.rs", VIOLATING_SOURCE);

    // Phase 1 & 2 (Predict + Run): violating fixture predicts exit 1 and 1 diagnostic.
    let run_viol = Command::new(env!("CARGO_BIN_EXE_ruvek"))
        .args(["check", "--json"])
        .arg(&fixture.0)
        .output()
        .unwrap();
    let viol_exit = u8::try_from(run_viol.status.code().unwrap()).unwrap();
    let viol_json = String::from_utf8(run_viol.stdout).unwrap();
    let sdk_viol = ruvek::check::check(&fixture.0);
    let agreement =
        compare_check_surfaces(&sdk_viol, viol_exit, &viol_json, "walkthrough run").unwrap();
    let step_run = WalkthroughStep::new(
        WalkthroughPhase::Run,
        1,
        agreement.exit_code(),
        "violating test reported identically on CLI and SDK",
    );
    assert!(step_run.matched_prediction());
    assert_eq!(agreement.diagnostic_count(), 1);

    // Negative interruption: stale flag and unknown command fail closed without mutating fixture.
    let snapshot_before_failures = DirectorySnapshot::capture(&fixture.0).unwrap();

    let stale_err = inventory
        .validate_safe_replay(&["ruvek", "check", "--strict-mode"])
        .unwrap_err();
    assert!(matches!(stale_err, ContractError::StaleFlag { .. }));

    let cli_stale = Command::new(env!("CARGO_BIN_EXE_ruvek"))
        .args(["check", "--strict-mode"])
        .arg(&fixture.0)
        .output()
        .unwrap();
    assert_eq!(cli_stale.status.code(), Some(2));

    let cli_unknown = Command::new(env!("CARGO_BIN_EXE_ruvek"))
        .args(["unknown-subcommand"])
        .arg(&fixture.0)
        .output()
        .unwrap();
    assert_eq!(cli_unknown.status.code(), Some(2));

    let snapshot_after_failures = DirectorySnapshot::capture(&fixture.0).unwrap();
    assert!(
        snapshot_before_failures
            .diff(&snapshot_after_failures)
            .is_empty()
    );

    // Phase 3 (Correct): fix the bypassing test, predict exit 0, and verify CLI + SDK agree.
    fixture.write("src/lib.rs", CLEAN_SOURCE);
    let run_fixed = Command::new(env!("CARGO_BIN_EXE_ruvek"))
        .args(["check", "--json"])
        .arg(&fixture.0)
        .output()
        .unwrap();
    let fixed_exit = u8::try_from(run_fixed.status.code().unwrap()).unwrap();
    let fixed_json = String::from_utf8(run_fixed.stdout).unwrap();
    let sdk_fixed = ruvek::check::check(&fixture.0);
    let fixed_agreement =
        compare_check_surfaces(&sdk_fixed, fixed_exit, &fixed_json, "walkthrough correct").unwrap();
    let step_correct = WalkthroughStep::new(
        WalkthroughPhase::Correct,
        0,
        fixed_agreement.exit_code(),
        "corrected test passes identically on CLI and SDK",
    );
    assert!(step_correct.matched_prediction());
    assert_eq!(fixed_agreement.diagnostic_count(), 0);

    // Repeat control after failure to confirm zero leaked state.
    let repeat = Command::new(env!("CARGO_BIN_EXE_ruvek"))
        .args(["check", "--json"])
        .arg(&fixture.0)
        .output()
        .unwrap();
    let repeat_exit = u8::try_from(repeat.status.code().unwrap()).unwrap();
    let repeat_json = String::from_utf8(repeat.stdout).unwrap();
    let repeat_agreement = compare_check_surfaces(
        &sdk_fixed,
        repeat_exit,
        &repeat_json,
        "post-failure control",
    )
    .unwrap();
    assert_eq!(repeat_agreement, fixed_agreement);
}

#[cfg(all(feature = "check", feature = "build"))]
#[test]
fn documented_readme_commands_validate_against_installed_inventory() {
    use std::process::Command;

    use ruvek::sdk::contract::compare_check_surfaces;

    let readme_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../README.md");
    let readme = fs::read_to_string(readme_path).unwrap();
    let extracted = CommandInventory::extract_documented_commands(&readme);
    assert!(
        !extracted.is_empty(),
        "expected documented `ruvek` commands in README.md"
    );

    let fixture = TempFixture::new("readme-replay");
    fixture.write("src/lib.rs", CLEAN_SOURCE);
    let fixture_str = fixture.0.to_str().unwrap().to_owned();
    let before = DirectorySnapshot::capture(&fixture.0).unwrap();
    let sdk_clean = ruvek::check::check(&fixture.0);

    let inventory = CommandInventory::installed();
    let mut replayed_safe = 0usize;
    for cmd in &extracted {
        let normalized: Vec<String> = cmd
            .tokens()
            .iter()
            .map(|tok| {
                if tok == "[DIRECTORY]" {
                    fixture_str.clone()
                } else {
                    tok.clone()
                }
            })
            .collect();
        let parsed = inventory
            .parse_invocation(&normalized)
            .unwrap_or_else(|err| {
                panic!(
                    "README.md line {} failed inventory check: {err}",
                    cmd.line()
                )
            });
        if parsed.command() == "cargo" {
            assert_eq!(parsed.safety(), OperationSafety::RequiresOptIn);
            assert!(matches!(
                inventory.validate_safe_replay(&normalized),
                Err(ContractError::DestructiveOptInRequired { .. })
            ));
        } else {
            assert_eq!(parsed.safety(), OperationSafety::SafeReadOnly);
            let safe = inventory.validate_safe_replay(&normalized).unwrap();
            let output = Command::new(env!("CARGO_BIN_EXE_ruvek"))
                .arg(safe.command())
                .args(safe.args())
                .output()
                .unwrap();
            assert_eq!(
                output.status.code(),
                Some(0),
                "README.md line {} (`{}`) failed replay: {}",
                cmd.line(),
                cmd.raw(),
                String::from_utf8_lossy(&output.stderr)
            );
            if safe
                .args()
                .iter()
                .any(|arg| arg == "--json" || arg == "json")
            {
                let json = String::from_utf8(output.stdout).unwrap();
                compare_check_surfaces(&sdk_clean, 0, &json, cmd.raw()).unwrap();
            }
            replayed_safe += 1;
        }
    }
    assert!(
        replayed_safe > 0,
        "expected at least one safe README command replay"
    );
    assert!(
        before
            .diff(&DirectorySnapshot::capture(&fixture.0).unwrap())
            .is_empty()
    );
}

#[test]
fn shared_cli_inventory_cross_checks_help_and_parser_in_both_directions() {
    use std::ffi::OsString;

    use ruvek::sdk::contract::{CliParseError, ParsedCliCommand, parse_cli_args};

    let inventory = CommandInventory::installed();

    // Forward: every command in `CommandInventory::installed()` is accepted by `parse_cli_args`.
    for spec in inventory.commands() {
        let help_res = parse_cli_args([OsString::from(spec.name()), OsString::from("--help")]);
        assert!(
            help_res.is_ok(),
            "shared parse_cli_args rejected installed command `{}`: {help_res:?}",
            spec.name()
        );
        let inv = inventory
            .parse_invocation(&["ruvek", spec.name(), "--help"])
            .unwrap();
        assert!(inv.is_help());
        assert_eq!(inv.safety(), OperationSafety::SafeReadOnly);
    }

    // Top-level `--help` agrees across shared parser and inventory.
    assert!(matches!(
        parse_cli_args([OsString::from("--help")]),
        Ok(ParsedCliCommand::Help)
    ));
    let top_help = inventory.parse_invocation(&["ruvek", "--help"]).unwrap();
    assert!(top_help.is_help());
    assert_eq!(top_help.safety(), OperationSafety::SafeReadOnly);

    // Reverse: retired and unknown commands fail closed identically in `parse_cli_args` and inventory.
    for retired in inventory.retired_commands() {
        assert!(matches!(
            parse_cli_args([OsString::from(retired.name())]),
            Err(CliParseError::RetiredSubcommand { ref command, status })
                if command == retired.name() && status == retired.status()
        ));
        assert!(matches!(
            inventory.parse_invocation(&["ruvek", retired.name()]),
            Err(ContractError::RetiredCommand { ref command, status, .. })
                if command == retired.name() && status == retired.status()
        ));
    }
    let unknown_commands: &[&str] = &[
        #[cfg(not(feature = "bench"))]
        "bench",
        #[cfg(not(feature = "sandbox"))]
        "sandbox",
        "publish",
        "shadow-cmd",
    ];
    for &unknown in unknown_commands {
        assert!(matches!(
            parse_cli_args([OsString::from(unknown)]),
            Err(CliParseError::UnknownSubcommand(ref cmd)) if cmd == unknown
        ));
        assert!(matches!(
            inventory.parse_invocation(&["ruvek", unknown]),
            Err(ContractError::UnknownCommand { ref command, .. }) if command == unknown
        ));
    }

    // Build canonical help text for the compiled feature set and verify two-way help checks.
    let usage_lines = [
        #[cfg(feature = "check")]
        ruvek::sdk::contract::CHECK_USAGE,
        #[cfg(feature = "build")]
        ruvek::sdk::contract::CARGO_USAGE,
        #[cfg(feature = "bench")]
        ruvek::sdk::contract::BENCH_USAGE,
        #[cfg(feature = "sandbox")]
        ruvek::sdk::contract::SANDBOX_USAGE,
        ruvek::sdk::init::cli::USAGE,
    ];
    let canonical_help = format!("{}\n", usage_lines.join("\n"));
    inventory.verify_help_text(&canonical_help).unwrap();

    // Reverse help -> inventory negative controls: extra command, extra flag, extra sub-operation,
    // bare undeclared subcommand token, duplicate usage line, and malformed usage line fail closed.
    let extra_cmd = format!("{canonical_help}Usage: ruvek shadow-cmd [DIRECTORY]\n");
    assert!(matches!(
        inventory.verify_help_text(&extra_cmd),
        Err(ContractError::HelpDrift { .. })
    ));

    let extra_flag = canonical_help.replacen("[--confirm]", "[--confirm] [--ghost]", 1);
    assert!(matches!(
        inventory.verify_help_text(&extra_flag),
        Err(ContractError::HelpDrift { .. })
    ));

    let extra_init_subop =
        canonical_help.replacen("ruvek init [DIRECTORY]", "ruvek init <create|delete>", 1);
    assert!(matches!(
        inventory.verify_help_text(&extra_init_subop),
        Err(ContractError::HelpDrift { .. })
    ));

    let bare_init_subop =
        canonical_help.replacen("ruvek init [DIRECTORY]", "ruvek init apply [DIRECTORY]", 1);
    assert!(matches!(
        inventory.verify_help_text(&bare_init_subop),
        Err(ContractError::HelpDrift { .. })
    ));

    let duplicate_init = format!("{canonical_help}{}\n", ruvek::sdk::init::cli::USAGE);
    assert!(matches!(
        inventory.verify_help_text(&duplicate_init),
        Err(ContractError::HelpDrift { .. })
    ));

    let malformed_usage = format!("{canonical_help}Usage: other-tool init\n");
    assert!(matches!(
        inventory.verify_help_text(&malformed_usage),
        Err(ContractError::HelpDrift { .. })
    ));

    #[cfg(feature = "build")]
    {
        let extra_cargo_subop =
            canonical_help.replacen("<check|test|build>", "<check|test|build|publish>", 1);
        assert!(matches!(
            inventory.verify_help_text(&extra_cargo_subop),
            Err(ContractError::HelpDrift { .. })
        ));
        let missing_cargo_subop = canonical_help.replacen("<check|test|build>", "<check|test>", 1);
        assert!(matches!(
            inventory.verify_help_text(&missing_cargo_subop),
            Err(ContractError::HelpDrift { .. })
        ));
    }

    // Real binary subcommand `--help` cross-check without mutating a fixture.
    #[cfg(feature = "check")]
    {
        use std::process::Command;

        let fixture = TempFixture::new("help-parity");
        fixture.write("src/lib.rs", CLEAN_SOURCE);
        let before = DirectorySnapshot::capture(&fixture.0).unwrap();

        let root_help = Command::new(env!("CARGO_BIN_EXE_ruvek"))
            .current_dir(&fixture.0)
            .arg("--help")
            .output()
            .unwrap();
        assert_eq!(root_help.status.code(), Some(0));
        let root_help_text = String::from_utf8(root_help.stdout).unwrap();
        inventory.verify_help_text(&root_help_text).unwrap();

        for spec in inventory.commands() {
            let sub_help = Command::new(env!("CARGO_BIN_EXE_ruvek"))
                .current_dir(&fixture.0)
                .args([spec.name(), "--help"])
                .output()
                .unwrap();
            assert_eq!(
                sub_help.status.code(),
                Some(0),
                "`ruvek {} --help` failed: {}",
                spec.name(),
                String::from_utf8_lossy(&sub_help.stderr)
            );
        }

        assert!(
            before
                .diff(&DirectorySnapshot::capture(&fixture.0).unwrap())
                .is_empty()
        );
    }
}

#[cfg(feature = "check")]
#[test]
fn real_check_tools_reports_preserve_tool_coverage_null_byte_positions_policy_and_tools() {
    use std::collections::BTreeMap;
    use std::io;
    use std::path::Path;
    use std::process::Command;

    use ruvek::check::profiles::{
        InvocationOverrides as RuleInvocationOverrides, ProjectProfile, check_project,
    };
    use ruvek::check::tools::{
        ClippyConfig, CommandRunner, FormatConfig, RequiredRule, RuleLevel, RuleSelection,
        TargetRequest, ToolOutput, ToolsConfig, check_tools_with_runner,
    };
    use ruvek::check::{CheckErrorKind, CheckOutcome};
    use ruvek::sdk::contract::compare_check_surfaces;
    use ruvek::sdk::init::{InvocationOverrides as ConfigInvocationOverrides, Preset};

    struct ScriptedRunner {
        responses: Vec<(String, ToolOutput)>,
    }

    impl ScriptedRunner {
        fn new() -> Self {
            Self {
                responses: Vec::new(),
            }
        }

        fn respond(mut self, prefix: &str, status: i32, stdout: &str) -> Self {
            self.responses.push((
                prefix.to_owned(),
                ToolOutput {
                    status: Some(status),
                    stdout: stdout.to_owned(),
                    stderr: String::new(),
                },
            ));
            self
        }
    }

    impl CommandRunner for ScriptedRunner {
        fn run(&self, _: &Path, program: &str, args: &[&str]) -> io::Result<ToolOutput> {
            let cmd = std::iter::once(program)
                .chain(args.iter().copied())
                .collect::<Vec<_>>()
                .join(" ");
            self.responses
                .iter()
                .filter(|(prefix, _)| {
                    cmd == *prefix
                        || cmd
                            .strip_prefix(prefix.as_str())
                            .is_some_and(|rest| rest.starts_with(' '))
                })
                .max_by_key(|(prefix, _)| prefix.len())
                .map(|(_, out)| out.clone())
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, cmd))
        }
    }

    const METADATA: &str = r#"{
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

    // 1. Real `check/tools/tests.rs:524` fixture: required Clippy rule observed as warning ->
    // `id: "check-tool-coverage"`, `error_category: "tool_coverage"`, `tool`, `invocation`, `target`, `tools`.
    let warning_stream = concat!(
        r#"{"reason":"compiler-message","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"},"message":{"message":"function is too complex","code":{"code":"clippy::cognitive_complexity"},"level":"warning","spans":[{"file_name":"src/lib.rs","line_start":10,"column_start":1,"is_primary":true}]}}"#,
        "\n",
        r#"{"reason":"compiler-artifact","package_id":"demo 0.1.0","target":{"kind":["lib"],"name":"demo"}}"#,
        "\n",
        r#"{"reason":"build-finished","success":true}"#,
        "\n",
    );
    let cov_config = ToolsConfig {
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
    let cov_runner = ScriptedRunner::new()
        .respond("cargo clippy --version", 0, "clippy 0.1.101")
        .respond("cargo metadata", 0, METADATA)
        .respond("cargo clippy --message-format=json", 0, warning_stream);
    let cov_result = check_tools_with_runner(Path::new("."), &cov_config, &cov_runner);
    assert_eq!(cov_result.outcome(), CheckOutcome::Incomplete);
    assert_eq!(cov_result.exit_code(), 2);

    let mut cov_json_buf = Vec::new();
    cov_result.report().write_json(&mut cov_json_buf).unwrap();
    let cov_json = String::from_utf8(cov_json_buf).unwrap();
    assert!(cov_json.contains(r#""error_category":"tool_coverage""#));

    let parsed_cov = parse_check_report_json(&cov_json, "tool_coverage fixture").unwrap();
    assert_eq!(parsed_cov.outcome(), "incomplete");
    assert!(!parsed_cov.is_complete());
    assert_eq!(parsed_cov.diagnostics().len(), 1);
    let cov_diag = &parsed_cov.diagnostics()[0];
    assert_eq!(cov_diag.id(), "check-tool-coverage");
    assert_eq!(cov_diag.rule(), "clippy::cognitive_complexity");
    assert_eq!(cov_diag.error_category(), Some("tool_coverage"));
    assert_eq!(cov_diag.tool(), Some("clippy"));
    assert!(cov_diag.invocation().is_some());
    assert_eq!(cov_diag.target(), Some("demo:demo (lib)"));
    let cov_tools = parsed_cov.tools().unwrap();
    assert_eq!(cov_tools.len(), 2);
    assert_eq!(cov_tools[0].name(), "rustfmt");
    assert_eq!(cov_tools[0].status(), "disabled");
    assert_eq!(cov_tools[1].name(), "clippy");
    assert_eq!(cov_tools[1].status(), "incomplete");

    let cov_agreement = compare_check_surfaces(
        cov_result.report(),
        cov_result.exit_code(),
        &cov_json,
        "tool_coverage surface",
    )
    .unwrap();
    assert_eq!(cov_agreement.exit_code(), 2);
    assert!(!cov_agreement.is_complete());
    assert_eq!(cov_agreement.diagnostic_count(), 1);

    let cov_migrated = migrate_report_str(&cov_json).unwrap();
    assert_eq!(cov_migrated.source_version(), ReportSchemaVersion::V1);
    let cov_cmp = verify_migrated_report(&cov_json, &cov_json, "tool_coverage migration").unwrap();
    assert!(!cov_cmp.is_complete());
    assert_eq!(cov_cmp.finding_count(), 1);

    // Controls for `target`, `tool`, `invocation`, `error_category`, and `tools` loss/drift.
    let cov_inv_fragment = format!(r#","invocation":"{}""#, cov_diag.invocation().unwrap());
    let cov_without_tools = {
        let idx = cov_json.find(r#","tools":["#).unwrap();
        format!("{}}}\n", &cov_json[..idx])
    };
    for (label, tampered) in [
        (
            "dropped target",
            cov_json.replacen(r#","target":"demo:demo (lib)""#, "", 1),
        ),
        (
            "mutated target",
            cov_json.replacen(
                r#""target":"demo:demo (lib)""#,
                r#""target":"demo:other (bin)""#,
                1,
            ),
        ),
        (
            "dropped diagnostic tool",
            cov_json.replacen(r#","tool":"clippy""#, "", 1),
        ),
        (
            "dropped diagnostic invocation",
            cov_json.replacen(&cov_inv_fragment, "", 1),
        ),
        (
            "mutated error_category",
            cov_json.replacen(
                r#""error_category":"tool_coverage""#,
                r#""error_category":"tool_execution""#,
                1,
            ),
        ),
        ("dropped tools array", cov_without_tools),
        (
            "mutated tool status",
            cov_json.replacen(
                r#""name":"clippy","status":"incomplete""#,
                r#""name":"clippy","status":"passed""#,
                1,
            ),
        ),
    ] {
        assert!(
            matches!(
                compare_check_surfaces(cov_result.report(), 2, &tampered, label),
                Err(ContractError::SurfaceMismatch { .. })
            ),
            "{label}: expected SurfaceMismatch"
        );
        assert!(
            matches!(
                verify_migrated_report(&cov_json, &tampered, label),
                Err(ContractError::MigrationDrift { .. })
            ),
            "{label}: expected MigrationDrift"
        );
    }

    // 2. Real `check/tools/tests.rs:3072-3100` & `render.rs:356-366` fixture:
    // `rustfmt::format` diagnostic with line/column position and `byte_start: null, byte_end: null`.
    let fmt_config = ToolsConfig {
        format: FormatConfig { enabled: true },
        clippy: ClippyConfig { enabled: false },
        ..ToolsConfig::default()
    };
    let fmt_runner = ScriptedRunner::new()
        .respond("cargo fmt --version", 0, "rustfmt 1.11.0-stable")
        .respond("cargo metadata", 0, METADATA)
        .respond(
            "cargo fmt --all -- --check --color=never",
            1,
            "Diff in /repo/src/lib.rs:1:\n-fn a(){}\n+fn a() {}\n",
        );
    let fmt_result = check_tools_with_runner(Path::new("/repo"), &fmt_config, &fmt_runner);
    assert_eq!(fmt_result.outcome(), CheckOutcome::Violation);
    assert_eq!(fmt_result.exit_code(), 1);

    let mut fmt_json_buf = Vec::new();
    fmt_result.report().write_json(&mut fmt_json_buf).unwrap();
    let fmt_json = String::from_utf8(fmt_json_buf).unwrap();
    assert!(
        fmt_json.contains(
            r#""location":{"path":"src/lib.rs","position":{"line":1,"column":1,"byte_start":null,"byte_end":null}}"#
        ),
        "{fmt_json}"
    );

    let parsed_fmt = parse_check_report_json(&fmt_json, "rustfmt null-byte position").unwrap();
    let fmt_diag = &parsed_fmt.diagnostics()[0];
    let fmt_pos = fmt_diag.position().unwrap();
    assert_eq!(fmt_pos.line(), 1);
    assert_eq!(fmt_pos.column(), 1);
    assert_eq!(fmt_pos.byte_start(), None);
    assert_eq!(fmt_pos.byte_end(), None);
    assert_eq!(fmt_diag.tool(), Some("rustfmt"));
    assert_eq!(fmt_diag.invocation(), Some("rustfmt:0:all"));

    compare_check_surfaces(
        fmt_result.report(),
        fmt_result.exit_code(),
        &fmt_json,
        "rustfmt null-byte surface",
    )
    .unwrap();
    verify_migrated_report(&fmt_json, &fmt_json, "rustfmt null-byte migration").unwrap();

    // Half-null byte offsets fail closed as invalid JSON in both parsers.
    for half_null in [
        fmt_json.replacen(
            r#""byte_start":null,"byte_end":null"#,
            r#""byte_start":0,"byte_end":null"#,
            1,
        ),
        fmt_json.replacen(
            r#""byte_start":null,"byte_end":null"#,
            r#""byte_start":null,"byte_end":4"#,
            1,
        ),
    ] {
        assert!(matches!(
            parse_check_report_json(&half_null, "half-null bytes"),
            Err(ContractError::InvalidReportJson { .. })
        ));
        assert!(migrate_report_str(&half_null).is_err());
    }

    // Every CheckErrorKind category is accepted by both report parsers.
    for kind in [
        CheckErrorKind::Discovery,
        CheckErrorKind::Read,
        CheckErrorKind::Parse,
        CheckErrorKind::Empty,
        CheckErrorKind::ToolMissing,
        CheckErrorKind::ToolExecution,
        CheckErrorKind::ToolMalformed,
        CheckErrorKind::ToolCoverage,
    ] {
        let mut cat_json = cov_json.replacen(
            r#""error_category":"tool_coverage""#,
            &format!(r#""error_category":"{}""#, kind.as_str()),
            1,
        );
        match kind {
            CheckErrorKind::Discovery => {
                cat_json =
                    cat_json.replacen(r#""discovery_errors":0"#, r#""discovery_errors":1"#, 1);
            }
            CheckErrorKind::Read => {
                cat_json = cat_json
                    .replacen(r#""selected":0"#, r#""selected":1"#, 1)
                    .replacen(r#""read_errors":0"#, r#""read_errors":1"#, 1);
            }
            CheckErrorKind::Parse => {
                cat_json = cat_json
                    .replacen(r#""selected":0"#, r#""selected":1"#, 1)
                    .replacen(r#""parse_errors":0"#, r#""parse_errors":1"#, 1);
            }
            _ => {}
        }
        let reparsed = parse_check_report_json(&cat_json, kind.as_str()).unwrap();
        assert_eq!(
            reparsed.diagnostics()[0].error_category(),
            Some(kind.as_str())
        );
        assert!(migrate_report_str(&cat_json).is_ok(), "{}", kind.as_str());
    }

    // 3. End-to-end CLI `--preset strict` vs `check_project` verifies `policy` preservation and loss detection.
    let policy_fixture = TempFixture::new("policy-surface");
    policy_fixture.write("src/lib.rs", VIOLATING_SOURCE);
    let cli_strict = Command::new(env!("CARGO_BIN_EXE_ruvek"))
        .args(["check", "--json", "--preset", "strict"])
        .arg(&policy_fixture.0)
        .output()
        .unwrap();
    let strict_code = u8::try_from(cli_strict.status.code().unwrap()).unwrap();
    let strict_json = String::from_utf8(cli_strict.stdout).unwrap();
    assert!(
        strict_json.contains(r#""policy":{"preset":"strict""#),
        "{strict_json}"
    );

    let mut cfg_overrides = ConfigInvocationOverrides::new();
    cfg_overrides.set_preset(Preset::Strict).unwrap();
    let sdk_strict = check_project(
        &policy_fixture.0,
        &cfg_overrides,
        &ProjectProfile::new(),
        &RuleInvocationOverrides::new(),
    )
    .unwrap();
    let strict_agreement = compare_check_surfaces(
        sdk_strict.report(),
        strict_code,
        &strict_json,
        "ruvek check --json --preset strict",
    )
    .unwrap();
    assert_eq!(strict_agreement.exit_code(), 1);

    // Comparing a report WITH `policy` against `ruvek::check::check` (which has `policy: None`)
    // or dropping `policy` from CLI JSON must fail closed with `SurfaceMismatch`.
    let sdk_without_policy = ruvek::check::check(&policy_fixture.0);
    assert!(matches!(
        compare_check_surfaces(
            &sdk_without_policy,
            strict_code,
            &strict_json,
            "policy presence mismatch"
        ),
        Err(ContractError::SurfaceMismatch { .. })
    ));
}
