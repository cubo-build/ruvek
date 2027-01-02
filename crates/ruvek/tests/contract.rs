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

    for (cmd, expected_replacement) in [("scan", "check"), ("lint", "check"), ("configure", "init")]
    {
        let err = inventory.parse_invocation(&["ruvek", cmd]).unwrap_err();
        assert_eq!(
            err,
            ContractError::RetiredCommand {
                command: cmd.to_owned(),
                status: RetiredStatus::ReplacedBy(expected_replacement),
                example: format!("ruvek {cmd}"),
            }
        );
        let rendered = err.to_string();
        assert!(rendered.contains(expected_replacement), "{rendered}");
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

    // Incompatible report schema versions fail closed with the affected example.
    let v0_report = r#"{"schema_version":0,"scope":".","outcome":"passed","complete":true,"coverage":{"selected":1,"examined":1,"read_errors":0,"parse_errors":0,"discovery_errors":0},"diagnostics":[]}"#;
    let err = parse_check_report_json(v0_report, "ruvek check . --json").unwrap_err();
    assert_eq!(
        err,
        ContractError::UnsupportedReportVersion {
            found: 0,
            expected: CURRENT_CHECK_SCHEMA_VERSION,
            example: "ruvek check . --json".to_owned(),
        }
    );

    let v99_report = r#"{"schema_version":99,"scope":".","outcome":"passed","complete":true,"coverage":{"selected":1,"examined":1,"read_errors":0,"parse_errors":0,"discovery_errors":0},"diagnostics":[]}"#;
    let err = parse_check_report_json(v99_report, "future-report").unwrap_err();
    assert_eq!(
        err,
        ContractError::UnsupportedReportVersion {
            found: 99,
            expected: CURRENT_CHECK_SCHEMA_VERSION,
            example: "future-report".to_owned(),
        }
    );

    // Malformed JSON fails closed.
    let err = parse_check_report_json("{not-json", "broken-report").unwrap_err();
    assert!(matches!(err, ContractError::InvalidReportJson { .. }));
}

#[test]
fn migrated_reports_must_preserve_scope_findings_and_completion() {
    let previous_v0 = concat!(
        r#"{"schema_version":0,"scope":".","outcome":"violation","complete":true,"#,
        r#""coverage":{"selected":1,"examined":1,"read_errors":0,"parse_errors":0,"discovery_errors":0},"#,
        r#""diagnostics":[{"id":"test-conditional-assertion","rule":"test-conditional-assertion","#,
        r#""status":"violation","location":{"path":"src/lib.rs"}}]}"#
    );
    let migrated_v1 = concat!(
        r#"{"schema_version":1,"scope":".","outcome":"violation","complete":true,"#,
        r#""coverage":{"selected":1,"examined":1,"read_errors":0,"parse_errors":0,"discovery_errors":0},"#,
        r#""diagnostics":[{"id":"test-conditional-assertion","rule":"test-conditional-assertion","#,
        r#""status":"violation","location":{"path":"src/lib.rs"}}]}"#
    );

    let comparison = verify_migrated_report(previous_v0, migrated_v1, "v0->v1 fixture").unwrap();
    assert_eq!(comparison.previous_version(), 0);
    assert_eq!(comparison.migrated_version(), 1);
    assert_eq!(comparison.scope(), ".");
    assert!(comparison.is_complete());
    assert_eq!(comparison.finding_count(), 1);

    // Negative: dropping a finding during migration fails closed.
    let dropped_finding = concat!(
        r#"{"schema_version":1,"scope":".","outcome":"violation","complete":true,"#,
        r#""coverage":{"selected":1,"examined":1,"read_errors":0,"parse_errors":0,"discovery_errors":0},"#,
        r#""diagnostics":[]}"#
    );
    let err = verify_migrated_report(previous_v0, dropped_finding, "lossy migration").unwrap_err();
    assert!(matches!(err, ContractError::MigrationDrift { .. }), "{err}");

    // Negative: flipping completion during migration fails closed.
    let flipped_complete = migrated_v1.replace("\"complete\":true", "\"complete\":false");
    let err =
        verify_migrated_report(previous_v0, &flipped_complete, "completion drift").unwrap_err();
    assert!(matches!(err, ContractError::MigrationDrift { .. }), "{err}");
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

    // 2. Violating example agrees across CLI and SDK.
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
    let readme_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../README.md");
    let readme = fs::read_to_string(readme_path).unwrap();
    let extracted = CommandInventory::extract_documented_commands(&readme);
    assert!(
        !extracted.is_empty(),
        "expected documented `ruvek` commands in README.md"
    );

    let inventory = CommandInventory::installed();
    for cmd in &extracted {
        // Normalize placeholder tokens like `[DIRECTORY]` to a concrete path for parser check.
        let normalized: Vec<String> = cmd
            .tokens()
            .iter()
            .map(|tok| {
                if tok == "[DIRECTORY]" {
                    ".".to_owned()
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
        } else {
            assert_eq!(parsed.safety(), OperationSafety::SafeReadOnly);
        }
    }
}
