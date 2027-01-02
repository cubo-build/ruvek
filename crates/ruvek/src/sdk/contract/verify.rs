// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Surface parity comparison between CLI JSON/exit codes and SDK report values,
//! plus the predict-run-correct walkthrough model.

#[cfg(feature = "check")]
use super::inventory::ContractError;
#[cfg(feature = "check")]
use super::report::{ReportSummary, parse_check_report_json};

#[cfg(feature = "check")]
use crate::check::{CheckErrorKind, CheckOutcome, CheckReport};

/// Verified agreement between CLI exit code + JSON report and SDK [`CheckReport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SurfaceAgreement {
    exit_code: u8,
    schema_version: u32,
    outcome: String,
    complete: bool,
    diagnostic_count: usize,
}

impl SurfaceAgreement {
    /// Exit code agreed upon by CLI and SDK.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        self.exit_code
    }

    /// JSON report schema version agreed upon by CLI and SDK.
    #[must_use]
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Outcome string (`passed`, `violation`, or `incomplete`).
    #[must_use]
    pub fn outcome(&self) -> &str {
        &self.outcome
    }

    /// Completion flag agreed upon by CLI and SDK.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.complete
    }

    /// Number of diagnostics agreed upon by CLI and SDK.
    #[must_use]
    pub const fn diagnostic_count(&self) -> usize {
        self.diagnostic_count
    }
}

/// Phase in a predict-run-correct verification walkthrough.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WalkthroughPhase {
    /// Initial prediction before running the command.
    Predict,
    /// Observed execution against the fixture.
    Run,
    /// Re-execution after correcting the fixture or command.
    Correct,
}

/// One recorded step in a predict-run-correct walkthrough.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalkthroughStep {
    phase: WalkthroughPhase,
    predicted_exit: u8,
    observed_exit: u8,
    summary: String,
}

impl WalkthroughStep {
    /// Creates a walkthrough step record.
    #[must_use]
    pub fn new(
        phase: WalkthroughPhase,
        predicted_exit: u8,
        observed_exit: u8,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            phase,
            predicted_exit,
            observed_exit,
            summary: summary.into(),
        }
    }

    /// Phase of this step.
    #[must_use]
    pub const fn phase(&self) -> WalkthroughPhase {
        self.phase
    }

    /// Exit code predicted before running.
    #[must_use]
    pub const fn predicted_exit(&self) -> u8 {
        self.predicted_exit
    }

    /// Exit code observed during execution.
    #[must_use]
    pub const fn observed_exit(&self) -> u8 {
        self.observed_exit
    }

    /// Whether the observed exit code matched the prediction.
    #[must_use]
    pub const fn matched_prediction(&self) -> bool {
        self.predicted_exit == self.observed_exit
    }

    /// Human-readable summary of what occurred in this step.
    #[must_use]
    pub fn summary(&self) -> &str {
        &self.summary
    }
}

/// Compares a CLI JSON report and exit code against an SDK [`CheckReport`].
///
/// # Errors
/// Returns [`ContractError::InvalidReportJson`], [`ContractError::UnsupportedReportVersion`], or
/// [`ContractError::SurfaceMismatch`] if exit codes, schema version, provenance, outcome,
/// coverage, or diagnostic evidence (positions, messages, actions, categories, excerpts) disagree.
#[cfg(feature = "check")]
pub fn compare_check_surfaces(
    sdk_report: &CheckReport,
    cli_exit_code: u8,
    cli_json: &str,
    example: &str,
) -> Result<SurfaceAgreement, ContractError> {
    let parsed = parse_check_report_json(cli_json, example)?;
    compare_parsed_report(sdk_report, cli_exit_code, &parsed, example)
}

#[cfg(feature = "check")]
fn compare_parsed_report(
    sdk_report: &CheckReport,
    cli_exit_code: u8,
    parsed: &ReportSummary,
    example: &str,
) -> Result<SurfaceAgreement, ContractError> {
    let sdk_exit_code = match sdk_report.outcome() {
        CheckOutcome::Passed => 0,
        CheckOutcome::Violation => 1,
        CheckOutcome::Incomplete => 2,
    };
    if cli_exit_code != sdk_exit_code {
        return Err(ContractError::SurfaceMismatch {
            reason: format!(
                "exit code disagreed: CLI returned {cli_exit_code}, SDK expected {sdk_exit_code}"
            ),
            example: example.to_owned(),
        });
    }
    if parsed.schema_version() != u64::from(sdk_report.schema_version()) {
        return Err(ContractError::SurfaceMismatch {
            reason: format!(
                "schema_version disagreed: CLI {}, SDK {}",
                parsed.schema_version(),
                sdk_report.schema_version()
            ),
            example: example.to_owned(),
        });
    }
    if parsed.scope() != sdk_report.scope() {
        return Err(ContractError::SurfaceMismatch {
            reason: format!(
                "scope disagreed: CLI `{}`, SDK `{}`",
                parsed.scope(),
                sdk_report.scope()
            ),
            example: example.to_owned(),
        });
    }
    let sdk_revision = sdk_report.revision().unwrap_or("unavailable");
    if parsed.revision() != sdk_revision {
        return Err(ContractError::SurfaceMismatch {
            reason: format!(
                "revision disagreed: CLI `{}`, SDK `{sdk_revision}`",
                parsed.revision()
            ),
            example: example.to_owned(),
        });
    }
    if parsed.tool_name() != sdk_report.tool() || parsed.tool_version() != sdk_report.tool_version()
    {
        return Err(ContractError::SurfaceMismatch {
            reason: format!(
                "tool metadata disagreed: CLI `{} {}`, SDK `{} {}`",
                parsed.tool_name(),
                parsed.tool_version(),
                sdk_report.tool(),
                sdk_report.tool_version()
            ),
            example: example.to_owned(),
        });
    }
    if parsed.outcome() != sdk_report.outcome().as_str() {
        return Err(ContractError::SurfaceMismatch {
            reason: format!(
                "outcome disagreed: CLI `{}`, SDK `{}`",
                parsed.outcome(),
                sdk_report.outcome().as_str()
            ),
            example: example.to_owned(),
        });
    }
    if parsed.is_complete() != sdk_report.is_complete() {
        return Err(ContractError::SurfaceMismatch {
            reason: format!(
                "complete disagreed: CLI {}, SDK {}",
                parsed.is_complete(),
                sdk_report.is_complete()
            ),
            example: example.to_owned(),
        });
    }

    let cov = sdk_report.coverage();
    if parsed.selected() != cov.selected() as u64
        || parsed.examined() != cov.examined() as u64
        || parsed.read_errors() != cov.read_errors() as u64
        || parsed.parse_errors() != cov.parse_errors() as u64
        || parsed.discovery_errors() != cov.discovery_errors() as u64
    {
        return Err(ContractError::SurfaceMismatch {
            reason: format!(
                "coverage disagreed: CLI ({},{},{},{},{}) vs SDK ({},{},{},{},{})",
                parsed.selected(),
                parsed.examined(),
                parsed.read_errors(),
                parsed.parse_errors(),
                parsed.discovery_errors(),
                cov.selected(),
                cov.examined(),
                cov.read_errors(),
                cov.parse_errors(),
                cov.discovery_errors(),
            ),
            example: example.to_owned(),
        });
    }

    let sdk_diags = sdk_report.diagnostics();
    if parsed.diagnostics().len() != sdk_diags.len() {
        return Err(ContractError::SurfaceMismatch {
            reason: format!(
                "diagnostic count disagreed: CLI {}, SDK {}",
                parsed.diagnostics().len(),
                sdk_diags.len()
            ),
            example: example.to_owned(),
        });
    }
    for (cli_diag, sdk_diag) in parsed.diagnostics().iter().zip(sdk_diags.iter()) {
        let sdk_path = crate::check::wire_path(sdk_diag.location().path());
        let sdk_status = if sdk_diag.is_violation() {
            "violation"
        } else {
            "incomplete"
        };
        let sdk_category = sdk_diag.error_kind().map(CheckErrorKind::as_str);
        let sdk_pos = sdk_diag.location().position().map(|(line, column)| {
            let (byte_start, byte_end) = match sdk_diag.location().byte_range() {
                Some(bytes) => (Some(bytes.start as u64), Some(bytes.end as u64)),
                None => (None, None),
            };
            (line as u64, column as u64, byte_start, byte_end)
        });
        let cli_pos = cli_diag
            .position()
            .map(|pos| (pos.line(), pos.column(), pos.byte_start(), pos.byte_end()));
        let sdk_excerpt = sdk_diag
            .excerpt()
            .map(|ex| (ex.text(), ex.column() as u64, ex.is_truncated()));
        let cli_excerpt = cli_diag
            .excerpt()
            .map(|ex| (ex.text(), ex.column(), ex.is_truncated()));

        if cli_diag.id() != sdk_diag.id()
            || cli_diag.rule() != sdk_diag.rule()
            || cli_diag.status() != sdk_status
            || cli_diag.message() != sdk_diag.message()
            || cli_diag.action() != sdk_diag.action()
            || cli_diag.error_category() != sdk_category
            || cli_diag.path() != sdk_path
            || cli_pos != sdk_pos
            || cli_excerpt != sdk_excerpt
            || cli_diag.tool() != sdk_diag.tool()
            || cli_diag.invocation() != sdk_diag.invocation()
            || cli_diag.target() != sdk_diag.target()
        {
            return Err(ContractError::SurfaceMismatch {
                reason: format!(
                    "diagnostic evidence disagreed at `{sdk_path}` for `{}`",
                    sdk_diag.id()
                ),
                example: example.to_owned(),
            });
        }
    }

    match (parsed.policy(), sdk_report.policy()) {
        (None, None) => {}
        (Some(cli_pol), Some(sdk_pol)) => {
            let blocking_equal = cli_pol.blocking_rules().len() == sdk_pol.blocking_rules().len()
                && cli_pol
                    .blocking_rules()
                    .iter()
                    .zip(sdk_pol.blocking_rules().iter())
                    .all(|(a, b)| a == b);
            let off_equal = cli_pol.off_rules().len() == sdk_pol.off_rules().len()
                && cli_pol
                    .off_rules()
                    .iter()
                    .zip(sdk_pol.off_rules().iter())
                    .all(|(a, b)| a == b);
            if cli_pol.preset() != sdk_pol.preset()
                || cli_pol.check_module_enabled() != sdk_pol.check_module_enabled()
                || !blocking_equal
                || !off_equal
            {
                return Err(ContractError::SurfaceMismatch {
                    reason: "policy metadata disagreed between CLI JSON and SDK report".to_owned(),
                    example: example.to_owned(),
                });
            }
        }
        _ => {
            return Err(ContractError::SurfaceMismatch {
                reason: "policy presence disagreed between CLI JSON and SDK report".to_owned(),
                example: example.to_owned(),
            });
        }
    }

    match (parsed.tools(), sdk_report.tool_evidence()) {
        (None, None) => {}
        (Some(cli_tools), Some(sdk_tools)) => {
            let tools_equal = cli_tools.len() == sdk_tools.len()
                && cli_tools
                    .iter()
                    .zip(sdk_tools.iter())
                    .all(|(cli_tool, sdk_tool)| {
                        cli_tool.name() == sdk_tool.name
                            && cli_tool.status() == sdk_tool.status
                            && cli_tool.invocations() == sdk_tool.invocations
                            && cli_tool.coverage().required_targets() == sdk_tool.required_targets
                            && cli_tool.coverage().checked_targets() == sdk_tool.checked_targets
                            && cli_tool.coverage().missing_targets() == sdk_tool.missing_targets
                    });
            if !tools_equal {
                return Err(ContractError::SurfaceMismatch {
                    reason: "tool execution evidence disagreed between CLI JSON and SDK report"
                        .to_owned(),
                    example: example.to_owned(),
                });
            }
        }
        _ => {
            return Err(ContractError::SurfaceMismatch {
                reason:
                    "tool execution evidence presence disagreed between CLI JSON and SDK report"
                        .to_owned(),
                example: example.to_owned(),
            });
        }
    }

    Ok(SurfaceAgreement {
        exit_code: cli_exit_code,
        schema_version: sdk_report.schema_version(),
        outcome: parsed.outcome().to_owned(),
        complete: parsed.is_complete(),
        diagnostic_count: sdk_diags.len(),
    })
}

#[cfg(all(test, feature = "check"))]
mod tests {
    use std::io;
    use std::path::Path;

    use super::compare_check_surfaces;
    use crate::check::profiles::TEST_CONDITIONAL_ASSERTION_ID;
    use crate::check::tools::{
        ClippyConfig, CommandRunner, FormatConfig, ToolOutput, ToolsConfig, check_tools_with_runner,
    };
    use crate::check::{CheckOutcome, PolicySummary};
    use crate::sdk::contract::{ContractError, parse_check_report_json, verify_migrated_report};
    use crate::sdk::upgrade::migrate_report_str;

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

    struct DiffRunner;

    impl CommandRunner for DiffRunner {
        fn run(&self, _: &Path, program: &str, args: &[&str]) -> io::Result<ToolOutput> {
            let cmd = std::iter::once(program)
                .chain(args.iter().copied())
                .collect::<Vec<_>>()
                .join(" ");
            let (status, stdout) = if cmd == "cargo fmt --version" {
                (0, "rustfmt 1.11.0-stable")
            } else if cmd.starts_with("cargo metadata") {
                (0, LIB_AND_EXAMPLE_METADATA)
            } else if cmd == "cargo fmt --all -- --check --color=never" {
                (1, "Diff in /repo/src/lib.rs:1:\n-fn a(){}\n+fn a() {}\n")
            } else {
                return Err(io::Error::new(io::ErrorKind::NotFound, cmd));
            };
            Ok(ToolOutput {
                status: Some(status),
                stdout: stdout.to_owned(),
                stderr: String::new(),
            })
        }
    }

    #[test]
    fn coexisting_tools_and_policy_report_preserves_every_field_and_rejects_loss() {
        // Replicates the real coexistence fixture from `check/tools/tests.rs:3072-3100`
        // (`CheckReport::new_tools()` + `with_policy(...)` + `rustfmt::format` null-byte position).
        let active_policy = PolicySummary::new(
            "strict",
            true,
            vec![TEST_CONDITIONAL_ASSERTION_ID],
            vec!["comment-policy"],
        );
        let format_only = ToolsConfig {
            format: FormatConfig { enabled: true },
            clippy: ClippyConfig { enabled: false },
            ..ToolsConfig::default()
        };
        let report = check_tools_with_runner(Path::new("/repo"), &format_only, &DiffRunner)
            .into_report()
            .with_policy(active_policy);
        assert_eq!(report.outcome(), CheckOutcome::Violation);

        let mut json_buf = Vec::new();
        report.write_json(&mut json_buf).unwrap();
        let raw_json = String::from_utf8(json_buf).unwrap();
        assert!(
            raw_json.contains(
                r#""location":{"path":"src/lib.rs","position":{"line":1,"column":1,"byte_start":null,"byte_end":null}}"#
            ),
            "{raw_json}"
        );

        let parsed = parse_check_report_json(&raw_json, "tools+policy coexistence").unwrap();
        assert_eq!(parsed.diagnostics().len(), 1);
        let diag = &parsed.diagnostics()[0];
        let pos = diag.position().unwrap();
        assert_eq!(pos.line(), 1);
        assert_eq!(pos.column(), 1);
        assert_eq!(pos.byte_start(), None);
        assert_eq!(pos.byte_end(), None);
        assert_eq!(diag.tool(), Some("rustfmt"));
        assert_eq!(diag.invocation(), Some("rustfmt:0:all"));
        assert_eq!(diag.target(), None);
        assert_eq!(parsed.policy().unwrap().preset(), "strict");
        assert_eq!(parsed.tools().unwrap().len(), 2);

        let agreement =
            compare_check_surfaces(&report, 1, &raw_json, "tools+policy coexistence").unwrap();
        assert_eq!(agreement.exit_code(), 1);
        assert_eq!(agreement.diagnostic_count(), 1);

        let migrated = migrate_report_str(&raw_json).unwrap();
        assert!(!migrated.changed());
        let cmp =
            verify_migrated_report(&raw_json, &raw_json, "tools+policy v1 normalization").unwrap();
        assert_eq!(cmp.finding_count(), 1);

        // Field-loss and drift controls for coexisting policy, tools, tool provenance, and null bytes.
        let policy_fragment = concat!(
            r#","policy":{"preset":"strict","check_module":true,"#,
            r#""blocking":["test-conditional-assertion"],"off":["comment-policy"]}"#,
        );
        assert!(raw_json.contains(policy_fragment), "{raw_json}");
        let without_policy = raw_json.replacen(policy_fragment, "", 1);
        let without_tools = {
            let idx = raw_json.find(r#","tools":["#).unwrap();
            format!("{}}}\n", &raw_json[..idx])
        };

        for (label, tampered) in [
            ("dropped policy", without_policy),
            ("dropped tools", without_tools),
            (
                "dropped diagnostic tool",
                raw_json.replacen(r#","tool":"rustfmt""#, "", 1),
            ),
            (
                "dropped diagnostic invocation",
                raw_json.replacen(r#","invocation":"rustfmt:0:all""#, "", 1),
            ),
            (
                "null bytes changed to integers",
                raw_json.replacen(
                    r#""byte_start":null,"byte_end":null"#,
                    r#""byte_start":0,"byte_end":4"#,
                    1,
                ),
            ),
            (
                "position dropped to null",
                raw_json.replacen(
                    r#"{"line":1,"column":1,"byte_start":null,"byte_end":null}"#,
                    "null",
                    1,
                ),
            ),
            (
                "tool target coverage mutated",
                raw_json.replacen(r#""checked":["demo:demo (lib)"]"#, r#""checked":[]"#, 1),
            ),
        ] {
            assert!(
                matches!(
                    compare_check_surfaces(&report, 1, &tampered, label),
                    Err(ContractError::SurfaceMismatch { .. })
                ),
                "{label}: expected SurfaceMismatch"
            );
            assert!(
                matches!(
                    verify_migrated_report(&raw_json, &tampered, label),
                    Err(ContractError::MigrationDrift { .. })
                ),
                "{label}: expected MigrationDrift"
            );
        }
    }
}
