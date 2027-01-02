// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Surface parity comparison between CLI JSON/exit codes and SDK report values,
//! plus the predict-run-correct walkthrough model.

#[cfg(feature = "check")]
use super::inventory::ContractError;
#[cfg(feature = "check")]
use super::report::{ReportSummary, parse_check_report_json};

#[cfg(feature = "check")]
use crate::check::{CheckOutcome, CheckReport};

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
/// [`ContractError::SurfaceMismatch`] if exit codes, schema version, outcome, coverage, or
/// diagnostics disagree.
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
        let sdk_path = sdk_diag
            .location()
            .path()
            .components()
            .map(|part| part.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
        let sdk_status = if sdk_diag.is_violation() {
            "violation"
        } else {
            "incomplete"
        };
        if cli_diag.id() != sdk_diag.id()
            || cli_diag.rule() != sdk_diag.rule()
            || cli_diag.status() != sdk_status
            || cli_diag.path() != sdk_path
        {
            return Err(ContractError::SurfaceMismatch {
                reason: format!(
                    "diagnostic entry disagreed: CLI ({}, {}, {}, {}) vs SDK ({}, {}, {}, {})",
                    cli_diag.id(),
                    cli_diag.rule(),
                    cli_diag.status(),
                    cli_diag.path(),
                    sdk_diag.id(),
                    sdk_diag.rule(),
                    sdk_status,
                    sdk_path,
                ),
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
