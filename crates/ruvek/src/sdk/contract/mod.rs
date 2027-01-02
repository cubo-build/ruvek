// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! CLI and SDK contract verification for documented Ruvek commands and reports.
//!
//! This module derives a command inventory from the installed CLI interface, extracts
//! documented `ruvek` invocations from Markdown, classifies mutating operations as
//! requiring explicit opt-in, validates JSON report schema versions, and compares CLI
//! outputs against SDK values.
//!
//! # Predict, run, and correct walkthrough
//!
//! ```rust
//! use ruvek::sdk::contract::{
//!     CommandInventory, ContractError, OperationSafety, WalkthroughPhase, WalkthroughStep,
//! };
//!
//! let inventory = CommandInventory::installed();
//!
//! // 1. Predict: an example with a stale flag is rejected before execution.
//! let stale = ["ruvek", "init", "--legacy-flag"];
//! let err = inventory.validate_safe_replay(&stale).unwrap_err();
//! assert!(matches!(err, ContractError::StaleFlag { .. }));
//! let step1 = WalkthroughStep::new(WalkthroughPhase::Predict, 2, 2, "rejected stale flag");
//! assert!(step1.matched_prediction());
//!
//! // 2. Run: an opt-in mutating invocation is excluded from automatic safe replay.
//! let mutating = ["ruvek", "init", "--confirm"];
//! let opt_in = inventory.validate_safe_replay(&mutating).unwrap_err();
//! assert!(matches!(opt_in, ContractError::DestructiveOptInRequired { .. }));
//!
//! // 3. Correct: the safe preview command passes validation as read-only.
//! let safe = ["ruvek", "init", "--preset", "recommended"];
//! let parsed = inventory.validate_safe_replay(&safe).unwrap();
//! assert_eq!(parsed.safety(), OperationSafety::SafeReadOnly);
//! let step3 = WalkthroughStep::new(WalkthroughPhase::Correct, 0, 0, "safe preview validated");
//! assert!(step3.matched_prediction());
//! ```

mod cli_parse;
mod corpus;
mod fence;
mod inventory;
mod report;
mod snapshot;
mod verify;

#[cfg(feature = "bench")]
pub use cli_parse::{
    BENCH_USAGE, BenchFormat, BenchParseError, ParsedBenchArgs, ParsedBenchCommand,
    parse_bench_args,
};
#[cfg(feature = "build")]
pub use cli_parse::{CARGO_USAGE, CargoParseError, ParsedCargoCommand, parse_cargo_args};
#[cfg(feature = "check")]
pub use cli_parse::{
    CHECK_USAGE, CheckFormat, CheckParseError, ParsedCheckArgs, ParsedCheckCommand,
    parse_check_args,
};
pub use cli_parse::{CliParseError, ParsedCliCommand, parse_cli_args};
#[cfg(feature = "sandbox")]
pub use cli_parse::{
    ParsedSandboxArgs, ParsedSandboxCommand, SANDBOX_USAGE, SandboxParseError, parse_sandbox_args,
};
pub use inventory::{
    CommandInventory, CommandSpec, ContractError, DocumentedCommand, FlagSpec, OperationSafety,
    ParsedInvocation, RetiredCommand, RetiredStatus,
};
pub use report::{
    CURRENT_CHECK_SCHEMA_VERSION, MigrationComparison, ReportDiagnosticSummary, ReportExcerpt,
    ReportPolicy, ReportPosition, ReportSummary, ReportToolCoverage, ReportToolSummary,
    parse_check_report_json, verify_migrated_report,
};
pub use snapshot::{DirectoryDiff, DirectorySnapshot};
#[cfg(feature = "check")]
pub use verify::compare_check_surfaces;
pub use verify::{SurfaceAgreement, WalkthroughPhase, WalkthroughStep};
