// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Reversible local configuration and report upgrades across two schema versions.
//!
//! This module coordinates paired migrations of `ruvek.toml` (from synthetic
//! schema version `0` to [`crate::sdk::init::CONFIG_VERSION`]) and check reports
//! (from synthetic format version `0` to documented schema version `1`).
//!
//! All previews are read-only, unknown versions and lossy conversions fail
//! closed before modifying any file, and applying a plan saves original bytes
//! in a local scratch directory so post-stage failures restore every target
//! file byte for byte.

mod config;
mod error;
pub(crate) mod json;
mod plan;
pub(crate) mod report;

pub use config::{
    CURRENT_CONFIG_VERSION, ConfigSchemaVersion, EffectiveSnapshot, LEGACY_CONFIG_VERSION,
    MigratedConfig, migrate_config_str,
};
pub use error::{UpgradeError, UpgradeStage};
pub use plan::{StagedUpgrade, UpgradeOutcome, UpgradePlan, plan_upgrade};
pub use report::{
    CURRENT_REPORT_VERSION, LEGACY_REPORT_VERSION, MigratedReport, ReportCoverage, ReportExcerpt,
    ReportFinding, ReportPolicy, ReportPosition, ReportSchemaVersion, ReportSummary,
    ReportToolCoverage, ReportToolSummary, migrate_report_str,
};
