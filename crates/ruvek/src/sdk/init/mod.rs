// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Versioned project configuration loading, layered resolution, and idempotent
//! initialization preview shared by the Rust SDK and CLI.
//!
//! Configuration values resolve in this exact order:
//! 1. Built-in defaults
//! 2. Active framework [`Preset`]
//! 3. Persisted [`ProjectConfig`] from `ruvek.toml`
//! 4. Transient [`InvocationOverrides`] (never written to disk)
//!
//! Rule registration and rule aliases live outside this module.

pub mod cli;
mod config;
mod error;
mod plan;
mod preset;

pub use config::{
    CONFIG_FILE_NAME, CONFIG_VERSION, EffectiveConfig, InvocationOverrides, LoadedProject,
    ProjectConfig, ValueSource, load_project, resolve_effective,
};
pub use error::{InitError, UnknownNameError};
pub use plan::{
    ApplyOutcome, ConfigDiff, Confirmation, DiffLine, InitPlan, InitRequest, plan_init,
};
pub use preset::{Module, Preset};
