// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Reusable equivalent-workload benchmark execution with consumer-defined setup,
//! execution, output validation, and guaranteed teardown.
//!
//! Warmup rounds, measured rounds, and teardown are strictly separated. Measured
//! rounds interleave control and candidate in balanced alternating order and
//! validate candidate outputs against control outputs before any timing summary
//! is produced. Missing or mismatched outputs invalidate the comparison even
//! when profiling is unavailable.

pub mod cli;
mod command;
mod format;
mod model;
mod runner;
#[cfg(test)]
mod tests;

pub use command::{CommandSpec, CommandWorkload, DEFAULT_TEARDOWN_TIMEOUT, validate_line_outputs};
pub use model::{
    BenchConfig, BenchError, BenchReport, BenchStatus, CURRENT_BENCH_SCHEMA_VERSION,
    EnvironmentMetadata, IncompleteReason, InterruptHandle, MAX_MEASURED_ROUNDS, MAX_WARMUP_ROUNDS,
    Phase, RawSample, RoundOrder, TeardownReport, TimingSummary, ValidationMismatch,
    ValidationOutcome, Variant,
};
pub use runner::{Clock, MonotonicClock, Workload, run, run_with_clock};
