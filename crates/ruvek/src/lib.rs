//! Ruvek is an agent-first engineering framework for Rust.

pub mod build;
mod check;

pub use check::{CheckDiagnostic, CheckOutcome, CheckReport, check};
