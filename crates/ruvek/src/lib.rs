//! Ruvek is an agent-first engineering framework for Rust.

mod check;
// Internal test-runner catalog and reconciliation engine; wired once consumers connect.
#[allow(dead_code)]
mod test;

pub use check::{CheckDiagnostic, CheckOutcome, CheckReport, check};
