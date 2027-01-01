//! Ruvek is an agent-first engineering framework for Rust.

mod check;

pub use check::{CheckDiagnostic, CheckOutcome, CheckReport, check, check_postgres_migrations};
