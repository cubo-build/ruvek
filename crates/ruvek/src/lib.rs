//! Ruvek is an agent-first engineering framework for Rust.

#[cfg(feature = "build")]
pub mod build;
#[cfg(feature = "check")]
pub mod check;
pub mod project;
pub mod sdk;
