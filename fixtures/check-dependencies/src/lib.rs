//! Isolated investigation fixture for `cubo-build/ruvek#14`:
//! auditing dependency capabilities by resolved package identity.

pub mod capabilities;
pub mod identity;
pub mod json;
pub mod lockfile;
pub mod metadata;
pub mod scanner;
pub(crate) mod uses;
