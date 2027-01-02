//! Isolated evaluation fixture for `cubo-build/ruvek#65`:
//! comparing a stable unused-dependency tool (`cargo-machete`) against
//! independent feature-by-target offline builds by removing one dependency
//! at a time in exclusive copies of a synthetic workspace.

pub mod identity;
pub mod json;
pub mod lockfile;
pub mod machete;
pub mod metadata;
pub mod oracle;
pub mod synthetic;
