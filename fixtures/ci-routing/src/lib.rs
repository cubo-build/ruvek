//! Isolated evaluation fixture for `cubo-build/ruvek#68`:
//! Audit build routing in workflow steps.

pub mod audit;
pub mod ci;
pub mod model;
#[allow(dead_code)]
pub mod shell_words;
pub mod workflow;
