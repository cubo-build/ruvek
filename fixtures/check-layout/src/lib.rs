pub mod config;
pub mod evaluator;
#[allow(dead_code, unexpected_cfgs)]
pub mod path_glob;
pub mod walker;

pub use config::{ClassificationConfig, ExcludedCategory, FixtureLimit};
pub use evaluator::{
    AmbiguousClassification, ClassifiedEvaluator, DirectoryReport, EvaluationReport,
    NestedProductionConflict, PhaseTimings, RawCountEvaluator, ScanOutcome,
};
pub use walker::{CoverageGap, WalkErrorKind, WalkResult, walk_tree};
