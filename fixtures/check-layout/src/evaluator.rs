use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::config::{ClassificationConfig, ExcludedCategory, is_source_file};
use crate::path_glob;
use crate::walker::{CoverageGap, walk_tree};

/// Overall outcome of a layout evaluation run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanOutcome {
    /// Complete coverage, zero limit violations, zero ambiguities, zero nested conflicts.
    WithinLimit,
    /// Complete coverage, at least one directory exceeded the fixture limit.
    LimitExceeded,
    /// Incomplete evidence (e.g., unreadable directory) or unresolved classification ambiguity.
    Incomplete,
}

impl ScanOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WithinLimit => "WithinLimit",
            Self::LimitExceeded => "LimitExceeded",
            Self::Incomplete => "Incomplete",
        }
    }
}

/// Recorded when a single source file matches more than one exclusion category.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmbiguousClassification {
    pub directory: PathBuf,
    pub path: PathBuf,
    pub matched_categories: Vec<ExcludedCategory>,
    pub matched_patterns: Vec<String>,
}

/// Recorded when an explicitly declared production source is located under a
/// path matched by one or more exclusion patterns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NestedProductionConflict {
    pub directory: PathBuf,
    pub path: PathBuf,
    pub matched_exclusions: Vec<ExcludedCategory>,
    pub matched_patterns: Vec<String>,
}

/// Per-directory counts and explicit path breakdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryReport {
    pub directory: PathBuf,
    pub raw_source_count: usize,
    pub raw_source_paths: Vec<PathBuf>,
    pub counted_production_count: usize,
    pub counted_production_paths: Vec<PathBuf>,
    pub excluded_paths: BTreeMap<ExcludedCategory, Vec<PathBuf>>,
    pub exceeds_limit: bool,
    pub limit: usize,
}

/// Non-overlapping phase timing and work counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PhaseTimings {
    pub walk_micros: u128,
    pub classify_micros: u128,
    pub aggregate_micros: u128,
    pub total_micros: u128,
    pub dirs_visited: usize,
    pub files_visited: usize,
    pub pattern_evaluations: usize,
}

/// Full structured report returned by both control and candidate evaluators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationReport {
    pub evaluator: &'static str,
    pub outcome: ScanOutcome,
    pub directories: BTreeMap<PathBuf, DirectoryReport>,
    pub violations: Vec<DirectoryReport>,
    pub ambiguities: Vec<AmbiguousClassification>,
    pub nested_production_conflicts: Vec<NestedProductionConflict>,
    pub coverage_gaps: Vec<CoverageGap>,
    pub timings: PhaseTimings,
}

impl EvaluationReport {
    pub fn directory(&self, dir: &str) -> Option<&DirectoryReport> {
        self.directories.get(Path::new(dir))
    }
}

/// Control evaluator: counts raw source files per directory without explicit
/// test/example/generated classification. Optionally applies legacy naive
/// directory skipping (`config.naive_skip_dirs`) and ignores unreadable folders
/// (fail-open baseline).
#[derive(Debug, Default)]
pub struct RawCountEvaluator;

impl RawCountEvaluator {
    pub fn evaluate(&self, root: &Path, config: &ClassificationConfig) -> EvaluationReport {
        let total_start = Instant::now();

        let walk_start = Instant::now();
        let walked = walk_tree(root, &config.naive_skip_dirs, false);
        let walk_micros = walk_start.elapsed().as_micros();

        let classify_start = Instant::now();
        let mut per_dir_sources: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
        for (dir, files) in walked.directories {
            let sources: Vec<PathBuf> = files.into_iter().filter(|f| is_source_file(f)).collect();
            if !sources.is_empty() {
                per_dir_sources.insert(dir, sources);
            }
        }
        let classify_micros = classify_start.elapsed().as_micros();

        let agg_start = Instant::now();
        let mut directories = BTreeMap::new();
        let mut violations = Vec::new();
        for (dir, sources) in per_dir_sources {
            let count = sources.len();
            let exceeds = count > config.limit.max_files;
            let report = DirectoryReport {
                directory: dir.clone(),
                raw_source_count: count,
                raw_source_paths: sources.clone(),
                counted_production_count: count,
                counted_production_paths: sources,
                excluded_paths: BTreeMap::new(),
                exceeds_limit: exceeds,
                limit: config.limit.max_files,
            };
            if exceeds {
                violations.push(report.clone());
            }
            directories.insert(dir, report);
        }
        let aggregate_micros = agg_start.elapsed().as_micros();
        let total_micros = total_start.elapsed().as_micros();

        let outcome = if violations.is_empty() {
            ScanOutcome::WithinLimit
        } else {
            ScanOutcome::LimitExceeded
        };

        EvaluationReport {
            evaluator: "control:raw-count",
            outcome,
            directories,
            violations,
            ambiguities: Vec::new(),
            nested_production_conflicts: Vec::new(),
            coverage_gaps: Vec::new(),
            timings: PhaseTimings {
                walk_micros,
                classify_micros,
                aggregate_micros,
                total_micros,
                dirs_visited: walked.dirs_visited,
                files_visited: walked.files_visited,
                pattern_evaluations: 0,
            },
        }
    }
}

/// Candidate evaluator: walks the full tree without naive directory pruning,
/// records unreadable directories as incomplete evidence, classifies every
/// source file against all explicit pattern groups without short-circuiting,
/// surfaces overlapping patterns as visible ambiguities, and prevents any
/// exclusion pattern from hiding a declared production source.
#[derive(Debug, Default)]
pub struct ClassifiedEvaluator;

impl ClassifiedEvaluator {
    pub fn evaluate(&self, root: &Path, config: &ClassificationConfig) -> EvaluationReport {
        let total_start = Instant::now();

        let walk_start = Instant::now();
        let walked = walk_tree(root, &[], true);
        let walk_micros = walk_start.elapsed().as_micros();

        let classify_start = Instant::now();
        let mut pattern_evaluations = 0usize;
        let mut directories = BTreeMap::new();
        let mut ambiguities = Vec::new();
        let mut nested_production_conflicts = Vec::new();

        for (dir, files) in walked.directories {
            let sources: Vec<PathBuf> = files.into_iter().filter(|f| is_source_file(f)).collect();
            if sources.is_empty() {
                continue;
            }

            let mut production_paths = Vec::new();
            let mut excluded_paths: BTreeMap<ExcludedCategory, Vec<PathBuf>> = BTreeMap::new();

            for file in &sources {
                let prod_matches =
                    matching_patterns(&config.production_sources, file, &mut pattern_evaluations);
                let test_matches =
                    matching_patterns(&config.test_patterns, file, &mut pattern_evaluations);
                let example_matches =
                    matching_patterns(&config.example_patterns, file, &mut pattern_evaluations);
                let gen_matches =
                    matching_patterns(&config.generated_patterns, file, &mut pattern_evaluations);

                let mut matched_categories = Vec::new();
                let mut matched_patterns = Vec::new();

                if !test_matches.is_empty() {
                    matched_categories.push(ExcludedCategory::LocalTest);
                    matched_patterns.extend(test_matches);
                }
                if !example_matches.is_empty() {
                    matched_categories.push(ExcludedCategory::Example);
                    matched_patterns.extend(example_matches);
                }
                if !gen_matches.is_empty() {
                    matched_categories.push(ExcludedCategory::Generated);
                    matched_patterns.extend(gen_matches);
                }

                if !prod_matches.is_empty() {
                    // Explicitly declared production source: never hidden by exclusions.
                    production_paths.push(file.clone());
                    if !matched_categories.is_empty() {
                        nested_production_conflicts.push(NestedProductionConflict {
                            directory: dir.clone(),
                            path: file.clone(),
                            matched_exclusions: matched_categories,
                            matched_patterns,
                        });
                    }
                    continue;
                }

                match matched_categories.as_slice() {
                    [] => {
                        production_paths.push(file.clone());
                    }
                    [single] => {
                        excluded_paths
                            .entry(*single)
                            .or_default()
                            .push(file.clone());
                    }
                    _ => {
                        // Overlapping exclusion categories: fail-closed visibility.
                        // Keep the file counted in production_paths so ambiguity cannot
                        // silently reduce the directory count, and surface it explicitly.
                        production_paths.push(file.clone());
                        ambiguities.push(AmbiguousClassification {
                            directory: dir.clone(),
                            path: file.clone(),
                            matched_categories,
                            matched_patterns,
                        });
                    }
                }
            }

            let raw_source_count = sources.len();
            let counted_production_count = production_paths.len();
            let exceeds = counted_production_count > config.limit.max_files;

            directories.insert(
                dir.clone(),
                DirectoryReport {
                    directory: dir,
                    raw_source_count,
                    raw_source_paths: sources,
                    counted_production_count,
                    counted_production_paths: production_paths,
                    excluded_paths,
                    exceeds_limit: exceeds,
                    limit: config.limit.max_files,
                },
            );
        }
        let classify_micros = classify_start.elapsed().as_micros();

        let agg_start = Instant::now();
        let violations: Vec<DirectoryReport> = directories
            .values()
            .filter(|rep| rep.exceeds_limit)
            .cloned()
            .collect();
        let aggregate_micros = agg_start.elapsed().as_micros();
        let total_micros = total_start.elapsed().as_micros();

        let outcome = if !walked.coverage_gaps.is_empty() || !ambiguities.is_empty() {
            ScanOutcome::Incomplete
        } else if !violations.is_empty() {
            ScanOutcome::LimitExceeded
        } else {
            ScanOutcome::WithinLimit
        };

        EvaluationReport {
            evaluator: "candidate:classified",
            outcome,
            directories,
            violations,
            ambiguities,
            nested_production_conflicts,
            coverage_gaps: walked.coverage_gaps,
            timings: PhaseTimings {
                walk_micros,
                classify_micros,
                aggregate_micros,
                total_micros,
                dirs_visited: walked.dirs_visited,
                files_visited: walked.files_visited,
                pattern_evaluations,
            },
        }
    }
}

fn matching_patterns(
    patterns: &[String],
    path: &Path,
    pattern_evaluations: &mut usize,
) -> Vec<String> {
    let mut matched = Vec::new();
    for pattern in patterns {
        *pattern_evaluations += 1;
        if path_glob::matches_path(std::slice::from_ref(pattern), path) {
            matched.push(pattern.clone());
        }
    }
    matched
}
