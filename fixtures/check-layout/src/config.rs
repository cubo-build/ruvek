use std::path::Path;

/// Fixture-only directory file-count threshold.
///
/// This limit exists exclusively for evaluating classification behavior inside
/// the isolated investigation fixture and is never applied to Ruvek itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixtureLimit {
    pub max_files: usize,
}

impl FixtureLimit {
    pub const fn new(max_files: usize) -> Self {
        Self { max_files }
    }
}

/// Explicit non-production source categories recognized by the candidate evaluator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExcludedCategory {
    LocalTest,
    Example,
    Generated,
}

impl ExcludedCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalTest => "local_test",
            Self::Example => "example",
            Self::Generated => "generated",
        }
    }
}

/// Explicit glob classification configuration for the candidate evaluator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassificationConfig {
    pub limit: FixtureLimit,
    pub test_patterns: Vec<String>,
    pub example_patterns: Vec<String>,
    pub generated_patterns: Vec<String>,
    /// Explicitly declared production sources that an exclusion pattern must never hide.
    pub production_sources: Vec<String>,
    /// Directory names blindly skipped by the naive control comparison when enabled.
    pub naive_skip_dirs: Vec<String>,
}

impl ClassificationConfig {
    pub fn fixture_default(max_files: usize) -> Self {
        Self {
            limit: FixtureLimit::new(max_files),
            test_patterns: vec![
                "**/*_test.rs".to_owned(),
                "**/*_tests.rs".to_owned(),
                "**/tests.rs".to_owned(),
                "**/*.test.ts".to_owned(),
                "**/*.spec.ts".to_owned(),
                "**/tests/**".to_owned(),
            ],
            example_patterns: vec![
                "**/*_example.rs".to_owned(),
                "**/examples/**".to_owned(),
                "**/*.stories.tsx".to_owned(),
            ],
            generated_patterns: vec![
                "**/*.gen.rs".to_owned(),
                "**/*.pb.rs".to_owned(),
                "**/generated/**".to_owned(),
            ],
            production_sources: Vec::new(),
            naive_skip_dirs: Vec::new(),
        }
    }

    pub fn with_production_sources(mut self, patterns: &[&str]) -> Self {
        self.production_sources = patterns.iter().map(|s| (*s).to_owned()).collect();
        self
    }

    pub fn with_naive_skip_dirs(mut self, dirs: &[&str]) -> Self {
        self.naive_skip_dirs = dirs.iter().map(|s| (*s).to_owned()).collect();
        self
    }

    pub fn with_extra_test_patterns(mut self, patterns: &[&str]) -> Self {
        self.test_patterns
            .extend(patterns.iter().map(|s| (*s).to_owned()));
        self
    }

    pub fn with_extra_generated_patterns(mut self, patterns: &[&str]) -> Self {
        self.generated_patterns
            .extend(patterns.iter().map(|s| (*s).to_owned()));
        self
    }

    pub fn with_extra_example_patterns(mut self, patterns: &[&str]) -> Self {
        self.example_patterns
            .extend(patterns.iter().map(|s| (*s).to_owned()));
        self
    }
}

/// Supported source extensions matching the reference layout rule.
pub fn is_source_file(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|ext| ext.to_str()),
        Some("rs" | "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs")
    )
}
