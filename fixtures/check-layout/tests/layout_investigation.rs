use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ruvek_layout_fixture::{
    ClassificationConfig, ClassifiedEvaluator, ExcludedCategory, RawCountEvaluator, ScanOutcome,
};
#[cfg(unix)]
use ruvek_layout_fixture::{CoverageGap, WalkErrorKind};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempFixture {
    root: PathBuf,
    #[cfg(unix)]
    restored_dirs: Vec<PathBuf>,
}

impl TempFixture {
    fn new(name: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let root = std::env::temp_dir().join(format!("ruvek-layout-fixture-{pid}-{id}-{name}"));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create temp fixture root");
        Self {
            root,
            #[cfg(unix)]
            restored_dirs: Vec::new(),
        }
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&full, content).expect("write fixture file");
    }

    fn seed_base_production_tree(&self) {
        self.write("src/lib.rs", "pub mod alpha;\npub mod beta;\n");
        self.write("src/alpha.rs", "pub fn alpha() -> u32 { 1 }\n");
        self.write("src/beta.rs", "pub fn beta() -> u32 { 2 }\n");
        // Non-source assets must be ignored by both control and candidate.
        self.write("src/README.md", "# fixture\n");
        self.write("src/schema.json", "{}\n");
    }

    #[cfg(unix)]
    fn make_unreadable(&mut self, rel: &str) {
        use std::os::unix::fs::PermissionsExt;
        let full = self.root.join(rel);
        self.restored_dirs.push(full.clone());
        fs::set_permissions(&full, fs::Permissions::from_mode(0o000))
            .expect("chmod 000 on fixture directory");
    }

    #[cfg(unix)]
    fn restore_readable(&mut self, rel: &str) {
        use std::os::unix::fs::PermissionsExt;
        let full = self.root.join(rel);
        fs::set_permissions(&full, fs::Permissions::from_mode(0o755))
            .expect("chmod 755 on fixture directory");
        self.restored_dirs.retain(|p| p != &full);
    }
}

impl Drop for TempFixture {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for dir in &self.restored_dirs {
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
            }
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn paths(items: &[&str]) -> Vec<PathBuf> {
    items.iter().map(PathBuf::from).collect()
}

#[test]
fn base_tree_within_fixture_limit_matches_between_control_and_candidate() {
    let fixture = TempFixture::new("base_clean");
    fixture.seed_base_production_tree();

    let config = ClassificationConfig::fixture_default(3);
    let control = RawCountEvaluator.evaluate(&fixture.root, &config);
    let candidate = ClassifiedEvaluator.evaluate(&fixture.root, &config);

    assert_eq!(control.outcome, ScanOutcome::WithinLimit);
    assert_eq!(candidate.outcome, ScanOutcome::WithinLimit);

    let ctrl_src = control.directory("src").expect("src in control");
    let cand_src = candidate.directory("src").expect("src in candidate");
    let expected = paths(&["src/alpha.rs", "src/beta.rs", "src/lib.rs"]);

    assert_eq!(ctrl_src.raw_source_count, 3);
    assert_eq!(ctrl_src.counted_production_paths, expected);
    assert_eq!(cand_src.raw_source_count, 3);
    assert_eq!(cand_src.counted_production_count, 3);
    assert_eq!(cand_src.counted_production_paths, expected);
    assert!(cand_src.excluded_paths.is_empty());
}

#[test]
fn control_adding_colocated_tests_and_examples_leaves_production_count_unchanged() {
    let fixture = TempFixture::new("colocated_tests_examples");
    fixture.seed_base_production_tree();
    let config = ClassificationConfig::fixture_default(3);

    // Step 1: add colocated local tests (single factor).
    fixture.write("src/alpha_test.rs", "#[test] fn t() {}\n");
    fixture.write("src/beta_tests.rs", "#[test] fn t2() {}\n");

    let ctrl_tests = RawCountEvaluator.evaluate(&fixture.root, &config);
    let cand_tests = ClassifiedEvaluator.evaluate(&fixture.root, &config);

    assert_eq!(ctrl_tests.outcome, ScanOutcome::LimitExceeded);
    assert_eq!(
        ctrl_tests
            .directory("src")
            .unwrap()
            .counted_production_count,
        5
    );

    assert_eq!(cand_tests.outcome, ScanOutcome::WithinLimit);
    let src_after_tests = cand_tests.directory("src").unwrap();
    assert_eq!(src_after_tests.raw_source_count, 5);
    assert_eq!(src_after_tests.counted_production_count, 3);
    assert_eq!(
        src_after_tests.counted_production_paths,
        paths(&["src/alpha.rs", "src/beta.rs", "src/lib.rs"])
    );
    assert_eq!(
        src_after_tests
            .excluded_paths
            .get(&ExcludedCategory::LocalTest),
        Some(&paths(&["src/alpha_test.rs", "src/beta_tests.rs"]))
    );

    // Step 2: add colocated examples (single factor).
    fixture.write("src/alpha_example.rs", "fn main() {}\n");
    fixture.write("src/widget.stories.tsx", "export default {};\n");

    let ctrl_examples = RawCountEvaluator.evaluate(&fixture.root, &config);
    let cand_examples = ClassifiedEvaluator.evaluate(&fixture.root, &config);

    assert_eq!(ctrl_examples.outcome, ScanOutcome::LimitExceeded);
    assert_eq!(
        ctrl_examples
            .directory("src")
            .unwrap()
            .counted_production_count,
        7
    );

    assert_eq!(cand_examples.outcome, ScanOutcome::WithinLimit);
    let src_after_examples = cand_examples.directory("src").unwrap();
    assert_eq!(src_after_examples.raw_source_count, 7);
    assert_eq!(src_after_examples.counted_production_count, 3);
    assert_eq!(
        src_after_examples
            .excluded_paths
            .get(&ExcludedCategory::Example),
        Some(&paths(&["src/alpha_example.rs", "src/widget.stories.tsx"]))
    );

    // Step 3: add generated files (single factor).
    fixture.write("src/wire.gen.rs", "// generated\n");
    fixture.write("src/proto.pb.rs", "// generated\n");

    let ctrl_gen = RawCountEvaluator.evaluate(&fixture.root, &config);
    let cand_gen = ClassifiedEvaluator.evaluate(&fixture.root, &config);

    assert_eq!(ctrl_gen.outcome, ScanOutcome::LimitExceeded);
    assert_eq!(
        ctrl_gen.directory("src").unwrap().counted_production_count,
        9
    );

    assert_eq!(cand_gen.outcome, ScanOutcome::WithinLimit);
    let src_after_gen = cand_gen.directory("src").unwrap();
    assert_eq!(src_after_gen.raw_source_count, 9);
    assert_eq!(src_after_gen.counted_production_count, 3);
    assert_eq!(
        src_after_gen
            .excluded_paths
            .get(&ExcludedCategory::Generated),
        Some(&paths(&["src/proto.pb.rs", "src/wire.gen.rs"]))
    );
}

#[test]
fn negative_adding_production_module_over_limit_identifies_directory_and_counted_paths() {
    let fixture = TempFixture::new("production_over_limit");
    fixture.seed_base_production_tree();
    fixture.write("src/alpha_test.rs", "#[test] fn t() {}\n");
    fixture.write("src/alpha_example.rs", "fn main() {}\n");
    fixture.write("src/wire.gen.rs", "// generated\n");

    let config = ClassificationConfig::fixture_default(3);

    // Before adding `src/gamma.rs`: 6 source files (3 production + 1 test + 1 example + 1 generated).
    let control_before = RawCountEvaluator.evaluate(&fixture.root, &config);
    let candidate_before = ClassifiedEvaluator.evaluate(&fixture.root, &config);

    assert_eq!(control_before.outcome, ScanOutcome::LimitExceeded);
    assert_eq!(control_before.violations.len(), 1);
    assert_eq!(control_before.violations[0].directory, Path::new("src"));
    assert_eq!(control_before.violations[0].counted_production_count, 6);

    assert_eq!(candidate_before.outcome, ScanOutcome::WithinLimit);
    assert!(candidate_before.violations.is_empty());
    let before_src = candidate_before
        .directory("src")
        .expect("src in candidate_before");
    assert_eq!(before_src.raw_source_count, 6);
    assert_eq!(before_src.counted_production_count, 3);
    assert_eq!(
        before_src.counted_production_paths,
        paths(&["src/alpha.rs", "src/beta.rs", "src/lib.rs"])
    );
    assert_eq!(
        before_src.excluded_paths.get(&ExcludedCategory::LocalTest),
        Some(&paths(&["src/alpha_test.rs"]))
    );
    assert_eq!(
        before_src.excluded_paths.get(&ExcludedCategory::Example),
        Some(&paths(&["src/alpha_example.rs"]))
    );
    assert_eq!(
        before_src.excluded_paths.get(&ExcludedCategory::Generated),
        Some(&paths(&["src/wire.gen.rs"]))
    );
    assert!(candidate_before.ambiguities.is_empty());
    assert!(candidate_before.coverage_gaps.is_empty());

    // Single factor varied: add ONLY one real production module (`src/gamma.rs`),
    // taking raw count 6 -> 7 and production count 3 -> 4 (> 3) with identical exclusions.
    fixture.write("src/gamma.rs", "pub fn gamma() -> u32 { 3 }\n");

    let control = RawCountEvaluator.evaluate(&fixture.root, &config);
    let candidate = ClassifiedEvaluator.evaluate(&fixture.root, &config);

    assert_eq!(control.outcome, ScanOutcome::LimitExceeded);
    assert_eq!(control.violations.len(), 1);
    assert_eq!(control.violations[0].directory, Path::new("src"));
    assert_eq!(control.violations[0].counted_production_count, 7);

    assert_eq!(candidate.outcome, ScanOutcome::LimitExceeded);
    assert_eq!(candidate.violations.len(), 1);
    let violation = &candidate.violations[0];
    assert_eq!(violation.directory, Path::new("src"));
    assert_eq!(violation.raw_source_count, 7);
    assert_eq!(violation.counted_production_count, 4);
    assert_eq!(violation.limit, 3);
    assert_eq!(
        violation.counted_production_paths,
        paths(&["src/alpha.rs", "src/beta.rs", "src/gamma.rs", "src/lib.rs"])
    );
    assert_eq!(violation.excluded_paths, before_src.excluded_paths);
    assert!(candidate.ambiguities.is_empty());
    assert!(candidate.coverage_gaps.is_empty());
}

#[test]
fn regression_exclusion_cannot_hide_nested_production_source() {
    let fixture = TempFixture::new("nested_production_under_exclusion");
    fixture.seed_base_production_tree();

    // Place real production modules inside a nested excluded directory (`src/tests/nested/`).
    fixture.write("src/tests/nested/prod_a.rs", "pub fn a() {}\n");
    fixture.write("src/tests/nested/prod_b.rs", "pub fn b() {}\n");
    fixture.write("src/tests/nested/prod_c.rs", "pub fn c() {}\n");
    fixture.write("src/tests/nested/prod_d.rs", "pub fn d() {}\n");
    // Also place a single real production file under `src/generated/manual/`.
    fixture.write("src/generated/manual/runtime.rs", "pub fn run() {}\n");

    let config = ClassificationConfig::fixture_default(3)
        .with_naive_skip_dirs(&["tests", "generated"])
        .with_production_sources(&[
            "src/tests/nested/prod_*.rs",
            "src/generated/manual/runtime.rs",
        ]);

    let control = RawCountEvaluator.evaluate(&fixture.root, &config);
    let candidate = ClassifiedEvaluator.evaluate(&fixture.root, &config);

    // Control with naive directory skipping silently hides both nested production subtrees!
    assert_eq!(control.outcome, ScanOutcome::WithinLimit);
    assert!(control.directory("src/tests/nested").is_none());
    assert!(control.directory("src/generated/manual").is_none());

    // Candidate refuses to hide them: counts them, flags the directory over limit,
    // and surfaces every nested-production-under-exclusion conflict explicitly.
    assert_eq!(candidate.outcome, ScanOutcome::LimitExceeded);
    assert_eq!(candidate.violations.len(), 1);
    let nested_violation = &candidate.violations[0];
    assert_eq!(nested_violation.directory, Path::new("src/tests/nested"));
    assert_eq!(nested_violation.counted_production_count, 4);
    assert_eq!(
        nested_violation.counted_production_paths,
        paths(&[
            "src/tests/nested/prod_a.rs",
            "src/tests/nested/prod_b.rs",
            "src/tests/nested/prod_c.rs",
            "src/tests/nested/prod_d.rs",
        ])
    );

    // Even the below-limit nested production source under `src/generated/manual` is counted and surfaced.
    let manual_dir = candidate
        .directory("src/generated/manual")
        .expect("src/generated/manual visible in candidate");
    assert_eq!(manual_dir.counted_production_count, 1);
    assert_eq!(
        manual_dir.counted_production_paths,
        paths(&["src/generated/manual/runtime.rs"])
    );
    assert_eq!(candidate.nested_production_conflicts.len(), 5);
    assert!(
        candidate
            .nested_production_conflicts
            .iter()
            .any(|c| c.path == Path::new("src/generated/manual/runtime.rs")
                && c.matched_exclusions == vec![ExcludedCategory::Generated])
    );
    assert!(
        candidate
            .nested_production_conflicts
            .iter()
            .any(|c| c.path == Path::new("src/tests/nested/prod_a.rs")
                && c.matched_exclusions == vec![ExcludedCategory::LocalTest])
    );
}

#[test]
fn regression_overlapping_patterns_surface_visible_ambiguities_fail_closed() {
    let fixture = TempFixture::new("overlapping_patterns");
    fixture.seed_base_production_tree();

    // Overlapping exclusion patterns:
    // 1. `src/tests/wire.gen.rs` matches both `**/tests/**` (LocalTest) and `**/*.gen.rs` (Generated).
    // 2. `src/examples/demo_test.rs` matches both `**/examples/**` (Example) and `**/*_test.rs` (LocalTest).
    fixture.write("src/tests/wire.gen.rs", "// generated test fixture\n");
    fixture.write("src/examples/demo_test.rs", "#[test] fn demo() {}\n");

    let config = ClassificationConfig::fixture_default(3);
    let control = RawCountEvaluator.evaluate(&fixture.root, &config);
    let candidate = ClassifiedEvaluator.evaluate(&fixture.root, &config);

    // Control has no awareness of pattern overlap.
    assert_eq!(control.outcome, ScanOutcome::WithinLimit);
    assert!(control.ambiguities.is_empty());

    // Candidate fails closed as Incomplete and lists every ambiguous file and its matched categories.
    assert_eq!(candidate.outcome, ScanOutcome::Incomplete);
    assert_eq!(candidate.ambiguities.len(), 2);

    let first = candidate
        .ambiguities
        .iter()
        .find(|a| a.path == Path::new("src/tests/wire.gen.rs"))
        .expect("ambiguity for src/tests/wire.gen.rs");
    assert_eq!(
        first.matched_categories,
        vec![ExcludedCategory::LocalTest, ExcludedCategory::Generated]
    );
    assert_eq!(first.matched_patterns, vec!["**/tests/**", "**/*.gen.rs"]);

    let second = candidate
        .ambiguities
        .iter()
        .find(|a| a.path == Path::new("src/examples/demo_test.rs"))
        .expect("ambiguity for src/examples/demo_test.rs");
    assert_eq!(
        second.matched_categories,
        vec![ExcludedCategory::LocalTest, ExcludedCategory::Example]
    );
    assert_eq!(
        second.matched_patterns,
        vec!["**/*_test.rs", "**/examples/**"]
    );

    // Ambiguous files are conservatively retained in counted_production_paths (never silently dropped).
    assert_eq!(
        candidate
            .directory("src/tests")
            .unwrap()
            .counted_production_paths,
        paths(&["src/tests/wire.gen.rs"])
    );
    assert_eq!(
        candidate
            .directory("src/examples")
            .unwrap()
            .counted_production_paths,
        paths(&["src/examples/demo_test.rs"])
    );
}

#[cfg(unix)]
#[test]
fn regression_unreadable_folder_is_incomplete_evidence_and_post_failure_control_recovers() {
    let mut fixture = TempFixture::new("unreadable_folder");
    fixture.seed_base_production_tree();
    fixture.write("src/restricted/secret_mod.rs", "pub fn hidden() {}\n");

    let config = ClassificationConfig::fixture_default(3);
    fixture.make_unreadable("src/restricted");

    let control = RawCountEvaluator.evaluate(&fixture.root, &config);
    let candidate = ClassifiedEvaluator.evaluate(&fixture.root, &config);

    // Control fails open: ignores unreadable directory and reports WithinLimit.
    assert_eq!(control.outcome, ScanOutcome::WithinLimit);
    assert!(control.coverage_gaps.is_empty());

    // Candidate fails closed: reports Incomplete with explicit UnreadableDirectory gap.
    assert_eq!(candidate.outcome, ScanOutcome::Incomplete);
    assert_eq!(
        candidate.coverage_gaps,
        vec![CoverageGap::UnreadableDirectory {
            path: PathBuf::from("src/restricted"),
            error_kind: WalkErrorKind::PermissionDenied,
        }]
    );

    // Post-failure control repetition: restore permissions and confirm clean recovery.
    fixture.restore_readable("src/restricted");
    let control_after = RawCountEvaluator.evaluate(&fixture.root, &config);
    let candidate_after = ClassifiedEvaluator.evaluate(&fixture.root, &config);

    assert_eq!(control_after.outcome, ScanOutcome::WithinLimit);
    assert_eq!(candidate_after.outcome, ScanOutcome::WithinLimit);
    assert!(candidate_after.coverage_gaps.is_empty());
    assert_eq!(
        candidate_after
            .directory("src/restricted")
            .unwrap()
            .counted_production_paths,
        paths(&["src/restricted/secret_mod.rs"])
    );
}

#[test]
fn observed_comparison_summary() {
    let mut rows = Vec::new();

    // 1. Base clean tree
    {
        let f = TempFixture::new("summary_base");
        f.seed_base_production_tree();
        let cfg = ClassificationConfig::fixture_default(3);
        rows.push(("base-clean", RawCountEvaluator.evaluate(&f.root, &cfg)));
        rows.push(("base-clean", ClassifiedEvaluator.evaluate(&f.root, &cfg)));
    }
    // 2. + colocated tests
    {
        let f = TempFixture::new("summary_tests");
        f.seed_base_production_tree();
        f.write("src/alpha_test.rs", "#[test] fn t() {}\n");
        f.write("src/beta_tests.rs", "#[test] fn t2() {}\n");
        let cfg = ClassificationConfig::fixture_default(3);
        rows.push(("colocated-tests", RawCountEvaluator.evaluate(&f.root, &cfg)));
        rows.push((
            "colocated-tests",
            ClassifiedEvaluator.evaluate(&f.root, &cfg),
        ));
    }
    // 3. + colocated examples
    {
        let f = TempFixture::new("summary_examples");
        f.seed_base_production_tree();
        f.write("src/alpha_example.rs", "fn main() {}\n");
        f.write("src/widget.stories.tsx", "export default {};\n");
        let cfg = ClassificationConfig::fixture_default(3);
        rows.push((
            "colocated-examples",
            RawCountEvaluator.evaluate(&f.root, &cfg),
        ));
        rows.push((
            "colocated-examples",
            ClassifiedEvaluator.evaluate(&f.root, &cfg),
        ));
    }
    // 4. + generated files
    {
        let f = TempFixture::new("summary_generated");
        f.seed_base_production_tree();
        f.write("src/wire.gen.rs", "// generated\n");
        f.write("src/proto.pb.rs", "// generated\n");
        let cfg = ClassificationConfig::fixture_default(3);
        rows.push(("generated-files", RawCountEvaluator.evaluate(&f.root, &cfg)));
        rows.push((
            "generated-files",
            ClassifiedEvaluator.evaluate(&f.root, &cfg),
        ));
    }
    // 5. Mixed exclusions (6 sources at limit) -> add only src/gamma.rs (7 sources, 4 prod > 3)
    {
        let f = TempFixture::new("summary_prod_over");
        f.seed_base_production_tree();
        f.write("src/alpha_test.rs", "#[test] fn t() {}\n");
        f.write("src/alpha_example.rs", "fn main() {}\n");
        f.write("src/wire.gen.rs", "// generated\n");
        let cfg = ClassificationConfig::fixture_default(3);
        rows.push((
            "prod-at-limit-mixed",
            RawCountEvaluator.evaluate(&f.root, &cfg),
        ));
        rows.push((
            "prod-at-limit-mixed",
            ClassifiedEvaluator.evaluate(&f.root, &cfg),
        ));
        f.write("src/gamma.rs", "pub fn gamma() -> u32 { 3 }\n");
        rows.push(("prod-over-limit", RawCountEvaluator.evaluate(&f.root, &cfg)));
        rows.push((
            "prod-over-limit",
            ClassifiedEvaluator.evaluate(&f.root, &cfg),
        ));
    }
    // 6. Nested production under exclusion
    {
        let f = TempFixture::new("summary_nested_prod");
        f.seed_base_production_tree();
        f.write("src/tests/nested/prod_a.rs", "pub fn a() {}\n");
        f.write("src/tests/nested/prod_b.rs", "pub fn b() {}\n");
        f.write("src/tests/nested/prod_c.rs", "pub fn c() {}\n");
        f.write("src/tests/nested/prod_d.rs", "pub fn d() {}\n");
        f.write("src/generated/manual/runtime.rs", "pub fn run() {}\n");
        let cfg = ClassificationConfig::fixture_default(3)
            .with_naive_skip_dirs(&["tests", "generated"])
            .with_production_sources(&[
                "src/tests/nested/prod_*.rs",
                "src/generated/manual/runtime.rs",
            ]);
        rows.push((
            "nested-prod-under-excl",
            RawCountEvaluator.evaluate(&f.root, &cfg),
        ));
        rows.push((
            "nested-prod-under-excl",
            ClassifiedEvaluator.evaluate(&f.root, &cfg),
        ));
    }
    // 7. Overlapping patterns
    {
        let f = TempFixture::new("summary_overlap");
        f.seed_base_production_tree();
        f.write("src/tests/wire.gen.rs", "// generated test\n");
        f.write("src/examples/demo_test.rs", "#[test] fn demo() {}\n");
        let cfg = ClassificationConfig::fixture_default(3);
        rows.push((
            "overlapping-patterns",
            RawCountEvaluator.evaluate(&f.root, &cfg),
        ));
        rows.push((
            "overlapping-patterns",
            ClassifiedEvaluator.evaluate(&f.root, &cfg),
        ));
    }
    // 8. Unreadable folder + post-failure recovery
    #[cfg(unix)]
    {
        let mut f = TempFixture::new("summary_unreadable");
        f.seed_base_production_tree();
        f.write("src/restricted/secret_mod.rs", "pub fn hidden() {}\n");
        let cfg = ClassificationConfig::fixture_default(3);
        f.make_unreadable("src/restricted");
        rows.push((
            "unreadable-folder",
            RawCountEvaluator.evaluate(&f.root, &cfg),
        ));
        rows.push((
            "unreadable-folder",
            ClassifiedEvaluator.evaluate(&f.root, &cfg),
        ));
        f.restore_readable("src/restricted");
        rows.push((
            "post-failure-control",
            RawCountEvaluator.evaluate(&f.root, &cfg),
        ));
        rows.push((
            "post-failure-control",
            ClassifiedEvaluator.evaluate(&f.root, &cfg),
        ));
    }

    println!(
        "| Case | Evaluator | Outcome | Violations | Ambig | Nested | Gaps | Dirs | Files | Evals | Walk_us | Classify_us | Agg_us | Total_us |"
    );
    println!(
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    for (name, rep) in &rows {
        println!(
            "| `{name}` | `{}` | `{}` | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            rep.evaluator,
            rep.outcome.as_str(),
            rep.violations.len(),
            rep.ambiguities.len(),
            rep.nested_production_conflicts.len(),
            rep.coverage_gaps.len(),
            rep.timings.dirs_visited,
            rep.timings.files_visited,
            rep.timings.pattern_evaluations,
            rep.timings.walk_micros,
            rep.timings.classify_micros,
            rep.timings.aggregate_micros,
            rep.timings.total_micros,
        );
    }
    assert!(!rows.is_empty());
}
