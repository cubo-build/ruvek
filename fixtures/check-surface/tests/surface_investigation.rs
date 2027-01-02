use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use ruvek_surface_fixture::oracle::materialize_revision;
use ruvek_surface_fixture::{
    ConsumerSpec, ControlVerdict, CountOnlySurface, CoverageGapKind, CrateRevision,
    ExpectedDiagnostic, OracleOutcome, SemanticCompatibility, StableSurfaceManifest, SurfaceConfig,
    SurfaceDiff, SurfaceVerdict, check_pair, compare_count_only, compare_manifests,
};

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let seq = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("ruvek-surface-scan-{pid}-{seq}-{label}"));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct Scenario {
    id: &'static str,
    description: &'static str,
    features: Vec<&'static str>,
    before: CrateRevision,
    after: CrateRevision,
    consumer: ConsumerSpec,
    expected_after_diagnostic: Option<ExpectedDiagnostic>,
}

struct ScenarioRun {
    id: &'static str,
    description: &'static str,
    control: ControlVerdict,
    control_before_count: usize,
    control_after_count: usize,
    control_us: u128,
    candidate: SurfaceDiff,
    candidate_us: u128,
    oracle_before_compiles: bool,
    oracle_after: OracleOutcome,
    oracle_before_us: u128,
}

impl ScenarioRun {
    fn control_false_positive(&self) -> bool {
        self.control == ControlVerdict::Changed && self.oracle_after.compiles
    }

    fn control_miss(&self) -> bool {
        self.control == ControlVerdict::Unchanged && !self.oracle_after.compiles
    }

    fn candidate_false_positive(&self) -> bool {
        self.candidate.verdict == SurfaceVerdict::Changed && self.oracle_after.compiles
    }

    fn candidate_miss(&self) -> bool {
        self.candidate.verdict == SurfaceVerdict::Unchanged && !self.oracle_after.compiles
    }
}

fn evaluate(scenario: &Scenario) -> ScenarioRun {
    let dir_before = TempDirGuard::new(&format!("{}-before", scenario.id));
    let dir_after = TempDirGuard::new(&format!("{}-after", scenario.id));
    materialize_revision(&dir_before.path, &scenario.before).expect("materialize before");
    materialize_revision(&dir_after.path, &scenario.after).expect("materialize after");

    let t_ctrl = Instant::now();
    let ctrl_before =
        CountOnlySurface::from_crate_dir(&dir_before.path).expect("control scan before");
    let ctrl_after = CountOnlySurface::from_crate_dir(&dir_after.path).expect("control scan after");
    let control = compare_count_only(&ctrl_before, &ctrl_after);
    let control_us = t_ctrl.elapsed().as_micros();

    let config = SurfaceConfig::new("target-lib").with_features(scenario.features.iter().copied());
    let t_cand = Instant::now();
    let cand_before = StableSurfaceManifest::from_crate_dir(&dir_before.path, &config);
    let cand_after = StableSurfaceManifest::from_crate_dir(&dir_after.path, &config);
    let candidate = compare_manifests(&cand_before, &cand_after);
    let candidate_us = t_cand.elapsed().as_micros();

    assert_eq!(
        candidate.semantic_compatibility,
        SemanticCompatibility::NotInferred
    );

    let oracle = check_pair(
        scenario.id,
        &scenario.before,
        &scenario.after,
        &scenario.consumer,
    )
    .expect("run offline cargo check oracle");

    assert!(
        oracle.before.compiles,
        "scenario `{}` before revision must compile: {}",
        scenario.id, oracle.before.stderr
    );

    match &scenario.expected_after_diagnostic {
        Some(expected) => {
            assert!(
                oracle.after.matches_expected_break(expected),
                "scenario `{}` expected consumer rustc diagnostic {} containing {:?} (extra {:?}), got compiles={} consumer_compile_failed={} codes={:?}\nstderr:\n{}",
                scenario.id,
                expected.code,
                expected.snippet,
                expected.extra_snippet,
                oracle.after.compiles,
                oracle.after.consumer_compile_failed,
                oracle.after.error_codes,
                oracle.after.stderr
            );
        }
        None => {
            assert!(
                oracle.after.compiles,
                "scenario `{}` after revision must compile, got:\n{}",
                scenario.id, oracle.after.stderr
            );
        }
    }

    ScenarioRun {
        id: scenario.id,
        description: scenario.description,
        control,
        control_before_count: ctrl_before.public_item_count,
        control_after_count: ctrl_after.public_item_count,
        control_us,
        candidate,
        candidate_us,
        oracle_before_compiles: oracle.before.compiles,
        oracle_after: oracle.after,
        oracle_before_us: oracle.before.elapsed_us,
    }
}

fn scenario_internal_only_control(id: &'static str) -> Scenario {
    Scenario {
        id,
        description: "Internal-only body edit + private helper added",
        features: vec![],
        before: CrateRevision::single_lib(
            "pub struct Counter { value: u32 }\n\
             impl Counter {\n\
                 pub fn new(value: u32) -> Self { Self { value } }\n\
                 pub fn get(&self) -> u32 { self.value }\n\
             }\n\
             pub fn compute(x: u32) -> u32 { x + 1 }\n",
        ),
        after: CrateRevision::single_lib(
            "pub struct Counter { value: u32 }\n\
             impl Counter {\n\
                 pub fn new(value: u32) -> Self { Self { value } }\n\
                 pub fn get(&self) -> u32 { self.value }\n\
             }\n\
             fn private_step(x: u32) -> u32 { x.wrapping_add(1) }\n\
             pub fn compute(x: u32) -> u32 { private_step(x) }\n",
        ),
        consumer: ConsumerSpec::new(
            "pub fn use_lib() -> u32 {\n\
                 let c = target_lib::Counter::new(target_lib::compute(4));\n\
                 c.get()\n\
             }\n",
        ),
        expected_after_diagnostic: None,
    }
}

fn scenario_internal_only_with_persistent_leak() -> Scenario {
    Scenario {
        id: "01b-internal-persistent-leak",
        description: "Internal-only edit shifting lines with pre-existing ext_dep exposure (no new leak)",
        features: vec![],
        before: CrateRevision::single_lib(
            "pub fn token() -> ext_dep::ExternalToken { ext_dep::ExternalToken::new(1) }\n",
        )
        .with_ext_dep(),
        after: CrateRevision::single_lib(
            "fn private_seed() -> u32 { 2 }\n\
             pub fn token() -> ext_dep::ExternalToken { ext_dep::ExternalToken::new(private_seed()) }\n",
        )
        .with_ext_dep(),
        consumer: ConsumerSpec::new("pub fn check() { let _ = target_lib::token(); }\n"),
        expected_after_diagnostic: None,
    }
}

fn scenario_removed_reexport_same_count() -> Scenario {
    Scenario {
        id: "02-removed-reexport",
        description: "Remove pub use inner::Alpha and add pub use inner::Beta (same item count)",
        features: vec![],
        before: CrateRevision::single_lib(
            "mod inner {\n\
                 pub struct Alpha;\n\
                 pub struct Beta;\n\
             }\n\
             pub use inner::Alpha;\n\
             pub fn helper() -> u32 { 1 }\n",
        ),
        after: CrateRevision::single_lib(
            "mod inner {\n\
                 pub struct Alpha;\n\
                 pub struct Beta;\n\
             }\n\
             pub use inner::Beta;\n\
             pub fn helper() -> u32 { 1 }\n",
        ),
        consumer: ConsumerSpec::new(
            "pub fn use_alpha() -> target_lib::Alpha {\n\
                 let _ = target_lib::helper();\n\
                 target_lib::Alpha\n\
             }\n",
        ),
        expected_after_diagnostic: Some(ExpectedDiagnostic::new(
            "E0425",
            "cannot find type `Alpha`",
        )),
    }
}

fn scenario_leaked_external_type_breaking() -> Scenario {
    Scenario {
        id: "03-leaked-ext-type",
        description: "Change pub fn return from u32 to ext_dep::ExternalToken (same item count)",
        features: vec![],
        before: CrateRevision::single_lib("pub fn token() -> u32 { 42 }\n").with_ext_dep(),
        after: CrateRevision::single_lib(
            "pub fn token() -> ext_dep::ExternalToken { ext_dep::ExternalToken::new(42) }\n",
        )
        .with_ext_dep(),
        consumer: ConsumerSpec::new("pub fn read() -> u32 { target_lib::token() }\n"),
        expected_after_diagnostic: Some(
            ExpectedDiagnostic::new("E0308", "mismatched types").with_extra("ExternalToken"),
        ),
    }
}

fn scenario_leaked_external_type_additive() -> Scenario {
    Scenario {
        id: "04-leaked-ext-additive",
        description: "Add pub fn exposing ext_dep::ExternalToken while existing API is intact",
        features: vec![],
        before: CrateRevision::single_lib("pub fn stable_api() -> u32 { 7 }\n").with_ext_dep(),
        after: CrateRevision::single_lib(
            "pub fn stable_api() -> u32 { 7 }\n\
             pub fn expose_ext() -> ext_dep::ExternalToken { ext_dep::ExternalToken::new(7) }\n",
        )
        .with_ext_dep(),
        consumer: ConsumerSpec::new("pub fn read() -> u32 { target_lib::stable_api() }\n"),
        expected_after_diagnostic: None,
    }
}

fn scenario_generated_macro_export() -> Scenario {
    Scenario {
        id: "05-generated-macro",
        description: "Macro-generated export changes Alpha -> Beta (incomplete syntactic coverage)",
        features: vec![],
        before: CrateRevision::single_lib(
            "macro_rules! export_api {\n\
                 ($name:ident) => { pub struct $name; };\n\
             }\n\
             export_api!(Alpha);\n",
        ),
        after: CrateRevision::single_lib(
            "macro_rules! export_api {\n\
                 ($name:ident) => { pub struct $name; };\n\
             }\n\
             export_api!(Beta);\n",
        ),
        consumer: ConsumerSpec::new("pub fn make() -> target_lib::Alpha { target_lib::Alpha }\n"),
        expected_after_diagnostic: Some(ExpectedDiagnostic::new(
            "E0425",
            "cannot find type `Alpha`",
        )),
    }
}

fn scenario_glob_reexport_ambiguous() -> Scenario {
    Scenario {
        id: "06-glob-reexport",
        description: "Glob pub use inner::* hides removed item (incomplete syntactic coverage)",
        features: vec![],
        before: CrateRevision::single_lib(
            "mod inner {\n\
                 pub struct Alpha;\n\
             }\n\
             pub use inner::*;\n",
        ),
        after: CrateRevision::single_lib(
            "mod inner {\n\
                 pub struct Beta;\n\
             }\n\
             pub use inner::*;\n",
        ),
        consumer: ConsumerSpec::new("pub fn make() -> target_lib::Alpha { target_lib::Alpha }\n"),
        expected_after_diagnostic: Some(ExpectedDiagnostic::new(
            "E0425",
            "cannot find type `Alpha`",
        )),
    }
}

fn feature_gated_revisions() -> (CrateRevision, CrateRevision) {
    let before = CrateRevision::single_lib(
        "#[cfg(feature = \"alpha\")]\n\
         pub fn alpha_api() -> u32 { 1 }\n\
         #[cfg(feature = \"beta\")]\n\
         pub fn beta_api() -> u32 { 2 }\n",
    )
    .with_declared_features(["alpha", "beta"]);

    let after = CrateRevision::single_lib(
        "#[cfg(feature = \"alpha\")]\n\
         pub fn alpha_api() -> u32 { 1 }\n",
    )
    .with_declared_features(["alpha", "beta"]);

    (before, after)
}

fn scenario_feature_set_alpha() -> Scenario {
    let (before, after) = feature_gated_revisions();
    Scenario {
        id: "07a-feature-alpha",
        description: "Remove beta_api, evaluate under explicit feature set [alpha]",
        features: vec!["alpha"],
        before,
        after,
        consumer: ConsumerSpec::new("pub fn call() -> u32 { target_lib::alpha_api() }\n")
            .with_features(["alpha"]),
        expected_after_diagnostic: None,
    }
}

fn scenario_feature_set_beta() -> Scenario {
    let (before, after) = feature_gated_revisions();
    Scenario {
        id: "07b-feature-beta",
        description: "Remove beta_api, evaluate under explicit feature set [beta]",
        features: vec!["beta"],
        before,
        after,
        consumer: ConsumerSpec::new("pub fn call() -> u32 { target_lib::beta_api() }\n")
            .with_features(["beta"]),
        expected_after_diagnostic: Some(ExpectedDiagnostic::new(
            "E0425",
            "cannot find function `beta_api`",
        )),
    }
}

fn copy_widget_receiver_revisions() -> (CrateRevision, CrateRevision) {
    let before = CrateRevision::single_lib(
        "#[derive(Copy, Clone)]\n\
         pub struct Widget(u32);\n\
         impl Widget {\n\
             pub fn new(v: u32) -> Self { Self(v) }\n\
             pub fn read(&self) -> u32 { self.0 }\n\
         }\n",
    );
    let after = CrateRevision::single_lib(
        "#[derive(Copy, Clone)]\n\
         pub struct Widget(u32);\n\
         impl Widget {\n\
             pub fn new(v: u32) -> Self { Self(v) }\n\
             pub fn read(self) -> u32 { self.0 }\n\
         }\n",
    );
    (before, after)
}

fn scenario_receiver_copy_direct_call() -> Scenario {
    let (before, after) = copy_widget_receiver_revisions();
    Scenario {
        id: "08a-receiver-copy-direct",
        description: "Receiver &self -> self on Copy type, direct call consumer",
        features: vec![],
        before,
        after,
        consumer: ConsumerSpec::new(
            "pub fn direct() -> u32 {\n\
                 let w = target_lib::Widget::new(9);\n\
                 w.read() + w.read()\n\
             }\n",
        ),
        expected_after_diagnostic: None,
    }
}

fn scenario_receiver_noncopy_direct_call() -> Scenario {
    Scenario {
        id: "08b-receiver-noncopy-direct",
        description: "Receiver &self -> self on non-Copy type, direct call consumer",
        features: vec![],
        before: CrateRevision::single_lib(
            "pub struct Buffer(String);\n\
             impl Buffer {\n\
                 pub fn new(text: &str) -> Self { Self(text.to_owned()) }\n\
                 pub fn len(&self) -> usize { self.0.len() }\n\
             }\n",
        ),
        after: CrateRevision::single_lib(
            "pub struct Buffer(String);\n\
             impl Buffer {\n\
                 pub fn new(text: &str) -> Self { Self(text.to_owned()) }\n\
                 pub fn len(self) -> usize { self.0.len() }\n\
             }\n",
        ),
        consumer: ConsumerSpec::new(
            "pub fn direct() -> usize {\n\
                 let b = target_lib::Buffer::new(\"ruvek\");\n\
                 b.len() + b.len()\n\
             }\n",
        ),
        expected_after_diagnostic: Some(ExpectedDiagnostic::new("E0382", "use of moved value")),
    }
}

fn scenario_receiver_copy_fn_pointer() -> Scenario {
    let (before, after) = copy_widget_receiver_revisions();
    Scenario {
        id: "08c-receiver-fn-pointer",
        description: "Receiver &self -> self on Copy type, method coerced to fn(&Widget) -> u32",
        features: vec![],
        before,
        after,
        consumer: ConsumerSpec::new(
            "pub fn via_fn_ptr() -> u32 {\n\
                 let w = target_lib::Widget::new(9);\n\
                 let f: fn(&target_lib::Widget) -> u32 = target_lib::Widget::read;\n\
                 f(&w)\n\
             }\n",
        ),
        expected_after_diagnostic: Some(
            ExpectedDiagnostic::new("E0308", "mismatched types")
                .with_extra("found fn item `fn(Widget)"),
        ),
    }
}

fn scenario_semantic_auto_trait_send_loss() -> Scenario {
    Scenario {
        id: "09-semantic-send-loss",
        description: "Private field u32 -> Rc<u32> drops Send auto-trait (identical syntax)",
        features: vec![],
        before: CrateRevision::single_lib(
            "pub struct Handle { _inner: u32 }\n\
             impl Handle {\n\
                 pub fn new() -> Self { Self { _inner: 1 } }\n\
             }\n",
        ),
        after: CrateRevision::single_lib(
            "pub struct Handle { _inner: std::rc::Rc<u32> }\n\
             impl Handle {\n\
                 pub fn new() -> Self { Self { _inner: std::rc::Rc::new(1) } }\n\
             }\n",
        ),
        consumer: ConsumerSpec::new(
            "fn assert_send<T: Send>() {}\n\
             pub fn check() {\n\
                 assert_send::<target_lib::Handle>();\n\
                 let _ = target_lib::Handle::new();\n\
             }\n",
        ),
        expected_after_diagnostic: Some(
            ExpectedDiagnostic::new("E0277", "cannot be sent between threads safely")
                .with_extra("Send"),
        ),
    }
}

#[test]
fn control_internal_only_edits_leave_manifest_unchanged() {
    let run = evaluate(&scenario_internal_only_control("01-internal-only"));
    assert_eq!(run.control, ControlVerdict::Unchanged);
    assert_eq!(run.candidate.verdict, SurfaceVerdict::Unchanged);
    assert!(run.candidate.removed.is_empty());
    assert!(run.candidate.added.is_empty());
    assert!(run.candidate.changed.is_empty());
    assert!(run.candidate.added_leaked_types.is_empty());
    assert!(run.candidate.removed_leaked_types.is_empty());
    assert!(run.candidate.persistent_leaked_types.is_empty());
    assert!(run.candidate.coverage_gaps.is_empty());
    assert!(run.oracle_after.compiles);

    let persistent = evaluate(&scenario_internal_only_with_persistent_leak());
    assert_eq!(persistent.control, ControlVerdict::Unchanged);
    assert_eq!(
        persistent.candidate.verdict,
        SurfaceVerdict::Unchanged,
        "internal-only edit with pre-existing exposure must not report SurfaceVerdict::Changed"
    );
    assert!(persistent.candidate.removed.is_empty());
    assert!(persistent.candidate.added.is_empty());
    assert!(persistent.candidate.changed.is_empty());
    assert!(persistent.candidate.added_leaked_types.is_empty());
    assert!(persistent.candidate.removed_leaked_types.is_empty());
    assert_eq!(persistent.candidate.persistent_leaked_types.len(), 1);
    assert_eq!(
        persistent.candidate.persistent_leaked_types[0].external_crate,
        "ext_dep"
    );
    assert_eq!(
        persistent.candidate.persistent_leaked_types[0]
            .location
            .line,
        2
    );
    assert!(persistent.oracle_after.compiles);
    assert!(!persistent.candidate_false_positive());
}

#[test]
fn negative_removed_reexport_and_leaked_external_type_produce_located_deltas() {
    let reexport = evaluate(&scenario_removed_reexport_same_count());
    assert_eq!(
        reexport.control,
        ControlVerdict::Unchanged,
        "count-only control misses removed re-export when count stays equal"
    );
    assert!(reexport.control_miss());
    assert_eq!(reexport.candidate.verdict, SurfaceVerdict::Changed);
    assert_eq!(reexport.candidate.removed.len(), 1);
    assert_eq!(reexport.candidate.removed[0].path, "Alpha");
    assert_eq!(reexport.candidate.removed[0].location.file, "src/lib.rs");
    assert!(reexport.candidate.removed[0].location.line >= 1);
    assert_eq!(reexport.candidate.added.len(), 1);
    assert_eq!(reexport.candidate.added[0].path, "Beta");
    assert!(!reexport.oracle_after.compiles);

    let leak = evaluate(&scenario_leaked_external_type_breaking());
    assert_eq!(leak.control, ControlVerdict::Unchanged);
    assert!(leak.control_miss());
    assert_eq!(leak.candidate.verdict, SurfaceVerdict::Changed);
    assert_eq!(leak.candidate.changed.len(), 1);
    assert_eq!(leak.candidate.changed[0].path, "token");
    assert_eq!(leak.candidate.added_leaked_types.len(), 1);
    assert!(leak.candidate.persistent_leaked_types.is_empty());
    assert_eq!(
        leak.candidate.added_leaked_types[0].external_crate,
        "ext_dep"
    );
    assert_eq!(
        leak.candidate.added_leaked_types[0].location.file,
        "src/lib.rs"
    );
    assert!(!leak.oracle_after.compiles);

    let additive_leak = evaluate(&scenario_leaked_external_type_additive());
    assert_eq!(additive_leak.candidate.verdict, SurfaceVerdict::Changed);
    assert_eq!(additive_leak.candidate.added_leaked_types.len(), 1);
    assert!(additive_leak.candidate.persistent_leaked_types.is_empty());
    assert_eq!(
        additive_leak.candidate.added_leaked_types[0].external_crate,
        "ext_dep"
    );
    assert!(additive_leak.oracle_after.compiles);
}

#[test]
fn regression_generated_and_ambiguous_exports_yield_incomplete_coverage() {
    let generated = evaluate(&scenario_generated_macro_export());
    assert_eq!(generated.control, ControlVerdict::Unchanged);
    assert!(generated.control_miss());
    assert_eq!(generated.candidate.verdict, SurfaceVerdict::Incomplete);
    assert!(
        generated
            .candidate
            .coverage_gaps
            .iter()
            .any(|gap| gap.kind == CoverageGapKind::GeneratedMacroItem)
    );
    assert!(!generated.oracle_after.compiles);

    let glob = evaluate(&scenario_glob_reexport_ambiguous());
    assert_eq!(glob.control, ControlVerdict::Unchanged);
    assert!(glob.control_miss());
    assert_eq!(glob.candidate.verdict, SurfaceVerdict::Incomplete);
    assert!(
        glob.candidate
            .coverage_gaps
            .iter()
            .any(|gap| gap.kind == CoverageGapKind::GlobReexport)
    );
    assert!(!glob.oracle_after.compiles);
}

#[test]
fn regression_two_feature_sets_are_compared_independently() {
    let alpha = evaluate(&scenario_feature_set_alpha());
    assert_eq!(
        alpha.control,
        ControlVerdict::Changed,
        "count-only control ignores feature gates and false-positives on [alpha]"
    );
    assert!(alpha.control_false_positive());
    assert_eq!(alpha.candidate.verdict, SurfaceVerdict::Unchanged);
    assert!(alpha.oracle_after.compiles);

    let beta = evaluate(&scenario_feature_set_beta());
    assert_eq!(beta.candidate.verdict, SurfaceVerdict::Changed);
    assert_eq!(beta.candidate.removed.len(), 1);
    assert_eq!(beta.candidate.removed[0].path, "beta_api");
    assert!(!beta.oracle_after.compiles);
}

#[test]
fn receiver_borrowed_to_owned_direct_calls_and_fn_pointers_report_fp_and_misses_separately() {
    let copy_direct = evaluate(&scenario_receiver_copy_direct_call());
    assert_eq!(copy_direct.control, ControlVerdict::Unchanged);
    assert_eq!(copy_direct.candidate.verdict, SurfaceVerdict::Changed);
    assert_eq!(copy_direct.candidate.changed.len(), 1);
    assert_eq!(copy_direct.candidate.changed[0].path, "Widget::read");
    assert!(copy_direct.oracle_after.compiles);
    assert!(
        copy_direct.candidate_false_positive(),
        "Copy direct call still compiles despite receiver syntax delta"
    );
    assert!(!copy_direct.candidate_miss());

    let noncopy_direct = evaluate(&scenario_receiver_noncopy_direct_call());
    assert_eq!(noncopy_direct.control, ControlVerdict::Unchanged);
    assert!(noncopy_direct.control_miss());
    assert_eq!(noncopy_direct.candidate.verdict, SurfaceVerdict::Changed);
    assert_eq!(noncopy_direct.candidate.changed.len(), 1);
    assert_eq!(noncopy_direct.candidate.changed[0].path, "Buffer::len");
    assert!(!noncopy_direct.oracle_after.compiles);
    assert!(!noncopy_direct.candidate_false_positive());
    assert!(!noncopy_direct.candidate_miss());

    let fn_ptr = evaluate(&scenario_receiver_copy_fn_pointer());
    assert_eq!(fn_ptr.control, ControlVerdict::Unchanged);
    assert!(fn_ptr.control_miss());
    assert_eq!(fn_ptr.candidate.verdict, SurfaceVerdict::Changed);
    assert_eq!(fn_ptr.candidate.changed.len(), 1);
    assert_eq!(fn_ptr.candidate.changed[0].path, "Widget::read");
    assert!(!fn_ptr.oracle_after.compiles);
    assert!(!fn_ptr.candidate_false_positive());
    assert!(!fn_ptr.candidate_miss());
}

#[test]
fn matching_manifest_never_infers_semantic_compatibility_and_post_failure_control_passes() {
    let semantic = evaluate(&scenario_semantic_auto_trait_send_loss());
    assert_eq!(semantic.control, ControlVerdict::Unchanged);
    assert!(semantic.control_miss());
    assert_eq!(semantic.candidate.verdict, SurfaceVerdict::Unchanged);
    assert_eq!(
        semantic.candidate.semantic_compatibility,
        SemanticCompatibility::NotInferred
    );
    assert!(!semantic.oracle_after.compiles);
    assert!(semantic.oracle_after.consumer_compile_failed);
    assert!(
        semantic
            .oracle_after
            .error_codes
            .iter()
            .any(|c| c == "E0277"),
        "must verify exact E0277 Send diagnostic, got {:?}",
        semantic.oracle_after.error_codes
    );
    assert!(
        semantic.candidate_miss(),
        "auto-trait Send loss via private field must be reported as an explicit syntactic miss"
    );

    // Repeat internal-only control immediately after failure/miss scenarios.
    let repeat = evaluate(&scenario_internal_only_control("10-post-failure-control"));
    assert_eq!(repeat.control, ControlVerdict::Unchanged);
    assert_eq!(repeat.candidate.verdict, SurfaceVerdict::Unchanged);
    assert!(repeat.oracle_after.compiles);
    assert!(!repeat.candidate_false_positive());
    assert!(!repeat.candidate_miss());
}

#[test]
fn generic_cargo_failure_is_not_treated_as_consumer_break() {
    let generic_cargo_error = OracleOutcome::from_output(
        false,
        100,
        "error: failed to parse manifest at `/tmp/consumer/Cargo.toml`\n".to_owned(),
    );
    assert!(!generic_cargo_error.compiles);
    assert!(!generic_cargo_error.consumer_compile_failed);
    assert!(generic_cargo_error.error_codes.is_empty());
    let expected = ExpectedDiagnostic::new("E0277", "cannot be sent between threads safely")
        .with_extra("Send");
    assert!(!generic_cargo_error.matches_expected_break(&expected));

    let wrong_code = OracleOutcome::from_output(
        false,
        100,
        "error[E0425]: cannot find value `x`\nerror: could not compile `consumer` (lib) due to 1 previous error\n".to_owned(),
    );
    assert!(wrong_code.consumer_compile_failed);
    assert!(!wrong_code.matches_expected_break(&expected));
}

#[test]
fn observed_comparison_summary() {
    let scenarios = vec![
        scenario_internal_only_control("01-internal-only"),
        scenario_internal_only_with_persistent_leak(),
        scenario_removed_reexport_same_count(),
        scenario_leaked_external_type_breaking(),
        scenario_leaked_external_type_additive(),
        scenario_generated_macro_export(),
        scenario_glob_reexport_ambiguous(),
        scenario_feature_set_alpha(),
        scenario_feature_set_beta(),
        scenario_receiver_copy_direct_call(),
        scenario_receiver_noncopy_direct_call(),
        scenario_receiver_copy_fn_pointer(),
        scenario_semantic_auto_trait_send_loss(),
        scenario_internal_only_control("10-post-failure-control"),
    ];

    let mut ctrl_fp = 0usize;
    let mut ctrl_miss = 0usize;
    let mut cand_fp = 0usize;
    let mut cand_miss = 0usize;
    let mut cand_incomplete = 0usize;

    println!(
        "| ID | Description | Control (cnt b->a) | Candidate (rem/add/chg/new_leak/pers_leak/gap) | Oracle (before -> after) | Ctrl_us | Cand_us | Oracle_b_us | Oracle_a_us |"
    );
    println!("| --- | --- | --- | --- | --- | ---: | ---: | ---: | ---: |");

    for scenario in &scenarios {
        let run = evaluate(scenario);
        if run.control_false_positive() {
            ctrl_fp += 1;
        }
        if run.control_miss() {
            ctrl_miss += 1;
        }
        if run.candidate_false_positive() {
            cand_fp += 1;
        }
        if run.candidate_miss() {
            cand_miss += 1;
        }
        if run.candidate.verdict == SurfaceVerdict::Incomplete {
            cand_incomplete += 1;
        }
        println!(
            "| `{}` | {} | `{:?}` ({}->{}) | `{:?}` ({}/{}/{}/{}/{}/{}) | `{}` -> `{}`{} | {} | {} | {} | {} |",
            run.id,
            run.description,
            run.control,
            run.control_before_count,
            run.control_after_count,
            run.candidate.verdict,
            run.candidate.removed.len(),
            run.candidate.added.len(),
            run.candidate.changed.len(),
            run.candidate.added_leaked_types.len(),
            run.candidate.persistent_leaked_types.len(),
            run.candidate.coverage_gaps.len(),
            if run.oracle_before_compiles {
                "Compiles"
            } else {
                "Fails"
            },
            if run.oracle_after.compiles {
                "Compiles"
            } else {
                "Fails"
            },
            if run.oracle_after.diagnostic_excerpt.is_empty() {
                String::new()
            } else {
                format!(" (`{}`)", run.oracle_after.diagnostic_excerpt)
            },
            run.control_us,
            run.candidate_us,
            run.oracle_before_us,
            run.oracle_after.elapsed_us,
        );
    }

    println!(
        "SUMMARY: control_false_positives={ctrl_fp} control_misses={ctrl_miss} candidate_false_positives={cand_fp} candidate_misses={cand_miss} candidate_incomplete={cand_incomplete}"
    );

    assert_eq!(ctrl_fp, 2, "04-leaked-ext-additive and 07a-feature-alpha");
    assert_eq!(
        ctrl_miss, 7,
        "02, 03, 05, 06, 08b, 08c, 09 all missed by count-only control"
    );
    assert_eq!(
        cand_fp, 2,
        "04-leaked-ext-additive (policy leak while consumer compiles) and 08a-receiver-copy-direct (receiver syntax delta while Copy direct call compiles)"
    );
    assert_eq!(
        cand_miss, 1,
        "09-semantic-send-loss (private field Rc<u32> drops Send with identical syntax)"
    );
    assert_eq!(
        cand_incomplete, 2,
        "05-generated-macro and 06-glob-reexport"
    );
}
