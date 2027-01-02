// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "check")]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use ruvek::project::symbols::{
    CfgState, CoverageGapKind, CoverageStatus, ExternalRecord, ExternalRejectionReason,
    FeatureConfig, IndexOptions, LookupStatus, SupplementaryCoverage, SymbolKind, SymbolQuery,
    SymbolSnapshot, SymbolVisibility, ValidityScope, WorkingChange, WorkingChangeKind,
};

struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::temp_dir()
            .canonicalize()
            .expect("canonicalize temp_dir");
        let root = loop {
            let candidate = base.join(format!(
                "ruvek-project-symbols-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&candidate) {
                Ok(()) => break candidate,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("failed to create temp workspace: {error}"),
            }
        };
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&full, content).expect("write fixture file");
    }

    fn remove(&self, rel: &str) {
        fs::remove_file(self.root.join(rel)).expect("remove fixture file");
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn write_homonym_fixture(ws: &TempWorkspace) {
    ws.write(
        "Cargo.toml",
        r#"[package]
name = "demo-app"
version = "0.1.0"
edition = "2024"

[features]
default = []
extra = []
"#,
    );
    ws.write(
        "src/lib.rs",
        r#"pub mod alpha;
pub mod beta;
"#,
    );
    ws.write(
        "src/alpha.rs",
        r#"use std::collections::BTreeMap;

pub fn compute(x: i32) -> i32 {
    let _map: BTreeMap<i32, i32> = BTreeMap::new();
    x + 1
}
"#,
    );
    ws.write(
        "src/beta.rs",
        r#"use std::path::PathBuf;

pub fn compute(label: &str, count: usize) -> String {
    let _p = PathBuf::from(label);
    format!("{label}:{count}")
}
"#,
    );
}

#[test]
fn control_finds_homonym_functions_across_modules_with_unified_text_and_structured_query() {
    let ws = TempWorkspace::new("control-homonyms");
    write_homonym_fixture(&ws);

    let options = IndexOptions::new()
        .with_revision_label("rev-control-1")
        .with_working_changes(Vec::new());
    let snapshot = SymbolSnapshot::build(ws.path(), &options);

    assert_eq!(snapshot.coverage().status(), CoverageStatus::Complete);
    assert!(snapshot.coverage().is_complete());
    assert_eq!(snapshot.coverage().discovered_files(), 3);
    assert_eq!(snapshot.coverage().parsed_files(), 3);
    assert_eq!(snapshot.revision().revision_label(), Some("rev-control-1"));
    assert!(snapshot.revision().working_tree().is_clean());
    assert!(snapshot.revision().manifest_fingerprint().is_some());

    let query = SymbolQuery::by_name("compute").with_kind(SymbolKind::Function);
    let result = snapshot.query(&query);
    let text = snapshot.query_text(&query);

    assert_eq!(result.status(), LookupStatus::Found);
    assert_eq!(text, result.render_text());
    assert!(result.supplementary_coverage().is_unknown());
    assert_eq!(result.matches().len(), 2);

    let first = result.matches()[0].symbol();
    assert_eq!(first.qualified_name(), "demo_app::alpha::compute");
    assert_eq!(first.module_path(), "demo_app::alpha");
    assert_eq!(first.signature(), "pub fn compute(x: i32) -> i32");
    assert_eq!(first.visibility(), SymbolVisibility::Public);
    assert_eq!(first.location().path(), Path::new("src/alpha.rs"));
    assert_eq!(first.location().line(), 3);
    assert!(first.dependencies().contains("std::collections::BTreeMap"));

    let second = result.matches()[1].symbol();
    assert_eq!(second.qualified_name(), "demo_app::beta::compute");
    assert_eq!(second.module_path(), "demo_app::beta");
    assert_eq!(
        second.signature(),
        "pub fn compute(label: &str, count: usize) -> String"
    );
    assert_eq!(second.location().path(), Path::new("src/beta.rs"));
    assert_eq!(second.location().line(), 3);
    assert!(second.dependencies().contains("std::path::PathBuf"));

    assert!(text.contains("demo_app::alpha::compute"));
    assert!(text.contains("pub fn compute(x: i32) -> i32"));
    assert!(text.contains("demo_app::beta::compute"));
    assert!(text.contains("pub fn compute(label: &str, count: usize) -> String"));
    assert!(text.contains("supplementary=unknown"));

    let mut json = Vec::new();
    result.write_json(&mut json).expect("write json");
    let json = String::from_utf8(json).expect("utf8 json");
    assert!(json.contains("\"status\":\"found\""));
    assert!(json.contains("\"qualified_name\":\"demo_app::alpha::compute\""));
    assert!(json.contains("\"qualified_name\":\"demo_app::beta::compute\""));
}

#[test]
fn negative_stale_snapshot_cannot_claim_removed_function_and_control_repeats_cleanly() {
    let ws = TempWorkspace::new("stale-removal");
    write_homonym_fixture(&ws);
    ws.write(
        "src/lib.rs",
        r#"pub mod alpha;
pub mod beta;
pub mod legacy;
"#,
    );
    ws.write(
        "src/legacy.rs",
        r#"pub fn obsolete(id: u64) -> u64 {
    id
}
"#,
    );

    let snap_v1 = SymbolSnapshot::build(ws.path(), &IndexOptions::new().with_revision_label("v1"));
    let obsolete_q = SymbolQuery::by_name("obsolete");
    assert_eq!(snap_v1.query(&obsolete_q).status(), LookupStatus::Found);
    assert_eq!(
        snap_v1.query_fresh(ws.path(), &obsolete_q).status(),
        LookupStatus::Found
    );

    // Remove `legacy` module from disk and from `src/lib.rs`.
    ws.remove("src/legacy.rs");
    ws.write(
        "src/lib.rs",
        r#"pub mod alpha;
pub mod beta;
"#,
    );

    // Stale snapshot MUST NOT claim `obsolete` still exists when verified against workspace.
    assert!(snap_v1.verify_against(ws.path()).is_err());
    let stale_result = snap_v1.query_fresh(ws.path(), &obsolete_q);
    assert_eq!(stale_result.status(), LookupStatus::Stale);
    assert!(stale_result.matches().is_empty());
    assert!(!stale_result.index_coverage().is_complete());
    assert!(
        stale_result
            .index_coverage()
            .gaps()
            .iter()
            .any(|gap| gap.kind() == CoverageGapKind::StaleSnapshot)
    );

    // Fresh re-index reports explicit NotFound (complete indexing) for the removed symbol.
    let snap_v2 = SymbolSnapshot::build(ws.path(), &IndexOptions::new().with_revision_label("v2"));
    assert_ne!(
        snap_v1.revision().source_fingerprint(),
        snap_v2.revision().source_fingerprint()
    );
    let after_removal = snap_v2.query(&obsolete_q);
    assert_eq!(after_removal.status(), LookupStatus::NotFound);
    assert!(after_removal.matches().is_empty());
    assert!(after_removal.index_coverage().is_complete());

    // Negative case 2: syntax error reports unavailable coverage explicitly.
    ws.write("src/broken.rs", "pub fn broken(\n");
    let broken_snap = SymbolSnapshot::build(ws.path(), &IndexOptions::new());
    assert!(!broken_snap.coverage().is_complete());
    assert!(broken_snap.coverage().gaps().iter().any(
        |gap| gap.kind() == CoverageGapKind::Parse && gap.path() == Path::new("src/broken.rs")
    ));
    let absent_in_broken = broken_snap.query(&SymbolQuery::by_name("nonexistent_fn"));
    assert_eq!(absent_in_broken.status(), LookupStatus::NotFoundIncomplete);

    // Repeat control after failure to detect any leaked state.
    ws.remove("src/broken.rs");
    let control_after = SymbolSnapshot::build(ws.path(), &IndexOptions::new());
    assert!(control_after.coverage().is_complete());
    let repeated = control_after.query(&SymbolQuery::by_name("compute"));
    assert_eq!(repeated.status(), LookupStatus::Found);
    assert_eq!(repeated.matches().len(), 2);
    assert_eq!(
        repeated.matches()[0].symbol().qualified_name(),
        "demo_app::alpha::compute"
    );
    assert_eq!(
        repeated.matches()[1].symbol().qualified_name(),
        "demo_app::beta::compute"
    );
}

#[test]
fn regression_cfg_and_generated_declarations_distinguish_no_match_from_incomplete() {
    let ws = TempWorkspace::new("cfg-generated");
    ws.write(
        "Cargo.toml",
        r#"[package]
name = "cfg-demo"
version = "0.1.0"
edition = "2024"

[features]
default = []
extra = []
"#,
    );
    ws.write(
        "src/lib.rs",
        r#"#[cfg(feature = "extra")]
pub fn gated_fn(value: u64) -> bool {
    value > 0
}

#[cfg(not(feature = "extra"))]
pub fn fallback_fn() -> bool {
    false
}

#[cfg(target_os = "solaris")]
pub fn platform_only() {}

define_generated!(macro_born_fn);
"#,
    );

    // Without `extra` feature: `fallback_fn` is active, `gated_fn` is inactive,
    // and macro invocation + unresolved cfg mark indexing as incomplete.
    let snap_default = SymbolSnapshot::build(
        ws.path(),
        &IndexOptions::new().with_feature_config(FeatureConfig::new()),
    );
    assert!(!snap_default.coverage().is_complete());
    assert!(
        snap_default
            .coverage()
            .gaps()
            .iter()
            .any(|gap| gap.kind() == CoverageGapKind::GeneratedDeclarations)
    );
    assert!(
        snap_default
            .coverage()
            .gaps()
            .iter()
            .any(|gap| gap.kind() == CoverageGapKind::UnresolvedCfg)
    );

    let fallback_res = snap_default.query(&SymbolQuery::by_name("fallback_fn"));
    assert_eq!(fallback_res.status(), LookupStatus::Found);
    assert_eq!(
        fallback_res.matches()[0].symbol().cfg_state(),
        CfgState::Active
    );

    // `gated_fn` is excluded by default; because the file has generated declarations,
    // a miss reports `NotFoundIncomplete` instead of claiming a certified `NotFound`.
    let gated_res = snap_default.query(&SymbolQuery::by_name("gated_fn"));
    assert_eq!(gated_res.status(), LookupStatus::NotFoundIncomplete);
    assert!(gated_res.matches().is_empty());

    // Opting in to inactive cfg items still exposes `gated_fn` as `CfgState::Inactive`.
    let gated_inactive =
        snap_default.query(&SymbolQuery::by_name("gated_fn").include_inactive_cfg(true));
    assert_eq!(gated_inactive.status(), LookupStatus::Found);
    assert_eq!(
        gated_inactive.matches()[0].symbol().cfg_state(),
        CfgState::Inactive
    );

    // Querying a macro-generated declaration returns `NotFoundIncomplete`.
    let generated_res = snap_default.query(&SymbolQuery::by_name("macro_born_fn"));
    assert_eq!(generated_res.status(), LookupStatus::NotFoundIncomplete);

    // Enabling `extra` feature flips `gated_fn` to Active and `fallback_fn` to Inactive.
    let snap_extra = SymbolSnapshot::build(
        ws.path(),
        &IndexOptions::new().with_feature_config(FeatureConfig::new().with_feature("extra")),
    );
    assert_ne!(
        snap_default.revision().source_fingerprint(),
        snap_extra.revision().source_fingerprint()
    );
    assert_eq!(
        snap_extra.query(&SymbolQuery::by_name("gated_fn")).status(),
        LookupStatus::Found
    );
    assert_eq!(
        snap_extra
            .query(&SymbolQuery::by_name("fallback_fn"))
            .status(),
        LookupStatus::NotFoundIncomplete
    );

    // Clean crate with no macros or unresolved cfg distinguishes certified `NotFound`.
    let clean_ws = TempWorkspace::new("clean-not-found");
    write_homonym_fixture(&clean_ws);
    let clean_snap = SymbolSnapshot::build(clean_ws.path(), &IndexOptions::new());
    assert!(clean_snap.coverage().is_complete());
    let clean_miss = clean_snap.query(&SymbolQuery::by_name("does_not_exist"));
    assert_eq!(clean_miss.status(), LookupStatus::NotFound);
    assert!(clean_miss.index_coverage().is_complete());
}

#[test]
fn external_records_cannot_override_source_or_leak_across_revisions_and_features() {
    let ws = TempWorkspace::new("external-isolation");
    write_homonym_fixture(&ws);

    let default_features = FeatureConfig::new();
    let extra_features = FeatureConfig::new().with_feature("extra");

    let snap_clean = SymbolSnapshot::build(
        ws.path(),
        &IndexOptions::new()
            .with_revision_label("rev-a")
            .with_feature_config(default_features.clone())
            .with_working_changes(Vec::new()),
    );
    let snap_dirty = SymbolSnapshot::build(
        ws.path(),
        &IndexOptions::new()
            .with_revision_label("rev-a")
            .with_feature_config(default_features.clone())
            .with_working_changes([WorkingChange::new(
                "src/alpha.rs",
                WorkingChangeKind::Modified,
            )]),
    );
    assert_ne!(
        snap_clean.revision().source_fingerprint(),
        snap_dirty.revision().source_fingerprint()
    );

    // 1. Absent provider leaves core lookup usable and marks supplementary coverage Unknown.
    let base_query = SymbolQuery::by_qualified_name("demo_app::alpha::compute");
    let without_provider = snap_clean.query(&base_query);
    assert_eq!(without_provider.status(), LookupStatus::Found);
    assert!(without_provider.supplementary_coverage().is_unknown());
    assert!(without_provider.matches()[0].supplementary().is_empty());

    // 2. Valid matching external record attaches non-authoritative supplementary fact.
    let valid_record = ExternalRecord::new(
        "consumer-indexer",
        snap_clean.revision().source_fingerprint(),
        default_features.clone(),
        ValidityScope::ExactRevisionAndFeatures,
        "demo_app::alpha::compute",
    )
    .with_revision_label("rev-a")
    .with_signature_hint("pub fn compute(x: i32) -> i32")
    .with_note("referenced by 3 callers")
    .with_dependency("external_metric");

    // 3. Record for another revision is rejected.
    let wrong_revision = ExternalRecord::new(
        "stale-provider",
        snap_dirty.revision().source_fingerprint(),
        default_features.clone(),
        ValidityScope::ExactRevisionAndFeatures,
        "demo_app::alpha::compute",
    )
    .with_revision_label("rev-a")
    .with_note("stale note must not leak");

    // 4. Record for another feature set is rejected.
    let wrong_features = ExternalRecord::new(
        "feature-provider",
        snap_clean.revision().source_fingerprint(),
        extra_features,
        ValidityScope::ExactRevisionAndFeatures,
        "demo_app::alpha::compute",
    )
    .with_revision_label("rev-a")
    .with_note("wrong feature note must not leak");

    // 5. Record missing required revision label is rejected.
    let missing_label = ExternalRecord::new(
        "unlabeled-provider",
        snap_clean.revision().source_fingerprint(),
        default_features.clone(),
        ValidityScope::ExactRevisionAndFeatures,
        "demo_app::alpha::compute",
    )
    .with_note("unlabeled record must not leak");

    // 6. Record claiming a conflicting signature cannot override source evidence.
    let conflicting_sig = ExternalRecord::new(
        "conflicting-provider",
        snap_clean.revision().source_fingerprint(),
        default_features.clone(),
        ValidityScope::ExactRevisionAndFeatures,
        "demo_app::alpha::compute",
    )
    .with_revision_label("rev-a")
    .with_signature_hint("pub fn compute(x: String) -> bool")
    .with_note("forged signature must not apply");

    // 7. Record claiming a conflicting location_hint cannot attach.
    let wrong_location = ExternalRecord::new(
        "wrong-loc-provider",
        snap_clean.revision().source_fingerprint(),
        default_features.clone(),
        ValidityScope::ExactRevisionAndFeatures,
        "demo_app::alpha::compute",
    )
    .with_revision_label("rev-a")
    .with_location_hint("src/beta.rs")
    .with_note("wrong location must not apply");

    // 8. Record claiming a nonexistent symbol cannot invent a source match.
    let phantom_symbol = ExternalRecord::new(
        "phantom-provider",
        snap_clean.revision().source_fingerprint(),
        default_features.clone(),
        ValidityScope::ExactRevisionAndFeatures,
        "demo_app::alpha::deleted_fn",
    )
    .with_revision_label("rev-a")
    .with_note("phantom symbol must not appear");

    // 9. Record outside declared module scope is rejected.
    let out_of_scope = ExternalRecord::new(
        "scoped-provider",
        snap_clean.revision().source_fingerprint(),
        default_features,
        ValidityScope::ModulePrefix("demo_app::beta".to_owned()),
        "demo_app::alpha::compute",
    )
    .with_revision_label("rev-a")
    .with_note("out-of-scope note must not leak");

    let with_records = snap_clean.query(&base_query.clone().with_external_records([
        valid_record,
        wrong_revision,
        wrong_features,
        missing_label,
        conflicting_sig,
        wrong_location,
        phantom_symbol,
        out_of_scope,
    ]));

    assert_eq!(with_records.status(), LookupStatus::Found);
    assert_eq!(with_records.matches().len(), 1);
    let matched = &with_records.matches()[0];
    // Source signature is preserved verbatim.
    assert_eq!(
        matched.symbol().signature(),
        "pub fn compute(x: i32) -> i32"
    );
    // Only the single valid supplementary record attached.
    assert_eq!(matched.supplementary().len(), 1);
    assert_eq!(matched.supplementary()[0].provider_id(), "consumer-indexer");
    assert_eq!(
        matched.supplementary()[0].notes(),
        &["referenced by 3 callers".to_owned()]
    );
    assert!(
        matched.supplementary()[0]
            .dependencies()
            .contains("external_metric")
    );

    match with_records.supplementary_coverage() {
        SupplementaryCoverage::Available {
            providers,
            accepted_records,
            rejected_records,
            ..
        } => {
            assert_eq!(providers.len(), 1);
            assert!(providers.contains("consumer-indexer"));
            assert_eq!(*accepted_records, 1);
            assert_eq!(*rejected_records, 7);
        }
        other => panic!("expected Available supplementary coverage, got {other:?}"),
    }

    let reasons: Vec<ExternalRejectionReason> = with_records
        .rejected_external()
        .iter()
        .map(ruvek::project::symbols::RejectedExternalRecord::reason)
        .collect();
    assert!(reasons.contains(&ExternalRejectionReason::RevisionMismatch));
    assert!(reasons.contains(&ExternalRejectionReason::FeatureConfigMismatch));
    assert!(reasons.contains(&ExternalRejectionReason::SourceConflict));
    assert!(reasons.contains(&ExternalRejectionReason::MissingInSource));
    assert!(reasons.contains(&ExternalRejectionReason::ScopeMismatch));

    // Querying the phantom symbol directly still yields NotFound (never overridden).
    let phantom_query = SymbolQuery::by_qualified_name("demo_app::alpha::deleted_fn")
        .with_external_records([ExternalRecord::new(
            "phantom-provider",
            snap_clean.revision().source_fingerprint(),
            FeatureConfig::new(),
            ValidityScope::ExactRevisionAndFeatures,
            "demo_app::alpha::deleted_fn",
        )
        .with_revision_label("rev-a")]);
    let phantom_res = snap_clean.query(&phantom_query);
    assert_eq!(phantom_res.status(), LookupStatus::NotFound);
    assert!(phantom_res.matches().is_empty());
    assert!(phantom_res.supplementary_coverage().is_unknown());
}

#[test]
fn module_graph_ignores_orphans_respects_mod_cfg_and_path_logical_names() {
    let ws = TempWorkspace::new("module-graph");
    ws.write(
        "Cargo.toml",
        r#"[package]
name = "mod-demo"
version = "0.1.0"
edition = "2024"

[features]
default = []
extra = []
"#,
    );
    ws.write(
        "src/lib.rs",
        r#"#[cfg(feature = "extra")]
pub mod gated;

#[path = "impl_v2.rs"]
pub mod engine;
"#,
    );
    ws.write(
        "src/orphan.rs",
        r#"pub fn orphan_fn() -> i32 {
    42
}
"#,
    );
    ws.write(
        "src/gated.rs",
        r#"pub fn gated_helper() -> bool {
    true
}
"#,
    );
    ws.write(
        "src/impl_v2.rs",
        r#"pub fn run_engine(step: usize) -> usize {
    step
}
"#,
    );

    let snap_default = SymbolSnapshot::build(ws.path(), &IndexOptions::new());
    assert!(snap_default.coverage().is_complete());

    // Orphan file must NOT be treated as an active module.
    let orphan_res = snap_default.query(&SymbolQuery::by_name("orphan_fn"));
    assert_eq!(orphan_res.status(), LookupStatus::NotFound);
    assert!(orphan_res.matches().is_empty());

    // `#[cfg(feature = "extra")] mod gated;` makes items inside `src/gated.rs` inactive by default.
    let gated_default = snap_default.query(&SymbolQuery::by_name("gated_helper"));
    assert_eq!(gated_default.status(), LookupStatus::NotFound);
    let gated_with_inactive =
        snap_default.query(&SymbolQuery::by_name("gated_helper").include_inactive_cfg(true));
    assert_eq!(gated_with_inactive.status(), LookupStatus::Found);
    assert_eq!(
        gated_with_inactive.matches()[0].symbol().cfg_state(),
        CfgState::Inactive
    );

    // `#[path = "impl_v2.rs"] pub mod engine;` uses the logical module name `engine`, not `impl_v2`.
    let engine_res = snap_default.query(&SymbolQuery::by_name("run_engine"));
    assert_eq!(engine_res.status(), LookupStatus::Found);
    assert_eq!(
        engine_res.matches()[0].symbol().qualified_name(),
        "mod_demo::engine::run_engine"
    );
    assert_eq!(
        engine_res.matches()[0].symbol().location().path(),
        Path::new("src/impl_v2.rs")
    );

    // Enabling `extra` makes `mod_demo::gated::gated_helper` active.
    let snap_extra = SymbolSnapshot::build(
        ws.path(),
        &IndexOptions::new().with_feature_config(FeatureConfig::new().with_feature("extra")),
    );
    let gated_active = snap_extra.query(&SymbolQuery::by_name("gated_helper"));
    assert_eq!(gated_active.status(), LookupStatus::Found);
    assert_eq!(
        gated_active.matches()[0].symbol().qualified_name(),
        "mod_demo::gated::gated_helper"
    );
    assert_eq!(
        gated_active.matches()[0].symbol().cfg_state(),
        CfgState::Active
    );
}

#[test]
fn transitive_default_features_cfg_attr_and_impl_trait_macros_report_accurate_coverage() {
    let ws = TempWorkspace::new("transitive-and-macros");
    ws.write(
        "Cargo.toml",
        r#"[package]
name = "feat-demo"
version = "0.1.0"
edition = "2024"

[features]
default = ["tier1"]
tier1 = ["tier2"]
tier2 = []
extra = []
"#,
    );
    ws.write(
        "src/lib.rs",
        r#"#[cfg(feature = "tier2")]
pub fn transitive_default_fn() -> usize {
    1
}

#[cfg_attr(feature = "extra", custom_attr_macro)]
pub fn conditional_attr_fn() {}

pub struct Widget;

impl Widget {
    generate_impl_methods!(hidden_method);
}

pub trait Service {
    generate_trait_methods!(hidden_trait_method);
}
"#,
    );

    // Default features transitively enable `tier1` -> `tier2`.
    let snap_default = SymbolSnapshot::build(ws.path(), &IndexOptions::new());
    let transitive_res = snap_default.query(&SymbolQuery::by_name("transitive_default_fn"));
    assert_eq!(transitive_res.status(), LookupStatus::Found);
    assert_eq!(
        transitive_res.matches()[0].symbol().cfg_state(),
        CfgState::Active
    );

    // Macros inside `impl` and `trait` MUST mark coverage incomplete, never certified NotFound.
    assert!(!snap_default.coverage().is_complete());
    let gen_gaps: Vec<&str> = snap_default
        .coverage()
        .gaps()
        .iter()
        .filter(|g| g.kind() == CoverageGapKind::GeneratedDeclarations)
        .map(ruvek::project::symbols::CoverageGap::message)
        .collect();
    assert!(gen_gaps.iter().any(|m| m.contains("impl macro invocation")));
    assert!(
        gen_gaps
            .iter()
            .any(|m| m.contains("trait macro invocation"))
    );
    // `cfg_attr(feature = "extra", ...)` is inactive by default, so no cfg_attr gap yet.
    assert!(!gen_gaps.iter().any(|m| m.contains("custom_attr_macro")));

    let missing_method = snap_default.query(&SymbolQuery::by_name("hidden_method"));
    assert_eq!(missing_method.status(), LookupStatus::NotFoundIncomplete);

    // Disabling default features makes `transitive_default_fn` inactive.
    let snap_no_default = SymbolSnapshot::build(
        ws.path(),
        &IndexOptions::new()
            .with_feature_config(FeatureConfig::new().without_default_features(true)),
    );
    assert_eq!(
        snap_no_default
            .query(&SymbolQuery::by_name("transitive_default_fn"))
            .status(),
        LookupStatus::NotFoundIncomplete
    );

    // Enabling `extra` activates `#[cfg_attr(feature = "extra", custom_attr_macro)]` and flags it.
    let snap_extra = SymbolSnapshot::build(
        ws.path(),
        &IndexOptions::new().with_feature_config(FeatureConfig::new().with_feature("extra")),
    );
    assert!(snap_extra.coverage().gaps().iter().any(|g| {
        g.kind() == CoverageGapKind::GeneratedDeclarations
            && g.message().contains("custom_attr_macro")
    }));
}

#[test]
fn external_location_hint_disambiguates_same_qualified_name_across_files() {
    let ws = TempWorkspace::new("location-disambiguate");
    ws.write(
        "Cargo.toml",
        r#"[package]
name = "disambig"
version = "0.1.0"
edition = "2024"

[features]
default = []
alt = []
"#,
    );
    ws.write(
        "src/lib.rs",
        r#"#[cfg(not(feature = "alt"))]
#[path = "backend_a.rs"]
pub mod backend;

#[cfg(feature = "alt")]
#[path = "backend_b.rs"]
pub mod backend;
"#,
    );
    ws.write(
        "src/backend_a.rs",
        r#"pub fn run() -> &'static str {
    "a"
}
"#,
    );
    ws.write(
        "src/backend_b.rs",
        r#"pub fn run() -> &'static str {
    "b"
}
"#,
    );

    let snap = SymbolSnapshot::build(ws.path(), &IndexOptions::new());
    let record_for_a = ExternalRecord::new(
        "loc-provider",
        snap.revision().source_fingerprint(),
        FeatureConfig::new(),
        ValidityScope::ExactRevisionAndFeatures,
        "disambig::backend::run",
    )
    .with_location_hint("src/backend_a.rs")
    .with_note("fact for backend_a only");

    let res = snap.query(
        &SymbolQuery::by_qualified_name("disambig::backend::run")
            .include_inactive_cfg(true)
            .with_external_records([record_for_a]),
    );
    assert_eq!(res.status(), LookupStatus::Found);
    assert_eq!(res.matches().len(), 2);

    let match_a = res
        .matches()
        .iter()
        .find(|m| m.symbol().location().path() == Path::new("src/backend_a.rs"))
        .expect("backend_a match");
    let match_b = res
        .matches()
        .iter()
        .find(|m| m.symbol().location().path() == Path::new("src/backend_b.rs"))
        .expect("backend_b match");

    assert_eq!(match_a.supplementary().len(), 1);
    assert_eq!(
        match_a.supplementary()[0].notes(),
        &["fact for backend_a only".to_owned()]
    );
    assert!(match_b.supplementary().is_empty());
}

#[test]
fn complementary_mod_cfg_declarations_preserve_active_module_in_both_orders() {
    for (label, lib_src) in [
        (
            "inactive-first",
            r#"#[cfg(feature = "alt")]
pub mod m;
#[cfg(not(feature = "alt"))]
pub mod m;
"#,
        ),
        (
            "active-first",
            r#"#[cfg(not(feature = "alt"))]
pub mod m;
#[cfg(feature = "alt")]
pub mod m;
"#,
        ),
    ] {
        let ws = TempWorkspace::new(label);
        ws.write(
            "Cargo.toml",
            r#"[package]
name = "comp-demo"
version = "0.1.0"
edition = "2024"

[features]
default = []
alt = []
"#,
        );
        ws.write("src/lib.rs", lib_src);
        ws.write(
            "src/m.rs",
            r#"pub fn active_fn() -> u32 {
    7
}
"#,
        );

        let snap = SymbolSnapshot::build(ws.path(), &IndexOptions::new());
        let res = snap.query(&SymbolQuery::by_name("active_fn"));
        assert_eq!(
            res.status(),
            LookupStatus::Found,
            "failed for order {label}"
        );
        assert_eq!(
            res.matches().len(),
            1,
            "expected 1 active match for {label}"
        );
        assert_eq!(
            res.matches()[0].symbol().qualified_name(),
            "comp_demo::m::active_fn"
        );
        assert_eq!(res.matches()[0].symbol().cfg_state(), CfgState::Active);
    }
}

#[test]
fn non_conventional_lib_path_and_missing_crate_root_never_certify_not_found() {
    // 1. Non-conventional `[lib] path = "custom/entry.rs"` is discovered and indexed.
    let ws = TempWorkspace::new("custom-lib-path");
    ws.write(
        "Cargo.toml",
        r#"[package]
name = "custom-lib"
version = "0.1.0"
edition = "2024"

[lib]
path = "custom/entry.rs"
"#,
    );
    ws.write(
        "custom/entry.rs",
        r#"#[path = "nested_dir"]
pub mod outer {
    pub mod inner;
}

pub fn entry_point() -> bool {
    true
}
"#,
    );
    ws.write(
        "custom/nested_dir/inner.rs",
        r#"pub fn inline_path_fn() -> usize {
    9
}
"#,
    );

    let snap = SymbolSnapshot::build(ws.path(), &IndexOptions::new());
    assert!(snap.coverage().is_complete());
    let entry_res = snap.query(&SymbolQuery::by_name("entry_point"));
    assert_eq!(entry_res.status(), LookupStatus::Found);
    assert_eq!(
        entry_res.matches()[0].symbol().qualified_name(),
        "custom_lib::entry_point"
    );
    // Inline `#[path = "nested_dir"] pub mod outer { pub mod inner; }` resolves `custom/nested_dir/inner.rs`.
    let inner_res = snap.query(&SymbolQuery::by_name("inline_path_fn"));
    assert_eq!(inner_res.status(), LookupStatus::Found);
    assert_eq!(
        inner_res.matches()[0].symbol().qualified_name(),
        "custom_lib::outer::inner::inline_path_fn"
    );

    // 2. Discovered `.rs` files with no crate root must report Incomplete (`NotFoundIncomplete`), never `NotFound`.
    let no_root = TempWorkspace::new("no-crate-root");
    no_root.write("orphan_only.rs", "pub fn alone() {}\n");
    let no_root_snap = SymbolSnapshot::build(no_root.path(), &IndexOptions::new());
    assert!(!no_root_snap.coverage().is_complete());
    assert!(
        no_root_snap
            .coverage()
            .gaps()
            .iter()
            .any(|g| g.kind() == CoverageGapKind::Discovery)
    );
    assert_eq!(
        no_root_snap.query(&SymbolQuery::by_name("alone")).status(),
        LookupStatus::NotFoundIncomplete
    );
}

#[test]
fn nested_cfg_attr_absent_default_and_all_features_ghost_guard() {
    let ws = TempWorkspace::new("nested-cfg-and-features");
    // Manifest intentionally has NO `default` feature and only declares `a`, `b`, `c`.
    ws.write(
        "Cargo.toml",
        r#"[package]
name = "strict-feat"
version = "0.1.0"
edition = "2024"

[features]
a = []
b = []
c = []
"#,
    );
    ws.write(
        "src/lib.rs",
        r#"#[cfg(feature = "default")]
pub fn absent_default_fn() {}

#[cfg(feature = "ghost")]
pub fn ghost_feature_fn() {}

#[cfg(feature = "a")]
pub fn declared_a_fn() {}

#[cfg_attr(feature = "a", cfg_attr(feature = "b", cfg(feature = "c")))]
pub fn nested_cfg_fn() {}
"#,
    );

    // With default options (no `default` declared in Cargo.toml), `absent_default_fn` is Inactive.
    let snap_none = SymbolSnapshot::build(ws.path(), &IndexOptions::new());
    assert_eq!(
        snap_none
            .query(&SymbolQuery::by_name("absent_default_fn"))
            .status(),
        LookupStatus::NotFound
    );

    // With `all_features = true`: declared `a` is Active, `absent_default_fn` and `ghost_feature_fn` stay Inactive!
    let snap_all = SymbolSnapshot::build(
        ws.path(),
        &IndexOptions::new().with_feature_config(FeatureConfig::new().with_all_features(true)),
    );
    assert_eq!(
        snap_all
            .query(&SymbolQuery::by_name("declared_a_fn"))
            .status(),
        LookupStatus::Found
    );
    assert_eq!(
        snap_all
            .query(&SymbolQuery::by_name("absent_default_fn"))
            .status(),
        LookupStatus::NotFound
    );
    assert_eq!(
        snap_all
            .query(&SymbolQuery::by_name("ghost_feature_fn"))
            .status(),
        LookupStatus::NotFound
    );

    // Nested `#[cfg_attr(feature = "a", cfg_attr(feature = "b", cfg(feature = "c")))]`:
    // With `a` and `b` enabled but NOT `c`, `nested_cfg_fn` evaluates to Inactive!
    let snap_ab = SymbolSnapshot::build(
        ws.path(),
        &IndexOptions::new().with_feature_config(FeatureConfig::new().with_features(["a", "b"])),
    );
    assert_eq!(
        snap_ab
            .query(&SymbolQuery::by_name("nested_cfg_fn"))
            .status(),
        LookupStatus::NotFound
    );
    // With `a`, `b`, and `c` enabled, `nested_cfg_fn` is Active!
    let snap_abc = SymbolSnapshot::build(
        ws.path(),
        &IndexOptions::new()
            .with_feature_config(FeatureConfig::new().with_features(["a", "b", "c"])),
    );
    assert_eq!(
        snap_abc
            .query(&SymbolQuery::by_name("nested_cfg_fn"))
            .status(),
        LookupStatus::Found
    );
}

#[test]
fn external_record_disambiguates_same_file_homonyms_without_double_counting() {
    let ws = TempWorkspace::new("same-file-homonyms");
    ws.write(
        "Cargo.toml",
        r#"[package]
name = "same-file"
version = "0.1.0"
edition = "2024"

[features]
default = []
alt = []
"#,
    );
    ws.write(
        "src/lib.rs",
        r#"#[cfg(not(feature = "alt"))]
pub fn dup(x: i32) -> i32 {
    x
}

#[cfg(feature = "alt")]
pub fn dup(x: &str) -> usize {
    x.len()
}
"#,
    );

    let snap = SymbolSnapshot::build(ws.path(), &IndexOptions::new());
    let fp = snap.revision().source_fingerprint();

    // 1. Disambiguated by `location_hint` + `signature_hint`: attached to ONLY one occurrence,
    // counted as 1 accepted and 0 rejected (never both!).
    let specific = ExternalRecord::new(
        "exact-provider",
        fp,
        FeatureConfig::new(),
        ValidityScope::ExactRevisionAndFeatures,
        "same_file::dup",
    )
    .with_location_hint("src/lib.rs")
    .with_signature_hint("pub fn dup(x: i32) -> i32")
    .with_note("int variant note");

    let res_specific = snap.query(
        &SymbolQuery::by_qualified_name("same_file::dup")
            .include_inactive_cfg(true)
            .with_external_records([specific]),
    );
    assert_eq!(res_specific.matches().len(), 2);
    let attached_count = res_specific
        .matches()
        .iter()
        .filter(|m| !m.supplementary().is_empty())
        .count();
    assert_eq!(attached_count, 1);
    assert!(res_specific.rejected_external().is_empty());
    match res_specific.supplementary_coverage() {
        SupplementaryCoverage::Available {
            accepted_records,
            rejected_records,
            ..
        } => {
            assert_eq!(*accepted_records, 1);
            assert_eq!(*rejected_records, 0);
        }
        other => panic!("expected Available, got {other:?}"),
    }

    // 2. Ambiguous record (only `location_hint`, no `signature_hint` for two same-file homonyms):
    // rejected ONCE with SourceConflict and attached to NEITHER occurrence.
    let ambiguous = ExternalRecord::new(
        "ambiguous-provider",
        fp,
        FeatureConfig::new(),
        ValidityScope::ExactRevisionAndFeatures,
        "same_file::dup",
    )
    .with_location_hint("src/lib.rs")
    .with_note("ambiguous note must not broadcast");

    let res_ambiguous = snap.query(
        &SymbolQuery::by_qualified_name("same_file::dup")
            .include_inactive_cfg(true)
            .with_external_records([ambiguous]),
    );
    assert_eq!(res_ambiguous.matches().len(), 2);
    assert!(
        res_ambiguous
            .matches()
            .iter()
            .all(|m| m.supplementary().is_empty())
    );
    assert_eq!(res_ambiguous.rejected_external().len(), 1);
    assert_eq!(
        res_ambiguous.rejected_external()[0].reason(),
        ExternalRejectionReason::SourceConflict
    );
    assert!(res_ambiguous.supplementary_coverage().is_unknown());
}

#[test]
fn lib_name_without_path_autobins_false_and_per_member_features_with_inverse_controls() {
    // 1. `[lib] name = "api"` without `path` resolves `src/lib.rs` under logical crate name `api`.
    //    `autobins = false` keeps `src/bin/old.rs` inactive/orphan while an inverse control
    //    with `autobins = true` (default) discovers `src/bin/old.rs`.
    let ws = TempWorkspace::new("lib-name-and-autobins");
    ws.write(
        "Cargo.toml",
        r#"[package]
name = "pkg-wrapper"
version = "0.1.0"
edition = "2024"
autobins = false

[lib]
name = "api"
"#,
    );
    ws.write(
        "src/lib.rs",
        r#"pub fn f() -> u32 {
    1
}
"#,
    );
    ws.write(
        "src/bin/old.rs",
        r#"pub fn orphan_bin_fn() {}
fn main() {}
"#,
    );

    let snap_no_autobins = SymbolSnapshot::build(ws.path(), &IndexOptions::new());
    assert!(snap_no_autobins.coverage().is_complete());
    let lib_res = snap_no_autobins.query(&SymbolQuery::by_qualified_name("api::f"));
    assert_eq!(lib_res.status(), LookupStatus::Found);
    assert_eq!(lib_res.matches()[0].symbol().qualified_name(), "api::f");
    // `src/bin/old.rs` must NOT be activated when `autobins = false`.
    assert_eq!(
        snap_no_autobins
            .query(&SymbolQuery::by_name("orphan_bin_fn"))
            .status(),
        LookupStatus::NotFound
    );

    // Inverse control: with default `autobins` (true), `src/bin/old.rs` IS discovered.
    ws.write(
        "Cargo.toml",
        r#"[package]
name = "pkg-wrapper"
version = "0.1.0"
edition = "2024"

[lib]
name = "api"
"#,
    );
    let snap_with_autobins = SymbolSnapshot::build(ws.path(), &IndexOptions::new());
    let bin_res = snap_with_autobins.query(&SymbolQuery::by_name("orphan_bin_fn"));
    assert_eq!(bin_res.status(), LookupStatus::Found);
    assert_eq!(
        bin_res.matches()[0].symbol().qualified_name(),
        "old::orphan_bin_fn"
    );

    // 2. Per-member feature isolation: `with_feature("x")` activates `x` in member A (which
    //    declares `x`), and does NOT activate `x` in member B (which does not declare `x`).
    let ws_members = TempWorkspace::new("per-member-features");
    ws_members.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/member-a", "crates/member-b"]
resolver = "3"
"#,
    );
    ws_members.write(
        "crates/member-a/Cargo.toml",
        r#"[package]
name = "member-a"
version = "0.1.0"
edition = "2024"

[features]
x = []
"#,
    );
    ws_members.write(
        "crates/member-a/src/lib.rs",
        r#"#[cfg(feature = "x")]
pub fn only_in_a() {}
"#,
    );
    ws_members.write(
        "crates/member-b/Cargo.toml",
        r#"[package]
name = "member-b"
version = "0.1.0"
edition = "2024"
"#,
    );
    ws_members.write(
        "crates/member-b/src/lib.rs",
        r#"#[cfg(feature = "x")]
pub fn leaked_in_b() {}
"#,
    );

    let snap_x = SymbolSnapshot::build(
        ws_members.path(),
        &IndexOptions::new().with_feature_config(FeatureConfig::new().with_feature("x")),
    );
    assert_eq!(
        snap_x
            .query(&SymbolQuery::by_qualified_name("member_a::only_in_a"))
            .status(),
        LookupStatus::Found
    );
    assert_eq!(
        snap_x
            .query(&SymbolQuery::by_qualified_name("member_b::leaked_in_b"))
            .status(),
        LookupStatus::NotFound
    );

    // Inverse control: without `with_feature("x")`, `member_a::only_in_a` is also inactive.
    let snap_no_x = SymbolSnapshot::build(ws_members.path(), &IndexOptions::new());
    assert_eq!(
        snap_no_x
            .query(&SymbolQuery::by_qualified_name("member_a::only_in_a"))
            .status(),
        LookupStatus::NotFound
    );
}

#[test]
fn workspace_reuses_manifest_inventory_for_member_qualified_names_and_dependencies() {
    let ws = TempWorkspace::new("workspace-members");
    ws.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/alpha-core", "crates/beta-api"]
resolver = "3"
"#,
    );
    ws.write(
        "crates/alpha-core/Cargo.toml",
        r#"[package]
name = "alpha-core"
version = "0.1.0"
edition = "2024"

[dependencies]
opt_codec = { version = "1", optional = true }
"#,
    );
    ws.write(
        "crates/alpha-core/src/lib.rs",
        r#"pub fn execute(input: &[u8]) -> usize {
    input.len()
}
"#,
    );
    ws.write(
        "crates/beta-api/Cargo.toml",
        r#"[package]
name = "beta-api"
version = "0.1.0"
edition = "2024"
"#,
    );
    ws.write(
        "crates/beta-api/src/lib.rs",
        r#"pub fn execute(route: &str) -> Result<(), String> {
    if route.is_empty() {
        Err("empty".to_owned())
    } else {
        Ok(())
    }
}
"#,
    );

    let snap = SymbolSnapshot::build(ws.path(), &IndexOptions::new());
    assert!(snap.coverage().is_complete());
    assert!(snap.revision().manifest_fingerprint().is_some());
    assert!(
        snap.package_dependencies()
            .get("alpha_core")
            .is_some_and(|deps| deps.contains("opt_codec"))
    );

    let res = snap.query(&SymbolQuery::by_name("execute"));
    assert_eq!(res.status(), LookupStatus::Found);
    assert_eq!(res.matches().len(), 2);
    assert_eq!(
        res.matches()[0].symbol().qualified_name(),
        "alpha_core::execute"
    );
    assert!(
        res.matches()[0]
            .symbol()
            .dependencies()
            .contains("opt_codec")
    );
    assert_eq!(
        res.matches()[1].symbol().qualified_name(),
        "beta_api::execute"
    );
}

#[test]
fn hyphen_and_underscore_members_with_distinct_lib_names_isolate_features_and_dependencies() {
    let ws = TempWorkspace::new("manifest-identity-foo-bar");
    ws.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/foo-bar", "crates/foo_bar"]
resolver = "3"
"#,
    );
    ws.write(
        "crates/foo-bar/Cargo.toml",
        r#"[package]
name = "foo-bar"
version = "0.1.0"
edition = "2024"

[lib]
name = "hyphen_lib"

[features]
only_hyphen = []
shared_toggle = ["hyphen_leaf"]
hyphen_leaf = []

[dependencies]
opt_hyphen = { version = "1", optional = true }
"#,
    );
    ws.write(
        "crates/foo-bar/src/lib.rs",
        r#"#[cfg(feature = "only_hyphen")]
pub fn hyphen_only_fn() {}

#[cfg(feature = "hyphen_leaf")]
pub fn hyphen_transitive_fn() {}

#[cfg(feature = "only_under")]
pub fn leaked_under_in_hyphen() {}

#[cfg(feature = "under_leaf")]
pub fn leaked_under_leaf_in_hyphen() {}

pub fn hyphen_always() {}
"#,
    );
    ws.write(
        "crates/foo_bar/Cargo.toml",
        r#"[package]
name = "foo_bar"
version = "0.1.0"
edition = "2024"

[lib]
name = "under_lib"

[features]
only_under = []
shared_toggle = ["under_leaf"]
under_leaf = []

[dependencies]
opt_under = { version = "1", optional = true }
"#,
    );
    ws.write(
        "crates/foo_bar/src/lib.rs",
        r#"#[cfg(feature = "only_under")]
pub fn under_only_fn() {}

#[cfg(feature = "under_leaf")]
pub fn under_transitive_fn() {}

#[cfg(feature = "only_hyphen")]
pub fn leaked_hyphen_in_under() {}

#[cfg(feature = "hyphen_leaf")]
pub fn leaked_hyphen_leaf_in_under() {}

pub fn under_always() {}
"#,
    );

    let snap = SymbolSnapshot::build(
        ws.path(),
        &IndexOptions::new().with_feature_config(FeatureConfig::new().with_features([
            "only_hyphen",
            "only_under",
            "shared_toggle",
        ])),
    );
    assert!(snap.coverage().is_complete());

    // `foo-bar` (`hyphen_lib`) preserves its own feature table and optional dependencies.
    assert_eq!(
        snap.query(&SymbolQuery::by_qualified_name(
            "hyphen_lib::hyphen_only_fn"
        ))
        .status(),
        LookupStatus::Found
    );
    assert_eq!(
        snap.query(&SymbolQuery::by_qualified_name(
            "hyphen_lib::hyphen_transitive_fn"
        ))
        .status(),
        LookupStatus::Found
    );
    assert_eq!(
        snap.query(&SymbolQuery::by_qualified_name(
            "hyphen_lib::leaked_under_in_hyphen"
        ))
        .status(),
        LookupStatus::NotFound
    );
    assert_eq!(
        snap.query(&SymbolQuery::by_qualified_name(
            "hyphen_lib::leaked_under_leaf_in_hyphen"
        ))
        .status(),
        LookupStatus::NotFound
    );

    // `foo_bar` (`under_lib`) preserves its own feature table and optional dependencies.
    assert_eq!(
        snap.query(&SymbolQuery::by_qualified_name("under_lib::under_only_fn"))
            .status(),
        LookupStatus::Found
    );
    assert_eq!(
        snap.query(&SymbolQuery::by_qualified_name(
            "under_lib::under_transitive_fn"
        ))
        .status(),
        LookupStatus::Found
    );
    assert_eq!(
        snap.query(&SymbolQuery::by_qualified_name(
            "under_lib::leaked_hyphen_in_under"
        ))
        .status(),
        LookupStatus::NotFound
    );
    assert_eq!(
        snap.query(&SymbolQuery::by_qualified_name(
            "under_lib::leaked_hyphen_leaf_in_under"
        ))
        .status(),
        LookupStatus::NotFound
    );

    let hyphen_always = snap.query(&SymbolQuery::by_qualified_name("hyphen_lib::hyphen_always"));
    assert_eq!(hyphen_always.status(), LookupStatus::Found);
    assert!(
        hyphen_always.matches()[0]
            .symbol()
            .dependencies()
            .contains("opt_hyphen")
    );
    assert!(
        !hyphen_always.matches()[0]
            .symbol()
            .dependencies()
            .contains("opt_under")
    );

    let under_always = snap.query(&SymbolQuery::by_qualified_name("under_lib::under_always"));
    assert_eq!(under_always.status(), LookupStatus::Found);
    assert!(
        under_always.matches()[0]
            .symbol()
            .dependencies()
            .contains("opt_under")
    );
    assert!(
        !under_always.matches()[0]
            .symbol()
            .dependencies()
            .contains("opt_hyphen")
    );

    let hyphen_pkg_deps = snap
        .package_dependencies()
        .get("hyphen_lib")
        .expect("hyphen_lib package dependencies");
    assert!(hyphen_pkg_deps.contains("opt_hyphen"));
    assert!(!hyphen_pkg_deps.contains("opt_under"));

    let under_pkg_deps = snap
        .package_dependencies()
        .get("under_lib")
        .expect("under_lib package dependencies");
    assert!(under_pkg_deps.contains("opt_under"));
    assert!(!under_pkg_deps.contains("opt_hyphen"));

    // Inverse control: without enabling features, gated symbols in both members stay inactive.
    let snap_default = SymbolSnapshot::build(ws.path(), &IndexOptions::new());
    assert!(snap_default.coverage().is_complete());
    assert_eq!(
        snap_default
            .query(&SymbolQuery::by_qualified_name(
                "hyphen_lib::hyphen_only_fn"
            ))
            .status(),
        LookupStatus::NotFound
    );
    assert_eq!(
        snap_default
            .query(&SymbolQuery::by_qualified_name(
                "hyphen_lib::hyphen_transitive_fn"
            ))
            .status(),
        LookupStatus::NotFound
    );
    assert_eq!(
        snap_default
            .query(&SymbolQuery::by_qualified_name("under_lib::under_only_fn"))
            .status(),
        LookupStatus::NotFound
    );
    assert_eq!(
        snap_default
            .query(&SymbolQuery::by_qualified_name(
                "under_lib::under_transitive_fn"
            ))
            .status(),
        LookupStatus::NotFound
    );
}

#[test]
fn explicit_lib_without_src_lib_rs_records_discovery_gap_even_when_main_is_present() {
    let ws = TempWorkspace::new("missing-implicit-lib-with-main");
    ws.write(
        "Cargo.toml",
        r#"[package]
name = "pkg-missing-lib"
version = "0.1.0"
edition = "2024"

[lib]
name = "api"
"#,
    );
    ws.write(
        "src/main.rs",
        r#"pub fn cli_entry() -> u32 {
    10
}

fn main() {}
"#,
    );

    let snap_missing = SymbolSnapshot::build(ws.path(), &IndexOptions::new());
    assert_eq!(snap_missing.coverage().status(), CoverageStatus::Incomplete);
    assert!(!snap_missing.coverage().is_complete());
    assert!(snap_missing.coverage().gaps().iter().any(|gap| {
        gap.kind() == CoverageGapKind::Discovery && gap.path() == Path::new("src/lib.rs")
    }));

    // Existing `src/main.rs` is still indexed, while misses report `NotFoundIncomplete`.
    let main_res = snap_missing.query(&SymbolQuery::by_qualified_name(
        "pkg_missing_lib::cli_entry",
    ));
    assert_eq!(main_res.status(), LookupStatus::Found);
    assert!(!main_res.index_coverage().is_complete());

    let missing_api_res = snap_missing.query(&SymbolQuery::by_qualified_name("api::f"));
    assert_eq!(missing_api_res.status(), LookupStatus::NotFoundIncomplete);

    // Positive control 1: adding `src/lib.rs` resolves `api::f` and restores complete coverage.
    ws.write(
        "src/lib.rs",
        r#"pub fn f() -> u32 {
    20
}
"#,
    );
    let snap_present = SymbolSnapshot::build(ws.path(), &IndexOptions::new());
    assert!(snap_present.coverage().is_complete());
    assert_eq!(
        snap_present
            .query(&SymbolQuery::by_qualified_name("api::f"))
            .status(),
        LookupStatus::Found
    );
    assert_eq!(
        snap_present
            .query(&SymbolQuery::by_qualified_name("api::absent"))
            .status(),
        LookupStatus::NotFound
    );

    // Positive control 2: binary-only package without `[lib]` does not require `src/lib.rs`.
    ws.remove("src/lib.rs");
    ws.write(
        "Cargo.toml",
        r#"[package]
name = "pkg-bin-only"
version = "0.1.0"
edition = "2024"
"#,
    );
    let snap_bin_only = SymbolSnapshot::build(ws.path(), &IndexOptions::new());
    assert!(snap_bin_only.coverage().is_complete());
    assert_eq!(
        snap_bin_only
            .query(&SymbolQuery::by_qualified_name("pkg_bin_only::cli_entry"))
            .status(),
        LookupStatus::Found
    );
}

#[test]
fn explicit_bin_without_path_under_autobins_false_is_preserved_and_missing_proof_stays_incomplete()
{
    let ws = TempWorkspace::new("explicit-bin-without-path");
    ws.write(
        "Cargo.toml",
        r#"[package]
name = "pkg-explicit-bin"
version = "0.1.0"
edition = "2024"
autobins = false

[[bin]]
name = "tool"
"#,
    );
    ws.write(
        "src/bin/tool.rs",
        r#"pub fn run_tool() -> u32 {
    7
}

fn main() {}
"#,
    );
    ws.write(
        "src/bin/unlisted.rs",
        r#"pub fn unlisted_bin_fn() {}
fn main() {}
"#,
    );
    ws.write(
        "src/main.rs",
        r#"pub fn unlisted_main_fn() {}
fn main() {}
"#,
    );

    // 1. `[[bin]] name = "tool"` without `path` resolves `src/bin/tool.rs` even with `autobins = false`,
    //    while unlisted `src/bin/unlisted.rs` and `src/main.rs` remain excluded.
    let snap = SymbolSnapshot::build(ws.path(), &IndexOptions::new());
    assert!(snap.coverage().is_complete());

    let tool_res = snap.query(&SymbolQuery::by_qualified_name("tool::run_tool"));
    assert_eq!(tool_res.status(), LookupStatus::Found);
    assert_eq!(
        tool_res.matches()[0].symbol().location().path(),
        Path::new("src/bin/tool.rs")
    );
    assert_eq!(
        snap.query(&SymbolQuery::by_name("unlisted_bin_fn"))
            .status(),
        LookupStatus::NotFound
    );
    assert_eq!(
        snap.query(&SymbolQuery::by_name("unlisted_main_fn"))
            .status(),
        LookupStatus::NotFound
    );

    // 2. Ambiguous inferred paths (`src/bin/tool.rs` AND `src/bin/tool/main.rs`) keep coverage incomplete.
    ws.write(
        "src/bin/tool/main.rs",
        r#"pub fn run_tool_dir() -> u32 {
    8
}

fn main() {}
"#,
    );
    let snap_ambiguous = SymbolSnapshot::build(ws.path(), &IndexOptions::new());
    assert!(!snap_ambiguous.coverage().is_complete());
    assert!(
        snap_ambiguous
            .coverage()
            .gaps()
            .iter()
            .any(|gap| gap.kind() == CoverageGapKind::Discovery)
    );
    assert_eq!(
        snap_ambiguous
            .query(&SymbolQuery::by_qualified_name("tool::run_tool_dir"))
            .status(),
        LookupStatus::NotFoundIncomplete
    );

    // 3. Removing `src/bin/tool.rs` resolves `src/bin/tool/main.rs` cleanly under `autobins = false`.
    ws.remove("src/bin/tool.rs");
    let snap_dir_layout = SymbolSnapshot::build(ws.path(), &IndexOptions::new());
    assert!(snap_dir_layout.coverage().is_complete());
    let dir_res = snap_dir_layout.query(&SymbolQuery::by_qualified_name("tool::run_tool_dir"));
    assert_eq!(dir_res.status(), LookupStatus::Found);
    assert_eq!(
        dir_res.matches()[0].symbol().location().path(),
        Path::new("src/bin/tool/main.rs")
    );

    // 4. Missing source proof for declared `[[bin]] name = "tool"` (even when `src/lib.rs` exists)
    //    records `CoverageGapKind::Discovery` and reports `LookupStatus::NotFoundIncomplete`.
    ws.remove("src/bin/tool/main.rs");
    ws.write(
        "src/lib.rs",
        r#"pub fn lib_ok() -> bool {
    true
}
"#,
    );
    let snap_missing_bin = SymbolSnapshot::build(ws.path(), &IndexOptions::new());
    assert!(!snap_missing_bin.coverage().is_complete());
    assert!(snap_missing_bin.coverage().gaps().iter().any(|gap| {
        gap.kind() == CoverageGapKind::Discovery && gap.path() == Path::new("src/bin/tool.rs")
    }));
    assert_eq!(
        snap_missing_bin
            .query(&SymbolQuery::by_qualified_name("pkg_explicit_bin::lib_ok"))
            .status(),
        LookupStatus::Found
    );
    assert_eq!(
        snap_missing_bin
            .query(&SymbolQuery::by_qualified_name("tool::run_tool"))
            .status(),
        LookupStatus::NotFoundIncomplete
    );

    // 5. Multi-member workspace where one member lacks any resolved target root keeps coverage incomplete.
    let ws_incomplete_member = TempWorkspace::new("member-without-target-proof");
    ws_incomplete_member.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/ok-lib", "crates/no-target"]
resolver = "3"
"#,
    );
    ws_incomplete_member.write(
        "crates/ok-lib/Cargo.toml",
        r#"[package]
name = "ok-lib"
version = "0.1.0"
edition = "2024"
"#,
    );
    ws_incomplete_member.write("crates/ok-lib/src/lib.rs", "pub fn ok_fn() {}\n");
    ws_incomplete_member.write(
        "crates/no-target/Cargo.toml",
        r#"[package]
name = "no-target"
version = "0.1.0"
edition = "2024"
autobins = false
"#,
    );
    ws_incomplete_member.write("crates/no-target/src/bin/old.rs", "fn main() {}\n");

    let snap_member_gap = SymbolSnapshot::build(ws_incomplete_member.path(), &IndexOptions::new());
    assert!(!snap_member_gap.coverage().is_complete());
    assert!(snap_member_gap.coverage().gaps().iter().any(|gap| {
        gap.kind() == CoverageGapKind::Discovery
            && gap.path() == Path::new("crates/no-target/Cargo.toml")
    }));
    assert_eq!(
        snap_member_gap
            .query(&SymbolQuery::by_qualified_name("no_target::anything"))
            .status(),
        LookupStatus::NotFoundIncomplete
    );
}

#[test]
fn shared_lib_path_and_identical_name_across_members_preserve_manifest_dedup_and_separate_dependencies()
 {
    let ws = TempWorkspace::new("shared-lib-path-two-members");
    ws.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/member-a", "crates/member-b"]
resolver = "3"
"#,
    );
    ws.write(
        "crates/member-a/Cargo.toml",
        r#"[package]
name = "member-a"
version = "0.1.0"
edition = "2024"

[lib]
name = "api"
path = "../shared.rs"

[features]
feat_a = []

[dependencies]
opt_a = { version = "1", optional = true }
"#,
    );
    ws.write(
        "crates/member-b/Cargo.toml",
        r#"[package]
name = "member-b"
version = "0.1.0"
edition = "2024"

[lib]
name = "api"
path = "../shared.rs"

[features]
feat_b = []

[dependencies]
opt_b = { version = "1", optional = true }
"#,
    );
    ws.write(
        "crates/shared.rs",
        r#"pub mod sub;

#[cfg(feature = "feat_a")]
pub fn only_a() {}

#[cfg(feature = "feat_b")]
pub fn only_b() {}

pub fn common() {}
"#,
    );
    ws.write(
        "crates/sub.rs",
        r#"#[cfg(feature = "feat_b")]
pub fn sub_only_b() {}
"#,
    );

    let snap = SymbolSnapshot::build(
        ws.path(),
        &IndexOptions::new()
            .with_feature_config(FeatureConfig::new().with_features(["feat_a", "feat_b"])),
    );
    assert!(snap.coverage().is_complete());

    // Both members walk `../shared.rs` (Stage 1 root dedup + Stage 2 recursive walker dedup)
    // under their own distinct manifest configurations.
    let only_a = snap.query(&SymbolQuery::by_qualified_name("api::only_a"));
    assert_eq!(only_a.status(), LookupStatus::Found);
    assert_eq!(only_a.matches().len(), 1);
    assert!(
        only_a.matches()[0]
            .symbol()
            .dependencies()
            .contains("opt_a")
    );
    assert!(
        !only_a.matches()[0]
            .symbol()
            .dependencies()
            .contains("opt_b")
    );

    let only_b = snap.query(&SymbolQuery::by_qualified_name("api::only_b"));
    assert_eq!(only_b.status(), LookupStatus::Found);
    assert_eq!(only_b.matches().len(), 1);
    assert!(
        only_b.matches()[0]
            .symbol()
            .dependencies()
            .contains("opt_b")
    );
    assert!(
        !only_b.matches()[0]
            .symbol()
            .dependencies()
            .contains("opt_a")
    );

    let sub_b = snap.query(&SymbolQuery::by_qualified_name("api::sub::sub_only_b"));
    assert_eq!(sub_b.status(), LookupStatus::Found);
    assert_eq!(sub_b.matches().len(), 1);
    assert!(sub_b.matches()[0].symbol().dependencies().contains("opt_b"));
    assert!(!sub_b.matches()[0].symbol().dependencies().contains("opt_a"));

    let common = snap.query(&SymbolQuery::by_qualified_name("api::common"));
    assert_eq!(common.status(), LookupStatus::Found);
    assert_eq!(common.matches().len(), 2);
    assert!(
        common
            .matches()
            .iter()
            .any(|m| m.symbol().dependencies().contains("opt_a")
                && !m.symbol().dependencies().contains("opt_b"))
    );
    assert!(
        common
            .matches()
            .iter()
            .any(|m| m.symbol().dependencies().contains("opt_b")
                && !m.symbol().dependencies().contains("opt_a"))
    );

    // P2: Per-member dependencies remain strictly separated even when crate identifier `api` collides.
    let member_a_deps = snap
        .member_dependencies()
        .get(Path::new("crates/member-a/Cargo.toml"))
        .expect("member-a dependencies");
    assert!(member_a_deps.contains("opt_a"));
    assert!(!member_a_deps.contains("opt_b"));

    let member_b_deps = snap
        .member_dependencies()
        .get(Path::new("crates/member-b/Cargo.toml"))
        .expect("member-b dependencies");
    assert!(member_b_deps.contains("opt_b"));
    assert!(!member_b_deps.contains("opt_a"));

    assert!(!snap.package_dependencies().contains_key("api"));
    let pkg_a_deps = snap
        .package_dependencies()
        .get("crates/member-a/Cargo.toml::api")
        .expect("disambiguated member-a package dependencies");
    assert!(pkg_a_deps.contains("opt_a"));
    assert!(!pkg_a_deps.contains("opt_b"));

    let pkg_b_deps = snap
        .package_dependencies()
        .get("crates/member-b/Cargo.toml::api")
        .expect("disambiguated member-b package dependencies");
    assert!(pkg_b_deps.contains("opt_b"));
    assert!(!pkg_b_deps.contains("opt_a"));

    // Paired inverse control: with default features, both members still walk `api::common`,
    // while `only_a`, `only_b`, and `sub_only_b` remain inactive.
    let snap_default = SymbolSnapshot::build(ws.path(), &IndexOptions::new());
    assert!(snap_default.coverage().is_complete());
    assert_eq!(
        snap_default
            .query(&SymbolQuery::by_qualified_name("api::common"))
            .matches()
            .len(),
        2
    );
    assert_eq!(
        snap_default
            .query(&SymbolQuery::by_qualified_name("api::only_a"))
            .status(),
        LookupStatus::NotFound
    );
    assert_eq!(
        snap_default
            .query(&SymbolQuery::by_qualified_name("api::only_b"))
            .status(),
        LookupStatus::NotFound
    );
    assert_eq!(
        snap_default
            .query(&SymbolQuery::by_qualified_name("api::sub::sub_only_b"))
            .status(),
        LookupStatus::NotFound
    );
}

#[test]
fn quoted_toml_keys_reuse_toml_doc_and_uninterpretable_targets_record_discovery_gap() {
    // 1. Valid quoted basic and literal keys in `["package"]`, `['lib']`, and `[["bin"]]`.
    let ws = TempWorkspace::new("quoted-toml-keys");
    ws.write(
        "Cargo.toml",
        r#"["package"]
name = "quoted-pkg"
version = "0.1.0"
edition = "2024"
"autobins" = false

['lib']
"name" = "quoted_api"
'path' = "custom/lib_entry.rs"

[["bin"]]
'name' = "quoted_tool"
"#,
    );
    ws.write("custom/lib_entry.rs", "pub fn api_fn() {}\n");
    ws.write(
        "src/bin/quoted_tool.rs",
        "pub fn tool_fn() {}\nfn main() {}\n",
    );
    ws.write(
        "src/bin/ignored_orphan.rs",
        "pub fn orphan_fn() {}\nfn main() {}\n",
    );

    let snap = SymbolSnapshot::build(ws.path(), &IndexOptions::new());
    assert!(snap.coverage().is_complete());
    assert_eq!(
        snap.query(&SymbolQuery::by_qualified_name("quoted_api::api_fn"))
            .status(),
        LookupStatus::Found
    );
    assert_eq!(
        snap.query(&SymbolQuery::by_qualified_name("quoted_tool::tool_fn"))
            .status(),
        LookupStatus::Found
    );
    assert_eq!(
        snap.query(&SymbolQuery::by_name("orphan_fn")).status(),
        LookupStatus::NotFound
    );

    // Inverse control: flipping quoted `"autobins" = true` discovers `ignored_orphan::orphan_fn`.
    ws.write(
        "Cargo.toml",
        r#"["package"]
name = "quoted-pkg"
version = "0.1.0"
edition = "2024"
"autobins" = true

['lib']
"name" = "quoted_api"
'path' = "custom/lib_entry.rs"

[["bin"]]
'name' = "quoted_tool"
"#,
    );
    let snap_autobins = SymbolSnapshot::build(ws.path(), &IndexOptions::new());
    assert!(snap_autobins.coverage().is_complete());
    assert_eq!(
        snap_autobins
            .query(&SymbolQuery::by_qualified_name("ignored_orphan::orphan_fn"))
            .status(),
        LookupStatus::Found
    );

    // 2. Dotted quoted keys at root scope (`"package"."autobins"` and `"lib"."name"`).
    let ws_dotted = TempWorkspace::new("dotted-quoted-toml-keys");
    ws_dotted.write(
        "Cargo.toml",
        r#""package"."name" = "dotted-pkg"
"package"."version" = "0.1.0"
"package"."edition" = "2024"
"package"."autobins" = false
"lib"."name" = "dotted_api"
"#,
    );
    ws_dotted.write("src/lib.rs", "pub fn dotted_fn() {}\n");
    ws_dotted.write(
        "src/bin/unlisted.rs",
        "pub fn hidden_bin() {}\nfn main() {}\n",
    );

    let snap_dotted = SymbolSnapshot::build(ws_dotted.path(), &IndexOptions::new());
    assert!(snap_dotted.coverage().is_complete());
    assert_eq!(
        snap_dotted
            .query(&SymbolQuery::by_qualified_name("dotted_api::dotted_fn"))
            .status(),
        LookupStatus::Found
    );
    assert_eq!(
        snap_dotted
            .query(&SymbolQuery::by_name("hidden_bin"))
            .status(),
        LookupStatus::NotFound
    );

    // 3. Uninterpretable TOML or invalid target field types record `CoverageGapKind::Discovery`.
    let ws_bad_toml = TempWorkspace::new("uninterpretable-toml");
    ws_bad_toml.write(
        "Cargo.toml",
        r#"[package]
name = "bad-toml"
version = "0.1.0"
edition = "2024"

[lib]
"name = "unterminated
"#,
    );
    ws_bad_toml.write("src/lib.rs", "pub fn present_fn() {}\n");

    let snap_bad_toml = SymbolSnapshot::build(ws_bad_toml.path(), &IndexOptions::new());
    assert!(!snap_bad_toml.coverage().is_complete());
    assert!(snap_bad_toml.coverage().gaps().iter().any(|gap| {
        gap.kind() == CoverageGapKind::Discovery && gap.path() == Path::new("Cargo.toml")
    }));
    assert_eq!(
        snap_bad_toml
            .query(&SymbolQuery::by_name("present_fn"))
            .status(),
        LookupStatus::NotFoundIncomplete
    );

    let ws_bad_type = TempWorkspace::new("uninterpretable-target-type");
    ws_bad_type.write(
        "Cargo.toml",
        r#"[package]
name = "bad-target-type"
version = "0.1.0"
edition = "2024"
"autobins" = "false"

[lib]
"name" = 123
"#,
    );
    ws_bad_type.write("src/lib.rs", "pub fn lib_fn() {}\n");
    ws_bad_type.write(
        "src/bin/unlisted.rs",
        "pub fn unlisted_fn() {}\nfn main() {}\n",
    );

    let snap_bad_type = SymbolSnapshot::build(ws_bad_type.path(), &IndexOptions::new());
    assert!(!snap_bad_type.coverage().is_complete());
    assert!(snap_bad_type.coverage().gaps().iter().any(|gap| {
        gap.kind() == CoverageGapKind::Discovery && gap.path() == Path::new("Cargo.toml")
    }));
    assert_eq!(
        snap_bad_type
            .query(&SymbolQuery::by_name("unlisted_fn"))
            .status(),
        LookupStatus::NotFoundIncomplete
    );
}
