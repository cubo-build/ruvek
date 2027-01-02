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

    // Remove the file containing `obsolete` from disk.
    ws.remove("src/legacy.rs");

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
    .with_note("stale note must not leak");

    // 4. Record for another feature set is rejected.
    let wrong_features = ExternalRecord::new(
        "feature-provider",
        snap_clean.revision().source_fingerprint(),
        extra_features,
        ValidityScope::ExactRevisionAndFeatures,
        "demo_app::alpha::compute",
    )
    .with_note("wrong feature note must not leak");

    // 5. Record claiming a conflicting signature cannot override source evidence.
    let conflicting_sig = ExternalRecord::new(
        "conflicting-provider",
        snap_clean.revision().source_fingerprint(),
        default_features.clone(),
        ValidityScope::ExactRevisionAndFeatures,
        "demo_app::alpha::compute",
    )
    .with_signature_hint("pub fn compute(x: String) -> bool")
    .with_note("forged signature must not apply");

    // 6. Record claiming a nonexistent symbol cannot invent a source match.
    let phantom_symbol = ExternalRecord::new(
        "phantom-provider",
        snap_clean.revision().source_fingerprint(),
        default_features.clone(),
        ValidityScope::ExactRevisionAndFeatures,
        "demo_app::alpha::deleted_fn",
    )
    .with_note("phantom symbol must not appear");

    // 7. Record outside declared module scope is rejected.
    let out_of_scope = ExternalRecord::new(
        "scoped-provider",
        snap_clean.revision().source_fingerprint(),
        default_features,
        ValidityScope::ModulePrefix("demo_app::beta".to_owned()),
        "demo_app::alpha::compute",
    )
    .with_note("out-of-scope note must not leak");

    let with_records = snap_clean.query(&base_query.clone().with_external_records([
        valid_record,
        wrong_revision,
        wrong_features,
        conflicting_sig,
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
            assert_eq!(*rejected_records, 5);
        }
        other => panic!("expected Available supplementary coverage, got {other:?}"),
    }

    let reasons: Vec<ExternalRejectionReason> = with_records
        .rejected_external()
        .iter()
        .map(|r| r.reason())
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
        )]);
    let phantom_res = snap_clean.query(&phantom_query);
    assert_eq!(phantom_res.status(), LookupStatus::NotFound);
    assert!(phantom_res.matches().is_empty());
    assert!(phantom_res.supplementary_coverage().is_unknown());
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
