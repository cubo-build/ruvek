// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Reproducible control, negative, and regression tests for issue #8
//! ("Compare findings against a trusted Git base by occurrence").

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use ruvek_baseline_fixture::baseline::{
    BASE_RATCHET_INTEGRITY, BaseSnapshot, Baseline, EntryFile, InMemoryBaselineStore,
};
use ruvek_baseline_fixture::new_since::BaseLayout;
use ruvek_baseline_fixture::report_bridge::{
    CoverageGap, ProtectedBasePolicy, REPORT_SCHEMA_VERSION, ReportCoverage, ReportDiagnostic,
    ReportLocation, ReportOutcome, ReportPosition, ReportSnapshot, evaluate_against_base,
};
use ruvek_baseline_fixture::temp_dir::TempDir;
use ruvek_baseline_fixture::{Finding, Location, Preset, RuleAliases, RuleMetadata, Severity};

const RULE_ID: &str = "test-conditional-assertion";
const RULE_META: RuleMetadata = RuleMetadata::new(
    RULE_ID,
    "Verify an outcome on every successful path.",
    Severity::Error,
    Preset::Recommended,
);

fn write_tree(prefix: &str, files: &[(&str, &str)]) -> TempDir {
    let dir = TempDir::new(prefix).expect("create temp tree");
    let host = ruvek_baseline_fixture::test_host();
    for (rel, content) in files {
        let path = dir.path().join(rel);
        if let Some(parent) = path.parent() {
            host.create_dir_all(parent).expect("create parent dirs");
        }
        host.write(&path, content).expect("write fixture file");
    }
    dir
}

fn diag(path: &str, line: usize, column: usize, message: &str) -> ReportDiagnostic {
    ReportDiagnostic {
        id: RULE_ID.to_owned(),
        rule: RULE_ID.to_owned(),
        message: message.to_owned(),
        action: "Verify an outcome on every successful path.".to_owned(),
        error_category: None,
        location: ReportLocation {
            path: PathBuf::from(path),
            position: Some(ReportPosition {
                line,
                column,
                byte_start: 0,
                byte_end: 1,
            }),
        },
        excerpt: None,
    }
}

fn report(revision: &str, examined: usize, diagnostics: Vec<ReportDiagnostic>) -> ReportSnapshot {
    ReportSnapshot {
        schema_version: REPORT_SCHEMA_VERSION,
        scope: ".".to_owned(),
        revision: Some(revision.to_owned()),
        coverage: ReportCoverage {
            selected: examined,
            examined,
            read_errors: 0,
            parse_errors: 0,
            discovery_errors: 0,
        },
        diagnostics,
    }
}

fn strict_policy() -> (ProtectedBasePolicy, BTreeSet<String>) {
    let policy = ProtectedBasePolicy::strict("base-rev", &[RULE_ID]);
    let head_rules = BTreeSet::from([RULE_ID.to_owned()]);
    (policy, head_rules)
}

#[test]
fn control_verified_rename_preserves_existing_match() {
    let source = "#[test]\nfn alpha() {\n    if ready() { assert!(true); }\n}\n";
    let base = write_tree(
        "rename-base",
        &[
            ("Cargo.toml", "[package]\nname = \"fx\"\n"),
            ("src/lib.rs", "mod old_mod;\n"),
            ("src/old_mod.rs", source),
        ],
    );
    let head = write_tree(
        "rename-head",
        &[
            ("Cargo.toml", "[package]\nname = \"fx\"\n"),
            ("src/lib.rs", "mod new_mod;\n"),
            ("src/new_mod.rs", source),
        ],
    );

    let layout = BaseLayout::new("base-rev").with_renames(BTreeMap::from([(
        PathBuf::from("src/old_mod.rs"),
        PathBuf::from("src/new_mod.rs"),
    )]));
    let base_rep = report(
        "base-rev",
        2,
        vec![diag(
            "src/old_mod.rs",
            3,
            5,
            "test can pass without running an assertion",
        )],
    );
    let head_rep = report(
        "head-rev",
        2,
        vec![diag(
            "src/new_mod.rs",
            3,
            5,
            "test can pass without running an assertion",
        )],
    );
    let (policy, head_rules) = strict_policy();

    let decision = evaluate_against_base::<InMemoryBaselineStore>(
        &policy,
        &head_rules,
        &layout,
        base.path(),
        Some(&base_rep),
        head.path(),
        &head_rep,
        None,
        None,
        &RuleAliases::default(),
        ruvek_baseline_fixture::test_host(),
    );

    assert_eq!(decision.outcome, ReportOutcome::Passed);
    assert!(decision.complete);
    assert_eq!(decision.existing_debt.len(), 1);
    assert!(decision.introduced.is_empty());
    assert_eq!(decision.fixed_count, 0);
}

#[test]
fn negative_remove_and_add_with_flat_count_still_blocks_even_with_head_baseline_edit() {
    let base = write_tree(
        "swap-base",
        &[
            ("Cargo.toml", "[package]\nname = \"fx\"\n"),
            (
                "src/lib.rs",
                "#[test]\nfn old_case() {\n    if ready() { assert!(true); }\n}\n\n#[test]\nfn new_case() {\n    assert!(true);\n}\n",
            ),
        ],
    );
    let head = write_tree(
        "swap-head",
        &[
            ("Cargo.toml", "[package]\nname = \"fx\"\n"),
            (
                "src/lib.rs",
                "#[test]\nfn old_case() {\n    assert!(true);\n}\n\n#[test]\nfn new_case() {\n    if ready() { assert!(true); }\n}\n",
            ),
        ],
    );

    let layout = BaseLayout::new("base-rev");
    let base_rep = report(
        "base-rev",
        1,
        vec![diag(
            "src/lib.rs",
            3,
            5,
            "test can pass without running an assertion",
        )],
    );
    let head_rep = report(
        "head-rev",
        1,
        vec![diag(
            "src/lib.rs",
            7,
            5,
            "test can pass without running an assertion",
        )],
    );

    // Head-only baseline edit attempts to raise accepted debt from 1 to 2.
    let base_finding = Finding::new(
        &RULE_META,
        Location::new("src/lib.rs", 3, 5),
        "test can pass without running an assertion",
    );
    let base_store = Baseline::initialize(
        InMemoryBaselineStore::new(),
        std::slice::from_ref(&base_finding),
    )
    .expect("init base baseline");
    let base_snapshot = BaseSnapshot::new(
        "base-rev",
        base_store.entries().into_iter().map(|entry| {
            EntryFile::new(
                entry.file_name(),
                format!(
                    "rule = \"{}\"\nkey = \"{}\"\ncount = {}\n",
                    entry.rule(),
                    entry.key(),
                    entry.count()
                ),
            )
        }),
    );
    let tampered_head_baseline = Baseline::initialize(
        InMemoryBaselineStore::new(),
        &[base_finding.clone(), base_finding],
    )
    .expect("init tampered head baseline");

    let (policy, head_rules) = strict_policy();
    let decision = evaluate_against_base(
        &policy,
        &head_rules,
        &layout,
        base.path(),
        Some(&base_rep),
        head.path(),
        &head_rep,
        Some(&base_snapshot),
        Some(&tampered_head_baseline),
        &RuleAliases::default(),
        ruvek_baseline_fixture::test_host(),
    );

    assert_eq!(decision.outcome, ReportOutcome::Violation);
    assert!(decision.complete);
    assert_eq!(decision.introduced.len(), 1);
    assert_eq!(decision.fixed_count, 1);
    assert_eq!(decision.integrity_violations.len(), 1);
    assert_eq!(
        decision.integrity_violations[0].rule_id(),
        BASE_RATCHET_INTEGRITY.id()
    );
    assert!(
        decision.integrity_violations[0]
            .message()
            .contains("raised from 1 to 2")
    );
}

#[test]
fn negative_head_only_added_baseline_entry_blocks_even_without_new_findings() {
    let base = write_tree(
        "tamper-add-base",
        &[
            ("Cargo.toml", "[package]\nname = \"fx\"\n"),
            ("src/lib.rs", "fn clean() {}\n"),
        ],
    );
    let head = write_tree(
        "tamper-add-head",
        &[
            ("Cargo.toml", "[package]\nname = \"fx\"\n"),
            ("src/lib.rs", "fn clean() {}\n"),
        ],
    );
    let layout = BaseLayout::new("base-rev");
    let base_rep = report("base-rev", 1, Vec::new());
    let head_rep = report("head-rev", 1, Vec::new());

    // Base has an empty baseline, while head hand-adds an unauthorized entry.
    let empty_base_snapshot = BaseSnapshot::new("base-rev", Vec::<EntryFile>::new());
    let added_finding = Finding::new(
        &RULE_META,
        Location::new("src/lib.rs", 1, 1),
        "test can pass without running an assertion",
    );
    let tampered_head_baseline =
        Baseline::initialize(InMemoryBaselineStore::new(), &[added_finding])
            .expect("init tampered head baseline");

    let (policy, head_rules) = strict_policy();
    let decision = evaluate_against_base(
        &policy,
        &head_rules,
        &layout,
        base.path(),
        Some(&base_rep),
        head.path(),
        &head_rep,
        Some(&empty_base_snapshot),
        Some(&tampered_head_baseline),
        &RuleAliases::default(),
        ruvek_baseline_fixture::test_host(),
    );

    assert_eq!(decision.outcome, ReportOutcome::Violation);
    assert!(decision.complete);
    assert!(decision.introduced.is_empty());
    assert_eq!(decision.integrity_violations.len(), 1);
    assert_eq!(
        decision.integrity_violations[0].rule_id(),
        BASE_RATCHET_INTEGRITY.id()
    );
    assert!(
        decision.integrity_violations[0]
            .message()
            .contains("was added since `base-rev`")
    );
}

#[test]
fn multiplicity_preserves_duplicate_identical_lines_and_blocks_excess() {
    let base_src = "#[test]\nfn dup() {\n    if ready() { assert!(true); }\n    if ready() { assert!(true); }\n}\n";
    let head_src = "#[test]\nfn dup() {\n    if ready() { assert!(true); }\n    if ready() { assert!(true); }\n    if ready() { assert!(true); }\n}\n";
    let base = write_tree(
        "mult-base",
        &[
            ("Cargo.toml", "[package]\nname = \"fx\"\n"),
            ("src/lib.rs", base_src),
        ],
    );
    let head = write_tree(
        "mult-head",
        &[
            ("Cargo.toml", "[package]\nname = \"fx\"\n"),
            ("src/lib.rs", head_src),
        ],
    );
    let layout = BaseLayout::new("base-rev");
    let base_rep = report(
        "base-rev",
        1,
        vec![
            diag(
                "src/lib.rs",
                3,
                5,
                "test can pass without running an assertion",
            ),
            diag(
                "src/lib.rs",
                4,
                5,
                "test can pass without running an assertion",
            ),
        ],
    );
    let head_rep = report(
        "head-rev",
        1,
        vec![
            diag(
                "src/lib.rs",
                3,
                5,
                "test can pass without running an assertion",
            ),
            diag(
                "src/lib.rs",
                4,
                5,
                "test can pass without running an assertion",
            ),
            diag(
                "src/lib.rs",
                5,
                5,
                "test can pass without running an assertion",
            ),
        ],
    );
    let (policy, head_rules) = strict_policy();
    let decision = evaluate_against_base::<InMemoryBaselineStore>(
        &policy,
        &head_rules,
        &layout,
        base.path(),
        Some(&base_rep),
        head.path(),
        &head_rep,
        None,
        None,
        &RuleAliases::default(),
        ruvek_baseline_fixture::test_host(),
    );

    assert_eq!(decision.outcome, ReportOutcome::Violation);
    assert_eq!(decision.existing_debt.len(), 2);
    assert_eq!(decision.introduced.len(), 1);
    assert_eq!(decision.fixed_count, 0);
}

#[test]
fn duplicate_moved_into_renamed_module_with_weakened_head_policy_retains_debt_and_blocks() {
    let base_mod = "#[test]\nfn dup() {\n    if ready() { assert!(true); }\n    if ready() { assert!(true); }\n}\n";
    let head_mod = "#[test]\nfn dup() {\n    if ready() { assert!(true); }\n    if ready() { assert!(true); }\n    if ready() { assert!(true); }\n}\n";
    let base = write_tree(
        "weaken-base",
        &[
            ("Cargo.toml", "[package]\nname = \"fx\"\n"),
            ("src/lib.rs", "mod legacy;\n"),
            ("src/legacy.rs", base_mod),
        ],
    );
    let head = write_tree(
        "weaken-head",
        &[
            ("Cargo.toml", "[package]\nname = \"fx\"\n"),
            ("src/lib.rs", "mod modern;\n"),
            ("src/modern.rs", head_mod),
        ],
    );
    let layout = BaseLayout::new("base-rev").with_renames(BTreeMap::from([(
        PathBuf::from("src/legacy.rs"),
        PathBuf::from("src/modern.rs"),
    )]));
    let base_rep = report(
        "base-rev",
        2,
        vec![
            diag(
                "src/legacy.rs",
                3,
                5,
                "test can pass without running an assertion",
            ),
            diag(
                "src/legacy.rs",
                4,
                5,
                "test can pass without running an assertion",
            ),
        ],
    );
    let head_rep = report(
        "head-rev",
        2,
        vec![
            diag(
                "src/modern.rs",
                3,
                5,
                "test can pass without running an assertion",
            ),
            diag(
                "src/modern.rs",
                4,
                5,
                "test can pass without running an assertion",
            ),
            diag(
                "src/modern.rs",
                5,
                5,
                "test can pass without running an assertion",
            ),
        ],
    );
    let policy = ProtectedBasePolicy::strict("base-rev", &[RULE_ID]);
    // Head attempts to weaken policy by disabling RULE_ID.
    let weakened_head_rules = BTreeSet::new();

    let decision = evaluate_against_base::<InMemoryBaselineStore>(
        &policy,
        &weakened_head_rules,
        &layout,
        base.path(),
        Some(&base_rep),
        head.path(),
        &head_rep,
        None,
        None,
        &RuleAliases::default(),
        ruvek_baseline_fixture::test_host(),
    );

    assert_eq!(decision.outcome, ReportOutcome::Violation);
    assert_eq!(decision.existing_debt.len(), 2);
    assert_eq!(decision.introduced.len(), 1);
    assert_eq!(decision.weakened_policy_rules, vec![RULE_ID.to_owned()]);
}

#[test]
fn regression_ambiguous_mapping_reports_incomplete_coverage() {
    // Distinct base files mapped onto the same head target isolate path-mapping
    // ambiguity from identical-content candidate-origin ambiguity.
    let base = write_tree(
        "ambig-base",
        &[
            ("Cargo.toml", "[package]\nname = \"fx\"\n"),
            (
                "src/a.rs",
                "#[test]\nfn from_a() { if ready() { assert!(true); } }\n",
            ),
            (
                "src/b.rs",
                "#[test]\nfn from_b() { if ready() { assert!(true); } }\n",
            ),
        ],
    );
    let head = write_tree(
        "ambig-head",
        &[
            ("Cargo.toml", "[package]\nname = \"fx\"\n"),
            (
                "src/merged.rs",
                "#[test]\nfn merged() { if ready() { assert!(true); } }\n",
            ),
        ],
    );
    let layout = BaseLayout::new("base-rev").with_renames(BTreeMap::from([
        (PathBuf::from("src/a.rs"), PathBuf::from("src/merged.rs")),
        (PathBuf::from("src/b.rs"), PathBuf::from("src/merged.rs")),
    ]));
    let base_rep = report(
        "base-rev",
        2,
        vec![diag(
            "src/a.rs",
            2,
            10,
            "test can pass without running an assertion",
        )],
    );
    let head_rep = report(
        "head-rev",
        1,
        vec![diag(
            "src/merged.rs",
            2,
            10,
            "test can pass without running an assertion",
        )],
    );
    let (policy, head_rules) = strict_policy();

    let decision = evaluate_against_base::<InMemoryBaselineStore>(
        &policy,
        &head_rules,
        &layout,
        base.path(),
        Some(&base_rep),
        head.path(),
        &head_rep,
        None,
        None,
        &RuleAliases::default(),
        ruvek_baseline_fixture::test_host(),
    );

    assert_eq!(decision.outcome, ReportOutcome::Incomplete);
    assert!(!decision.complete);
    assert_eq!(
        decision.coverage_gaps,
        vec![CoverageGap::AmbiguousPathMapping {
            base_paths: vec![PathBuf::from("src/a.rs"), PathBuf::from("src/b.rs")],
            head_path: PathBuf::from("src/merged.rs"),
        }]
    );
}

#[test]
fn regression_duplicate_content_origins_reject_arbitrary_git_rename() {
    let identical = "#[test]\nfn shared() {\n    if ready() { assert!(true); }\n}\n";
    let base = write_tree(
        "dup-origin-base",
        &[
            ("Cargo.toml", "[package]\nname = \"fx\"\n"),
            ("src/lib.rs", "mod a;\nmod b;\n"),
            ("src/a.rs", identical),
            ("src/b.rs", identical),
        ],
    );
    let head = write_tree(
        "dup-origin-head",
        &[
            ("Cargo.toml", "[package]\nname = \"fx\"\n"),
            ("src/lib.rs", "mod merged;\n"),
            ("src/merged.rs", identical),
        ],
    );
    // Simulates Git's arbitrary tie-break: R100 src/a.rs -> src/merged.rs, D src/b.rs.
    let layout = BaseLayout::new("base-rev").with_renames(BTreeMap::from([(
        PathBuf::from("src/a.rs"),
        PathBuf::from("src/merged.rs"),
    )]));
    let base_rep = report(
        "base-rev",
        3,
        vec![
            diag(
                "src/a.rs",
                3,
                5,
                "test can pass without running an assertion",
            ),
            diag(
                "src/b.rs",
                3,
                5,
                "test can pass without running an assertion",
            ),
        ],
    );
    let head_rep = report(
        "head-rev",
        2,
        vec![diag(
            "src/merged.rs",
            3,
            5,
            "test can pass without running an assertion",
        )],
    );
    let (policy, head_rules) = strict_policy();

    let decision = evaluate_against_base::<InMemoryBaselineStore>(
        &policy,
        &head_rules,
        &layout,
        base.path(),
        Some(&base_rep),
        head.path(),
        &head_rep,
        None,
        None,
        &RuleAliases::default(),
        ruvek_baseline_fixture::test_host(),
    );

    assert_eq!(decision.outcome, ReportOutcome::Incomplete);
    assert!(!decision.complete);
    assert_eq!(
        decision.coverage_gaps,
        vec![CoverageGap::AmbiguousCandidateOrigins {
            base_paths: vec![PathBuf::from("src/a.rs"), PathBuf::from("src/b.rs")],
            head_path: PathBuf::from("src/merged.rs"),
        }]
    );
}

#[test]
fn regression_missing_base_reports_incomplete_coverage() {
    let head = write_tree(
        "missing-base-head",
        &[
            ("Cargo.toml", "[package]\nname = \"fx\"\n"),
            (
                "src/lib.rs",
                "#[test]\nfn t() { if ready() { assert!(true); } }\n",
            ),
        ],
    );
    let layout = BaseLayout::new("missing-ref");
    let head_rep = report(
        "head-rev",
        1,
        vec![diag(
            "src/lib.rs",
            2,
            10,
            "test can pass without running an assertion",
        )],
    );
    let (policy, head_rules) = strict_policy();

    let decision = evaluate_against_base::<InMemoryBaselineStore>(
        &policy,
        &head_rules,
        &layout,
        head.path(),
        None,
        head.path(),
        &head_rep,
        None,
        None,
        &RuleAliases::default(),
        ruvek_baseline_fixture::test_host(),
    );

    assert_eq!(decision.outcome, ReportOutcome::Incomplete);
    assert!(!decision.complete);
    assert_eq!(
        decision.coverage_gaps,
        vec![CoverageGap::MissingBaseRevision]
    );
}

#[test]
fn regression_deletion_records_fixed_debt_without_blocking() {
    let base = write_tree(
        "del-base",
        &[
            ("Cargo.toml", "[package]\nname = \"fx\"\n"),
            ("src/lib.rs", "mod obsolete;\n"),
            (
                "src/obsolete.rs",
                "#[test]\nfn gone() {\n    if ready() { assert!(true); }\n}\n",
            ),
        ],
    );
    let head = write_tree(
        "del-head",
        &[
            ("Cargo.toml", "[package]\nname = \"fx\"\n"),
            ("src/lib.rs", ""),
        ],
    );
    let layout = BaseLayout::new("base-rev");
    let base_rep = report(
        "base-rev",
        2,
        vec![diag(
            "src/obsolete.rs",
            3,
            5,
            "test can pass without running an assertion",
        )],
    );
    let head_rep = report("head-rev", 1, Vec::new());
    let (policy, head_rules) = strict_policy();

    let decision = evaluate_against_base::<InMemoryBaselineStore>(
        &policy,
        &head_rules,
        &layout,
        base.path(),
        Some(&base_rep),
        head.path(),
        &head_rep,
        None,
        None,
        &RuleAliases::default(),
        ruvek_baseline_fixture::test_host(),
    );

    assert_eq!(decision.outcome, ReportOutcome::Passed);
    assert!(decision.complete);
    assert!(decision.existing_debt.is_empty());
    assert!(decision.introduced.is_empty());
    assert_eq!(decision.fixed_count, 1);
}
