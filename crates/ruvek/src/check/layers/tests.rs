// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::escape::wire_path;
use super::{
    LayerPolicy, LayersRuleModule, RULE_DESCRIPTOR, RULE_ID, check, check_captured_files,
    check_sources, check_with_profile, evaluate_effective_snapshot, evaluate_snapshot,
    parse_discovered_files, register, run_roots_single_pass,
};
use crate::check::profiles::{
    AnalysisSnapshot, InvocationOverrides, PlanCache, ProjectProfile, RuleEvaluation, RuleRegistry,
    RuleState, TEST_CONDITIONAL_ASSERTION_ID,
};
use crate::check::sources::DiscoveredFile;
use crate::check::{CheckErrorKind, CheckOutcome, CheckReport};

struct TempWorkspace(PathBuf);

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let temp = std::env::temp_dir().canonicalize().unwrap();
        loop {
            let path = temp.join(format!(
                "ruvek-layers-{tag}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("could not create temporary workspace: {error}"),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, relative: &str, content: &str) {
        let full = self.0.join(relative);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, content).unwrap();
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn standard_policy() -> LayerPolicy {
    LayerPolicy::new()
        .with_layer("domain", ["domain"], Vec::<&str>::new())
        .with_layer("infra", ["infra"], ["domain"])
        .with_layer("app", ["app"], ["domain", "infra"])
}

fn sources(entries: &[(&str, &str)]) -> Vec<(PathBuf, String)> {
    entries
        .iter()
        .map(|(path, text)| (PathBuf::from(path), (*text).to_owned()))
        .collect()
}

#[test]
fn permitted_dependency_and_exact_exemption_pass_while_unexempted_siblings_block() {
    let policy = standard_policy().with_exception(
        "domain::legacy",
        "infra::db",
        "tracked migration exception",
    );

    let control = sources(&[
        (
            "src/lib.rs",
            "pub mod app;\npub mod domain;\npub mod infra;\n",
        ),
        ("src/domain/mod.rs", "pub mod legacy;\npub struct Order;\n"),
        (
            "src/domain/legacy.rs",
            "use crate::infra::db::Pool;\npub fn touch(_: Pool) {}\n",
        ),
        ("src/infra/mod.rs", "pub mod db;\npub mod http;\n"),
        (
            "src/infra/db.rs",
            "use crate::domain::Order;\npub struct Pool;\npub fn save(_: Order) {}\n",
        ),
        ("src/infra/http.rs", "pub struct Client;\n"),
        (
            "src/app.rs",
            "use crate::domain::Order;\nuse crate::infra::db::Pool;\npub fn run(_: Order, _: Pool) {}\n",
        ),
    ]);

    let report = check_sources(&control, &policy);
    assert_eq!(report.outcome(), CheckOutcome::Passed);
    assert!(report.diagnostics().is_empty());

    // A different target in the same forbidden layer must not be exempted.
    let unexempted_target = sources(&[
        ("src/lib.rs", "pub mod domain;\npub mod infra;\n"),
        ("src/domain/mod.rs", "pub mod legacy;\n"),
        (
            "src/domain/legacy.rs",
            "use crate::infra::http::Client;\npub fn call(_: Client) {}\n",
        ),
        ("src/infra/mod.rs", "pub mod db;\npub mod http;\n"),
        ("src/infra/db.rs", "pub struct Pool;\n"),
        ("src/infra/http.rs", "pub struct Client;\n"),
    ]);

    let violation = check_sources(&unexempted_target, &policy);
    assert_eq!(violation.outcome(), CheckOutcome::Violation);
    let [finding] = violation.diagnostics() else {
        panic!("expected one violation, got {:?}", violation.diagnostics());
    };
    assert_eq!(finding.rule(), RULE_ID);
    assert!(finding.message().contains("`domain` -> `infra`"));
    assert!(finding.message().contains("crate::domain::legacy"));
    assert!(finding.message().contains("crate::infra::http"));
}

#[test]
fn reverse_import_behind_reexport_and_alias_blocks_with_edge_locations() {
    let policy = standard_policy();
    for (facade_source, expected_facade_loc) in [
        (
            "pub use crate::infra as backend;\npub use crate::infra::Db as SharedDb;\n",
            "src/facade.rs:2:5",
        ),
        (
            "pub use crate::infra::Db as SharedDb;\npub use crate::infra as backend;\n",
            "src/facade.rs:1:5",
        ),
    ] {
        let files = sources(&[
            (
                "src/lib.rs",
                "pub mod domain;\npub mod facade;\npub mod infra;\n",
            ),
            ("src/facade.rs", facade_source),
            ("src/infra.rs", "pub struct Db;\n"),
            (
                "src/domain.rs",
                "use crate::facade::SharedDb as LocalDb;\npub fn load(_: LocalDb) {}\n",
            ),
        ]);

        let report = check_sources(&files, &policy);
        assert_eq!(report.outcome(), CheckOutcome::Violation);
        let [finding] = report.diagnostics() else {
            panic!(
                "expected one shortest offending path, got {:?}",
                report.diagnostics()
            );
        };
        assert_eq!(finding.rule(), RULE_ID);
        assert_eq!(finding.id(), RULE_ID);
        assert_eq!(finding.location().path(), Path::new("src/domain.rs"));
        assert_eq!(finding.location().position(), Some((1, 1)));
        assert!(finding.message().contains("src/domain.rs:1:1"));
        assert!(
            finding.message().contains(expected_facade_loc),
            "expected `{expected_facade_loc}` in `{}`",
            finding.message()
        );
        assert!(finding.message().contains("crate::domain"));
        assert!(finding.message().contains("crate::facade"));
        assert!(finding.message().contains("crate::infra"));
    }
}

#[test]
fn glob_reexport_to_empty_module_marks_missing_item_incomplete() {
    let policy = standard_policy();
    let files = sources(&[
        (
            "src/lib.rs",
            "pub mod domain;\npub mod facade;\npub mod infra;\n",
        ),
        ("src/facade.rs", "pub use crate::infra::*;\n"),
        ("src/infra.rs", ""),
        ("src/domain.rs", "use crate::facade::Missing;\n"),
    ]);

    let report = check_sources(&files, &policy);
    assert_eq!(report.outcome(), CheckOutcome::Incomplete);
    assert!(report.diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::Discovery)
            && item
                .message()
                .contains("unresolved module reference `crate::facade::Missing`")
    }));
}

#[test]
fn self_growing_cyclic_reexport_terminates_without_unbounded_expansion() {
    let policy = standard_policy();
    let files = sources(&[(
        "src/lib.rs",
        "pub mod a { pub use crate::a::X::Y as X; }\npub mod b { use crate::a::X; }\n",
    )]);

    let report = check_sources(&files, &policy);
    assert_eq!(report.outcome(), CheckOutcome::Incomplete);
    assert!(report.diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::Discovery)
            && item.message().contains("unresolved module reference")
    }));
}

#[test]
fn aliased_import_to_missing_item_in_empty_facade_is_incomplete() {
    let policy = standard_policy();
    let files = sources(&[
        ("src/lib.rs", "pub mod domain;\npub mod facade;\n"),
        ("src/facade.rs", ""),
        (
            "src/domain.rs",
            "use crate::facade as f;\nuse f::Missing;\n",
        ),
    ]);

    let report = check_sources(&files, &policy);
    assert_eq!(report.outcome(), CheckOutcome::Incomplete);
    assert!(report.diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::Discovery)
            && item
                .message()
                .contains("unresolved module reference `f::Missing`")
    }));
}

#[test]
fn inline_module_path_attribute_resolves_under_inline_module_dir_not_src_root() {
    let policy = standard_policy();

    // 1. Missing `src/domain/impl.rs`: `src/impl.rs` at the crate root never satisfies
    //    `pub mod domain { #[path = "impl.rs"] pub mod child; }`, and the discovery diagnostic
    //    formats normalized `/` separators on every OS (including multi-component native PathBufs).
    assert_eq!(
        wire_path(&Path::new("src").join("domain").join("impl.rs")),
        "src/domain/impl.rs"
    );
    let missing_files = vec![
        (
            Path::new("src").join("lib.rs"),
            "pub mod domain { #[path = \"impl.rs\"] pub mod child; }\n".to_owned(),
        ),
        (
            Path::new("src").join("impl.rs"),
            "pub struct WrongLocation;\n".to_owned(),
        ),
    ];
    let missing_report = check_sources(&missing_files, &policy);
    assert_eq!(missing_report.outcome(), CheckOutcome::Incomplete);
    assert!(missing_report.diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::Discovery)
            && item
                .message()
                .contains("missing required module `crate::domain::child` at src/domain/impl.rs")
    }));

    // Same proof with Windows-style backslash separators inside `#[path = "sub\\impl.rs"]`
    // and on a real filesystem directory scan.
    let backslash_missing = sources(&[
        (
            "src/lib.rs",
            "pub mod domain { #[path = \"sub\\\\impl.rs\"] pub mod child; }\n",
        ),
        ("src/sub/impl.rs", "pub struct WrongRootSubdir;\n"),
    ]);
    let backslash_report = check_sources(&backslash_missing, &policy);
    assert_eq!(backslash_report.outcome(), CheckOutcome::Incomplete);
    assert!(backslash_report.diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::Discovery)
            && item.message().contains(
                "missing required module `crate::domain::child` at src/domain/sub/impl.rs",
            )
    }));

    let ws_missing = TempWorkspace::new("inline-path-missing");
    ws_missing.write(
        "src/lib.rs",
        "pub mod domain { #[path = \"impl.rs\"] pub mod child; }\n",
    );
    ws_missing.write("src/impl.rs", "pub struct WrongLocation;\n");
    let ws_missing_report = check(ws_missing.path(), &policy);
    assert_eq!(ws_missing_report.outcome(), CheckOutcome::Incomplete);
    assert!(ws_missing_report.diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::Discovery)
            && item
                .message()
                .contains("missing required module `crate::domain::child` at src/domain/impl.rs")
    }));

    // 2. Present `src/domain/impl.rs`: satisfies `crate::domain::child`, resolves imports and
    //    nested child modules under `src/domain/`, and binds the file exclusively to
    //    `crate::domain::child` (without inventing a duplicate `crate::domain::impl` module).
    let clean_files = sources(&[
        (
            "src/lib.rs",
            "pub mod domain { #[path = \"impl.rs\"] pub mod child; }\npub mod infra;\n",
        ),
        ("src/impl.rs", "pub struct UnrelatedRootModule;\n"),
        (
            "src/domain/impl.rs",
            "pub mod sub;\npub struct Order(pub sub::Line);\n",
        ),
        ("src/domain/sub.rs", "pub struct Line;\n"),
        (
            "src/infra.rs",
            "use crate::domain::child::Order;\npub fn save(_: Order) {}\n",
        ),
    ]);
    let clean_report = check_sources(&clean_files, &policy);
    assert_eq!(
        clean_report.outcome(),
        CheckOutcome::Passed,
        "{:?}",
        clean_report.diagnostics()
    );
    assert!(clean_report.diagnostics().is_empty());

    // Missing nested module `sub` inside `#[path]`-loaded `src/domain/impl.rs` still fails closed.
    let missing_nested = sources(&[
        (
            "src/lib.rs",
            "pub mod domain { #[path = \"impl.rs\"] pub mod child; }\n",
        ),
        ("src/domain/impl.rs", "pub mod sub;\n"),
    ]);
    let missing_nested_report = check_sources(&missing_nested, &policy);
    assert_eq!(missing_nested_report.outcome(), CheckOutcome::Incomplete);
    assert!(missing_nested_report.diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::Discovery)
            && item
                .message()
                .contains("missing required module `crate::domain::child::sub`")
    }));

    // Reverse dependency inside `src/domain/impl.rs` produces exactly ONE violation attributed
    // to `crate::domain::child` (and exact exception on `domain::child` exempts it, whereas an
    // exception on `domain::impl` does NOT exempt it).
    let violating_files = sources(&[
        (
            "src/lib.rs",
            "pub mod domain { #[path = \"sub\\\\impl.rs\"] pub mod child; }\npub mod infra;\n",
        ),
        (
            "src/domain/sub/impl.rs",
            "use crate::infra::Db;\npub fn bad(_: Db) {}\n",
        ),
        ("src/infra.rs", "pub struct Db;\n"),
    ]);
    let violating_report = check_sources(&violating_files, &policy);
    assert_eq!(violating_report.outcome(), CheckOutcome::Violation);
    let [finding] = violating_report.diagnostics() else {
        panic!(
            "expected single violation for crate::domain::child, got {:?}",
            violating_report.diagnostics()
        );
    };
    assert_eq!(finding.rule(), RULE_ID);
    assert_eq!(
        finding.location().path(),
        Path::new("src/domain/sub/impl.rs")
    );
    assert!(
        finding
            .message()
            .contains("crate::domain::child (src/domain/sub/impl.rs:1:1) -> crate::infra"),
        "{}",
        finding.message()
    );

    let wrong_exception =
        policy
            .clone()
            .with_exception("domain::impl", "infra", "wrong module path must not exempt");
    assert_eq!(
        check_sources(&violating_files, &wrong_exception).outcome(),
        CheckOutcome::Violation
    );

    let exact_exception =
        policy
            .clone()
            .with_exception("domain::child", "infra", "exact module path exempts");
    assert_eq!(
        check_sources(&violating_files, &exact_exception).outcome(),
        CheckOutcome::Passed
    );

    // Real filesystem + `CapturedFiles` snapshot parity for resolved `src/domain/impl.rs`.
    let ws_resolved = TempWorkspace::new("inline-path-resolved");
    ws_resolved.write(
        "src/lib.rs",
        "pub mod domain { #[path = \"impl.rs\"] pub mod child; }\npub mod infra;\n",
    );
    ws_resolved.write(
        "src/domain/impl.rs",
        "use crate::infra::Db;\npub fn bad(_: Db) {}\n",
    );
    ws_resolved.write("src/infra.rs", "pub struct Db;\n");
    let disk_viol = check(ws_resolved.path(), &policy);
    assert_eq!(disk_viol.outcome(), CheckOutcome::Violation);
    assert_eq!(disk_viol.diagnostics().len(), 1);
    assert!(
        disk_viol.diagnostics()[0]
            .message()
            .contains("crate::domain::child (src/domain/impl.rs:1:1) -> crate::infra")
    );
    let snap = AnalysisSnapshot::from_input_files(
        ws_resolved.path(),
        ["src/lib.rs", "src/domain/impl.rs", "src/infra.rs"],
    )
    .unwrap();
    let mut cache = PlanCache::new();
    let registry = RuleRegistry::builtin();
    let profile = policy.apply_to_profile(
        ProjectProfile::new()
            .with_rule(TEST_CONDITIONAL_ASSERTION_ID, RuleState::Off)
            .with_rule(RULE_ID, RuleState::Blocking),
    );
    let _ = cache
        .run_with_snapshot(
            &registry,
            Some(&snap),
            &profile,
            &InvocationOverrides::new(),
            |_, rule_snap| {
                rule_snap
                    .evaluate_files(|captured| {
                        let rep = check_captured_files(captured, &policy);
                        assert_eq!(rep.outcome(), CheckOutcome::Violation);
                        assert_eq!(rep.diagnostics().len(), 1);
                        rep.outcome()
                    })
                    .unwrap()
            },
        )
        .unwrap();
}

#[test]
fn path_attribute_dir_ownership_matches_rustc_for_inline_and_non_mod_rs_modules() {
    let policy = standard_policy();

    // 1. `#[path = "custom"]` on an inline module redirects both plain and `#[path]` children
    //    to `src/custom/`, rejecting `src/domain/...`.
    let inline_dir_missing = sources(&[
        (
            "src/lib.rs",
            "#[path = \"custom\"] pub mod domain { pub mod child; #[path = \"alt_impl.rs\"] pub mod alt; }\n",
        ),
        ("src/domain/child.rs", "pub struct WrongDir;\n"),
        ("src/domain/alt_impl.rs", "pub struct WrongAltDir;\n"),
    ]);
    let inline_dir_missing_rep = check_sources(&inline_dir_missing, &policy);
    assert_eq!(inline_dir_missing_rep.outcome(), CheckOutcome::Incomplete);
    assert!(inline_dir_missing_rep.diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::Discovery)
            && item
                .message()
                .contains("missing required module `crate::domain::child`")
    }));
    assert!(inline_dir_missing_rep.diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::Discovery)
            && item
                .message()
                .contains("missing required module `crate::domain::alt` at src/custom/alt_impl.rs")
    }));

    let inline_dir_ok = sources(&[
        (
            "src/lib.rs",
            "#[path = \"custom\"] pub mod domain { pub mod child; #[path = \"alt_impl.rs\"] pub mod alt; }\n",
        ),
        ("src/custom/child.rs", "pub struct Item;\n"),
        ("src/custom/alt_impl.rs", "pub struct Alt;\n"),
    ]);
    assert_eq!(
        check_sources(&inline_dir_ok, &policy).outcome(),
        CheckOutcome::Passed
    );

    // 2. Inside non-`mod.rs` `src/domain.rs`, top-level `#[path = "flat.rs"] mod direct;`
    //    resolves at `src/flat.rs`, while `pub mod inner { #[path = "deep.rs"] pub mod sub; }`
    //    resolves at `src/domain/inner/deep.rs`.
    let non_mod_rs_wrong = sources(&[
        ("src/lib.rs", "pub mod domain;\n"),
        (
            "src/domain.rs",
            "#[path = \"flat.rs\"] pub mod direct;\npub mod inner { #[path = \"deep.rs\"] pub mod sub; }\n",
        ),
        ("src/domain/flat.rs", "pub struct WrongForDirect;\n"),
        ("src/inner/deep.rs", "pub struct WrongForNested;\n"),
    ]);
    let non_mod_rs_wrong_rep = check_sources(&non_mod_rs_wrong, &policy);
    assert_eq!(non_mod_rs_wrong_rep.outcome(), CheckOutcome::Incomplete);
    assert!(non_mod_rs_wrong_rep.diagnostics().iter().any(|item| {
        item.message()
            .contains("missing required module `crate::domain::direct` at src/flat.rs")
    }));
    assert!(non_mod_rs_wrong_rep.diagnostics().iter().any(|item| {
        item.message().contains(
            "missing required module `crate::domain::inner::sub` at src/domain/inner/deep.rs",
        )
    }));

    let non_mod_rs_viol = sources(&[
        ("src/lib.rs", "pub mod domain;\npub mod infra;\n"),
        (
            "src/domain.rs",
            "#[path = \"flat.rs\"] pub mod direct;\npub mod inner { #[path = \"deep.rs\"] pub mod sub; }\n",
        ),
        ("src/flat.rs", "pub struct DirectOk;\n"),
        (
            "src/domain/inner/deep.rs",
            "use crate::infra::Db;\npub fn bad(_: Db) {}\n",
        ),
        ("src/infra.rs", "pub struct Db;\n"),
    ]);
    let non_mod_rs_viol_rep = check_sources(&non_mod_rs_viol, &policy);
    assert_eq!(non_mod_rs_viol_rep.outcome(), CheckOutcome::Violation);
    assert_eq!(non_mod_rs_viol_rep.diagnostics().len(), 1);
    assert!(
        non_mod_rs_viol_rep.diagnostics()[0]
            .message()
            .contains("crate::domain::inner::sub (src/domain/inner/deep.rs:1:1) -> crate::infra")
    );

    // 3. Cyclic `#[path = "lib.rs"]` module inclusion terminates without infinite expansion.
    let cyclic_path = sources(&[("src/lib.rs", "#[path = \"lib.rs\"] pub mod again;\n")]);
    assert_eq!(
        check_sources(&cyclic_path, &policy).outcome(),
        CheckOutcome::Passed
    );
}

#[test]
fn separator_only_layers_setting_is_rejected_without_reading_sources() {
    let workspace = TempWorkspace::new("separator-layers");
    workspace.write("src/broken.rs", "fn broken(\n");

    let registry = RuleRegistry::builtin();
    let project = ProjectProfile::new()
        .with_rule(TEST_CONDITIONAL_ASSERTION_ID, RuleState::Off)
        .with_rule(RULE_ID, RuleState::Blocking)
        .with_setting(RULE_ID, "layers", " ; ; ; ");
    let (_, report) = check_with_profile(
        workspace.path(),
        &registry,
        &project,
        &InvocationOverrides::new(),
        None,
    )
    .unwrap();
    let report = report.expect("separator-only layers produces an incomplete report");
    assert_eq!(report.outcome(), CheckOutcome::Incomplete);
    assert_eq!(report.coverage().selected(), 0);
    assert!(report.diagnostics().iter().any(|item| {
        item.rule() == RULE_ID
            && item.error_kind() == Some(CheckErrorKind::Discovery)
            && item.message().contains("must declare at least one layer")
    }));
}

#[test]
fn inline_module_child_declaration_requires_nested_directory_not_root_sibling() {
    let policy = standard_policy();
    let files = sources(&[
        ("src/lib.rs", "pub mod domain { pub mod child; }\n"),
        ("src/child.rs", "pub struct WrongLocation;\n"),
    ]);

    let report = check_sources(&files, &policy);
    assert_eq!(report.outcome(), CheckOutcome::Incomplete);
    assert!(report.diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::Discovery)
            && item
                .message()
                .contains("missing required module `crate::domain::child`")
    }));
}

#[test]
fn cfg_test_external_module_file_is_excluded_from_production_layer_checks() {
    let policy = standard_policy();
    let files = sources(&[
        ("src/lib.rs", "pub mod domain;\npub mod infra;\n"),
        (
            "src/domain/mod.rs",
            "#[cfg(test)]\nmod tests;\npub struct Order;\n",
        ),
        (
            "src/domain/tests.rs",
            "use crate::infra::Db;\n#[test]\nfn check_db() { let _ = Db; }\n",
        ),
        ("src/infra.rs", "pub struct Db;\n"),
    ]);

    let report = check_sources(&files, &policy);
    assert_eq!(report.outcome(), CheckOutcome::Passed);
    assert!(report.diagnostics().is_empty());
}

#[cfg(unix)]
#[test]
fn include_macro_to_escaping_symlink_is_incomplete_without_reading_external_content() {
    use std::os::unix::fs::symlink;

    let workspace = TempWorkspace::new("include-symlink");
    let outside = TempWorkspace::new("include-outside");
    outside.write("secret.rs", "this is not valid rust syntax ((((\n");
    workspace.write("src/lib.rs", "pub mod domain;\n");
    workspace.write("src/domain.rs", "include!(\"link.rs\");\n");
    symlink(
        outside.path().join("secret.rs"),
        workspace.path().join("src/link.rs"),
    )
    .unwrap();

    let report = check(workspace.path(), &standard_policy());
    assert_eq!(report.outcome(), CheckOutcome::Incomplete);
    assert!(report.diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::Discovery)
            && item
                .message()
                .contains("source symlink escapes the scan root")
    }));
}

#[test]
fn missing_required_module_and_unresolved_mandatory_edge_are_incomplete() {
    let policy = standard_policy().with_required_module("domain::billing");
    let missing_mod = sources(&[
        ("src/lib.rs", "pub mod domain;\npub mod missing;\n"),
        ("src/domain.rs", "use crate::unknown::Item;\n"),
    ]);

    let report = check_sources(&missing_mod, &policy);
    assert_eq!(report.outcome(), CheckOutcome::Incomplete);
    assert!(report.diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::Discovery)
            && item
                .message()
                .contains("missing required module `crate::missing`")
    }));
    assert!(report.diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::Discovery)
            && item
                .message()
                .contains("missing required module `crate::domain::billing`")
    }));
    assert!(report.diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::Discovery)
            && item
                .message()
                .contains("unresolved module reference `crate::unknown::Item`")
    }));
}

#[test]
fn escaping_source_paths_and_test_only_exclusions_are_handled() {
    let policy = standard_policy();
    let files = sources(&[
        ("src/lib.rs", "pub mod domain;\n"),
        (
            "src/domain.rs",
            r#"
#[path = "../../foreign.rs"]
mod foreign;
const ABS: &str = include_str!("/absolute");
#[cfg(test)]
mod tests {
    const OK: &str = include_str!("/test_only");
}
"#,
        ),
    ]);

    let report = check_sources(&files, &policy);
    assert_eq!(report.outcome(), CheckOutcome::Incomplete);
    let read_errors: Vec<_> = report
        .diagnostics()
        .iter()
        .filter(|item| item.error_kind() == Some(CheckErrorKind::Read))
        .collect();
    assert_eq!(read_errors.len(), 2);
    assert!(
        read_errors
            .iter()
            .all(|item| item.message().contains("escapes the scan root"))
    );
}

#[cfg(unix)]
#[test]
fn escaping_source_symlink_makes_layer_check_incomplete() {
    use std::os::unix::fs::symlink;

    let workspace = TempWorkspace::new("symlink");
    let outside = TempWorkspace::new("outside");
    outside.write("escaped.rs", "pub struct Secret;\n");
    workspace.write("src/lib.rs", "pub mod domain;\npub mod escaped;\n");
    workspace.write("src/domain.rs", "pub struct Order;\n");
    symlink(
        outside.path().join("escaped.rs"),
        workspace.path().join("src/escaped.rs"),
    )
    .unwrap();

    let report = check(workspace.path(), &standard_policy());
    assert_eq!(report.outcome(), CheckOutcome::Incomplete);
    assert!(report.diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::Discovery)
            && item
                .message()
                .contains("source symlink escapes the scan root")
    }));
}

#[test]
fn cycles_terminate_without_recursive_expansion_and_emit_shortest_path() {
    let policy = standard_policy();
    let cyclic = sources(&[
        (
            "src/lib.rs",
            "pub mod domain;\npub mod facade_a;\npub mod infra;\n",
        ),
        ("src/facade_a.rs", "pub use crate::infra::Db;\n"),
        (
            "src/infra.rs",
            "use crate::domain::a::Item;\npub struct Db;\n",
        ),
        ("src/domain/mod.rs", "pub mod a;\npub mod b;\n"),
        (
            "src/domain/a.rs",
            "use crate::domain::b::Peer;\npub struct Item(pub Peer);\n",
        ),
        (
            "src/domain/b.rs",
            "use crate::domain::a::Item;\nuse crate::facade_a::Db;\npub struct Peer;\npub fn link(_: Item, _: Db) {}\n",
        ),
    ]);

    let report = check_sources(&cyclic, &policy);
    assert_eq!(report.outcome(), CheckOutcome::Violation);
    assert!(report.diagnostics().iter().any(|item| {
        item.is_violation()
            && item.message().contains("crate::domain::b")
            && item.message().contains("crate::facade_a")
            && item.message().contains("crate::infra")
    }));
}

#[test]
fn repeated_control_after_violation_and_incomplete_has_no_leaked_state() {
    let policy = standard_policy();
    let control = sources(&[
        ("src/lib.rs", "pub mod domain;\npub mod infra;\n"),
        ("src/domain.rs", "pub struct Order;\n"),
        (
            "src/infra.rs",
            "use crate::domain::Order;\npub fn persist(_: Order) {}\n",
        ),
    ]);
    let failing = sources(&[
        ("src/lib.rs", "pub mod domain;\npub mod infra;\n"),
        (
            "src/domain.rs",
            "use crate::infra::Db;\npub fn bad(_: Db) {}\n",
        ),
        ("src/infra.rs", "pub struct Db;\n"),
    ]);
    let incomplete = sources(&[
        ("src/lib.rs", "pub mod domain;\npub mod missing;\n"),
        ("src/domain.rs", "pub struct Order;\n"),
    ]);

    let first = check_sources(&control, &policy);
    assert_eq!(first.outcome(), CheckOutcome::Passed);
    assert_eq!(
        check_sources(&failing, &policy).outcome(),
        CheckOutcome::Violation
    );
    assert_eq!(
        check_sources(&incomplete, &policy).outcome(),
        CheckOutcome::Incomplete
    );
    let repeated = check_sources(&control, &policy);
    assert_eq!(repeated.outcome(), first.outcome());
    assert_eq!(repeated.diagnostics(), first.diagnostics());
    assert_eq!(repeated.coverage(), first.coverage());
}

#[test]
fn directory_scan_reuses_source_discovery_for_layer_checks() {
    let workspace = TempWorkspace::new("dir");
    workspace.write("src/lib.rs", "pub mod domain;\npub mod infra;\n");
    workspace.write("src/domain.rs", "pub struct Order;\n");
    workspace.write(
        "src/infra.rs",
        "use crate::domain::Order;\npub fn persist(_: Order) {}\n",
    );
    workspace.write("fixtures/ignored.rs", "fn broken(\n");

    let report = check(workspace.path(), &standard_policy());
    assert_eq!(report.outcome(), CheckOutcome::Passed);
    assert_eq!(report.coverage().examined(), 3);
    let mut out = Vec::new();
    let mut err = Vec::new();
    report
        .write_summary(workspace.path(), &mut out, &mut err)
        .unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "passed [arch-layer-direction] — examined 3 Rust source file(s)\n"
    );
    assert!(err.is_empty());
}

#[test]
fn reexport_violation_triggers_in_real_profile_verification_with_deterministic_diagnostics() {
    let workspace = TempWorkspace::new("reexport-profile");
    workspace.write(
        "src/lib.rs",
        "pub mod domain;\npub mod facade;\npub mod infra;\n",
    );
    workspace.write("src/infra.rs", "pub struct Db;\n");
    workspace.write("src/facade.rs", "pub use crate::infra::Db as SharedDb;\n");
    workspace.write(
        "src/domain.rs",
        "use crate::facade::SharedDb;\npub fn load(_: SharedDb) {}\n\n#[test]\nfn clean() {\n    assert_eq!(2 + 2, 4);\n}\n",
    );

    let mut standalone = RuleRegistry::new();
    standalone.register_module(&LayersRuleModule).unwrap();
    assert_eq!(standalone.rule(RULE_ID), Some(&RULE_DESCRIPTOR));
    assert!(register(&mut standalone).is_err());

    let registry = RuleRegistry::builtin();
    assert_eq!(registry.rule(RULE_ID), Some(&RULE_DESCRIPTOR));

    let policy = standard_policy();
    let invocation = InvocationOverrides::new();

    // Control: arch-layer-direction defaults to Off and emits no layer diagnostics.
    let (off_plan, off_report) = check_with_profile(
        workspace.path(),
        &registry,
        &ProjectProfile::new(),
        &invocation,
        Some(&policy),
    )
    .unwrap();
    assert!(off_plan.rule(RULE_ID).unwrap().is_off());
    let off_report = off_report.expect("built-in assertion rule still runs");
    assert_eq!(off_report.outcome(), CheckOutcome::Passed);
    assert_eq!(off_report.coverage().examined(), 4);

    // Real verification: enabling arch-layer-direction catches the reverse re-export in one pass.
    let blocking_project = ProjectProfile::new().with_rule(RULE_ID, RuleState::Blocking);
    let (plan, first_report) = check_with_profile(
        workspace.path(),
        &registry,
        &blocking_project,
        &invocation,
        Some(&policy),
    )
    .unwrap();
    assert!(plan.rule(RULE_ID).unwrap().is_blocking());
    let first_report = first_report.expect("blocking rules produce a report");
    assert_eq!(first_report.outcome(), CheckOutcome::Violation);
    assert_eq!(first_report.coverage().examined(), 4);
    let [finding] = first_report.diagnostics() else {
        panic!(
            "expected one re-export violation, got {:?}",
            first_report.diagnostics()
        );
    };
    assert_eq!(finding.rule(), RULE_ID);
    assert_eq!(finding.location().path(), Path::new("src/domain.rs"));
    assert_eq!(finding.location().position(), Some((1, 1)));
    assert!(finding.message().contains("src/domain.rs:1:1"));
    assert!(finding.message().contains("src/facade.rs:1:5"));
    assert!(finding.message().contains("crate::domain"));
    assert!(finding.message().contains("crate::facade"));
    assert!(finding.message().contains("crate::infra"));

    // Determinism: a repeat run emits identical diagnostics and JSON evidence.
    let (_, second_report) = check_with_profile(
        workspace.path(),
        &registry,
        &blocking_project,
        &invocation,
        Some(&policy),
    )
    .unwrap();
    let second_report = second_report.expect("repeat run produces a report");
    assert_eq!(first_report.diagnostics(), second_report.diagnostics());
    let mut first_json = Vec::new();
    let mut second_json = Vec::new();
    first_report.write_json(&mut first_json).unwrap();
    second_report.write_json(&mut second_json).unwrap();
    assert_eq!(first_json, second_json);
}

#[test]
fn disabled_rules_skip_source_discovery_and_blocking_without_policy_is_incomplete() {
    let workspace = TempWorkspace::new("disabled-all");
    workspace.write("src/broken.rs", "fn broken(\n");

    let registry = RuleRegistry::builtin();

    let all_off = ProjectProfile::new()
        .with_rule(TEST_CONDITIONAL_ASSERTION_ID, RuleState::Off)
        .with_rule(RULE_ID, RuleState::Off);
    let (plan, report) = check_with_profile(
        workspace.path(),
        &registry,
        &all_off,
        &InvocationOverrides::new(),
        Some(&standard_policy()),
    )
    .unwrap();
    assert!(plan.rule(RULE_ID).unwrap().is_off());
    assert!(report.is_none());

    let missing_policy = ProjectProfile::new()
        .with_rule(TEST_CONDITIONAL_ASSERTION_ID, RuleState::Off)
        .with_rule(RULE_ID, RuleState::Blocking);
    let (_, incomplete) = check_with_profile(
        workspace.path(),
        &registry,
        &missing_policy,
        &InvocationOverrides::new(),
        None,
    )
    .unwrap();
    let incomplete = incomplete.expect("missing policy produces an incomplete report");
    assert_eq!(incomplete.outcome(), CheckOutcome::Incomplete);
    assert_eq!(incomplete.coverage().selected(), 0);
    assert!(incomplete.diagnostics().iter().any(|item| {
        item.rule() == RULE_ID
            && item.error_kind() == Some(CheckErrorKind::Discovery)
            && item.message().contains("layer policy is required")
    }));

    // Invalid explicit policy must also stop before reading malformed sources.
    let invalid_policy = LayerPolicy::new().with_layer("domain", ["domain"], ["missing_layer"]);
    let (_, invalid_report) = check_with_profile(
        workspace.path(),
        &registry,
        &missing_policy,
        &InvocationOverrides::new(),
        Some(&invalid_policy),
    )
    .unwrap();
    let invalid_report = invalid_report.expect("invalid policy produces an incomplete report");
    assert_eq!(invalid_report.outcome(), CheckOutcome::Incomplete);
    assert_eq!(invalid_report.coverage().selected(), 0);
    assert!(invalid_report.diagnostics().iter().any(|item| {
        item.rule() == RULE_ID
            && item.error_kind() == Some(CheckErrorKind::Discovery)
            && item.message().contains("unknown target layer")
    }));
}

#[test]
fn snapshot_evaluation_reads_only_captured_bytes_and_binds_cache_to_effective_policy() {
    let workspace = TempWorkspace::new("snapshot-purity");
    workspace.write(
        "src/lib.rs",
        "pub mod domain;\npub mod facade;\npub mod infra;\n",
    );
    workspace.write("src/infra.rs", "pub struct Db;\n");
    workspace.write("src/facade.rs", "pub use crate::infra::Db as SharedDb;\n");
    workspace.write(
        "src/domain.rs",
        "use crate::facade::SharedDb;\npub fn load(_: SharedDb) {}\n",
    );

    let policy_with_exemption =
        standard_policy().with_exception("domain", "infra", "temporary migration");
    let policy_without_exemption = standard_policy();
    let registry = RuleRegistry::builtin();
    let base_profile = ProjectProfile::new()
        .with_rule(TEST_CONDITIONAL_ASSERTION_ID, RuleState::Off)
        .with_rule(RULE_ID, RuleState::Blocking);
    let profile_with_exemption = policy_with_exemption.apply_to_profile(base_profile.clone());
    let profile_without_exemption = policy_without_exemption.apply_to_profile(base_profile);
    let invocation = InvocationOverrides::new();

    // Capture immutable bytes before mutating disk.
    let snapshot = AnalysisSnapshot::from_input_files(
        workspace.path(),
        [
            "src/lib.rs",
            "src/infra.rs",
            "src/facade.rs",
            "src/domain.rs",
        ],
    )
    .unwrap();

    // Mutate disk to a clean state AFTER the snapshot was captured.
    workspace.write("src/domain.rs", "pub struct Clean;\n");

    // 1. Policy bound into EffectiveRule still reads only captured bytes (ignoring disk edit)
    //    and disables unverified outcome reuse so switching to an out-of-band policy on the
    //    exact same cache, profile_with_exemption, and snapshot cannot reuse Passed.
    let mut cache = PlanCache::new();
    let mut snapshot_calls = 0usize;
    let (first, _) = cache
        .run_with_snapshot(
            &registry,
            Some(&snapshot),
            &profile_with_exemption,
            &invocation,
            |rule, snap| {
                snapshot_calls += 1;
                let (report, evaluation) = evaluate_effective_snapshot(rule, snap).unwrap();
                assert_eq!(report.outcome(), CheckOutcome::Passed);
                assert!(!evaluation.is_verified());
                evaluation
            },
        )
        .unwrap();
    assert_eq!(first.outcome(), CheckOutcome::Passed);
    assert_eq!(snapshot_calls, 1);
    assert_eq!(cache.cached_outcome(), None);

    // Same cache, same snapshot, same profile_with_exemption, but policy_without_exemption:
    // must invoke callback and block (never reuse Passed).
    let (second, _) = cache
        .run_with_snapshot(
            &registry,
            Some(&snapshot),
            &profile_with_exemption,
            &invocation,
            |rule, snap| {
                snapshot_calls += 1;
                let (report, evaluation) =
                    evaluate_snapshot(rule, snap, &policy_without_exemption).unwrap();
                // Proves it still analyzed the captured violating bytes, ignoring disk mutation.
                assert_eq!(report.outcome(), CheckOutcome::Violation);
                assert!(!evaluation.is_verified());
                evaluation
            },
        )
        .unwrap();
    assert_eq!(second.outcome(), CheckOutcome::Violation);
    assert_eq!(snapshot_calls, 2);
    assert_eq!(cache.cached_outcome(), None);

    // Same snapshot with profile_without_exemption also analyzes captured bytes and blocks.
    let (after_removal, _) = cache
        .run_with_snapshot(
            &registry,
            Some(&snapshot),
            &profile_without_exemption,
            &invocation,
            |rule, snap| {
                snapshot_calls += 1;
                let (report, evaluation) = evaluate_effective_snapshot(rule, snap).unwrap();
                assert_eq!(report.outcome(), CheckOutcome::Violation);
                assert!(!evaluation.is_verified());
                evaluation
            },
        )
        .unwrap();
    assert_eq!(after_removal.outcome(), CheckOutcome::Violation);
    assert_eq!(snapshot_calls, 3);
    assert_eq!(cache.cached_outcome(), None);

    // 2. External filesystem read (unverified evaluation) must NOT be cached or reused.
    let mut unverified_cache = PlanCache::new();
    let mut external_calls = 0usize;
    for expected in [1usize, 2usize] {
        let (ext, _) = unverified_cache
            .run_with_snapshot(
                &registry,
                Some(&snapshot),
                &profile_without_exemption,
                &invocation,
                |_, _| {
                    external_calls += 1;
                    let report = check(workspace.path(), &policy_without_exemption);
                    RuleEvaluation::unverified(report.outcome())
                },
            )
            .unwrap();
        assert_eq!(ext.outcome(), CheckOutcome::Passed);
        assert_eq!(external_calls, expected);
        assert_eq!(unverified_cache.cached_outcome(), None);
    }
}

#[test]
fn check_with_profile_attributes_two_rule_summary_and_inactive_rule_discovery_correctly() {
    let workspace = TempWorkspace::new("two-rules");
    workspace.write("src/lib.rs", "pub mod domain;\npub mod infra;\n");
    workspace.write("src/domain.rs", "pub struct Order;\n");
    workspace.write(
        "src/infra.rs",
        "use crate::domain::Order;\npub fn persist(_: Order) {}\n",
    );

    let registry = RuleRegistry::builtin();
    let both_blocking = standard_policy()
        .apply_to_profile(ProjectProfile::new().with_rule(RULE_ID, RuleState::Blocking));
    let (_, report) = check_with_profile(
        workspace.path(),
        &registry,
        &both_blocking,
        &InvocationOverrides::new(),
        None,
    )
    .unwrap();
    let report = report.expect("both blocking rules produce a report");
    assert_eq!(report.outcome(), CheckOutcome::Passed);
    let mut out = Vec::new();
    let mut err = Vec::new();
    report
        .write_summary(workspace.path(), &mut out, &mut err)
        .unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "passed [arch-layer-direction, test-conditional-assertion] — examined 3 Rust source file(s)\n"
    );

    // When test-conditional-assertion is Off and only arch-layer-direction is Blocking,
    // discovery/empty diagnostics must be attributed to arch-layer-direction, not the inactive rule.
    let empty_dir = TempWorkspace::new("empty-layers-only");
    let layers_only = standard_policy().apply_to_profile(
        ProjectProfile::new()
            .with_rule(TEST_CONDITIONAL_ASSERTION_ID, RuleState::Off)
            .with_rule(RULE_ID, RuleState::Blocking),
    );
    let (_, empty_report) = check_with_profile(
        empty_dir.path(),
        &registry,
        &layers_only,
        &InvocationOverrides::new(),
        None,
    )
    .unwrap();
    let empty_report = empty_report.expect("empty root produces an incomplete report");
    assert_eq!(empty_report.outcome(), CheckOutcome::Incomplete);
    assert!(
        empty_report
            .diagnostics()
            .iter()
            .all(|item| item.rule() == RULE_ID)
    );
}

#[test]
fn chained_local_aliases_resolve_nested_layers_and_detect_alias_cycles() {
    let policy = LayerPolicy::new()
        .with_layer("domain", ["domain"], Vec::<&str>::new())
        .with_layer("infra", ["outer::inner::infra"], ["domain"]);

    // 1. Exact chained alias case: `use crate::outer as o; use o::inner as i; use i::infra::Db;`
    let chained_use = sources(&[
        ("src/lib.rs", "pub mod domain;\npub mod outer;\n"),
        (
            "src/domain.rs",
            "use crate::outer as o;\nuse o::inner as i;\nuse i::infra::Db;\npub fn run(_: Db) {}\n",
        ),
        ("src/outer/mod.rs", "pub mod inner;\n"),
        ("src/outer/inner/mod.rs", "pub mod infra;\n"),
        ("src/outer/inner/infra.rs", "pub struct Db;\n"),
    ]);
    let report = check_sources(&chained_use, &policy);
    assert_eq!(report.outcome(), CheckOutcome::Violation);
    let [finding] = report.diagnostics() else {
        panic!(
            "expected chained-alias violation, got {:?}",
            report.diagnostics()
        );
    };
    assert_eq!(finding.rule(), RULE_ID);
    assert_eq!(finding.location().path(), Path::new("src/domain.rs"));
    assert!(finding.message().contains("`domain` -> `infra`"));
    assert!(finding.message().contains("crate::domain"));
    assert!(finding.message().contains("crate::outer::inner::infra"));

    // 2. Expression/type path (`i::infra::Db` and `self::i::infra::Db`) and facade re-export
    //    built on chained local aliases also resolve and block.
    for domain_src in [
        "use crate::outer as o;\nuse o::inner as i;\npub fn run(_: i::infra::Db) {}\n",
        "use crate::outer as o;\nuse self::o::inner as i;\nuse self::i::infra::Db;\npub fn run(_: Db) {}\n",
    ] {
        let expr_files = sources(&[(
            "src/lib.rs",
            &format!(
                "pub mod domain {{\n{domain_src}}}\npub mod outer {{ pub mod inner {{ pub mod infra {{ pub struct Db; }} }} }}\n"
            ),
        )]);
        let expr_rep = check_sources(&expr_files, &policy);
        assert_eq!(expr_rep.outcome(), CheckOutcome::Violation);
        assert!(
            expr_rep.diagnostics()[0]
                .message()
                .contains("crate::outer::inner::infra")
        );
    }

    let facade_chained = sources(&[(
        "src/lib.rs",
        concat!(
            "pub mod domain { use crate::facade::SharedDb; pub fn f(_: SharedDb) {} }\n",
            "pub mod facade { use crate::outer as o; use o::inner as i; pub use i::infra::Db as SharedDb; }\n",
            "pub mod outer { pub mod inner { pub mod infra { pub struct Db; } } }\n",
        ),
    )]);
    let facade_rep = check_sources(&facade_chained, &policy);
    assert_eq!(facade_rep.outcome(), CheckOutcome::Violation);
    assert!(
        facade_rep.diagnostics()[0]
            .message()
            .contains("crate::facade")
    );

    // 3. Control: permitted direction (`outer::inner::infra` importing `domain` via chained aliases)
    //    and external crate chained aliases pass cleanly.
    let permitted = sources(&[(
        "src/lib.rs",
        concat!(
            "pub mod domain { use serde::de as d; use d::Visitor as v; pub struct Order; pub fn ext(_: v::Item) {} }\n",
            "pub mod root_alias { pub use crate::domain; }\n",
            "pub mod outer { pub mod inner { pub mod infra {\n",
            "    use crate::root_alias as r;\n",
            "    use r::domain as d;\n",
            "    use d::Order;\n",
            "    pub fn save(_: Order) {}\n",
            "} } }\n",
        ),
    )]);
    let permitted_rep = check_sources(&permitted, &policy);
    assert_eq!(
        permitted_rep.outcome(),
        CheckOutcome::Passed,
        "{:?}",
        permitted_rep.diagnostics()
    );

    // 4. Direct, mutual, and `self::`-prefixed alias cycles terminate and report Incomplete.
    for cyclic_domain in [
        "use a as a;\nuse a::Db;\n",
        "use b::x as a;\nuse a::y as b;\nuse a::Db;\n",
        "use self::b as a;\nuse self::a as b;\nuse a::Db;\n",
    ] {
        let cyclic_files = sources(&[(
            "src/lib.rs",
            &format!("pub mod domain {{\n{cyclic_domain}}}\n"),
        )]);
        let cyclic_rep = check_sources(&cyclic_files, &policy);
        assert_eq!(cyclic_rep.outcome(), CheckOutcome::Incomplete);
        assert!(cyclic_rep.diagnostics().iter().any(|item| {
            item.error_kind() == Some(CheckErrorKind::Discovery)
                && item.message().contains("unresolved module reference")
        }));
    }
}

#[test]
fn multi_root_layer_scan_isolates_root_relative_identity_violations_and_escapes() {
    let ws = TempWorkspace::new("multi-root-isolation");
    let root_a = ws.path().join("a");
    let root_b = ws.path().join("b");

    // Root `a` has a reverse layer dependency in `a/src/lib.rs`; root `b` is completely clean.
    ws.write(
        "a/src/lib.rs",
        "mod domain { use super::infra::Db; fn bad(_: Db) {} }\nmod infra { pub struct Db; }\n",
    );
    ws.write(
        "b/src/lib.rs",
        "pub mod domain { pub struct Order; }\npub mod infra { use super::domain::Order; pub fn ok(_: Order) {} }\n",
    );

    let policy = standard_policy();
    for roots in [
        vec![root_a.clone(), root_b.clone()],
        vec![root_b.clone(), root_a.clone()],
    ] {
        let report = run_roots_single_pass(&roots, false, Some(&policy));
        assert_eq!(report.outcome(), CheckOutcome::Violation);
        let [finding] = report.diagnostics() else {
            panic!(
                "expected violation in a/src/lib.rs, got {:?}",
                report.diagnostics()
            );
        };
        assert_eq!(finding.rule(), RULE_ID);
        assert_eq!(finding.location().path(), Path::new("a/src/lib.rs"));
        assert!(finding.message().contains("`domain` -> `infra`"));
        assert!(finding.message().contains("crate::domain"));
        assert!(finding.message().contains("crate::infra"));
    }

    // Adding clean `b/src/lib.rs` must never allow `include!("../../outside.rs")` in `a/src/lib.rs`.
    ws.write(
        "a/src/lib.rs",
        "include!(\"../../outside.rs\");\npub mod domain { pub struct Order; }\n",
    );
    for roots in [
        vec![root_a.clone(), root_b.clone()],
        vec![root_b.clone(), root_a.clone()],
    ] {
        let escape_rep = run_roots_single_pass(&roots, false, Some(&policy));
        assert_eq!(escape_rep.outcome(), CheckOutcome::Incomplete);
        assert!(escape_rep.diagnostics().iter().any(|item| {
            item.rule() == RULE_ID
                && item.error_kind() == Some(CheckErrorKind::Read)
                && item.location().path() == Path::new("a/src/lib.rs")
                && item
                    .message()
                    .contains("source path `../../outside.rs` escapes the scan root")
        }));
    }

    // Required modules are enforced per root: `b` having `domain::billing` cannot mask `a` missing it.
    let req_policy = standard_policy().with_required_module("domain::billing");
    ws.write("a/src/lib.rs", "pub mod domain { pub struct Order; }\n");
    ws.write(
        "b/src/lib.rs",
        "pub mod domain { pub mod billing { pub struct Invoice; } }\n",
    );
    let req_rep =
        run_roots_single_pass(&[root_a.clone(), root_b.clone()], false, Some(&req_policy));
    assert_eq!(req_rep.outcome(), CheckOutcome::Incomplete);
    assert!(req_rep.diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::Discovery)
            && item.location().path() == Path::new("a")
            && item
                .message()
                .contains("missing required module `crate::domain::billing`")
    }));

    // Control: once root `a` also defines `domain::billing` cleanly, both roots pass together.
    ws.write(
        "a/src/lib.rs",
        "pub mod domain { pub mod billing { pub struct Invoice; } }\n",
    );
    let clean_multi = run_roots_single_pass(&[root_a, root_b], false, Some(&req_policy));
    assert_eq!(clean_multi.outcome(), CheckOutcome::Passed);
    assert!(clean_multi.diagnostics().is_empty());
}

#[test]
fn empty_layer_policy_is_rejected_across_sdk_when_blocking_and_ignored_when_off() {
    let workspace = TempWorkspace::new("empty-policy-sdk");
    workspace.write("src/broken.rs", "fn broken(\n");

    let empty_policy = LayerPolicy::new();
    let registry = RuleRegistry::builtin();
    let blocking_project = ProjectProfile::new()
        .with_rule(TEST_CONDITIONAL_ASSERTION_ID, RuleState::Off)
        .with_rule(RULE_ID, RuleState::Blocking);

    // 1. `check_with_profile(..., Some(&LayerPolicy::new()))` rejects empty policy before reading sources.
    let (_, profile_rep) = check_with_profile(
        workspace.path(),
        &registry,
        &blocking_project,
        &InvocationOverrides::new(),
        Some(&empty_policy),
    )
    .unwrap();
    let profile_rep = profile_rep.expect("blocking rule produces an incomplete report");
    assert_eq!(profile_rep.outcome(), CheckOutcome::Incomplete);
    assert_eq!(profile_rep.coverage().selected(), 0);
    assert!(profile_rep.diagnostics().iter().any(|item| {
        item.rule() == RULE_ID
            && item.error_kind() == Some(CheckErrorKind::Discovery)
            && item.message().contains("must declare at least one layer")
    }));

    // 2. Direct `check`, `check_sources`, `check_captured_files`, and `evaluate_snapshot` also fail closed.
    let dir_rep = check(workspace.path(), &empty_policy);
    assert_eq!(dir_rep.outcome(), CheckOutcome::Incomplete);
    assert_eq!(dir_rep.coverage().selected(), 0);
    assert!(
        dir_rep
            .diagnostics()
            .iter()
            .any(|item| item.message().contains("must declare at least one layer"))
    );

    let src_rep = check_sources(
        &sources(&[(
            "src/lib.rs",
            "mod domain { use super::infra::Db; } mod infra { pub struct Db; }\n",
        )]),
        &empty_policy,
    );
    assert_eq!(src_rep.outcome(), CheckOutcome::Incomplete);
    assert!(
        src_rep
            .diagnostics()
            .iter()
            .any(|item| item.message().contains("must declare at least one layer"))
    );

    let clean_ws = TempWorkspace::new("empty-policy-snap");
    clean_ws.write("src/lib.rs", "pub fn clean() {}\n");
    let snap = AnalysisSnapshot::from_input_files(clean_ws.path(), ["src/lib.rs"]).unwrap();
    let mut cache = PlanCache::new();
    let (snap_res, _) = cache
        .run_with_snapshot(
            &registry,
            Some(&snap),
            &blocking_project,
            &InvocationOverrides::new(),
            |rule, rule_snap| {
                let _ = rule_snap.evaluate_files(|captured| {
                    let cap_rep = check_captured_files(captured, &empty_policy);
                    assert_eq!(cap_rep.outcome(), CheckOutcome::Incomplete);
                    cap_rep.outcome()
                });
                let (rep, eval) = evaluate_snapshot(rule, rule_snap, &empty_policy).unwrap();
                assert_eq!(rep.outcome(), CheckOutcome::Incomplete);
                assert!(
                    rep.diagnostics()
                        .iter()
                        .any(|item| item.message().contains("must declare at least one layer"))
                );
                eval
            },
        )
        .unwrap();
    assert_eq!(snap_res.outcome(), CheckOutcome::Incomplete);

    // 3. Control: when `arch-layer-direction` is `Off` and `test-conditional-assertion` is `Blocking`,
    //    passing `Some(&LayerPolicy::new())` does not trigger layer validation and passes on clean code.
    let (_, off_rep) = check_with_profile(
        clean_ws.path(),
        &registry,
        &ProjectProfile::new(),
        &InvocationOverrides::new(),
        Some(&empty_policy),
    )
    .unwrap();
    let off_rep = off_rep.expect("assertion rule still runs");
    assert_eq!(off_rep.outcome(), CheckOutcome::Passed);
}

#[test]
fn parse_discovered_files_does_not_recanonicalize_roots_when_layers_off_and_assertions_active() {
    let nonexistent_root = PathBuf::from("/nonexistent-ruvek-root-never-canonicalized");
    let discovered = vec![DiscoveredFile {
        disk_path: nonexistent_root.join("src/lib.rs"),
        display_path: PathBuf::from("src/lib.rs"),
    }];
    let mut report = CheckReport::for_rule(TEST_CONDITIONAL_ASSERTION_ID);
    let parsed = parse_discovered_files(
        discovered,
        &[],
        std::slice::from_ref(&nonexistent_root),
        &mut report,
        TEST_CONDITIONAL_ASSERTION_ID,
        true,
        false,
        |_| Ok("#[test] fn bypass() { if ready() { assert!(ready()); } }\n".to_owned()),
        syn::parse_file,
    );
    assert!(parsed.is_empty());
    assert_eq!(report.coverage().examined(), 1);
    assert_eq!(report.outcome(), CheckOutcome::Violation);
    assert_eq!(report.diagnostics().len(), 1);
    assert_eq!(
        report.diagnostics()[0].rule(),
        TEST_CONDITIONAL_ASSERTION_ID
    );
}

#[test]
fn chained_local_aliases_resolve_in_function_bodies_with_lexical_scope_shadowing_and_cycles() {
    assert_eq!(RULE_DESCRIPTOR.default_state(), RuleState::Off);
    let policy = LayerPolicy::new()
        .with_layer("domain", ["domain", "domain_outer"], Vec::<&str>::new())
        .with_layer(
            "infra",
            ["outer::inner::infra", "domain_outer::inner::inner"],
            ["domain"],
        );

    // 1. Chained local imports inside function bodies (including out-of-order block `use` items,
    //    expression paths, and inner shadowing of an outer allowed alias) resolve and block.
    for fn_body in [
        concat!(
            "pub fn run() {\n",
            "    use crate::outer as o;\n",
            "    use o::inner as i;\n",
            "    use i::infra::Db;\n",
            "    let _ = Db;\n",
            "}\n",
        ),
        concat!(
            "pub fn run() {\n",
            "    use crate::outer as o;\n",
            "    use o::inner as i;\n",
            "    let _ = i::infra::Db;\n",
            "}\n",
        ),
        concat!(
            "pub fn run() {\n",
            "    use o::inner as i;\n",
            "    use crate::outer as o;\n",
            "    let _ = i::infra::Db;\n",
            "}\n",
        ),
        concat!(
            "use crate::domain_outer as o;\n",
            "pub fn run() {\n",
            "    {\n",
            "        use crate::outer as o;\n",
            "        use o::inner as i;\n",
            "        let _ = i::infra::Db;\n",
            "    }\n",
            "    let _ = o::inner::allowed::Order;\n",
            "}\n",
        ),
        concat!(
            "use crate::outer as o;\n",
            "pub fn run() {\n",
            "    use o::inner as o;\n",
            "    let _ = o::infra::Db;\n",
            "}\n",
        ),
    ] {
        let files = sources(&[
            (
                "src/lib.rs",
                "pub mod domain;\npub mod domain_outer;\npub mod outer;\n",
            ),
            ("src/domain.rs", fn_body),
            (
                "src/domain_outer.rs",
                "pub mod inner { pub mod allowed { pub struct Order; } }\n",
            ),
            (
                "src/outer.rs",
                "pub mod inner { pub mod infra { pub struct Db; } }\n",
            ),
        ]);
        let report = check_sources(&files, &policy);
        assert_eq!(
            report.outcome(),
            CheckOutcome::Violation,
            "expected violation for `{fn_body}`, got {:?}",
            report.diagnostics()
        );
        assert!(
            report.diagnostics()[0]
                .message()
                .contains("crate::outer::inner::infra")
        );
    }

    // 2. Inverse controls: inner-scope clean shadowing of unlayered outer alias, local type
    //    declaration shadowing (`enum o`), lexical closure of module-level aliases, and sibling
    //    function scope non-leakage all pass cleanly.
    let inverse_control = sources(&[
        (
            "src/lib.rs",
            "pub mod domain;\npub mod domain_outer;\npub mod outer;\n",
        ),
        (
            "src/domain.rs",
            concat!(
                "use crate::domain_outer as safe_root;\n",
                "use safe_root::inner as closed_safe;\n",
                "use crate::outer as o;\n",
                "pub fn clean_shadow() {\n",
                "    use crate::domain_outer as o;\n",
                "    use o::inner as i;\n",
                "    use i::allowed::Order;\n",
                "    let _ = Order;\n",
                "}\n",
                "pub fn self_shadow_allowed() {\n",
                "    use safe_root::inner as safe_root;\n",
                "    let _ = safe_root::allowed::Order;\n",
                "}\n",
                "pub fn type_item_shadow() {\n",
                "    enum o { Variant }\n",
                "    let _ = o::Variant;\n",
                "}\n",
                "pub fn lexical_closure_kept() {\n",
                "    use crate::outer as safe_root;\n",
                "    let _ = safe_root;\n",
                "    let _ = closed_safe::allowed::Order;\n",
                "}\n",
                "pub fn nested_block_closure() {\n",
                "    use ext_b::x as a;\n",
                "    {\n",
                "        use a::y as ext_b;\n",
                "        let _ = ext_b::Item;\n",
                "    }\n",
                "}\n",
                "pub fn scope_a() {\n",
                "    use crate::domain_outer as scoped_only;\n",
                "    let _ = scoped_only::inner::allowed::Order;\n",
                "}\n",
                "pub fn scope_b(_: scoped_only::ExternalType) {}\n",
            ),
        ),
        (
            "src/domain_outer.rs",
            "pub mod inner { pub mod allowed { pub struct Order; } pub mod inner { pub struct Forbidden; } }\n",
        ),
        (
            "src/outer.rs",
            "pub mod inner { pub mod infra { pub struct Db; } }\n",
        ),
    ]);
    let control_rep = check_sources(&inverse_control, &policy);
    assert_eq!(
        control_rep.outcome(),
        CheckOutcome::Passed,
        "{:?}",
        control_rep.diagnostics()
    );

    // 3. Direct, mutual, and nested-block alias cycles inside function bodies fail closed.
    for cyclic_fn in [
        "pub fn f() { use a as a; use a::Db; }\n",
        "use crate::domain_outer as a;\npub fn f() { use b::x as a; use a::y as b; use a::Db; }\n",
        "pub fn f() { use crate::domain_outer as a; { use b::x as a; use c::y as b; use a::z as c; let _ = c::Db; } }\n",
    ] {
        let cyclic_files = sources(&[
            ("src/lib.rs", "pub mod domain;\npub mod domain_outer;\n"),
            ("src/domain.rs", cyclic_fn),
            ("src/domain_outer.rs", "pub struct Order;\n"),
        ]);
        let cyclic_rep = check_sources(&cyclic_files, &policy);
        assert_eq!(
            cyclic_rep.outcome(),
            CheckOutcome::Incomplete,
            "expected Incomplete for `{cyclic_fn}`"
        );
        assert!(cyclic_rep.diagnostics().iter().any(|item| {
            item.error_kind() == Some(CheckErrorKind::Discovery)
                && item.message().contains("unresolved module reference")
        }));
    }
}

#[test]
fn unreduced_parent_traversal_checks_intermediate_components_and_unproven_origins() {
    let policy = standard_policy();

    // 1. Unprovable intermediate directory before `..` in memory (`check_sources`) returns Incomplete
    //    even if the lexically reduced target `src/outside.rs` exists in the source set.
    for lib_src in [
        "include!(\"link/../outside.rs\");\npub mod domain { pub struct Order; }\n",
        "#[path = \"link/../outside.rs\"] pub mod domain;\n",
    ] {
        let unprovable = sources(&[
            ("src/lib.rs", lib_src),
            ("src/outside.rs", "pub struct Decoy;\n"),
        ]);
        let rep = check_sources(&unprovable, &policy);
        assert_eq!(rep.outcome(), CheckOutcome::Incomplete, "{lib_src}");
        assert!(rep.diagnostics().iter().any(|item| {
            item.error_kind() == Some(CheckErrorKind::Discovery)
                && item.message().contains("cannot verify source path origin")
        }));
    }

    // In-memory inverse control: when `src/real_sub/peer.rs` proves `src/real_sub` is an in-tree
    // directory, `real_sub/../inside.rs` resolves cleanly to `src/inside.rs`.
    let mem_control = sources(&[
        (
            "src/lib.rs",
            "#[path = \"real_sub/../inside.rs\"] pub mod domain;\npub mod real_sub;\n",
        ),
        ("src/real_sub/mod.rs", "pub struct Peer;\n"),
        ("src/inside.rs", "pub struct Order;\n"),
    ]);
    let mem_control_rep = check_sources(&mem_control, &policy);
    assert_eq!(
        mem_control_rep.outcome(),
        CheckOutcome::Passed,
        "{:?}",
        mem_control_rep.diagnostics()
    );

    // 2. Filesystem disposable tree: missing intermediate directory or regular file before `..`
    //    cannot prove origin and returns Incomplete even when decoy `src/outside.rs` exists.
    let ws = TempWorkspace::new("unproven-parent");
    ws.write("src/outside.rs", "pub struct Decoy;\n");
    ws.write("src/not_dir.rs", "pub struct FileNotDir;\n");
    for lib_src in [
        "include!(\"missing_dir/../outside.rs\");\n",
        "#[path = \"missing_dir/../outside.rs\"] pub mod domain;\n",
        "#[path = \"not_dir.rs/../outside.rs\"] pub mod domain;\n",
    ] {
        ws.write("src/lib.rs", lib_src);
        let rep = check(ws.path(), &policy);
        assert_eq!(rep.outcome(), CheckOutcome::Incomplete, "{lib_src}");
        assert!(rep.diagnostics().iter().any(|item| {
            item.error_kind() == Some(CheckErrorKind::Discovery)
                && item.message().contains("cannot verify source path origin")
        }));
    }

    // Filesystem inverse control: real directory `src/real_sub` inside workspace allows
    // `real_sub/../inside.rs` for both `#[path]` and `include_str!`.
    let ws_ok = TempWorkspace::new("verified-parent-control");
    ws_ok.write("src/real_sub/marker.txt", "ok\n");
    ws_ok.write("src/inside.rs", "pub struct Order;\n");
    ws_ok.write(
        "src/lib.rs",
        "#[path = \"real_sub/../inside.rs\"] pub mod domain;\nconst _: &str = include_str!(\"real_sub/../inside.rs\");\n",
    );
    let ws_ok_rep = check(ws_ok.path(), &policy);
    assert_eq!(
        ws_ok_rep.outcome(),
        CheckOutcome::Passed,
        "{:?}",
        ws_ok_rep.diagnostics()
    );
}

#[cfg(unix)]
#[test]
fn symlink_followed_by_parent_dir_cannot_escape_root_while_in_root_symlink_control_passes() {
    use std::os::unix::fs::symlink;

    let policy = standard_policy();
    let outside = TempWorkspace::new("link-parent-outside");
    outside.write("sub/marker.txt", "ext\n");
    outside.write("outside.rs", "invalid rust syntax ((((\n");

    let ws = TempWorkspace::new("link-parent-ws");
    ws.write("src/outside.rs", "pub struct DecoyInsideWorkspace;\n");
    symlink(outside.path().join("sub"), ws.path().join("src/link")).unwrap();

    // 1. `link/../outside.rs` via `include!`, `#[path]` on external mod, and `#[path]` on inline mod
    //    must inspect `src/link` BEFORE reducing `..` and report Incomplete without reading outside.rs.
    for lib_src in [
        "include!(\"link/../outside.rs\");\npub mod domain { pub struct Order; }\n",
        "#[path = \"link/../outside.rs\"] pub mod domain;\n",
        "#[path = \"link\"] pub mod domain { #[path = \"../outside.rs\"] pub mod child; }\n",
        "#[path = \"link/..\"] pub mod domain { pub mod outside; }\n",
    ] {
        ws.write("src/lib.rs", lib_src);
        let rep = check(ws.path(), &policy);
        assert_eq!(rep.outcome(), CheckOutcome::Incomplete, "{lib_src}");
        assert!(rep.diagnostics().iter().any(|item| {
            item.error_kind() == Some(CheckErrorKind::Discovery)
                && item
                    .message()
                    .contains("source symlink escapes the scan root")
        }));
    }

    // 2. Relative symlink pointing to scan root (`src/deep/root_link -> ../..`) followed by
    //    `../outside.rs` climbs out of scan root after symlink resolution and must return Incomplete.
    let ws_bounce = TempWorkspace::new("link-bounce-ws");
    ws_bounce.write("src/lib.rs", "pub mod deep;\n");
    ws_bounce.write(
        "src/deep/mod.rs",
        "include!(\"root_link/../outside.rs\");\n",
    );
    symlink(
        Path::new("../.."),
        ws_bounce.path().join("src/deep/root_link"),
    )
    .unwrap();
    let bounce_rep = check(ws_bounce.path(), &policy);
    assert_eq!(bounce_rep.outcome(), CheckOutcome::Incomplete);
    assert!(bounce_rep.diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::Discovery)
            && item
                .message()
                .contains("source symlink escapes the scan root")
    }));

    // 3. Inverse control: symlink whose target and subsequent `..` stay strictly inside the scan
    //    root (`src/inner_link -> real_sub`, `inner_link/../inside.rs` -> `src/inside.rs`) passes
    //    when clean and blocks when `src/inside.rs` violates layer direction.
    let ws_in_root = TempWorkspace::new("link-in-root-control");
    ws_in_root.write("src/real_sub/keep.txt", "in-root\n");
    ws_in_root.write("src/inside.rs", "pub struct Order;\n");
    ws_in_root.write("src/infra.rs", "pub struct Db;\n");
    ws_in_root.write(
        "src/lib.rs",
        "#[path = \"inner_link/../inside.rs\"] pub mod domain;\npub mod infra;\nconst _: &str = include_str!(\"inner_link/../inside.rs\");\n",
    );
    symlink(
        Path::new("real_sub"),
        ws_in_root.path().join("src/inner_link"),
    )
    .unwrap();

    let clean_in_root = check(ws_in_root.path(), &policy);
    assert_eq!(
        clean_in_root.outcome(),
        CheckOutcome::Passed,
        "{:?}",
        clean_in_root.diagnostics()
    );

    ws_in_root.write(
        "src/inside.rs",
        "use crate::infra::Db;\npub fn bad(_: Db) {}\n",
    );
    let viol_in_root = check(ws_in_root.path(), &policy);
    assert_eq!(viol_in_root.outcome(), CheckOutcome::Violation);
    assert_eq!(viol_in_root.diagnostics().len(), 1);
}

#[test]
fn function_local_module_reexports_resolve_edges_and_incomplete_targets_with_inverse_controls() {
    let policy = LayerPolicy::new()
        .with_layer("domain", ["domain"], Vec::<&str>::new())
        .with_layer("infra", ["infra", "outer::inner::infra"], ["domain"]);

    // 1. Reviewer example (`mod domain { fn run() { mod local { pub use crate::infra::Db; } let _ = local::Db; } }`)
    //    plus unlayered facade named/glob re-exports, local alias chaining, nested block modules,
    //    and `#[path]` block modules all resolve the forbidden `domain -> infra` edge.
    for lib_src in [
        concat!(
            "mod domain { fn run() { mod local { pub use crate::infra::Db; } let _ = local::Db; } }\n",
            "pub mod infra { pub struct Db; }\n",
        ),
        concat!(
            "pub mod facade { pub use crate::infra::Db; }\n",
            "pub mod infra { pub struct Db; }\n",
            "mod domain { fn run() { mod local { pub use crate::facade as f; } let _ = local::f::Db; } }\n",
        ),
        concat!(
            "pub mod facade { pub use crate::infra::Db; }\n",
            "pub mod infra { pub struct Db; }\n",
            "mod domain { fn run() { mod local { pub use crate::facade::*; } let _ = local::Db; } }\n",
        ),
        concat!(
            "pub mod facade { pub use crate::infra::Db; }\n",
            "pub mod infra { pub struct Db; }\n",
            "mod domain {\n",
            "    fn run() {\n",
            "        mod local { pub mod sub { pub use crate::facade::Db; } }\n",
            "        use local::sub as s;\n",
            "        let _ = s::Db;\n",
            "    }\n",
            "}\n",
        ),
        concat!(
            "pub mod facade { pub use crate::infra::Db; }\n",
            "pub mod infra { pub struct Db; }\n",
            "mod domain {\n",
            "    fn run() {\n",
            "        mod local { pub use crate::facade::Db; }\n",
            "        use local::Db;\n",
            "        let _ = Db;\n",
            "    }\n",
            "}\n",
        ),
    ] {
        let files = sources(&[("src/lib.rs", lib_src)]);
        let rep = check_sources(&files, &policy);
        assert_eq!(
            rep.outcome(),
            CheckOutcome::Violation,
            "expected violation for `{lib_src}`, got {:?}",
            rep.diagnostics()
        );
        assert!(
            rep.diagnostics()
                .iter()
                .any(|item| item.message().contains("crate::infra"))
        );
    }

    let pathed_block_mod = sources(&[
        ("src/lib.rs", "pub mod domain;\npub mod infra;\n"),
        (
            "src/domain.rs",
            "pub fn run() { #[path = \"local_impl.rs\"] mod local; let _ = local::Db; }\n",
        ),
        ("src/local_impl.rs", "pub use crate::infra::Db;\n"),
        ("src/infra.rs", "pub struct Db;\n"),
    ]);
    let pathed_rep = check_sources(&pathed_block_mod, &policy);
    assert_eq!(pathed_rep.outcome(), CheckOutcome::Violation);
    assert!(
        pathed_rep
            .diagnostics()
            .iter()
            .any(|item| item.message().contains("crate::infra"))
    );

    // 2. Unprovable mandatory targets inside block-declared modules fail closed as Incomplete.
    let unresolved_reexport = sources(&[(
        "src/lib.rs",
        concat!(
            "pub mod facade {}\n",
            "mod domain { fn run() { mod local { pub use crate::facade::Missing; } let _ = local::Missing; } }\n",
        ),
    )]);
    let unresolved_rep = check_sources(&unresolved_reexport, &policy);
    assert_eq!(unresolved_rep.outcome(), CheckOutcome::Incomplete);
    assert!(unresolved_rep.diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::Discovery)
            && item.message().contains("unresolved module reference")
    }));

    let unpathed_file_mod_in_block = sources(&[
        ("src/lib.rs", "pub mod domain;\n"),
        (
            "src/domain.rs",
            "pub fn run() { mod local; let _ = local::Safe; }\n",
        ),
        ("src/domain/local.rs", "pub struct Safe;\n"),
        ("src/local.rs", "pub struct Safe;\n"),
    ]);
    let unpathed_rep = check_sources(&unpathed_file_mod_in_block, &policy);
    assert_eq!(unpathed_rep.outcome(), CheckOutcome::Incomplete);
    assert!(unpathed_rep.diagnostics().iter().any(|item| {
        item.error_kind() == Some(CheckErrorKind::Discovery)
            && item
                .message()
                .contains("cannot declare file module `local` inside a block without `#[path]`")
    }));

    // 3. Inverse controls: clean block modules, duplicate `mod local` names across sibling
    //    functions, block `mod local` shadowing an outer unlayered facade alias, and non-leakage
    //    to sibling functions all pass cleanly.
    let inverse_control = sources(&[(
        "src/lib.rs",
        concat!(
            "pub mod outer { pub mod inner { pub mod infra { pub struct Db; } } }\n",
            "pub mod infra { pub struct Db; }\n",
            "mod domain {\n",
            "    use crate::outer as local;\n",
            "    pub struct Shared;\n",
            "    fn clean_a() {\n",
            "        mod local {\n",
            "            pub struct Safe;\n",
            "            pub mod inner { pub mod infra { pub struct SafeNested; } }\n",
            "            pub fn check(_: super::Shared) {}\n",
            "        }\n",
            "        let _ = local::Safe;\n",
            "        let _ = local::inner::infra::SafeNested;\n",
            "        local::check(Shared);\n",
            "    }\n",
            "    fn clean_b() {\n",
            "        mod local { pub struct OtherSafe; }\n",
            "        let _ = local::OtherSafe;\n",
            "    }\n",
            "    fn sibling_isolation(_: scoped_mod::ExternalType) {}\n",
            "    fn defines_scoped() {\n",
            "        mod scoped_mod { pub struct OnlyHere; }\n",
            "        let _ = scoped_mod::OnlyHere;\n",
            "    }\n",
            "}\n",
        ),
    )]);
    let control_rep = check_sources(&inverse_control, &policy);
    assert_eq!(
        control_rep.outcome(),
        CheckOutcome::Passed,
        "{:?}",
        control_rep.diagnostics()
    );
}

#[cfg(unix)]
#[test]
fn absolute_symlink_destination_verifies_missing_or_external_components_before_parent_dir() {
    use std::os::unix::fs::symlink;

    let policy = standard_policy();

    // 1. Synthetic disposable workspace where `src/link` targets the absolute path
    //    `<root>/src/missing/../real_sub` with `missing` absent (and `not_dir.rs/../real_sub`
    //    with a regular file before `..`). Must fail closed as Incomplete before reducing
    //    `missing/..` or `link/../inside.rs`.
    let ws = TempWorkspace::new("abs-link-missing-parent");
    ws.write("src/real_sub/keep.txt", "ok\n");
    ws.write("src/inside.rs", "pub struct Order;\n");
    ws.write("src/not_dir.rs", "pub struct NotDir;\n");
    symlink(
        ws.path().join("src/missing/../real_sub"),
        ws.path().join("src/link"),
    )
    .unwrap();
    symlink(
        ws.path().join("src/not_dir.rs/../real_sub"),
        ws.path().join("src/file_link"),
    )
    .unwrap();

    for lib_src in [
        "include!(\"link/../inside.rs\");\npub mod domain { pub struct Order; }\n",
        "#[path = \"link/../inside.rs\"] pub mod domain;\n",
        "#[path = \"file_link/../inside.rs\"] pub mod domain;\n",
    ] {
        ws.write("src/lib.rs", lib_src);
        let rep = check(ws.path(), &policy);
        assert_eq!(rep.outcome(), CheckOutcome::Incomplete, "{lib_src}");
        assert!(rep.diagnostics().iter().any(|item| {
            item.error_kind() == Some(CheckErrorKind::Discovery)
                && item.message().contains("cannot resolve source symlink")
        }));
    }

    // 2. External symlinks must never be followed, even if an external symlink bounces back
    //    into `<root>/src/real_sub`.
    let outside = TempWorkspace::new("abs-link-external-bounce");
    symlink(
        ws.path().join("src/real_sub"),
        outside.path().join("bounce_back"),
    )
    .unwrap();
    symlink(
        outside.path().join("bounce_back"),
        ws.path().join("src/ext_bounce"),
    )
    .unwrap();
    for lib_src in [
        "include!(\"ext_bounce/../inside.rs\");\n",
        "#[path = \"ext_bounce/../inside.rs\"] pub mod domain;\n",
    ] {
        ws.write("src/lib.rs", lib_src);
        let rep = check(ws.path(), &policy);
        assert_eq!(rep.outcome(), CheckOutcome::Incomplete, "{lib_src}");
        assert!(rep.diagnostics().iter().any(|item| {
            item.error_kind() == Some(CheckErrorKind::Discovery)
                && item
                    .message()
                    .contains("source symlink escapes the scan root")
        }));
    }

    // 3. Inverse control: when `<root>/src/existing_dir` is a real directory inside the scan root,
    //    `<root>/src/existing_dir/../real_sub` followed by `good_link/../inside.rs` passes when
    //    clean and reports Violation when `src/inside.rs` violates layer direction.
    let ws_ok = TempWorkspace::new("abs-link-verified-control");
    ws_ok.write("src/existing_dir/keep.txt", "ok\n");
    ws_ok.write("src/real_sub/keep.txt", "ok\n");
    ws_ok.write("src/inside.rs", "pub struct Order;\n");
    ws_ok.write("src/infra.rs", "pub struct Db;\n");
    ws_ok.write(
        "src/lib.rs",
        "#[path = \"good_link/../inside.rs\"] pub mod domain;\npub mod infra;\nconst _: &str = include_str!(\"good_link/../inside.rs\");\n",
    );
    symlink(
        ws_ok.path().join("src/existing_dir/../real_sub"),
        ws_ok.path().join("src/good_link"),
    )
    .unwrap();

    let clean_rep = check(ws_ok.path(), &policy);
    assert_eq!(
        clean_rep.outcome(),
        CheckOutcome::Passed,
        "{:?}",
        clean_rep.diagnostics()
    );

    ws_ok.write(
        "src/inside.rs",
        "use crate::infra::Db;\npub fn bad(_: Db) {}\n",
    );
    let viol_rep = check(ws_ok.path(), &policy);
    assert_eq!(viol_rep.outcome(), CheckOutcome::Violation);
    assert_eq!(viol_rep.diagnostics().len(), 1);
}

#[test]
fn local_glob_and_explicit_alias_imports_compare_forbidden_allowed_incomplete_and_external_cases() {
    let profile = ProjectProfile::new()
        .with_rule(RULE_ID, RuleState::Blocking)
        .with_setting(RULE_ID, "layers", "domain=domain;infra=outer::infra");
    let registry = RuleRegistry::builtin();
    let plan =
        crate::check::profiles::resolve(&registry, &profile, &InvocationOverrides::new()).unwrap();
    let policy =
        LayerPolicy::from_effective_rule(plan.rule(RULE_ID).expect("rule present")).unwrap();

    // 1. Compare `use local::*;` and explicit `use local::o;` side-by-side on the forbidden target
    //    `o::infra::Db` when `infra` only covers `outer::infra` (both block-scoped and module-level).
    for import_stmt in ["use local::*;", "use local::o;"] {
        let forbidden_src = format!(
            concat!(
                "pub mod outer {{ pub mod infra {{ pub struct Db; }} pub mod allowed {{ pub struct Order; }} }}\n",
                "mod domain {{\n",
                "    fn run() {{\n",
                "        mod local {{ pub use crate::outer as o; }}\n",
                "        {import_stmt}\n",
                "        let _ = o::infra::Db;\n",
                "    }}\n",
                "}}\n",
            ),
            import_stmt = import_stmt
        );
        let forbidden_rep = check_sources(&sources(&[("src/lib.rs", &forbidden_src)]), &policy);
        assert_eq!(
            forbidden_rep.outcome(),
            CheckOutcome::Violation,
            "expected Violation for `{import_stmt}`, got {:?}",
            forbidden_rep.diagnostics()
        );
        assert!(forbidden_rep.diagnostics().iter().any(|item| {
            item.message().contains("`domain` -> `infra`")
                && item.message().contains("crate::outer::infra")
        }));

        // Same alias `o` pointing to permitted target `o::allowed::Order` passes for both forms.
        let allowed_src = format!(
            concat!(
                "pub mod outer {{ pub mod infra {{ pub struct Db; }} pub mod allowed {{ pub struct Order; }} }}\n",
                "mod domain {{\n",
                "    fn run() {{\n",
                "        mod local {{ pub use crate::outer as o; }}\n",
                "        {import_stmt}\n",
                "        let _ = o::allowed::Order;\n",
                "    }}\n",
                "}}\n",
            ),
            import_stmt = import_stmt
        );
        let allowed_rep = check_sources(&sources(&[("src/lib.rs", &allowed_src)]), &policy);
        assert_eq!(
            allowed_rep.outcome(),
            CheckOutcome::Passed,
            "expected Passed for `{import_stmt}`, got {:?}",
            allowed_rep.diagnostics()
        );

        // Mandatory missing target under `o` (`o::missing::Db`) reports Incomplete for both forms.
        let missing_src = format!(
            concat!(
                "pub mod outer {{ pub mod infra {{ pub struct Db; }} }}\n",
                "mod domain {{\n",
                "    fn run() {{\n",
                "        mod local {{ pub use crate::outer as o; }}\n",
                "        {import_stmt}\n",
                "        let _ = o::missing::Db;\n",
                "    }}\n",
                "}}\n",
            ),
            import_stmt = import_stmt
        );
        let missing_rep = check_sources(&sources(&[("src/lib.rs", &missing_src)]), &policy);
        assert_eq!(
            missing_rep.outcome(),
            CheckOutcome::Incomplete,
            "expected Incomplete for `{import_stmt}`, got {:?}",
            missing_rep.diagnostics()
        );
        assert!(missing_rep.diagnostics().iter().any(|item| {
            item.error_kind() == Some(CheckErrorKind::Discovery)
                && item.message().contains("unresolved module reference")
        }));
    }

    // Chained alias after local glob (`use local::*; use o::infra as inf; let _ = inf::Db;`)
    // and inner glob shadowing an outer allowed explicit `use crate::safe_outer as o;` also block.
    for extra_violation in [
        concat!(
            "pub mod outer { pub mod infra { pub struct Db; } }\n",
            "mod domain {\n",
            "    fn run() {\n",
            "        mod local { pub use crate::outer as o; }\n",
            "        use local::*;\n",
            "        use o::infra as inf;\n",
            "        let _ = inf::Db;\n",
            "    }\n",
            "}\n",
        ),
        concat!(
            "pub mod safe_outer { pub mod infra { pub struct Safe; } }\n",
            "pub mod outer { pub mod infra { pub struct Db; } }\n",
            "mod domain {\n",
            "    use crate::safe_outer as o;\n",
            "    fn run() {\n",
            "        mod local { pub use crate::outer as o; }\n",
            "        use local::*;\n",
            "        let _ = o::infra::Db;\n",
            "    }\n",
            "}\n",
        ),
    ] {
        let rep = check_sources(&sources(&[("src/lib.rs", extra_violation)]), &policy);
        assert_eq!(
            rep.outcome(),
            CheckOutcome::Violation,
            "expected Violation for `{extra_violation}`, got {:?}",
            rep.diagnostics()
        );
    }

    // 2. Proven external names pass cleanly alongside closed local globs, `::`-qualified external
    //    re-exports, and `::`-anchored external paths even when an open external glob is in scope.
    let proven_external_controls = sources(&[(
        "src/lib.rs",
        concat!(
            "pub mod outer { pub mod infra { pub struct Db; } pub mod allowed { pub struct Order; } }\n",
            "mod domain {\n",
            "    fn closed_glob_with_external() {\n",
            "        mod local { pub use crate::outer as o; }\n",
            "        enum Mode { Fast, Safe }\n",
            "        use local::*;\n",
            "        use Mode::*;\n",
            "        let _ = Fast;\n",
            "        let _ = Safe;\n",
            "        let _ = o::allowed::Order;\n",
            "        let _ = serde::de::IgnoredAny;\n",
            "        let _ = ::o::infra::ExternalDb;\n",
            "    }\n",
            "    fn proven_external_reexport_glob_and_explicit() {\n",
            "        mod ext_wrap { pub use ::serde::de as o; }\n",
            "        {\n",
            "            use ext_wrap::*;\n",
            "            let _ = o::IgnoredAny;\n",
            "        }\n",
            "        {\n",
            "            use ext_wrap::o;\n",
            "            let _ = o::IgnoredAny;\n",
            "        }\n",
            "    }\n",
            "    fn open_glob_with_proven_leading_colon_externals() {\n",
            "        use ext_prelude::*;\n",
            "        use ::serde as s;\n",
            "        let _ = ::ext_crate::infra::Db;\n",
            "        let _ = s::de::IgnoredAny;\n",
            "    }\n",
            "}\n",
        ),
    )]);
    let proven_rep = check_sources(&proven_external_controls, &policy);
    assert_eq!(
        proven_rep.outcome(),
        CheckOutcome::Passed,
        "{:?}",
        proven_rep.diagnostics()
    );

    // 3. Uncertain unqualified names under an open/external glob, ambiguous local globs, or cyclic
    //    globs cannot be proven external and fail closed as Incomplete.
    for uncertain_src in [
        concat!(
            "pub mod outer { pub mod infra { pub struct Db; } }\n",
            "mod domain {\n",
            "    fn run() {\n",
            "        use ext_prelude::*;\n",
            "        let _ = o::infra::Db;\n",
            "    }\n",
            "}\n",
        ),
        concat!(
            "pub mod outer { pub mod infra { pub struct Db; } }\n",
            "mod domain {\n",
            "    fn run() {\n",
            "        mod local { pub use ext_prelude::*; }\n",
            "        use local::*;\n",
            "        let _ = o::infra::Db;\n",
            "    }\n",
            "}\n",
        ),
        concat!(
            "pub mod outer_a { pub mod allowed { pub struct Order; } }\n",
            "pub mod outer_b { pub mod allowed { pub struct Order; } }\n",
            "mod domain {\n",
            "    fn run() {\n",
            "        mod l1 { pub use crate::outer_a as o; }\n",
            "        mod l2 { pub use crate::outer_b as o; }\n",
            "        use l1::*;\n",
            "        use l2::*;\n",
            "        let _ = o::allowed::Order;\n",
            "    }\n",
            "}\n",
        ),
        concat!(
            "pub mod g1 { pub use crate::g2::*; }\n",
            "pub mod g2 { pub use crate::g1::*; }\n",
            "mod domain {\n",
            "    use crate::g1::*;\n",
            "    fn run() {\n",
            "        let _ = o::infra::Db;\n",
            "    }\n",
            "}\n",
        ),
    ] {
        let uncertain_rep = check_sources(&sources(&[("src/lib.rs", uncertain_src)]), &policy);
        assert_eq!(
            uncertain_rep.outcome(),
            CheckOutcome::Incomplete,
            "expected Incomplete for `{uncertain_src}`, got {:?}",
            uncertain_rep.diagnostics()
        );
        assert!(uncertain_rep.diagnostics().iter().any(|item| {
            item.error_kind() == Some(CheckErrorKind::Discovery)
                && item.message().contains("unresolved module reference")
        }));
    }
}

#[test]
fn local_multi_glob_reexport_preserves_distinct_origins_as_incomplete_and_allows_same_origin() {
    let policy = LayerPolicy::new()
        .with_layer("domain", ["domain"], Vec::<&str>::new())
        .with_layer("infra", ["b::o", "forbidden_shared::o"], ["domain"]);

    // 1. Distinct origins (`crate::a::o` vs `crate::b::o`) re-exported through `local` via
    //    `pub use crate::a::*; pub use crate::b::*;` must report Incomplete for BOTH
    //    `use local::*;` and `use local::o;` (as well as `local::o::Order` and distinct named
    //    re-exports `pub use crate::x as o` vs `pub use crate::y as o`).
    for import_stmt in ["use local::*;", "use local::o;"] {
        let distinct_submods = format!(
            concat!(
                "pub mod a {{ pub mod o {{ pub struct Order; }} }}\n",
                "pub mod b {{ pub mod o {{ pub struct Order; }} }}\n",
                "mod domain {{\n",
                "    fn run() {{\n",
                "        mod local {{ pub use crate::a::*; pub use crate::b::*; }}\n",
                "        {import_stmt}\n",
                "        let _ = o::Order;\n",
                "    }}\n",
                "}}\n",
            ),
            import_stmt = import_stmt,
        );
        let rep = check_sources(&sources(&[("src/lib.rs", &distinct_submods)]), &policy);
        assert_eq!(
            rep.outcome(),
            CheckOutcome::Incomplete,
            "expected Incomplete for distinct glob origins with `{import_stmt}`, got {:?}",
            rep.diagnostics()
        );
        assert!(rep.diagnostics().iter().any(|item| {
            item.error_kind() == Some(CheckErrorKind::Discovery)
                && item.message().contains("unresolved module reference")
        }));

        let distinct_named_aliases = format!(
            concat!(
                "pub mod x {{ pub struct Order; }}\n",
                "pub mod y {{ pub struct Order; }}\n",
                "pub mod a {{ pub use crate::x as o; }}\n",
                "pub mod b {{ pub use crate::y as o; }}\n",
                "mod domain {{\n",
                "    fn run() {{\n",
                "        mod local {{ pub use crate::a::*; pub use crate::b::*; }}\n",
                "        {import_stmt}\n",
                "        let _ = o::Order;\n",
                "    }}\n",
                "}}\n",
            ),
            import_stmt = import_stmt,
        );
        let alias_rep = check_sources(
            &sources(&[("src/lib.rs", &distinct_named_aliases)]),
            &policy,
        );
        assert_eq!(
            alias_rep.outcome(),
            CheckOutcome::Incomplete,
            "expected Incomplete for distinct aliased origins with `{import_stmt}`, got {:?}",
            alias_rep.diagnostics()
        );
    }

    // 2. Same-origin permitted control: when `crate::a` and `crate::b` both re-export the exact
    //    same permitted `crate::shared::o` (via glob or named re-export), BOTH `use local::*;` and
    //    `use local::o;` (plus sibling `use l1::*; use l2::*;`) converge to one origin and Pass.
    for (a_reexport, b_reexport) in [
        ("pub use crate::shared::*;", "pub use crate::shared::*;"),
        ("pub use crate::shared::o;", "pub use crate::shared::o;"),
    ] {
        for import_stmt in ["use local::*;", "use local::o;"] {
            let same_origin_allowed = format!(
                concat!(
                    "pub mod shared {{ pub mod o {{ pub struct Order; }} }}\n",
                    "pub mod a {{ {a_reexport} }}\n",
                    "pub mod b {{ {b_reexport} }}\n",
                    "mod domain {{\n",
                    "    fn run() {{\n",
                    "        mod local {{ pub use crate::a::*; pub use crate::b::*; }}\n",
                    "        {import_stmt}\n",
                    "        let _ = o::Order;\n",
                    "    }}\n",
                    "}}\n",
                ),
                a_reexport = a_reexport,
                b_reexport = b_reexport,
                import_stmt = import_stmt,
            );
            let rep = check_sources(&sources(&[("src/lib.rs", &same_origin_allowed)]), &policy);
            assert_eq!(
                rep.outcome(),
                CheckOutcome::Passed,
                "expected Passed for same-origin `{import_stmt}` ({a_reexport}), got {:?}",
                rep.diagnostics()
            );
        }
    }

    let two_globs_same_origin = sources(&[(
        "src/lib.rs",
        concat!(
            "pub mod shared { pub mod o { pub struct Order; } }\n",
            "mod domain {\n",
            "    fn run() {\n",
            "        mod l1 { pub use crate::shared::o; }\n",
            "        mod l2 { pub use crate::shared::o; }\n",
            "        use l1::*;\n",
            "        use l2::*;\n",
            "        let _ = o::Order;\n",
            "    }\n",
            "}\n",
        ),
    )]);
    let two_globs_rep = check_sources(&two_globs_same_origin, &policy);
    assert_eq!(
        two_globs_rep.outcome(),
        CheckOutcome::Passed,
        "{:?}",
        two_globs_rep.diagnostics()
    );

    // 3. Same-origin forbidden control: when `crate::a` and `crate::b` both re-export the same
    //    forbidden `crate::forbidden_shared::o`, BOTH `use local::*;` and `use local::o;` block
    //    with Violation (`domain -> infra`).
    for import_stmt in ["use local::*;", "use local::o;"] {
        let same_origin_forbidden = format!(
            concat!(
                "pub mod forbidden_shared {{ pub mod o {{ pub struct Order; }} }}\n",
                "pub mod a {{ pub use crate::forbidden_shared::*; }}\n",
                "pub mod b {{ pub use crate::forbidden_shared::*; }}\n",
                "mod domain {{\n",
                "    fn run() {{\n",
                "        mod local {{ pub use crate::a::*; pub use crate::b::*; }}\n",
                "        {import_stmt}\n",
                "        let _ = o::Order;\n",
                "    }}\n",
                "}}\n",
            ),
            import_stmt = import_stmt,
        );
        let rep = check_sources(&sources(&[("src/lib.rs", &same_origin_forbidden)]), &policy);
        assert_eq!(
            rep.outcome(),
            CheckOutcome::Violation,
            "expected Violation for same-origin forbidden `{import_stmt}`, got {:?}",
            rep.diagnostics()
        );
        assert!(rep.diagnostics().iter().any(|item| {
            item.message().contains("`domain` -> `infra`")
                && item.message().contains("crate::forbidden_shared::o")
        }));
    }
}
