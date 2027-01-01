// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{
    LayerPolicy, RULE_DESCRIPTOR, RULE_ID, check, check_sources, check_with_profile, register,
};
use crate::check::profiles::{
    InvocationOverrides, ProjectProfile, RuleRegistry, RuleState, TEST_CONDITIONAL_ASSERTION_ID,
};
use crate::check::{CheckErrorKind, CheckOutcome};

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
    let files = sources(&[
        (
            "src/lib.rs",
            "pub mod domain;\npub mod facade;\npub mod infra;\n",
        ),
        (
            "src/facade.rs",
            "pub use crate::infra as backend;\npub use crate::infra::Db as SharedDb;\n",
        ),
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
    assert_eq!(finding.location().path(), Path::new("src/domain.rs"));
    assert_eq!(finding.location().position(), Some((1, 1)));
    assert!(finding.message().contains("src/domain.rs:1:1"));
    assert!(finding.message().contains("src/facade.rs:2:5"));
    assert!(finding.message().contains("crate::domain"));
    assert!(finding.message().contains("crate::facade"));
    assert!(finding.message().contains("crate::infra"));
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
            "pub mod domain;\npub mod facade_a;\npub mod facade_b;\npub mod infra;\n",
        ),
        (
            "src/facade_a.rs",
            "pub use crate::facade_b::Bridge;\npub use crate::infra::Db;\n",
        ),
        ("src/facade_b.rs", "pub use crate::facade_a::Bridge;\n"),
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

    let mut registry = RuleRegistry::builtin();
    register(&mut registry).unwrap();
    assert_eq!(registry.rule(RULE_ID), Some(&RULE_DESCRIPTOR));
    assert!(register(&mut registry).is_err());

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

    let mut registry = RuleRegistry::builtin();
    register(&mut registry).unwrap();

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
    assert!(incomplete.diagnostics().iter().any(|item| {
        item.rule() == RULE_ID
            && item.error_kind() == Some(CheckErrorKind::Discovery)
            && item.message().contains("layer policy is required")
    }));
}
