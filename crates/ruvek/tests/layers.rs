// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "check")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use ruvek::check::layers::{
    LayerPolicy, LayersRuleModule, RULE_DESCRIPTOR, RULE_ID, check, check_with_profile,
    evaluate_effective_snapshot, evaluate_snapshot,
};
use ruvek::check::profiles::{
    AnalysisSnapshot, InvocationOverrides as RuleInvocationOverrides, PlanCache, ProjectProfile,
    RuleEvaluation, RuleRegistry, RuleState, TEST_CONDITIONAL_ASSERTION_ID, check_project,
    check_project_roots, check_roots_with_profile,
};
use ruvek::check::{CheckErrorKind, CheckOutcome};
use ruvek::sdk::init::InvocationOverrides as ConfigInvocationOverrides;

struct TempProject(PathBuf);

impl TempProject {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let temp = std::env::temp_dir().canonicalize().unwrap();
        loop {
            let path = temp.join(format!(
                "ruvek-layers-it-{tag}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("could not create project: {error}"),
            }
        }
    }

    fn write(&self, path: &str, content: impl AsRef<[u8]>) {
        let full = self.0.join(path);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, content).unwrap();
    }

    fn run_cli(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ruvek"))
            .arg("check")
            .args(args)
            .current_dir(&self.0)
            .output()
            .unwrap()
    }
}

impl Drop for TempProject {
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

#[test]
fn cli_and_sdk_enforce_declared_ruvek_toml_layer_policy_and_controls() {
    let project = TempProject::new("cli-toml");
    project.write(
        "src/lib.rs",
        "pub mod domain;\npub mod facade;\npub mod infra;\n",
    );
    project.write("src/infra.rs", "pub struct Db;\n");
    project.write("src/facade.rs", "pub use crate::infra::Db as SharedDb;\n");
    project.write(
        "src/domain.rs",
        "use crate::facade::SharedDb;\npub fn load(_: SharedDb) {}\n",
    );

    // 1. Without configured layers, --rule arch-layer-direction=blocking exits 2 without reading sources.
    let missing_policy = project.run_cli(&["--rule", "arch-layer-direction=blocking", "--json"]);
    assert_eq!(missing_policy.status.code(), Some(2), "{missing_policy:?}");
    let missing_stdout = std::str::from_utf8(&missing_policy.stdout).unwrap();
    assert!(missing_stdout.contains("\"outcome\":\"incomplete\""));
    assert!(missing_stdout.contains("layer policy is required"));
    assert!(missing_stdout.contains("\"selected\":0"));

    // 2. Declare [rules.arch-layer-direction] in ruvek.toml: both CLI and SDK catch the re-export violation.
    project.write(
        "ruvek.toml",
        r#"version = 1
preset = "recommended"

[rules.arch-layer-direction]
state = "blocking"
layers = "domain=domain;infra=infra->domain;app=app->domain,infra"
"#,
    );

    let cli_violation = project.run_cli(&["--json"]);
    assert_eq!(cli_violation.status.code(), Some(1), "{cli_violation:?}");
    let cli_json = std::str::from_utf8(&cli_violation.stdout).unwrap();
    assert!(cli_json.contains("\"outcome\":\"violation\""));
    assert!(cli_json.contains("\"rule\":\"arch-layer-direction\""));
    assert!(cli_json.contains("src/domain.rs:1:1"));
    assert!(cli_json.contains("src/facade.rs:1:5"));

    let sdk_violation = check_project(
        &project.0,
        &ConfigInvocationOverrides::new(),
        &ProjectProfile::new(),
        &RuleInvocationOverrides::new(),
    )
    .unwrap();
    assert_eq!(sdk_violation.exit_code(), 1);
    assert_eq!(sdk_violation.report().outcome(), CheckOutcome::Violation);
    assert_eq!(sdk_violation.report().coverage().examined(), 4);

    // 3. Control: adding an exact scoped exception passes in both CLI (with accurate summary) and SDK.
    project.write(
        "ruvek.toml",
        r#"version = 1
preset = "recommended"

[rules.arch-layer-direction]
state = "blocking"
layers = "domain=domain;infra=infra->domain;app=app->domain,infra"
exceptions = "domain->infra|approved migration"
"#,
    );

    let cli_exempt = project.run_cli(&["--rule", "test-conditional-assertion=off"]);
    assert_eq!(cli_exempt.status.code(), Some(0), "{cli_exempt:?}");
    assert_eq!(
        std::str::from_utf8(&cli_exempt.stdout).unwrap(),
        "passed [arch-layer-direction] — examined 4 Rust source file(s)\n"
    );

    let sdk_exempt = check_project(
        &project.0,
        &ConfigInvocationOverrides::new(),
        &ProjectProfile::new(),
        &RuleInvocationOverrides::new(),
    )
    .unwrap();
    assert_eq!(sdk_exempt.exit_code(), 0);
    assert_eq!(sdk_exempt.report().outcome(), CheckOutcome::Passed);

    // 4. Disabling all rules skips discovery even when a malformed file is present.
    project.write("src/broken.rs", "fn broken(\n");
    let all_off = project.run_cli(&[
        "--rule",
        "test-conditional-assertion=off",
        "--rule",
        "arch-layer-direction=off",
        "--json",
    ]);
    assert_eq!(all_off.status.code(), Some(0), "{all_off:?}");
    let all_off_stdout = std::str::from_utf8(&all_off.stdout).unwrap();
    assert!(all_off_stdout.contains("\"outcome\":\"passed\""));
    assert!(all_off_stdout.contains("\"selected\":0"));
}

#[test]
fn sdk_supports_module_registration_project_config_and_reexport_verification() {
    let project = TempProject::new("sdk");
    project.write(
        "ruvek.toml",
        "version = 1\npreset = \"recommended\"\n\n[rules]\narch-layer-direction = \"off\"\n",
    );
    project.write(
        "src/lib.rs",
        "pub mod domain;\npub mod facade;\npub mod infra;\n",
    );
    project.write("src/infra.rs", "pub struct Db;\n");
    project.write("src/facade.rs", "pub use crate::infra::Db as SharedDb;\n");
    project.write(
        "src/domain.rs",
        "use crate::facade::SharedDb;\npub fn load(_: SharedDb) {}\n",
    );

    // Module registration works on a fresh registry.
    let mut custom_registry = RuleRegistry::new();
    custom_registry.register_module(&LayersRuleModule).unwrap();
    assert_eq!(custom_registry.rule(RULE_ID), Some(&RULE_DESCRIPTOR));

    // Shared SDK check_project honors ruvek.toml setting arch-layer-direction = "off".
    let off_outcome = check_project(
        &project.0,
        &ConfigInvocationOverrides::new(),
        &ProjectProfile::new(),
        &RuleInvocationOverrides::new(),
    )
    .unwrap();
    assert_eq!(off_outcome.exit_code(), 0);
    assert!(off_outcome.plan().rule(RULE_ID).unwrap().is_off());

    // SDK check_with_profile runs unified discovery and reports the shortest re-export path.
    let registry = RuleRegistry::builtin();
    let blocking = ProjectProfile::new().with_rule(RULE_ID, RuleState::Blocking);
    let (_, report) = check_with_profile(
        &project.0,
        &registry,
        &blocking,
        &RuleInvocationOverrides::new(),
        Some(&standard_policy()),
    )
    .unwrap();
    let report = report.unwrap();
    assert_eq!(report.outcome(), CheckOutcome::Violation);
    assert_eq!(report.coverage().examined(), 4);
    let [finding] = report.diagnostics() else {
        panic!("expected one finding, got {:?}", report.diagnostics());
    };
    assert_eq!(finding.rule(), RULE_ID);
    assert_eq!(finding.location().path(), Path::new("src/domain.rs"));
    assert!(finding.message().contains("src/domain.rs:1:1"));
    assert!(finding.message().contains("src/facade.rs:1:5"));
}

#[test]
fn sdk_plan_cache_invalidates_when_exception_removed_and_refuses_unverified_external_reads() {
    let project = TempProject::new("sdk-cache");
    project.write("src/lib.rs", "pub mod domain;\npub mod infra;\n");
    project.write("src/infra.rs", "pub struct Db;\n");
    project.write(
        "src/domain.rs",
        "use crate::infra::Db;\npub fn f(_: Db) {}\n",
    );

    let policy_with_exemption =
        standard_policy().with_exception("domain", "infra", "temporary exemption");
    let policy_without_exemption = standard_policy();
    let registry = RuleRegistry::builtin();
    let base_profile = ProjectProfile::new()
        .with_rule(TEST_CONDITIONAL_ASSERTION_ID, RuleState::Off)
        .with_rule(RULE_ID, RuleState::Blocking);
    let profile_with_exemption = policy_with_exemption.apply_to_profile(base_profile.clone());
    let profile_without_exemption = policy_without_exemption.apply_to_profile(base_profile);
    let invocation = RuleInvocationOverrides::new();

    let snapshot = AnalysisSnapshot::from_input_files(
        &project.0,
        ["src/lib.rs", "src/infra.rs", "src/domain.rs"],
    )
    .unwrap();

    // Mutate disk after snapshot capture.
    project.write("src/domain.rs", "pub struct Order;\n");

    // 1. Same cache, same snapshot, same profile_with_exemption: switching from
    //    evaluate_effective_snapshot (Passed) to evaluate_snapshot with policy_without_exemption
    //    must NEVER reuse Passed and must return Violation on the captured bytes.
    let mut cache = PlanCache::new();
    let mut runs = 0usize;
    let (res1, _) = cache
        .run_with_snapshot(
            &registry,
            Some(&snapshot),
            &profile_with_exemption,
            &invocation,
            |rule, snap| {
                runs += 1;
                let (report, eval) = evaluate_effective_snapshot(rule, snap).unwrap();
                assert_eq!(report.outcome(), CheckOutcome::Passed);
                assert!(!eval.is_verified());
                eval
            },
        )
        .unwrap();
    assert_eq!(res1.outcome(), CheckOutcome::Passed);
    assert_eq!(runs, 1);
    assert_eq!(cache.cached_outcome(), None);

    // Keep profile_with_exemption on the exact same cache & snapshot, but evaluate
    // policy_without_exemption: must run callback and block.
    let (res2, _) = cache
        .run_with_snapshot(
            &registry,
            Some(&snapshot),
            &profile_with_exemption,
            &invocation,
            |rule, snap| {
                runs += 1;
                let (report, eval) =
                    evaluate_snapshot(rule, snap, &policy_without_exemption).unwrap();
                assert_eq!(report.outcome(), CheckOutcome::Violation);
                assert!(!eval.is_verified());
                eval
            },
        )
        .unwrap();
    assert_eq!(res2.outcome(), CheckOutcome::Violation);
    assert_eq!(runs, 2);
    assert_eq!(cache.cached_outcome(), None);

    // Removing the exception in the profile also blocks on the captured bytes.
    let (res3, _) = cache
        .run_with_snapshot(
            &registry,
            Some(&snapshot),
            &profile_without_exemption,
            &invocation,
            |rule, snap| {
                runs += 1;
                let (report, eval) = evaluate_effective_snapshot(rule, snap).unwrap();
                assert_eq!(report.outcome(), CheckOutcome::Violation);
                assert!(!eval.is_verified());
                eval
            },
        )
        .unwrap();
    assert_eq!(res3.outcome(), CheckOutcome::Violation);
    assert_eq!(runs, 3);
    assert_eq!(cache.cached_outcome(), None);

    // 2. Unverified external filesystem read is never cached.
    let mut external_cache = PlanCache::new();
    let mut external_runs = 0usize;
    for _ in 0..2 {
        let (res, _) = external_cache
            .run_with_snapshot(
                &registry,
                Some(&snapshot),
                &profile_without_exemption,
                &invocation,
                |_, _| {
                    external_runs += 1;
                    let report = check(&project.0, &policy_without_exemption);
                    RuleEvaluation::unverified(report.outcome())
                },
            )
            .unwrap();
        assert_eq!(res.outcome(), CheckOutcome::Passed);
        assert_eq!(external_cache.cached_outcome(), None);
    }
    assert_eq!(external_runs, 2);

    // 3. Non-UTF-8 captured file produces Incomplete and is never verified/cached.
    project.write("src/bad.rs", [0xff_u8, 0xfe]);
    let bad_snapshot =
        AnalysisSnapshot::from_input_files(&project.0, ["src/lib.rs", "src/bad.rs"]).unwrap();
    let mut bad_cache = PlanCache::new();
    let (bad_res, _) = bad_cache
        .run_with_snapshot(
            &registry,
            Some(&bad_snapshot),
            &profile_without_exemption,
            &invocation,
            |rule, snap| {
                let (report, eval) = evaluate_effective_snapshot(rule, snap).unwrap();
                assert_eq!(report.outcome(), CheckOutcome::Incomplete);
                assert!(
                    report
                        .diagnostics()
                        .iter()
                        .any(|item| item.error_kind() == Some(CheckErrorKind::Read))
                );
                assert!(!eval.is_verified());
                eval
            },
        )
        .unwrap();
    assert_eq!(bad_res.outcome(), CheckOutcome::Incomplete);
    assert_eq!(bad_cache.cached_outcome(), None);
}

#[cfg(unix)]
#[test]
fn two_roots_detect_escaping_include_symlink_without_reading_external_content() {
    use std::os::unix::fs::symlink;

    let root_a = TempProject::new("two-roots-a");
    let root_b = TempProject::new("two-roots-b");
    let outside = TempProject::new("two-roots-outside");
    outside.write("secret.rs", "invalid rust syntax ((((\n");
    root_a.write("src/lib.rs", "pub fn clean_a() {}\n");
    root_b.write("src/lib.rs", "pub mod domain;\n");
    root_b.write("src/domain.rs", "include!(\"link.rs\");\n");
    symlink(outside.0.join("secret.rs"), root_b.0.join("src/link.rs")).unwrap();

    let profile = standard_policy().apply_to_profile(
        ProjectProfile::new()
            .with_rule(TEST_CONDITIONAL_ASSERTION_ID, RuleState::Off)
            .with_rule(RULE_ID, RuleState::Blocking),
    );
    let outcome = check_roots_with_profile(
        [&root_a.0, &root_b.0],
        &profile,
        &RuleInvocationOverrides::new(),
    )
    .unwrap();
    assert_eq!(outcome.exit_code(), 2);
    assert_eq!(outcome.report().outcome(), CheckOutcome::Incomplete);
    assert!(outcome.report().diagnostics().iter().any(|item| {
        item.rule() == RULE_ID
            && item.error_kind() == Some(CheckErrorKind::Discovery)
            && item
                .message()
                .contains("source symlink escapes the scan root")
    }));
}

#[test]
fn selective_plan_invalidation_covers_arch_layer_direction_active_and_off() {
    let project = TempProject::new("selective-layers");
    project.write("src/lib.rs", "pub mod domain;\npub mod infra;\n");
    project.write("src/domain.rs", "pub struct Order;\n");
    project.write(
        "src/infra.rs",
        "use crate::domain::Order;\npub fn persist(_: Order) {}\n",
    );

    let snapshot = AnalysisSnapshot::from_rust_sources(&project.0)
        .unwrap()
        .with_rule_input_files(RULE_ID, ["src/lib.rs", "src/domain.rs", "src/infra.rs"])
        .unwrap();
    let registry = RuleRegistry::builtin();
    let mut cache = PlanCache::new();
    let mut assertion_runs = 0usize;
    let mut layer_runs = 0usize;

    // 1. arch-layer-direction starts Off; only test-conditional-assertion executes and caches.
    let off_profile = ProjectProfile::new().with_rule(RULE_ID, RuleState::Off);
    let (off_run, _) = cache
        .run_with_snapshot(
            &registry,
            Some(&snapshot),
            &off_profile,
            &RuleInvocationOverrides::new(),
            |rule, snap| {
                if rule.id() == RULE_ID {
                    layer_runs += 1;
                    evaluate_effective_snapshot(rule, snap).unwrap().1
                } else {
                    assertion_runs += 1;
                    snap.verify_rust_outcome().unwrap()
                }
            },
        )
        .unwrap();
    assert_eq!(off_run.outcome(), CheckOutcome::Passed);
    assert_eq!(off_run.executed_rules(), &[TEST_CONDITIONAL_ASSERTION_ID]);
    assert_eq!(assertion_runs, 1);
    assert_eq!(layer_runs, 0);

    // 2. Enabling arch-layer-direction invalidates only arch-layer-direction; assertion stays cached.
    let blocking_profile = standard_policy()
        .apply_to_profile(ProjectProfile::new().with_rule(RULE_ID, RuleState::Blocking));
    let (active_run, active_diff) = cache
        .run_with_snapshot(
            &registry,
            Some(&snapshot),
            &blocking_profile,
            &RuleInvocationOverrides::new(),
            |rule, snap| {
                if rule.id() == RULE_ID {
                    layer_runs += 1;
                    evaluate_effective_snapshot(rule, snap).unwrap().1
                } else {
                    assertion_runs += 1;
                    snap.verify_rust_outcome().unwrap()
                }
            },
        )
        .unwrap();
    assert_eq!(active_diff.changed_rules(), &[RULE_ID]);
    assert_eq!(
        active_diff.unchanged_rules(),
        &[TEST_CONDITIONAL_ASSERTION_ID]
    );
    assert_eq!(active_run.executed_rules(), &[RULE_ID]);
    assert_eq!(active_run.outcome(), CheckOutcome::Passed);
    assert_eq!(assertion_runs, 1);
    assert_eq!(layer_runs, 1);

    // 3. Turning arch-layer-direction back Off invalidates only arch-layer-direction and skips it.
    let (back_off_run, back_off_diff) = cache
        .run_with_snapshot(
            &registry,
            Some(&snapshot),
            &off_profile,
            &RuleInvocationOverrides::new(),
            |rule, snap| {
                if rule.id() == RULE_ID {
                    layer_runs += 1;
                    evaluate_effective_snapshot(rule, snap).unwrap().1
                } else {
                    assertion_runs += 1;
                    snap.verify_rust_outcome().unwrap()
                }
            },
        )
        .unwrap();
    assert_eq!(back_off_diff.changed_rules(), &[RULE_ID]);
    assert_eq!(
        back_off_diff.unchanged_rules(),
        &[TEST_CONDITIONAL_ASSERTION_ID]
    );
    assert!(back_off_run.executed_rules().is_empty());
    assert_eq!(back_off_run.outcome(), CheckOutcome::Passed);
    assert_eq!(assertion_runs, 1);
    assert_eq!(layer_runs, 1);
}

#[test]
fn multi_root_sdk_preserves_per_root_violations_and_include_escapes_and_rejects_empty_policy() {
    let ws = TempProject::new("multi-root-sdk");
    let root_a = ws.0.join("a");
    let root_b = ws.0.join("b");

    ws.write(
        "ruvek.toml",
        r#"version = 1
preset = "recommended"

[rules.arch-layer-direction]
state = "blocking"
layers = "domain=domain;infra=infra->domain;app=app->domain,infra"
"#,
    );
    ws.write(
        "a/src/lib.rs",
        "mod domain { use super::infra::Db; fn bad(_: Db) {} }\nmod infra { pub struct Db; }\n",
    );
    ws.write(
        "b/src/lib.rs",
        "pub mod domain { pub struct Order; }\npub mod infra { use super::domain::Order; pub fn ok(_: Order) {} }\n",
    );

    let profile = standard_policy().apply_to_profile(
        ProjectProfile::new()
            .with_rule(TEST_CONDITIONAL_ASSERTION_ID, RuleState::Off)
            .with_rule(RULE_ID, RuleState::Blocking),
    );

    // 1. Adding clean `b/src/lib.rs` never hides the violation in `a/src/lib.rs` in either order.
    for roots in [[&root_a, &root_b], [&root_b, &root_a]] {
        let sdk_roots =
            check_roots_with_profile(roots, &profile, &RuleInvocationOverrides::new()).unwrap();
        assert_eq!(sdk_roots.exit_code(), 1);
        assert_eq!(sdk_roots.outcome(), CheckOutcome::Violation);
        assert!(sdk_roots.report().diagnostics().iter().any(|item| {
            item.rule() == RULE_ID
                && item.location().path() == Path::new("a/src/lib.rs")
                && item.message().contains("`domain` -> `infra`")
        }));

        let proj_roots = check_project_roots(
            &ws.0,
            roots,
            &ConfigInvocationOverrides::new(),
            &ProjectProfile::new(),
            &RuleInvocationOverrides::new(),
        )
        .unwrap();
        assert_eq!(proj_roots.exit_code(), 1);
        assert_eq!(proj_roots.outcome(), CheckOutcome::Violation);
    }

    // 2. Adding `b/src/lib.rs` never permits `include!("../../outside.rs")` in `a/src/lib.rs`.
    ws.write(
        "a/src/lib.rs",
        "include!(\"../../outside.rs\");\npub mod domain { pub struct Order; }\n",
    );
    for roots in [[&root_a, &root_b], [&root_b, &root_a]] {
        let escape_out =
            check_roots_with_profile(roots, &profile, &RuleInvocationOverrides::new()).unwrap();
        assert_eq!(escape_out.exit_code(), 2);
        assert_eq!(escape_out.outcome(), CheckOutcome::Incomplete);
        assert!(escape_out.report().diagnostics().iter().any(|item| {
            item.rule() == RULE_ID
                && item.error_kind() == Some(CheckErrorKind::Read)
                && item.location().path() == Path::new("a/src/lib.rs")
                && item.message().contains("escapes the scan root")
        }));
    }

    // 3. `Some(&LayerPolicy::new())` when blocking stops before reading malformed sources.
    let broken = TempProject::new("empty-explicit-policy");
    broken.write("src/broken.rs", "fn broken(\n");
    let registry = RuleRegistry::builtin();
    let (_, empty_rep) = check_with_profile(
        &broken.0,
        &registry,
        &ProjectProfile::new()
            .with_rule(TEST_CONDITIONAL_ASSERTION_ID, RuleState::Off)
            .with_rule(RULE_ID, RuleState::Blocking),
        &RuleInvocationOverrides::new(),
        Some(&LayerPolicy::new()),
    )
    .unwrap();
    let empty_rep = empty_rep.unwrap();
    assert_eq!(empty_rep.outcome(), CheckOutcome::Incomplete);
    assert_eq!(empty_rep.coverage().selected(), 0);
    assert!(
        empty_rep
            .diagnostics()
            .iter()
            .any(|item| item.message().contains("must declare at least one layer"))
    );
}

#[test]
fn workspace_nested_crate_root_resolves_layers_and_required_modules() {
    let project = TempProject::new("workspace-nested-crate");
    project.write(
        "ruvek.toml",
        r#"version = 1
preset = "pedantic"

[rules]
test-conditional-assertion = "blocking"

[rules.arch-layer-direction]
state = "blocking"
layers = "domain=domain;infra=infra->domain"
required_modules = "domain,infra"
"#,
    );
    project.write("crates/app/src/lib.rs", "pub mod domain;\npub mod infra;\n");
    project.write("crates/app/src/infra.rs", "pub struct Db;\n");
    project.write(
        "crates/app/src/domain.rs",
        "use crate::infra::Db;\npub fn load(_: Db) {}\n",
    );

    let violation = project.run_cli(&["--json"]);
    assert_eq!(violation.status.code(), Some(1), "{violation:?}");
    let violation_json = std::str::from_utf8(&violation.stdout).unwrap();
    assert!(violation_json.contains("\"outcome\":\"violation\""));
    assert!(violation_json.contains("\"rule\":\"arch-layer-direction\""));
    assert!(violation_json.contains("crates/app/src/domain.rs"));

    project.write("crates/app/src/domain.rs", "pub struct Order;\n");
    project.write(
        "crates/app/src/infra.rs",
        "use crate::domain::Order;\npub fn save(_: Order) {}\n",
    );
    let passed = project.run_cli(&["--json"]);
    assert_eq!(passed.status.code(), Some(0), "{passed:?}");
    let passed_json = std::str::from_utf8(&passed.stdout).unwrap();
    assert!(passed_json.contains("\"outcome\":\"passed\""));
}

#[test]
fn child_module_reexporting_same_named_item_does_not_shadow_module_paths() {
    let project = TempProject::new("same-name-reexport");
    project.write(
        "ruvek.toml",
        r#"version = 1
preset = "pedantic"

[rules]
test-conditional-assertion = "blocking"

[rules.arch-layer-direction]
state = "blocking"
layers = "domain=domain;infra=infra->domain"
required_modules = "domain,infra"
"#,
    );
    project.write("src/lib.rs", "pub mod domain;\npub mod infra;\n");
    project.write(
        "src/domain/mod.rs",
        "mod resolve;\npub use resolve::{helper, resolve};\n",
    );
    project.write(
        "src/domain/resolve.rs",
        "pub fn resolve() {}\npub fn helper() {}\n",
    );
    project.write(
        "src/infra.rs",
        "use crate::domain::{helper, resolve};\npub fn run() { resolve(); helper(); }\n",
    );

    let passed = project.run_cli(&["--json"]);
    assert_eq!(passed.status.code(), Some(0), "{passed:?}");
    let passed_json = std::str::from_utf8(&passed.stdout).unwrap();
    assert!(passed_json.contains("\"outcome\":\"passed\""));
}
