// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "check")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use ruvek::check::layers::{
    LayerPolicy, LayersRuleModule, RULE_DESCRIPTOR, RULE_ID, check, check_with_profile,
    evaluate_snapshot,
};
use ruvek::check::profiles::{
    AnalysisSnapshot, InvocationOverrides as RuleInvocationOverrides, PlanCache, ProjectProfile,
    RuleEvaluation, RuleRegistry, RuleState, TEST_CONDITIONAL_ASSERTION_ID, check_project,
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
fn cli_recognizes_arch_layer_direction_off_and_blocks_missing_policy_with_exit_2() {
    let project = TempProject::new("cli");
    project.write("src/lib.rs", "pub fn clean() {}\n");

    let off = project.run_cli(&["--rule", "arch-layer-direction=off", "--json"]);
    assert_eq!(off.status.code(), Some(0), "{off:?}");
    let off_stdout = std::str::from_utf8(&off.stdout).unwrap();
    assert!(off_stdout.contains("\"outcome\":\"passed\""));
    assert!(off_stdout.contains("\"arch-layer-direction\""));

    let blocking = project.run_cli(&["--rule", "arch-layer-direction=blocking", "--json"]);
    assert_eq!(blocking.status.code(), Some(2), "{blocking:?}");
    let blocking_stdout = std::str::from_utf8(&blocking.stdout).unwrap();
    assert!(blocking_stdout.contains("\"outcome\":\"incomplete\""));
    assert!(blocking_stdout.contains("layer policy is required"));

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
fn sdk_plan_cache_verifies_captured_layer_bytes_and_refuses_unverified_external_reads() {
    let project = TempProject::new("sdk-cache");
    project.write("src/lib.rs", "pub mod domain;\npub mod infra;\n");
    project.write("src/infra.rs", "pub struct Db;\n");
    project.write(
        "src/domain.rs",
        "use crate::infra::Db;\npub fn f(_: Db) {}\n",
    );

    let policy = standard_policy();
    let registry = RuleRegistry::builtin();
    let profile = ProjectProfile::new()
        .with_rule(TEST_CONDITIONAL_ASSERTION_ID, RuleState::Off)
        .with_rule(RULE_ID, RuleState::Blocking);
    let invocation = RuleInvocationOverrides::new();

    let snapshot = AnalysisSnapshot::from_input_files(
        &project.0,
        ["src/lib.rs", "src/infra.rs", "src/domain.rs"],
    )
    .unwrap();

    // Mutate disk after snapshot capture.
    project.write("src/domain.rs", "pub struct Order;\n");

    let mut cache = PlanCache::new();
    let mut verified_runs = 0usize;
    let (res1, _) = cache
        .run_with_snapshot(
            &registry,
            Some(&snapshot),
            &profile,
            &invocation,
            |_, snap| {
                verified_runs += 1;
                let (report, eval) = evaluate_snapshot(snap, &policy).unwrap();
                assert_eq!(report.outcome(), CheckOutcome::Violation);
                assert!(eval.is_verified());
                eval
            },
        )
        .unwrap();
    assert_eq!(res1.outcome(), CheckOutcome::Violation);
    assert_eq!(verified_runs, 1);

    // Identical snapshot reuses verified outcome.
    let (res2, _) = cache
        .run_with_snapshot(
            &registry,
            Some(&snapshot),
            &profile,
            &invocation,
            |_, snap| {
                verified_runs += 1;
                evaluate_snapshot(snap, &policy).unwrap().1
            },
        )
        .unwrap();
    assert_eq!(res2.outcome(), CheckOutcome::Violation);
    assert_eq!(verified_runs, 1);

    // Unverified external read is never cached.
    let mut external_cache = PlanCache::new();
    let mut external_runs = 0usize;
    for _ in 0..2 {
        let (res, _) = external_cache
            .run_with_snapshot(&registry, Some(&snapshot), &profile, &invocation, |_, _| {
                external_runs += 1;
                let report = check(&project.0, &policy);
                RuleEvaluation::unverified(report.outcome())
            })
            .unwrap();
        assert_eq!(res.outcome(), CheckOutcome::Passed);
        assert_eq!(external_cache.cached_outcome(), None);
    }
    assert_eq!(external_runs, 2);

    // Non-UTF-8 captured file produces Incomplete and is never verified/cached.
    project.write("src/bad.rs", [0xff_u8, 0xfe]);
    let bad_snapshot =
        AnalysisSnapshot::from_input_files(&project.0, ["src/lib.rs", "src/bad.rs"]).unwrap();
    let mut bad_cache = PlanCache::new();
    let (bad_res, _) = bad_cache
        .run_with_snapshot(
            &registry,
            Some(&bad_snapshot),
            &profile,
            &invocation,
            |_, snap| {
                let (report, eval) = evaluate_snapshot(snap, &policy).unwrap();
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
