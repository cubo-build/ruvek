// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::PathBuf;

use ruvek::check::profiles::{
    AnalysisSnapshot, DuplicateRuleError, InvocationOverrides as RuleInvocationOverrides,
    PlanCache, Precedence, ProfileError, ProjectCheckError, ProjectProfile, RuleAlias,
    RuleDescriptor, RuleExamples, RuleModule, RuleRegistry, RuleState, SetupRequirement,
    TEST_CONDITIONAL_ASSERTION_ID, check_project, check_project_roots, check_roots_with_profile,
    load_and_resolve, load_and_run, resolve_with_config,
};
use ruvek::check::{CheckOutcome, check, check_roots};
use ruvek::sdk::init::{
    InvocationOverrides as ConfigInvocationOverrides, Preset, ProjectConfig, ValueSource,
};

use super::{BYPASS, Project, command, stderr, stdout};

const STUB_LAYERS_RULE_ID: &str = "arch-layer-boundaries";

const STUB_LAYERS_SETTINGS: &[SetupRequirement] = &[SetupRequirement {
    key: "layers_map",
    description: "consumer-supplied layer dependency map for module boundary checks",
    action: "Configure `layers_map` for `arch-layer-boundaries` or set the rule to `off`.",
}];

const STUB_LAYERS_RULE: RuleDescriptor = RuleDescriptor::new(
    STUB_LAYERS_RULE_ID,
    "Consumer stub for the future module layer boundary rule.",
    "Declared Rust module imports must respect configured layer direction.",
    "Consumer-supplied Rust module graph and scoped exceptions.",
    RuleExamples {
        violating: "use crate::infra::db;",
        preserving: "use crate::domain::ports::Store;",
    },
    RuleState::Off,
    RuleState::Off,
)
.with_required_settings(STUB_LAYERS_SETTINGS);

struct StubLayersModule;

impl RuleModule for StubLayersModule {
    fn register(&self, registry: &mut RuleRegistry) -> Result<(), DuplicateRuleError> {
        registry.register(STUB_LAYERS_RULE)?;
        registry.register_alias(RuleAlias::new("layer-boundaries", STUB_LAYERS_RULE_ID))?;
        Ok(())
    }
}

#[test]
fn missing_ruvek_toml_resolves_from_builtin_defaults_without_invented_project_layer() {
    let project = Project::new();
    project.write("src/lib.rs", "fn clean() {}\n");

    let without_config = check_project(
        &project.0,
        &ConfigInvocationOverrides::new(),
        &ProjectProfile::new(),
        &RuleInvocationOverrides::new(),
    )
    .unwrap();
    assert_eq!(without_config.exit_code(), 0);
    assert!(!without_config.loaded().unwrap().exists());
    assert_eq!(
        without_config.config().preset_source(),
        ValueSource::BuiltinDefault
    );
    assert_eq!(
        without_config.plan().framework_preset_source(),
        Some(Precedence::Default)
    );

    project.write("ruvek.toml", "version = 1\npreset = \"recommended\"\n");
    let with_config = check_project(
        &project.0,
        &ConfigInvocationOverrides::new(),
        &ProjectProfile::new(),
        &RuleInvocationOverrides::new(),
    )
    .unwrap();
    assert_eq!(with_config.exit_code(), 0);
    assert!(with_config.loaded().unwrap().exists());
    assert_eq!(with_config.config().preset_source(), ValueSource::Project);
    assert_eq!(
        with_config.plan().framework_preset_source(),
        Some(Precedence::Project)
    );
}

#[test]
fn shared_project_config_disables_check_without_reading_malformed_sources() {
    let project = Project::new();
    project.write("ruvek.toml", "version = 1\n\n[modules]\ncheck = false\n");
    project.write("src/broken.rs", "fn broken(\n");

    // SDK path: loads ruvek.toml once and skips discovery completely.
    let outcome = check_project(
        &project.0,
        &ConfigInvocationOverrides::new(),
        &ProjectProfile::new(),
        &RuleInvocationOverrides::new(),
    )
    .unwrap();
    assert_eq!(outcome.exit_code(), 0);
    assert_eq!(outcome.outcome(), CheckOutcome::Passed);
    assert!(!outcome.scanned());
    assert!(!outcome.plan().check_module_enabled());
    assert!(
        outcome
            .plan()
            .rule(TEST_CONDITIONAL_ASSERTION_ID)
            .unwrap()
            .is_off()
    );

    // Unified load_and_run and PlanCache::run_project also skip all callbacks when check = false.
    let registry = RuleRegistry::builtin();
    let mut callbacks = 0usize;
    let (_, _, exec) = load_and_run(
        &project.0,
        &registry,
        &ConfigInvocationOverrides::new(),
        &ProjectProfile::new(),
        &RuleInvocationOverrides::new(),
        |_| {
            callbacks += 1;
            CheckOutcome::Incomplete
        },
    )
    .unwrap();
    assert_eq!(exec.exit_code(), 0);
    assert!(exec.executed_rules().is_empty());
    assert_eq!(callbacks, 0);

    let mut cache = PlanCache::new();
    let (_, _, cached_exec, _) = cache
        .run_project(
            &project.0,
            &registry,
            &ConfigInvocationOverrides::new(),
            &ProjectProfile::new(),
            &RuleInvocationOverrides::new(),
            |_, _| {
                callbacks += 1;
                CheckOutcome::Incomplete
            },
        )
        .unwrap();
    assert_eq!(cached_exec.exit_code(), 0);
    assert!(cached_exec.executed_rules().is_empty());
    assert_eq!(callbacks, 0);

    // CLI path: v1 renderer preserves scope, revision, tool, coverage, and policy in text and JSON.
    let output = project.check();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(stdout(&output).contains("all rules disabled"), "{output:?}");
    assert!(stderr(&output).is_empty(), "{output:?}");

    let json_output = command()
        .current_dir(&project.0)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(json_output.status.code(), Some(0), "{json_output:?}");
    let json = stdout(&json_output);
    for needle in [
        r#""schema_version":1"#,
        r#""scope":".""#,
        r#""revision":"unavailable""#,
        r#""tool":{"name":"ruvek""#,
        r#""outcome":"passed","complete":true"#,
        r#""selected":0,"examined":0"#,
        r#""policy":{"preset":"recommended","check_module":false,"blocking":[],"off":["arch-layer-direction","test-conditional-assertion"]}"#,
    ] {
        assert!(json.contains(needle), "missing `{needle}` in {json}");
    }

    let text_output = command()
        .current_dir(&project.0)
        .args(["--format", "text"])
        .output()
        .unwrap();
    assert_eq!(text_output.status.code(), Some(0), "{text_output:?}");
    let text = stdout(&text_output);
    for needle in [
        "Check report v1 — passed",
        "Scope: .",
        "Revision: unavailable",
        "Tool: ruvek ",
        "Policy: preset=recommended, check_module=disabled, blocking=[], off=[arch-layer-direction, test-conditional-assertion]",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in {text}");
    }
}

#[test]
fn persisted_rules_in_ruvek_toml_flow_through_shared_loader_into_sdk_and_cli() {
    let project = Project::new();
    project.write(
        "ruvek.toml",
        "version = 1\npreset = \"recommended\"\n\n[rules]\nconditional-only-assertion = \"off\"\n",
    );
    project.write("src/broken.rs", "fn broken(\n");

    // Persisted [rules] disables the rule in both SDK and CLI without discovery.
    let sdk = check_project(
        &project.0,
        &ConfigInvocationOverrides::new(),
        &ProjectProfile::new(),
        &RuleInvocationOverrides::new(),
    )
    .unwrap();
    assert!(!sdk.scanned());
    assert_eq!(sdk.exit_code(), 0);
    assert_eq!(
        sdk.plan().used_aliases(),
        &[RuleAlias::new(
            "conditional-only-assertion",
            TEST_CONDITIONAL_ASSERTION_ID
        )]
    );

    let cli_off = project.check();
    assert_eq!(cli_off.status.code(), Some(0), "{cli_off:?}");
    assert!(
        stdout(&cli_off).contains("all rules disabled"),
        "{cli_off:?}"
    );

    // Invocation --rule override beats persisted [rules] in ruvek.toml.
    project.write("src/broken.rs", BYPASS);
    let cli_override = command()
        .current_dir(&project.0)
        .args(["--rule", "test-conditional-assertion=blocking"])
        .output()
        .unwrap();
    assert_eq!(cli_override.status.code(), Some(1), "{cli_override:?}");
    assert!(
        stderr(&cli_override).contains("violation [test-conditional-assertion]"),
        "{cli_override:?}"
    );

    // Invalid persisted rule state (`warn`) stops with exit 2 before discovery.
    project.write(
        "ruvek.toml",
        "version = 1\n\n[rules]\ntest-conditional-assertion = \"warn\"\n",
    );
    let cli_bad_state = project.check();
    assert_eq!(cli_bad_state.status.code(), Some(2), "{cli_bad_state:?}");
    assert!(stderr(&cli_bad_state).contains("invalid state"));

    // Persisted same-layer conflict (alias + canonical) stops with exit 2 before discovery.
    project.write(
        "ruvek.toml",
        "version = 1\n\n[rules]\nconditional-only-assertion = \"off\"\ntest-conditional-assertion = \"blocking\"\n",
    );
    let cli_conflict = project.check();
    assert_eq!(cli_conflict.status.code(), Some(2), "{cli_conflict:?}");
    assert!(stderr(&cli_conflict).contains("conflicting settings"));
}

#[test]
fn invocation_rule_override_beats_project_disabled_check_module() {
    let project = Project::new();
    project.write("ruvek.toml", "version = 1\n\n[modules]\ncheck = false\n");
    project.write("src/lib.rs", BYPASS);

    let output = command()
        .current_dir(&project.0)
        .args(["--rule", "test-conditional-assertion=blocking"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        stderr(&output).contains("violation [test-conditional-assertion]"),
        "{output:?}"
    );
}

#[test]
fn invalid_ruvek_toml_and_invalid_cli_rule_overrides_stop_with_exit_2_before_discovery() {
    let project = Project::new();
    project.write("ruvek.toml", "version = 99\n");
    project.write("src/lib.rs", BYPASS);

    let sdk_err = check_project(
        &project.0,
        &ConfigInvocationOverrides::new(),
        &ProjectProfile::new(),
        &RuleInvocationOverrides::new(),
    )
    .unwrap_err();
    assert_eq!(sdk_err.exit_code(), 2);
    assert!(matches!(sdk_err, ProjectCheckError::Config(_)));

    let cli_bad_config = project.check();
    assert_eq!(cli_bad_config.status.code(), Some(2), "{cli_bad_config:?}");
    assert!(stdout(&cli_bad_config).is_empty());

    project.write("ruvek.toml", "version = 1\npreset = \"recommended\"\n");

    // Unknown rule ID stops with exit 2 before discovery.
    let cli_unknown_rule = command()
        .current_dir(&project.0)
        .args(["--rule", "nonexistent-rule=off"])
        .output()
        .unwrap();
    assert_eq!(
        cli_unknown_rule.status.code(),
        Some(2),
        "{cli_unknown_rule:?}"
    );
    assert!(stderr(&cli_unknown_rule).contains("unknown rule"));

    // Conflicting alias + canonical rule in invocation stops with exit 2 before discovery.
    let cli_conflict = command()
        .current_dir(&project.0)
        .args([
            "--rule",
            "conditional-only-assertion=off",
            "--rule",
            "test-conditional-assertion=blocking",
        ])
        .output()
        .unwrap();
    assert_eq!(cli_conflict.status.code(), Some(2), "{cli_conflict:?}");
    assert!(stderr(&cli_conflict).contains("conflicting settings"));

    // Unsupported severity (warn) is rejected because only blocking/off are modeled.
    let cli_warn = command()
        .current_dir(&project.0)
        .args(["--rule", "test-conditional-assertion=warn"])
        .output()
        .unwrap();
    assert_eq!(cli_warn.status.code(), Some(2), "{cli_warn:?}");
    assert!(stderr(&cli_warn).contains("unknown rule state"));

    // Invalid root scope with disabled rule still stops with exit 2.
    let missing = project.0.join("does-not-exist");
    let disabled_missing = check_project(
        &missing,
        &ConfigInvocationOverrides::new(),
        &ProjectProfile::new(),
        &RuleInvocationOverrides::new().with_rule(TEST_CONDITIONAL_ASSERTION_ID, RuleState::Off),
    )
    .unwrap_err();
    assert_eq!(disabled_missing.exit_code(), 2);
    assert!(matches!(disabled_missing, ProjectCheckError::Config(_)));
}

#[test]
fn cli_preset_override_uses_shared_init_precedence_and_rejects_conflicts() {
    let project = Project::new();
    project.write("ruvek.toml", "version = 1\npreset = \"recommended\"\n");
    project.write("src/lib.rs", "fn clean() {}\n");

    let config_overrides = ConfigInvocationOverrides::new()
        .with_preset(Preset::Strict)
        .unwrap();
    let outcome = check_project(
        &project.0,
        &config_overrides,
        &ProjectProfile::new(),
        &RuleInvocationOverrides::new(),
    )
    .unwrap();
    assert_eq!(outcome.config().preset(), Preset::Strict);
    assert_eq!(outcome.plan().framework_preset(), Some(Preset::Strict));
    assert_eq!(
        outcome.plan().framework_preset_source(),
        Some(Precedence::Invocation)
    );
    assert_eq!(outcome.exit_code(), 0);

    let conflicting_cli = command()
        .current_dir(&project.0)
        .args(["--preset", "recommended", "--preset", "strict"])
        .output()
        .unwrap();
    assert_eq!(
        conflicting_cli.status.code(),
        Some(2),
        "{conflicting_cli:?}"
    );
}

#[test]
fn consumer_can_register_future_layer_module_and_enforce_setup_and_incremental_diff() {
    let project = Project::new();
    project.write("ruvek.toml", "version = 1\npreset = \"recommended\"\n");

    let mut registry = RuleRegistry::builtin();
    registry.register_module(&StubLayersModule).unwrap();

    // 1. Default/off: future layers rule is registered but off and requires no setup.
    let (_, config, base_plan) = load_and_resolve(
        &project.0,
        &registry,
        &ConfigInvocationOverrides::new(),
        &ProjectProfile::new(),
        &RuleInvocationOverrides::new(),
    )
    .unwrap();
    assert!(base_plan.rule(STUB_LAYERS_RULE_ID).unwrap().is_off());
    assert!(
        base_plan
            .rule(TEST_CONDITIONAL_ASSERTION_ID)
            .unwrap()
            .is_blocking()
    );

    // 2. Enabling via alias without required layers_map stops with exit 2 before execution.
    let missing_setup = resolve_with_config(
        &registry,
        &config,
        &ProjectProfile::new().with_rule("layer-boundaries", RuleState::Blocking),
        &RuleInvocationOverrides::new(),
    )
    .unwrap_err();
    assert_eq!(missing_setup.exit_code(), 2);
    assert!(matches!(
        missing_setup.errors(),
        [ProfileError::MissingRequiredSetting {
            rule: STUB_LAYERS_RULE_ID,
            key: "layers_map",
            ..
        }]
    ));

    // 3. Supplying layers_map resolves cleanly and supports incremental single-override diff.
    let configured_project = ProjectProfile::new()
        .with_rule("layer-boundaries", RuleState::Blocking)
        .with_setting("layer-boundaries", "layers_map", "domain -> app");
    let mut cache = PlanCache::new();
    let (first_plan, _) = cache
        .recompute(
            &registry,
            &configured_project,
            &RuleInvocationOverrides::new(),
        )
        .unwrap();
    assert_eq!(
        first_plan.used_aliases(),
        &[RuleAlias::new("layer-boundaries", STUB_LAYERS_RULE_ID)]
    );

    let (second_plan, diff) = cache
        .recompute(
            &registry,
            &configured_project,
            &RuleInvocationOverrides::new().with_rule(STUB_LAYERS_RULE_ID, RuleState::Off),
        )
        .unwrap();
    assert!(second_plan.rule(STUB_LAYERS_RULE_ID).unwrap().is_off());
    assert_eq!(diff.changed_rules(), &[STUB_LAYERS_RULE_ID]);
    assert_eq!(
        diff.unchanged_rules(),
        &[ruvek::check::layers::RULE_ID, TEST_CONDITIONAL_ASSERTION_ID]
    );
}

#[test]
fn disabled_fake_sql_rule_reads_no_files_even_after_shared_project_load() {
    const FAKE_SQL_ID: &str = "fake-sql-consumer-stub";
    const FAKE_SQL_RULE: RuleDescriptor = RuleDescriptor::new(
        FAKE_SQL_ID,
        "Consumer-only fake SQL rule for verifying disabled rules open no files.",
        "Migrations must stay valid when enabled.",
        "Consumer test migrations only.",
        RuleExamples {
            violating: "DROP TABLE t;",
            preserving: "CREATE TABLE t (id INT);",
        },
        RuleState::Off,
        RuleState::Blocking,
    );

    let project = Project::new();
    project.write("ruvek.toml", "version = 1\npreset = \"strict\"\n");
    project.write("migrations/001_bad.sql", [0xff, 0xfe]);
    let malformed = project.0.join("migrations/001_bad.sql");

    let mut registry = RuleRegistry::builtin();
    registry.register(FAKE_SQL_RULE).unwrap();

    // Unified load_and_run uses the loaded ruvek.toml EffectiveConfig and skips disabled rules.
    let mut sql_reads = 0usize;
    let (_, config, exec) = load_and_run(
        &project.0,
        &registry,
        &ConfigInvocationOverrides::new(),
        &ProjectProfile::new().with_rule(FAKE_SQL_ID, RuleState::Off),
        &RuleInvocationOverrides::new(),
        |rule| {
            if rule.id() == FAKE_SQL_ID {
                sql_reads += 1;
                let _ = fs::read_to_string(&malformed);
                return CheckOutcome::Incomplete;
            }
            CheckOutcome::Passed
        },
    )
    .unwrap();
    assert_eq!(config.preset(), Preset::Strict);
    assert!(exec.plan().rule(FAKE_SQL_ID).unwrap().is_off());
    assert_eq!(exec.exit_code(), 0);
    assert_eq!(sql_reads, 0);
    assert_eq!(exec.executed_rules(), &[TEST_CONDITIONAL_ASSERTION_ID]);
}

#[test]
fn empty_unknown_rule_subtable_and_scalar_table_conflicts_exit_2_and_layer_subtable_round_trips() {
    let project = Project::new();
    project.write("src/lib.rs", "fn clean() {}\n");

    // 1. Empty `[rules.typo]` exits with code 2 in both SDK and CLI, even when check module is off.
    for config_text in [
        "version = 1\n\n[rules.typo]\n",
        "version = 1\n\n[modules]\ncheck = false\n\n[rules.typo]\n",
    ] {
        project.write("ruvek.toml", config_text);
        let sdk_err = check_project(
            &project.0,
            &ConfigInvocationOverrides::new(),
            &ProjectProfile::new(),
            &RuleInvocationOverrides::new(),
        )
        .unwrap_err();
        assert_eq!(sdk_err.exit_code(), 2);
        assert!(matches!(sdk_err, ProjectCheckError::Profile(_)));

        let cli_typo = project.check();
        assert_eq!(cli_typo.status.code(), Some(2), "{cli_typo:?}");
        assert!(
            stderr(&cli_typo).contains("unknown rule `typo`"),
            "{cli_typo:?}"
        );
    }

    // 2. Scalar + subtable conflict on the same rule exits with code 2 before discovery.
    project.write(
        "ruvek.toml",
        "version = 1\n\n[rules]\ntest-conditional-assertion = \"off\"\n\n[rules.test-conditional-assertion]\n",
    );
    let cli_scalar_table = project.check();
    assert_eq!(
        cli_scalar_table.status.code(),
        Some(2),
        "{cli_scalar_table:?}"
    );
    assert!(
        stderr(&cli_scalar_table).contains("duplicate setting `rules.test-conditional-assertion`"),
        "{cli_scalar_table:?}"
    );

    // 3. Round-trip proof of `[rules.arch-layer-boundaries]` with `state` and escaped `layers_map`.
    let subtable_toml = concat!(
        "version = 1\n",
        "preset = \"recommended\"\n\n",
        "[rules.arch-layer-boundaries]\n",
        "state = \"blocking\"\n",
        "layers_map = \"domain -> \\\"app\\\"\\ncore -> infra\\\\db\\tports\"\n",
    );
    let parsed = ProjectConfig::parse(subtable_toml).unwrap();
    let canonical = parsed.render_canonical();
    assert_eq!(canonical, subtable_toml);
    let reparsed = ProjectConfig::parse(&canonical).unwrap();
    assert_eq!(reparsed, parsed);

    project.write("ruvek.toml", &canonical);
    let mut registry = RuleRegistry::builtin();
    registry.register_module(&StubLayersModule).unwrap();
    let (_, _, plan) = load_and_resolve(
        &project.0,
        &registry,
        &ConfigInvocationOverrides::new(),
        &ProjectProfile::new(),
        &RuleInvocationOverrides::new(),
    )
    .unwrap();
    let layers_rule = plan.rule(STUB_LAYERS_RULE_ID).unwrap();
    assert!(layers_rule.is_blocking());
    assert_eq!(layers_rule.state_source(), Precedence::Project);
    assert_eq!(
        layers_rule
            .setting("layers_map")
            .map(|setting| (setting.value(), setting.source())),
        Some((
            "domain -> \"app\"\ncore -> infra\\db\tports",
            Precedence::Project
        ))
    );
}

#[test]
fn plan_cache_revalidates_across_projects_and_source_edits_while_preserving_selective_runs() {
    let project_a = Project::new();
    let project_b = Project::new();
    project_a.write("ruvek.toml", "version = 1\npreset = \"recommended\"\n");
    project_a.write(
        "src/lib.rs",
        "#[test]\nfn clean() {\n    assert_eq!(2 + 2, 4);\n}\n",
    );
    project_b.write("ruvek.toml", "version = 1\npreset = \"recommended\"\n");
    project_b.write("src/lib.rs", BYPASS);

    let mut registry = RuleRegistry::builtin();
    registry.register_module(&StubLayersModule).unwrap();

    let mut cache = PlanCache::new();
    let mut builtin_runs = 0usize;
    let mut layer_runs = 0usize;

    // 1. Clean Project A with layers rule off runs built-in rule once over immutable snapshot.
    let (_, _, exec_a, _) = cache
        .run_project(
            &project_a.0,
            &registry,
            &ConfigInvocationOverrides::new(),
            &ProjectProfile::new(),
            &RuleInvocationOverrides::new(),
            |rule, snapshot| {
                assert_eq!(rule.id(), TEST_CONDITIONAL_ASSERTION_ID);
                builtin_runs += 1;
                snapshot.verify_rust_outcome().unwrap()
            },
        )
        .unwrap();
    assert_eq!(exec_a.exit_code(), 0);
    assert_eq!(builtin_runs, 1);

    // 2. Unchanged Project A control executes 0 callbacks.
    let (_, _, exec_a_cached, diff_a_cached) = cache
        .run_project(
            &project_a.0,
            &registry,
            &ConfigInvocationOverrides::new(),
            &ProjectProfile::new(),
            &RuleInvocationOverrides::new(),
            |_, _| {
                builtin_runs += 1;
                CheckOutcome::Incomplete
            },
        )
        .unwrap();
    assert!(diff_a_cached.is_empty());
    assert!(exec_a_cached.executed_rules().is_empty());
    assert_eq!(exec_a_cached.exit_code(), 0);
    assert_eq!(builtin_runs, 1);

    // 3. Switching to violating Project B with identical plan runs callback and returns exit 1.
    let (_, _, exec_b, diff_b) = cache
        .run_project(
            &project_b.0,
            &registry,
            &ConfigInvocationOverrides::new(),
            &ProjectProfile::new(),
            &RuleInvocationOverrides::new(),
            |rule, snapshot| {
                assert_eq!(rule.id(), TEST_CONDITIONAL_ASSERTION_ID);
                builtin_runs += 1;
                snapshot.verify_rust_outcome().unwrap()
            },
        )
        .unwrap();
    assert!(diff_b.is_empty());
    assert_eq!(exec_b.exit_code(), 1);
    assert_eq!(builtin_runs, 2);

    // 4. Selective recomputation on Project A via `run_identified_project`: enabling
    //    `arch-layer-boundaries` after caching Project A runs ONLY `arch-layer-boundaries`.
    let snap_a_clean = AnalysisSnapshot::from_rust_sources(&project_a.0)
        .unwrap()
        .with_rule_bytes(STUB_LAYERS_RULE_ID, b"domain -> app")
        .unwrap();
    let (_, _, exec_a_identified, _) = cache
        .run_identified_project(
            &snap_a_clean,
            &registry,
            &ConfigInvocationOverrides::new(),
            &ProjectProfile::new(),
            &RuleInvocationOverrides::new(),
            |_, snapshot| {
                builtin_runs += 1;
                snapshot.verify_rust_outcome().unwrap()
            },
        )
        .unwrap();
    assert_eq!(exec_a_identified.exit_code(), 0);
    assert_eq!(builtin_runs, 3);

    let enable_layers = RuleInvocationOverrides::new()
        .with_rule(STUB_LAYERS_RULE_ID, RuleState::Blocking)
        .with_setting(STUB_LAYERS_RULE_ID, "layers_map", "domain -> app");
    let (_, _, exec_selective, diff_selective) = cache
        .run_identified_project(
            &snap_a_clean,
            &registry,
            &ConfigInvocationOverrides::new(),
            &ProjectProfile::new(),
            &enable_layers,
            |rule, snapshot| {
                assert_eq!(rule.id(), STUB_LAYERS_RULE_ID);
                layer_runs += 1;
                snapshot
                    .evaluate_bytes(|bytes| {
                        assert_eq!(bytes, b"domain -> app");
                        CheckOutcome::Passed
                    })
                    .unwrap()
            },
        )
        .unwrap();
    assert_eq!(diff_selective.changed_rules(), &[STUB_LAYERS_RULE_ID]);
    assert_eq!(exec_selective.executed_rules(), &[STUB_LAYERS_RULE_ID]);
    assert_eq!(builtin_runs, 3);
    assert_eq!(layer_runs, 1);

    // 5. Editing Project A's Rust source with the exact same plan invalidates the built-in rule.
    project_a.write("src/lib.rs", BYPASS);
    let snap_a_edited = AnalysisSnapshot::from_rust_sources(&project_a.0)
        .unwrap()
        .with_rule_bytes(STUB_LAYERS_RULE_ID, b"domain -> app")
        .unwrap();
    let (_, _, exec_after_edit, diff_after_edit) = cache
        .run_identified_project(
            &snap_a_edited,
            &registry,
            &ConfigInvocationOverrides::new(),
            &ProjectProfile::new(),
            &enable_layers,
            |rule, snapshot| {
                assert_eq!(rule.id(), TEST_CONDITIONAL_ASSERTION_ID);
                builtin_runs += 1;
                snapshot.verify_rust_outcome().unwrap()
            },
        )
        .unwrap();
    assert!(diff_after_edit.is_empty());
    assert_eq!(
        exec_after_edit.executed_rules(),
        &[TEST_CONDITIONAL_ASSERTION_ID]
    );
    assert_eq!(exec_after_edit.exit_code(), 1);
    assert_eq!(builtin_runs, 4);
    assert_eq!(layer_runs, 1);
}

#[test]
fn multi_root_common_discovery_preserves_zero_reads_per_root_checks_and_incomplete_precedence() {
    let workspace = Project::new();
    workspace.write("ruvek.toml", "version = 1\npreset = \"recommended\"\n");
    workspace.write(".gitignore", "ignored/\n*.gen.rs\n");
    workspace.write("ignored/unreadable.rs", [0xff, 0xfe, 0x00]);
    workspace.write("extra.gen.rs", BYPASS);
    workspace.write(
        "src/lib.rs",
        "#[test]\nfn clean() {\n    assert_eq!(2 + 2, 4);\n}\n",
    );

    let registry = RuleRegistry::builtin();
    let mut cache = PlanCache::new();
    let mut callbacks = 0usize;

    // 1. Common `.gitignore` discovery skips `ignored/unreadable.rs` and `extra.gen.rs` and caches clean pass.
    let (_, _, first_exec, _) = cache
        .run_project(
            &workspace.0,
            &registry,
            &ConfigInvocationOverrides::new(),
            &ProjectProfile::new(),
            &RuleInvocationOverrides::new(),
            |_, snapshot| {
                callbacks += 1;
                snapshot.verify_rust_or_else(|| check(&workspace.0).outcome())
            },
        )
        .unwrap();
    assert_eq!(first_exec.exit_code(), 0);
    assert_eq!(callbacks, 1);

    let (_, _, repeat_exec, repeat_diff) = cache
        .run_project(
            &workspace.0,
            &registry,
            &ConfigInvocationOverrides::new(),
            &ProjectProfile::new(),
            &RuleInvocationOverrides::new(),
            |_, _| {
                callbacks += 1;
                CheckOutcome::Incomplete
            },
        )
        .unwrap();
    assert!(repeat_diff.is_empty());
    assert!(repeat_exec.executed_rules().is_empty());
    assert_eq!(repeat_exec.exit_code(), 0);
    assert_eq!(callbacks, 1);

    // 2. Editing `.gitignore` (without editing any `.rs` file or plan) changes discovered inputs and invalidates cache.
    workspace.write(".gitignore", "ignored/\n!extra.gen.rs\n");
    let (_, _, unignored_exec, unignored_diff) = cache
        .run_project(
            &workspace.0,
            &registry,
            &ConfigInvocationOverrides::new(),
            &ProjectProfile::new(),
            &RuleInvocationOverrides::new(),
            |_, snapshot| {
                callbacks += 1;
                snapshot.verify_rust_or_else(|| check(&workspace.0).outcome())
            },
        )
        .unwrap();
    assert!(unignored_diff.is_empty());
    assert_eq!(unignored_exec.outcome(), CheckOutcome::Violation);
    assert_eq!(unignored_exec.exit_code(), 1);
    assert_eq!(callbacks, 2);

    // 3. Multi-root independent verification: `[sub]` passes and caches, while `[parent, sub]`
    //    (where `parent` ignores nested `.git` child `/sub/` and has no `.rs` of its own)
    //    never reuses `[sub]`'s pass and reports `Incomplete` (exit 2).
    let multi = Project::new();
    let parent = multi.0.join("parent");
    let sub = parent.join("sub");
    let violating_sibling = multi.0.join("violating_sibling");
    fs::create_dir_all(sub.join(".git")).unwrap();
    fs::create_dir_all(&violating_sibling).unwrap();
    multi.write("parent/.gitignore", "/sub/\n");
    multi.write(
        "parent/sub/lib.rs",
        "#[test]\nfn sub_clean() {\n    assert_eq!(1, 1);\n}\n",
    );
    multi.write("violating_sibling/lib.rs", BYPASS);

    let mut roots_cache = PlanCache::new();
    let mut root_callbacks = 0usize;
    let (sub_run, _) = roots_cache
        .run_roots(
            [&sub],
            &registry,
            &ProjectProfile::new(),
            &RuleInvocationOverrides::new(),
            |_, snapshot| {
                root_callbacks += 1;
                snapshot.verify_rust_or_else(|| check_roots([&sub]).outcome())
            },
        )
        .unwrap();
    assert_eq!(sub_run.exit_code(), 0);
    assert_eq!(root_callbacks, 1);

    let (sub_cached, sub_cached_diff) = roots_cache
        .run_roots(
            [&sub],
            &registry,
            &ProjectProfile::new(),
            &RuleInvocationOverrides::new(),
            |_, _| {
                root_callbacks += 1;
                CheckOutcome::Incomplete
            },
        )
        .unwrap();
    assert!(sub_cached_diff.is_empty());
    assert!(sub_cached.executed_rules().is_empty());
    assert_eq!(sub_cached.exit_code(), 0);
    assert_eq!(root_callbacks, 1);

    // Adding empty `parent` alongside clean `sub` must invalidate `[sub]` and report `Incomplete`.
    assert!(AnalysisSnapshot::from_rust_roots([&parent, &sub]).is_none());
    let (parent_and_sub, parent_sub_diff) = roots_cache
        .run_roots(
            [&parent, &sub],
            &registry,
            &ProjectProfile::new(),
            &RuleInvocationOverrides::new(),
            |_, snapshot| {
                root_callbacks += 1;
                snapshot.verify_rust_or_else(|| check_roots([&parent, &sub]).outcome())
            },
        )
        .unwrap();
    assert!(parent_sub_diff.is_empty());
    assert_eq!(parent_and_sub.outcome(), CheckOutcome::Incomplete);
    assert_eq!(parent_and_sub.exit_code(), 2);
    assert_eq!(root_callbacks, 2);

    // 4. Precedence of `Incomplete` over `Violation` across roots (`violating_sibling` + empty `parent`).
    let (violation_plus_incomplete, _) = roots_cache
        .run_roots(
            [&violating_sibling, &parent],
            &registry,
            &ProjectProfile::new(),
            &RuleInvocationOverrides::new(),
            |_, snapshot| {
                root_callbacks += 1;
                snapshot
                    .verify_rust_or_else(|| check_roots([&violating_sibling, &parent]).outcome())
            },
        )
        .unwrap();
    assert_eq!(
        violation_plus_incomplete.outcome(),
        CheckOutcome::Incomplete
    );
    assert_eq!(violation_plus_incomplete.exit_code(), 2);
    assert_eq!(root_callbacks, 3);

    let profile_multi = check_roots_with_profile(
        [&violating_sibling, &parent],
        &ProjectProfile::new(),
        &RuleInvocationOverrides::new(),
    )
    .unwrap();
    assert!(profile_multi.scanned());
    assert_eq!(profile_multi.outcome(), CheckOutcome::Incomplete);
    assert_eq!(profile_multi.exit_code(), 2);

    // 5. Disabled rules perform zero discovery/reads across roots while preserving invalid-root guards.
    multi.write("ruvek.toml", "version = 1\n\n[modules]\ncheck = false\n");
    multi.write("violating_sibling/broken.rs", "fn broken(\n");
    let disabled_roots = check_project_roots(
        &multi.0,
        [&violating_sibling, &parent],
        &ConfigInvocationOverrides::new(),
        &ProjectProfile::new(),
        &RuleInvocationOverrides::new(),
    )
    .unwrap();
    assert!(!disabled_roots.scanned());
    assert_eq!(disabled_roots.exit_code(), 0);
    assert_eq!(disabled_roots.outcome(), CheckOutcome::Passed);

    let missing_root = multi.0.join("missing-root");
    let invalid_disabled = check_project_roots(
        &multi.0,
        [&violating_sibling, &missing_root],
        &ConfigInvocationOverrides::new(),
        &ProjectProfile::new(),
        &RuleInvocationOverrides::new(),
    )
    .unwrap_err();
    assert_eq!(invalid_disabled.exit_code(), 2);
}

#[test]
fn plan_cache_prevents_stale_pass_when_callback_overwrites_violation_before_reading_and_restores_after()
 {
    let project = Project::new();
    let clean = "#[test]\nfn clean() {\n    assert_eq!(2 + 2, 4);\n}\n";
    project.write("ruvek.toml", "version = 1\npreset = \"recommended\"\n");
    project.write("src/lib.rs", BYPASS);

    let registry = RuleRegistry::builtin();
    let cfg_overrides = ConfigInvocationOverrides::new();
    let proj_rules = ProjectProfile::new();
    let inv_rules = RuleInvocationOverrides::new();

    // 1. Callback re-reading disk (`check`): enter with violation, save clean code inside callback
    //    before reading, restore violation after execution, and repeat -> never returns stale pass.
    let mut cache = PlanCache::new();
    let (_, _, run1, _) = cache
        .run_project(
            &project.0,
            &registry,
            &cfg_overrides,
            &proj_rules,
            &inv_rules,
            |_, _| {
                project.write("src/lib.rs", clean);
                check(&project.0).outcome()
            },
        )
        .unwrap();
    assert_eq!(run1.outcome(), CheckOutcome::Passed);
    assert_eq!(cache.cached_outcome(), None);

    project.write("src/lib.rs", BYPASS);
    let (_, _, run2, diff2) = cache
        .run_project(
            &project.0,
            &registry,
            &cfg_overrides,
            &proj_rules,
            &inv_rules,
            |_, _| check(&project.0).outcome(),
        )
        .unwrap();
    assert!(diff2.is_empty());
    assert_eq!(run2.executed_rules(), &[TEST_CONDITIONAL_ASSERTION_ID]);
    assert_eq!(run2.outcome(), CheckOutcome::Violation);
    assert_eq!(run2.exit_code(), 1);

    // 2. Callback mutating and restoring violation inside the same callback (`BYPASS -> clean -> BYPASS`)
    //    so pre- and post-execution disk hashes match: still refuses reuse and reports violation on repeat.
    let (_, _, flip_run, _) = cache
        .run_project(
            &project.0,
            &registry,
            &cfg_overrides,
            &proj_rules,
            &inv_rules,
            |_, _| {
                project.write("src/lib.rs", clean);
                let result = check(&project.0).outcome();
                project.write("src/lib.rs", BYPASS);
                result
            },
        )
        .unwrap();
    assert_eq!(flip_run.outcome(), CheckOutcome::Passed);
    assert_eq!(cache.cached_outcome(), None);

    let (_, _, repeat_flip, repeat_flip_diff) = cache
        .run_project(
            &project.0,
            &registry,
            &cfg_overrides,
            &proj_rules,
            &inv_rules,
            |_, snapshot| snapshot.verify_rust_outcome().unwrap(),
        )
        .unwrap();
    assert!(repeat_flip_diff.is_empty());
    assert_eq!(repeat_flip.outcome(), CheckOutcome::Violation);
    assert_eq!(repeat_flip.exit_code(), 1);

    // 3. Snapshot-bound evaluation (`run_roots` and `run_with_snapshot`): overwriting disk with
    //    clean code inside callback before reading the snapshot evaluates the immutable snapshot.
    let mut roots_cache = PlanCache::new();
    let (roots_snap1, _) = roots_cache
        .run_roots(
            [&project.0],
            &registry,
            &proj_rules,
            &inv_rules,
            |_, snap| {
                project.write("src/lib.rs", clean);
                snap.verify_rust_outcome().unwrap()
            },
        )
        .unwrap();
    assert_eq!(roots_snap1.outcome(), CheckOutcome::Violation);
    assert_eq!(roots_snap1.exit_code(), 1);

    project.write("src/lib.rs", BYPASS);
    let (roots_snap2, roots_diff2) = roots_cache
        .run_roots(
            [&project.0],
            &registry,
            &proj_rules,
            &inv_rules,
            |_, snap| snap.verify_rust_outcome().unwrap(),
        )
        .unwrap();
    assert!(roots_diff2.is_empty());
    assert!(roots_snap2.executed_rules().is_empty());
    assert_eq!(roots_snap2.outcome(), CheckOutcome::Violation);
    assert_eq!(roots_snap2.exit_code(), 1);
}

#[test]
fn disabled_rules_validate_roots_with_exit_2_across_cli_sdk_and_callbacks_without_reading_sources()
{
    let workspace = Project::new();
    let valid_root = workspace.0.join("valid");
    let clean_root = workspace.0.join("clean");
    let missing_root = workspace.0.join("missing-dir");
    fs::create_dir_all(valid_root.join("src")).unwrap();
    fs::create_dir_all(clean_root.join("src")).unwrap();
    // Non-UTF-8 `.rs` file proves disabled rules never read source files inside valid roots.
    workspace.write("valid/src/broken.rs", [0xff, 0xfe, 0x00]);
    workspace.write(
        "clean/src/lib.rs",
        "#[test]\nfn ok() {\n    assert_eq!(2, 2);\n}\n",
    );
    workspace.write("plain-file.txt", "not a directory\n");
    let not_a_dir = workspace.0.join("plain-file.txt");

    let disabled =
        RuleInvocationOverrides::new().with_rule(TEST_CONDITIONAL_ASSERTION_ID, RuleState::Off);

    // 1. CLI: missing or non-directory root with disabled rule exits 2; valid root with unreadable
    //    source and disabled rule exits 0 without reading sources.
    let cli_missing = command()
        .current_dir(&workspace.0)
        .arg(&missing_root)
        .args(["--rule", "test-conditional-assertion=off"])
        .output()
        .unwrap();
    assert_eq!(cli_missing.status.code(), Some(2), "{cli_missing:?}");
    assert!(stdout(&cli_missing).is_empty(), "{cli_missing:?}");
    assert!(!stderr(&cli_missing).is_empty(), "{cli_missing:?}");

    let cli_file_root = command()
        .current_dir(&workspace.0)
        .arg(&not_a_dir)
        .args(["--rule", "test-conditional-assertion=off"])
        .output()
        .unwrap();
    assert_eq!(cli_file_root.status.code(), Some(2), "{cli_file_root:?}");
    assert!(stdout(&cli_file_root).is_empty(), "{cli_file_root:?}");
    assert!(!stderr(&cli_file_root).is_empty(), "{cli_file_root:?}");

    let cli_valid_disabled = command()
        .current_dir(&workspace.0)
        .arg(&valid_root)
        .args(["--rule", "test-conditional-assertion=off"])
        .output()
        .unwrap();
    assert_eq!(
        cli_valid_disabled.status.code(),
        Some(0),
        "{cli_valid_disabled:?}"
    );
    assert!(
        stdout(&cli_valid_disabled).contains("all rules disabled"),
        "{cli_valid_disabled:?}"
    );

    // 2. SDK (`check_roots_with_profile` and `check_project_roots`): empty list and missing root
    //    fail with exit 2; valid root with disabled rule returns Passed (0) without scanning.
    let sdk_empty =
        check_roots_with_profile(Vec::<PathBuf>::new(), &ProjectProfile::new(), &disabled)
            .unwrap_err();
    assert_eq!(sdk_empty.exit_code(), 2);
    assert!(matches!(sdk_empty, ProjectCheckError::Config(_)));

    let sdk_missing = check_roots_with_profile(
        [&valid_root, &missing_root],
        &ProjectProfile::new(),
        &disabled,
    )
    .unwrap_err();
    assert_eq!(sdk_missing.exit_code(), 2);
    assert!(matches!(sdk_missing, ProjectCheckError::Config(_)));

    let sdk_control =
        check_roots_with_profile([&valid_root], &ProjectProfile::new(), &disabled).unwrap();
    assert!(!sdk_control.scanned());
    assert_eq!(sdk_control.exit_code(), 0);
    assert_eq!(sdk_control.outcome(), CheckOutcome::Passed);

    let proj_empty = check_project_roots(
        &workspace.0,
        Vec::<PathBuf>::new(),
        &ConfigInvocationOverrides::new(),
        &ProjectProfile::new(),
        &disabled,
    )
    .unwrap_err();
    assert_eq!(proj_empty.exit_code(), 2);

    let proj_control = check_project_roots(
        &workspace.0,
        [&valid_root],
        &ConfigInvocationOverrides::new(),
        &ProjectProfile::new(),
        &disabled,
    )
    .unwrap();
    assert!(!proj_control.scanned());
    assert_eq!(proj_control.exit_code(), 0);

    // 3. Callbacks (`PlanCache::run_roots`): empty list and missing root with disabled rule
    //    propagate exit 2, invoke 0 callbacks, and clear cached plan/outcomes; valid root with
    //    disabled rule returns Passed (0) with 0 callbacks and 0 source reads.
    let registry = RuleRegistry::builtin();
    let mut cache = PlanCache::new();
    let (warm, _) = cache
        .run_roots(
            [&clean_root],
            &registry,
            &ProjectProfile::new(),
            &RuleInvocationOverrides::new(),
            |_, snap| snap.verify_rust_outcome().unwrap(),
        )
        .unwrap();
    assert_eq!(warm.exit_code(), 0);
    assert!(cache.last_plan().is_some());
    assert_eq!(cache.cached_outcome(), Some(CheckOutcome::Passed));

    let mut callbacks = 0usize;
    let cb_empty_err = cache
        .run_roots(
            Vec::<PathBuf>::new(),
            &registry,
            &ProjectProfile::new(),
            &disabled,
            |_, _| {
                callbacks += 1;
                CheckOutcome::Passed
            },
        )
        .unwrap_err();
    assert_eq!(cb_empty_err.exit_code(), 2);
    assert!(matches!(cb_empty_err, ProjectCheckError::Config(_)));
    assert_eq!(callbacks, 0);
    assert_eq!(cache.last_plan(), None);
    assert_eq!(cache.cached_outcome(), None);

    let _ = cache
        .run_roots(
            [&clean_root],
            &registry,
            &ProjectProfile::new(),
            &RuleInvocationOverrides::new(),
            |_, snap| snap.verify_rust_outcome().unwrap(),
        )
        .unwrap();
    assert!(cache.last_plan().is_some());
    assert_eq!(cache.cached_outcome(), Some(CheckOutcome::Passed));

    let cb_missing_err = cache
        .run_roots(
            [&valid_root, &missing_root],
            &registry,
            &ProjectProfile::new(),
            &disabled,
            |_, _| {
                callbacks += 1;
                CheckOutcome::Passed
            },
        )
        .unwrap_err();
    assert_eq!(cb_missing_err.exit_code(), 2);
    assert!(matches!(cb_missing_err, ProjectCheckError::Config(_)));
    assert_eq!(callbacks, 0);
    assert_eq!(cache.last_plan(), None);
    assert_eq!(cache.cached_outcome(), None);

    let (cb_control, _) = cache
        .run_roots(
            [&valid_root],
            &registry,
            &ProjectProfile::new(),
            &disabled,
            |_, _| {
                callbacks += 1;
                CheckOutcome::Incomplete
            },
        )
        .unwrap();
    assert_eq!(cb_control.exit_code(), 0);
    assert_eq!(cb_control.outcome(), CheckOutcome::Passed);
    assert!(cb_control.executed_rules().is_empty());
    assert_eq!(callbacks, 0);
}
