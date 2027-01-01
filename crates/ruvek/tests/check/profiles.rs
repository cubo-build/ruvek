// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fs;

use ruvek::check::CheckOutcome;
use ruvek::check::profiles::{
    DuplicateRuleError, InvocationOverrides as RuleInvocationOverrides, PlanCache, Precedence,
    ProfileError, ProjectCheckError, ProjectProfile, RuleAlias, RuleDescriptor, RuleExamples,
    RuleModule, RuleRegistry, RuleState, SetupRequirement, TEST_CONDITIONAL_ASSERTION_ID,
    check_project, load_and_resolve, resolve_and_run, resolve_with_config,
};
use ruvek::sdk::init::{
    InvocationOverrides as ConfigInvocationOverrides, Preset, ValueSource, load_project,
    resolve_effective,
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
        registry.register_alias(RuleAlias::new("layer-boundaries", STUB_LAYERS_RULE_ID));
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
    assert!(outcome.report().is_none());
    assert!(!outcome.plan().check_module_enabled());
    assert!(
        outcome
            .plan()
            .rule(TEST_CONDITIONAL_ASSERTION_ID)
            .unwrap()
            .is_off()
    );

    // CLI path: same shared config yields exit 0 without touching broken.rs.
    let output = project.check();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(stdout(&output).contains("all rules disabled"), "{output:?}");
    assert!(stderr(&output).is_empty(), "{output:?}");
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
    assert_eq!(diff.unchanged_rules(), &[TEST_CONDITIONAL_ASSERTION_ID]);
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

    let loaded = load_project(&project.0).unwrap();
    let config = resolve_effective(
        loaded.exists().then_some(loaded.config()),
        &ConfigInvocationOverrides::new(),
    );
    let plan = resolve_with_config(
        &registry,
        &config,
        &ProjectProfile::new().with_rule(FAKE_SQL_ID, RuleState::Off),
        &RuleInvocationOverrides::new(),
    )
    .unwrap();
    assert!(plan.rule(FAKE_SQL_ID).unwrap().is_off());

    let mut sql_reads = 0usize;
    let exec = resolve_and_run(
        &registry,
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
    assert_eq!(exec.exit_code(), 0);
    assert_eq!(sql_reads, 0);
    assert_eq!(exec.executed_rules(), &[TEST_CONDITIONAL_ASSERTION_ID]);
}
