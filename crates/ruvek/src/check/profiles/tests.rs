// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::check::CheckOutcome;
use crate::sdk::init::{
    InvocationOverrides as ConfigInvocationOverrides, ProjectConfig, resolve_effective,
};

use super::{
    AnalysisSnapshot, DuplicateRuleError, InvocationOverrides, PlanCache, Precedence, Preset,
    ProfileError, ProjectCheckError, ProjectProfile, RuleAlias, RuleAvailability, RuleDescriptor,
    RuleExamples, RuleRegistry, RuleState, SetupRequirement, TEST_CONDITIONAL_ASSERTION,
    TEST_CONDITIONAL_ASSERTION_ID, check_with_profile, resolve, resolve_and_run,
};

const FAKE_SQL_RULE_ID: &str = "fake-sql-migration";
const FAKE_STYLE_RULE_ID: &str = "fake-style-check";
const FAKE_NEIGHBOR_RULE_ID: &str = "fake-builder-restriction";

const FAKE_SQL_SETTINGS: &[SetupRequirement] = &[SetupRequirement {
    key: "migrations_dir",
    description: "directory containing SQL migration files for the test stub",
    action: "Provide `migrations_dir` for `fake-sql-migration` or set the rule to `off`.",
}];

const FAKE_SQL_RULE: RuleDescriptor = RuleDescriptor::new(
    FAKE_SQL_RULE_ID,
    "Fake SQL migration rule used only to verify disabled rules read no files.",
    "Migration files must be valid when the fake SQL tool is blocking.",
    "Test-only SQL migration files under the configured migrations_dir.",
    RuleExamples {
        violating: "DROP TABLE users;",
        preserving: "ALTER TABLE users ADD COLUMN active BOOLEAN DEFAULT true;",
    },
    RuleState::Off,
    RuleState::Blocking,
)
.with_required_settings(FAKE_SQL_SETTINGS);

const FAKE_STYLE_RULE: RuleDescriptor = RuleDescriptor::new(
    FAKE_STYLE_RULE_ID,
    "Fake style rule used to verify precedence and isolation.",
    "Identifiers must follow the test stub style.",
    "Test-only style inputs.",
    RuleExamples {
        violating: "fn BadName() {}",
        preserving: "fn good_name() {}",
    },
    RuleState::Off,
    RuleState::Off,
);

const FAKE_NEIGHBOR_RULE: RuleDescriptor = RuleDescriptor::new(
    FAKE_NEIGHBOR_RULE_ID,
    "Fake neighboring restriction that stays off unless explicitly enabled.",
    "Clean builders remain unaffected unless this neighboring rule is opted in.",
    "Test-only builder shapes.",
    RuleExamples {
        violating: "Builder::new().flag(true)",
        preserving: "Builder::new().with_mode(Mode::Strict)",
    },
    RuleState::Off,
    RuleState::Off,
);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::temp_dir().canonicalize().unwrap();
        loop {
            let path = base.join(format!(
                "ruvek-profiles-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("could not create temp dir: {error}"),
            }
        }
    }

    fn write(&self, relative: &str, bytes: impl AsRef<[u8]>) -> PathBuf {
        let path = self.0.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn registry_with_fake_sql() -> RuleRegistry {
    let mut registry = RuleRegistry::builtin();
    registry.register(FAKE_SQL_RULE).unwrap();
    registry.register(FAKE_STYLE_RULE).unwrap();
    registry.register(FAKE_NEIGHBOR_RULE).unwrap();
    registry
        .register_alias(RuleAlias::new("sql-migration-stub", FAKE_SQL_RULE_ID))
        .unwrap();
    registry
}

#[test]
fn builtin_registry_exposes_only_admitted_framework_rules() {
    let mut registry = RuleRegistry::builtin();
    let rules: Vec<_> = registry.rules().collect();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0], &crate::check::layers::RULE_DESCRIPTOR);
    assert_eq!(rules[1], &TEST_CONDITIONAL_ASSERTION);
    for rule in &rules {
        assert!(!rule.property().is_empty());
        assert!(!rule.supported_scope().is_empty());
        assert!(!rule.examples().violating.is_empty());
        assert!(!rule.examples().preserving.is_empty());
    }
    assert_eq!(
        registry
            .rule("conditional-only-assertion")
            .map(RuleDescriptor::id),
        Some(TEST_CONDITIONAL_ASSERTION_ID)
    );
    assert_eq!(
        registry.register(TEST_CONDITIONAL_ASSERTION),
        Err(DuplicateRuleError::new(TEST_CONDITIONAL_ASSERTION_ID))
    );
}

#[test]
fn registry_rejects_alias_and_canonical_id_collisions_in_both_orders_with_exit_2() {
    let mut registry = RuleRegistry::builtin();

    // Order 1: alias `conditional-only-assertion` exists, then a rule tries to claim it as canonical ID.
    let colliding_rule = RuleDescriptor::new(
        "conditional-only-assertion",
        "Colliding rule attempting to hijack an existing alias.",
        "Must be rejected before registration.",
        "None.",
        RuleExamples {
            violating: "fn a() {}",
            preserving: "fn b() {}",
        },
        RuleState::Off,
        RuleState::Off,
    );
    let err_rule_after_alias = registry.register(colliding_rule).unwrap_err();
    assert_eq!(err_rule_after_alias.exit_code(), 2);
    assert!(err_rule_after_alias.is_alias_collision());
    assert_eq!(
        registry
            .rule("conditional-only-assertion")
            .map(RuleDescriptor::id),
        Some(TEST_CONDITIONAL_ASSERTION_ID)
    );

    // Order 2: canonical rule `test-conditional-assertion` exists, then an alias tries to use it as former.
    let err_alias_after_rule = registry
        .register_alias(RuleAlias::new(
            TEST_CONDITIONAL_ASSERTION_ID,
            FAKE_STYLE_RULE_ID,
        ))
        .unwrap_err();
    assert_eq!(err_alias_after_rule.exit_code(), 2);
    assert!(err_alias_after_rule.is_alias_collision());
    assert_eq!(
        registry
            .rule(TEST_CONDITIONAL_ASSERTION_ID)
            .map(RuleDescriptor::id),
        Some(TEST_CONDITIONAL_ASSERTION_ID)
    );
}

#[test]
fn rule_state_and_preset_parse_blocking_off_and_framework_only() {
    assert_eq!("blocking".parse::<RuleState>(), Ok(RuleState::Blocking));
    assert_eq!("off".parse::<RuleState>(), Ok(RuleState::Off));
    assert!("warn".parse::<RuleState>().is_err());
    assert!("deny".parse::<RuleState>().is_err());

    assert_eq!("framework".parse::<Preset>(), Ok(Preset::Framework));
    assert!("clippy-all".parse::<Preset>().is_err());
}

#[test]
fn disabled_fake_sql_rule_opens_no_malformed_migration_files() {
    let workspace = TempDir::new("disabled-sql");
    let malformed = workspace.write("migrations/001_broken.sql", [0xff, 0xfe, 0x00]);
    let registry = registry_with_fake_sql();
    let project = ProjectProfile::new().with_rule(FAKE_SQL_RULE_ID, RuleState::Off);
    let invocation = InvocationOverrides::new();

    let mut sql_reads = 0usize;
    let result = resolve_and_run(&registry, &project, &invocation, |rule| {
        if rule.id() == FAKE_SQL_RULE_ID {
            sql_reads += 1;
            let _ = fs::read_to_string(&malformed);
            return CheckOutcome::Incomplete;
        }
        CheckOutcome::Passed
    })
    .unwrap();

    assert_eq!(result.exit_code(), 0);
    assert_eq!(result.outcome(), CheckOutcome::Passed);
    assert_eq!(sql_reads, 0);
    assert_eq!(result.executed_rules(), &[TEST_CONDITIONAL_ASSERTION_ID]);
    assert!(result.plan().rule(FAKE_SQL_RULE_ID).unwrap().is_off());
}

#[test]
fn blocking_violation_returns_exit_1_and_control_recovers_without_leaked_state() {
    let workspace = TempDir::new("blocking-and-control");
    let clean = "#[test]\nfn clean() {\n    assert_eq!(2 + 2, 4);\n}\n";
    let bypass = "#[test]\nfn bypass() {\n    if std::env::var_os(\"X\").is_some() {\n        assert_eq!(2 + 2, 4);\n    }\n}\n";
    workspace.write("src/lib.rs", clean);

    let project = ProjectProfile::new().with_preset(Preset::Framework);
    let invocation = InvocationOverrides::new();

    let before = check_with_profile(&workspace.0, &project, &invocation).unwrap();
    assert_eq!(before.outcome(), CheckOutcome::Passed);
    assert!(before.scanned());

    workspace.write("src/lib.rs", bypass);
    let violation = check_with_profile(&workspace.0, &project, &invocation).unwrap();
    assert_eq!(violation.outcome(), CheckOutcome::Violation);
    assert_eq!(violation.exit_code(), 1);
    assert_eq!(before.plan().snapshot(), violation.plan().snapshot());

    workspace.write("src/lib.rs", clean);
    let after = check_with_profile(&workspace.0, &project, &invocation).unwrap();
    assert_eq!(after.outcome(), CheckOutcome::Passed);
    assert_eq!(before.plan().snapshot(), after.plan().snapshot());

    // Turning the rule off skips discovery even when a malformed Rust file exists.
    workspace.write("src/broken.rs", "fn broken(\n");
    let off = InvocationOverrides::new().with_rule(TEST_CONDITIONAL_ASSERTION_ID, RuleState::Off);
    let off_outcome = check_with_profile(&workspace.0, &project, &off).unwrap();
    assert!(!off_outcome.scanned());
    assert_eq!(off_outcome.exit_code(), 0);
    assert!(
        off_outcome
            .plan()
            .rule(TEST_CONDITIONAL_ASSERTION_ID)
            .unwrap()
            .is_off()
    );

    // modules.check = false in ruvek.toml also skips discovery in check_with_profile.
    workspace.write("ruvek.toml", "version = 1\n\n[modules]\ncheck = false\n");
    let disabled_by_config = check_with_profile(&workspace.0, &project, &invocation).unwrap();
    assert!(!disabled_by_config.scanned());
    assert_eq!(disabled_by_config.exit_code(), 0);

    // Missing root with rule off still stops with exit 2 for invalid scope.
    let missing_root = workspace.0.join("does-not-exist");
    let missing_err = check_with_profile(&missing_root, &project, &off).unwrap_err();
    assert_eq!(missing_err.exit_code(), 2);
}

#[test]
fn clean_builder_passes_without_triggering_assertion_rule_or_neighboring_restriction() {
    let workspace = TempDir::new("clean-builder");
    workspace.write(
        "src/builder.rs",
        r#"
struct ClientBuilder {
    retries: usize,
}

impl ClientBuilder {
    fn new() -> Self {
        Self { retries: 0 }
    }

    fn retries(mut self, retries: usize) -> Self {
        self.retries = retries;
        self
    }

    fn on_ready(self, _: impl FnOnce()) -> Self {
        self
    }
}

#[test]
fn clean_builder_usage_preserves_unconditional_assertion() {
    let ready = std::env::var_os("READY").is_some();
    let builder = ClientBuilder::new()
        .retries(2)
        .on_ready(|| {
            if ready {
                assert!(ready);
            }
        });
    assert_eq!(builder.retries, 2);
}
"#,
    );

    let outcome = check_with_profile(
        &workspace.0,
        &ProjectProfile::new().with_preset(Preset::Framework),
        &InvocationOverrides::new(),
    )
    .unwrap();
    assert!(outcome.scanned());
    assert_eq!(outcome.exit_code(), 0);
    assert_eq!(outcome.outcome(), CheckOutcome::Passed);
}

#[test]
fn unknown_id_ambiguous_alias_missing_setting_and_unavailable_rule_stop_with_exit_2_before_execution()
 {
    let mut registry = registry_with_fake_sql();
    registry
        .register_alias(RuleAlias::new(
            "shared-alias",
            TEST_CONDITIONAL_ASSERTION_ID,
        ))
        .unwrap();
    registry
        .register_alias(RuleAlias::new("shared-alias", FAKE_STYLE_RULE_ID))
        .unwrap();

    let unavailable = RuleDescriptor::new(
        "required-unavailable-check",
        "Required check whose tool is unavailable.",
        "Required policy must be verified before passing.",
        "Workspace policy files.",
        RuleExamples {
            violating: "unsafe {}",
            preserving: "fn safe() {}",
        },
        RuleState::Off,
        RuleState::Off,
    )
    .with_availability(RuleAvailability::Unavailable {
        reason: "external checker is not installed",
        action: "Install the checker or explicitly set `required-unavailable-check` to `off`.",
    });
    registry.register(unavailable).unwrap();

    // 1. Unknown rule ID
    let mut runs = 0usize;
    let unknown = resolve_and_run(
        &registry,
        &ProjectProfile::new().with_rule("no-such-rule", RuleState::Off),
        &InvocationOverrides::new(),
        |_| {
            runs += 1;
            CheckOutcome::Passed
        },
    )
    .unwrap_err();
    assert_eq!(unknown.exit_code(), 2);
    assert_eq!(runs, 0);
    assert!(matches!(
        unknown.errors(),
        [ProfileError::UnknownRule {
            layer: Precedence::Project,
            id,
        }, ..] if id == "no-such-rule"
    ));

    // 2. Ambiguous alias
    let ambiguous = resolve_and_run(
        &registry,
        &ProjectProfile::new().with_rule(FAKE_SQL_RULE_ID, RuleState::Off),
        &InvocationOverrides::new().with_rule("shared-alias", RuleState::Blocking),
        |_| {
            runs += 1;
            CheckOutcome::Passed
        },
    )
    .unwrap_err();
    assert_eq!(ambiguous.exit_code(), 2);
    assert_eq!(runs, 0);
    assert_eq!(
        ambiguous.errors(),
        &[ProfileError::AmbiguousAlias {
            layer: Precedence::Invocation,
            alias: "shared-alias".to_owned(),
            candidates: vec![FAKE_STYLE_RULE_ID, TEST_CONDITIONAL_ASSERTION_ID],
        }]
    );

    // 3. Missing required setting for blocking fake SQL rule
    let missing_setting = resolve_and_run(
        &registry,
        &ProjectProfile::new(),
        &InvocationOverrides::new(),
        |_| {
            runs += 1;
            CheckOutcome::Passed
        },
    )
    .unwrap_err();
    assert_eq!(missing_setting.exit_code(), 2);
    assert_eq!(runs, 0);
    assert!(matches!(
        missing_setting.errors(),
        [ProfileError::MissingRequiredSetting {
            rule: FAKE_SQL_RULE_ID,
            key: "migrations_dir",
            ..
        }]
    ));

    // 4. Required unavailable rule cannot be masked by an unrelated style rule
    let unavailable_err = resolve_and_run(
        &registry,
        &ProjectProfile::new()
            .with_rule(FAKE_SQL_RULE_ID, RuleState::Off)
            .with_rule(FAKE_STYLE_RULE_ID, RuleState::Blocking)
            .with_rule("required-unavailable-check", RuleState::Blocking),
        &InvocationOverrides::new(),
        |_| {
            runs += 1;
            CheckOutcome::Violation
        },
    )
    .unwrap_err();
    assert_eq!(unavailable_err.exit_code(), 2);
    assert_eq!(runs, 0);
    assert!(matches!(
        unavailable_err.errors(),
        [ProfileError::UnavailableRule {
            rule: "required-unavailable-check",
            ..
        }]
    ));
}

#[test]
fn precedence_applies_default_preset_project_and_invocation_in_order() {
    let registry = registry_with_fake_sql();
    let project = ProjectProfile::new()
        .with_preset(Preset::Framework)
        .with_rule("sql-migration-stub", RuleState::Blocking)
        .with_setting("sql-migration-stub", "migrations_dir", "db/migrations")
        .with_rule(FAKE_STYLE_RULE_ID, RuleState::Blocking);
    let invocation = InvocationOverrides::new()
        .with_rule(FAKE_SQL_RULE_ID, RuleState::Off)
        .with_setting(FAKE_SQL_RULE_ID, "migrations_dir", "override/migrations");

    let plan = resolve(&registry, &project, &invocation).unwrap();
    assert_eq!(plan.preset(), Preset::Framework);
    assert_eq!(plan.preset_source(), Precedence::Project);

    let assertion = plan.rule(TEST_CONDITIONAL_ASSERTION_ID).unwrap();
    assert_eq!(assertion.state(), RuleState::Blocking);
    assert_eq!(assertion.state_source(), Precedence::Default);

    let sql = plan.rule(FAKE_SQL_RULE_ID).unwrap();
    assert_eq!(sql.state(), RuleState::Off);
    assert_eq!(sql.state_source(), Precedence::Invocation);
    assert_eq!(
        sql.setting("migrations_dir")
            .map(|s| (s.value(), s.source())),
        Some(("override/migrations", Precedence::Invocation))
    );

    let style = plan.rule(FAKE_STYLE_RULE_ID).unwrap();
    assert_eq!(style.state(), RuleState::Blocking);
    assert_eq!(style.state_source(), Precedence::Project);

    // Neighboring builder restriction stays off without being broadened by enabling style.
    let neighbor = plan.rule(FAKE_NEIGHBOR_RULE_ID).unwrap();
    assert_eq!(neighbor.state(), RuleState::Off);
    assert_eq!(neighbor.state_source(), Precedence::Default);

    assert_eq!(
        plan.used_aliases(),
        &[RuleAlias::new("sql-migration-stub", FAKE_SQL_RULE_ID)]
    );
}

#[test]
fn conflicting_overrides_return_exit_2_without_retaining_cached_pass_or_running_disabled_rules() {
    let workspace = TempDir::new("conflict-cache");
    workspace.write(
        "src/lib.rs",
        "#[test]\nfn clean() {\n    assert_eq!(2 + 2, 4);\n}\n",
    );
    let snapshot = AnalysisSnapshot::from_rust_sources(&workspace.0).unwrap();

    let registry = registry_with_fake_sql();
    let mut cache = PlanCache::new();

    let valid_project = ProjectProfile::new().with_rule(FAKE_SQL_RULE_ID, RuleState::Off);
    let valid_invocation = InvocationOverrides::new();

    // Without an immutable snapshot, outcomes are never retained for reuse across invocations.
    let mut unverified_calls = 0usize;
    let (unverified, unverified_diff) = cache
        .run(&registry, &valid_project, &valid_invocation, |rule| {
            unverified_calls += 1;
            assert_ne!(rule.id(), FAKE_SQL_RULE_ID);
            CheckOutcome::Passed
        })
        .unwrap();
    assert_eq!(unverified.exit_code(), 0);
    assert!(!unverified_diff.is_empty());
    assert_eq!(unverified_calls, 1);
    assert_eq!(cache.cached_outcome(), None);

    let (unverified_repeat, unverified_repeat_diff) = cache
        .run(&registry, &valid_project, &valid_invocation, |rule| {
            unverified_calls += 1;
            assert_ne!(rule.id(), FAKE_SQL_RULE_ID);
            CheckOutcome::Passed
        })
        .unwrap();
    assert_eq!(unverified_repeat.exit_code(), 0);
    assert!(unverified_repeat_diff.is_empty());
    assert_eq!(unverified_calls, 2);
    assert_eq!(cache.cached_outcome(), None);

    // With a verified immutable snapshot evaluation, the clean outcome is cached until invalidated.
    let (first, first_diff) = cache
        .run_with_snapshot(
            &registry,
            Some(&snapshot),
            &valid_project,
            &valid_invocation,
            |rule, rule_snapshot| {
                assert_ne!(rule.id(), FAKE_SQL_RULE_ID);
                rule_snapshot.verify_rust_outcome().unwrap()
            },
        )
        .unwrap();
    assert_eq!(first.exit_code(), 0);
    assert!(first_diff.is_empty());
    assert_eq!(cache.cached_outcome(), Some(CheckOutcome::Passed));

    // Conflict between alias and canonical ID in the same project layer clears all cached state.
    let conflicting_project = ProjectProfile::new()
        .with_rule("conditional-only-assertion", RuleState::Off)
        .with_rule(TEST_CONDITIONAL_ASSERTION_ID, RuleState::Blocking)
        .with_rule(FAKE_SQL_RULE_ID, RuleState::Off);

    let mut runs_after_conflict = 0usize;
    let err = cache
        .run_with_snapshot(
            &registry,
            Some(&snapshot),
            &conflicting_project,
            &valid_invocation,
            |_, _| {
                runs_after_conflict += 1;
                CheckOutcome::Passed
            },
        )
        .unwrap_err();
    assert_eq!(err.exit_code(), 2);
    assert_eq!(runs_after_conflict, 0);
    assert_eq!(cache.cached_outcome(), None);
    assert_eq!(cache.last_plan(), None);
    assert_eq!(
        err.errors(),
        &[ProfileError::ConflictingOverride {
            layer: Precedence::Project,
            rule: TEST_CONDITIONAL_ASSERTION_ID,
            first: "conditional-only-assertion".to_owned(),
            second: TEST_CONDITIONAL_ASSERTION_ID.to_owned(),
        }]
    );
}

#[test]
fn cold_and_incremental_plans_match_and_cache_recomputes_only_affected_or_removed_rules() {
    let workspace = TempDir::new("incremental-selective");
    workspace.write(
        "src/lib.rs",
        "#[test]\nfn clean() {\n    assert_eq!(2 + 2, 4);\n}\n",
    );
    // Malformed SQL stays unread while FAKE_SQL_RULE_ID is off.
    workspace.write("migrations/001_broken.sql", [0xff, 0xfe, 0x00]);
    let snapshot = AnalysisSnapshot::from_rust_sources(&workspace.0)
        .unwrap()
        .with_rule_bytes(FAKE_STYLE_RULE_ID, b"fn BadName() {}")
        .unwrap();

    let registry = registry_with_fake_sql();
    let base_project = ProjectProfile::new().with_rule(FAKE_SQL_RULE_ID, RuleState::Off);
    let base_invocation =
        InvocationOverrides::new().with_rule(FAKE_STYLE_RULE_ID, RuleState::Blocking);

    let cold = resolve(&registry, &base_project, &base_invocation).unwrap();
    let mut cache = PlanCache::new();
    let mut total_calls = 0usize;
    let (first_run, _) = cache
        .run_with_snapshot(
            &registry,
            Some(&snapshot),
            &base_project,
            &base_invocation,
            |rule, rule_snapshot| {
                total_calls += 1;
                assert_ne!(rule.id(), FAKE_SQL_RULE_ID);
                if rule.id() == FAKE_STYLE_RULE_ID {
                    rule_snapshot
                        .evaluate_bytes(|bytes| {
                            if bytes.windows(7).any(|window| window == b"BadName") {
                                CheckOutcome::Violation
                            } else {
                                CheckOutcome::Passed
                            }
                        })
                        .unwrap()
                } else {
                    rule_snapshot.verify_rust_outcome().unwrap()
                }
            },
        )
        .unwrap();
    assert_eq!(&cold, first_run.plan());
    assert_eq!(total_calls, 2);
    assert_eq!(
        first_run.executed_rules(),
        &[FAKE_STYLE_RULE_ID, TEST_CONDITIONAL_ASSERTION_ID]
    );
    assert_eq!(first_run.outcome(), CheckOutcome::Violation);
    let first_snapshot = first_run.plan().snapshot();

    // Control: repeat run on unchanged root, sources, and plan reuses cached outcomes (0 callbacks).
    let (repeat_run, repeat_diff) = cache
        .run_with_snapshot(
            &registry,
            Some(&snapshot),
            &base_project,
            &base_invocation,
            |_, _| {
                total_calls += 1;
                CheckOutcome::Incomplete
            },
        )
        .unwrap();
    assert!(repeat_diff.is_empty());
    assert_eq!(repeat_run.plan().snapshot(), first_snapshot);
    assert!(repeat_run.executed_rules().is_empty());
    assert_eq!(total_calls, 2);
    assert_eq!(repeat_run.outcome(), CheckOutcome::Violation);

    // Turning FAKE_STYLE_RULE_ID off discards its stale Violation without re-running unchanged rules.
    let off_invocation = InvocationOverrides::new().with_rule(FAKE_STYLE_RULE_ID, RuleState::Off);
    let (off_run, off_diff) = cache
        .run_with_snapshot(
            &registry,
            Some(&snapshot),
            &base_project,
            &off_invocation,
            |_, _| {
                total_calls += 1;
                CheckOutcome::Incomplete
            },
        )
        .unwrap();
    assert_eq!(off_diff.changed_rules(), &[FAKE_STYLE_RULE_ID]);
    assert!(off_diff.removed_rules().is_empty());
    assert_eq!(
        off_diff.unchanged_rules(),
        &[
            crate::check::layers::RULE_ID,
            FAKE_NEIGHBOR_RULE_ID,
            FAKE_SQL_RULE_ID,
            TEST_CONDITIONAL_ASSERTION_ID,
        ]
    );
    assert!(off_run.executed_rules().is_empty());
    assert_eq!(total_calls, 2);
    assert_eq!(off_run.outcome(), CheckOutcome::Passed);

    // Re-enabling FAKE_STYLE_RULE_ID recomputes ONLY FAKE_STYLE_RULE_ID, not TEST_CONDITIONAL_ASSERTION_ID.
    let (reenabled_run, _) = cache
        .run_with_snapshot(
            &registry,
            Some(&snapshot),
            &base_project,
            &base_invocation,
            |rule, rule_snapshot| {
                total_calls += 1;
                assert_eq!(rule.id(), FAKE_STYLE_RULE_ID);
                rule_snapshot
                    .evaluate_bytes(|bytes| {
                        assert_eq!(bytes, b"fn BadName() {}");
                        CheckOutcome::Violation
                    })
                    .unwrap()
            },
        )
        .unwrap();
    assert_eq!(reenabled_run.executed_rules(), &[FAKE_STYLE_RULE_ID]);
    assert_eq!(total_calls, 3);
    assert_eq!(reenabled_run.outcome(), CheckOutcome::Violation);

    // Removing FAKE_STYLE_RULE_ID from the registry is reported in diff.removed_rules() and
    // discards its stale Violation without re-running TEST_CONDITIONAL_ASSERTION_ID.
    let mut reduced_registry = RuleRegistry::builtin();
    reduced_registry.register(FAKE_SQL_RULE).unwrap();
    reduced_registry.register(FAKE_NEIGHBOR_RULE).unwrap();
    let (removed_run, removed_diff) = cache
        .run_with_snapshot(
            &reduced_registry,
            Some(&snapshot),
            &base_project,
            &InvocationOverrides::new(),
            |_, _| {
                total_calls += 1;
                CheckOutcome::Incomplete
            },
        )
        .unwrap();
    assert_eq!(removed_diff.removed_rules(), &[FAKE_STYLE_RULE_ID]);
    assert!(removed_run.executed_rules().is_empty());
    assert_eq!(total_calls, 3);
    assert_eq!(removed_run.outcome(), CheckOutcome::Passed);
}

#[test]
fn plan_cache_invalidates_between_project_a_and_b_and_after_source_edits_with_same_plan() {
    let project_a = TempDir::new("cache-project-a");
    let project_b = TempDir::new("cache-project-b");
    let clean = "#[test]\nfn clean() {\n    assert_eq!(2 + 2, 4);\n}\n";
    let bypass = "#[test]\nfn bypass() {\n    if std::env::var_os(\"X\").is_some() {\n        assert_eq!(2 + 2, 4);\n    }\n}\n";

    project_a.write("ruvek.toml", "version = 1\npreset = \"recommended\"\n");
    project_a.write("src/lib.rs", clean);
    project_a.write("migrations/001_broken.sql", [0xff, 0xfe, 0x00]);

    project_b.write("ruvek.toml", "version = 1\npreset = \"recommended\"\n");
    project_b.write("src/lib.rs", bypass);

    let registry = registry_with_fake_sql();
    let config_overrides = ConfigInvocationOverrides::new();
    let project_rules = ProjectProfile::new().with_rule(FAKE_SQL_RULE_ID, RuleState::Off);
    let invocation_rules = InvocationOverrides::new();

    let mut cache = PlanCache::new();
    let mut callbacks = 0usize;

    // 1. Clean Project A runs once over its immutable snapshot and returns Passed (exit 0),
    //    reading 0 disabled SQL files.
    let (_, _, run_a1, diff_a1) = cache
        .run_project(
            &project_a.0,
            &registry,
            &config_overrides,
            &project_rules,
            &invocation_rules,
            |rule, rule_snapshot| {
                callbacks += 1;
                assert_eq!(rule.id(), TEST_CONDITIONAL_ASSERTION_ID);
                rule_snapshot.verify_rust_outcome().unwrap()
            },
        )
        .unwrap();
    assert!(!diff_a1.is_empty());
    assert_eq!(run_a1.exit_code(), 0);
    assert_eq!(callbacks, 1);

    // 2. Control: repeating unchanged Project A with the same plan reuses cached outcome (0 callbacks).
    let (_, _, run_a_repeat, diff_a_repeat) = cache
        .run_project(
            &project_a.0,
            &registry,
            &config_overrides,
            &project_rules,
            &invocation_rules,
            |_, _| {
                callbacks += 1;
                CheckOutcome::Incomplete
            },
        )
        .unwrap();
    assert!(diff_a_repeat.is_empty());
    assert!(run_a_repeat.executed_rules().is_empty());
    assert_eq!(run_a_repeat.exit_code(), 0);
    assert_eq!(callbacks, 1);

    // 3. Reusing the same PlanCache on Project B (identical plan, violating source) MUST invoke callback.
    let (_, _, run_b, diff_b) = cache
        .run_project(
            &project_b.0,
            &registry,
            &config_overrides,
            &project_rules,
            &invocation_rules,
            |rule, rule_snapshot| {
                callbacks += 1;
                assert_eq!(rule.id(), TEST_CONDITIONAL_ASSERTION_ID);
                rule_snapshot.verify_rust_outcome().unwrap()
            },
        )
        .unwrap();
    assert!(diff_b.is_empty());
    assert_eq!(run_b.executed_rules(), &[TEST_CONDITIONAL_ASSERTION_ID]);
    assert_eq!(run_b.outcome(), CheckOutcome::Violation);
    assert_eq!(run_b.exit_code(), 1);
    assert_eq!(callbacks, 2);

    // 4. Returning to clean Project A re-executes once, then modifying Project A's source with the
    //    exact same plan invalidates the cached pass and reports the new violation.
    let (_, _, run_a_back, diff_a_back) = cache
        .run_project(
            &project_a.0,
            &registry,
            &config_overrides,
            &project_rules,
            &invocation_rules,
            |_, rule_snapshot| {
                callbacks += 1;
                rule_snapshot.verify_rust_outcome().unwrap()
            },
        )
        .unwrap();
    assert!(diff_a_back.is_empty());
    assert_eq!(run_a_back.exit_code(), 0);
    assert_eq!(callbacks, 3);

    project_a.write("src/lib.rs", bypass);
    let (_, _, run_a_edited, diff_a_edited) = cache
        .run_project(
            &project_a.0,
            &registry,
            &config_overrides,
            &project_rules,
            &invocation_rules,
            |rule, rule_snapshot| {
                callbacks += 1;
                assert_eq!(rule.id(), TEST_CONDITIONAL_ASSERTION_ID);
                rule_snapshot.verify_rust_outcome().unwrap()
            },
        )
        .unwrap();
    assert!(diff_a_edited.is_empty());
    assert_eq!(
        run_a_edited.executed_rules(),
        &[TEST_CONDITIONAL_ASSERTION_ID]
    );
    assert_eq!(run_a_edited.outcome(), CheckOutcome::Violation);
    assert_eq!(run_a_edited.exit_code(), 1);
    assert_eq!(callbacks, 4);

    // 5. Explicit file/byte snapshots and `run_with_config` without snapshot also behave soundly.
    let effective = resolve_effective(None, &config_overrides);
    let mut unverified_cfg_runs = 0usize;
    let _ = cache
        .run_with_config(
            &registry,
            &effective,
            &project_rules,
            &invocation_rules,
            |_| {
                unverified_cfg_runs += 1;
                CheckOutcome::Passed
            },
        )
        .unwrap();
    let _ = cache
        .run_with_config(
            &registry,
            &effective,
            &project_rules,
            &invocation_rules,
            |_| {
                unverified_cfg_runs += 1;
                CheckOutcome::Passed
            },
        )
        .unwrap();
    assert_eq!(unverified_cfg_runs, 2);
    assert_eq!(cache.cached_outcome(), None);

    let file_snapshot = AnalysisSnapshot::from_input_files(&project_a.0, ["src/lib.rs"])
        .unwrap()
        .with_rule_input_files(FAKE_STYLE_RULE_ID, ["src/lib.rs"])
        .unwrap();
    let bytes_snapshot = AnalysisSnapshot::from_root_and_bytes(&project_a.0, b"v1").unwrap();
    assert_eq!(
        file_snapshot.canonical_root(),
        bytes_snapshot.canonical_root()
    );
    let style_only = InvocationOverrides::new()
        .with_rule(FAKE_STYLE_RULE_ID, RuleState::Blocking)
        .with_rule(TEST_CONDITIONAL_ASSERTION_ID, RuleState::Off);
    let (file_exec, _) = cache
        .run_with_config_and_snapshot(
            &registry,
            &effective,
            Some(&file_snapshot),
            &project_rules,
            &style_only,
            |_, snap| {
                assert_eq!(
                    snap.canonical_roots(),
                    Some(file_snapshot.canonical_roots())
                );
                assert!(snap.rust_files().is_none());
                let eval = snap
                    .evaluate_files(|files| {
                        assert_eq!(files.len(), 1);
                        assert!(!files.is_empty());
                        assert_eq!(files.iter().count(), 1);
                        assert!(files.get_utf8("src/lib.rs").unwrap().contains("bypass"));
                        CheckOutcome::Violation
                    })
                    .unwrap();
                assert!(eval.is_verified());
                assert_eq!(eval.outcome(), CheckOutcome::Violation);
                eval
            },
        )
        .unwrap();
    assert_eq!(file_exec.outcome(), CheckOutcome::Violation);
    let rust_snap = AnalysisSnapshot::from_rust_sources(&project_a.0).unwrap();
    assert_eq!(
        rust_snap.rust_files().unwrap()[0].display_path(),
        std::path::Path::new("src").join("lib.rs")
    );
    assert!(
        bytes_snapshot
            .with_rule_bytes(TEST_CONDITIONAL_ASSERTION_ID, b"override")
            .is_none()
    );
    assert!(AnalysisSnapshot::from_input_files(&project_a.0, Vec::<&str>::new()).is_none());
    assert!(AnalysisSnapshot::from_input_files(&project_a.0, ["../escape.rs"]).is_none());
}

#[test]
fn callback_mutating_source_to_clean_before_read_never_caches_or_returns_stale_pass() {
    let project = TempDir::new("toctou-regression");
    let clean = "#[test]\nfn clean() {\n    assert_eq!(2 + 2, 4);\n}\n";
    let bypass = "#[test]\nfn bypass() {\n    if std::env::var_os(\"X\").is_some() {\n        assert_eq!(2 + 2, 4);\n    }\n}\n";

    project.write("ruvek.toml", "version = 1\npreset = \"recommended\"\n");
    project.write("src/lib.rs", bypass);

    let registry = RuleRegistry::builtin();
    let config_overrides = ConfigInvocationOverrides::new();
    let project_rules = ProjectProfile::new();
    let invocation_rules = InvocationOverrides::new();

    // 1. Unverified disk re-read: enter with violation, overwrite with clean code inside callback
    //    before reading disk, restore violation after execution, and repeat.
    let mut cache = PlanCache::new();
    let (_, _, first_unverified, _) = cache
        .run_project(
            &project.0,
            &registry,
            &config_overrides,
            &project_rules,
            &invocation_rules,
            |_, _| {
                project.write("src/lib.rs", clean);
                crate::check::check(&project.0).outcome()
            },
        )
        .unwrap();
    assert_eq!(first_unverified.outcome(), CheckOutcome::Passed);
    assert_eq!(cache.cached_outcome(), None);

    project.write("src/lib.rs", bypass);
    let (_, _, repeat_after_restore, repeat_diff) = cache
        .run_project(
            &project.0,
            &registry,
            &config_overrides,
            &project_rules,
            &invocation_rules,
            |_, _| crate::check::check(&project.0).outcome(),
        )
        .unwrap();
    assert!(repeat_diff.is_empty());
    assert_eq!(
        repeat_after_restore.executed_rules(),
        &[TEST_CONDITIONAL_ASSERTION_ID]
    );
    assert_eq!(repeat_after_restore.outcome(), CheckOutcome::Violation);
    assert_eq!(repeat_after_restore.exit_code(), 1);

    // 2. Flip-flop inside callback (`violation -> clean -> violation` before callback returns, so
    //    pre-callback and post-callback file digests on disk are identical): still refuses reuse!
    let (_, _, flip_flop_run, _) = cache
        .run_project(
            &project.0,
            &registry,
            &config_overrides,
            &project_rules,
            &invocation_rules,
            |_, _| {
                project.write("src/lib.rs", clean);
                let observed = crate::check::check(&project.0).outcome();
                project.write("src/lib.rs", bypass);
                observed
            },
        )
        .unwrap();
    assert_eq!(flip_flop_run.outcome(), CheckOutcome::Passed);
    assert_eq!(cache.cached_outcome(), None);

    let (_, _, after_flip_flop, after_flip_diff) = cache
        .run_project(
            &project.0,
            &registry,
            &config_overrides,
            &project_rules,
            &invocation_rules,
            |_, snapshot| snapshot.verify_rust_outcome().unwrap(),
        )
        .unwrap();
    assert!(after_flip_diff.is_empty());
    assert_eq!(
        after_flip_flop.executed_rules(),
        &[TEST_CONDITIONAL_ASSERTION_ID]
    );
    assert_eq!(after_flip_flop.outcome(), CheckOutcome::Violation);
    assert_eq!(after_flip_flop.exit_code(), 1);

    // 3. Immutable snapshot evaluation on `run_project` and `run_roots`: entering with violation,
    //    writing clean code inside callback before evaluating the snapshot, restoring violation,
    //    and repeating never produces or reuses a false pass on either run.
    let mut snapshot_cache = PlanCache::new();
    let (_, _, snap_run1, _) = snapshot_cache
        .run_project(
            &project.0,
            &registry,
            &config_overrides,
            &project_rules,
            &invocation_rules,
            |_, snapshot| {
                project.write("src/lib.rs", clean);
                snapshot.verify_rust_outcome().unwrap()
            },
        )
        .unwrap();
    assert_eq!(snap_run1.outcome(), CheckOutcome::Violation);
    assert_eq!(snap_run1.exit_code(), 1);

    project.write("src/lib.rs", bypass);
    let (_, _, snap_run2, snap_diff2) = snapshot_cache
        .run_project(
            &project.0,
            &registry,
            &config_overrides,
            &project_rules,
            &invocation_rules,
            |_, snapshot| snapshot.verify_rust_outcome().unwrap(),
        )
        .unwrap();
    assert!(snap_diff2.is_empty());
    assert_eq!(snap_run2.outcome(), CheckOutcome::Violation);
    assert_eq!(snap_run2.exit_code(), 1);

    let mut roots_cache = PlanCache::new();
    let (roots_unverified, _) = roots_cache
        .run_roots(
            [&project.0],
            &registry,
            &project_rules,
            &invocation_rules,
            |_, _| {
                project.write("src/lib.rs", clean);
                crate::check::check_roots([&project.0]).outcome()
            },
        )
        .unwrap();
    assert_eq!(roots_unverified.outcome(), CheckOutcome::Passed);
    assert_eq!(roots_cache.cached_outcome(), None);

    project.write("src/lib.rs", bypass);
    let (roots_repeat, roots_repeat_diff) = roots_cache
        .run_roots(
            [&project.0],
            &registry,
            &project_rules,
            &invocation_rules,
            |_, snapshot| snapshot.verify_rust_outcome().unwrap(),
        )
        .unwrap();
    assert!(roots_repeat_diff.is_empty());
    assert_eq!(
        roots_repeat.executed_rules(),
        &[TEST_CONDITIONAL_ASSERTION_ID]
    );
    assert_eq!(roots_repeat.outcome(), CheckOutcome::Violation);
    assert_eq!(roots_repeat.exit_code(), 1);
}

#[test]
fn run_roots_with_disabled_rules_validates_arguments_propagates_exit_2_and_clears_cache() {
    let clean_root = TempDir::new("roots-disabled-clean");
    let broken_valid_root = TempDir::new("roots-disabled-broken");
    clean_root.write(
        "src/lib.rs",
        "#[test]\nfn ok() {\n    assert_eq!(1, 1);\n}\n",
    );
    broken_valid_root.write("src/broken.rs", [0xff, 0xfe, 0x00]);
    let missing_root = broken_valid_root.0.join("does-not-exist");

    let registry = RuleRegistry::builtin();
    let project = ProjectProfile::new();
    let enabled = InvocationOverrides::new();
    let disabled =
        InvocationOverrides::new().with_rule(TEST_CONDITIONAL_ASSERTION_ID, RuleState::Off);

    let mut cache = PlanCache::new();

    // Warm cache with a verified pass so `last_plan` and `cached_outcome` are populated.
    let (warm, _) = cache
        .run_roots([&clean_root.0], &registry, &project, &enabled, |_, snap| {
            snap.verify_rust_outcome().unwrap()
        })
        .unwrap();
    assert_eq!(warm.exit_code(), 0);
    assert!(cache.last_plan().is_some());
    assert_eq!(cache.cached_outcome(), Some(CheckOutcome::Passed));

    // 1. Empty root list with rule disabled propagates exit 2 and clears all cached state.
    let mut callbacks = 0usize;
    let empty_err = cache
        .run_roots(
            Vec::<PathBuf>::new(),
            &registry,
            &project,
            &disabled,
            |_, _| {
                callbacks += 1;
                CheckOutcome::Passed
            },
        )
        .unwrap_err();
    assert_eq!(empty_err.exit_code(), 2);
    assert!(matches!(empty_err, ProjectCheckError::Config(_)));
    assert_eq!(callbacks, 0);
    assert_eq!(cache.last_plan(), None);
    assert_eq!(cache.cached_outcome(), None);

    // Re-warm cache, then verify nonexistent root with rule disabled propagates exit 2, clears
    // cache, and never walks or reads `broken_valid_root`.
    let _ = cache
        .run_roots([&clean_root.0], &registry, &project, &enabled, |_, snap| {
            snap.verify_rust_outcome().unwrap()
        })
        .unwrap();
    assert!(cache.last_plan().is_some());
    assert_eq!(cache.cached_outcome(), Some(CheckOutcome::Passed));

    let missing_err = cache
        .run_roots(
            [&broken_valid_root.0, &missing_root],
            &registry,
            &project,
            &disabled,
            |_, _| {
                callbacks += 1;
                CheckOutcome::Passed
            },
        )
        .unwrap_err();
    assert_eq!(missing_err.exit_code(), 2);
    assert!(matches!(missing_err, ProjectCheckError::Config(_)));
    assert_eq!(callbacks, 0);
    assert_eq!(cache.last_plan(), None);
    assert_eq!(cache.cached_outcome(), None);

    // 3. Control: valid root containing unreadable/non-UTF-8 `.rs` file with rule disabled
    //    succeeds with exit 0 without starting discovery or reading source files.
    let (control, _) = cache
        .run_roots(
            [&broken_valid_root.0],
            &registry,
            &project,
            &disabled,
            |_, _| {
                callbacks += 1;
                CheckOutcome::Incomplete
            },
        )
        .unwrap();
    assert_eq!(control.exit_code(), 0);
    assert_eq!(control.outcome(), CheckOutcome::Passed);
    assert!(control.executed_rules().is_empty());
    assert_eq!(callbacks, 0);
}

#[test]
fn empty_rule_subtables_validate_ids_and_detect_alias_conflicts_with_exit_2() {
    let registry = RuleRegistry::builtin();

    let typo_cfg = ProjectConfig::parse("version = 1\n\n[rules.typo]\n").unwrap();
    let typo_profile = ProjectProfile::from_project_config(&typo_cfg).unwrap();
    let typo_err = resolve(&registry, &typo_profile, &InvocationOverrides::new()).unwrap_err();
    assert_eq!(typo_err.exit_code(), 2);
    assert_eq!(
        typo_err.errors(),
        &[ProfileError::UnknownRule {
            layer: Precedence::Project,
            id: "typo".to_owned(),
        }]
    );

    // Known alias in an empty subtable is accepted and tracked as a deprecated alias.
    let alias_cfg =
        ProjectConfig::parse("version = 1\n\n[rules.conditional-only-assertion]\n").unwrap();
    let alias_profile = ProjectProfile::from_project_config(&alias_cfg).unwrap();
    let alias_plan = resolve(&registry, &alias_profile, &InvocationOverrides::new()).unwrap();
    assert_eq!(
        alias_plan.used_aliases(),
        &[RuleAlias::new(
            "conditional-only-assertion",
            TEST_CONDITIONAL_ASSERTION_ID
        )]
    );

    // Empty alias subtable colliding with canonical rule entry in `[rules]` stops with exit 2.
    let colliding_cfg = ProjectConfig::parse(
        "version = 1\n\n[rules]\ntest-conditional-assertion = \"off\"\n\n[rules.conditional-only-assertion]\n",
    )
    .unwrap();
    let colliding_profile = ProjectProfile::from_project_config(&colliding_cfg).unwrap();
    let colliding_err =
        resolve(&registry, &colliding_profile, &InvocationOverrides::new()).unwrap_err();
    assert_eq!(colliding_err.exit_code(), 2);
    assert_eq!(
        colliding_err.errors(),
        &[ProfileError::ConflictingOverride {
            layer: Precedence::Project,
            rule: TEST_CONDITIONAL_ASSERTION_ID,
            first: "conditional-only-assertion".to_owned(),
            second: TEST_CONDITIONAL_ASSERTION_ID.to_owned(),
        }]
    );
}
