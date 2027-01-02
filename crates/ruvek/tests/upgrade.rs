// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use ruvek::sdk::init::{
    CONFIG_FILE_NAME, Confirmation, InvocationOverrides, Module, Preset, ValueSource, load_project,
    resolve_effective,
};
use ruvek::sdk::upgrade::{
    CURRENT_CONFIG_VERSION, CURRENT_REPORT_VERSION, ConfigSchemaVersion, LEGACY_CONFIG_VERSION,
    LEGACY_REPORT_VERSION, ReportSchemaVersion, UpgradeError, UpgradeOutcome, UpgradeStage,
    migrate_config_str, migrate_report_str, plan_upgrade,
};

const REPORT_FILE_NAME: &str = "report.json";

/// Synthetic v0 configuration fixture exercising disabled modules and explicit rule overrides.
const V0_CONFIG_FIXTURE: &str = concat!(
    "# Legacy v0 configuration fixture\r\n",
    "schema_version = 0\r\n",
    "profile = \"strict\"\r\n",
    "\r\n",
    "[features]\r\n",
    "bench = false\r\n",
    "check = true\r\n",
    "\r\n",
    "[checks]\r\n",
    "test-conditional-assertion = \"off\"\r\n",
    "\r\n",
    "[checks.arch-layer-boundaries]\r\n",
    "level = \"deny\"\r\n",
    "layers_map = \"domain -> app\"\r\n",
);

/// Synthetic v0 report fixture exercising scope, violation findings, completion, Unicode excerpt, and policy.
const V0_REPORT_FIXTURE: &str = concat!(
    "{\n",
    "  \"format_version\": 0,\n",
    "  \"root\": \"crates/sample\",\n",
    "  \"commit\": null,\n",
    "  \"runner\": { \"name\": \"ruvek\", \"version\": \"0.0.9\" },\n",
    "  \"status\": \"failed\",\n",
    "  \"completed\": true,\n",
    "  \"files\": { \"total\": 2, \"checked\": 2, \"read_failures\": 0, \"parse_failures\": 0, \"walk_failures\": 0 },\n",
    "  \"findings\": [\n",
    "    {\n",
    "      \"code\": \"test-conditional-assertion\",\n",
    "      \"rule_id\": \"test-conditional-assertion\",\n",
    "      \"kind\": \"violation\",\n",
    "      \"summary\": \"assertion skipped on Ok branch\",\n",
    "      \"hint\": \"Verify an outcome on every successful path.\",\n",
    "      \"error_kind\": null,\n",
    "      \"file\": \"src/lib.rs\",\n",
    "      \"span\": { \"line\": 12, \"column\": 5, \"start\": 180, \"end\": 212 },\n",
    "      \"snippet\": { \"line_text\": \"if ok { assert!(é); }\", \"start_col\": 1, \"clipped\": false }\n",
    "    }\n",
    "  ],\n",
    "  \"profile\": {\n",
    "    \"name\": \"strict\",\n",
    "    \"enabled\": true,\n",
    "    \"active_rules\": [\"arch-layer-boundaries\"],\n",
    "    \"disabled_rules\": [\"test-conditional-assertion\"]\n",
    "  }\n",
    "}\n",
);

/// Synthetic v0 incomplete report fixture (parse failure takes precedence over violations).
const V0_INCOMPLETE_REPORT_FIXTURE: &str = concat!(
    "{",
    "\"format_version\":0,",
    "\"root\":\".\",",
    "\"commit\":\"abc1234\",",
    "\"runner\":{\"name\":\"ruvek\",\"version\":\"0.0.9\"},",
    "\"status\":\"incomplete\",",
    "\"completed\":false,",
    "\"files\":{\"total\":2,\"checked\":1,\"read_failures\":0,\"parse_failures\":1,\"walk_failures\":0},",
    "\"findings\":[",
    "{\"code\":\"check-parse-error\",\"rule_id\":\"test-conditional-assertion\",\"kind\":\"incomplete\",",
    "\"summary\":\"unexpected token\",\"hint\":\"Fix the Rust syntax and retry.\",",
    "\"error_kind\":\"parse\",\"file\":\"src/broken.rs\",\"span\":null,\"snippet\":null}",
    "]}",
);

struct ScratchWorkspace(PathBuf);

impl ScratchWorkspace {
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let temp = std::env::temp_dir().canonicalize().unwrap();
        loop {
            let path = temp.join(format!(
                "ruvek-upgrade-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("cannot create temp dir {}: {error}", path.display()),
            }
        }
    }

    fn write_bytes(&self, relative: &str, bytes: &[u8]) {
        let path = self.0.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, bytes).unwrap();
    }

    fn read_bytes(&self, relative: &str) -> Vec<u8> {
        fs::read(self.0.join(relative)).unwrap()
    }

    fn has_scratch_dirs(&self) -> bool {
        fs::read_dir(&self.0).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".ruvek-upgrade-scratch-")
        })
    }
}

impl Drop for ScratchWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn control_round_trips_disabled_module_overrides_and_report_with_preview_and_idempotency() {
    let ws = ScratchWorkspace::new("control");
    ws.write_bytes(CONFIG_FILE_NAME, V0_CONFIG_FIXTURE.as_bytes());
    ws.write_bytes(REPORT_FILE_NAME, V0_REPORT_FIXTURE.as_bytes());

    let plan = plan_upgrade(&ws.0, REPORT_FILE_NAME).unwrap();
    assert!(!plan.is_empty());
    assert_eq!(plan.config().source_version(), ConfigSchemaVersion::V0);
    assert_eq!(plan.config().target_version(), ConfigSchemaVersion::V1);
    assert_eq!(
        plan.config().source_version().as_u32(),
        LEGACY_CONFIG_VERSION
    );
    assert_eq!(
        plan.config().target_version().as_u32(),
        CURRENT_CONFIG_VERSION
    );
    assert_eq!(plan.report().source_version(), ReportSchemaVersion::V0);
    assert_eq!(plan.report().target_version(), ReportSchemaVersion::V1);
    assert_eq!(
        plan.report().source_version().as_u32(),
        LEGACY_REPORT_VERSION
    );
    assert_eq!(
        plan.report().target_version().as_u32(),
        CURRENT_REPORT_VERSION
    );
    assert!(!plan.config_diff().is_empty());
    assert!(!plan.report_diff().is_empty());

    // Preview does not mutate disk and unconfirmed apply fails closed.
    let mut preview_buf = Vec::new();
    plan.write_preview(&mut preview_buf).unwrap();
    let preview_text = String::from_utf8(preview_buf).unwrap();
    assert!(preview_text.contains("v0 -> v1"), "{preview_text}");
    assert!(matches!(
        plan.apply(Confirmation::PreviewOnly),
        Err(UpgradeError::ConfirmationRequired)
    ));
    assert_eq!(
        ws.read_bytes(CONFIG_FILE_NAME),
        V0_CONFIG_FIXTURE.as_bytes()
    );
    assert_eq!(
        ws.read_bytes(REPORT_FILE_NAME),
        V0_REPORT_FIXTURE.as_bytes()
    );
    assert!(!ws.has_scratch_dirs());

    // Effective behavior matches before and after migration, both with and without overrides.
    let no_overrides = InvocationOverrides::new();
    let before_base = plan.effective_before(&no_overrides);
    let after_base = plan.effective_after(&no_overrides);
    assert_eq!(before_base, after_base);
    assert_eq!(after_base.effective().preset(), Preset::Strict);
    assert_eq!(after_base.effective().preset_source(), ValueSource::Project);
    assert!(!after_base.effective().is_module_enabled(Module::Bench));
    assert_eq!(
        after_base.effective().module_source(Module::Bench),
        ValueSource::Project
    );
    assert!(after_base.effective().is_module_enabled(Module::Check));
    assert_eq!(
        after_base
            .rules()
            .get("test-conditional-assertion")
            .map(String::as_str),
        Some("off")
    );
    assert_eq!(
        after_base
            .rules()
            .get("arch-layer-boundaries")
            .map(String::as_str),
        Some("blocking")
    );
    assert_eq!(
        after_base
            .rule_settings()
            .get(&("arch-layer-boundaries".to_owned(), "layers_map".to_owned()))
            .map(String::as_str),
        Some("domain -> app")
    );

    let with_overrides = InvocationOverrides::new()
        .with_module(Module::Bench, true)
        .unwrap();
    let before_overridden = plan.effective_before(&with_overrides);
    let after_overridden = plan.effective_after(&with_overrides);
    assert_eq!(before_overridden, after_overridden);
    assert!(
        after_overridden
            .effective()
            .is_module_enabled(Module::Bench)
    );
    assert_eq!(
        after_overridden.effective().module_source(Module::Bench),
        ValueSource::InvocationOverride
    );

    // Apply with confirmation persists v1 config and v1 report and cleans up scratch dir.
    let outcome = plan.apply(Confirmation::Confirmed).unwrap();
    assert!(matches!(outcome, UpgradeOutcome::Applied { .. }));
    assert!(!ws.has_scratch_dirs());

    // Persisted config parses directly via sdk::init::load_project with identical effective behavior.
    let loaded = load_project(&ws.0).unwrap();
    assert!(loaded.exists());
    assert_eq!(loaded.config().version(), CURRENT_CONFIG_VERSION);
    assert_eq!(loaded.config().module(Module::Bench), Some(false));
    assert_eq!(
        resolve_effective(Some(loaded.config()), &no_overrides),
        *after_base.effective()
    );

    // Migrated report preserves scope, findings, completion, Unicode excerpt, and policy.
    let migrated_report_text = String::from_utf8(ws.read_bytes(REPORT_FILE_NAME)).unwrap();
    let reparsed_report = migrate_report_str(&migrated_report_text).unwrap();
    assert_eq!(reparsed_report.source_version(), ReportSchemaVersion::V1);
    assert!(!reparsed_report.changed());
    let summary = reparsed_report.summary();
    assert_eq!(summary.schema_version(), 1);
    assert_eq!(summary.scope(), "crates/sample");
    assert_eq!(summary.revision(), "unavailable");
    assert_eq!(summary.outcome(), "violation");
    assert!(summary.is_complete());
    assert_eq!(summary.coverage().selected(), 2);
    assert_eq!(summary.coverage().examined(), 2);
    assert_eq!(summary.findings().len(), 1);
    assert_eq!(summary.findings()[0].id(), "test-conditional-assertion");
    assert_eq!(summary.findings()[0].path(), "src/lib.rs");
    assert_eq!(
        summary.findings()[0].excerpt().unwrap().text(),
        "if ok { assert!(é); }"
    );
    let policy = summary.policy().unwrap();
    assert_eq!(policy.preset(), "strict");
    assert!(policy.check_module_enabled());
    assert_eq!(policy.blocking_rules(), &["arch-layer-boundaries"]);
    assert_eq!(policy.off_rules(), &["test-conditional-assertion"]);

    // Replaying a completed migration produces no new diff and writes nothing.
    let config_after_first = ws.read_bytes(CONFIG_FILE_NAME);
    let report_after_first = ws.read_bytes(REPORT_FILE_NAME);
    let replay = plan_upgrade(&ws.0, REPORT_FILE_NAME).unwrap();
    assert!(replay.is_empty());
    assert!(replay.config_diff().is_empty());
    assert!(replay.report_diff().is_empty());
    assert_eq!(
        replay.apply(Confirmation::Confirmed).unwrap(),
        UpgradeOutcome::Unchanged
    );
    assert_eq!(ws.read_bytes(CONFIG_FILE_NAME), config_after_first);
    assert_eq!(ws.read_bytes(REPORT_FILE_NAME), report_after_first);
}

#[test]
fn negative_unknown_versions_and_lossy_conversions_fail_before_changing_any_file() {
    let ws = ScratchWorkspace::new("negative");

    // 1. Unknown config version stops before changing any file.
    let bad_cfg_ver = "schema_version = 99\nprofile = \"recommended\"\n";
    ws.write_bytes(CONFIG_FILE_NAME, bad_cfg_ver.as_bytes());
    ws.write_bytes(REPORT_FILE_NAME, V0_REPORT_FIXTURE.as_bytes());
    assert!(matches!(
        plan_upgrade(&ws.0, REPORT_FILE_NAME),
        Err(UpgradeError::UnknownVersion {
            artifact: "config",
            found: Some(99)
        })
    ));
    assert_eq!(ws.read_bytes(CONFIG_FILE_NAME), bad_cfg_ver.as_bytes());
    assert_eq!(
        ws.read_bytes(REPORT_FILE_NAME),
        V0_REPORT_FIXTURE.as_bytes()
    );

    // 2. Lossy config conversion (`warn` severity) stops before changing any file.
    let lossy_cfg = "schema_version = 0\n[checks]\ntest-conditional-assertion = \"warn\"\n";
    ws.write_bytes(CONFIG_FILE_NAME, lossy_cfg.as_bytes());
    assert!(matches!(
        plan_upgrade(&ws.0, REPORT_FILE_NAME),
        Err(UpgradeError::LossyConversion {
            artifact: "config",
            ..
        })
    ));
    assert_eq!(ws.read_bytes(CONFIG_FILE_NAME), lossy_cfg.as_bytes());
    assert_eq!(
        ws.read_bytes(REPORT_FILE_NAME),
        V0_REPORT_FIXTURE.as_bytes()
    );

    // 3. Lossy global advisory mode in config stops before changing any file.
    let advisory_cfg = "schema_version = 0\nadvisory_mode = true\n";
    assert!(matches!(
        migrate_config_str(advisory_cfg),
        Err(UpgradeError::LossyConversion {
            artifact: "config",
            ..
        })
    ));

    // 4. Unknown report version stops before changing any file.
    let bad_rep_ver = "{\"format_version\": 7}";
    ws.write_bytes(CONFIG_FILE_NAME, V0_CONFIG_FIXTURE.as_bytes());
    ws.write_bytes(REPORT_FILE_NAME, bad_rep_ver.as_bytes());
    assert!(matches!(
        plan_upgrade(&ws.0, REPORT_FILE_NAME),
        Err(UpgradeError::UnknownVersion {
            artifact: "report",
            found: Some(7)
        })
    ));
    assert_eq!(
        ws.read_bytes(CONFIG_FILE_NAME),
        V0_CONFIG_FIXTURE.as_bytes()
    );
    assert_eq!(ws.read_bytes(REPORT_FILE_NAME), bad_rep_ver.as_bytes());

    // 5. Lossy report conversion (advisory warning finding & suppressions) stops before changing any file.
    let lossy_report_kind =
        V0_REPORT_FIXTURE.replace("\"kind\": \"violation\"", "\"kind\": \"warning\"");
    ws.write_bytes(REPORT_FILE_NAME, lossy_report_kind.as_bytes());
    assert!(matches!(
        plan_upgrade(&ws.0, REPORT_FILE_NAME),
        Err(UpgradeError::LossyConversion {
            artifact: "report",
            ..
        })
    ));
    assert_eq!(
        ws.read_bytes(CONFIG_FILE_NAME),
        V0_CONFIG_FIXTURE.as_bytes()
    );
    assert_eq!(
        ws.read_bytes(REPORT_FILE_NAME),
        lossy_report_kind.as_bytes()
    );

    let lossy_suppressions = V0_INCOMPLETE_REPORT_FIXTURE.replace(
        "\"findings\":[",
        "\"suppressions\":[\"rule-x\"],\"findings\":[",
    );
    assert!(matches!(
        migrate_report_str(&lossy_suppressions),
        Err(UpgradeError::LossyConversion {
            artifact: "report",
            ..
        })
    ));

    // 6. Repeat control after all failures to confirm zero leaked state.
    ws.write_bytes(CONFIG_FILE_NAME, V0_CONFIG_FIXTURE.as_bytes());
    ws.write_bytes(REPORT_FILE_NAME, V0_REPORT_FIXTURE.as_bytes());
    let plan = plan_upgrade(&ws.0, REPORT_FILE_NAME).unwrap();
    assert!(matches!(
        plan.apply(Confirmation::Confirmed).unwrap(),
        UpgradeOutcome::Applied { .. }
    ));
    assert!(!ws.has_scratch_dirs());
}

#[test]
fn regression_post_staging_failure_restores_original_bytes_and_control_succeeds_after() {
    let ws = ScratchWorkspace::new("rollback");
    // Preserve exact CRLF and lack of trailing newline in report to prove byte-for-byte restoration.
    let orig_config = V0_CONFIG_FIXTURE.as_bytes();
    let orig_report = V0_INCOMPLETE_REPORT_FIXTURE.as_bytes();
    ws.write_bytes(CONFIG_FILE_NAME, orig_config);
    ws.write_bytes(REPORT_FILE_NAME, orig_report);

    let plan = plan_upgrade(&ws.0, REPORT_FILE_NAME).unwrap();
    let err = plan
        .apply_with_verification(Confirmation::Confirmed, |staged| {
            // Backups exist inside the scratch workspace while staging is active.
            assert_eq!(fs::read(staged.config_backup()).unwrap(), orig_config);
            assert_eq!(fs::read(staged.report_backup()).unwrap(), orig_report);
            // Target files were already written before verification failed.
            assert_ne!(fs::read(staged.config_path()).unwrap(), orig_config);
            assert_ne!(fs::read(staged.report_path()).unwrap(), orig_report);
            Err("injected post-stage verification fault".to_owned())
        })
        .unwrap_err();

    assert!(matches!(
        err,
        UpgradeError::RolledBack {
            stage: UpgradeStage::Verification,
            ..
        }
    ));
    // Original bytes restored byte for byte and scratch dir cleaned up.
    assert_eq!(ws.read_bytes(CONFIG_FILE_NAME), orig_config);
    assert_eq!(ws.read_bytes(REPORT_FILE_NAME), orig_report);
    assert!(!ws.has_scratch_dirs());

    // Repeat control immediately after the injected failure to verify no leaked state.
    let retry_plan = plan_upgrade(&ws.0, REPORT_FILE_NAME).unwrap();
    assert!(matches!(
        retry_plan.apply(Confirmation::Confirmed).unwrap(),
        UpgradeOutcome::Applied { .. }
    ));
    assert!(!ws.has_scratch_dirs());

    // Verify incomplete report preserved scope, completion=false, revision, and parse error category.
    let migrated_report = String::from_utf8(ws.read_bytes(REPORT_FILE_NAME)).unwrap();
    let parsed = migrate_report_str(&migrated_report).unwrap();
    assert_eq!(parsed.summary().scope(), ".");
    assert_eq!(parsed.summary().revision(), "abc1234");
    assert_eq!(parsed.summary().outcome(), "incomplete");
    assert!(!parsed.summary().is_complete());
    assert_eq!(parsed.summary().coverage().parse_errors(), 1);
    assert_eq!(
        parsed.summary().findings()[0].error_category(),
        Some("parse")
    );

    // Replay after completion produces zero diff.
    let replay = plan_upgrade(&ws.0, REPORT_FILE_NAME).unwrap();
    assert!(replay.is_empty());
    assert_eq!(
        replay.apply(Confirmation::Confirmed).unwrap(),
        UpgradeOutcome::Unchanged
    );
}

#[test]
fn rejects_stale_plan_when_file_changes_after_preview() {
    let ws = ScratchWorkspace::new("stale");
    ws.write_bytes(CONFIG_FILE_NAME, V0_CONFIG_FIXTURE.as_bytes());
    ws.write_bytes(REPORT_FILE_NAME, V0_REPORT_FIXTURE.as_bytes());

    let plan = plan_upgrade(&ws.0, REPORT_FILE_NAME).unwrap();
    ws.write_bytes(
        CONFIG_FILE_NAME,
        b"schema_version = 0\nprofile = \"pedantic\"\n",
    );

    assert!(matches!(
        plan.apply(Confirmation::Confirmed),
        Err(UpgradeError::StalePlan { .. })
    ));
    assert_eq!(
        ws.read_bytes(REPORT_FILE_NAME),
        V0_REPORT_FIXTURE.as_bytes()
    );
}

#[cfg(unix)]
#[test]
fn rejects_symlink_targets_before_reading_or_modifying() {
    use std::os::unix::fs::symlink;

    let ws = ScratchWorkspace::new("symlink");
    ws.write_bytes(CONFIG_FILE_NAME, V0_CONFIG_FIXTURE.as_bytes());
    symlink(ws.0.join("missing.json"), ws.0.join(REPORT_FILE_NAME)).unwrap();

    assert!(matches!(
        plan_upgrade(&ws.0, REPORT_FILE_NAME),
        Err(UpgradeError::NotRegularFile(_))
    ));
}

#[cfg(feature = "check")]
#[test]
fn migrated_v1_schema_matches_live_check_report_json_contract() {
    let ws = ScratchWorkspace::new("check-parity");
    ws.write_bytes(
        "src/lib.rs",
        b"#[test]\nfn sample() {\n    if true { assert!(true); }\n}\n",
    );
    ws.write_bytes("src/broken.rs", b"fn broken( {\n");

    let live = ruvek::check::check(&ws.0);
    let mut json_buf = Vec::new();
    live.write_json(&mut json_buf).unwrap();
    let live_json = String::from_utf8(json_buf).unwrap();

    let validated = migrate_report_str(&live_json).unwrap();
    assert_eq!(validated.source_version(), ReportSchemaVersion::V1);
    assert!(!validated.changed());
    assert_eq!(validated.rendered_json(), live_json);
    assert_eq!(validated.summary().scope(), live.scope());
    assert_eq!(validated.summary().is_complete(), live.is_complete());
    assert_eq!(validated.summary().outcome(), live.outcome().as_str());
    assert_eq!(
        validated.summary().findings().len(),
        live.diagnostics().len()
    );
    assert_eq!(
        validated.summary().coverage().selected(),
        live.coverage().selected() as u64
    );
    assert_eq!(
        validated.summary().coverage().parse_errors(),
        live.coverage().parse_errors() as u64
    );
}
