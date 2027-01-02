// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::path::Path;

use ruvek::check::CheckOutcome;
use ruvek::check::comments::{
    COMMENT_POLICY_ID, COMMENT_POLICY_SETTING_KEY, CommentPolicy, CommentsModule, check_directory,
    check_source, evaluate_rule_snapshot,
};
use ruvek::check::profiles::{
    AnalysisSnapshot, InvocationOverrides as RuleInvocationOverrides, PlanCache, ProjectProfile,
    RuleRegistry, RuleState, TEST_CONDITIONAL_ASSERTION_ID,
};
use ruvek::sdk::init::InvocationOverrides as ConfigInvocationOverrides;

use super::Project;

fn fixture_policy() -> CommentPolicy {
    CommentPolicy::restrict_private()
        .allow_public_docs(true)
        .allow_safety_comments(true)
        .allow_directives(["SPDX-License-Identifier:", "clippy:"])
}

#[test]
fn directory_scan_emits_rule_id_and_exact_span_through_existing_report_pipeline() {
    let project = Project::new();
    let clean_source = concat!(
        "// SPDX-License-Identifier: Apache-2.0\n",
        "/// Public API docs.\n",
        "pub fn clean(ptr: *const u8) -> u8 {\n",
        "    // clippy: allow raw read\n",
        "    // SAFETY: pointer is valid for the call.\n",
        "    unsafe { *ptr }\n",
        "}\n",
    );
    project.write("src/lib.rs", clean_source);

    // Control: clean under fixture policy.
    let before = check_directory(&project.0, &fixture_policy());
    assert_eq!(before.outcome(), CheckOutcome::Passed);
    assert_eq!(before.coverage().examined(), 1);
    assert!(before.diagnostics().is_empty());

    // Negative case: ordinary private comment blocks at its exact span and renders via v1 JSON/text.
    let failing_source = "pub fn work() {\n    // temporary debug note\n    let _ = 1;\n}\n";
    project.write("src/lib.rs", failing_source);
    let during = check_directory(&project.0, &fixture_policy());
    assert_eq!(during.outcome(), CheckOutcome::Violation);
    let [diag] = during.diagnostics() else {
        panic!("expected 1 violation, got {:?}", during.diagnostics());
    };
    assert_eq!(diag.rule(), COMMENT_POLICY_ID);
    assert_eq!(diag.id(), COMMENT_POLICY_ID);
    assert_eq!(diag.location().path(), Path::new("src/lib.rs"));
    assert_eq!(diag.location().position(), Some((2, 5)));
    let expected_start = failing_source.find("// temporary debug note").unwrap();
    let expected_end = expected_start + "// temporary debug note".len();
    assert_eq!(
        diag.location().byte_range(),
        Some(expected_start..expected_end)
    );

    let mut json = Vec::new();
    during.write_json(&mut json).unwrap();
    let json = String::from_utf8(json).unwrap();
    for needle in [
        r#""rule":"rust-comment-policy""#,
        r#""id":"rust-comment-policy""#,
        r#""status":"violation""#,
        r#""line":2,"column":5"#,
        &format!(r#""byte_start":{expected_start},"byte_end":{expected_end}"#),
    ] {
        assert!(json.contains(needle), "missing `{needle}` in {json}");
    }

    let mut text = Vec::new();
    during.write_text(&mut text).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("violation [rust-comment-policy] \"src/lib.rs\":2:5"));

    // Repeat control after failure to confirm zero leaked state.
    project.write("src/lib.rs", clean_source);
    let after = check_directory(&project.0, &fixture_policy());
    assert_eq!(after.outcome(), CheckOutcome::Passed);
    assert_eq!(after.coverage().examined(), 1);
    assert!(after.diagnostics().is_empty());
}

#[test]
fn plan_cache_invalidates_only_comment_rule_when_only_policy_changes() {
    let project = Project::new();
    project.write(
        "src/lib.rs",
        concat!(
            "/// Public doc.\n",
            "pub fn guarded(ptr: *const u8) -> u8 {\n",
            "    // SAFETY: pointer is non-null.\n",
            "    unsafe { *ptr }\n",
            "}\n",
            "\n",
            "#[test]\n",
            "fn clean_test() {\n",
            "    assert_eq!(2 + 2, 4);\n",
            "}\n",
        ),
    );

    let snapshot = AnalysisSnapshot::from_rust_sources(&project.0)
        .unwrap()
        .with_rule_input_files(COMMENT_POLICY_ID, ["src/lib.rs"])
        .unwrap();

    let mut registry = RuleRegistry::builtin();
    registry.register_module(&CommentsModule::new()).unwrap();

    let mut cache = PlanCache::new();
    let mut comment_evals = 0usize;
    let mut assertion_evals = 0usize;

    // Run 1: policy restricts private comments and allows public docs, but NOT safety comments.
    let strict_policy = ProjectProfile::new()
        .with_rule(COMMENT_POLICY_ID, RuleState::Blocking)
        .with_setting(
            COMMENT_POLICY_ID,
            COMMENT_POLICY_SETTING_KEY,
            "restrict-private,allow-public-docs",
        );

    let (first, _) = cache
        .run_with_snapshot(
            &registry,
            Some(&snapshot),
            &strict_policy,
            &RuleInvocationOverrides::new(),
            |rule, rule_snapshot| {
                if rule.id() == COMMENT_POLICY_ID {
                    comment_evals += 1;
                    evaluate_rule_snapshot(rule, rule_snapshot).unwrap()
                } else {
                    assertion_evals += 1;
                    rule_snapshot.verify_rust_outcome().unwrap()
                }
            },
        )
        .unwrap();
    assert_eq!(first.outcome(), CheckOutcome::Violation);
    assert_eq!(
        first.executed_rules(),
        &[COMMENT_POLICY_ID, TEST_CONDITIONAL_ASSERTION_ID]
    );
    assert_eq!(comment_evals, 1);
    assert_eq!(assertion_evals, 1);

    // Run 2: identical snapshot and policy reuses both cached outcomes (0 evaluations).
    let (repeat, repeat_diff) = cache
        .run_with_snapshot(
            &registry,
            Some(&snapshot),
            &strict_policy,
            &RuleInvocationOverrides::new(),
            |_, _| {
                comment_evals += 1;
                CheckOutcome::Incomplete
            },
        )
        .unwrap();
    assert!(repeat_diff.is_empty());
    assert!(repeat.executed_rules().is_empty());
    assert_eq!(repeat.outcome(), CheckOutcome::Violation);
    assert_eq!(comment_evals, 1);
    assert_eq!(assertion_evals, 1);

    // Run 3: ONLY the comment policy changes (allowing SAFETY); source snapshot is untouched.
    // Only rust-comment-policy is invalidated and re-run; test-conditional-assertion stays cached.
    let safety_policy = ProjectProfile::new()
        .with_rule(COMMENT_POLICY_ID, RuleState::Blocking)
        .with_setting(
            COMMENT_POLICY_ID,
            COMMENT_POLICY_SETTING_KEY,
            "restrict-private,allow-public-docs,allow-safety",
        );

    let (updated, diff) = cache
        .run_with_snapshot(
            &registry,
            Some(&snapshot),
            &safety_policy,
            &RuleInvocationOverrides::new(),
            |rule, rule_snapshot| {
                if rule.id() == COMMENT_POLICY_ID {
                    comment_evals += 1;
                    evaluate_rule_snapshot(rule, rule_snapshot).unwrap()
                } else {
                    assertion_evals += 1;
                    rule_snapshot.verify_rust_outcome().unwrap()
                }
            },
        )
        .unwrap();
    assert_eq!(diff.changed_rules(), &[COMMENT_POLICY_ID]);
    assert_eq!(diff.unchanged_rules(), &[TEST_CONDITIONAL_ASSERTION_ID]);
    assert_eq!(updated.executed_rules(), &[COMMENT_POLICY_ID]);
    assert_eq!(updated.outcome(), CheckOutcome::Passed);
    assert_eq!(comment_evals, 2);
    assert_eq!(assertion_evals, 1);

    // Run 4: changing only ruvek.toml policy back to disallow SAFETY invalidates via run_identified_project.
    project.write(
        "ruvek.toml",
        concat!(
            "version = 1\n",
            "\n",
            "[rules.rust-comment-policy]\n",
            "state = \"blocking\"\n",
            "policy = \"restrict-private,allow-public-docs\"\n",
        ),
    );
    let (_, _, project_run, project_diff) = cache
        .run_identified_project(
            &snapshot,
            &registry,
            &ConfigInvocationOverrides::new(),
            &ProjectProfile::new(),
            &RuleInvocationOverrides::new(),
            |rule, rule_snapshot| {
                if rule.id() == COMMENT_POLICY_ID {
                    comment_evals += 1;
                    evaluate_rule_snapshot(rule, rule_snapshot).unwrap()
                } else {
                    assertion_evals += 1;
                    rule_snapshot.verify_rust_outcome().unwrap()
                }
            },
        )
        .unwrap();
    assert!(project_diff.changed_rules().contains(&COMMENT_POLICY_ID));
    assert_eq!(project_run.executed_rules(), &[COMMENT_POLICY_ID]);
    assert_eq!(project_run.outcome(), CheckOutcome::Violation);
    assert_eq!(comment_evals, 3);
    assert_eq!(assertion_evals, 1);

    // Control: disabled policy on malformed source does zero work.
    let disabled = check_source("src/broken.rs", "fn broken(", &CommentPolicy::disabled());
    assert_eq!(disabled.outcome(), CheckOutcome::Passed);
    assert_eq!(disabled.coverage().examined(), 0);
}
