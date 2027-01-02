// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::check::profiles::{
    InvocationOverrides, PlanCache, ProfileError, ProjectProfile, RuleRegistry, RuleState,
    TEST_CONDITIONAL_ASSERTION_ID, resolve,
};

fn fixture_policy() -> CommentPolicy {
    CommentPolicy::restrict_private()
        .allow_public_docs(true)
        .allow_safety_comments(true)
        .allow_directives(["SPDX-License-Identifier:", "rustfmt::", "clippy:", "cargo-"])
}

#[test]
fn control_allows_public_docs_safety_rationale_and_configured_directives() {
    let source = concat!(
        "// SPDX-License-Identifier: Apache-2.0\n",
        "//! Crate-level public docs.\n",
        "\n",
        "/// Public function doc.\n",
        "/// Second line of public doc.\n",
        "pub fn run(ptr: *const u8) -> u8 {\n",
        "    // clippy: intentional raw pointer read\n",
        "    // SAFETY: caller guarantees ptr is valid and aligned.\n",
        "    // Continuation of the safety rationale at the same column.\n",
        "    unsafe { *ptr }\n",
        "}\n",
        "\n",
        "/// Public struct.\n",
        "pub struct Item {\n",
        "    /// Public field.\n",
        "    pub value: u8,\n",
        "}\n",
        "\n",
        "/// Public enum.\n",
        "pub enum Kind {\n",
        "    /// Variant doc.\n",
        "    Alpha {\n",
        "        /// Variant field doc.\n",
        "        code: u8,\n",
        "    },\n",
        "}\n",
        "\n",
        "/// Public trait.\n",
        "pub trait Service {\n",
        "    /// Trait method doc.\n",
        "    fn execute(&self);\n",
        "}\n",
        "\n",
        "impl Service for Item {\n",
        "    /// Trait impl method doc.\n",
        "    fn execute(&self) {}\n",
        "}\n",
        "\n",
        "/// Public module.\n",
        "pub mod inner {\n",
        "    //! Public module inner doc.\n",
        "}\n",
        "\n",
        "/** Exported macro doc. */\n",
        "#[macro_export]\n",
        "macro_rules! exported {\n",
        "    () => {};\n",
        "}\n",
    );

    let report = check_source("src/lib.rs", source, &fixture_policy());
    assert_eq!(report.outcome(), CheckOutcome::Passed);
    assert_eq!(report.coverage().examined(), 1);
    assert!(
        report.diagnostics().is_empty(),
        "{:?}",
        report.diagnostics()
    );
}

#[test]
fn negative_case_blocks_ordinary_private_comment_at_exact_span() {
    let source = "pub fn run() {\n    // private note\n    let _ = 1;\n}\n";
    let report = check_source("src/lib.rs", source, &fixture_policy());
    assert_eq!(report.outcome(), CheckOutcome::Violation);
    let [diag] = report.diagnostics() else {
        panic!("expected 1 violation, got {:?}", report.diagnostics());
    };
    assert_eq!(diag.rule(), COMMENT_POLICY_ID);
    assert_eq!(diag.id(), COMMENT_POLICY_ID);
    assert!(diag.is_violation());
    let start = source.find("// private note").unwrap();
    let end = start + "// private note".len();
    assert_eq!(diag.location().path(), Path::new("src/lib.rs"));
    assert_eq!(diag.location().position(), Some((2, 5)));
    assert_eq!(diag.location().byte_range(), Some(start..end));
    assert_eq!(diag.excerpt().unwrap().text(), "    // private note");
}

#[test]
fn rejects_private_docs_restricted_visibility_and_unaligned_safety_continuation() {
    let source = concat!(
        "/// Private function doc.\n",
        "fn helper() {}\n",
        "/// Crate-only doc.\n",
        "pub(crate) fn internal() {}\n",
        "pub struct Holder {\n",
        "    /// Private field doc.\n",
        "    secret: u8,\n",
        "}\n",
        "pub trait PublicTrait {\n",
        "    fn method(&self) {\n",
        "        /// Nested inside trait method.\n",
        "        struct Local;\n",
        "    }\n",
        "}\n",
        "fn unsafe_caller() {\n",
        "    // SAFETY: valid invariant.\n",
        "      // misaligned continuation is rejected\n",
        "}\n",
    );
    let report = check_source("src/lib.rs", source, &fixture_policy());
    assert_eq!(report.outcome(), CheckOutcome::Violation);
    let lines: Vec<usize> = report
        .diagnostics()
        .iter()
        .map(|d| d.location().position().unwrap().0)
        .collect();
    assert_eq!(lines, [1, 3, 6, 11, 17]);
}

#[test]
fn raw_strings_literals_and_nested_block_comments_preserve_lexical_boundaries() {
    let clean = concat!(
        "pub const A: &str = \"// not a comment /* */ ///\";\n",
        "pub const B: &str = r#\"/// not doc /* nested /* block */ */ // line\"#;\n",
        "pub const C: &[u8] = br##\"/* \"# // still raw \"##;\n",
        "pub const D: &std::ffi::CStr = cr\"// c raw\";\n",
        "pub const E: char = '/';\n",
        "#[doc = \"Explicit doc attribute.\"]\n",
        "fn explicit_doc_attr() {}\n",
    );
    let clean_report = check_source("src/raw.rs", clean, &fixture_policy());
    assert_eq!(clean_report.outcome(), CheckOutcome::Passed);
    assert!(clean_report.diagnostics().is_empty());

    let nested = "pub fn run() {\n    /* outer /* inner */ still outer */\n    let _ = 1;\n}\n";
    let nested_report = check_source("src/nested.rs", nested, &fixture_policy());
    assert_eq!(nested_report.outcome(), CheckOutcome::Violation);
    let [diag] = nested_report.diagnostics() else {
        panic!(
            "expected 1 nested block violation, got {:?}",
            nested_report.diagnostics()
        );
    };
    let start = nested.find("/* outer /* inner */ still outer */").unwrap();
    let end = start + "/* outer /* inner */ still outer */".len();
    assert_eq!(diag.location().position(), Some((2, 5)));
    assert_eq!(diag.location().byte_range(), Some(start..end));
}

#[test]
fn bom_shebang_crlf_and_unicode_preserve_exact_byte_spans() {
    let source = "\u{feff}#!/usr/bin/env rust-script\r\npub fn éclair() {\r\n    let café = 1; // private note\r\n}\r\n";
    let report = check_source("src/script.rs", source, &fixture_policy());
    assert_eq!(report.outcome(), CheckOutcome::Violation);
    let [diag] = report.diagnostics() else {
        panic!("expected 1 violation, got {:?}", report.diagnostics());
    };
    let start = source.find("// private note").unwrap();
    let end = start + "// private note".len();
    assert_eq!(diag.location().position(), Some((3, 19)));
    assert_eq!(diag.location().byte_range(), Some(start..end));
}

#[test]
fn disabled_policy_performs_zero_rule_work() {
    assert!(!CommentPolicy::default().is_enabled());
    assert!(!CommentPolicy::disabled().is_enabled());

    // Malformed syntax is never parsed when disabled.
    let source_report = check_source(
        "src/broken.rs",
        "fn broken( // comment",
        &CommentPolicy::disabled(),
    );
    assert_eq!(source_report.outcome(), CheckOutcome::Passed);
    assert_eq!(source_report.coverage().examined(), 0);
    assert!(source_report.diagnostics().is_empty());

    // Missing directory is never walked when disabled.
    let dir_report = check_directory(
        Path::new("/nonexistent/path/ruvek-disabled-87"),
        &CommentPolicy::disabled(),
    );
    assert_eq!(dir_report.outcome(), CheckOutcome::Passed);
    assert_eq!(dir_report.coverage().examined(), 0);
    assert!(dir_report.diagnostics().is_empty());

    // File reader callback is never invoked when disabled.
    let reads = AtomicUsize::new(0);
    let mut report = CheckReport::new();
    scan_discovered_files(
        vec![sources::DiscoveredFile {
            disk_path: PathBuf::from("src/lib.rs"),
            display_path: PathBuf::from("src/lib.rs"),
        }],
        &CommentPolicy::disabled(),
        &mut report,
        |_| {
            reads.fetch_add(1, Ordering::Relaxed);
            Ok("fn broken(".to_owned())
        },
    );
    assert_eq!(reads.load(Ordering::Relaxed), 0);
    assert_eq!(report.coverage().examined(), 0);
}

#[test]
fn repeats_control_cleanly_after_failure_without_leaked_state() {
    let policy = fixture_policy();
    let control =
        "/// Public doc.\npub fn ok() {\n    // SAFETY: valid.\n    // Continuation.\n}\n";
    let failing = "fn bad() {\n    // forbidden comment\n}\n";

    let before = check_source("src/lib.rs", control, &policy);
    assert_eq!(before.outcome(), CheckOutcome::Passed);
    assert!(before.diagnostics().is_empty());

    let during = check_source("src/lib.rs", failing, &policy);
    assert_eq!(during.outcome(), CheckOutcome::Violation);
    assert_eq!(during.diagnostics().len(), 1);

    let after = check_source("src/lib.rs", control, &policy);
    assert_eq!(after.outcome(), CheckOutcome::Passed);
    assert!(after.diagnostics().is_empty());
}

#[test]
fn policy_setting_parser_fails_closed_on_unknown_or_empty_clauses() {
    let parsed: CommentPolicy =
        "restrict-private,allow-public-docs,allow-safety,allow-directive:clippy:,allow-directive:SPDX-License-Identifier:"
            .parse()
            .unwrap();
    assert!(parsed.is_enabled());
    assert!(parsed.allows_public_docs());
    assert!(!parsed.allows_private_docs());
    assert!(parsed.allows_safety_comments());
    assert_eq!(
        parsed.allowed_directives(),
        &["clippy:".to_owned(), "SPDX-License-Identifier:".to_owned()]
    );

    assert_eq!(
        CommentPolicy::from_setting("   "),
        Err(PolicyParseError::Empty)
    );
    assert_eq!(
        CommentPolicy::from_setting("restrict-private,allow-directive:"),
        Err(PolicyParseError::EmptyDirective)
    );
    assert_eq!(
        CommentPolicy::from_setting("restrict-private,allow-everything"),
        Err(PolicyParseError::UnknownClause(
            "allow-everything".to_owned()
        ))
    );
}

#[test]
fn module_is_opt_in_and_isolated_by_default_in_registry() {
    let builtin = RuleRegistry::builtin();
    assert!(builtin.rule(COMMENT_POLICY_ID).is_none());

    let mut registry = RuleRegistry::builtin();
    registry.register_module(&CommentsModule::new()).unwrap();
    let descriptor = registry.rule(COMMENT_POLICY_ID).unwrap();
    assert_eq!(descriptor.default_state(), RuleState::Off);

    // By default the opt-in rule stays off and does not execute.
    let plan = resolve(
        &registry,
        &ProjectProfile::new(),
        &InvocationOverrides::new(),
    )
    .unwrap();
    assert!(plan.rule(COMMENT_POLICY_ID).unwrap().is_off());
    assert!(
        plan.rule(TEST_CONDITIONAL_ASSERTION_ID)
            .unwrap()
            .is_blocking()
    );

    // Enabling without an explicit policy setting fails closed (exit code 2).
    let missing = resolve(
        &registry,
        &ProjectProfile::new().with_rule(COMMENT_POLICY_ID, RuleState::Blocking),
        &InvocationOverrides::new(),
    )
    .unwrap_err();
    assert_eq!(missing.exit_code(), 2);
    assert!(matches!(
        missing.errors(),
        [ProfileError::MissingRequiredSetting {
            rule: COMMENT_POLICY_ID,
            key: COMMENT_POLICY_SETTING_KEY,
            ..
        }]
    ));

    // PlanCache runs zero callbacks for the opt-in rule while off.
    let mut cache = PlanCache::new();
    let (exec, _) = cache
        .run(
            &registry,
            &ProjectProfile::new(),
            &InvocationOverrides::new(),
            |rule| {
                assert_ne!(rule.id(), COMMENT_POLICY_ID);
                CheckOutcome::Passed
            },
        )
        .unwrap();
    assert_eq!(exec.executed_rules(), &[TEST_CONDITIONAL_ASSERTION_ID]);
}
