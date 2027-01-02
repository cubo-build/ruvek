use ruvek_locks_fixture::corpus::{investigation_policy, scenarios};
use ruvek_locks_fixture::{InconclusiveReason, Location, Verdict, candidate, identifier_matcher};

#[test]
fn control_justified_lock_field_and_lookalike_tuple_constructor_remain_clean() {
    let policy = investigation_policy();
    let all = scenarios();

    let justified_field = all
        .iter()
        .find(|s| s.id == "01-control-justified-lock-field")
        .unwrap();
    let lookalike_std = all
        .iter()
        .find(|s| s.id == "02-control-lookalike-tuple-ctor")
        .unwrap();
    let lookalike_ext = all
        .iter()
        .find(|s| s.id == "03-control-external-lookalike-tuple-ctor")
        .unwrap();

    // Candidate keeps all three controls clean.
    assert_eq!(
        candidate::evaluate(justified_field.source, &policy).verdict,
        Verdict::Clean
    );
    assert_eq!(
        candidate::evaluate(lookalike_std.source, &policy).verdict,
        Verdict::Clean
    );
    assert_eq!(
        candidate::evaluate(lookalike_ext.source, &policy).verdict,
        Verdict::Clean
    );

    // Lexical identifier matcher loses both lookalike tuple-constructor controls.
    assert!(
        identifier_matcher::evaluate(lookalike_std.source, &policy)
            .verdict
            .violation_count()
            > 0
    );
    assert!(
        identifier_matcher::evaluate(lookalike_ext.source, &policy)
            .verdict
            .violation_count()
            > 0
    );
}

#[test]
fn negative_configured_external_guard_without_justification_yields_located_candidate() {
    let policy = investigation_policy();
    let all = scenarios();
    let external_neg = all
        .iter()
        .find(|s| s.id == "07-negative-configured-external-field")
        .unwrap();

    let report = candidate::evaluate(external_neg.source, &policy);
    match report.verdict {
        Verdict::Violations(violations) => {
            assert_eq!(violations.len(), 1);
            assert_eq!(violations[0].target, "external_locks::FairMutex");
            assert_eq!(
                violations[0].location,
                Location {
                    line: 3,
                    column: 28
                }
            );
        }
        other => panic!("expected located violation for configured external guard, got {other:?}"),
    }
}

#[test]
fn regression_alias_and_qualified_call_detected_while_unknown_resolution_stays_inconclusive() {
    let policy = investigation_policy();
    let all = scenarios();

    let alias_type = all
        .iter()
        .find(|s| s.id == "12-regression-use-alias-type-pos")
        .unwrap();
    let alias_call = all
        .iter()
        .find(|s| s.id == "13-regression-use-alias-qualified-call")
        .unwrap();
    let mod_alias_call = all
        .iter()
        .find(|s| s.id == "14-regression-module-alias-qualified-call")
        .unwrap();
    let glob_unknown = all
        .iter()
        .find(|s| s.id == "16-regression-unknown-glob-import")
        .unwrap();
    let unimported_unknown = all
        .iter()
        .find(|s| s.id == "17-regression-unknown-unimported-ident")
        .unwrap();
    let external_struct = all
        .iter()
        .find(|s| s.id == "18-regression-external-struct-literal")
        .unwrap();

    // Candidate detects alias in type position, alias qualified call, and module-alias qualified call.
    for scenario in [alias_type, alias_call, mod_alias_call] {
        let report = candidate::evaluate(scenario.source, &policy);
        assert_eq!(
            report.verdict.violation_count(),
            1,
            "candidate must detect {}",
            scenario.id
        );
        assert_eq!(report.verdict.inconclusive_count(), 0);
    }

    // Lexical identifier matcher misses the renamed alias in both type and call positions.
    assert_eq!(
        identifier_matcher::evaluate(alias_type.source, &policy).verdict,
        Verdict::Clean
    );
    assert_eq!(
        identifier_matcher::evaluate(alias_call.source, &policy).verdict,
        Verdict::Clean
    );

    // Unknown resolution MUST remain Inconclusive (never escalated to a confident violation).
    match candidate::evaluate(glob_unknown.source, &policy).verdict {
        Verdict::Inconclusive(sites) => {
            assert_eq!(sites.len(), 1);
            assert_eq!(sites[0].reason, InconclusiveReason::GlobImportAmbiguity);
        }
        other => panic!("expected Inconclusive(GlobImportAmbiguity), got {other:?}"),
    }
    match candidate::evaluate(unimported_unknown.source, &policy).verdict {
        Verdict::Inconclusive(sites) => {
            assert_eq!(sites.len(), 1);
            assert_eq!(sites[0].reason, InconclusiveReason::UnresolvedPath);
        }
        other => panic!("expected Inconclusive(UnresolvedPath), got {other:?}"),
    }
    match candidate::evaluate(external_struct.source, &policy).verdict {
        Verdict::Inconclusive(sites) => {
            assert_eq!(sites.len(), 1);
            assert_eq!(
                sites[0].reason,
                InconclusiveReason::UnresolvedExternalStructField
            );
        }
        other => panic!("expected Inconclusive(UnresolvedExternalStructField), got {other:?}"),
    }

    // Identifier matcher wrongly turns unknown resolutions into confident violations.
    assert_eq!(
        identifier_matcher::evaluate(glob_unknown.source, &policy)
            .verdict
            .violation_count(),
        1
    );
    assert_eq!(
        identifier_matcher::evaluate(unimported_unknown.source, &policy)
            .verdict
            .violation_count(),
        1
    );
}

#[test]
fn exact_adjacent_justification_boundaries() {
    let policy = investigation_policy();
    let all = scenarios();

    for id in [
        "09-negative-blank-line-gap",
        "10-negative-block-and-trailing-comments",
        "11-negative-empty-tag-comment",
    ] {
        let scenario = all.iter().find(|s| s.id == id).unwrap();
        assert_eq!(
            candidate::evaluate(scenario.source, &policy)
                .verdict
                .violation_count(),
            1,
            "non-adjacent or invalid justification must be rejected in {id}"
        );
    }

    // Custom tag policy and attribute-attached item.
    let custom_policy = investigation_policy().with_tag("LOCK:");
    let code = r#"
// LOCK: serialized by global worker registry.
#[cfg(unix)]
static REGISTRY: std::sync::Mutex<u8> = std::sync::Mutex::new(0);
"#;
    assert_eq!(
        candidate::evaluate(code, &custom_policy).verdict,
        Verdict::Clean
    );
}

#[test]
fn post_failure_control_repetition_is_stateless() {
    let policy = investigation_policy();
    let all = scenarios();
    let clean_controls = [
        "01-control-justified-lock-field",
        "02-control-lookalike-tuple-ctor",
        "03-control-external-lookalike-tuple-ctor",
        "08-control-configured-external-justified",
        "15-control-aliased-qualified-call-justified",
        "19-control-local-struct-literal-justified-field",
    ];

    // Pre-failure controls must be Clean.
    for id in clean_controls {
        let scenario = all.iter().find(|s| s.id == id).unwrap();
        assert_eq!(
            candidate::evaluate(scenario.source, &policy).verdict,
            Verdict::Clean,
            "pre-failure control {id} must be Clean"
        );
    }

    // Run negative, inconclusive, and parse-error cases.
    for id in [
        "06-negative-unjustified-std-field",
        "07-negative-configured-external-field",
        "12-regression-use-alias-type-pos",
        "16-regression-unknown-glob-import",
        "18-regression-external-struct-literal",
        "21-regression-child-mod-glob-vs-parent-alias",
        "22-regression-closure-distant-ctor-not-justified-by-outer-let",
        "23-regression-lex-parse-error-fail-closed",
        "24-regression-syntax-parse-error-fail-closed",
        "25-regression-fn-glob-ambiguity-over-module-alias",
        "26-regression-single-line-closure-outer-justification",
        "27-regression-fn-glob-qualified-external-path",
        "28-regression-single-line-block-closure-inner-let",
    ] {
        let scenario = all.iter().find(|s| s.id == id).unwrap();
        assert_ne!(
            candidate::evaluate(scenario.source, &policy).verdict,
            Verdict::Clean
        );
    }

    // Immediately repeat clean controls and verify identical Clean outcomes.
    for id in clean_controls {
        let scenario = all.iter().find(|s| s.id == id).unwrap();
        assert_eq!(
            candidate::evaluate(scenario.source, &policy).verdict,
            Verdict::Clean,
            "post-failure control {id} must remain Clean"
        );
    }
}

#[test]
fn regression_child_mod_glob_does_not_inherit_parent_alias() {
    let policy = investigation_policy();
    let all = scenarios();
    let call_case = all
        .iter()
        .find(|s| s.id == "21-regression-child-mod-glob-vs-parent-alias")
        .unwrap();

    // Parent's `use external_locks::FairMutex as Guard` must NOT propagate into `mod child`.
    match candidate::evaluate(call_case.source, &policy).verdict {
        Verdict::Inconclusive(sites) => {
            assert_eq!(sites.len(), 1);
            assert_eq!(sites[0].symbol, "Guard");
            assert_eq!(sites[0].reason, InconclusiveReason::GlobImportAmbiguity);
        }
        other => panic!("expected Inconclusive(GlobImportAmbiguity), got {other:?}"),
    }

    // Same module boundary must hold in type position inside `mod child`.
    let type_case = r#"
use external_locks::FairMutex as Guard;

mod child {
    use other::*;

    struct Holder {
        guard: Guard<u8>,
    }
}
"#;
    match candidate::evaluate(type_case, &policy).verdict {
        Verdict::Inconclusive(sites) => {
            assert_eq!(sites.len(), 1);
            assert_eq!(sites[0].symbol, "Guard");
            assert_eq!(sites[0].reason, InconclusiveReason::GlobImportAmbiguity);
        }
        other => panic!("expected Inconclusive(GlobImportAmbiguity) in type pos, got {other:?}"),
    }
}

#[test]
fn regression_outer_justification_does_not_cover_distant_closure_constructor() {
    let policy = investigation_policy();
    let all = scenarios();
    let block_closure = all
        .iter()
        .find(|s| s.id == "22-regression-closure-distant-ctor-not-justified-by-outer-let")
        .unwrap();

    // Outer `// INVARIANT:` above `let make = || { ... }` must NOT justify `Mutex::new(0)` inside.
    let report = candidate::evaluate(block_closure.source, &policy);
    assert_eq!(report.verdict.violation_count(), 1);
    assert_eq!(report.verdict.inconclusive_count(), 0);

    // Same for expression-bodied closure `let make = || Mutex::new(0);`.
    let expr_closure = r#"
use std::sync::Mutex;

fn build() {
    // INVARIANT: documents only the outer closure binding.
    let make = ||
        Mutex::new(0);
    let _ = make;
}
"#;
    assert_eq!(
        candidate::evaluate(expr_closure, &policy)
            .verdict
            .violation_count(),
        1
    );

    // Control: justifying the inner constructor directly makes it Clean.
    let justified_inner = r#"
use std::sync::Mutex;

fn build() {
    let make = || {
        // INVARIANT: protects shared closure state.
        let _lock = Mutex::new(0);
    };
    let _ = make;
}
"#;
    assert_eq!(
        candidate::evaluate(justified_inner, &policy).verdict,
        Verdict::Clean
    );
}

#[test]
fn regression_parse_failures_never_return_clean() {
    let policy = investigation_policy();
    let all = scenarios();
    let lex_err = all
        .iter()
        .find(|s| s.id == "23-regression-lex-parse-error-fail-closed")
        .unwrap();
    let syntax_err = all
        .iter()
        .find(|s| s.id == "24-regression-syntax-parse-error-fail-closed")
        .unwrap();

    let id_lex = identifier_matcher::evaluate(lex_err.source, &policy);
    let cand_lex = candidate::evaluate(lex_err.source, &policy);
    assert!(
        id_lex.verdict.is_parse_error(),
        "identifier matcher must fail closed on lex error, got {:?}",
        id_lex.verdict
    );
    assert!(
        cand_lex.verdict.is_parse_error(),
        "candidate must fail closed on lex error, got {:?}",
        cand_lex.verdict
    );

    let cand_syntax = candidate::evaluate(syntax_err.source, &policy);
    assert!(
        cand_syntax.verdict.is_parse_error(),
        "candidate must fail closed on syntax error, got {:?}",
        cand_syntax.verdict
    );
    assert_ne!(
        identifier_matcher::evaluate(syntax_err.source, &policy).verdict,
        Verdict::Clean
    );
}

#[test]
fn regression_fn_glob_preserves_ambiguity_over_module_alias() {
    let policy = investigation_policy();
    let all = scenarios();
    let fn_glob = all
        .iter()
        .find(|s| s.id == "25-regression-fn-glob-ambiguity-over-module-alias")
        .unwrap();

    // Inner `use other::*;` inside `fn` must keep `Guard` Inconclusive instead of assuming module alias.
    match candidate::evaluate(fn_glob.source, &policy).verdict {
        Verdict::Inconclusive(sites) => {
            assert_eq!(sites.len(), 1);
            assert_eq!(sites[0].symbol, "Guard");
            assert_eq!(sites[0].reason, InconclusiveReason::GlobImportAmbiguity);
        }
        other => panic!("expected Inconclusive(GlobImportAmbiguity), got {other:?}"),
    }

    // Control 1: without inner `use other::*;`, module alias `Guard` resolves to a Violation.
    let without_glob = r#"
use external_locks::FairMutex as Guard;

fn create() {
    let _g = Guard::new(0);
}
"#;
    assert_eq!(
        candidate::evaluate(without_glob, &policy)
            .verdict
            .violation_count(),
        1
    );

    // Control 2: explicit import in the same block beats the glob in that block.
    let explicit_in_same_block = r#"
fn create() {
    use other::*;
    use external_locks::FairMutex as Guard;
    let _g = Guard::new(0);
}
"#;
    assert_eq!(
        candidate::evaluate(explicit_in_same_block, &policy)
            .verdict
            .violation_count(),
        1
    );
}

#[test]
fn regression_single_line_closure_does_not_reuse_outer_justification() {
    let policy = investigation_policy();
    let all = scenarios();
    let single_line = all
        .iter()
        .find(|s| s.id == "26-regression-single-line-closure-outer-justification")
        .unwrap();

    // Outer `// INVARIANT:` on `let make = || Mutex::new(0);` must NOT cover `Mutex::new(0)`.
    let report = candidate::evaluate(single_line.source, &policy);
    assert_eq!(report.verdict.violation_count(), 1);
    assert_eq!(report.verdict.inconclusive_count(), 0);

    // Also applies when a closure is passed directly to a call on a justified line.
    let call_arg_closure = r#"
use std::sync::Mutex;

fn build() {
    // INVARIANT: documents only the outer call.
    register(|| Mutex::new(0));
}
"#;
    assert_eq!(
        candidate::evaluate(call_arg_closure, &policy)
            .verdict
            .violation_count(),
        1
    );

    // Control 1: direct justified `let` binding without a closure remains Clean.
    let direct_justified = r#"
use std::sync::Mutex;

fn build() {
    // INVARIANT: protects shared worker counter.
    let _lock = Mutex::new(0);
}
"#;
    assert_eq!(
        candidate::evaluate(direct_justified, &policy).verdict,
        Verdict::Clean
    );

    // Control 2: immediate justification on the constructor line inside the closure remains Clean.
    let inner_justified = r#"
use std::sync::Mutex;

fn build() {
    let make = || {
        // INVARIANT: protects shared closure state.
        Mutex::new(0)
    };
    let _ = make;
}
"#;
    assert_eq!(
        candidate::evaluate(inner_justified, &policy).verdict,
        Verdict::Clean
    );
}

#[test]
fn regression_fn_glob_qualified_external_path_never_becomes_clean() {
    let policy = investigation_policy();
    let all = scenarios();
    let qualified_under_glob = all
        .iter()
        .find(|s| s.id == "27-regression-fn-glob-qualified-external-path")
        .unwrap();

    // `external_locks::FairMutex::new(0)` under `use other::*;` must stay Inconclusive, never Clean.
    match candidate::evaluate(qualified_under_glob.source, &policy).verdict {
        Verdict::Inconclusive(sites) => {
            assert_eq!(sites.len(), 1);
            assert_eq!(sites[0].symbol, "external_locks::FairMutex");
            assert_eq!(sites[0].reason, InconclusiveReason::GlobImportAmbiguity);
        }
        other => panic!("expected Inconclusive(GlobImportAmbiguity), got {other:?}"),
    }

    // Same for qualified type position under `use other::*;`.
    let type_under_glob = r#"
fn create() {
    use other::*;
    let _g: external_locks::FairMutex<u8>;
}
"#;
    match candidate::evaluate(type_under_glob, &policy).verdict {
        Verdict::Inconclusive(sites) => {
            assert_eq!(sites.len(), 1);
            assert_eq!(sites[0].symbol, "external_locks::FairMutex");
            assert_eq!(sites[0].reason, InconclusiveReason::GlobImportAmbiguity);
        }
        other => panic!("expected Inconclusive(GlobImportAmbiguity) in type pos, got {other:?}"),
    }

    // Control: explicit leading `::` bypasses local glob and reports a confident Violation.
    let explicit_root = r#"
fn create() {
    use other::*;
    let _g = ::external_locks::FairMutex::new(0);
}
"#;
    assert_eq!(
        candidate::evaluate(explicit_root, &policy)
            .verdict
            .violation_count(),
        1
    );
}

#[test]
fn regression_single_line_block_closure_inner_let_cannot_recover_outer_site() {
    let policy = investigation_policy();
    let all = scenarios();
    let inner_let = all
        .iter()
        .find(|s| s.id == "28-regression-single-line-block-closure-inner-let")
        .unwrap();

    // Inner `let x = Mutex::new(0);` on the same line as outer `// INVARIANT:` must NOT be Clean.
    let report = candidate::evaluate(inner_let.source, &policy);
    assert_eq!(report.verdict.violation_count(), 1);
    assert_eq!(report.verdict.inconclusive_count(), 0);

    // Control: inner `let` on its own line with its own immediate justification remains Clean.
    let inner_justified_let = r#"
use std::sync::Mutex;

fn build() {
    let make = || {
        // INVARIANT: protects shared closure state.
        let x = Mutex::new(0);
        x
    };
    let _ = make;
}
"#;
    assert_eq!(
        candidate::evaluate(inner_justified_let, &policy).verdict,
        Verdict::Clean
    );
}

#[test]
fn separate_from_issue_12_suspension_checks() {
    let policy = investigation_policy();
    let all = scenarios();
    let suspension = all
        .iter()
        .find(|s| s.id == "20-control-suspension-separation")
        .unwrap();

    // Holding a justified lock across `.await` is evaluated by #12, not #63.
    assert_eq!(
        candidate::evaluate(suspension.source, &policy).verdict,
        Verdict::Clean
    );
}

#[test]
fn observed_comparison_matrix_and_cost_summary() {
    let policy = investigation_policy();
    let all = scenarios();
    assert_eq!(all.len(), 28);

    let mut id_pass1_us = 0u128;
    let mut id_pass2_us = 0u128;
    let mut id_total_units = 0usize;
    let mut cand_pass1_us = 0u128;
    let mut cand_pass2_us = 0u128;
    let mut cand_total_units = 0usize;

    println!("| ID | Factor | Identifier Matcher | Candidate Analyzer |");
    println!("| --- | --- | --- | --- |");

    for scenario in &all {
        let id_pass1 = identifier_matcher::evaluate(scenario.source, &policy);
        let id_pass2 = identifier_matcher::evaluate(scenario.source, &policy);
        assert_eq!(
            id_pass1.verdict, id_pass2.verdict,
            "identifier matcher verdict must be deterministic on {}",
            scenario.id
        );
        assert_eq!(
            id_pass1.visited_units, id_pass2.visited_units,
            "identifier matcher token count must be deterministic on {}",
            scenario.id
        );

        let cand_pass1 = candidate::evaluate(scenario.source, &policy);
        let cand_pass2 = candidate::evaluate(scenario.source, &policy);
        assert_eq!(
            cand_pass1.verdict, cand_pass2.verdict,
            "candidate analyzer verdict must be deterministic on {}",
            scenario.id
        );
        assert_eq!(
            cand_pass1.visited_units, cand_pass2.visited_units,
            "candidate analyzer AST visit count must be deterministic on {}",
            scenario.id
        );

        id_pass1_us += id_pass1.elapsed_us;
        id_pass2_us += id_pass2.elapsed_us;
        id_total_units += id_pass1.visited_units;
        cand_pass1_us += cand_pass1.elapsed_us;
        cand_pass2_us += cand_pass2.elapsed_us;
        cand_total_units += cand_pass1.visited_units;

        println!(
            "| `{}` | {} | {} ({}v/{}i) | {} ({}v/{}i) |",
            scenario.id,
            scenario.factor_varied,
            id_pass1.verdict.label(),
            id_pass1.verdict.violation_count(),
            id_pass1.verdict.inconclusive_count(),
            cand_pass1.verdict.label(),
            cand_pass1.verdict.violation_count(),
            cand_pass1.verdict.inconclusive_count(),
        );
    }

    println!(
        "COST_SUMMARY identifier_pass1_us={id_pass1_us} identifier_pass2_us={id_pass2_us} identifier_tokens={id_total_units} candidate_pass1_us={cand_pass1_us} candidate_pass2_us={cand_pass2_us} candidate_ast_visits={cand_total_units}"
    );
}
