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

    // First run negative and inconclusive cases.
    for id in [
        "06-negative-unjustified-std-field",
        "07-negative-configured-external-field",
        "12-regression-use-alias-type-pos",
        "16-regression-unknown-glob-import",
        "18-regression-external-struct-literal",
    ] {
        let scenario = all.iter().find(|s| s.id == id).unwrap();
        assert_ne!(
            candidate::evaluate(scenario.source, &policy).verdict,
            Verdict::Clean
        );
    }

    // Immediately repeat clean controls and verify identical Clean outcomes.
    for id in [
        "01-control-justified-lock-field",
        "02-control-lookalike-tuple-ctor",
        "03-control-external-lookalike-tuple-ctor",
        "08-control-configured-external-justified",
        "15-control-aliased-qualified-call-justified",
        "19-control-local-struct-literal-justified-field",
    ] {
        let scenario = all.iter().find(|s| s.id == id).unwrap();
        assert_eq!(
            candidate::evaluate(scenario.source, &policy).verdict,
            Verdict::Clean,
            "post-failure control {id} must remain Clean"
        );
    }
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
    assert_eq!(all.len(), 20);

    let mut id_total_us = 0u128;
    let mut id_total_units = 0usize;
    let mut cand_total_us = 0u128;
    let mut cand_total_units = 0usize;

    println!("| ID | Factor | Identifier Matcher | Candidate Analyzer |");
    println!("| --- | --- | --- | --- |");

    for scenario in &all {
        let id_pass1 = identifier_matcher::evaluate(scenario.source, &policy);
        let id_pass2 = identifier_matcher::evaluate(scenario.source, &policy);
        assert_eq!(
            id_pass1.verdict, id_pass2.verdict,
            "identifier matcher must be deterministic on {}",
            scenario.id
        );

        let cand_pass1 = candidate::evaluate(scenario.source, &policy);
        let cand_pass2 = candidate::evaluate(scenario.source, &policy);
        assert_eq!(
            cand_pass1.verdict, cand_pass2.verdict,
            "candidate analyzer must be deterministic on {}",
            scenario.id
        );

        id_total_us += id_pass1.elapsed_us;
        id_total_units += id_pass1.visited_units;
        cand_total_us += cand_pass1.elapsed_us;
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
        "COST_SUMMARY identifier_us={id_total_us} identifier_tokens={id_total_units} candidate_us={cand_total_us} candidate_ast_nodes={cand_total_units}"
    );
}
