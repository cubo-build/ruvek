use ruvek_patterns_fixture::clippy_oracle::ClippyStableOracle;
use ruvek_patterns_fixture::corpus::{SCENARIOS, by_id};
use ruvek_patterns_fixture::{Verdict, candidate, legacy, token_matcher};

#[test]
fn controls_dropped_guard_and_tuple_constructors_stay_clean() {
    let clippy = ClippyStableOracle::new().expect("stable clippy-driver available");

    for id in [
        "03-direct-guard-dropped",
        "04-direct-guard-scope-exit",
        "05-tuple-constructor-lock",
        "06-tuple-constructor-mutex",
    ] {
        let scenario = by_id(id);
        let tok = token_matcher::evaluate(scenario.source);
        let leg = legacy::evaluate(scenario.source);
        let cand = candidate::evaluate(scenario.source);
        let clp = clippy
            .evaluate(scenario.id, scenario.source, scenario.needs_external_crate)
            .expect("clippy run succeeds");

        // Token matcher loses every single one of these controls.
        assert!(
            matches!(tok.verdict, Verdict::Detected { .. }),
            "expected TokenMatcher false positive on {id}, got {:?}",
            tok.verdict
        );
        // Legacy and Candidate keep all four controls clean.
        assert_eq!(leg.verdict, Verdict::Clean, "legacy on {id}");
        assert_eq!(cand.verdict, Verdict::Clean, "candidate on {id}");

        // Stable Clippy 0.1.100 stays clean on scope-exit and tuple constructors,
        // but still flags same-block explicit `drop(guard)` (`03-direct-guard-dropped`)
        // because the guard remains in the coroutine state even after explicit drop.
        if id == "03-direct-guard-dropped" {
            assert_eq!(
                clp.default_severity.as_deref(),
                Some("warning"),
                "observed clippy explicit-drop false positive on {id}"
            );
            assert_eq!(
                clp.deny_severity.as_deref(),
                Some("error"),
                "observed clippy explicit-drop false positive under -D on {id}"
            );
        } else {
            assert_eq!(clp.verdict, Verdict::Clean, "clippy on {id}");
            assert_eq!(
                clp.default_severity, None,
                "clippy default severity on {id}"
            );
            assert_eq!(clp.deny_exit_code, 0, "clippy deny exit code on {id}");
        }
    }
}

#[test]
fn negative_identifiable_guard_live_over_await_detected_independently_of_spelling() {
    let clippy = ClippyStableOracle::new().expect("stable clippy-driver available");

    for (id, expected_binding) in [
        ("01-direct-guard-held", "guard"),
        ("02-direct-guard-renamed-ident", "slot_val"),
        ("11-shadowing-outer-live", "item"),
        ("13-renamed-std-mutex-held", "token"),
    ] {
        let scenario = by_id(id);
        let cand = candidate::evaluate(scenario.source);
        let clp = clippy
            .evaluate(scenario.id, scenario.source, scenario.needs_external_crate)
            .expect("clippy run succeeds");

        match &cand.verdict {
            Verdict::Detected { binding, .. } => {
                assert_eq!(binding, expected_binding, "candidate binding on {id}");
            }
            other => panic!("expected Candidate Detected on {id}, got {other:?}"),
        }

        // Stable Clippy detects all four direct std::sync::MutexGuard cases regardless of spelling.
        assert_eq!(
            clp.default_severity.as_deref(),
            Some("warning"),
            "clippy default warning on {id}"
        );
        assert_eq!(clp.default_exit_code, 0, "clippy default rc on {id}");
        assert_eq!(
            clp.deny_severity.as_deref(),
            Some("error"),
            "clippy deny error on {id}"
        );
        assert_ne!(clp.deny_exit_code, 0, "clippy deny rc on {id}");
    }

    // Legacy misses renamed UFCS `Gate::lock(m)` because owner ident != "Mutex".
    let renamed = by_id("13-renamed-std-mutex-held");
    assert_eq!(
        legacy::evaluate(renamed.source).verdict,
        Verdict::Clean,
        "legacy misses renamed std::sync::Mutex as Gate"
    );

    // Paired shadowing control (dropped before shadow) stays Clean across candidate & Clippy.
    let shadow_clean = by_id("12-shadowing-outer-dropped");
    assert_eq!(
        candidate::evaluate(shadow_clean.source).verdict,
        Verdict::Clean
    );
    let clp_clean = clippy
        .evaluate(
            shadow_clean.id,
            shadow_clean.source,
            shadow_clean.needs_external_crate,
        )
        .expect("clippy run succeeds");
    assert_eq!(clp_clean.verdict, Verdict::Clean);
}

#[test]
fn paired_option_guard_controls_reproduce_clippy_gap_and_candidate_precision() {
    let clippy = ClippyStableOracle::new().expect("stable clippy-driver available");

    // Held inside Option (Some(...) and .ok()): Clippy misses both; Legacy misses Some(...); Candidate detects both.
    for id in ["07-option-some-held", "08-option-ok-held"] {
        let scenario = by_id(id);
        let leg = legacy::evaluate(scenario.source);
        let cand = candidate::evaluate(scenario.source);
        let clp = clippy
            .evaluate(scenario.id, scenario.source, scenario.needs_external_crate)
            .expect("clippy run succeeds");

        assert_eq!(leg.verdict, Verdict::Clean, "legacy misses {id}");
        match &cand.verdict {
            Verdict::Detected { binding, .. } => {
                assert_eq!(binding, "holder", "candidate tracks neutral name on {id}");
            }
            other => panic!("expected Candidate Detected on {id}, got {other:?}"),
        }
        // Reproduce the documented Clippy Stable gap on Option<MutexGuard>.
        assert_eq!(
            clp.verdict,
            Verdict::Clean,
            "expected Clippy Stable await_holding_lock gap on {id}"
        );
        assert_eq!(clp.default_severity, None, "clippy default on {id}");
        assert_eq!(clp.deny_severity, None, "clippy deny on {id}");
    }

    // Paired controls: removed via .take() + dropped, and empty Option::None stay Clean.
    for id in ["09-option-removed-and-dropped", "10-option-empty"] {
        let scenario = by_id(id);
        let cand = candidate::evaluate(scenario.source);
        let clp = clippy
            .evaluate(scenario.id, scenario.source, scenario.needs_external_crate)
            .expect("clippy run succeeds");

        assert_eq!(cand.verdict, Verdict::Clean, "candidate clean on {id}");
        assert_eq!(clp.verdict, Verdict::Clean, "clippy clean on {id}");
        assert_eq!(clp.deny_exit_code, 0, "clippy deny rc on {id}");
    }
}

#[test]
fn regression_renamed_external_lock_remains_inconclusive_never_silent_pass() {
    let clippy = ClippyStableOracle::new().expect("stable clippy-driver available");

    for id in ["15-renamed-external-acquire", "16-renamed-external-lock"] {
        let scenario = by_id(id);
        let cand = candidate::evaluate(scenario.source);
        let clp = clippy
            .evaluate(scenario.id, scenario.source, scenario.needs_external_crate)
            .expect("clippy run succeeds");

        // Clippy does not know arbitrary external lock types and stays silent.
        assert_eq!(clp.verdict, Verdict::Clean, "clippy silent on {id}");
        // Candidate MUST preserve unresolved identity as Inconclusive, never Clean.
        assert!(
            matches!(cand.verdict, Verdict::Inconclusive { .. }),
            "expected Candidate Inconclusive on {id}, got {:?}",
            cand.verdict
        );
    }

    // Control: renamed external lock explicitly dropped before .await is Clean.
    let ext_dropped = by_id("17-renamed-external-dropped");
    assert_eq!(
        candidate::evaluate(ext_dropped.source).verdict,
        Verdict::Clean
    );
}

#[test]
fn post_failure_control_repetition_has_no_state_leakage() {
    let clippy = ClippyStableOracle::new().expect("stable clippy-driver available");

    // Run negative and inconclusive cases first.
    for fail_id in [
        "01-direct-guard-held",
        "07-option-some-held",
        "11-shadowing-outer-live",
        "15-renamed-external-acquire",
        "16-renamed-external-lock",
    ] {
        let s = by_id(fail_id);
        let cand = candidate::evaluate(s.source);
        assert_ne!(
            cand.verdict,
            Verdict::Clean,
            "pre-control negative {fail_id}"
        );
    }

    // Immediately repeat all controls and verify clean verdicts with zero leakage.
    for ctrl_id in [
        "03-direct-guard-dropped",
        "04-direct-guard-scope-exit",
        "05-tuple-constructor-lock",
        "06-tuple-constructor-mutex",
        "09-option-removed-and-dropped",
        "10-option-empty",
        "12-shadowing-outer-dropped",
        "14-renamed-std-mutex-dropped",
        "17-renamed-external-dropped",
    ] {
        let s = by_id(ctrl_id);
        assert_eq!(
            candidate::evaluate(s.source).verdict,
            Verdict::Clean,
            "post-failure candidate control {ctrl_id}"
        );
        let clp = clippy
            .evaluate(s.id, s.source, s.needs_external_crate)
            .expect("clippy run succeeds");
        if matches!(
            ctrl_id,
            "03-direct-guard-dropped" | "14-renamed-std-mutex-dropped"
        ) {
            assert_eq!(
                clp.default_severity.as_deref(),
                Some("warning"),
                "post-failure clippy explicit-drop false positive {ctrl_id}"
            );
        } else {
            assert_eq!(
                clp.verdict,
                Verdict::Clean,
                "post-failure clippy control {ctrl_id}"
            );
        }
    }
}

#[test]
fn observed_comparison_summary() {
    let clippy = ClippyStableOracle::new().expect("stable clippy-driver available");
    println!("TOOLCHAIN: {}", clippy.version_string());
    println!(
        "| ID | Pair | TokenMatcher | LegacyBinding | Candidate | Clippy `await_holding_lock` (W / D) | Unrelated Lints | Tok_us | Leg_us | Cand_us | Clippy_us |"
    );
    println!("| --- | --- | --- | --- | --- | --- | --- | ---: | ---: | ---: | ---: |");

    let mut tok_total = 0u128;
    let mut leg_total = 0u128;
    let mut cand_total = 0u128;
    let mut clippy_total = 0u128;

    for scenario in SCENARIOS {
        let tok1 = token_matcher::evaluate(scenario.source);
        let tok2 = token_matcher::evaluate(scenario.source);
        assert_eq!(
            tok1.verdict, tok2.verdict,
            "token determinism on {}",
            scenario.id
        );

        let leg1 = legacy::evaluate(scenario.source);
        let leg2 = legacy::evaluate(scenario.source);
        assert_eq!(
            leg1.verdict, leg2.verdict,
            "legacy determinism on {}",
            scenario.id
        );

        let cand1 = candidate::evaluate(scenario.source);
        let cand2 = candidate::evaluate(scenario.source);
        assert_eq!(
            cand1.verdict, cand2.verdict,
            "candidate determinism on {}",
            scenario.id
        );

        let clp = clippy
            .evaluate(scenario.id, scenario.source, scenario.needs_external_crate)
            .expect("clippy run succeeds");

        tok_total += tok1.elapsed_micros;
        leg_total += leg1.elapsed_micros;
        cand_total += cand1.elapsed_micros;
        clippy_total += clp.elapsed_micros;

        let clp_col = format!(
            "{}(rc={}) / {}(rc={})",
            clp.default_severity.as_deref().unwrap_or("none"),
            clp.default_exit_code,
            clp.deny_severity.as_deref().unwrap_or("none"),
            clp.deny_exit_code
        );
        let unrelated = if clp.unrelated_lints.is_empty() {
            "none".to_owned()
        } else {
            clp.unrelated_lints.join(", ")
        };

        println!(
            "| `{}` | `{}` | `{}` | `{}` | `{}` | `{}` | `{}` | {} | {} | {} | {} |",
            scenario.id,
            scenario.pair_group,
            tok1.verdict.label(),
            leg1.verdict.label(),
            cand1.verdict.label(),
            clp_col,
            unrelated,
            tok1.elapsed_micros,
            leg1.elapsed_micros,
            cand1.elapsed_micros,
            clp.elapsed_micros
        );
    }

    println!(
        "TOTAL_US: token={tok_total}, legacy={leg_total}, candidate={cand_total}, clippy={clippy_total}"
    );
}
