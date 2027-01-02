// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Reproducible deferred-execution assertion reachability fixture for
//! `cubo-build/ruvek#62`.
//!
//! Kept strictly in test scope so production behavior under `crates/ruvek/src/`
//! remains unchanged.

#![cfg(feature = "check")]

#[path = "callbacks_fixture/candidate.rs"]
mod candidate;
#[path = "callbacks_fixture/executed.rs"]
mod executed;
#[path = "callbacks_fixture/traces.rs"]
mod traces;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use ruvek::check::{CheckOutcome, check};
use syn::visit::{self, Visit};
use syn::{Expr, Ident};

use self::candidate::{
    CallbackAssessment, ExecutionStatus, FailureObservation, ReachabilityVerdict, UnresolvedReason,
    UnsatisfiedReason, analyze_test_function,
};
use self::executed::{Callback, executed_callback};
use self::traces::TraceOutcome;

pub(crate) fn peel_expr(mut expr: &Expr) -> &Expr {
    loop {
        expr = match expr {
            Expr::Paren(inner) if inner.attrs.is_empty() => &inner.expr,
            Expr::Group(inner) if inner.attrs.is_empty() => &inner.expr,
            _ => return expr,
        };
    }
}

pub(crate) fn last_segment(expr: &Expr) -> Option<&Ident> {
    let Expr::Path(path) = peel_expr(expr) else {
        return None;
    };
    path.path.segments.last().map(|segment| &segment.ident)
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::temp_dir()
            .canonicalize()
            .expect("canonical temp dir");
        loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("ruvek-cb-{prefix}-{}-{id}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => panic!("failed to create temp dir: {err}"),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Runs the production `ruvek::check::check` control on a single-file fixture.
fn run_ruvek_control(name: &str, source: &str) -> (CheckOutcome, usize) {
    let dir = TempDir::new(name);
    fs::write(dir.path().join("lib.rs"), source).expect("write fixture source");
    let report = check(dir.path());
    (report.outcome(), report.diagnostics().len())
}

/// Runs the legacy syntax-only `executed_callback` heuristic on the same source,
/// returning `true` iff it recognizes any callback containing an assertion as
/// executed.
fn syntax_only_baseline_recognizes_assertion(source: &str) -> bool {
    struct BaselineVisitor {
        recognized: bool,
    }
    impl<'ast> Visit<'ast> for BaselineVisitor {
        fn visit_expr(&mut self, expr: &'ast Expr) {
            if let Some(callback) = executed_callback(expr) {
                match callback {
                    Callback::Closure(closure) => {
                        if contains_assert(&closure.body) {
                            self.recognized = true;
                        }
                    }
                    Callback::Future(block) => {
                        if block_contains_assert(block) {
                            self.recognized = true;
                        }
                    }
                }
            }
            if let Expr::Call(call) = expr
                && let Expr::Closure(closure) = peel_expr(&call.func)
                && contains_assert(&closure.body)
            {
                self.recognized = true;
            }
            visit::visit_expr(self, expr);
        }
    }

    fn contains_assert(expr: &Expr) -> bool {
        struct MacroFinder(bool);
        impl<'ast> Visit<'ast> for MacroFinder {
            fn visit_macro(&mut self, mac: &'ast syn::Macro) {
                if mac.path.segments.last().is_some_and(|seg| {
                    matches!(
                        seg.ident.to_string().as_str(),
                        "assert" | "assert_eq" | "assert_ne"
                    )
                }) {
                    self.0 = true;
                }
                visit::visit_macro(self, mac);
            }
        }
        let mut finder = MacroFinder(false);
        finder.visit_expr(expr);
        finder.0
    }

    fn block_contains_assert(block: &syn::Block) -> bool {
        let mut found = false;
        for stmt in &block.stmts {
            if let syn::Stmt::Expr(expr, _) = stmt {
                if contains_assert(expr) {
                    found = true;
                }
            } else if let syn::Stmt::Macro(mac) = stmt
                && mac.mac.path.segments.last().is_some_and(|seg| {
                    matches!(
                        seg.ident.to_string().as_str(),
                        "assert" | "assert_eq" | "assert_ne"
                    )
                })
            {
                found = true;
            }
        }
        found
    }

    let file = syn::parse_file(source).expect("parse fixture source");
    let mut visitor = BaselineVisitor { recognized: false };
    visitor.visit_file(&file);
    visitor.recognized
}

const INLINE_JOIN_UNWRAP: &str = r#"
#[test]
fn subject() {
    std::thread::spawn(|| {
        assert_eq!(1 + 1, 2);
    })
    .join()
    .unwrap();
}
"#;

const INLINE_JOIN_IGNORED: &str = r#"
#[test]
fn subject() {
    let _ = std::thread::spawn(|| {
        assert_eq!(1 + 1, 2);
    })
    .join();
}
"#;

const SPLIT_JOIN_UNWRAP: &str = r#"
#[test]
fn subject() {
    let handle = std::thread::spawn(|| {
        assert_eq!(1 + 1, 2);
    });
    handle.join().unwrap();
}
"#;

const SPLIT_JOIN_IGNORED: &str = r#"
#[test]
fn subject() {
    let handle = std::thread::spawn(|| {
        assert_eq!(1 + 1, 2);
    });
    let _ = handle.join();
}
"#;

const SPAWN_NESTED_UNCALLED_CLOSURE: &str = r#"
#[test]
fn subject() {
    std::thread::spawn(|| {
        let _unused = || {
            assert_eq!(1 + 1, 2);
        };
    })
    .join()
    .unwrap();
}
"#;

const UNJOINED_THREAD: &str = r#"
#[test]
fn subject() {
    let handle = std::thread::spawn(|| {
        assert_eq!(1 + 1, 2);
    });
    let _ = handle;
}
"#;

const THREAD_SCOPE_AUTO_JOIN: &str = r#"
#[test]
fn subject() {
    std::thread::scope(|s| {
        s.spawn(|| {
            assert_eq!(1 + 1, 2);
        });
    });
}
"#;

const THREAD_SCOPE_SWALLOWED_JOIN: &str = r#"
#[test]
fn subject() {
    std::thread::scope(|s| {
        let handle = s.spawn(|| {
            assert_eq!(1 + 1, 2);
        });
        let _ = handle.join();
    });
}
"#;

const THREAD_SCOPE_NAMED_IGNORED_JOIN: &str = r#"
#[test]
fn subject() {
    std::thread::scope(|s| {
        let handle = s.spawn(|| {
            assert_eq!(1 + 1, 2);
        });
        let _result = handle.join();
    });
}
"#;

const NON_EMPTY_FOR_EACH: &str = r#"
#[test]
fn subject() {
    [1, 2].iter().for_each(|x| {
        assert!(*x > 0);
    });
}
"#;

const EMPTY_FOR_EACH: &str = r#"
#[test]
fn subject() {
    [].iter().for_each(|x: &i32| {
        assert!(*x > 0);
    });
}
"#;

const RUNTIME_LENGTH_FOR_EACH: &str = r#"
#[test]
fn subject() {
    let values = load_items();
    values.iter().for_each(|x| {
        assert!(*x > 0);
    });
}
"#;

const LAZY_MAP_UNCONSUMED: &str = r#"
#[test]
fn subject() {
    let _ = [1, 2].iter().map(|x| {
        assert!(*x > 0);
        *x
    });
}
"#;

const UNCALLED_CLOSURE: &str = r#"
#[test]
fn subject() {
    let check = || {
        assert_eq!(1 + 1, 2);
    };
}
"#;

const CALLED_CLOSURE: &str = r#"
#[test]
fn subject() {
    let check = || {
        assert_eq!(1 + 1, 2);
    };
    check();
}
"#;

const DYNAMIC_DISPATCH_REF: &str = r#"
#[test]
fn subject() {
    let cb: &dyn Fn() = &|| {
        assert_eq!(1 + 1, 2);
    };
    invoke(cb);
}
"#;

const DYNAMIC_DISPATCH_BOX: &str = r#"
#[test]
fn subject() {
    let cb: Box<dyn FnOnce()> = Box::new(|| {
        assert_eq!(1 + 1, 2);
    });
    invoke_boxed(cb);
}
"#;

#[derive(Clone, Copy)]
enum TraceSpec {
    Direct {
        run: fn(bool) -> TraceOutcome,
        passing: TraceOutcome,
        failing: TraceOutcome,
    },
    Parameterized {
        run: fn(bool, bool) -> TraceOutcome,
        enabled_passing: TraceOutcome,
        enabled_failing: TraceOutcome,
        disabled_passing: TraceOutcome,
        disabled_failing: TraceOutcome,
    },
    Untraced(&'static str),
}

struct Scenario {
    id: &'static str,
    source: &'static str,
    expected_production: (CheckOutcome, usize),
    expected_legacy_baseline: bool,
    expected_candidate: CallbackAssessment,
    trace: TraceSpec,
}

const TRACE_ZERO: TraceOutcome = TraceOutcome {
    callback_invocations: 0,
    assertion_evaluations: 0,
    assertion_panicked: false,
    failure_observed_by_test: false,
};

const TRACE_ONE_PASS: TraceOutcome = TraceOutcome {
    callback_invocations: 1,
    assertion_evaluations: 1,
    assertion_panicked: false,
    failure_observed_by_test: false,
};

const TRACE_ONE_PROPAGATED_FAIL: TraceOutcome = TraceOutcome {
    callback_invocations: 1,
    assertion_evaluations: 1,
    assertion_panicked: true,
    failure_observed_by_test: true,
};

const TRACE_ONE_SWALLOWED_FAIL: TraceOutcome = TraceOutcome {
    callback_invocations: 1,
    assertion_evaluations: 1,
    assertion_panicked: true,
    failure_observed_by_test: false,
};

const TRACE_TWO_PASS: TraceOutcome = TraceOutcome {
    callback_invocations: 2,
    assertion_evaluations: 2,
    assertion_panicked: false,
    failure_observed_by_test: false,
};

const TRACE_WORKER_ENTERED_NO_ASSERT: TraceOutcome = TraceOutcome {
    callback_invocations: 1,
    assertion_evaluations: 0,
    assertion_panicked: false,
    failure_observed_by_test: false,
};

const SCENARIOS: &[Scenario] = &[
    Scenario {
        id: "01-inline-join-unwrap",
        source: INLINE_JOIN_UNWRAP,
        expected_production: (CheckOutcome::Passed, 0),
        expected_legacy_baseline: true,
        expected_candidate: CallbackAssessment {
            execution: ExecutionStatus::ProvenExecuted,
            failure: FailureObservation::ProvenPropagated,
            verdict: ReachabilityVerdict::Satisfied,
        },
        trace: TraceSpec::Direct {
            run: traces::trace_inline_spawn_join_unwrap,
            passing: TRACE_ONE_PASS,
            failing: TRACE_ONE_PROPAGATED_FAIL,
        },
    },
    Scenario {
        id: "02-split-join-unwrap",
        source: SPLIT_JOIN_UNWRAP,
        expected_production: (CheckOutcome::Passed, 0),
        expected_legacy_baseline: false,
        expected_candidate: CallbackAssessment {
            execution: ExecutionStatus::ProvenExecuted,
            failure: FailureObservation::ProvenPropagated,
            verdict: ReachabilityVerdict::Satisfied,
        },
        trace: TraceSpec::Direct {
            run: traces::trace_split_join_unwrap,
            passing: TRACE_ONE_PASS,
            failing: TRACE_ONE_PROPAGATED_FAIL,
        },
    },
    Scenario {
        id: "03-thread-scope-auto-join",
        source: THREAD_SCOPE_AUTO_JOIN,
        expected_production: (CheckOutcome::Passed, 0),
        expected_legacy_baseline: false,
        expected_candidate: CallbackAssessment {
            execution: ExecutionStatus::ProvenExecuted,
            failure: FailureObservation::ProvenPropagated,
            verdict: ReachabilityVerdict::Satisfied,
        },
        trace: TraceSpec::Direct {
            run: traces::trace_thread_scope_auto_join,
            passing: TRACE_ONE_PASS,
            failing: TRACE_ONE_PROPAGATED_FAIL,
        },
    },
    Scenario {
        id: "04-inline-join-ignored",
        source: INLINE_JOIN_IGNORED,
        expected_production: (CheckOutcome::Passed, 0),
        expected_legacy_baseline: true,
        expected_candidate: CallbackAssessment {
            execution: ExecutionStatus::ProvenExecuted,
            failure: FailureObservation::ProvenSwallowed,
            verdict: ReachabilityVerdict::Unsatisfied(UnsatisfiedReason::SwallowedJoinFailure),
        },
        trace: TraceSpec::Direct {
            run: traces::trace_inline_spawn_join_ignored,
            passing: TRACE_ONE_PASS,
            failing: TRACE_ONE_SWALLOWED_FAIL,
        },
    },
    Scenario {
        id: "05-split-join-ignored",
        source: SPLIT_JOIN_IGNORED,
        expected_production: (CheckOutcome::Passed, 0),
        expected_legacy_baseline: false,
        expected_candidate: CallbackAssessment {
            execution: ExecutionStatus::ProvenExecuted,
            failure: FailureObservation::ProvenSwallowed,
            verdict: ReachabilityVerdict::Unsatisfied(UnsatisfiedReason::SwallowedJoinFailure),
        },
        trace: TraceSpec::Direct {
            run: traces::trace_split_join_ignored,
            passing: TRACE_ONE_PASS,
            failing: TRACE_ONE_SWALLOWED_FAIL,
        },
    },
    Scenario {
        id: "06-thread-scope-swallowed-join",
        source: THREAD_SCOPE_SWALLOWED_JOIN,
        expected_production: (CheckOutcome::Passed, 0),
        expected_legacy_baseline: false,
        expected_candidate: CallbackAssessment {
            execution: ExecutionStatus::ProvenExecuted,
            failure: FailureObservation::ProvenSwallowed,
            verdict: ReachabilityVerdict::Unsatisfied(UnsatisfiedReason::SwallowedJoinFailure),
        },
        trace: TraceSpec::Direct {
            run: traces::trace_thread_scope_swallowed_join,
            passing: TRACE_ONE_PASS,
            failing: TRACE_ONE_SWALLOWED_FAIL,
        },
    },
    Scenario {
        id: "07-thread-scope-named-ignored-join",
        source: THREAD_SCOPE_NAMED_IGNORED_JOIN,
        expected_production: (CheckOutcome::Passed, 0),
        expected_legacy_baseline: false,
        expected_candidate: CallbackAssessment {
            execution: ExecutionStatus::ProvenExecuted,
            failure: FailureObservation::ProvenSwallowed,
            verdict: ReachabilityVerdict::Unsatisfied(UnsatisfiedReason::SwallowedJoinFailure),
        },
        trace: TraceSpec::Direct {
            run: traces::trace_thread_scope_named_ignored_join,
            passing: TRACE_ONE_PASS,
            failing: TRACE_ONE_SWALLOWED_FAIL,
        },
    },
    Scenario {
        id: "08-spawn-nested-uncalled-closure",
        source: SPAWN_NESTED_UNCALLED_CLOSURE,
        expected_production: (CheckOutcome::Passed, 0),
        expected_legacy_baseline: true,
        expected_candidate: CallbackAssessment {
            execution: ExecutionStatus::ProvenNotExecuted,
            failure: FailureObservation::NotApplicable,
            verdict: ReachabilityVerdict::Unsatisfied(UnsatisfiedReason::UncalledClosure),
        },
        trace: TraceSpec::Direct {
            run: traces::trace_spawn_nested_uncalled_closure,
            passing: TRACE_WORKER_ENTERED_NO_ASSERT,
            failing: TRACE_WORKER_ENTERED_NO_ASSERT,
        },
    },
    Scenario {
        id: "09-unjoined-thread",
        source: UNJOINED_THREAD,
        expected_production: (CheckOutcome::Passed, 0),
        expected_legacy_baseline: false,
        expected_candidate: CallbackAssessment {
            execution: ExecutionStatus::Unresolved(UnresolvedReason::ComplexHandleFlow),
            failure: FailureObservation::ProvenSwallowed,
            verdict: ReachabilityVerdict::Unsatisfied(UnsatisfiedReason::UnjoinedThread),
        },
        trace: TraceSpec::Untraced("detached thread races with test exit; failure never joined"),
    },
    Scenario {
        id: "10-non-empty-for-each",
        source: NON_EMPTY_FOR_EACH,
        expected_production: (CheckOutcome::Passed, 0),
        expected_legacy_baseline: true,
        expected_candidate: CallbackAssessment {
            execution: ExecutionStatus::ProvenExecuted,
            failure: FailureObservation::ProvenPropagated,
            verdict: ReachabilityVerdict::Satisfied,
        },
        trace: TraceSpec::Direct {
            run: traces::trace_non_empty_for_each,
            passing: TRACE_TWO_PASS,
            failing: TRACE_ONE_PROPAGATED_FAIL,
        },
    },
    Scenario {
        id: "11-empty-for-each",
        source: EMPTY_FOR_EACH,
        expected_production: (CheckOutcome::Passed, 0),
        expected_legacy_baseline: true,
        expected_candidate: CallbackAssessment {
            execution: ExecutionStatus::ProvenNotExecuted,
            failure: FailureObservation::NotApplicable,
            verdict: ReachabilityVerdict::Unsatisfied(UnsatisfiedReason::EmptyIterator),
        },
        trace: TraceSpec::Direct {
            run: traces::trace_empty_for_each,
            passing: TRACE_ZERO,
            failing: TRACE_ZERO,
        },
    },
    Scenario {
        id: "12-runtime-length-for-each",
        source: RUNTIME_LENGTH_FOR_EACH,
        expected_production: (CheckOutcome::Passed, 0),
        expected_legacy_baseline: true,
        expected_candidate: CallbackAssessment {
            execution: ExecutionStatus::Unresolved(UnresolvedReason::RuntimeLengthIterator),
            failure: FailureObservation::Unresolved(UnresolvedReason::RuntimeLengthIterator),
            verdict: ReachabilityVerdict::Unresolved(UnresolvedReason::RuntimeLengthIterator),
        },
        trace: TraceSpec::Parameterized {
            run: traces::trace_runtime_length_for_each,
            enabled_passing: TRACE_TWO_PASS,
            enabled_failing: TRACE_ONE_PROPAGATED_FAIL,
            disabled_passing: TRACE_ZERO,
            disabled_failing: TRACE_ZERO,
        },
    },
    Scenario {
        id: "13-lazy-map-unconsumed",
        source: LAZY_MAP_UNCONSUMED,
        expected_production: (CheckOutcome::Passed, 0),
        expected_legacy_baseline: false,
        expected_candidate: CallbackAssessment {
            execution: ExecutionStatus::ProvenNotExecuted,
            failure: FailureObservation::NotApplicable,
            verdict: ReachabilityVerdict::Unsatisfied(UnsatisfiedReason::UnconsumedLazyIterator),
        },
        trace: TraceSpec::Direct {
            run: traces::trace_lazy_map_unconsumed,
            passing: TRACE_ZERO,
            failing: TRACE_ZERO,
        },
    },
    Scenario {
        id: "14-uncalled-closure",
        source: UNCALLED_CLOSURE,
        expected_production: (CheckOutcome::Passed, 0),
        expected_legacy_baseline: false,
        expected_candidate: CallbackAssessment {
            execution: ExecutionStatus::ProvenNotExecuted,
            failure: FailureObservation::NotApplicable,
            verdict: ReachabilityVerdict::Unsatisfied(UnsatisfiedReason::UncalledClosure),
        },
        trace: TraceSpec::Direct {
            run: traces::trace_uncalled_closure,
            passing: TRACE_ZERO,
            failing: TRACE_ZERO,
        },
    },
    Scenario {
        id: "15-called-closure",
        source: CALLED_CLOSURE,
        expected_production: (CheckOutcome::Passed, 0),
        expected_legacy_baseline: false,
        expected_candidate: CallbackAssessment {
            execution: ExecutionStatus::ProvenExecuted,
            failure: FailureObservation::ProvenPropagated,
            verdict: ReachabilityVerdict::Satisfied,
        },
        trace: TraceSpec::Direct {
            run: traces::trace_called_closure,
            passing: TRACE_ONE_PASS,
            failing: TRACE_ONE_PROPAGATED_FAIL,
        },
    },
    Scenario {
        id: "16-dynamic-dispatch-ref",
        source: DYNAMIC_DISPATCH_REF,
        expected_production: (CheckOutcome::Passed, 0),
        expected_legacy_baseline: false,
        expected_candidate: CallbackAssessment {
            execution: ExecutionStatus::Unresolved(UnresolvedReason::DynamicDispatch),
            failure: FailureObservation::Unresolved(UnresolvedReason::DynamicDispatch),
            verdict: ReachabilityVerdict::Unresolved(UnresolvedReason::DynamicDispatch),
        },
        trace: TraceSpec::Parameterized {
            run: traces::trace_dynamic_dispatch_ref,
            enabled_passing: TRACE_ONE_PASS,
            enabled_failing: TRACE_ONE_PROPAGATED_FAIL,
            disabled_passing: TRACE_ZERO,
            disabled_failing: TRACE_ZERO,
        },
    },
    Scenario {
        id: "17-dynamic-dispatch-box",
        source: DYNAMIC_DISPATCH_BOX,
        expected_production: (CheckOutcome::Passed, 0),
        expected_legacy_baseline: false,
        expected_candidate: CallbackAssessment {
            execution: ExecutionStatus::Unresolved(UnresolvedReason::DynamicDispatch),
            failure: FailureObservation::Unresolved(UnresolvedReason::DynamicDispatch),
            verdict: ReachabilityVerdict::Unresolved(UnresolvedReason::DynamicDispatch),
        },
        trace: TraceSpec::Parameterized {
            run: traces::trace_dynamic_dispatch_box,
            enabled_passing: TRACE_ONE_PASS,
            enabled_failing: TRACE_ONE_PROPAGATED_FAIL,
            disabled_passing: TRACE_ZERO,
            disabled_failing: TRACE_ZERO,
        },
    },
];

fn verify_trace(id: &str, spec: TraceSpec) -> usize {
    match spec {
        TraceSpec::Direct {
            run,
            passing,
            failing,
        } => {
            assert_eq!(run(true), passing, "{id} passing trace mismatch");
            assert_eq!(run(false), failing, "{id} failing trace mismatch");
            2
        }
        TraceSpec::Parameterized {
            run,
            enabled_passing,
            enabled_failing,
            disabled_passing,
            disabled_failing,
        } => {
            assert_eq!(
                run(true, true),
                enabled_passing,
                "{id} enabled passing trace mismatch"
            );
            assert_eq!(
                run(false, true),
                enabled_failing,
                "{id} enabled failing trace mismatch"
            );
            assert_eq!(
                run(true, false),
                disabled_passing,
                "{id} disabled passing trace mismatch"
            );
            assert_eq!(
                run(false, false),
                disabled_failing,
                "{id} disabled failing trace mismatch"
            );
            4
        }
        TraceSpec::Untraced(reason) => {
            assert!(
                !reason.is_empty(),
                "{id} untraced reason must be documented"
            );
            0
        }
    }
}

#[test]
fn unified_matrix_evaluates_all_inputs_across_all_evaluators() {
    let mut traced_runs = 0usize;
    let mut untraced_count = 0usize;

    for scenario in SCENARIOS {
        assert_eq!(
            run_ruvek_control(scenario.id, scenario.source),
            scenario.expected_production,
            "{} production ruvek::check mismatch",
            scenario.id
        );
        assert_eq!(
            syntax_only_baseline_recognizes_assertion(scenario.source),
            scenario.expected_legacy_baseline,
            "{} legacy syntax-only baseline mismatch",
            scenario.id
        );
        assert_eq!(
            analyze_test_function(scenario.source),
            scenario.expected_candidate,
            "{} candidate assessment mismatch",
            scenario.id
        );
        let runs = verify_trace(scenario.id, scenario.trace);
        if runs == 0 {
            untraced_count += 1;
        } else {
            traced_runs += runs;
        }
    }

    assert_eq!(SCENARIOS.len(), 17);
    assert_eq!(untraced_count, 1);
    assert_eq!(traced_runs, 38);
}

#[test]
fn regression_nested_uncalled_closure_in_spawn_and_named_ignored_join_in_scope() {
    // 1. Spawned worker defines an uncalled inner closure with an assertion.
    // Legacy baseline falsely accepts it; candidate must reject it.
    assert!(syntax_only_baseline_recognizes_assertion(
        SPAWN_NESTED_UNCALLED_CLOSURE
    ));
    assert_eq!(
        analyze_test_function(SPAWN_NESTED_UNCALLED_CLOSURE),
        CallbackAssessment {
            execution: ExecutionStatus::ProvenNotExecuted,
            failure: FailureObservation::NotApplicable,
            verdict: ReachabilityVerdict::Unsatisfied(UnsatisfiedReason::UncalledClosure),
        }
    );
    let nested_trace = traces::trace_spawn_nested_uncalled_closure(false);
    assert_eq!(nested_trace, TRACE_WORKER_ENTERED_NO_ASSERT);

    // 2. Scoped worker explicitly joined into a named ignored binding (`let _result = handle.join();`).
    // Candidate must detect swallowed failure instead of assuming scope auto-join.
    assert_eq!(
        analyze_test_function(THREAD_SCOPE_NAMED_IGNORED_JOIN),
        CallbackAssessment {
            execution: ExecutionStatus::ProvenExecuted,
            failure: FailureObservation::ProvenSwallowed,
            verdict: ReachabilityVerdict::Unsatisfied(UnsatisfiedReason::SwallowedJoinFailure),
        }
    );
    let named_join_trace = traces::trace_thread_scope_named_ignored_join(false);
    assert_eq!(named_join_trace, TRACE_ONE_SWALLOWED_FAIL);

    // Post-failure control repetition: inline join, split join, and auto-joined scope remain Satisfied.
    for (id, src, trace_fn) in [
        (
            "control-inline",
            INLINE_JOIN_UNWRAP,
            traces::trace_inline_spawn_join_unwrap as fn(bool) -> TraceOutcome,
        ),
        (
            "control-split",
            SPLIT_JOIN_UNWRAP,
            traces::trace_split_join_unwrap as fn(bool) -> TraceOutcome,
        ),
        (
            "control-scope",
            THREAD_SCOPE_AUTO_JOIN,
            traces::trace_thread_scope_auto_join as fn(bool) -> TraceOutcome,
        ),
    ] {
        assert_eq!(
            analyze_test_function(src).verdict,
            ReachabilityVerdict::Satisfied,
            "{id}"
        );
        assert_eq!(trace_fn(false), TRACE_ONE_PROPAGATED_FAIL, "{id}");
    }
}

#[test]
fn all_evaluators_are_deterministic_and_cost_bounded_across_full_matrix() {
    let prod_start = Instant::now();
    let prod_pass1: Vec<(CheckOutcome, usize)> = SCENARIOS
        .iter()
        .map(|s| run_ruvek_control(s.id, s.source))
        .collect();
    let prod_elapsed = prod_start.elapsed();
    let prod_pass2: Vec<(CheckOutcome, usize)> = SCENARIOS
        .iter()
        .map(|s| run_ruvek_control(s.id, s.source))
        .collect();
    assert_eq!(prod_pass1, prod_pass2);

    let baseline_start = Instant::now();
    let baseline_pass1: Vec<bool> = SCENARIOS
        .iter()
        .map(|s| syntax_only_baseline_recognizes_assertion(s.source))
        .collect();
    let baseline_elapsed = baseline_start.elapsed();
    let baseline_pass2: Vec<bool> = SCENARIOS
        .iter()
        .map(|s| syntax_only_baseline_recognizes_assertion(s.source))
        .collect();
    assert_eq!(baseline_pass1, baseline_pass2);

    let candidate_start = Instant::now();
    let candidate_pass1: Vec<CallbackAssessment> = SCENARIOS
        .iter()
        .map(|s| analyze_test_function(s.source))
        .collect();
    let candidate_elapsed = candidate_start.elapsed();
    let candidate_pass2: Vec<CallbackAssessment> = SCENARIOS
        .iter()
        .map(|s| analyze_test_function(s.source))
        .collect();
    assert_eq!(candidate_pass1, candidate_pass2);

    let trace_start = Instant::now();
    let mut trace_runs = 0usize;
    for scenario in SCENARIOS {
        trace_runs += verify_trace(scenario.id, scenario.trace);
    }
    let trace_elapsed = trace_start.elapsed();

    let baseline_recognized = baseline_pass1.iter().filter(|flag| **flag).count();
    let candidate_satisfied = candidate_pass1
        .iter()
        .filter(|a| a.verdict == ReachabilityVerdict::Satisfied)
        .count();

    println!(
        "COST_SUMMARY inputs={} prod_us={} baseline_recognized={} baseline_us={} candidate_satisfied={} candidate_us={} trace_runs={} trace_us={}",
        SCENARIOS.len(),
        prod_elapsed.as_micros(),
        baseline_recognized,
        baseline_elapsed.as_micros(),
        candidate_satisfied,
        candidate_elapsed.as_micros(),
        trace_runs,
        trace_elapsed.as_micros()
    );

    assert!(
        candidate_elapsed.as_secs() < 5,
        "candidate analysis of {} fixtures took {candidate_elapsed:?}",
        SCENARIOS.len()
    );
}
