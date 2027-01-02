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

#[test]
fn control_joined_workers_with_propagated_failure_are_recognized() {
    // 1. Inline `.join().unwrap()`
    assert_eq!(
        run_ruvek_control("inline-join-unwrap", INLINE_JOIN_UNWRAP),
        (CheckOutcome::Passed, 0)
    );
    assert!(syntax_only_baseline_recognizes_assertion(
        INLINE_JOIN_UNWRAP
    ));
    assert_eq!(
        analyze_test_function(INLINE_JOIN_UNWRAP),
        CallbackAssessment {
            execution: ExecutionStatus::ProvenExecuted,
            failure: FailureObservation::ProvenPropagated,
            verdict: ReachabilityVerdict::Satisfied,
        }
    );
    let pass_trace = traces::trace_inline_spawn_join_unwrap(true);
    assert_eq!(pass_trace.callback_invocations, 1);
    assert_eq!(pass_trace.assertion_evaluations, 1);
    assert!(!pass_trace.assertion_panicked);
    assert!(!pass_trace.failure_observed_by_test);

    let fail_trace = traces::trace_inline_spawn_join_unwrap(false);
    assert_eq!(fail_trace.callback_invocations, 1);
    assert_eq!(fail_trace.assertion_evaluations, 1);
    assert!(fail_trace.assertion_panicked);
    assert!(fail_trace.failure_observed_by_test);

    // 2. Split join in another statement with `.unwrap()`
    assert_eq!(
        run_ruvek_control("split-join-unwrap", SPLIT_JOIN_UNWRAP),
        (CheckOutcome::Passed, 0)
    );
    // Legacy syntax-only baseline misses split joins completely.
    assert!(!syntax_only_baseline_recognizes_assertion(
        SPLIT_JOIN_UNWRAP
    ));
    assert_eq!(
        analyze_test_function(SPLIT_JOIN_UNWRAP),
        CallbackAssessment {
            execution: ExecutionStatus::ProvenExecuted,
            failure: FailureObservation::ProvenPropagated,
            verdict: ReachabilityVerdict::Satisfied,
        }
    );
    let split_fail = traces::trace_split_join_unwrap(false);
    assert_eq!(split_fail.assertion_evaluations, 1);
    assert!(split_fail.assertion_panicked);
    assert!(split_fail.failure_observed_by_test);

    // 3. `std::thread::scope` auto-join propagates worker panic.
    assert_eq!(
        run_ruvek_control("thread-scope-auto", THREAD_SCOPE_AUTO_JOIN),
        (CheckOutcome::Passed, 0)
    );
    assert!(!syntax_only_baseline_recognizes_assertion(
        THREAD_SCOPE_AUTO_JOIN
    ));
    assert_eq!(
        analyze_test_function(THREAD_SCOPE_AUTO_JOIN),
        CallbackAssessment {
            execution: ExecutionStatus::ProvenExecuted,
            failure: FailureObservation::ProvenPropagated,
            verdict: ReachabilityVerdict::Satisfied,
        }
    );
    let scope_fail = traces::trace_thread_scope_auto_join(false);
    assert_eq!(scope_fail.assertion_evaluations, 1);
    assert!(scope_fail.assertion_panicked);
    assert!(scope_fail.failure_observed_by_test);
}

#[test]
fn negative_empty_iterator_lazy_adapter_and_uncalled_closure_cannot_satisfy_assertion() {
    // 1. Empty array `.iter().for_each(...)`
    assert_eq!(
        run_ruvek_control("empty-for-each", EMPTY_FOR_EACH),
        (CheckOutcome::Passed, 0)
    );
    // Legacy syntax-only baseline falsely accepts empty `for_each`.
    assert!(syntax_only_baseline_recognizes_assertion(EMPTY_FOR_EACH));
    assert_eq!(
        analyze_test_function(EMPTY_FOR_EACH),
        CallbackAssessment {
            execution: ExecutionStatus::ProvenNotExecuted,
            failure: FailureObservation::NotApplicable,
            verdict: ReachabilityVerdict::Unsatisfied(UnsatisfiedReason::EmptyIterator),
        }
    );
    let empty_fail = traces::trace_empty_for_each(false);
    assert_eq!(empty_fail.callback_invocations, 0);
    assert_eq!(empty_fail.assertion_evaluations, 0);
    assert!(!empty_fail.assertion_panicked);
    assert!(!empty_fail.failure_observed_by_test);

    // 2. Unconsumed lazy `.map(...)`
    assert_eq!(
        run_ruvek_control("lazy-map", LAZY_MAP_UNCONSUMED),
        (CheckOutcome::Passed, 0)
    );
    assert!(!syntax_only_baseline_recognizes_assertion(
        LAZY_MAP_UNCONSUMED
    ));
    assert_eq!(
        analyze_test_function(LAZY_MAP_UNCONSUMED),
        CallbackAssessment {
            execution: ExecutionStatus::ProvenNotExecuted,
            failure: FailureObservation::NotApplicable,
            verdict: ReachabilityVerdict::Unsatisfied(UnsatisfiedReason::UnconsumedLazyIterator),
        }
    );
    let lazy_fail = traces::trace_lazy_map_unconsumed(false);
    assert_eq!(lazy_fail.callback_invocations, 0);
    assert_eq!(lazy_fail.assertion_evaluations, 0);
    assert!(!lazy_fail.failure_observed_by_test);

    // 3. Uncalled closure
    assert_eq!(
        run_ruvek_control("uncalled-closure", UNCALLED_CLOSURE),
        (CheckOutcome::Passed, 0)
    );
    assert!(!syntax_only_baseline_recognizes_assertion(UNCALLED_CLOSURE));
    assert_eq!(
        analyze_test_function(UNCALLED_CLOSURE),
        CallbackAssessment {
            execution: ExecutionStatus::ProvenNotExecuted,
            failure: FailureObservation::NotApplicable,
            verdict: ReachabilityVerdict::Unsatisfied(UnsatisfiedReason::UncalledClosure),
        }
    );
    let uncalled_fail = traces::trace_uncalled_closure(false);
    assert_eq!(uncalled_fail.callback_invocations, 0);
    assert_eq!(uncalled_fail.assertion_evaluations, 0);
    assert!(!uncalled_fail.failure_observed_by_test);

    // Post-failure control repetition: non-empty literal iterator and called closure still pass.
    assert_eq!(
        analyze_test_function(NON_EMPTY_FOR_EACH).verdict,
        ReachabilityVerdict::Satisfied
    );
    let non_empty_fail = traces::trace_non_empty_for_each(false);
    assert_eq!(non_empty_fail.assertion_evaluations, 1);
    assert!(non_empty_fail.assertion_panicked);
    assert!(non_empty_fail.failure_observed_by_test);

    assert_eq!(
        analyze_test_function(CALLED_CLOSURE).verdict,
        ReachabilityVerdict::Satisfied
    );
    let called_fail = traces::trace_called_closure(false);
    assert_eq!(called_fail.assertion_evaluations, 1);
    assert!(called_fail.assertion_panicked);
    assert!(called_fail.failure_observed_by_test);
}

#[test]
fn regression_split_and_inline_joins_with_ignored_result_separate_execution_from_observation() {
    // 1. Split join with ignored result: `let _ = handle.join();`
    assert_eq!(
        run_ruvek_control("split-join-ignored", SPLIT_JOIN_IGNORED),
        (CheckOutcome::Passed, 0)
    );
    assert!(!syntax_only_baseline_recognizes_assertion(
        SPLIT_JOIN_IGNORED
    ));
    assert_eq!(
        analyze_test_function(SPLIT_JOIN_IGNORED),
        CallbackAssessment {
            execution: ExecutionStatus::ProvenExecuted,
            failure: FailureObservation::ProvenSwallowed,
            verdict: ReachabilityVerdict::Unsatisfied(UnsatisfiedReason::SwallowedJoinFailure),
        }
    );
    let split_ignored_fail = traces::trace_split_join_ignored(false);
    assert_eq!(split_ignored_fail.callback_invocations, 1);
    assert_eq!(split_ignored_fail.assertion_evaluations, 1);
    assert!(
        split_ignored_fail.assertion_panicked,
        "assertion executed and panicked inside worker"
    );
    assert!(
        !split_ignored_fail.failure_observed_by_test,
        "ignored join result swallowed the worker panic"
    );

    // 2. Inline join with ignored result: `let _ = spawn(...).join();`
    // Legacy syntax-only baseline FALSELY recognizes this as executed without checking propagation.
    assert!(syntax_only_baseline_recognizes_assertion(
        INLINE_JOIN_IGNORED
    ));
    assert_eq!(
        analyze_test_function(INLINE_JOIN_IGNORED),
        CallbackAssessment {
            execution: ExecutionStatus::ProvenExecuted,
            failure: FailureObservation::ProvenSwallowed,
            verdict: ReachabilityVerdict::Unsatisfied(UnsatisfiedReason::SwallowedJoinFailure),
        }
    );
    let inline_ignored_fail = traces::trace_inline_spawn_join_ignored(false);
    assert_eq!(inline_ignored_fail.assertion_evaluations, 1);
    assert!(inline_ignored_fail.assertion_panicked);
    assert!(!inline_ignored_fail.failure_observed_by_test);

    // 3. `std::thread::scope` where handle is explicitly joined and ignored swallows the panic.
    assert_eq!(
        analyze_test_function(THREAD_SCOPE_SWALLOWED_JOIN),
        CallbackAssessment {
            execution: ExecutionStatus::ProvenExecuted,
            failure: FailureObservation::ProvenSwallowed,
            verdict: ReachabilityVerdict::Unsatisfied(UnsatisfiedReason::SwallowedJoinFailure),
        }
    );
    let scope_swallowed_fail = traces::trace_thread_scope_swallowed_join(false);
    assert_eq!(scope_swallowed_fail.assertion_evaluations, 1);
    assert!(scope_swallowed_fail.assertion_panicked);
    assert!(!scope_swallowed_fail.failure_observed_by_test);

    // 4. Unjoined thread handle never propagates failure.
    assert_eq!(
        analyze_test_function(UNJOINED_THREAD).verdict,
        ReachabilityVerdict::Unsatisfied(UnsatisfiedReason::UnjoinedThread)
    );

    // Post-failure control repetition: split join with `.unwrap()` still propagates and passes.
    assert_eq!(
        analyze_test_function(SPLIT_JOIN_UNWRAP).verdict,
        ReachabilityVerdict::Satisfied
    );
    let control_after = traces::trace_split_join_unwrap(false);
    assert_eq!(control_after.assertion_evaluations, 1);
    assert!(control_after.assertion_panicked);
    assert!(control_after.failure_observed_by_test);
}

#[test]
fn unsupported_dynamic_dispatch_and_runtime_length_iterators_remain_unresolved() {
    // 1. Dynamic dispatch `&dyn Fn()`
    assert_eq!(
        analyze_test_function(DYNAMIC_DISPATCH_REF),
        CallbackAssessment {
            execution: ExecutionStatus::Unresolved(UnresolvedReason::DynamicDispatch),
            failure: FailureObservation::Unresolved(UnresolvedReason::DynamicDispatch),
            verdict: ReachabilityVerdict::Unresolved(UnresolvedReason::DynamicDispatch),
        }
    );
    // Runtime traces vary whether the dynamic dispatcher actually calls the callback.
    let called_dyn = traces::trace_dynamic_dispatch(false, true);
    assert_eq!(called_dyn.assertion_evaluations, 1);
    assert!(called_dyn.failure_observed_by_test);
    let skipped_dyn = traces::trace_dynamic_dispatch(false, false);
    assert_eq!(skipped_dyn.assertion_evaluations, 0);
    assert!(!skipped_dyn.failure_observed_by_test);

    // 2. Dynamic dispatch `Box<dyn FnOnce()>`
    assert_eq!(
        analyze_test_function(DYNAMIC_DISPATCH_BOX),
        CallbackAssessment {
            execution: ExecutionStatus::Unresolved(UnresolvedReason::DynamicDispatch),
            failure: FailureObservation::Unresolved(UnresolvedReason::DynamicDispatch),
            verdict: ReachabilityVerdict::Unresolved(UnresolvedReason::DynamicDispatch),
        }
    );

    // 3. Runtime-length iterator `values.iter().for_each(...)`
    // Legacy syntax-only baseline falsely assumes execution without proving non-emptiness.
    assert!(syntax_only_baseline_recognizes_assertion(
        RUNTIME_LENGTH_FOR_EACH
    ));
    assert_eq!(
        analyze_test_function(RUNTIME_LENGTH_FOR_EACH),
        CallbackAssessment {
            execution: ExecutionStatus::Unresolved(UnresolvedReason::RuntimeLengthIterator),
            failure: FailureObservation::Unresolved(UnresolvedReason::RuntimeLengthIterator),
            verdict: ReachabilityVerdict::Unresolved(UnresolvedReason::RuntimeLengthIterator),
        }
    );

    // Post-failure control repetition: inline joined worker remains Satisfied.
    assert_eq!(
        analyze_test_function(INLINE_JOIN_UNWRAP).verdict,
        ReachabilityVerdict::Satisfied
    );
}

#[test]
fn static_analysis_cost_stays_bounded_and_deterministic() {
    let inputs = [
        INLINE_JOIN_UNWRAP,
        INLINE_JOIN_IGNORED,
        SPLIT_JOIN_UNWRAP,
        SPLIT_JOIN_IGNORED,
        THREAD_SCOPE_AUTO_JOIN,
        THREAD_SCOPE_SWALLOWED_JOIN,
        NON_EMPTY_FOR_EACH,
        EMPTY_FOR_EACH,
        RUNTIME_LENGTH_FOR_EACH,
        LAZY_MAP_UNCONSUMED,
        UNCALLED_CLOSURE,
        CALLED_CLOSURE,
        DYNAMIC_DISPATCH_REF,
        DYNAMIC_DISPATCH_BOX,
    ];

    let start = Instant::now();
    let first_pass: Vec<CallbackAssessment> = inputs
        .iter()
        .map(|src| analyze_test_function(src))
        .collect();
    let first_elapsed = start.elapsed();

    let second_pass: Vec<CallbackAssessment> = inputs
        .iter()
        .map(|src| analyze_test_function(src))
        .collect();
    let baseline_start = Instant::now();
    let baseline_count = inputs
        .iter()
        .filter(|src| syntax_only_baseline_recognizes_assertion(src))
        .count();
    let baseline_elapsed = baseline_start.elapsed();

    let trace_start = Instant::now();
    let _ = traces::trace_inline_spawn_join_unwrap(true);
    let _ = traces::trace_split_join_unwrap(true);
    let _ = traces::trace_thread_scope_auto_join(true);
    let _ = traces::trace_non_empty_for_each(true);
    let _ = traces::trace_empty_for_each(true);
    let _ = traces::trace_lazy_map_unconsumed(true);
    let _ = traces::trace_uncalled_closure(true);
    let _ = traces::trace_called_closure(true);
    let trace_elapsed = trace_start.elapsed();

    println!(
        "COST_SUMMARY inputs={} baseline_recognized={} baseline_us={} candidate_us={} trace_8_passing_us={}",
        inputs.len(),
        baseline_count,
        baseline_elapsed.as_micros(),
        first_elapsed.as_micros(),
        trace_elapsed.as_micros()
    );

    assert_eq!(first_pass, second_pass);
    assert!(
        first_elapsed.as_secs() < 5,
        "static analysis of 14 fixtures took {first_elapsed:?}"
    );
}
