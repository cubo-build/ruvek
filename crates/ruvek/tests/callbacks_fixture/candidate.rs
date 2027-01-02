// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Conservative candidate analyzer separating callback execution from failure
//! observation across deferred Rust execution patterns.

use std::collections::{BTreeMap, BTreeSet};

use syn::visit::{self, Visit};
use syn::{
    Block, Expr, ExprCall, ExprClosure, ExprMethodCall, ItemFn, Lit, Macro, Pat, RangeLimits, Stmt,
};

use super::{last_segment, peel_expr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ExecutionStatus {
    ProvenExecuted,
    ProvenNotExecuted,
    Unresolved(UnresolvedReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FailureObservation {
    ProvenPropagated,
    ProvenSwallowed,
    NotApplicable,
    Unresolved(UnresolvedReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum UnresolvedReason {
    DynamicDispatch,
    RuntimeLengthIterator,
    FilteredOrBoundedIterator,
    UnknownHigherOrderCall,
    ComplexHandleFlow,
    ConditionalExecution,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum UnsatisfiedReason {
    UncalledClosure,
    EmptyIterator,
    UnconsumedLazyIterator,
    SwallowedJoinFailure,
    UnjoinedThread,
    NoAssertionFound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReachabilityVerdict {
    Satisfied,
    Unsatisfied(UnsatisfiedReason),
    Unresolved(UnresolvedReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CallbackAssessment {
    pub(super) execution: ExecutionStatus,
    pub(super) failure: FailureObservation,
    pub(super) verdict: ReachabilityVerdict,
}

impl CallbackAssessment {
    fn satisfied() -> Self {
        Self {
            execution: ExecutionStatus::ProvenExecuted,
            failure: FailureObservation::ProvenPropagated,
            verdict: ReachabilityVerdict::Satisfied,
        }
    }

    fn unsatisfied(
        execution: ExecutionStatus,
        failure: FailureObservation,
        reason: UnsatisfiedReason,
    ) -> Self {
        Self {
            execution,
            failure,
            verdict: ReachabilityVerdict::Unsatisfied(reason),
        }
    }

    fn unresolved(reason: UnresolvedReason) -> Self {
        Self {
            execution: ExecutionStatus::Unresolved(reason),
            failure: FailureObservation::Unresolved(reason),
            verdict: ReachabilityVerdict::Unresolved(reason),
        }
    }
}

pub(super) fn analyze_test_function(source: &str) -> CallbackAssessment {
    let file = syn::parse_file(source).expect("fixture source must parse");
    let test_fn = file
        .items
        .iter()
        .find_map(|item| match item {
            syn::Item::Fn(func) if func.attrs.iter().any(|attr| attr.path().is_ident("test")) => {
                Some(func)
            }
            _ => None,
        })
        .expect("fixture must contain a #[test] function");
    analyze_fn(test_fn)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LocalKind {
    Closure(CallbackAssessment),
    SpawnedHandle(CallbackAssessment),
    DynamicClosure,
    JoinResult(CallbackAssessment),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JoinOutcome {
    Propagated,
    Swallowed,
    Unresolved,
}

fn analyze_fn(func: &ItemFn) -> CallbackAssessment {
    analyze_block(&func.block)
}

/// Evaluates a callback body recursively without assuming that a nested
/// uncalled closure or conditional branch executes an assertion.
fn analyze_callback_body(body: &Expr) -> CallbackAssessment {
    match peel_expr(body) {
        Expr::Block(block_expr) => analyze_block(&block_expr.block),
        Expr::Macro(mac) if is_assert_macro(&mac.mac) => CallbackAssessment::satisfied(),
        other => {
            let locals = BTreeMap::new();
            let mut called = BTreeSet::new();
            let mut joined = BTreeMap::new();
            let mut propagated_results = BTreeSet::new();
            if let Some(assessment) = eval_expr_stmt(
                other,
                &locals,
                &mut called,
                &mut joined,
                &mut propagated_results,
            ) {
                return assessment;
            }
            if expr_contains_any_assert_macro(other) {
                CallbackAssessment::unresolved(UnresolvedReason::ConditionalExecution)
            } else {
                CallbackAssessment::unsatisfied(
                    ExecutionStatus::ProvenNotExecuted,
                    FailureObservation::NotApplicable,
                    UnsatisfiedReason::NoAssertionFound,
                )
            }
        }
    }
}

fn combine_executed_callback(propagates: bool, inner: CallbackAssessment) -> CallbackAssessment {
    match inner.verdict {
        ReachabilityVerdict::Satisfied => {
            if propagates {
                CallbackAssessment::satisfied()
            } else {
                CallbackAssessment::unsatisfied(
                    ExecutionStatus::ProvenExecuted,
                    FailureObservation::ProvenSwallowed,
                    UnsatisfiedReason::SwallowedJoinFailure,
                )
            }
        }
        ReachabilityVerdict::Unsatisfied(_) | ReachabilityVerdict::Unresolved(_) => inner,
    }
}

fn is_ignored_pat(pat: &Pat) -> bool {
    match pat {
        Pat::Wild(_) => true,
        Pat::Ident(ident) => ident.ident.to_string().starts_with('_'),
        Pat::Type(pat_type) => is_ignored_pat(&pat_type.pat),
        _ => false,
    }
}

fn analyze_block(block: &Block) -> CallbackAssessment {
    let mut locals: BTreeMap<String, LocalKind> = BTreeMap::new();
    let mut called_closures: BTreeSet<String> = BTreeSet::new();
    let mut joined_handles: BTreeMap<String, JoinOutcome> = BTreeMap::new();
    let mut propagated_results: BTreeSet<String> = BTreeSet::new();
    let mut assessments: Vec<CallbackAssessment> = Vec::new();
    let mut saw_dynamic_dispatch = false;

    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    let rhs = peel_expr(&init.expr);
                    let binding_name = simple_ident_pat(&local.pat);
                    let ignored = is_ignored_pat(&local.pat);

                    if let Some(join_inner) =
                        extract_join_call(rhs, &locals, &mut joined_handles, ignored)
                    {
                        if ignored {
                            assessments.push(combine_executed_callback(false, join_inner));
                        } else if let Some(name) = binding_name {
                            locals.insert(name, LocalKind::JoinResult(join_inner));
                        } else {
                            assessments.push(CallbackAssessment::unresolved(
                                UnresolvedReason::ComplexHandleFlow,
                            ));
                        }
                        continue;
                    }

                    if (is_dyn_fn_pat(&local.pat) || is_box_dyn_closure(rhs))
                        && expr_contains_any_assert_macro(rhs)
                    {
                        saw_dynamic_dispatch = true;
                        if let Some(name) = binding_name {
                            locals.insert(name, LocalKind::DynamicClosure);
                        }
                        assessments.push(CallbackAssessment::unresolved(
                            UnresolvedReason::DynamicDispatch,
                        ));
                        continue;
                    }

                    if let Some(name) = binding_name {
                        if let Expr::Closure(closure) = rhs
                            && expr_contains_any_assert_macro(&closure.body)
                        {
                            let inner = analyze_callback_body(&closure.body);
                            locals.insert(name, LocalKind::Closure(inner));
                            continue;
                        }
                        if let Some(closure) = spawn_closure(rhs)
                            && expr_contains_any_assert_macro(&closure.body)
                        {
                            let inner = analyze_callback_body(&closure.body);
                            locals.insert(name, LocalKind::SpawnedHandle(inner));
                            continue;
                        }
                    }

                    if let Some(assessment) = eval_expr_stmt(
                        rhs,
                        &locals,
                        &mut called_closures,
                        &mut joined_handles,
                        &mut propagated_results,
                    ) {
                        assessments.push(assessment);
                    }
                }
            }
            Stmt::Expr(expr, _) => {
                let expr = peel_expr(expr);
                if let Some(assessment) = eval_expr_stmt(
                    expr,
                    &locals,
                    &mut called_closures,
                    &mut joined_handles,
                    &mut propagated_results,
                ) {
                    assessments.push(assessment);
                }
            }
            Stmt::Macro(stmt_mac) => {
                if is_assert_macro(&stmt_mac.mac) {
                    return CallbackAssessment::satisfied();
                }
            }
            Stmt::Item(_) => {}
        }
    }

    for (name, kind) in &locals {
        match *kind {
            LocalKind::Closure(inner) => {
                if called_closures.contains(name) {
                    assessments.push(combine_executed_callback(true, inner));
                } else {
                    assessments.push(CallbackAssessment::unsatisfied(
                        ExecutionStatus::ProvenNotExecuted,
                        FailureObservation::NotApplicable,
                        UnsatisfiedReason::UncalledClosure,
                    ));
                }
            }
            LocalKind::SpawnedHandle(inner) => match joined_handles.get(name) {
                Some(JoinOutcome::Propagated) => {
                    assessments.push(combine_executed_callback(true, inner));
                }
                Some(JoinOutcome::Swallowed) => {
                    assessments.push(combine_executed_callback(false, inner));
                }
                Some(JoinOutcome::Unresolved) => {
                    assessments.push(CallbackAssessment::unresolved(
                        UnresolvedReason::ComplexHandleFlow,
                    ));
                }
                None => {
                    assessments.push(CallbackAssessment::unsatisfied(
                        ExecutionStatus::Unresolved(UnresolvedReason::ComplexHandleFlow),
                        FailureObservation::ProvenSwallowed,
                        UnsatisfiedReason::UnjoinedThread,
                    ));
                }
            },
            LocalKind::JoinResult(inner) => {
                if propagated_results.contains(name) {
                    assessments.push(combine_executed_callback(true, inner));
                } else {
                    assessments.push(combine_executed_callback(false, inner));
                }
            }
            LocalKind::DynamicClosure => {
                if !saw_dynamic_dispatch {
                    assessments.push(CallbackAssessment::unresolved(
                        UnresolvedReason::DynamicDispatch,
                    ));
                }
            }
        }
    }

    if let Some(satisfied) = assessments
        .iter()
        .copied()
        .find(|item| item.verdict == ReachabilityVerdict::Satisfied)
    {
        return satisfied;
    }
    if let Some(unsatisfied) = assessments
        .iter()
        .copied()
        .find(|item| matches!(item.verdict, ReachabilityVerdict::Unsatisfied(_)))
    {
        return unsatisfied;
    }
    if let Some(unresolved) = assessments
        .iter()
        .copied()
        .find(|item| matches!(item.verdict, ReachabilityVerdict::Unresolved(_)))
    {
        return unresolved;
    }

    CallbackAssessment::unsatisfied(
        ExecutionStatus::ProvenNotExecuted,
        FailureObservation::NotApplicable,
        UnsatisfiedReason::NoAssertionFound,
    )
}

/// Extracts a raw `.join()` call on a tracked handle or inline `spawn(...)`.
/// When the target is a tracked local handle, records its outcome (swallowed if
/// immediately ignored, or deferred to the `JoinResult` binding otherwise).
fn extract_join_call(
    expr: &Expr,
    locals: &BTreeMap<String, LocalKind>,
    joined_handles: &mut BTreeMap<String, JoinOutcome>,
    ignored: bool,
) -> Option<CallbackAssessment> {
    let Expr::MethodCall(call) = peel_expr(expr) else {
        return None;
    };
    if call.method != "join" || !call.args.is_empty() {
        return None;
    }
    if let Some(name) = ident_name(&call.receiver)
        && let Some(LocalKind::SpawnedHandle(inner)) = locals.get(&name)
    {
        if ignored {
            joined_handles.insert(name, JoinOutcome::Swallowed);
        } else {
            // Tracked via the returned `JoinResult` binding; avoid double-reporting.
            joined_handles.insert(name, JoinOutcome::Swallowed);
        }
        return Some(*inner);
    }
    if let Some(closure) = spawn_closure(&call.receiver)
        && expr_contains_any_assert_macro(&closure.body)
    {
        return Some(analyze_callback_body(&closure.body));
    }
    None
}

fn eval_expr_stmt(
    expr: &Expr,
    locals: &BTreeMap<String, LocalKind>,
    called_closures: &mut BTreeSet<String>,
    joined_handles: &mut BTreeMap<String, JoinOutcome>,
    propagated_results: &mut BTreeSet<String>,
) -> Option<CallbackAssessment> {
    let expr = peel_expr(expr);

    // 1. Direct assertion macro.
    if let Expr::Macro(mac) = expr
        && is_assert_macro(&mac.mac)
    {
        return Some(CallbackAssessment::satisfied());
    }

    // 2. Propagated try operator `handle.join()?`, `spawn(...).join()?`, or `res?`.
    if let Expr::Try(try_expr) = expr {
        if let Some(name) = ident_name(&try_expr.expr)
            && matches!(locals.get(&name), Some(LocalKind::JoinResult(_)))
        {
            propagated_results.insert(name);
            return None;
        }
        if let Some(assessment) = eval_join_expr(&try_expr.expr, true, locals, joined_handles) {
            return Some(assessment);
        }
    }

    // 3. Method calls: `.unwrap()`, `.expect(...)`, `.ok()`, `.join()`, `.for_each(...)`, lazy adapters.
    if let Expr::MethodCall(call) = expr {
        if matches!(call.method.to_string().as_str(), "unwrap" | "expect") {
            if let Some(name) = ident_name(&call.receiver)
                && matches!(locals.get(&name), Some(LocalKind::JoinResult(_)))
            {
                propagated_results.insert(name);
                return None;
            }
            if let Some(assessment) = eval_join_expr(&call.receiver, true, locals, joined_handles) {
                return Some(assessment);
            }
        }
        if matches!(call.method.to_string().as_str(), "ok" | "is_ok" | "is_err")
            && let Some(assessment) = eval_join_expr(&call.receiver, false, locals, joined_handles)
        {
            return Some(assessment);
        }
        if call.method == "join" && call.args.is_empty() {
            return eval_join_expr(expr, false, locals, joined_handles);
        }
        if call.method == "for_each"
            && call.args.len() == 1
            && let Expr::Closure(closure) = peel_expr(&call.args[0])
            && expr_contains_any_assert_macro(&closure.body)
        {
            let iter_verdict = eval_iterator_chain(&call.receiver);
            if iter_verdict.verdict == ReachabilityVerdict::Satisfied {
                let inner = analyze_callback_body(&closure.body);
                return Some(combine_executed_callback(true, inner));
            }
            return Some(iter_verdict);
        }
        if is_lazy_iterator_adapter(&call.method.to_string())
            && call.args.len() == 1
            && let Expr::Closure(closure) = peel_expr(&call.args[0])
            && expr_contains_any_assert_macro(&closure.body)
        {
            return Some(CallbackAssessment::unsatisfied(
                ExecutionStatus::ProvenNotExecuted,
                FailureObservation::NotApplicable,
                UnsatisfiedReason::UnconsumedLazyIterator,
            ));
        }
    }

    // 4. Function calls: immediate closure `(|| ...)()`, local closure `f()`, `thread::scope(...)`, `drop(h.join())`, dynamic/unknown higher-order calls.
    if let Expr::Call(call) = expr {
        if let Expr::Closure(closure) = peel_expr(&call.func)
            && expr_contains_any_assert_macro(&closure.body)
        {
            let inner = analyze_callback_body(&closure.body);
            return Some(combine_executed_callback(true, inner));
        }
        if let Some(name) = ident_name(&call.func)
            && matches!(locals.get(&name), Some(LocalKind::Closure(_)))
        {
            called_closures.insert(name);
            return None;
        }
        if last_segment(&call.func).is_some_and(|seg| seg == "drop")
            && call.args.len() == 1
            && let Some(assessment) = eval_join_expr(&call.args[0], false, locals, joined_handles)
        {
            return Some(assessment);
        }
        if last_segment(&call.func).is_some_and(|seg| seg == "scope")
            && call.args.len() == 1
            && let Expr::Closure(scope_closure) = peel_expr(&call.args[0])
        {
            return eval_thread_scope(scope_closure);
        }
        if call.args.iter().any(|arg| {
            ident_name(arg)
                .is_some_and(|name| locals.get(&name) == Some(&LocalKind::DynamicClosure))
        }) {
            return Some(CallbackAssessment::unresolved(
                UnresolvedReason::DynamicDispatch,
            ));
        }
        if call.args.iter().any(|arg| {
            matches!(peel_expr(arg), Expr::Closure(c) if expr_contains_any_assert_macro(&c.body))
        }) {
            return Some(CallbackAssessment::unresolved(
                UnresolvedReason::UnknownHigherOrderCall,
            ));
        }
    }

    // 5. Conditional branch containing an assertion: leave unresolved.
    if let Expr::If(_) = expr
        && expr_contains_any_assert_macro(expr)
    {
        return Some(CallbackAssessment::unresolved(
            UnresolvedReason::ConditionalExecution,
        ));
    }

    None
}

fn eval_join_expr(
    expr: &Expr,
    propagates: bool,
    locals: &BTreeMap<String, LocalKind>,
    joined_handles: &mut BTreeMap<String, JoinOutcome>,
) -> Option<CallbackAssessment> {
    let Expr::MethodCall(call) = peel_expr(expr) else {
        return None;
    };
    if call.method != "join" || !call.args.is_empty() {
        return None;
    }
    if let Some(name) = ident_name(&call.receiver)
        && matches!(locals.get(&name), Some(LocalKind::SpawnedHandle(_)))
    {
        let outcome = if propagates {
            JoinOutcome::Propagated
        } else {
            JoinOutcome::Swallowed
        };
        joined_handles.insert(name, outcome);
        return None;
    }
    if let Some(closure) = spawn_closure(&call.receiver)
        && expr_contains_any_assert_macro(&closure.body)
    {
        let inner = analyze_callback_body(&closure.body);
        return Some(combine_executed_callback(propagates, inner));
    }
    None
}

fn eval_thread_scope(scope_closure: &ExprClosure) -> Option<CallbackAssessment> {
    let scope_param = scope_closure.inputs.first().and_then(simple_ident_pat)?;
    let Expr::Block(block_expr) = peel_expr(&scope_closure.body) else {
        if let Some(closure) = scoped_spawn_closure(&scope_closure.body, &scope_param)
            && expr_contains_any_assert_macro(&closure.body)
        {
            let inner = analyze_callback_body(&closure.body);
            return Some(combine_executed_callback(true, inner));
        }
        return None;
    };

    let mut handles: BTreeMap<String, CallbackAssessment> = BTreeMap::new();
    let mut joined: BTreeMap<String, JoinOutcome> = BTreeMap::new();
    let mut join_results: BTreeMap<String, String> = BTreeMap::new();
    let mut propagated_results: BTreeSet<String> = BTreeSet::new();
    let mut direct_assessments: Vec<CallbackAssessment> = Vec::new();

    for stmt in &block_expr.block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    let rhs = peel_expr(&init.expr);
                    let ignored = is_ignored_pat(&local.pat);
                    let binding_name = simple_ident_pat(&local.pat);

                    if let Expr::MethodCall(call) = rhs
                        && call.method == "join"
                        && call.args.is_empty()
                    {
                        if let Some(name) = ident_name(&call.receiver)
                            && handles.contains_key(&name)
                        {
                            if ignored {
                                joined.insert(name, JoinOutcome::Swallowed);
                            } else if let Some(res_name) = binding_name {
                                joined.insert(name.clone(), JoinOutcome::Swallowed);
                                join_results.insert(res_name, name);
                            } else {
                                joined.insert(name, JoinOutcome::Unresolved);
                            }
                            continue;
                        }
                        if let Some(closure) = scoped_spawn_closure(&call.receiver, &scope_param)
                            && expr_contains_any_assert_macro(&closure.body)
                        {
                            let inner = analyze_callback_body(&closure.body);
                            direct_assessments.push(combine_executed_callback(false, inner));
                            continue;
                        }
                    }

                    if let Some(name) = binding_name
                        && let Some(closure) = scoped_spawn_closure(rhs, &scope_param)
                        && expr_contains_any_assert_macro(&closure.body)
                    {
                        let inner = analyze_callback_body(&closure.body);
                        handles.insert(name, inner);
                        continue;
                    }

                    // Any other reference to a tracked scoped handle fails closed.
                    mark_unrecognized_handle_refs(rhs, &handles, &mut joined);
                }
            }
            Stmt::Expr(expr, _) => {
                let expr = peel_expr(expr);
                if let Some(closure) = scoped_spawn_closure(expr, &scope_param) {
                    if expr_contains_any_assert_macro(&closure.body) {
                        let inner = analyze_callback_body(&closure.body);
                        direct_assessments.push(combine_executed_callback(true, inner));
                    }
                } else if let Expr::Try(try_expr) = expr {
                    if let Some(res_name) = ident_name(&try_expr.expr)
                        && join_results.contains_key(&res_name)
                    {
                        propagated_results.insert(res_name);
                    } else if let Expr::MethodCall(join_call) = peel_expr(&try_expr.expr)
                        && join_call.method == "join"
                        && join_call.args.is_empty()
                    {
                        if let Some(name) = ident_name(&join_call.receiver)
                            && handles.contains_key(&name)
                        {
                            joined.insert(name, JoinOutcome::Propagated);
                        } else if let Some(closure) =
                            scoped_spawn_closure(&join_call.receiver, &scope_param)
                            && expr_contains_any_assert_macro(&closure.body)
                        {
                            let inner = analyze_callback_body(&closure.body);
                            direct_assessments.push(combine_executed_callback(true, inner));
                        }
                    } else {
                        mark_unrecognized_handle_refs(expr, &handles, &mut joined);
                    }
                } else if let Expr::MethodCall(call) = expr {
                    if matches!(call.method.to_string().as_str(), "unwrap" | "expect") {
                        if let Some(res_name) = ident_name(&call.receiver)
                            && join_results.contains_key(&res_name)
                        {
                            propagated_results.insert(res_name);
                        } else if let Expr::MethodCall(join_call) = peel_expr(&call.receiver)
                            && join_call.method == "join"
                            && join_call.args.is_empty()
                        {
                            if let Some(name) = ident_name(&join_call.receiver)
                                && handles.contains_key(&name)
                            {
                                joined.insert(name, JoinOutcome::Propagated);
                            } else if let Some(closure) =
                                scoped_spawn_closure(&join_call.receiver, &scope_param)
                                && expr_contains_any_assert_macro(&closure.body)
                            {
                                let inner = analyze_callback_body(&closure.body);
                                direct_assessments.push(combine_executed_callback(true, inner));
                            }
                        } else {
                            mark_unrecognized_handle_refs(expr, &handles, &mut joined);
                        }
                    } else if call.method == "join"
                        && call.args.is_empty()
                        && let Some(name) = ident_name(&call.receiver)
                        && handles.contains_key(&name)
                    {
                        joined.insert(name, JoinOutcome::Swallowed);
                    } else {
                        mark_unrecognized_handle_refs(expr, &handles, &mut joined);
                    }
                } else {
                    mark_unrecognized_handle_refs(expr, &handles, &mut joined);
                }
            }
            _ => {}
        }
    }

    for (res_name, handle_name) in &join_results {
        if propagated_results.contains(res_name) {
            joined.insert(handle_name.clone(), JoinOutcome::Propagated);
        }
    }

    for (name, inner) in &handles {
        match joined.get(name) {
            Some(JoinOutcome::Propagated) | None => {
                // Unreferenced scoped handles are joined by `std::thread::scope`,
                // which automatically resumes worker panics on scope exit.
                direct_assessments.push(combine_executed_callback(true, *inner));
            }
            Some(JoinOutcome::Swallowed) => {
                direct_assessments.push(combine_executed_callback(false, *inner));
            }
            Some(JoinOutcome::Unresolved) => {
                direct_assessments.push(CallbackAssessment::unresolved(
                    UnresolvedReason::ComplexHandleFlow,
                ));
            }
        }
    }

    if let Some(satisfied) = direct_assessments
        .iter()
        .copied()
        .find(|item| item.verdict == ReachabilityVerdict::Satisfied)
    {
        return Some(satisfied);
    }
    if let Some(unsatisfied) = direct_assessments
        .iter()
        .copied()
        .find(|item| matches!(item.verdict, ReachabilityVerdict::Unsatisfied(_)))
    {
        return Some(unsatisfied);
    }
    direct_assessments
        .iter()
        .copied()
        .find(|item| matches!(item.verdict, ReachabilityVerdict::Unresolved(_)))
}

fn mark_unrecognized_handle_refs(
    expr: &Expr,
    handles: &BTreeMap<String, CallbackAssessment>,
    joined: &mut BTreeMap<String, JoinOutcome>,
) {
    struct RefFinder<'a> {
        handles: &'a BTreeMap<String, CallbackAssessment>,
        found: BTreeSet<String>,
    }
    impl<'ast> Visit<'ast> for RefFinder<'_> {
        fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
            if let Some(ident) = node.path.get_ident() {
                let name = ident.to_string();
                if self.handles.contains_key(&name) {
                    self.found.insert(name);
                }
            }
            visit::visit_expr_path(self, node);
        }
    }
    let mut finder = RefFinder {
        handles,
        found: BTreeSet::new(),
    };
    finder.visit_expr(expr);
    for name in finder.found {
        joined.entry(name).or_insert(JoinOutcome::Unresolved);
    }
}

fn eval_iterator_chain(receiver: &Expr) -> CallbackAssessment {
    match peel_expr(receiver) {
        Expr::MethodCall(call) => {
            let method = call.method.to_string();
            match method.as_str() {
                "iter" | "into_iter" | "iter_mut" | "copied" | "cloned" | "enumerate"
                    if call.args.is_empty() =>
                {
                    eval_iterator_chain(&call.receiver)
                }
                "take" if call.args.len() == 1 => {
                    if is_zero_int_lit(&call.args[0]) {
                        CallbackAssessment::unsatisfied(
                            ExecutionStatus::ProvenNotExecuted,
                            FailureObservation::NotApplicable,
                            UnsatisfiedReason::EmptyIterator,
                        )
                    } else {
                        CallbackAssessment::unresolved(UnresolvedReason::FilteredOrBoundedIterator)
                    }
                }
                "filter" | "filter_map" | "take_while" | "skip" | "skip_while" | "flat_map" => {
                    CallbackAssessment::unresolved(UnresolvedReason::FilteredOrBoundedIterator)
                }
                _ => CallbackAssessment::unresolved(UnresolvedReason::RuntimeLengthIterator),
            }
        }
        Expr::Array(array) => {
            if array.elems.is_empty() {
                CallbackAssessment::unsatisfied(
                    ExecutionStatus::ProvenNotExecuted,
                    FailureObservation::NotApplicable,
                    UnsatisfiedReason::EmptyIterator,
                )
            } else {
                CallbackAssessment::satisfied()
            }
        }
        Expr::Repeat(repeat) => {
            if is_zero_int_lit(&repeat.len) {
                CallbackAssessment::unsatisfied(
                    ExecutionStatus::ProvenNotExecuted,
                    FailureObservation::NotApplicable,
                    UnsatisfiedReason::EmptyIterator,
                )
            } else if positive_int_lit(&repeat.len).is_some() {
                CallbackAssessment::satisfied()
            } else {
                CallbackAssessment::unresolved(UnresolvedReason::RuntimeLengthIterator)
            }
        }
        Expr::Range(range) => match (
            range.start.as_deref().and_then(int_lit_value),
            range.end.as_deref().and_then(int_lit_value),
            &range.limits,
        ) {
            (Some(start), Some(end), RangeLimits::HalfOpen(_)) => {
                if start < end {
                    CallbackAssessment::satisfied()
                } else {
                    CallbackAssessment::unsatisfied(
                        ExecutionStatus::ProvenNotExecuted,
                        FailureObservation::NotApplicable,
                        UnsatisfiedReason::EmptyIterator,
                    )
                }
            }
            (Some(start), Some(end), RangeLimits::Closed(_)) => {
                if start <= end {
                    CallbackAssessment::satisfied()
                } else {
                    CallbackAssessment::unsatisfied(
                        ExecutionStatus::ProvenNotExecuted,
                        FailureObservation::NotApplicable,
                        UnsatisfiedReason::EmptyIterator,
                    )
                }
            }
            _ => CallbackAssessment::unresolved(UnresolvedReason::RuntimeLengthIterator),
        },
        Expr::Call(call) => {
            if last_segment(&call.func).is_some_and(|seg| seg == "empty") && call.args.is_empty() {
                CallbackAssessment::unsatisfied(
                    ExecutionStatus::ProvenNotExecuted,
                    FailureObservation::NotApplicable,
                    UnsatisfiedReason::EmptyIterator,
                )
            } else if last_segment(&call.func).is_some_and(|seg| seg == "once")
                && call.args.len() == 1
            {
                CallbackAssessment::satisfied()
            } else {
                CallbackAssessment::unresolved(UnresolvedReason::RuntimeLengthIterator)
            }
        }
        _ => CallbackAssessment::unresolved(UnresolvedReason::RuntimeLengthIterator),
    }
}

fn spawn_closure(expr: &Expr) -> Option<&ExprClosure> {
    let Expr::Call(call) = peel_expr(expr) else {
        return None;
    };
    if last_segment(&call.func).is_some_and(|seg| seg == "spawn")
        && call.args.len() == 1
        && let Expr::Closure(closure) = peel_expr(&call.args[0])
    {
        return Some(closure);
    }
    None
}

fn scoped_spawn_closure<'a>(expr: &'a Expr, scope_param: &str) -> Option<&'a ExprClosure> {
    let Expr::MethodCall(ExprMethodCall {
        receiver,
        method,
        args,
        ..
    }) = peel_expr(expr)
    else {
        return None;
    };
    if method == "spawn"
        && args.len() == 1
        && ident_name(receiver).as_deref() == Some(scope_param)
        && let Expr::Closure(closure) = peel_expr(&args[0])
    {
        return Some(closure);
    }
    None
}

fn is_lazy_iterator_adapter(name: &str) -> bool {
    matches!(
        name,
        "map" | "filter" | "filter_map" | "inspect" | "flat_map" | "take_while" | "skip_while"
    )
}

fn is_dyn_fn_pat(pat: &Pat) -> bool {
    match pat {
        Pat::Type(pat_type) => type_has_dyn_trait(&pat_type.ty),
        _ => false,
    }
}

fn type_has_dyn_trait(ty: &syn::Type) -> bool {
    match ty {
        syn::Type::TraitObject(_) => true,
        syn::Type::Reference(reference) => type_has_dyn_trait(&reference.elem),
        syn::Type::Path(path) => path.path.segments.iter().any(|seg| {
            if let syn::PathArguments::AngleBracketed(args) = &seg.arguments {
                args.args.iter().any(|arg| {
                    matches!(arg, syn::GenericArgument::Type(inner) if type_has_dyn_trait(inner))
                })
            } else {
                false
            }
        }),
        _ => false,
    }
}

fn is_box_dyn_closure(expr: &Expr) -> bool {
    let Expr::Call(ExprCall { func, args, .. }) = peel_expr(expr) else {
        return false;
    };
    last_segment(func).is_some_and(|seg| seg == "new")
        && args.len() == 1
        && matches!(peel_expr(&args[0]), Expr::Closure(_))
}

fn simple_ident_pat(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(ident) => Some(ident.ident.to_string()),
        Pat::Type(pat_type) => simple_ident_pat(&pat_type.pat),
        _ => None,
    }
}

fn ident_name(expr: &Expr) -> Option<String> {
    let Expr::Path(path) = peel_expr(expr) else {
        return None;
    };
    path.path.get_ident().map(ToString::to_string)
}

fn int_lit_value(expr: &Expr) -> Option<i128> {
    match peel_expr(expr) {
        Expr::Lit(expr_lit) => match &expr_lit.lit {
            Lit::Int(int_lit) => int_lit.base10_parse::<i128>().ok(),
            _ => None,
        },
        _ => None,
    }
}

fn is_zero_int_lit(expr: &Expr) -> bool {
    int_lit_value(expr) == Some(0)
}

fn positive_int_lit(expr: &Expr) -> Option<i128> {
    int_lit_value(expr).filter(|value| *value > 0)
}

fn is_assert_macro(mac: &Macro) -> bool {
    mac.path.segments.last().is_some_and(|seg| {
        matches!(
            seg.ident.to_string().as_str(),
            "assert" | "assert_eq" | "assert_ne"
        )
    })
}

fn expr_contains_any_assert_macro(expr: &Expr) -> bool {
    struct Finder {
        found: bool,
    }
    impl<'ast> Visit<'ast> for Finder {
        fn visit_macro(&mut self, node: &'ast Macro) {
            if is_assert_macro(node) {
                self.found = true;
            }
            visit::visit_macro(self, node);
        }
    }
    let mut finder = Finder { found: false };
    finder.visit_expr(expr);
    finder.found
}
