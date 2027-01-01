// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;

use syn::{Block, Expr, Lit, Macro, Pat, Stmt, Token, punctuated::Punctuated};

use super::{matches_path, peel_expr};

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Exit {
    Next,
    Return,
}

#[derive(Default)]
struct Flow(BTreeSet<Exit>);

impl Flow {
    fn one(exit: Exit) -> Self {
        Self(BTreeSet::from([exit]))
    }

    fn next() -> Self {
        Self::one(Exit::Next)
    }

    fn then(mut self, visit: impl FnOnce() -> Self) -> Self {
        if self.0.remove(&Exit::Next) {
            self.0.extend(visit().0);
        }
        self
    }

    fn join(mut self, other: Self) -> Self {
        self.0.extend(other.0);
        self
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Value {
    Discard,
    TestResult,
}

pub(super) struct Paths<'ast> {
    returns: Value,
    literals: Vec<(&'ast syn::Ident, Option<bool>)>,
    branching: usize,
    forked: bool,
    conditional_assertion: bool,
    outside_assertion: bool,
}

impl<'ast> Paths<'ast> {
    pub(super) fn new(result: bool) -> Self {
        Self {
            returns: if result {
                Value::TestResult
            } else {
                Value::Discard
            },
            literals: Vec::new(),
            branching: 0,
            forked: false,
            conditional_assertion: false,
            outside_assertion: false,
        }
    }

    pub(super) fn can_finish(&mut self, block: &'ast Block) -> bool {
        let flow = self.block(block, self.returns);
        !flow.0.is_empty() && self.conditional_assertion && !self.outside_assertion
    }

    fn block(&mut self, block: &'ast Block, value: Value) -> Flow {
        let boundary = self.literals.len();
        let mut flow = Flow::next();
        let mut statements = block.stmts.iter().peekable();
        while let Some(statement) = statements.next() {
            flow = flow.then(|| {
                let tail = statements.peek().is_none();
                match statement {
                    Stmt::Expr(expr, None) if tail => self.expr(expr, value),
                    Stmt::Expr(expr, _) => self.expr(expr, Value::Discard),
                    Stmt::Macro(mac) if mac.attrs.is_empty() => self.mac(&mac.mac),
                    Stmt::Local(local) => self.local(local),
                    _ => Flow::default(),
                }
            });
        }
        if value == Value::TestResult && !matches!(block.stmts.last(), Some(Stmt::Expr(_, None))) {
            flow = flow.then(Flow::default);
        }
        self.literals.truncate(boundary);
        flow
    }

    fn local(&mut self, local: &'ast syn::Local) -> Flow {
        if local.attrs.is_empty()
            && let Pat::Ident(binding) = &local.pat
            && binding.mutability.is_none()
            && binding.by_ref.is_none()
            && binding.subpat.is_none()
            && let Some(init) = &local.init
            && init.diverge.is_none()
            && leaf(&init.expr)
        {
            self.literals
                .push((&binding.ident, self.boolean(&init.expr)));
            Flow::next()
        } else {
            Flow::default()
        }
    }

    fn expr(&mut self, expr: &'ast Expr, value: Value) -> Flow {
        match peel_expr(expr) {
            Expr::If(branch) if branch.attrs.is_empty() => self.if_expr(branch, value),
            Expr::Block(block) if block.attrs.is_empty() && block.label.is_none() => {
                self.block(&block.block, value)
            }
            Expr::Return(ret) if ret.attrs.is_empty() => {
                let returned = match &ret.expr {
                    Some(expr) => self.expr(expr, self.returns),
                    None if self.returns == Value::Discard => Flow::next(),
                    None => Flow::default(),
                };
                returned.then(|| Flow::one(Exit::Return))
            }
            Expr::Macro(mac) if mac.attrs.is_empty() => self.mac(&mac.mac),
            Expr::Call(call) if value == Value::TestResult && success_constructor(call) => {
                Flow::next()
            }
            Expr::Tuple(tuple)
                if value == Value::Discard && tuple.attrs.is_empty() && tuple.elems.is_empty() =>
            {
                Flow::next()
            }
            _ => Flow::default(),
        }
    }

    fn if_expr(&mut self, node: &'ast syn::ExprIf, value: Value) -> Flow {
        let condition = self.boolean(&node.cond);
        if condition.is_none() {
            // One unresolved choice avoids combining incompatible branch assumptions.
            if self.forked || !guard(&node.cond) {
                return Flow::default();
            }
            self.forked = true;
            self.branching += 1;
        }

        let mut flow = Flow::default();
        if condition != Some(false) {
            flow = self.block(&node.then_branch, value);
        }
        if condition != Some(true) {
            let otherwise = match &node.else_branch {
                Some((_, expr)) => self.expr(expr, value),
                None if value == Value::Discard => Flow::next(),
                None => Flow::default(),
            };
            flow = flow.join(otherwise);
        }
        if condition.is_none() {
            self.branching -= 1;
        }
        flow
    }

    fn boolean(&self, expr: &Expr) -> Option<bool> {
        match peel_expr(expr) {
            Expr::Lit(literal) if literal.attrs.is_empty() => match &literal.lit {
                Lit::Bool(value) => Some(value.value),
                _ => None,
            },
            Expr::Path(path) if path.attrs.is_empty() && path.qself.is_none() => {
                let name = path.path.get_ident()?;
                self.literals
                    .iter()
                    .rev()
                    .find(|(ident, _)| *ident == name)?
                    .1
            }
            _ => None,
        }
    }

    fn mac(&mut self, mac: &Macro) -> Flow {
        let Some(name) = mac
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string())
        else {
            return Flow::default();
        };
        if matches_path(&mac.path, &[&name], &[&name])
            && matches!(
                name.as_str(),
                "assert"
                    | "assert_eq"
                    | "assert_ne"
                    | "debug_assert"
                    | "debug_assert_eq"
                    | "debug_assert_ne"
            )
        {
            if self.branching == 0 {
                self.outside_assertion = true;
            } else if !name.starts_with("debug_") && !status_only(mac, &name) {
                self.conditional_assertion = true;
            }
        }
        // Assertions, explicit failure macros, and opaque macros yield no proven bypass.
        Flow::default()
    }
}

fn success_constructor(call: &syn::ExprCall) -> bool {
    call.attrs.is_empty()
        && call.args.len() == 1
        && call.args.first().is_some_and(|arg| {
            leaf(arg) || matches!(peel_expr(arg), Expr::Tuple(unit) if unit.attrs.is_empty() && unit.elems.is_empty())
        })
        && matches!(peel_expr(&call.func), Expr::Path(path) if path.attrs.is_empty()
            && path.qself.is_none()
            && (matches_path(&path.path, &["Ok"], &["result", "Result", "Ok"])
                || matches_path(&path.path, &["Result", "Ok"], &["result", "Result", "Ok"])))
}

fn leaf(expr: &Expr) -> bool {
    match peel_expr(expr) {
        Expr::Path(path) => path.attrs.is_empty() && path.qself.is_none(),
        Expr::Lit(literal) => literal.attrs.is_empty(),
        _ => false,
    }
}

fn guard(expr: &Expr) -> bool {
    match peel_expr(expr) {
        Expr::Call(call) => call.attrs.is_empty() && leaf(&call.func) && call.args.iter().all(leaf),
        Expr::MethodCall(call) => {
            call.attrs.is_empty() && guard(&call.receiver) && call.args.iter().all(leaf)
        }
        Expr::Let(binding) => {
            binding.attrs.is_empty()
                && matches!(&*binding.pat, Pat::TupleStruct(pattern) if pattern.attrs.is_empty()
                    && pattern.qself.is_none()
                    && pattern.elems.len() == 1
                    && pattern.elems.iter().all(|pat| matches!(pat, Pat::Ident(_) | Pat::Wild(_)))
                    && (pattern.path.is_ident("Some") || pattern.path.is_ident("Ok") || pattern.path.is_ident("Err")))
                && matches!(peel_expr(&binding.expr), Expr::Call(call)
                    if matches!(peel_expr(&call.func), Expr::Path(path)
                        if path.path.segments.last().is_some_and(|segment|
                            !matches!(segment.ident.to_string().as_str(), "Some" | "Ok" | "Err"))))
                && guard(&binding.expr)
        }
        Expr::Path(_) => leaf(expr),
        _ => false,
    }
}

fn status_only(mac: &Macro, name: &str) -> bool {
    name == "assert"
        && mac
            .parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated)
            .is_ok_and(|args| {
                matches!(args.first().map(peel_expr), Some(Expr::MethodCall(call))
                    if call.args.is_empty()
                    && matches!(call.method.to_string().as_str(), "is_ok" | "is_some" | "is_err"))
                    || matches!(args.first().map(peel_expr), Some(Expr::Unary(node))
                        if matches!(node.op, syn::UnOp::Not(_))
                        && matches!(peel_expr(&node.expr), Expr::MethodCall(call)
                            if call.args.is_empty() && call.method == "is_empty"))
            })
}
