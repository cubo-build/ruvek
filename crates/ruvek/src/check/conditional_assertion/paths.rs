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
    forked: bool,
    assertion: bool,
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
            forked: false,
            assertion: false,
        }
    }

    pub(super) fn can_finish(&mut self, block: &'ast Block) -> bool {
        let flow = self.block(block, self.returns);
        !flow.0.is_empty() && self.forked && self.assertion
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
            && guard(&init.expr)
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
        let mut binding = Binding::Unnamed;
        let condition = self.boolean(&node.cond);
        if condition.is_none() {
            // One unresolved choice avoids combining incompatible branch assumptions.
            if self.forked {
                return Flow::default();
            }
            match peel_expr(&node.cond) {
                Expr::Let(test) => {
                    let Some(pattern_binding) = if_let_binding(test) else {
                        return Flow::default();
                    };
                    binding = pattern_binding;
                }
                expr if guard(expr) => {}
                _ => return Flow::default(),
            }
            self.forked = true;
        }

        let mut flow = Flow::default();
        if condition != Some(false) {
            let boundary = self.literals.len();
            if let Binding::Named(name, literal) = binding {
                self.literals.push((name, literal));
            }
            flow = self.block(&node.then_branch, value);
            self.literals.truncate(boundary);
        }
        if condition != Some(true) {
            let otherwise = match &node.else_branch {
                Some((_, expr)) => self.expr(expr, value),
                None if value == Value::Discard => Flow::next(),
                None => Flow::default(),
            };
            flow = flow.join(otherwise);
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
            && matches!(name.as_str(), "assert" | "assert_eq" | "assert_ne")
            && !status_only(mac, &name)
        {
            self.assertion = true;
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
        expr => leaf(expr),
    }
}

enum Binding<'ast> {
    Unnamed,
    Named(&'ast syn::Ident, Option<bool>),
}

fn if_let_binding(test: &syn::ExprLet) -> Option<Binding<'_>> {
    let Pat::TupleStruct(pattern) = &*test.pat else {
        return None;
    };
    let Expr::Call(call) = peel_expr(&test.expr) else {
        return None;
    };
    let Expr::Path(callee) = peel_expr(&call.func) else {
        return None;
    };
    if !test.attrs.is_empty()
        || !pattern.attrs.is_empty()
        || pattern.qself.is_some()
        || pattern.elems.len() != 1
        || !["Some", "Ok", "Err"]
            .iter()
            .any(|name| pattern.path.is_ident(name))
        || ["Some", "Ok", "Err"].iter().any(|name| {
            callee
                .path
                .segments
                .last()
                .is_some_and(|part| part.ident == *name)
        })
        || !guard(&test.expr)
    {
        return None;
    }

    match pattern.elems.first()? {
        Pat::Wild(wild) if wild.attrs.is_empty() => Some(Binding::Unnamed),
        Pat::Ident(binding)
            if binding.attrs.is_empty()
                && binding.by_ref.is_none()
                && binding.mutability.is_none() =>
        {
            let literal = match &binding.subpat {
                None => None,
                Some((_, pattern)) => match pattern.as_ref() {
                    Pat::Lit(lit) if lit.attrs.is_empty() => match &lit.lit {
                        Lit::Bool(value) => Some(value.value),
                        _ => return None,
                    },
                    _ => return None,
                },
            };
            Some(Binding::Named(&binding.ident, literal))
        }
        _ => None,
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
