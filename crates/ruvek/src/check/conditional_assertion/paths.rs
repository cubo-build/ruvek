// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use syn::{Block, Expr, Lit, Macro, Pat, Stmt};

use super::{matches_path, peel_expr};

#[derive(Default)]
struct Flow {
    next: Option<LocalValue>,
    returned: bool,
}

impl Flow {
    fn continuing(value: LocalValue) -> Self {
        Self {
            next: Some(value),
            returned: false,
        }
    }

    fn next() -> Self {
        Self::continuing(LocalValue::Unknown)
    }

    fn then(self, visit: impl FnOnce(LocalValue) -> Self) -> Self {
        if let Some(value) = self.next {
            let mut following = visit(value);
            following.returned |= self.returned;
            following
        } else {
            self
        }
    }

    fn join(self, other: Self) -> Self {
        let next = match (self.next, other.next) {
            (Some(left), Some(right)) if left != right => Some(LocalValue::Unknown),
            (left, right) => left.or(right),
        };
        Self {
            next,
            returned: self.returned || other.returned,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Value {
    Discard,
    TestResult,
    Initializer,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LocalValue {
    Unknown,
    Bool(bool),
    Call,
}

pub(super) struct Paths<'ast> {
    returns: Value,
    locals: Vec<(&'ast syn::Ident, LocalValue)>,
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
            locals: Vec::new(),
            forked: false,
            assertion: false,
        }
    }

    pub(super) fn can_finish(&mut self, block: &'ast Block) -> bool {
        let flow = self.block(block, self.returns);
        (flow.next.is_some() || flow.returned) && self.forked && self.assertion
    }

    fn block(&mut self, block: &'ast Block, value: Value) -> Flow {
        let boundary = self.locals.len();
        let mut flow = Flow::next();
        let mut statements = block.stmts.iter().peekable();
        while let Some(statement) = statements.next() {
            flow = flow.then(|_| {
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
            flow = flow.then(|_| Flow::default());
        }
        self.locals.truncate(boundary);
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
        {
            self.expr(&init.expr, Value::Initializer).then(|value| {
                self.locals.push((&binding.ident, value));
                Flow::next()
            })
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
                returned.then(|_| Flow {
                    next: None,
                    returned: true,
                })
            }
            Expr::Macro(mac) if mac.attrs.is_empty() => self.mac(&mac.mac),
            Expr::Call(call) if value == Value::TestResult && success_constructor(call) => {
                Flow::next()
            }
            Expr::Tuple(tuple)
                if value != Value::TestResult
                    && tuple.attrs.is_empty()
                    && tuple.elems.is_empty() =>
            {
                Flow::next()
            }
            expr if value == Value::Initializer && guard(expr) => {
                Flow::continuing(self.local_value(expr))
            }
            _ => Flow::default(),
        }
    }

    fn if_expr(&mut self, node: &'ast syn::ExprIf, value: Value) -> Flow {
        let mut binding = Binding::Unnamed;
        let condition = match self.local_value(&node.cond) {
            LocalValue::Bool(value) => Some(value),
            _ => None,
        };
        if condition.is_none() {
            // One unresolved choice avoids combining incompatible branch assumptions.
            if self.forked {
                return Flow::default();
            }
            match peel_expr(&node.cond) {
                Expr::Let(test) => {
                    let Some(pattern_binding) = if_let_binding(test, self.local_value(&test.expr))
                    else {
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
            let boundary = self.locals.len();
            if let Binding::Named(name, literal) = binding {
                self.locals.push((name, literal));
            }
            flow = self.block(&node.then_branch, value);
            self.locals.truncate(boundary);
        }
        if condition != Some(true) {
            let otherwise = match &node.else_branch {
                Some((_, expr)) => self.expr(expr, value),
                None if value != Value::TestResult => Flow::next(),
                None => Flow::default(),
            };
            flow = flow.join(otherwise);
        }
        flow
    }

    fn local_value(&self, expr: &Expr) -> LocalValue {
        match peel_expr(expr) {
            Expr::Lit(literal) if literal.attrs.is_empty() => match &literal.lit {
                Lit::Bool(value) => LocalValue::Bool(value.value),
                _ => LocalValue::Unknown,
            },
            Expr::Path(path) if path.attrs.is_empty() && path.qself.is_none() => path
                .path
                .get_ident()
                .and_then(|name| self.locals.iter().rev().find(|(ident, _)| *ident == name))
                .map_or(LocalValue::Unknown, |(_, value)| *value),
            Expr::Call(call) if opaque_call(call) => LocalValue::Call,
            _ => LocalValue::Unknown,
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
    Named(&'ast syn::Ident, LocalValue),
}

const VARIANTS: &[&str] = &["Some", "Ok", "Err", "None"];

fn opaque_call(call: &syn::ExprCall) -> bool {
    matches!(peel_expr(&call.func), Expr::Path(callee)
        if callee.path.segments.last().is_some_and(|part|
            !VARIANTS.iter().any(|name| part.ident == *name)))
        && call.attrs.is_empty()
        && leaf(&call.func)
        && call.args.iter().all(leaf)
}

fn if_let_binding(test: &syn::ExprLet, value: LocalValue) -> Option<Binding<'_>> {
    let Pat::TupleStruct(pattern) = &*test.pat else {
        return None;
    };
    if !test.attrs.is_empty()
        || !pattern.attrs.is_empty()
        || pattern.qself.is_some()
        || pattern.elems.len() != 1
        || !["Some", "Ok", "Err"]
            .iter()
            .any(|name| pattern.path.is_ident(name))
        || !matches!(value, LocalValue::Call)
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
                None => LocalValue::Unknown,
                Some((_, pattern)) => match pattern.as_ref() {
                    Pat::Lit(lit) if lit.attrs.is_empty() => match &lit.lit {
                        Lit::Bool(value) => LocalValue::Bool(value.value),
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
