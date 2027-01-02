use std::time::Instant;

use syn::visit::{self, Visit};
use syn::{Attribute, Block, Expr, Item, Local};

use crate::{EvalOutcome, Verdict};

#[allow(unfulfilled_lint_expectations)]
mod guards;

mod body {
    use syn::{Attribute, Expr};

    pub(super) fn attributes(expr: &Expr) -> &[Attribute] {
        macro_rules! attributes_of {
            ($($variant:ident),*) => {
                match expr {
                    $(Expr::$variant(node) => &node.attrs,)*
                    _ => &[],
                }
            };
        }
        attributes_of!(
            Array, Assign, Async, Await, Binary, Block, Break, Call, Cast, Closure, Const,
            Continue, Field, ForLoop, Group, If, Index, Infer, Let, Lit, Loop, Macro, Match,
            MethodCall, Paren, Path, Range, RawAddr, Reference, Repeat, Return, Struct, Try,
            TryBlock, Tuple, Unary, Unsafe, While, Yield
        )
    }
}

fn is_test_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("test")
            || (attr.path().is_ident("cfg")
                && attr
                    .meta
                    .require_list()
                    .is_ok_and(|list| list.tokens.to_string().trim() == "test"))
    })
}

#[derive(Debug, Default)]
struct LegacyFinding {
    await_line: usize,
    binding: String,
}

struct LegacyWalker {
    asynchronous: bool,
    bindings: guards::Bindings,
    findings: Vec<LegacyFinding>,
}

impl LegacyWalker {
    fn new(asynchronous: bool) -> Self {
        Self {
            asynchronous,
            bindings: guards::Bindings::default(),
            findings: Vec::new(),
        }
    }

    fn nested(&mut self, expr: &Expr, asynchronous: bool) {
        let mut child = Self::new(asynchronous);
        visit::visit_expr(&mut child, expr);
        self.findings.extend(child.findings);
    }

    fn optional_block(&mut self, block: &Block) {
        let before = self.bindings.clone();
        self.visit_block(block);
        self.bindings = before;
    }
}

impl<'ast> Visit<'ast> for LegacyWalker {
    fn visit_item(&mut self, item: &'ast Item) {
        match item {
            Item::Fn(function) if !is_test_only(&function.attrs) => {
                let mut child = Self::new(function.sig.asyncness.is_some());
                child.visit_block(&function.block);
                self.findings.extend(child.findings);
            }
            Item::Impl(imp) if !is_test_only(&imp.attrs) => {
                for impl_item in &imp.items {
                    if let syn::ImplItem::Fn(method) = impl_item
                        && !is_test_only(&method.attrs)
                    {
                        let mut child = Self::new(method.sig.asyncness.is_some());
                        child.visit_block(&method.block);
                        self.findings.extend(child.findings);
                    }
                }
            }
            Item::Mod(module) if !is_test_only(&module.attrs) => {
                if let Some((_, items)) = &module.content {
                    for inner in items {
                        self.visit_item(inner);
                    }
                }
            }
            _ => {}
        }
    }

    fn visit_block(&mut self, block: &'ast Block) {
        let depth = self.bindings.depth();
        visit::visit_block(self, block);
        self.bindings.leave(depth);
    }

    fn visit_expr_if(&mut self, branch: &'ast syn::ExprIf) {
        self.visit_expr(&branch.cond);
        let before = self.bindings.clone();
        self.visit_block(&branch.then_branch);
        let then = std::mem::replace(&mut self.bindings, before);
        if let Some((_, alternative)) = &branch.else_branch {
            self.visit_expr(alternative);
        }
        self.bindings.merge(&then);
    }

    fn visit_expr_match(&mut self, expr: &'ast syn::ExprMatch) {
        self.visit_expr(&expr.expr);
        let mut arms = expr.arms.iter().filter(|arm| !is_test_only(&arm.attrs));
        let Some(first) = arms.next() else {
            return;
        };
        let before = self.bindings.clone();
        self.visit_arm(first);
        for arm in arms {
            let merged = std::mem::replace(&mut self.bindings, before.clone());
            self.visit_arm(arm);
            self.bindings.merge(&merged);
        }
    }

    fn visit_expr_while(&mut self, expr: &'ast syn::ExprWhile) {
        self.visit_expr(&expr.cond);
        self.optional_block(&expr.body);
    }

    fn visit_expr_for_loop(&mut self, expr: &'ast syn::ExprForLoop) {
        self.visit_expr(&expr.expr);
        self.optional_block(&expr.body);
    }

    fn visit_local(&mut self, local: &'ast Local) {
        if is_test_only(&local.attrs) {
            return;
        }
        visit::visit_local(self, local);
        if self.asynchronous {
            self.bindings.bind(local);
        }
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        if is_test_only(body::attributes(expr)) {
            return;
        }
        match expr {
            Expr::Async(_) => return self.nested(expr, true),
            Expr::Closure(closure) => return self.nested(expr, closure.asyncness.is_some()),
            _ => {}
        }
        visit::visit_expr(self, expr);
        if !self.asynchronous {
            return;
        }
        match expr {
            Expr::Call(call) => self.bindings.release(call),
            Expr::Await(await_expr) => {
                let line = await_expr.await_token.span.start().line;
                for name in self.bindings.held() {
                    self.findings.push(LegacyFinding {
                        await_line: line,
                        binding: name.to_string(),
                    });
                }
            }
            _ => {}
        }
    }
}

/// Evaluates Rust source using the legacy syntax binding-lifetime detector.
pub fn evaluate(source: &str) -> EvalOutcome {
    let start = Instant::now();
    let parsed = match syn::parse_file(source) {
        Ok(file) => file,
        Err(err) => {
            return EvalOutcome {
                verdict: Verdict::Inconclusive {
                    await_line: 0,
                    binding: None,
                    reason: format!("parse error: {err}"),
                },
                findings_count: 0,
                elapsed_micros: start.elapsed().as_micros(),
            };
        }
    };

    let mut walker = LegacyWalker::new(false);
    for item in &parsed.items {
        walker.visit_item(item);
    }

    let elapsed_micros = start.elapsed().as_micros();
    let findings_count = walker.findings.len();
    let verdict = match walker.findings.into_iter().next() {
        Some(finding) => Verdict::Detected {
            await_line: finding.await_line,
            binding: finding.binding,
            reason: "legacy binding-lifetime heuristic".to_owned(),
        },
        None => Verdict::Clean,
    };

    EvalOutcome {
        verdict,
        findings_count,
        elapsed_micros,
    }
}
