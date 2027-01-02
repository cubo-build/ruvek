use syn::{Expr, ExprCall, Ident, Local, Pat};

#[derive(Clone, Debug, Default)]
pub(super) struct Bindings(Vec<(Ident, bool)>);
impl Bindings {
    pub(super) fn merge(&mut self, other: &Self) {
        for ((_, live), (_, alternative)) in self.0.iter_mut().zip(&other.0) {
            *live |= alternative;
        }
    }

    pub(super) fn depth(&self) -> usize {
        self.0.len()
    }
    pub(super) fn leave(&mut self, depth: usize) {
        self.0.truncate(depth);
    }
    pub(super) fn held(&self) -> impl Iterator<Item = &Ident> {
        self.0
            .iter()
            .filter_map(|(name, live)| live.then_some(name))
    }
    pub(super) fn bind(&mut self, local: &Local) {
        let pat = if let Pat::Type(pattern) = &local.pat {
            pattern.pat.as_ref()
        } else {
            &local.pat
        };
        if let Pat::Ident(ident) = pat {
            let guard = local.init.as_ref().is_some_and(|init| acquires(&init.expr));
            self.0.push((ident.ident.clone(), guard));
        }
    }
    pub(super) fn release(&mut self, call: &ExprCall) {
        let Expr::Path(func) = call.func.as_ref() else {
            return;
        };
        if call.args.len() != 1 || !is_drop(&func.path) {
            return;
        }
        let Some(Expr::Path(arg)) = call.args.first() else {
            return;
        };
        if let Some((_, live)) = self
            .0
            .iter_mut()
            .rev()
            .find(|(name, _)| arg.path.is_ident(name))
        {
            *live = false;
        }
    }
}

fn is_drop(path: &syn::Path) -> bool {
    let mut parts = path.segments.iter().rev();
    parts.next().is_some_and(|part| part.ident == "drop")
        && parts.next().is_none_or(|part| part.ident == "mem")
}

#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "syn::Expr is #[non_exhaustive]"
)]
fn acquires(expr: &Expr) -> bool {
    if super::is_test_only(super::body::attributes(expr)) {
        return false;
    }
    match expr {
        Expr::Try(try_expr) => acquires(&try_expr.expr),
        Expr::Paren(parenthesized) => acquires(&parenthesized.expr),
        Expr::MethodCall(method_call)
            if method_call.method == "unwrap" || method_call.method == "expect" =>
        {
            acquires(&method_call.receiver)
        }
        Expr::MethodCall(method_call) => {
            method_call.args.is_empty()
                && matches!(
                    method_call.method.to_string().as_str(),
                    "lock" | "read" | "write" | "borrow" | "borrow_mut" | "enter" | "entered"
                )
        }
        Expr::Call(call) => associated(call),
        _ => false,
    }
}

fn associated(call: &ExprCall) -> bool {
    let Expr::Path(path) = call.func.as_ref() else {
        return false;
    };
    let mut parts = path.path.segments.iter().rev();
    let (Some(method), Some(owner)) = (parts.next(), parts.next()) else {
        return false;
    };
    matches!(
        (
            owner.ident.to_string().as_str(),
            method.ident.to_string().as_str()
        ),
        ("Mutex", "lock")
            | ("RwLock", "read" | "write")
            | ("RefCell", "borrow" | "borrow_mut")
            | ("Span", "enter" | "entered")
    )
}
