use syn::{Block, Expr, ExprCall, ExprClosure, ExprMethodCall, ExprPath};

use super::{last_segment, peel_expr};

#[derive(Clone, Copy)]
pub(super) enum Callback<'a> {
    Closure(&'a ExprClosure),
    Future(&'a Block),
}

pub(super) fn executed_callback(node: &Expr) -> Option<Callback<'_>> {
    if let Expr::MethodCall(call) = node {
        return method_callback(call);
    }
    let Expr::Call(call) = node else {
        return None;
    };
    named_callback(call)
}

fn method_callback(call: &ExprMethodCall) -> Option<Callback<'_>> {
    if call.method == "join" && call.args.is_empty() {
        return joined_callback(&call.receiver);
    }
    let argument = call.args.first().filter(|_| call.args.len() == 1)?;
    if call.method == "block_on" {
        return runtime_callback(argument);
    }
    (call.method == "for_each" || (call.method == "with" && local_key(&call.receiver)))
        .then(|| closure(argument))
        .flatten()
}

fn named_callback(call: &ExprCall) -> Option<Callback<'_>> {
    let Expr::Path(path) = peel_expr(&call.func) else {
        return None;
    };
    let mut path = path.path.segments.iter().rev();
    match path.next()?.ident.to_string().as_str() {
        "block_on" if call.args.len() == 1 => runtime_callback(call.args.first()?),
        "with" if call.args.len() == 2 && path.next()?.ident == "LocalKey" => {
            closure(call.args.last()?)
        }
        _ => None,
    }
}

fn joined_callback(receiver: &Expr) -> Option<Callback<'_>> {
    let Expr::Call(spawn) = peel_expr(receiver) else {
        return None;
    };
    if last_segment(&spawn.func).is_none_or(|name| name != "spawn") || spawn.args.len() != 1 {
        return None;
    }
    closure(spawn.args.first()?)
}

fn local_key(receiver: &Expr) -> bool {
    let Expr::Path(ExprPath { path, .. }) = peel_expr(receiver) else {
        return false;
    };
    path.segments.last().is_some_and(|segment| {
        let name = segment.ident.to_string();
        name.bytes().any(|byte| byte.is_ascii_uppercase())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
    })
}

fn closure(expr: &Expr) -> Option<Callback<'_>> {
    if let Expr::Closure(body) = peel_expr(expr) {
        Some(Callback::Closure(body))
    } else {
        None
    }
}

fn runtime_callback(expr: &Expr) -> Option<Callback<'_>> {
    if let Expr::Async(body) = peel_expr(expr) {
        Some(Callback::Future(&body.block))
    } else {
        closure(expr)
    }
}
