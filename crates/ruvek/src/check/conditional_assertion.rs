// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

mod paths;

use syn::visit::{self, Visit};
use syn::{Expr, ItemFn, Path, ReturnType, Type};

use self::paths::Paths;

pub(super) fn check(file: &syn::File, report: impl FnMut((usize, usize))) {
    Tests { report }.visit_file(file);
}

struct Tests<F> {
    report: F,
}

impl<'ast, F: FnMut((usize, usize))> Visit<'ast> for Tests<F> {
    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if node.attrs.iter().any(|attr| attr.path().is_ident("test"))
            && !node.attrs.iter().any(|attr| {
                attr.path().is_ident("should_panic") || attr.path().is_ident("cfg_attr")
            })
            && let Some(result) = result_return(&node.sig.output)
            && Paths::new(result).can_finish(&node.block)
        {
            (self.report)(super::position(node.sig.ident.span()));
        }
        visit::visit_item_fn(self, node);
    }
}

fn result_return(output: &ReturnType) -> Option<bool> {
    match output {
        ReturnType::Default => Some(false),
        ReturnType::Type(_, ty) => match ty.as_ref() {
            Type::Tuple(tuple) if tuple.elems.is_empty() => Some(false),
            Type::Path(ty) if ty.qself.is_none() => {
                matches_path(&ty.path, &["Result"], &["result", "Result"]).then_some(true)
            }
            _ => None,
        },
    }
}

fn matches_path(path: &Path, bare: &[&str], qualified: &[&str]) -> bool {
    let segments = path.segments.iter().map(|part| &part.ident);
    (path.leading_colon.is_none() && segments.clone().eq(bare.iter().copied()))
        || ["core", "std"].iter().any(|prefix| {
            segments
                .clone()
                .eq(std::iter::once(*prefix).chain(qualified.iter().copied()))
        })
}

fn peel_expr(mut expr: &Expr) -> &Expr {
    loop {
        expr = match expr {
            Expr::Paren(inner) if inner.attrs.is_empty() => &inner.expr,
            Expr::Group(inner) if inner.attrs.is_empty() => &inner.expr,
            _ => return expr,
        };
    }
}
