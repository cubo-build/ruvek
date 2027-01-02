use std::collections::BTreeMap;
use std::mem;
use std::path::Path;

use super::{LineColumn, Location, SyntaxSpan};
use syn::{
    Abi, Block, Expr, ExprCall, File, Item, ItemMod, Macro, Stmt,
    visit::{self, Visit},
};

use super::paths::{self, Scope};
use super::{Capability, Evidence};

pub(super) struct Syntax<'a> {
    path: &'a Path,
    aliases: &'a BTreeMap<String, String>,
    evidence: &'a mut Evidence,
    scopes: Vec<Scope>,
}

impl<'a> Syntax<'a> {
    pub(super) fn new(
        path: &'a Path,
        aliases: &'a BTreeMap<String, String>,
        evidence: &'a mut Evidence,
    ) -> Self {
        Self {
            path,
            aliases,
            evidence,
            scopes: Vec::new(),
        }
    }

    pub(super) fn file(&mut self, file: &File) {
        self.items(&file.items);
    }

    fn items(&mut self, items: &[Item]) {
        self.scopes.push(Scope::new(items));
        for item in items {
            self.visit_item(item);
        }
        self.scopes.pop();
    }

    fn record(&mut self, capability: Capability, span: SyntaxSpan) {
        self.evidence.entry(capability).or_insert_with(|| {
            let start = span.start();
            Location::from_position(
                self.path,
                LineColumn {
                    line: start.line,
                    column: start.column + 1,
                },
            )
        });
    }

    fn path(&mut self, path: &syn::Path) {
        if let Some(capability) = paths::capability(path, &self.scopes, self.aliases)
            && let Some(segment) = path.segments.first()
        {
            self.record(capability, segment.ident.span());
        }
    }
}

impl<'ast> Visit<'ast> for Syntax<'_> {
    fn visit_item(&mut self, node: &'ast Item) {
        if !super::is_test_only(super::item_attrs(node)) {
            visit::visit_item(self, node);
        }
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if let Some((_, items)) = &node.content {
            let prior = mem::take(&mut self.scopes);
            self.items(items);
            self.scopes = prior;
        }
    }

    fn visit_block(&mut self, node: &'ast Block) {
        let items = node.stmts.iter().filter_map(|stmt| {
            if let Stmt::Item(item) = stmt {
                Some(item)
            } else {
                None
            }
        });
        self.scopes.push(Scope::new(items));
        visit::visit_block(self, node);
        self.scopes.pop();
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        self.path(node);
        visit::visit_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        if let Some(capability) = paths::macro_capability(&node.path, &self.scopes, self.aliases)
            && let Some(segment) = node.path.segments.first()
        {
            self.record(capability, segment.ident.span());
        }
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let Expr::Path(function) = node.func.as_ref()
            && let Some(segment) = function.path.segments.first()
            && paths::ffi_call(&function.path, &self.scopes, self.aliases)
        {
            self.record(Capability::Ffi, segment.ident.span());
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_unsafe(&mut self, node: &'ast syn::ExprUnsafe) {
        self.record(Capability::Unsafe, node.unsafe_token.span);
        visit::visit_expr_unsafe(self, node);
    }

    fn visit_signature(&mut self, node: &'ast syn::Signature) {
        if let syn::Safety::Unsafe(token) = &node.safety {
            self.record(Capability::Unsafe, token.span);
        }
        visit::visit_signature(self, node);
    }

    fn visit_item_foreign_mod(&mut self, node: &'ast syn::ItemForeignMod) {
        if let Some(token) = &node.unsafety {
            self.record(Capability::Unsafe, token.span);
        }
        visit::visit_item_foreign_mod(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if let Some(token) = &node.unsafety {
            self.record(Capability::Unsafe, token.span);
        }
        visit::visit_item_impl(self, node);
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        if let Some(token) = &node.unsafety {
            self.record(Capability::Unsafe, token.span);
        }
        visit::visit_item_trait(self, node);
    }

    fn visit_type_fn_ptr(&mut self, node: &'ast syn::TypeFnPtr) {
        if let Some(token) = &node.unsafety {
            self.record(Capability::Unsafe, token.span);
        }
        visit::visit_type_fn_ptr(self, node);
    }

    fn visit_abi(&mut self, node: &'ast Abi) {
        if node.name.as_ref().is_none_or(|name| name.value() != "Rust") {
            self.record(Capability::Ffi, node.extern_token.span);
        }
    }
}
