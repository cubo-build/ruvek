use std::collections::{BTreeMap, BTreeSet};

use syn::visit::{self, Visit};
use syn::{FnArg, ImplItem, Item, TraitItem, Visibility};

use crate::manifest::{LeakedType, Location, ParsedRustFile, is_test_only};
use crate::uses::leaves_of;

const BUILTIN_ROOTS: &[&str] = &["std", "core", "alloc", "crate", "self", "super", "Self"];

pub fn collect_imports(items: &[Item]) -> BTreeMap<String, String> {
    let mut imports = BTreeMap::new();
    for item in items {
        if let Item::Use(item_use) = item {
            let mut leaves = Vec::new();
            leaves_of(&item_use.tree, &[], &mut leaves);
            for (alias, segments) in leaves {
                let (Some(alias), Some(root)) = (alias, segments.first()) else {
                    continue;
                };
                imports.insert(alias, root.clone());
            }
        }
    }
    imports
}

pub fn detect_item_leaks(
    file: &ParsedRustFile,
    item_path: &str,
    item: &Item,
    imports: &BTreeMap<String, String>,
    allowed_crates: &BTreeSet<String>,
    out: &mut Vec<LeakedType>,
) {
    let mut visitor = LeakVisitor {
        file,
        item_path,
        imports,
        allowed_crates,
        out,
    };
    match item {
        Item::Fn(node) => visitor.visit_signature(&node.sig),
        Item::Struct(node) => {
            visitor.visit_generics(&node.generics);
            visitor.visit_fields(&node.fields, true);
        }
        Item::Enum(node) => {
            visitor.visit_generics(&node.generics);
            for variant in &node.variants {
                if !is_test_only(&variant.attrs) {
                    visitor.visit_fields(&variant.fields, false);
                }
            }
        }
        Item::Trait(node) => {
            visitor.visit_generics(&node.generics);
            for bound in &node.supertraits {
                visitor.visit_type_param_bound(bound);
            }
            for member in &node.items {
                match member {
                    TraitItem::Fn(func) if !is_test_only(&func.attrs) => {
                        visitor.visit_signature(&func.sig);
                    }
                    TraitItem::Type(assoc) if !is_test_only(&assoc.attrs) => {
                        visitor.visit_generics(&assoc.generics);
                        for bound in &assoc.bounds {
                            visitor.visit_type_param_bound(bound);
                        }
                        if let Some((_, ty)) = &assoc.default {
                            visitor.visit_type(ty);
                        }
                    }
                    TraitItem::Const(constant) if !is_test_only(&constant.attrs) => {
                        visitor.visit_type(&constant.ty);
                    }
                    _ => {}
                }
            }
        }
        Item::Type(node) => {
            visitor.visit_generics(&node.generics);
            visitor.visit_type(&node.ty);
        }
        Item::Const(node) => visitor.visit_type(&node.ty),
        Item::Static(node) => visitor.visit_type(&node.ty),
        _ => {}
    }
}

pub fn detect_impl_fn_leaks(
    file: &ParsedRustFile,
    item_path: &str,
    impl_block: &syn::ItemImpl,
    method: &syn::ImplItemFn,
    imports: &BTreeMap<String, String>,
    allowed_crates: &BTreeSet<String>,
    out: &mut Vec<LeakedType>,
) {
    let mut visitor = LeakVisitor {
        file,
        item_path,
        imports,
        allowed_crates,
        out,
    };
    visitor.visit_generics(&impl_block.generics);
    visitor.visit_type(&impl_block.self_ty);
    visitor.visit_signature(&method.sig);
}

pub fn detect_impl_items_leaks(
    file: &ParsedRustFile,
    owner_path: &str,
    impl_block: &syn::ItemImpl,
    imports: &BTreeMap<String, String>,
    allowed_crates: &BTreeSet<String>,
    out: &mut Vec<LeakedType>,
) {
    for member in &impl_block.items {
        if let ImplItem::Fn(method) = member
            && matches!(method.vis, Visibility::Public(_))
            && !is_test_only(&method.attrs)
        {
            let path = format!("{owner_path}::{}", method.sig.ident);
            detect_impl_fn_leaks(
                file,
                &path,
                impl_block,
                method,
                imports,
                allowed_crates,
                out,
            );
        }
    }
}

struct LeakVisitor<'a> {
    file: &'a ParsedRustFile,
    item_path: &'a str,
    imports: &'a BTreeMap<String, String>,
    allowed_crates: &'a BTreeSet<String>,
    out: &'a mut Vec<LeakedType>,
}

impl LeakVisitor<'_> {
    fn visit_signature(&mut self, sig: &syn::Signature) {
        self.visit_generics(&sig.generics);
        for input in &sig.inputs {
            match input {
                FnArg::Receiver(receiver) => {
                    if !is_test_only(&receiver.attrs)
                        && let syn::ReceiverKind::Typed(_, ty) = &receiver.kind
                    {
                        self.visit_type(ty);
                    }
                }
                FnArg::Typed(arg) => {
                    if !is_test_only(&arg.attrs) {
                        self.visit_type(&arg.ty);
                    }
                }
            }
        }
        self.visit_return_type(&sig.output);
    }

    fn visit_fields(&mut self, fields: &syn::Fields, public_only: bool) {
        for field in fields {
            if !is_test_only(&field.attrs)
                && (!public_only || matches!(field.vis, Visibility::Public(_)))
            {
                self.visit_type(&field.ty);
            }
        }
    }

    fn is_allowed_root(&self, root: &str) -> bool {
        BUILTIN_ROOTS.contains(&root) || self.allowed_crates.contains(root)
    }
}

impl<'ast> Visit<'ast> for LeakVisitor<'_> {
    fn visit_attribute(&mut self, _: &'ast syn::Attribute) {}

    fn visit_path(&mut self, path: &'ast syn::Path) {
        if let Some(first) = path.segments.first() {
            let name = first.ident.to_string();
            let qualified = path.segments.len() > 1
                && (path.leading_colon.is_some()
                    || name.starts_with(|ch: char| ch.is_ascii_lowercase()));
            let resolved_root = self
                .imports
                .get(&name)
                .map(String::as_str)
                .or_else(|| qualified.then_some(name.as_str()));
            if let Some(root) = resolved_root
                && !self.is_allowed_root(root)
            {
                let type_path = path
                    .segments
                    .iter()
                    .map(|segment| segment.ident.to_string())
                    .collect::<Vec<_>>()
                    .join("::");
                let location: Location = self.file.span_location(first.ident.span());
                self.out.push(LeakedType {
                    item_path: self.item_path.to_owned(),
                    external_crate: root.to_owned(),
                    type_path,
                    location,
                });
            }
        }
        visit::visit_path(self, path);
    }
}
