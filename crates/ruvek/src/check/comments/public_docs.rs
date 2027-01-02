// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;

use syn::visit::{self, Visit};
use syn::{
    Attribute, Field, ForeignItem, Ident, ImplItem, Item, ItemImpl, ItemMacro, Path, TraitItem,
    Type, Variant, Visibility,
};

/// Collects the starting byte offsets (in the original file text) of doc comments attached to
/// public API items, public members of public containers, trait impl items on public types/traits,
/// exported macros, or crate/public-module inner docs.
pub(super) fn public_doc_offsets(file: &syn::File, prefix: usize) -> BTreeSet<usize> {
    let mut collector = PublicDocs {
        prefix,
        public: BTreeSet::new(),
        in_public_scope: true,
        owner_is_public: false,
        members_public: false,
        private_types: collect_private_types(&file.items),
    };
    collector.expose(&file.attrs);
    collector.visit_file(file);
    collector.public
}

struct PublicDocs {
    prefix: usize,
    public: BTreeSet<usize>,
    in_public_scope: bool,
    owner_is_public: bool,
    members_public: bool,
    private_types: BTreeSet<String>,
}

impl PublicDocs {
    fn expose(&mut self, attrs: &[Attribute]) {
        for attr in attrs {
            if let Some(offset) = doc_byte_offset(attr, self.prefix) {
                self.public.insert(offset);
            }
        }
    }

    fn expose_member(&mut self, vis: Option<&Visibility>, attrs: &[Attribute]) {
        if self.members_public || (self.owner_is_public && vis.is_some_and(is_pub)) {
            self.expose(attrs);
        }
    }

    fn is_private_path(&self, path: &Path) -> bool {
        current_scope_ident(path)
            .is_some_and(|ident| self.private_types.contains(&ident.to_string()))
    }

    fn is_private_type(&self, ty: &Type) -> bool {
        match ty {
            Type::Path(type_path) if type_path.qself.is_none() => {
                self.is_private_path(&type_path.path)
            }
            Type::Group(group) => self.is_private_type(&group.elem),
            Type::Paren(paren) => self.is_private_type(&paren.elem),
            Type::Reference(reference) => self.is_private_type(&reference.elem),
            _ => false,
        }
    }

    fn impl_is_public(&self, node: &ItemImpl) -> bool {
        self.in_public_scope
            && !self.is_private_type(&node.self_ty)
            && node
                .trait_
                .as_ref()
                .is_none_or(|(path, _)| !self.is_private_path(path))
    }
}

impl<'ast> Visit<'ast> for PublicDocs {
    fn visit_item(&mut self, node: &'ast Item) {
        if let Some(attrs) = self.public_attrs(node) {
            self.expose(attrs);
        }

        let prev_scope = self.in_public_scope;
        let prev_owner = self.owner_is_public;
        let prev_members = self.members_public;

        match node {
            Item::Mod(module) => {
                self.in_public_scope = prev_scope && is_pub(&module.vis);
                self.owner_is_public = false;
                self.members_public = false;
                let prev_private = module.content.as_ref().map(|(_, items)| {
                    std::mem::replace(&mut self.private_types, collect_private_types(items))
                });
                visit::visit_item(self, node);
                if let Some(prev) = prev_private {
                    self.private_types = prev;
                }
            }
            Item::Struct(item) => {
                self.owner_is_public = prev_scope && is_pub(&item.vis);
                self.members_public = false;
                visit::visit_item(self, node);
            }
            Item::Union(item) => {
                self.owner_is_public = prev_scope && is_pub(&item.vis);
                self.members_public = false;
                visit::visit_item(self, node);
            }
            Item::Enum(item) => {
                let is_public = prev_scope && is_pub(&item.vis);
                self.owner_is_public = is_public;
                self.members_public = is_public;
                visit::visit_item(self, node);
            }
            Item::Trait(item) => {
                let is_public = prev_scope && is_pub(&item.vis);
                self.owner_is_public = is_public;
                self.members_public = is_public;
                visit::visit_item(self, node);
            }
            Item::Impl(item) => {
                let is_public = self.impl_is_public(item);
                self.owner_is_public = is_public;
                self.members_public = is_public && item.trait_.is_some();
                visit::visit_item(self, node);
            }
            Item::ForeignMod(_) => {
                self.owner_is_public = prev_scope;
                self.members_public = false;
                visit::visit_item(self, node);
            }
            Item::Fn(_) | Item::Const(_) | Item::Static(_) => {
                self.in_public_scope = false;
                self.owner_is_public = false;
                self.members_public = false;
                visit::visit_item(self, node);
            }
            _ => {
                self.owner_is_public = false;
                self.members_public = false;
                visit::visit_item(self, node);
            }
        }

        self.in_public_scope = prev_scope;
        self.owner_is_public = prev_owner;
        self.members_public = prev_members;
    }

    fn visit_variant(&mut self, node: &'ast Variant) {
        self.expose_member(None, &node.attrs);
        visit::visit_variant(self, node);
    }

    fn visit_field(&mut self, node: &'ast Field) {
        self.expose_member(Some(&node.vis), &node.attrs);
        visit::visit_field(self, node);
    }

    fn visit_trait_item(&mut self, node: &'ast TraitItem) {
        let attrs: &[Attribute] = match node {
            TraitItem::Const(member) => &member.attrs,
            TraitItem::Fn(member) => &member.attrs,
            TraitItem::Type(member) => &member.attrs,
            TraitItem::Macro(member) => &member.attrs,
            _ => &[],
        };
        self.expose_member(None, attrs);
        let prev_scope = std::mem::replace(&mut self.in_public_scope, false);
        let prev_owner = std::mem::replace(&mut self.owner_is_public, false);
        let prev_members = std::mem::replace(&mut self.members_public, false);
        visit::visit_trait_item(self, node);
        self.in_public_scope = prev_scope;
        self.owner_is_public = prev_owner;
        self.members_public = prev_members;
    }

    fn visit_impl_item(&mut self, node: &'ast ImplItem) {
        let (vis, attrs): (_, &[Attribute]) = match node {
            ImplItem::Const(member) => (Some(&member.vis), &member.attrs),
            ImplItem::Fn(member) => (Some(&member.vis), &member.attrs),
            ImplItem::Type(member) => (Some(&member.vis), &member.attrs),
            ImplItem::Macro(member) => (None, &member.attrs),
            _ => (None, &[]),
        };
        self.expose_member(vis, attrs);
        let prev_scope = std::mem::replace(&mut self.in_public_scope, false);
        let prev_owner = std::mem::replace(&mut self.owner_is_public, false);
        let prev_members = std::mem::replace(&mut self.members_public, false);
        visit::visit_impl_item(self, node);
        self.in_public_scope = prev_scope;
        self.owner_is_public = prev_owner;
        self.members_public = prev_members;
    }

    fn visit_foreign_item(&mut self, node: &'ast ForeignItem) {
        let (vis, attrs): (_, &[Attribute]) = match node {
            ForeignItem::Fn(member) => (Some(&member.vis), &member.attrs),
            ForeignItem::Static(member) => (Some(&member.vis), &member.attrs),
            ForeignItem::Type(member) => (Some(&member.vis), &member.attrs),
            _ => (None, &[]),
        };
        self.expose_member(vis, attrs);
        visit::visit_foreign_item(self, node);
    }
}

impl PublicDocs {
    fn public_attrs<'a>(&self, item: &'a Item) -> Option<&'a [Attribute]> {
        if let Item::Macro(node) = item {
            return is_exported(node).then_some(node.attrs.as_slice());
        }
        if !self.in_public_scope {
            return None;
        }
        let attrs: Option<&Vec<Attribute>> = match item {
            Item::Const(node) => is_pub(&node.vis).then_some(&node.attrs),
            Item::Enum(node) => is_pub(&node.vis).then_some(&node.attrs),
            Item::ExternCrate(node) => is_pub(&node.vis).then_some(&node.attrs),
            Item::Fn(node) => is_pub(&node.vis).then_some(&node.attrs),
            Item::Mod(node) => is_pub(&node.vis).then_some(&node.attrs),
            Item::Static(node) => is_pub(&node.vis).then_some(&node.attrs),
            Item::Struct(node) => is_pub(&node.vis).then_some(&node.attrs),
            Item::Trait(node) => is_pub(&node.vis).then_some(&node.attrs),
            Item::TraitAlias(node) => is_pub(&node.vis).then_some(&node.attrs),
            Item::Type(node) => is_pub(&node.vis).then_some(&node.attrs),
            Item::Union(node) => is_pub(&node.vis).then_some(&node.attrs),
            Item::Use(node) => is_pub(&node.vis).then_some(&node.attrs),
            Item::Impl(node) => self.impl_is_public(node).then_some(&node.attrs),
            Item::ForeignMod(node) => Some(&node.attrs),
            _ => None,
        };
        attrs.map(Vec::as_slice)
    }
}

fn current_scope_ident(path: &Path) -> Option<&Ident> {
    if path.leading_colon.is_some() {
        return None;
    }
    match path.segments.len() {
        1 => Some(&path.segments[0].ident),
        2 if path.segments[0].ident == "self" && path.segments[0].arguments.is_none() => {
            Some(&path.segments[1].ident)
        }
        _ => None,
    }
}

fn collect_private_types(items: &[Item]) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for item in items {
        match item {
            Item::Struct(node) if !is_pub(&node.vis) => {
                names.insert(node.ident.to_string());
            }
            Item::Enum(node) if !is_pub(&node.vis) => {
                names.insert(node.ident.to_string());
            }
            Item::Union(node) if !is_pub(&node.vis) => {
                names.insert(node.ident.to_string());
            }
            Item::Trait(node) if !is_pub(&node.vis) => {
                names.insert(node.ident.to_string());
            }
            Item::Type(node) if !is_pub(&node.vis) => {
                names.insert(node.ident.to_string());
            }
            _ => {}
        }
    }
    names
}

fn doc_byte_offset(attr: &Attribute, prefix: usize) -> Option<usize> {
    attr.path()
        .is_ident("doc")
        .then(|| prefix + attr.pound_token.span.byte_range().start)
}

const fn is_pub(vis: &Visibility) -> bool {
    matches!(vis, Visibility::Public(_))
}

fn is_exported(node: &ItemMacro) -> bool {
    node.attrs
        .iter()
        .any(|attr| attr.path().is_ident("macro_export"))
}
