// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;

use syn::visit::{self, Visit};
use syn::{
    Attribute, Field, ForeignItem, ImplItem, Item, ItemMacro, TraitItem, Variant, Visibility,
};

/// Collects the starting byte offsets (in the original file text) of doc comments attached to
/// public API items, public members, trait impl items, exported macros, or crate/public-module
/// inner docs.
pub(super) fn public_doc_offsets(file: &syn::File, prefix: usize) -> BTreeSet<usize> {
    let mut collector = PublicDocs {
        prefix,
        public: BTreeSet::new(),
        members_public: false,
    };
    collector.expose(&file.attrs);
    collector.visit_file(file);
    collector.public
}

struct PublicDocs {
    prefix: usize,
    public: BTreeSet<usize>,
    members_public: bool,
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
        if self.members_public || vis.is_some_and(is_pub) {
            self.expose(attrs);
        }
    }
}

impl<'ast> Visit<'ast> for PublicDocs {
    fn visit_item(&mut self, node: &'ast Item) {
        if let Some(attrs) = public_attrs(node) {
            self.expose(attrs);
        }
        let outer = std::mem::replace(&mut self.members_public, exposes_members(node));
        visit::visit_item(self, node);
        self.members_public = outer;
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
        let outer = std::mem::replace(&mut self.members_public, false);
        visit::visit_trait_item(self, node);
        self.members_public = outer;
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
        let outer = std::mem::replace(&mut self.members_public, false);
        visit::visit_impl_item(self, node);
        self.members_public = outer;
    }

    fn visit_foreign_item(&mut self, node: &'ast ForeignItem) {
        let (vis, attrs): (_, &[Attribute]) = match node {
            ForeignItem::Fn(member) => (Some(&member.vis), &member.attrs),
            ForeignItem::Static(member) => (Some(&member.vis), &member.attrs),
            ForeignItem::Type(member) => (Some(&member.vis), &member.attrs),
            _ => (None, &[]),
        };
        if vis.is_some_and(is_pub) {
            self.expose(attrs);
        }
        visit::visit_foreign_item(self, node);
    }
}

fn doc_byte_offset(attr: &Attribute, prefix: usize) -> Option<usize> {
    attr.path()
        .is_ident("doc")
        .then(|| prefix + attr.pound_token.span.byte_range().start)
}

const fn is_pub(vis: &Visibility) -> bool {
    matches!(vis, Visibility::Public(_))
}

fn public_attrs(item: &Item) -> Option<&[Attribute]> {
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
        Item::Impl(node) => Some(&node.attrs),
        Item::ForeignMod(node) => Some(&node.attrs),
        Item::Macro(node) => is_exported(node).then_some(&node.attrs),
        _ => None,
    };
    attrs.map(Vec::as_slice)
}

fn is_exported(node: &ItemMacro) -> bool {
    node.attrs
        .iter()
        .any(|attr| attr.path().is_ident("macro_export"))
}

const fn exposes_members(item: &Item) -> bool {
    match item {
        Item::Enum(node) => is_pub(&node.vis),
        Item::Trait(node) => is_pub(&node.vis),
        Item::Impl(node) => node.trait_.is_some(),
        _ => false,
    }
}
