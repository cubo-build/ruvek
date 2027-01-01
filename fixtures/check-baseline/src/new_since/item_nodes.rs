use proc_macro2::{Ident, LineColumn, Span};
use syn::{
    Attribute, Expr, Fields, ImplItem, Item, ItemImpl, ItemMod, ItemStruct, Lit, Macro,
    MacroDelimiter, Meta, Signature, TraitItem, TraitItemFn, Visibility,
};

use super::nodes::Node;
use super::type_names::{path_name, type_name};

fn earliest(attrs: &[Attribute], vis: Option<&Visibility>, anchors: &[Span]) -> LineColumn {
    let attr = attrs.first().map(|attr| attr.pound_token.span);
    let vis = vis.and_then(|vis| match vis {
        Visibility::Public(token) => Some(token.span),
        Visibility::Restricted(restricted) => Some(restricted.pub_token.span),
        Visibility::Inherited => None,
    });
    attr.into_iter()
        .chain(vis)
        .chain(anchors.iter().copied())
        .map(|span| span.start())
        .min_by_key(|start| (start.line, start.column))
        .unwrap_or(LineColumn { line: 0, column: 0 })
}

fn signature_spans(sig: &Signature) -> Vec<Span> {
    let constness = sig.constness.as_ref().map(|token| token.span);
    let asyncness = sig.asyncness.as_ref().map(|token| token.span);
    constness
        .into_iter()
        .chain(asyncness)
        .chain([sig.fn_token.span])
        .collect()
}

fn delimiter_close(mac: &Macro) -> Span {
    match &mac.delimiter {
        MacroDelimiter::Paren(paren) => paren.span.close(),
        MacroDelimiter::Brace(brace) => brace.span.close(),
        MacroDelimiter::Bracket(bracket) => bracket.span.close(),
    }
}

fn macro_start(mac: &Macro) -> Span {
    mac.path
        .segments
        .first()
        .map_or(mac.bang_token.span, |segment| segment.ident.span())
}

type Parts<'a> = (
    &'a Ident,
    &'a [Attribute],
    Option<&'a Visibility>,
    Vec<Span>,
    Span,
);

fn leaf((name, attrs, vis, anchors, end): Parts<'_>) -> Node {
    Node::item(name, earliest(attrs, vis, &anchors), end, Vec::new())
}

pub(super) fn item(item: &Item) -> Option<Node> {
    match item {
        Item::Mod(item) => Some(module(item)),
        Item::Impl(item) => Some(impl_node(item)),
        Item::Trait(item) => {
            let children = item.items.iter().filter_map(trait_item).collect();
            let start = earliest(&item.attrs, Some(&item.vis), &[item.trait_token.span]);
            let end = item.brace_token.span.close();
            Some(Node::item(&item.ident, start, end, children))
        }
        Item::Macro(item) => {
            let name = item.ident.as_ref()?;
            let end = item
                .semi_token
                .as_ref()
                .map_or_else(|| delimiter_close(&item.mac), |semi| semi.span);
            let anchors = vec![macro_start(&item.mac)];
            Some(leaf((name, &item.attrs, None, anchors, end)))
        }
        Item::Const(_)
        | Item::Enum(_)
        | Item::Fn(_)
        | Item::Static(_)
        | Item::Struct(_)
        | Item::TraitAlias(_)
        | Item::Type(_)
        | Item::Union(_)
        | Item::ExternCrate(_)
        | Item::ForeignMod(_)
        | Item::Use(_)
        | Item::Verbatim(_)
        | _ => simple_item(item).map(leaf),
    }
}

fn simple_item(item: &Item) -> Option<Parts<'_>> {
    Some(match item {
        Item::Const(it) => (
            &it.ident,
            &it.attrs,
            Some(&it.vis),
            vec![it.const_token.span],
            it.semi_token.span,
        ),
        Item::Enum(it) => (
            &it.ident,
            &it.attrs,
            Some(&it.vis),
            vec![it.enum_token.span],
            it.brace_token.span.close(),
        ),
        Item::Fn(it) => (
            &it.sig.ident,
            &it.attrs,
            Some(&it.vis),
            signature_spans(&it.sig),
            it.block.brace_token.span.close(),
        ),
        Item::Static(it) => (
            &it.ident,
            &it.attrs,
            Some(&it.vis),
            vec![it.static_token.span],
            it.semi_token.span,
        ),
        Item::Struct(_)
        | Item::TraitAlias(_)
        | Item::Type(_)
        | Item::Union(_)
        | Item::ExternCrate(_)
        | Item::ForeignMod(_)
        | Item::Use(_)
        | Item::Verbatim(_)
        | _ => return type_item(item),
    })
}

fn type_item(item: &Item) -> Option<Parts<'_>> {
    Some(match item {
        Item::Struct(it) => (
            &it.ident,
            &it.attrs,
            Some(&it.vis),
            vec![it.struct_token.span],
            struct_end(it),
        ),
        Item::TraitAlias(it) => (
            &it.ident,
            &it.attrs,
            Some(&it.vis),
            vec![it.trait_token.span],
            it.semi_token.span,
        ),
        Item::Type(it) => (
            &it.ident,
            &it.attrs,
            Some(&it.vis),
            vec![it.type_token.span],
            it.semi_token.span,
        ),
        Item::Union(it) => (
            &it.ident,
            &it.attrs,
            Some(&it.vis),
            vec![it.union_token.span],
            it.fields.brace_token.span.close(),
        ),
        Item::ExternCrate(_) | Item::ForeignMod(_) | Item::Use(_) | Item::Verbatim(_) | _ => {
            return None;
        }
    })
}

fn struct_end(item: &ItemStruct) -> Span {
    match (&item.semi_token, &item.fields) {
        (Some(semi), _) => semi.span,
        (None, Fields::Named(fields)) => fields.brace_token.span.close(),
        (None, Fields::Unnamed(fields)) => fields.paren_token.span.close(),
        (None, Fields::Unit) => item.ident.span(),
    }
}

fn module(item: &ItemMod) -> Node {
    let start = earliest(&item.attrs, Some(&item.vis), &[item.mod_token.span]);
    match &item.content {
        Some((brace, items)) => {
            let children = items.iter().filter_map(self::item).collect();
            Node::inline_module(&item.ident, start, brace.span.close(), children)
        }
        None => Node::declaration(&item.ident, path_attribute(&item.attrs)),
    }
}

fn path_attribute(attrs: &[Attribute]) -> Option<String> {
    attrs.iter().find_map(path_value)
}

fn path_value(attr: &Attribute) -> Option<String> {
    let Meta::NameValue(pair) = &attr.meta else {
        return None;
    };
    let Expr::Lit(literal) = &pair.value else {
        return None;
    };
    let Lit::Str(text) = &literal.lit else {
        return None;
    };
    pair.path.is_ident("path").then(|| text.value())
}

fn impl_node(item: &ItemImpl) -> Node {
    let self_ty = type_name(&item.self_ty);
    let name = match &item.trait_ {
        Some((path, _)) => format!("<{self_ty} as {}>", path_name(path)),
        None => self_ty,
    };
    let children = item.items.iter().filter_map(impl_item).collect();
    let unsafety = item.unsafety.as_ref().map(|token| token.span);
    let anchors: Vec<Span> = unsafety.into_iter().chain([item.impl_token.span]).collect();
    let start = earliest(&item.attrs, None, &anchors);
    Node::item(&name, start, item.brace_token.span.close(), children)
}

fn impl_item(item: &ImplItem) -> Option<Node> {
    Some(leaf(match item {
        ImplItem::Const(it) => (
            &it.ident,
            &it.attrs,
            Some(&it.vis),
            vec![it.const_token.span],
            it.semi_token.span,
        ),
        ImplItem::Fn(it) => (
            &it.sig.ident,
            &it.attrs,
            Some(&it.vis),
            signature_spans(&it.sig),
            it.block.brace_token.span.close(),
        ),
        ImplItem::Type(it) => (
            &it.ident,
            &it.attrs,
            Some(&it.vis),
            vec![it.type_token.span],
            it.semi_token.span,
        ),
        ImplItem::Macro(_) | ImplItem::Verbatim(_) | _ => return None,
    }))
}

fn trait_item(item: &TraitItem) -> Option<Node> {
    Some(leaf(match item {
        TraitItem::Const(it) => (
            &it.ident,
            &it.attrs,
            None,
            vec![it.const_token.span],
            it.semi_token.span,
        ),
        TraitItem::Fn(it) => (
            &it.sig.ident,
            &it.attrs,
            None,
            signature_spans(&it.sig),
            trait_fn_end(it),
        ),
        TraitItem::Type(it) => (
            &it.ident,
            &it.attrs,
            None,
            vec![it.type_token.span],
            it.semi_token.span,
        ),
        TraitItem::Macro(_) | TraitItem::Verbatim(_) | _ => return None,
    }))
}

fn trait_fn_end(item: &TraitItemFn) -> Span {
    match (&item.default, &item.semi_token) {
        (Some(block), _) => block.brace_token.span.close(),
        (None, Some(semi)) => semi.span,
        (None, None) => item.sig.ident.span(),
    }
}
