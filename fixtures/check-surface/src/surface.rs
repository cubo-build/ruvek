use super::ParsedRustFile;
use super::is_test_only;
use syn::{Attribute, Item, UseTree, Visibility};

pub(super) struct Export<'a> {
    pub node: &'a Item,
    pub attrs: &'a [Attribute],
    pub vis: &'a syn::token::Pub,
    pub kind: &'static str,
    name: String,
}

impl Export<'_> {
    pub(super) fn name(&self) -> &str {
        &self.name
    }
}

#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "syn::Item is #[non_exhaustive]"
)]
pub(super) fn export(node: &Item) -> Option<Export<'_>> {
    let (kind, name, attrs, vis) = match node {
        Item::Fn(item) => ("fn", item.sig.ident.to_string(), &item.attrs, &item.vis),
        Item::Struct(item) => ("struct", item.ident.to_string(), &item.attrs, &item.vis),
        Item::Enum(item) => ("enum", item.ident.to_string(), &item.attrs, &item.vis),
        Item::Trait(item) => ("trait", item.ident.to_string(), &item.attrs, &item.vis),
        Item::Type(item) => ("type", item.ident.to_string(), &item.attrs, &item.vis),
        Item::Const(item) => ("const", item.ident.to_string(), &item.attrs, &item.vis),
        Item::Static(item) => ("static", item.ident.to_string(), &item.attrs, &item.vis),
        Item::Mod(item) => ("mod", item.ident.to_string(), &item.attrs, &item.vis),
        Item::Use(item) => ("use", use_name(&item.tree), &item.attrs, &item.vis),
        _ => return None,
    };
    let Visibility::Public(vis) = vis else {
        return None;
    };
    (!is_test_only(attrs)).then_some(Export {
        node,
        attrs,
        vis,
        kind,
        name,
    })
}

fn use_name(tree: &UseTree) -> String {
    match tree {
        UseTree::Path(path) => format!("{}::{}", path.ident, use_name(&path.tree)),
        UseTree::Name(name) => name.ident.to_string(),
        UseTree::Rename(rename) => format!("{} as {}", rename.ident, rename.rename),
        UseTree::Glob(_) => "*".to_owned(),
        UseTree::Group(group) => {
            let mut names: Vec<_> = group.items.iter().map(use_name).collect();
            names.sort_unstable();
            format!("{{{}}}", names.join(","))
        }
    }
}

pub(super) fn production(file: &ParsedRustFile) -> bool {
    let path = file.path();
    !path.ends_with("tests.rs")
        && !path.iter().any(|part| part == "tests")
        && !is_test_only(&file.ast().attrs)
}

pub(super) fn module(file: &ParsedRustFile) -> &str {
    let path = file.path();
    match path.file_stem().and_then(|segment| segment.to_str()) {
        Some("lib" | "main") | None => "",
        Some("mod") => path
            .parent()
            .and_then(|path| path.file_name())
            .and_then(|name| name.to_str())
            .unwrap_or_default(),
        Some(name) => name,
    }
}

#[derive(Clone, Copy)]
pub(super) enum ApiScope {
    Public,
    All,
}

pub(super) fn walk(
    file: &ParsedRustFile,
    scope: ApiScope,
    mut visit: impl FnMut(Export<'_>, &str),
) {
    if production(file) {
        let root = match scope {
            ApiScope::Public => "",
            ApiScope::All => module(file),
        };
        walk_items(&file.ast().items, root, scope, &mut visit);
    }
}

fn walk_items(
    items: &[Item],
    module: &str,
    scope: ApiScope,
    visit: &mut impl FnMut(Export<'_>, &str),
) {
    for node in items {
        if let Some(item) = export(node) {
            visit(item, module);
        } else if matches!(scope, ApiScope::Public) {
            continue;
        }
        if let Item::Mod(child_module) = node
            && !is_test_only(&child_module.attrs)
            && let Some((_, child)) = &child_module.content
        {
            let path = if module.is_empty() {
                child_module.ident.to_string()
            } else {
                format!("{module}::{}", child_module.ident)
            };
            walk_items(child, &path, scope, visit);
        }
    }
}
