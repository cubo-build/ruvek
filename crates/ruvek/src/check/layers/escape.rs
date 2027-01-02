// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, File, ImplItem, Item, Lit, Meta, Stmt, Token, TraitItem};

const MAX_SYMLINK_HOPS: usize = 40;

pub(super) fn path_escapes_root(value: &str, mut depth: usize) -> bool {
    let path = value.replace('\\', "/");
    if path.as_bytes().get(1) == Some(&b':') {
        return true;
    }
    for component in Path::new(&path).components() {
        match component {
            Component::Normal(_) => depth += 1,
            Component::CurDir => (),
            Component::ParentDir if depth > 0 => depth -= 1,
            Component::Prefix(_) | Component::RootDir | Component::ParentDir => return true,
        }
    }
    false
}

pub(super) fn escaping_symlink_issue(root: &Path, relative: &Path) -> Option<&'static str> {
    let mut probe = root.to_path_buf();
    let mut has_symlink = false;
    for component in relative.components() {
        match component {
            Component::Normal(part) => {
                probe.push(part);
                match fs::symlink_metadata(&probe) {
                    Ok(meta) if meta.is_symlink() => {
                        has_symlink = true;
                        break;
                    }
                    Ok(_) => {}
                    Err(_) => return None,
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Some("source path escapes the scan root");
            }
        }
    }
    if !has_symlink {
        return None;
    }
    let Ok(canonical_root) = fs::canonicalize(root) else {
        return Some("cannot resolve source symlink");
    };
    let Some(target) = link_target(&canonical_root.join(relative)) else {
        return Some("cannot resolve source symlink");
    };
    (!target.starts_with(&canonical_root)).then_some("source symlink escapes the scan root")
}

fn link_target(link: &Path) -> Option<PathBuf> {
    if let Ok(target) = fs::canonicalize(link) {
        return Some(target);
    }
    let mut path = link.to_path_buf();
    for _ in 0..MAX_SYMLINK_HOPS {
        let (target, complete) = resolve_step(&path)?;
        if complete {
            return Some(target);
        }
        path = target;
    }
    None
}

fn resolve_step(path: &Path) -> Option<(PathBuf, bool)> {
    let mut resolved = PathBuf::new();
    let mut parts = path.components();
    while let Some(part) = parts.next() {
        match part {
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(name) => {
                resolved.push(name);
                if let Some(next) = redirect(&resolved).ok()? {
                    return Some((next.join(parts.as_path()), false));
                }
            }
            Component::Prefix(_) | Component::RootDir | Component::CurDir => resolved.push(part),
        }
    }
    Some((resolved, true))
}

fn redirect(path: &Path) -> io::Result<Option<PathBuf>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_symlink() => Ok(Some(path.with_file_name(fs::read_link(path)?))),
        Ok(_) => Ok(None),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

pub(super) fn is_test_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(test_attribute)
}

fn holds_only_in_tests(predicate: &Meta) -> bool {
    let Meta::List(list) = predicate else {
        return predicate.path().is_ident("test");
    };
    let parser = Punctuated::<Meta, Token![,]>::parse_terminated;
    let Ok(nested) = list.parse_args_with(parser) else {
        return false;
    };
    if list.path.is_ident("all") {
        return nested.iter().any(holds_only_in_tests);
    }
    list.path.is_ident("any") && !nested.is_empty() && nested.iter().all(holds_only_in_tests)
}

fn test_attribute(attr: &Attribute) -> bool {
    if attr.meta.path().is_ident("cfg") {
        attr.parse_args::<Meta>()
            .is_ok_and(|predicate| holds_only_in_tests(&predicate))
    } else {
        attr.path()
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "test")
    }
}

macro_rules! attrs_of {
    ($kind:ident, $expr:expr, $($variant:ident)+) => {
        match $expr {
            $($kind::$variant(node) => &node.attrs,)+
            _ => &[],
        }
    };
}

pub(super) fn item_attrs(item: &Item) -> &[Attribute] {
    attrs_of!(
        Item, item,
        Const Enum ExternCrate Fn ForeignMod Impl Macro Mod Static Struct Trait
        TraitAlias Type Union Use
    )
}

pub(super) fn impl_item_attrs(item: &ImplItem) -> &[Attribute] {
    attrs_of!(ImplItem, item, Const Fn Macro Type)
}

pub(super) fn trait_item_attrs(item: &TraitItem) -> &[Attribute] {
    attrs_of!(TraitItem, item, Const Fn Macro Type)
}

pub(super) fn stmt_attrs(stmt: &Stmt) -> &[Attribute] {
    match stmt {
        Stmt::Local(local) => &local.attrs,
        Stmt::Macro(invocation) => &invocation.attrs,
        Stmt::Expr(expr, _) => expr_attrs(expr),
        Stmt::Item(item) => item_attrs(item),
    }
}

pub(super) fn expr_attrs(expr: &Expr) -> &[Attribute] {
    attrs_of!(
        Expr, expr,
        Array Assign Async Await Binary Block Break Call Cast Closure Const Continue Field
        ForLoop Group If Index Infer Let Lit Loop Macro Match MethodCall Paren Path Range
        RawAddr Reference Repeat Return Struct Try TryBlock Tuple Unary Unsafe While Yield
    )
}

pub(super) fn path_attr_values(attrs: &[Attribute]) -> Vec<(String, proc_macro2::Span)> {
    let mut values = Vec::new();
    for attr in attrs {
        collect_path_meta(&attr.meta, &mut values);
    }
    values
}

fn collect_path_meta(meta: &Meta, out: &mut Vec<(String, proc_macro2::Span)>) {
    match meta {
        Meta::NameValue(pair) if pair.path.is_ident("path") => {
            if let Expr::Lit(expr) = &pair.value
                && let Lit::Str(lit) = &expr.lit
            {
                out.push((lit.value(), lit.span()));
            }
        }
        Meta::List(list) if list.path.is_ident("cfg_attr") => {
            let parser = Punctuated::<Meta, Token![,]>::parse_terminated;
            let Ok(args) = list.parse_args_with(parser) else {
                return;
            };
            if !args.first().is_some_and(holds_only_in_tests) {
                for attr in args.iter().skip(1) {
                    collect_path_meta(attr, out);
                }
            }
        }
        Meta::Path(_) | Meta::List(_) | Meta::NameValue(_) => {}
    }
}

pub(super) fn collect_escape_findings(
    file: &File,
    depth: usize,
) -> Vec<(proc_macro2::Span, String)> {
    if is_test_only(&file.attrs) {
        return Vec::new();
    }
    let mut scan = EscapeScan {
        depth,
        findings: Vec::new(),
        includes: Vec::new(),
    };
    scan.visit_file(file);
    scan.findings
}

pub(super) fn collect_include_paths(file: &File) -> Vec<(proc_macro2::Span, String)> {
    if is_test_only(&file.attrs) {
        return Vec::new();
    }
    let mut scan = EscapeScan {
        depth: 0,
        findings: Vec::new(),
        includes: Vec::new(),
    };
    scan.visit_file(file);
    scan.includes
}

struct EscapeScan {
    depth: usize,
    findings: Vec<(proc_macro2::Span, String)>,
    includes: Vec<(proc_macro2::Span, String)>,
}

impl EscapeScan {
    fn check_literal(&mut self, value: &str, span: proc_macro2::Span) {
        if path_escapes_root(value, self.depth) {
            self.findings
                .push((span, format!("source path `{value}` escapes the scan root")));
        }
    }
}

impl<'ast> Visit<'ast> for EscapeScan {
    fn visit_item(&mut self, node: &'ast Item) {
        if !is_test_only(item_attrs(node)) {
            visit::visit_item(self, node);
        }
    }

    fn visit_impl_item(&mut self, node: &'ast ImplItem) {
        if !is_test_only(impl_item_attrs(node)) {
            visit::visit_impl_item(self, node);
        }
    }

    fn visit_trait_item(&mut self, node: &'ast TraitItem) {
        if !is_test_only(trait_item_attrs(node)) {
            visit::visit_trait_item(self, node);
        }
    }

    fn visit_stmt(&mut self, node: &'ast Stmt) {
        if !is_test_only(stmt_attrs(node)) {
            visit::visit_stmt(self, node);
        }
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        if !is_test_only(expr_attrs(node)) {
            visit::visit_expr(self, node);
        }
    }

    fn visit_item_use(&mut self, _: &'ast syn::ItemUse) {}

    fn visit_item_extern_crate(&mut self, _: &'ast syn::ItemExternCrate) {}

    fn visit_attribute(&mut self, node: &'ast Attribute) {
        let mut values = Vec::new();
        collect_path_meta(&node.meta, &mut values);
        for (value, span) in values {
            self.check_literal(&value, span);
        }
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if node.path.segments.last().is_some_and(|segment| {
            matches!(
                segment.ident.to_string().as_str(),
                "include" | "include_str" | "include_bytes"
            )
        }) && let Ok(lit) = node.parse_body_with(|input: syn::parse::ParseStream<'_>| {
            let path = input.parse::<syn::LitStr>()?;
            input.parse::<Option<Token![,]>>()?;
            if input.is_empty() {
                Ok(path)
            } else {
                Err(input.error("expected a single path literal"))
            }
        }) {
            let value = lit.value();
            self.includes.push((lit.span(), value.clone()));
            self.check_literal(&value, lit.span());
        }
    }
}
