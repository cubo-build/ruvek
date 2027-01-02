// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, File, ImplItem, Item, Lit, Meta, Stmt, Token, TraitItem};

const MAX_SYMLINK_HOPS: usize = 40;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum DirOwnership {
    Owned,
    UnownedViaMod { sub: String },
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ModDir {
    dir_path: PathBuf,
    ownership: DirOwnership,
}

impl ModDir {
    pub(super) fn for_file_by_path(file_path: &Path, src_prefix: Option<&Path>) -> Self {
        let dir_path = normalize_relative(file_path.parent().unwrap_or_else(|| Path::new("")));
        let relative = src_prefix
            .and_then(|prefix| file_path.strip_prefix(prefix).ok())
            .unwrap_or(file_path);
        let stem = relative.file_stem().and_then(|name| name.to_str());
        let has_parent_segments = relative.parent().is_some_and(|parent| {
            parent
                .components()
                .any(|component| matches!(component, Component::Normal(_)))
        });
        let ownership = match stem {
            Some("lib" | "main") if !has_parent_segments => DirOwnership::Owned,
            Some("mod") => DirOwnership::Owned,
            Some(name) => DirOwnership::UnownedViaMod {
                sub: name.to_owned(),
            },
            None => DirOwnership::Owned,
        };
        Self {
            dir_path,
            ownership,
        }
    }

    pub(super) fn for_pathed_file(target_path: &Path) -> Self {
        Self {
            dir_path: normalize_relative(target_path.parent().unwrap_or_else(|| Path::new(""))),
            ownership: DirOwnership::Owned,
        }
    }

    pub(super) fn for_unowned_mod_file(search_dir: &Path, ident: &str) -> Self {
        Self {
            dir_path: normalize_relative(search_dir),
            ownership: DirOwnership::UnownedViaMod {
                sub: ident.to_owned(),
            },
        }
    }

    pub(super) fn for_owned_mod_dir(dir_path: &Path) -> Self {
        Self {
            dir_path: normalize_relative(dir_path),
            ownership: DirOwnership::Owned,
        }
    }

    pub(super) fn path_attr_base(&self) -> &Path {
        &self.dir_path
    }

    pub(super) fn lexical_depth(&self) -> usize {
        normalize_relative(&self.dir_path).components().count()
    }

    pub(super) fn child_search_dir(&self) -> PathBuf {
        match &self.ownership {
            DirOwnership::Owned => self.dir_path.clone(),
            DirOwnership::UnownedViaMod { sub } => self.dir_path.join(sub),
        }
    }

    pub(super) fn enter_inline(&self, ident: &str, path_attr: Option<&str>) -> Self {
        let dir_path = match path_attr {
            Some(raw) => self.dir_path.join(raw.replace('\\', "/")),
            None => self.child_search_dir().join(ident),
        };
        Self {
            dir_path,
            ownership: DirOwnership::Owned,
        }
    }
}

pub(super) fn normalize_relative(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::RootDir | Component::Prefix(_) => normalized.push(component),
        }
    }
    normalized
}

pub(super) fn wire_path(path: &Path) -> String {
    let mut out = String::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => {
                out.push_str(&prefix.as_os_str().to_string_lossy());
            }
            Component::RootDir => {
                out.push('/');
            }
            Component::CurDir => {
                if out.is_empty() {
                    out.push('.');
                }
            }
            other => {
                if !out.is_empty() && !out.ends_with('/') {
                    out.push('/');
                }
                out.push_str(&other.as_os_str().to_string_lossy());
            }
        }
    }
    out
}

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

enum PathStep {
    CurDir,
    ParentDir,
    Normal(OsString),
}

pub(super) fn verify_relative_path(
    root: Option<&Path>,
    known_dirs: &BTreeSet<PathBuf>,
    raw_relative: &Path,
) -> Result<PathBuf, &'static str> {
    match root {
        Some(root_dir) => verify_disk_relative_path(root_dir, raw_relative),
        None => verify_in_memory_relative_path(known_dirs, raw_relative),
    }
}

fn verify_in_memory_relative_path(
    known_dirs: &BTreeSet<PathBuf>,
    raw_relative: &Path,
) -> Result<PathBuf, &'static str> {
    let mut resolved = PathBuf::new();
    let mut unverified_depth: usize = 0;
    for component in raw_relative.components() {
        match component {
            Component::CurDir => {}
            Component::Prefix(_) | Component::RootDir => {
                return Err("source path escapes the scan root");
            }
            Component::Normal(part) => {
                resolved.push(part);
                if unverified_depth > 0 {
                    unverified_depth += 1;
                } else if !known_dirs.contains(&resolved) {
                    unverified_depth = 1;
                }
            }
            Component::ParentDir => {
                if unverified_depth > 0 {
                    return Err("cannot verify source path origin before `..`");
                }
                if !resolved.pop() {
                    return Err("source path escapes the scan root");
                }
            }
        }
    }
    Ok(resolved)
}

fn verify_disk_relative_path(
    root_dir: &Path,
    raw_relative: &Path,
) -> Result<PathBuf, &'static str> {
    let Ok(canonical_root) = fs::canonicalize(root_dir) else {
        return Err("cannot verify scan root origin");
    };

    let mut pending: VecDeque<PathStep> = VecDeque::new();
    for component in raw_relative.components() {
        match component {
            Component::CurDir => pending.push_back(PathStep::CurDir),
            Component::ParentDir => pending.push_back(PathStep::ParentDir),
            Component::Normal(part) => pending.push_back(PathStep::Normal(part.to_os_string())),
            Component::Prefix(_) | Component::RootDir => {
                return Err("source path escapes the scan root");
            }
        }
    }

    let mut current = canonical_root.clone();
    let mut current_is_non_dir = false;
    let mut missing_tail: Vec<OsString> = Vec::new();
    let mut hops: usize = 0;
    let mut saw_symlink = false;

    while let Some(step) = pending.pop_front() {
        match step {
            PathStep::CurDir => {
                if current_is_non_dir {
                    return Err("cannot verify source path origin");
                }
            }
            PathStep::ParentDir => {
                if !missing_tail.is_empty() {
                    return Err(if saw_symlink {
                        "cannot resolve source symlink"
                    } else {
                        "cannot verify source path origin before `..`"
                    });
                }
                if current_is_non_dir {
                    return Err("cannot verify source path origin before `..`");
                }
                if current == canonical_root || !current.starts_with(&canonical_root) {
                    return Err(if saw_symlink {
                        "source symlink escapes the scan root"
                    } else {
                        "source path escapes the scan root"
                    });
                }
                current.pop();
                if !current.starts_with(&canonical_root) {
                    return Err(if saw_symlink {
                        "source symlink escapes the scan root"
                    } else {
                        "source path escapes the scan root"
                    });
                }
            }
            PathStep::Normal(part) => {
                if current_is_non_dir {
                    return Err("cannot verify source path origin");
                }
                if !missing_tail.is_empty() {
                    missing_tail.push(part);
                    continue;
                }
                let probe = current.join(&part);
                match fs::symlink_metadata(&probe) {
                    Ok(meta) if meta.is_symlink() => {
                        saw_symlink = true;
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return Err("cannot resolve source symlink");
                        }
                        let Ok(link_dest) = fs::read_link(&probe) else {
                            return Err("cannot resolve source symlink");
                        };
                        let is_rooted = link_dest.is_absolute()
                            || link_dest.components().any(|comp| {
                                matches!(comp, Component::Prefix(_) | Component::RootDir)
                            });
                        if !is_rooted {
                            let mut link_steps = Vec::new();
                            for comp in link_dest.components() {
                                match comp {
                                    Component::CurDir => link_steps.push(PathStep::CurDir),
                                    Component::ParentDir => link_steps.push(PathStep::ParentDir),
                                    Component::Normal(seg) => {
                                        link_steps.push(PathStep::Normal(seg.to_os_string()))
                                    }
                                    Component::Prefix(_) | Component::RootDir => {
                                        return Err("cannot resolve source symlink");
                                    }
                                }
                            }
                            for link_step in link_steps.into_iter().rev() {
                                pending.push_front(link_step);
                            }
                        } else {
                            let Some(resolved_dest) = link_target(&link_dest) else {
                                return Err("cannot resolve source symlink");
                            };
                            if !resolved_dest.starts_with(&canonical_root) {
                                return Err("source symlink escapes the scan root");
                            }
                            let Ok(rel_inside) = resolved_dest.strip_prefix(&canonical_root) else {
                                return Err("source symlink escapes the scan root");
                            };
                            current = canonical_root.clone();
                            current_is_non_dir = false;
                            let mut rel_steps = Vec::new();
                            for comp in rel_inside.components() {
                                if let Component::Normal(seg) = comp {
                                    rel_steps.push(PathStep::Normal(seg.to_os_string()));
                                }
                            }
                            for rel_step in rel_steps.into_iter().rev() {
                                pending.push_front(rel_step);
                            }
                        }
                    }
                    Ok(meta) => {
                        current = probe;
                        current_is_non_dir = !meta.is_dir();
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        missing_tail.push(part);
                    }
                    Err(_) => {
                        return Err("cannot verify source path origin");
                    }
                }
            }
        }
    }

    let Ok(rel_current) = current.strip_prefix(&canonical_root) else {
        return Err("source symlink escapes the scan root");
    };
    let mut final_rel = rel_current.to_path_buf();
    for part in missing_tail {
        final_rel.push(part);
    }
    Ok(final_rel)
}

pub(super) fn escaping_symlink_issue(root: &Path, relative: &Path) -> Option<&'static str> {
    verify_disk_relative_path(root, relative).err()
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
    file_depth: usize,
    mod_dir: &ModDir,
    check_includes: bool,
) -> Vec<(proc_macro2::Span, String)> {
    if is_test_only(&file.attrs) {
        return Vec::new();
    }
    let mut scan = EscapeScan {
        file_depth,
        mod_dir: mod_dir.clone(),
        check_includes,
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
        file_depth: 0,
        mod_dir: ModDir::for_owned_mod_dir(Path::new("")),
        check_includes: false,
        findings: Vec::new(),
        includes: Vec::new(),
    };
    scan.visit_file(file);
    scan.includes
}

struct EscapeScan {
    file_depth: usize,
    mod_dir: ModDir,
    check_includes: bool,
    findings: Vec<(proc_macro2::Span, String)>,
    includes: Vec<(proc_macro2::Span, String)>,
}

impl EscapeScan {
    fn check_literal(&mut self, value: &str, depth: usize, span: proc_macro2::Span) {
        if path_escapes_root(value, depth) {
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

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if is_test_only(&node.attrs) {
            return;
        }
        let mod_depth = self.mod_dir.lexical_depth();
        let path_attrs = path_attr_values(&node.attrs);
        let mut escaped = false;
        for (value, span) in &path_attrs {
            if path_escapes_root(value, mod_depth) {
                self.findings.push((
                    *span,
                    format!("source path `{value}` escapes the scan root"),
                ));
                escaped = true;
            }
        }
        if let Some((_, items)) = &node.content {
            let saved = self.mod_dir.clone();
            let inline_attr = (!escaped)
                .then(|| path_attrs.first().map(|(value, _)| value.as_str()))
                .flatten();
            self.mod_dir = saved.enter_inline(&node.ident.to_string(), inline_attr);
            for item in items {
                self.visit_item(item);
            }
            self.mod_dir = saved;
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
        let mod_depth = self.mod_dir.lexical_depth();
        let mut values = Vec::new();
        collect_path_meta(&node.meta, &mut values);
        for (value, span) in values {
            self.check_literal(&value, mod_depth, span);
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
            if self.check_includes {
                self.check_literal(&value, self.file_depth, lit.span());
            }
        }
    }
}
