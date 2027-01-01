// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Range;
use std::path::{Component, Path, PathBuf};

use syn::visit::{self, Visit};
use syn::{Expr, ImplItem, Item, Stmt, TraitItem, Visibility};

use super::RULE_ID;
use super::escape::{
    collect_escape_findings, escaping_symlink_issue, expr_attrs, impl_item_attrs, is_test_only,
    item_attrs, path_attr_values, path_escapes_root, stmt_attrs, trait_item_attrs,
};
use super::policy::LayerPolicy;
use super::uses::leaves_of;
use crate::check::report::Snapshot;
use crate::check::{CheckErrorKind, CheckReport, original_bytes};

pub(super) struct ParsedFile {
    pub(super) path: PathBuf,
    pub(super) text: String,
    pub(super) prefix: usize,
    pub(super) ast: syn::File,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EdgeSite {
    file_idx: usize,
    bytes: Range<usize>,
}

#[derive(Clone, Debug)]
struct UseRef {
    segments: Vec<String>,
    site: EdgeSite,
}

#[derive(Clone, Debug)]
struct PathRef {
    segments: Vec<String>,
    site: EdgeSite,
    mandatory: bool,
}

#[derive(Default)]
struct ModuleData {
    declared: BTreeSet<String>,
    local_aliases: BTreeMap<String, UseRef>,
    reexports: BTreeMap<String, Vec<UseRef>>,
    glob_reexports: Vec<UseRef>,
    references: Vec<PathRef>,
}

struct ExternalMod {
    child_module: String,
    ident: String,
    file_idx: usize,
    site: EdgeSite,
    path_attrs: Vec<(String, proc_macro2::Span)>,
}

type Adjacency = BTreeMap<String, BTreeMap<String, EdgeSite>>;

pub(super) fn analyze(
    root: Option<&Path>,
    parsed: &[ParsedFile],
    policy: &LayerPolicy,
    report: &mut CheckReport,
) {
    let snapshots: Vec<Snapshot<'_>> = parsed
        .iter()
        .map(|file| Snapshot::new(&file.text))
        .collect();
    let src_prefix = detect_src_prefix(parsed);

    let mut path_to_idx: BTreeMap<PathBuf, usize> = BTreeMap::new();
    for (idx, file) in parsed.iter().enumerate() {
        path_to_idx.insert(normalize_relative(&file.path), idx);
    }

    let mut modules: BTreeMap<String, ModuleData> = BTreeMap::new();
    let mut external_mods: Vec<ExternalMod> = Vec::new();

    for (idx, file) in parsed.iter().enumerate() {
        let depth = file
            .path
            .parent()
            .map_or(0, |parent| parent.components().count());
        for (span, message) in collect_escape_findings(&file.ast, depth) {
            report.record_for_rule(
                RULE_ID,
                &file.path,
                Some((&snapshots[idx], original_bytes(span, file.prefix))),
                Some(CheckErrorKind::Read),
                message,
            );
        }

        if is_test_only(&file.ast.attrs) {
            continue;
        }

        let module_name = module_name_for_path(&file.path, src_prefix);
        modules.entry(module_name.clone()).or_default();
        collect_module_items(
            &module_name,
            idx,
            file.prefix,
            &file.ast.items,
            &mut modules,
            &mut external_mods,
        );
    }

    resolve_external_mods(
        root,
        parsed,
        &snapshots,
        &path_to_idx,
        &external_mods,
        &mut modules,
        report,
    );

    check_required_modules(root, src_prefix, policy, &modules, report);

    let mut adjacency: Adjacency = BTreeMap::new();
    resolve_all_edges(parsed, &snapshots, &modules, &mut adjacency, report);
    check_layer_boundaries(parsed, &snapshots, policy, &adjacency, report);
}

fn detect_src_prefix(parsed: &[ParsedFile]) -> Option<&'static Path> {
    let has_src_root = parsed
        .iter()
        .any(|file| file.path == Path::new("src/lib.rs") || file.path == Path::new("src/main.rs"));
    if has_src_root
        || (!parsed.is_empty()
            && parsed
                .iter()
                .all(|file| file.path.starts_with(Path::new("src"))))
    {
        Some(Path::new("src"))
    } else {
        None
    }
}

fn normalize_relative(path: &Path) -> PathBuf {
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

fn module_name_for_path(path: &Path, src_prefix: Option<&Path>) -> String {
    let relative = src_prefix
        .and_then(|prefix| path.strip_prefix(prefix).ok())
        .unwrap_or(path);
    let stem = relative.file_stem().and_then(|name| name.to_str());
    let mut segments: Vec<String> = relative
        .parent()
        .into_iter()
        .flat_map(Path::components)
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    match stem {
        Some("lib" | "main") if segments.is_empty() => "crate".to_owned(),
        Some("mod") => {
            if segments.is_empty() {
                "crate".to_owned()
            } else {
                format!("crate::{}", segments.join("::"))
            }
        }
        Some(name) => {
            segments.push(name.to_owned());
            format!("crate::{}", segments.join("::"))
        }
        None => "crate".to_owned(),
    }
}

fn collect_module_items(
    module_name: &str,
    file_idx: usize,
    prefix: usize,
    items: &[Item],
    modules: &mut BTreeMap<String, ModuleData>,
    external_mods: &mut Vec<ExternalMod>,
) {
    for item in items {
        if is_test_only(item_attrs(item)) {
            continue;
        }
        if let Some(name) = declared_item_name(item) {
            modules
                .entry(module_name.to_owned())
                .or_default()
                .declared
                .insert(name);
        }
        match item {
            Item::Mod(item_mod) => {
                let child_module = format!("{module_name}::{}", item_mod.ident);
                if let Some((_, inline_items)) = &item_mod.content {
                    modules.entry(child_module.clone()).or_default();
                    collect_module_items(
                        &child_module,
                        file_idx,
                        prefix,
                        inline_items,
                        modules,
                        external_mods,
                    );
                } else {
                    external_mods.push(ExternalMod {
                        child_module,
                        ident: item_mod.ident.to_string(),
                        file_idx,
                        site: EdgeSite {
                            file_idx,
                            bytes: original_bytes(item_mod.ident.span(), prefix),
                        },
                        path_attrs: path_attr_values(&item_mod.attrs),
                    });
                }
            }
            Item::Use(item_use) => {
                let data = modules.entry(module_name.to_owned()).or_default();
                record_use_item(item_use, file_idx, prefix, true, data);
            }
            _ => {
                let data = modules.entry(module_name.to_owned()).or_default();
                let mut collector = PathCollector {
                    file_idx,
                    prefix,
                    data,
                };
                collector.visit_item(item);
            }
        }
    }
}

fn record_use_item(
    item_use: &syn::ItemUse,
    file_idx: usize,
    prefix: usize,
    module_level: bool,
    data: &mut ModuleData,
) {
    if item_use.leading_colon.is_some() {
        return;
    }
    let mut leaves = Vec::new();
    leaves_of(&item_use.tree, &[], &mut leaves);
    let site = EdgeSite {
        file_idx,
        bytes: original_bytes(item_use.use_token.span, prefix),
    };
    let is_reexport = module_level && !matches!(item_use.vis, Visibility::Inherited);
    for (alias, segments) in leaves {
        if segments.is_empty() {
            continue;
        }
        let mandatory = matches!(
            segments.first().map(String::as_str),
            Some("crate" | "self" | "super")
        );
        if is_reexport {
            let use_ref = UseRef {
                segments: segments.clone(),
                site: site.clone(),
            };
            if let Some(name) = alias.clone() {
                data.reexports.entry(name).or_default().push(use_ref);
            } else {
                data.glob_reexports.push(use_ref);
            }
        }
        if module_level && let Some(name) = alias {
            data.local_aliases.insert(
                name,
                UseRef {
                    segments: segments.clone(),
                    site: site.clone(),
                },
            );
        }
        data.references.push(PathRef {
            segments,
            site: site.clone(),
            mandatory,
        });
    }
}

struct PathCollector<'a> {
    file_idx: usize,
    prefix: usize,
    data: &'a mut ModuleData,
}

impl<'ast> Visit<'ast> for PathCollector<'_> {
    fn visit_item(&mut self, node: &'ast Item) {
        if is_test_only(item_attrs(node)) {
            return;
        }
        if matches!(node, Item::Mod(_)) {
            return;
        }
        visit::visit_item(self, node);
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

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        record_use_item(node, self.file_idx, self.prefix, false, self.data);
    }

    fn visit_item_extern_crate(&mut self, _: &'ast syn::ItemExternCrate) {}

    fn visit_attribute(&mut self, _: &'ast syn::Attribute) {}

    fn visit_path(&mut self, path: &'ast syn::Path) {
        if path.leading_colon.is_none()
            && path.segments.len() >= 2
            && let Some(first) = path.segments.first()
        {
            let segments: Vec<String> = path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect();
            let mandatory = matches!(
                segments.first().map(String::as_str),
                Some("crate" | "self" | "super")
            );
            self.data.references.push(PathRef {
                segments,
                site: EdgeSite {
                    file_idx: self.file_idx,
                    bytes: original_bytes(first.ident.span(), self.prefix),
                },
                mandatory,
            });
        }
        visit::visit_path(self, path);
    }
}

fn declared_item_name(item: &Item) -> Option<String> {
    match item {
        Item::Const(node) => Some(node.ident.to_string()),
        Item::Enum(node) => Some(node.ident.to_string()),
        Item::Fn(node) => Some(node.sig.ident.to_string()),
        Item::Macro(node) => node.ident.as_ref().map(ToString::to_string),
        Item::Mod(node) => Some(node.ident.to_string()),
        Item::Static(node) => Some(node.ident.to_string()),
        Item::Struct(node) => Some(node.ident.to_string()),
        Item::Trait(node) => Some(node.ident.to_string()),
        Item::TraitAlias(node) => Some(node.ident.to_string()),
        Item::Type(node) => Some(node.ident.to_string()),
        Item::Union(node) => Some(node.ident.to_string()),
        _ => None,
    }
}

fn resolve_external_mods(
    root: Option<&Path>,
    parsed: &[ParsedFile],
    snapshots: &[Snapshot<'_>],
    path_to_idx: &BTreeMap<PathBuf, usize>,
    external_mods: &[ExternalMod],
    modules: &mut BTreeMap<String, ModuleData>,
    report: &mut CheckReport,
) {
    for ext in external_mods {
        let host = &parsed[ext.file_idx];
        let base_dir = host.path.parent().unwrap_or_else(|| Path::new(""));
        let depth = base_dir.components().count();

        if !ext.path_attrs.is_empty() {
            for (raw_path, span) in &ext.path_attrs {
                if path_escapes_root(raw_path, depth) {
                    // Already recorded by collect_escape_findings.
                    continue;
                }
                let target = normalize_relative(&base_dir.join(raw_path.replace('\\', "/")));
                if let Some(root_dir) = root
                    && let Some(issue) = escaping_symlink_issue(root_dir, &target)
                {
                    report.record_for_rule(
                        RULE_ID,
                        &host.path,
                        Some((&snapshots[ext.file_idx], original_bytes(*span, host.prefix))),
                        Some(CheckErrorKind::Discovery),
                        format!("{issue}: {}", target.display()),
                    );
                    continue;
                }
                if let Some(&target_idx) = path_to_idx.get(&target) {
                    if !modules.contains_key(&ext.child_module) {
                        modules.entry(ext.child_module.clone()).or_default();
                        let mut nested = Vec::new();
                        collect_module_items(
                            &ext.child_module,
                            target_idx,
                            parsed[target_idx].prefix,
                            &parsed[target_idx].ast.items,
                            modules,
                            &mut nested,
                        );
                    }
                } else {
                    report.record_for_rule(
                        RULE_ID,
                        &host.path,
                        Some((&snapshots[ext.file_idx], original_bytes(*span, host.prefix))),
                        Some(CheckErrorKind::Discovery),
                        format!(
                            "missing required module `{}` at {}",
                            ext.child_module,
                            target.display()
                        ),
                    );
                }
            }
            continue;
        }

        let candidates = external_mod_candidates(&host.path, &ext.ident);
        if let Some(root_dir) = root
            && let Some((candidate, issue)) = candidates.iter().find_map(|candidate| {
                escaping_symlink_issue(root_dir, candidate).map(|issue| (candidate, issue))
            })
        {
            report.record_for_rule(
                RULE_ID,
                &host.path,
                Some((&snapshots[ext.file_idx], ext.site.bytes.clone())),
                Some(CheckErrorKind::Discovery),
                format!("{issue}: {}", candidate.display()),
            );
            continue;
        }

        let found = candidates
            .iter()
            .any(|candidate| path_to_idx.contains_key(candidate))
            || modules.contains_key(&ext.child_module);
        if !found {
            report.record_for_rule(
                RULE_ID,
                &host.path,
                Some((&snapshots[ext.file_idx], ext.site.bytes.clone())),
                Some(CheckErrorKind::Discovery),
                format!("missing required module `{}`", ext.child_module),
            );
        }
    }
}

fn external_mod_candidates(host_path: &Path, ident: &str) -> [PathBuf; 2] {
    let dir = host_path.parent().unwrap_or_else(|| Path::new(""));
    let stem = host_path.file_stem().and_then(|name| name.to_str());
    let search_dir = match stem {
        Some("lib" | "main" | "mod") => dir.to_path_buf(),
        Some(other) => dir.join(other),
        None => dir.to_path_buf(),
    };
    [
        normalize_relative(&search_dir.join(format!("{ident}.rs"))),
        normalize_relative(&search_dir.join(ident).join("mod.rs")),
    ]
}

fn check_required_modules(
    root: Option<&Path>,
    src_prefix: Option<&Path>,
    policy: &LayerPolicy,
    modules: &BTreeMap<String, ModuleData>,
    report: &mut CheckReport,
) {
    for required in policy.required_modules() {
        if modules.contains_key(required) {
            continue;
        }
        let mut reported_symlink = false;
        if let Some(root_dir) = root {
            for candidate in required_module_candidates(required, src_prefix) {
                if let Some(issue) = escaping_symlink_issue(root_dir, &candidate) {
                    report.record_for_rule(
                        RULE_ID,
                        &candidate,
                        None,
                        Some(CheckErrorKind::Discovery),
                        format!("{issue} for required module `{required}`"),
                    );
                    reported_symlink = true;
                    break;
                }
            }
        }
        if !reported_symlink {
            report.record_for_rule(
                RULE_ID,
                Path::new("."),
                None,
                Some(CheckErrorKind::Discovery),
                format!("missing required module `{required}`"),
            );
        }
    }
}

fn required_module_candidates(module: &str, src_prefix: Option<&Path>) -> Vec<PathBuf> {
    let mut base = src_prefix.map(Path::to_path_buf).unwrap_or_default();
    let tail = module.strip_prefix("crate::").unwrap_or("");
    if tail.is_empty() {
        return vec![base.join("lib.rs"), base.join("main.rs")];
    }
    for part in tail.split("::") {
        base.push(part);
    }
    vec![base.with_extension("rs"), base.join("mod.rs")]
}

fn resolve_all_edges(
    parsed: &[ParsedFile],
    snapshots: &[Snapshot<'_>],
    modules: &BTreeMap<String, ModuleData>,
    adjacency: &mut Adjacency,
    report: &mut CheckReport,
) {
    for (module_name, data) in modules {
        for reference in &data.references {
            let outcome = resolve_reference(module_name, reference, modules, adjacency);
            if outcome == ResolveOutcome::Unresolved && reference.mandatory {
                let file = &parsed[reference.site.file_idx];
                report.record_for_rule(
                    RULE_ID,
                    &file.path,
                    Some((
                        &snapshots[reference.site.file_idx],
                        reference.site.bytes.clone(),
                    )),
                    Some(CheckErrorKind::Discovery),
                    format!(
                        "unresolved module reference `{}`",
                        reference.segments.join("::")
                    ),
                );
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ResolveOutcome {
    Resolved,
    External,
    Unresolved,
}

fn resolve_reference(
    origin_module: &str,
    reference: &PathRef,
    modules: &BTreeMap<String, ModuleData>,
    adjacency: &mut Adjacency,
) -> ResolveOutcome {
    let Some((first, rest)) = reference.segments.split_first() else {
        return ResolveOutcome::External;
    };

    let mut queue: VecDeque<(String, Vec<String>, String, EdgeSite, bool)> = VecDeque::new();
    let mut visited: BTreeSet<(String, Vec<String>)> = BTreeSet::new();

    match first.as_str() {
        "crate" => {
            queue.push_back((
                "crate".to_owned(),
                rest.to_vec(),
                origin_module.to_owned(),
                reference.site.clone(),
                true,
            ));
        }
        "self" => {
            queue.push_back((
                origin_module.to_owned(),
                rest.to_vec(),
                origin_module.to_owned(),
                reference.site.clone(),
                true,
            ));
        }
        "super" => {
            let Some((parent, tail)) = climb_super(origin_module, &reference.segments) else {
                return ResolveOutcome::Unresolved;
            };
            queue.push_back((
                parent,
                tail,
                origin_module.to_owned(),
                reference.site.clone(),
                true,
            ));
        }
        _ => {
            if let Some(alias) = modules
                .get(origin_module)
                .and_then(|data| data.local_aliases.get(first))
            {
                let mut expanded = alias.segments.clone();
                expanded.extend_from_slice(rest);
                if let Some((start_mod, tail)) = anchor_in_module(origin_module, &expanded, modules)
                {
                    queue.push_back((
                        start_mod,
                        tail,
                        origin_module.to_owned(),
                        reference.site.clone(),
                        true,
                    ));
                } else {
                    return ResolveOutcome::External;
                }
            } else {
                let child = format!("{origin_module}::{first}");
                if modules.contains_key(&child) {
                    queue.push_back((
                        child,
                        rest.to_vec(),
                        origin_module.to_owned(),
                        reference.site.clone(),
                        true,
                    ));
                } else {
                    return ResolveOutcome::External;
                }
            }
        }
    }

    let mut any_resolved = false;
    let mut any_unresolved = false;

    while let Some((cur, remaining, edge_from, edge_site, mandatory)) = queue.pop_front() {
        if !visited.insert((cur.clone(), remaining.clone())) {
            any_resolved = true;
            continue;
        }

        if remaining.is_empty() {
            record_edge(adjacency, &edge_from, &cur, &edge_site);
            any_resolved = true;
            continue;
        }

        let next_seg = &remaining[0];
        let tail = &remaining[1..];
        let child = format!("{cur}::{next_seg}");
        if modules.contains_key(&child) {
            queue.push_back((child, tail.to_vec(), edge_from, edge_site, mandatory));
            continue;
        }

        let Some(cur_data) = modules.get(&cur) else {
            if mandatory {
                any_unresolved = true;
            }
            continue;
        };

        let mut followed_reexport = false;
        if let Some(reexports) = cur_data.reexports.get(next_seg) {
            record_edge(adjacency, &edge_from, &cur, &edge_site);
            for reexp in reexports {
                let mut combined = reexp.segments.clone();
                combined.extend_from_slice(tail);
                if let Some((start_mod, next_tail)) = anchor_in_module(&cur, &combined, modules) {
                    queue.push_back((start_mod, next_tail, cur.clone(), reexp.site.clone(), true));
                    followed_reexport = true;
                } else {
                    any_unresolved = true;
                }
            }
        }

        if followed_reexport {
            continue;
        }

        if cur == origin_module
            && let Some(alias) = cur_data.local_aliases.get(next_seg)
        {
            let mut combined = alias.segments.clone();
            combined.extend_from_slice(tail);
            if let Some((start_mod, next_tail)) = anchor_in_module(&cur, &combined, modules) {
                queue.push_back((start_mod, next_tail, edge_from, edge_site, mandatory));
                continue;
            }
        }

        if cur_data.declared.contains(next_seg) {
            record_edge(adjacency, &edge_from, &cur, &edge_site);
            any_resolved = true;
            continue;
        }

        if !cur_data.glob_reexports.is_empty() {
            record_edge(adjacency, &edge_from, &cur, &edge_site);
            for glob in &cur_data.glob_reexports {
                let mut combined = glob.segments.clone();
                combined.extend_from_slice(&remaining);
                if let Some((start_mod, next_tail)) = anchor_in_module(&cur, &combined, modules) {
                    queue.push_back((start_mod, next_tail, cur.clone(), glob.site.clone(), false));
                }
            }
            any_resolved = true;
            continue;
        }

        if mandatory {
            any_unresolved = true;
        }
    }

    if any_resolved {
        ResolveOutcome::Resolved
    } else if any_unresolved {
        ResolveOutcome::Unresolved
    } else {
        ResolveOutcome::External
    }
}

fn anchor_in_module(
    module: &str,
    segments: &[String],
    modules: &BTreeMap<String, ModuleData>,
) -> Option<(String, Vec<String>)> {
    let (first, rest) = segments.split_first()?;
    match first.as_str() {
        "crate" => Some(("crate".to_owned(), rest.to_vec())),
        "self" => Some((module.to_owned(), rest.to_vec())),
        "super" => climb_super(module, segments),
        _ => {
            let child = format!("{module}::{first}");
            if modules.contains_key(&child) {
                Some((child, rest.to_vec()))
            } else {
                None
            }
        }
    }
}

fn climb_super(module: &str, segments: &[String]) -> Option<(String, Vec<String>)> {
    let mut parts: Vec<&str> = module.split("::").collect();
    let mut index = 0;
    while segments.get(index).is_some_and(|seg| seg == "super") {
        if parts.len() <= 1 {
            return None;
        }
        parts.pop();
        index += 1;
    }
    Some((parts.join("::"), segments[index..].to_vec()))
}

fn record_edge(adjacency: &mut Adjacency, from: &str, to: &str, site: &EdgeSite) {
    if from == to {
        return;
    }
    adjacency
        .entry(from.to_owned())
        .or_default()
        .entry(to.to_owned())
        .or_insert_with(|| site.clone());
}

fn check_layer_boundaries(
    parsed: &[ParsedFile],
    snapshots: &[Snapshot<'_>],
    policy: &LayerPolicy,
    adjacency: &Adjacency,
    report: &mut CheckReport,
) {
    for start in adjacency.keys() {
        let Some(from_layer) = policy.layer_of(start) else {
            continue;
        };

        let mut queue: VecDeque<&str> = VecDeque::new();
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        let mut parent: BTreeMap<&str, (&str, &EdgeSite)> = BTreeMap::new();

        visited.insert(start.as_str());
        queue.push_back(start.as_str());

        while let Some(current) = queue.pop_front() {
            let Some(neighbors) = adjacency.get(current) else {
                continue;
            };
            for (next, site) in neighbors {
                if !visited.insert(next.as_str()) {
                    continue;
                }
                parent.insert(next.as_str(), (current, site));

                if let Some(to_layer) = policy.layer_of(next)
                    && to_layer != from_layer
                    && !policy.is_allowed(from_layer, to_layer)
                {
                    if !policy.is_exempt(start, next) {
                        let hops = reconstruct_path(start.as_str(), next.as_str(), &parent);
                        if let Some((_, _, first_site)) = hops.first() {
                            let file = &parsed[first_site.file_idx];
                            let chain = format_path_chain(&hops, parsed, snapshots);
                            report.record_for_rule(
                                RULE_ID,
                                &file.path,
                                Some((
                                    &snapshots[first_site.file_idx],
                                    first_site.bytes.clone(),
                                )),
                                None,
                                format!(
                                    "forbidden layer dependency `{from_layer}` -> `{to_layer}`: {chain}"
                                ),
                            );
                        }
                    }
                    // Stop expanding past a forbidden layer boundary (whether flagged or exempt).
                    continue;
                }

                queue.push_back(next.as_str());
            }
        }
    }
}

fn reconstruct_path<'a>(
    start: &'a str,
    target: &'a str,
    parent: &BTreeMap<&'a str, (&'a str, &'a EdgeSite)>,
) -> Vec<(&'a str, &'a str, &'a EdgeSite)> {
    let mut hops = Vec::new();
    let mut cursor = target;
    while cursor != start {
        let Some(&(prev, site)) = parent.get(cursor) else {
            break;
        };
        hops.push((prev, cursor, site));
        cursor = prev;
    }
    hops.reverse();
    hops
}

fn format_path_chain(
    hops: &[(&str, &str, &EdgeSite)],
    parsed: &[ParsedFile],
    snapshots: &[Snapshot<'_>],
) -> String {
    let mut out = String::new();
    for (index, (from, to, site)) in hops.iter().enumerate() {
        if index == 0 {
            out.push_str(from);
        }
        let path = wire_path(&parsed[site.file_idx].path);
        let loc = match snapshots[site.file_idx].position(site.bytes.start) {
            Some((line, col)) => format!("{path}:{line}:{col}"),
            None => path,
        };
        out.push_str(&format!(" ({loc}) -> {to}"));
    }
    out
}

fn wire_path(path: &Path) -> String {
    path.components()
        .map(|part| part.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}
