// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Range;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use syn::visit::{self, Visit};
use syn::{Expr, ImplItem, Item, Stmt, TraitItem, Visibility};

use super::RULE_ID;
use super::escape::{
    ModDir, collect_escape_findings, collect_include_paths, escaping_symlink_issue, expr_attrs,
    impl_item_attrs, is_test_only, item_attrs, normalize_relative, path_attr_values,
    path_escapes_root, stmt_attrs, trait_item_attrs, verify_relative_path, wire_path,
};
use super::policy::LayerPolicy;
use super::uses::leaves_of;
use crate::check::report::Snapshot;
use crate::check::{CheckErrorKind, CheckReport, original_bytes};

pub(super) struct ParsedFile {
    pub(super) path: PathBuf,
    pub(super) root: Option<PathBuf>,
    pub(super) root_relative: PathBuf,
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

#[derive(Clone, Debug, Default)]
struct BlockScope {
    aliases: BTreeMap<String, Vec<String>>,
    local_modules: BTreeMap<String, String>,
    shadowed_non_aliases: BTreeSet<String>,
}

impl BlockScope {
    fn is_empty(&self) -> bool {
        self.aliases.is_empty()
            && self.local_modules.is_empty()
            && self.shadowed_non_aliases.is_empty()
    }
}

#[derive(Clone, Debug)]
struct PathRef {
    segments: Vec<String>,
    site: EdgeSite,
    lexical_scopes: Vec<Arc<BlockScope>>,
    self_binding: Option<(usize, String)>,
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
    parent_mod_dir: ModDir,
    child_module: String,
    ident: String,
    file_idx: usize,
    ancestors: BTreeSet<usize>,
    site: EdgeSite,
    path_attrs: Vec<(String, proc_macro2::Span)>,
}

struct WorkItem {
    file_idx: usize,
    module_name: String,
    mod_dir: ModDir,
    ancestors: BTreeSet<usize>,
}

struct WalkState {
    modules: BTreeMap<String, ModuleData>,
    reached_files: BTreeSet<usize>,
    visited_bindings: BTreeSet<(usize, String)>,
    checked_include_files: BTreeSet<usize>,
    checked_escapes: BTreeSet<(usize, ModDir)>,
    next_block_mod_id: usize,
}

type Adjacency = BTreeMap<String, BTreeMap<String, EdgeSite>>;
type Hop = (String, String, EdgeSite);
type ResolvedChains = BTreeMap<String, BTreeMap<String, Vec<Hop>>>;

pub(super) fn analyze(
    roots: &[PathBuf],
    parsed: &[ParsedFile],
    policy: &LayerPolicy,
    report: &mut CheckReport,
) {
    let snapshots: Vec<Snapshot<'_>> = parsed
        .iter()
        .map(|file| Snapshot::new(&file.text))
        .collect();

    let mut root_groups: BTreeMap<Option<&Path>, Vec<usize>> = BTreeMap::new();
    for root in roots {
        root_groups.entry(Some(root.as_path())).or_default();
    }
    if roots.is_empty() && parsed.is_empty() {
        root_groups.entry(None).or_default();
    }
    for (idx, file) in parsed.iter().enumerate() {
        root_groups
            .entry(file.root.as_deref())
            .or_default()
            .push(idx);
    }

    let multi_root = root_groups.len() > 1;
    for (group_root, indices) in root_groups {
        analyze_root_group(
            group_root, &indices, multi_root, parsed, &snapshots, policy, report,
        );
    }
}

fn analyze_root_group(
    group_root: Option<&Path>,
    indices: &[usize],
    multi_root: bool,
    parsed: &[ParsedFile],
    snapshots: &[Snapshot<'_>],
    policy: &LayerPolicy,
    report: &mut CheckReport,
) {
    let src_prefix = detect_src_prefix(indices, parsed);

    let mut path_to_idx: BTreeMap<PathBuf, usize> = BTreeMap::new();
    let mut known_dirs: BTreeSet<PathBuf> = BTreeSet::from([PathBuf::new()]);
    for &idx in indices {
        let norm_rel = normalize_relative(&parsed[idx].root_relative);
        let mut cursor = norm_rel.parent();
        while let Some(dir) = cursor {
            known_dirs.insert(dir.to_path_buf());
            if dir.as_os_str().is_empty() {
                break;
            }
            cursor = dir.parent();
        }
        path_to_idx.insert(norm_rel, idx);
    }

    // First pass: collect external modules declared exclusively under #[cfg(test)] so their
    // backing files (for example `src/domain/tests.rs`) are excluded from production analysis.
    let mut test_only_modules: BTreeSet<String> = BTreeSet::new();
    let mut test_only_paths: BTreeSet<PathBuf> = BTreeSet::new();
    for &idx in indices {
        let file = &parsed[idx];
        if is_test_only(&file.ast.attrs) {
            continue;
        }
        let norm_rel = normalize_relative(&file.root_relative);
        let module_name = module_name_for_path(&norm_rel, src_prefix);
        let mod_dir = ModDir::for_file_by_path(&norm_rel, src_prefix);
        collect_test_only_mods(
            &module_name,
            &mod_dir,
            &file.ast.items,
            &mut test_only_modules,
            &mut test_only_paths,
        );
    }

    let mut state = WalkState {
        modules: BTreeMap::new(),
        reached_files: BTreeSet::new(),
        visited_bindings: BTreeSet::new(),
        checked_include_files: BTreeSet::new(),
        checked_escapes: BTreeSet::new(),
        next_block_mod_id: 0,
    };
    let mut queue: VecDeque<WorkItem> = VecDeque::new();

    // Seed crate roots first so explicit `#[path]` declarations claim their backing files under
    // their true Rust module paths before fallback scanning of unlinked files.
    for &idx in indices {
        if is_file_excluded(
            idx,
            parsed,
            src_prefix,
            &test_only_modules,
            &test_only_paths,
        ) {
            continue;
        }
        let norm_rel = normalize_relative(&parsed[idx].root_relative);
        let module_name = module_name_for_path(&norm_rel, src_prefix);
        if module_name == "crate" && state.visited_bindings.insert((idx, module_name.clone())) {
            queue.push_back(WorkItem {
                file_idx: idx,
                module_name,
                mod_dir: ModDir::for_file_by_path(&norm_rel, src_prefix),
                ancestors: BTreeSet::from([idx]),
            });
        }
    }

    drain_worklist(
        group_root,
        parsed,
        snapshots,
        &path_to_idx,
        &known_dirs,
        &mut queue,
        &mut state,
        &mut test_only_modules,
        &mut test_only_paths,
        report,
    );

    // Fallback pass for partial/unlinked source sets (such as standalone snippets without
    // `src/lib.rs` or unreferenced auxiliary files), ordered shallowest and `mod.rs` first.
    let mut fallback_indices: Vec<usize> = indices
        .iter()
        .copied()
        .filter(|&idx| {
            !state.reached_files.contains(&idx)
                && !is_file_excluded(
                    idx,
                    parsed,
                    src_prefix,
                    &test_only_modules,
                    &test_only_paths,
                )
        })
        .collect();
    fallback_indices.sort_by_key(|&idx| {
        let norm_rel = normalize_relative(&parsed[idx].root_relative);
        let depth = norm_rel
            .parent()
            .map_or(0, |parent| parent.components().count());
        let not_mod_rs = norm_rel.file_stem().and_then(|s| s.to_str()) != Some("mod");
        (depth, not_mod_rs, idx)
    });

    for idx in fallback_indices {
        if state.reached_files.contains(&idx)
            || is_file_excluded(
                idx,
                parsed,
                src_prefix,
                &test_only_modules,
                &test_only_paths,
            )
        {
            continue;
        }
        let norm_rel = normalize_relative(&parsed[idx].root_relative);
        let module_name = module_name_for_path(&norm_rel, src_prefix);
        if state.visited_bindings.insert((idx, module_name.clone())) {
            queue.push_back(WorkItem {
                file_idx: idx,
                module_name,
                mod_dir: ModDir::for_file_by_path(&norm_rel, src_prefix),
                ancestors: BTreeSet::from([idx]),
            });
            drain_worklist(
                group_root,
                parsed,
                snapshots,
                &path_to_idx,
                &known_dirs,
                &mut queue,
                &mut state,
                &mut test_only_modules,
                &mut test_only_paths,
                report,
            );
        }
    }

    let root_display = derive_group_display_label(group_root, indices, multi_root, parsed);
    check_required_modules(
        group_root,
        &root_display,
        src_prefix,
        policy,
        &state.modules,
        report,
    );

    let mut adjacency: Adjacency = BTreeMap::new();
    let mut resolved_chains: ResolvedChains = BTreeMap::new();
    resolve_all_edges(
        parsed,
        snapshots,
        &state.modules,
        &mut adjacency,
        &mut resolved_chains,
        report,
    );
    check_layer_boundaries(
        parsed,
        snapshots,
        policy,
        &adjacency,
        &resolved_chains,
        report,
    );
}

fn derive_group_display_label(
    group_root: Option<&Path>,
    indices: &[usize],
    multi_root: bool,
    parsed: &[ParsedFile],
) -> PathBuf {
    if !multi_root {
        return PathBuf::from(".");
    }
    if let Some(&first_idx) = indices.first() {
        let file = &parsed[first_idx];
        let full: Vec<_> = file.path.components().collect();
        let norm_rel = normalize_relative(&file.root_relative);
        let rel: Vec<_> = norm_rel.components().collect();
        if full.len() > rel.len() && full[full.len() - rel.len()..] == rel[..] {
            let mut prefix = PathBuf::new();
            for part in &full[..full.len() - rel.len()] {
                prefix.push(part.as_os_str());
            }
            if !prefix.as_os_str().is_empty() {
                return prefix;
            }
        }
    }
    group_root.map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

fn is_file_excluded(
    idx: usize,
    parsed: &[ParsedFile],
    src_prefix: Option<&Path>,
    test_only_modules: &BTreeSet<String>,
    test_only_paths: &BTreeSet<PathBuf>,
) -> bool {
    let file = &parsed[idx];
    let norm_rel = normalize_relative(&file.root_relative);
    let module_name = module_name_for_path(&norm_rel, src_prefix);
    is_test_only(&file.ast.attrs)
        || is_excluded_test_module(&module_name, test_only_modules)
        || test_only_paths.contains(&norm_rel)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper threading read-only analysis inputs and worklist state"
)]
fn drain_worklist(
    root: Option<&Path>,
    parsed: &[ParsedFile],
    snapshots: &[Snapshot<'_>],
    path_to_idx: &BTreeMap<PathBuf, usize>,
    known_dirs: &BTreeSet<PathBuf>,
    queue: &mut VecDeque<WorkItem>,
    state: &mut WalkState,
    test_only_modules: &mut BTreeSet<String>,
    test_only_paths: &mut BTreeSet<PathBuf>,
    report: &mut CheckReport,
) {
    while let Some(item) = queue.pop_front() {
        state.reached_files.insert(item.file_idx);
        let file = &parsed[item.file_idx];
        collect_test_only_mods(
            &item.module_name,
            &item.mod_dir,
            &file.ast.items,
            test_only_modules,
            test_only_paths,
        );

        let norm_rel = normalize_relative(&file.root_relative);
        let rel_base_dir = norm_rel.parent().unwrap_or_else(|| Path::new(""));
        let file_depth = rel_base_dir.components().count();
        let first_include_check = state.checked_include_files.insert(item.file_idx);

        if state
            .checked_escapes
            .insert((item.file_idx, item.mod_dir.clone()))
        {
            for (span, message) in
                collect_escape_findings(&file.ast, file_depth, &item.mod_dir, first_include_check)
            {
                report.record_for_rule(
                    RULE_ID,
                    &file.path,
                    Some((&snapshots[item.file_idx], original_bytes(span, file.prefix))),
                    Some(CheckErrorKind::Read),
                    message,
                );
            }
        }

        if first_include_check {
            let root_dir = file.root.as_deref().or(root);
            for (span, raw_path) in collect_include_paths(&file.ast) {
                if path_escapes_root(&raw_path, file_depth) {
                    continue;
                }
                let raw_target = rel_base_dir.join(raw_path.replace('\\', "/"));
                if let Err(issue) = verify_relative_path(root_dir, known_dirs, &raw_target) {
                    report.record_for_rule(
                        RULE_ID,
                        &file.path,
                        Some((&snapshots[item.file_idx], original_bytes(span, file.prefix))),
                        Some(CheckErrorKind::Discovery),
                        format!("{issue}: {}", wire_path(&raw_target)),
                    );
                }
            }
        }

        state.modules.entry(item.module_name.clone()).or_default();
        let mut external_mods = Vec::new();
        collect_module_items(
            &item.module_name,
            &item.mod_dir,
            item.file_idx,
            &item.ancestors,
            file.prefix,
            &file.ast.items,
            &mut state.modules,
            &mut external_mods,
            &mut state.next_block_mod_id,
        );
        resolve_external_mods(
            root,
            parsed,
            snapshots,
            path_to_idx,
            known_dirs,
            &external_mods,
            queue,
            state,
            report,
        );
    }
}

fn collect_test_only_mods(
    module_name: &str,
    mod_dir: &ModDir,
    items: &[Item],
    test_only_modules: &mut BTreeSet<String>,
    test_only_paths: &mut BTreeSet<PathBuf>,
) {
    for item in items {
        let Item::Mod(item_mod) = item else {
            continue;
        };
        let ident = item_mod.ident.to_string();
        let child_module = format!("{module_name}::{ident}");
        let path_attrs = path_attr_values(&item_mod.attrs);
        let mod_depth = mod_dir.lexical_depth();
        if is_test_only(&item_mod.attrs) {
            if item_mod.content.is_none() {
                test_only_modules.insert(child_module);
                if path_attrs.is_empty() {
                    let search_dir = mod_dir.child_search_dir();
                    test_only_paths
                        .insert(normalize_relative(&search_dir.join(format!("{ident}.rs"))));
                    test_only_paths
                        .insert(normalize_relative(&search_dir.join(&ident).join("mod.rs")));
                } else {
                    for (raw_path, _) in path_attrs {
                        if !path_escapes_root(&raw_path, mod_depth) {
                            test_only_paths.insert(normalize_relative(
                                &mod_dir.path_attr_base().join(raw_path.replace('\\', "/")),
                            ));
                        }
                    }
                }
            }
        } else if let Some((_, inline_items)) = &item_mod.content {
            let inline_attr = path_attrs
                .first()
                .map(|(value, _)| value.as_str())
                .filter(|value| !path_escapes_root(value, mod_depth));
            let child_dir = mod_dir.enter_inline(&ident, inline_attr);
            collect_test_only_mods(
                &child_module,
                &child_dir,
                inline_items,
                test_only_modules,
                test_only_paths,
            );
        }
    }
}

fn is_excluded_test_module(module_name: &str, test_only_modules: &BTreeSet<String>) -> bool {
    test_only_modules.iter().any(|excluded| {
        module_name == excluded
            || module_name
                .strip_prefix(excluded.as_str())
                .is_some_and(|tail| tail.starts_with("::"))
    })
}

fn detect_src_prefix(indices: &[usize], parsed: &[ParsedFile]) -> Option<&'static Path> {
    let src_lib = Path::new("src").join("lib.rs");
    let src_main = Path::new("src").join("main.rs");
    let has_src_root = indices.iter().any(|&idx| {
        let norm = normalize_relative(&parsed[idx].root_relative);
        norm == src_lib || norm == src_main
    });
    if has_src_root
        || (!indices.is_empty()
            && indices.iter().all(|&idx| {
                normalize_relative(&parsed[idx].root_relative).starts_with(Path::new("src"))
            }))
    {
        Some(Path::new("src"))
    } else {
        None
    }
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

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper threading module directory ownership and ancestor cycle state"
)]
fn collect_module_items(
    module_name: &str,
    mod_dir: &ModDir,
    file_idx: usize,
    ancestors: &BTreeSet<usize>,
    prefix: usize,
    items: &[Item],
    modules: &mut BTreeMap<String, ModuleData>,
    external_mods: &mut Vec<ExternalMod>,
    next_block_mod_id: &mut usize,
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
                let ident = item_mod.ident.to_string();
                let child_module = format!("{module_name}::{ident}");
                register_item_mod(
                    item_mod,
                    &child_module,
                    mod_dir,
                    file_idx,
                    ancestors,
                    prefix,
                    modules,
                    external_mods,
                    next_block_mod_id,
                );
            }
            Item::Use(item_use) => {
                let data = modules.entry(module_name.to_owned()).or_default();
                record_use_item(item_use, file_idx, prefix, true, &[], data);
            }
            _ => {
                modules.entry(module_name.to_owned()).or_default();
                let mut collector = PathCollector {
                    module_name,
                    mod_dir: mod_dir.clone(),
                    ancestors,
                    file_idx,
                    prefix,
                    modules,
                    external_mods,
                    next_block_mod_id,
                    lexical_scopes: Vec::new(),
                };
                collector.visit_item(item);
            }
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper registering inline and external module items across module and block scopes"
)]
fn register_item_mod(
    item_mod: &syn::ItemMod,
    child_module: &str,
    mod_dir: &ModDir,
    file_idx: usize,
    ancestors: &BTreeSet<usize>,
    prefix: usize,
    modules: &mut BTreeMap<String, ModuleData>,
    external_mods: &mut Vec<ExternalMod>,
    next_block_mod_id: &mut usize,
) {
    let ident = item_mod.ident.to_string();
    let path_attrs = path_attr_values(&item_mod.attrs);
    if let Some((_, inline_items)) = &item_mod.content {
        let mod_depth = mod_dir.lexical_depth();
        let escaped = path_attrs
            .iter()
            .any(|(value, _)| path_escapes_root(value, mod_depth));
        modules.entry(child_module.to_owned()).or_default();
        if !escaped {
            let inline_attr = path_attrs.first().map(|(value, _)| value.as_str());
            let child_dir = mod_dir.enter_inline(&ident, inline_attr);
            collect_module_items(
                child_module,
                &child_dir,
                file_idx,
                ancestors,
                prefix,
                inline_items,
                modules,
                external_mods,
                next_block_mod_id,
            );
        }
    } else {
        external_mods.push(ExternalMod {
            parent_mod_dir: mod_dir.clone(),
            child_module: child_module.to_owned(),
            ident,
            file_idx,
            ancestors: ancestors.clone(),
            site: EdgeSite {
                file_idx,
                bytes: original_bytes(item_mod.ident.span(), prefix),
            },
            path_attrs,
        });
    }
}

fn record_use_item(
    item_use: &syn::ItemUse,
    file_idx: usize,
    prefix: usize,
    module_level: bool,
    lexical_scopes: &[Arc<BlockScope>],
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
        let self_binding = if module_level || lexical_scopes.is_empty() {
            None
        } else {
            alias
                .as_ref()
                .map(|name| (lexical_scopes.len(), name.clone()))
        };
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
            lexical_scopes: lexical_scopes.to_vec(),
            self_binding,
        });
    }
}

fn collect_block_scope<'ast>(
    block: &'ast syn::Block,
    module_name: &str,
    next_block_mod_id: &mut usize,
) -> (BlockScope, Vec<(&'ast syn::ItemMod, String)>) {
    let mut scope = BlockScope::default();
    let mut block_mods = Vec::new();
    for stmt in &block.stmts {
        if is_test_only(stmt_attrs(stmt)) {
            continue;
        }
        let Stmt::Item(item) = stmt else {
            continue;
        };
        match item {
            Item::Use(item_use) if item_use.leading_colon.is_none() => {
                let mut leaves = Vec::new();
                leaves_of(&item_use.tree, &[], &mut leaves);
                for (alias, segments) in leaves {
                    if !segments.is_empty()
                        && let Some(name) = alias
                    {
                        scope.shadowed_non_aliases.remove(&name);
                        scope.local_modules.remove(&name);
                        scope.aliases.insert(name, segments);
                    }
                }
            }
            Item::Mod(node) => {
                let ident = node.ident.to_string();
                let id = *next_block_mod_id;
                *next_block_mod_id += 1;
                let child_module = format!("{module_name}::{ident}#{id}");
                scope.shadowed_non_aliases.remove(&ident);
                scope.aliases.remove(&ident);
                scope.local_modules.insert(ident, child_module.clone());
                block_mods.push((node, child_module));
            }
            Item::Enum(node) => record_type_shadow(&mut scope, &node.ident.to_string()),
            Item::Struct(node) => record_type_shadow(&mut scope, &node.ident.to_string()),
            Item::Trait(node) => record_type_shadow(&mut scope, &node.ident.to_string()),
            Item::TraitAlias(node) => record_type_shadow(&mut scope, &node.ident.to_string()),
            Item::Type(node) => record_type_shadow(&mut scope, &node.ident.to_string()),
            Item::Union(node) => record_type_shadow(&mut scope, &node.ident.to_string()),
            _ => {}
        }
    }
    (scope, block_mods)
}

fn record_type_shadow(scope: &mut BlockScope, name: &str) {
    if !scope.aliases.contains_key(name) && !scope.local_modules.contains_key(name) {
        scope.shadowed_non_aliases.insert(name.to_owned());
    }
}

struct PathCollector<'a> {
    module_name: &'a str,
    mod_dir: ModDir,
    ancestors: &'a BTreeSet<usize>,
    file_idx: usize,
    prefix: usize,
    modules: &'a mut BTreeMap<String, ModuleData>,
    external_mods: &'a mut Vec<ExternalMod>,
    next_block_mod_id: &'a mut usize,
    lexical_scopes: Vec<Arc<BlockScope>>,
}

impl<'ast> Visit<'ast> for PathCollector<'_> {
    fn visit_block(&mut self, node: &'ast syn::Block) {
        let saved_mod_dir = self.mod_dir.clone();
        self.mod_dir = saved_mod_dir.enter_block();
        let (scope, block_mods) =
            collect_block_scope(node, self.module_name, self.next_block_mod_id);
        for (item_mod, child_module) in block_mods {
            register_item_mod(
                item_mod,
                &child_module,
                &self.mod_dir,
                self.file_idx,
                self.ancestors,
                self.prefix,
                self.modules,
                self.external_mods,
                self.next_block_mod_id,
            );
        }
        if scope.is_empty() {
            visit::visit_block(self, node);
        } else {
            self.lexical_scopes.push(Arc::new(scope));
            visit::visit_block(self, node);
            self.lexical_scopes.pop();
        }
        self.mod_dir = saved_mod_dir;
    }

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
        let data = self.modules.entry(self.module_name.to_owned()).or_default();
        record_use_item(
            node,
            self.file_idx,
            self.prefix,
            false,
            &self.lexical_scopes,
            data,
        );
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
            self.modules
                .entry(self.module_name.to_owned())
                .or_default()
                .references
                .push(PathRef {
                    segments,
                    site: EdgeSite {
                        file_idx: self.file_idx,
                        bytes: original_bytes(first.ident.span(), self.prefix),
                    },
                    lexical_scopes: self.lexical_scopes.clone(),
                    self_binding: None,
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

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper threading read-only analysis inputs and worklist state"
)]
fn resolve_external_mods(
    root: Option<&Path>,
    parsed: &[ParsedFile],
    snapshots: &[Snapshot<'_>],
    path_to_idx: &BTreeMap<PathBuf, usize>,
    known_dirs: &BTreeSet<PathBuf>,
    external_mods: &[ExternalMod],
    queue: &mut VecDeque<WorkItem>,
    state: &mut WalkState,
    report: &mut CheckReport,
) {
    for ext in external_mods {
        let host = &parsed[ext.file_idx];
        let file_root = host.root.as_deref().or(root);

        if !ext.path_attrs.is_empty() {
            let base_dir = ext.parent_mod_dir.path_attr_base();
            let depth = ext.parent_mod_dir.lexical_depth();
            for (raw_path, span) in &ext.path_attrs {
                if path_escapes_root(raw_path, depth) {
                    // Already recorded by collect_escape_findings.
                    continue;
                }
                let raw_target = base_dir.join(raw_path.replace('\\', "/"));
                let target = match verify_relative_path(file_root, known_dirs, &raw_target) {
                    Ok(verified) => verified,
                    Err(issue) => {
                        report.record_for_rule(
                            RULE_ID,
                            &host.path,
                            Some((&snapshots[ext.file_idx], original_bytes(*span, host.prefix))),
                            Some(CheckErrorKind::Discovery),
                            format!("{issue}: {}", wire_path(&raw_target)),
                        );
                        continue;
                    }
                };
                if let Some(&target_idx) = path_to_idx.get(&target) {
                    state.reached_files.insert(target_idx);
                    state.modules.entry(ext.child_module.clone()).or_default();
                    if !is_test_only(&parsed[target_idx].ast.attrs)
                        && !ext.ancestors.contains(&target_idx)
                        && state
                            .visited_bindings
                            .insert((target_idx, ext.child_module.clone()))
                    {
                        let mut next_ancestors = ext.ancestors.clone();
                        next_ancestors.insert(target_idx);
                        queue.push_back(WorkItem {
                            file_idx: target_idx,
                            module_name: ext.child_module.clone(),
                            mod_dir: ModDir::for_pathed_file(&target),
                            ancestors: next_ancestors,
                        });
                    }
                } else {
                    report.record_for_rule(
                        RULE_ID,
                        &host.path,
                        Some((&snapshots[ext.file_idx], original_bytes(*span, host.prefix))),
                        Some(CheckErrorKind::Discovery),
                        format!(
                            "missing required module `{}` at {}",
                            display_module_name(&ext.child_module),
                            wire_path(&target)
                        ),
                    );
                }
            }
            continue;
        }

        if !ext.parent_mod_dir.can_load_unpathed_mod() {
            report.record_for_rule(
                RULE_ID,
                &host.path,
                Some((&snapshots[ext.file_idx], ext.site.bytes.clone())),
                Some(CheckErrorKind::Discovery),
                format!(
                    "cannot declare file module `{}` inside a block without `#[path]`",
                    ext.ident
                ),
            );
            continue;
        }

        let search_dir = ext.parent_mod_dir.child_search_dir();
        let raw_file_candidate = search_dir.join(format!("{}.rs", ext.ident));
        let raw_mod_dir = search_dir.join(&ext.ident);
        let raw_mod_candidate = raw_mod_dir.join("mod.rs");

        let verified_file_cand =
            match verify_relative_path(file_root, known_dirs, &raw_file_candidate) {
                Ok(verified) => verified,
                Err(issue) => {
                    report.record_for_rule(
                        RULE_ID,
                        &host.path,
                        Some((&snapshots[ext.file_idx], ext.site.bytes.clone())),
                        Some(CheckErrorKind::Discovery),
                        format!("{issue}: {}", wire_path(&raw_file_candidate)),
                    );
                    continue;
                }
            };
        let verified_mod_cand =
            match verify_relative_path(file_root, known_dirs, &raw_mod_candidate) {
                Ok(verified) => verified,
                Err(issue) => {
                    report.record_for_rule(
                        RULE_ID,
                        &host.path,
                        Some((&snapshots[ext.file_idx], ext.site.bytes.clone())),
                        Some(CheckErrorKind::Discovery),
                        format!("{issue}: {}", wire_path(&raw_mod_candidate)),
                    );
                    continue;
                }
            };
        let verified_search_dir = verified_file_cand
            .parent()
            .unwrap_or_else(|| Path::new(""))
            .to_path_buf();
        let verified_mod_dir = verified_mod_cand
            .parent()
            .unwrap_or_else(|| Path::new(""))
            .to_path_buf();

        let candidates = [
            (
                verified_file_cand,
                ModDir::for_unowned_mod_file(&verified_search_dir, &ext.ident),
            ),
            (
                verified_mod_cand,
                ModDir::for_owned_mod_dir(&verified_mod_dir),
            ),
        ];

        let mut found = false;
        for (candidate, child_mod_dir) in &candidates {
            if let Some(&target_idx) = path_to_idx.get(candidate) {
                found = true;
                state.reached_files.insert(target_idx);
                state.modules.entry(ext.child_module.clone()).or_default();
                if !is_test_only(&parsed[target_idx].ast.attrs)
                    && !ext.ancestors.contains(&target_idx)
                    && state
                        .visited_bindings
                        .insert((target_idx, ext.child_module.clone()))
                {
                    let mut next_ancestors = ext.ancestors.clone();
                    next_ancestors.insert(target_idx);
                    queue.push_back(WorkItem {
                        file_idx: target_idx,
                        module_name: ext.child_module.clone(),
                        mod_dir: child_mod_dir.clone(),
                        ancestors: next_ancestors,
                    });
                }
            }
        }
        if !found && !state.modules.contains_key(&ext.child_module) {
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

fn check_required_modules(
    root: Option<&Path>,
    root_display: &Path,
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
                    let display_candidate = if root_display == Path::new(".") {
                        candidate.clone()
                    } else {
                        root_display.join(&candidate)
                    };
                    report.record_for_rule(
                        RULE_ID,
                        &display_candidate,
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
                root_display,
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
    resolved_chains: &mut ResolvedChains,
    report: &mut CheckReport,
) {
    for (module_name, data) in modules {
        for reference in &data.references {
            let outcome =
                resolve_reference(module_name, reference, modules, adjacency, resolved_chains);
            if outcome == ResolveOutcome::Unresolved {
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

struct ResolveStep {
    cur: String,
    remaining: Vec<String>,
    edge_from: String,
    edge_site: EdgeSite,
    hops: Vec<Hop>,
    mandatory: bool,
}

fn resolve_reference(
    origin_module: &str,
    reference: &PathRef,
    modules: &BTreeMap<String, ModuleData>,
    adjacency: &mut Adjacency,
    resolved_chains: &mut ResolvedChains,
) -> ResolveOutcome {
    if reference.segments.is_empty() {
        return ResolveOutcome::External;
    }

    let mut queue: VecDeque<ResolveStep> = VecDeque::new();
    let mut visited: BTreeSet<(String, Vec<String>)> = BTreeSet::new();
    let mut expanded_reexports: BTreeSet<(String, String)> = BTreeSet::new();
    let mut expanded_aliases: BTreeSet<(String, String)> = BTreeSet::new();
    let mut expanded_globs: BTreeSet<(String, usize)> = BTreeSet::new();

    match anchor_in_module(
        origin_module,
        &reference.segments,
        &reference.lexical_scopes,
        reference.self_binding.as_ref(),
        modules,
    ) {
        AnchorResult::Anchored(start_mod, tail) => {
            queue.push_back(ResolveStep {
                cur: start_mod,
                remaining: tail,
                edge_from: origin_module.to_owned(),
                edge_site: reference.site.clone(),
                hops: Vec::new(),
                mandatory: true,
            });
        }
        AnchorResult::Unresolved => return ResolveOutcome::Unresolved,
        AnchorResult::External => return ResolveOutcome::External,
    }

    let mut any_resolved = false;
    let mut any_unresolved = false;
    let mut hit_cycle = false;

    while let Some(step) = queue.pop_front() {
        let ResolveStep {
            cur,
            remaining,
            edge_from,
            edge_site,
            hops,
            mandatory,
        } = step;

        if !visited.insert((cur.clone(), remaining.clone())) {
            hit_cycle = true;
            continue;
        }

        if remaining.is_empty() {
            record_edge(adjacency, &edge_from, &cur, &edge_site);
            record_chain(
                resolved_chains,
                origin_module,
                &cur,
                &edge_from,
                &edge_site,
                &hops,
            );
            any_resolved = true;
            continue;
        }

        let next_seg = &remaining[0];
        let tail = &remaining[1..];
        let child = format!("{cur}::{next_seg}");
        if modules.contains_key(&child) {
            queue.push_back(ResolveStep {
                cur: child,
                remaining: tail.to_vec(),
                edge_from,
                edge_site,
                hops,
                mandatory,
            });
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
            if !expanded_reexports.insert((cur.clone(), next_seg.clone())) {
                hit_cycle = true;
                continue;
            }
            record_edge(adjacency, &edge_from, &cur, &edge_site);
            let mut next_hops = hops.clone();
            if edge_from != cur {
                next_hops.push((edge_from.clone(), cur.clone(), edge_site.clone()));
            }
            for reexp in reexports {
                let mut combined = reexp.segments.clone();
                combined.extend_from_slice(tail);
                match anchor_in_module(&cur, &combined, &[], None, modules) {
                    AnchorResult::Anchored(start_mod, next_tail) => {
                        queue.push_back(ResolveStep {
                            cur: start_mod,
                            remaining: next_tail,
                            edge_from: cur.clone(),
                            edge_site: reexp.site.clone(),
                            hops: next_hops.clone(),
                            mandatory: true,
                        });
                        followed_reexport = true;
                    }
                    AnchorResult::External | AnchorResult::Unresolved => {
                        any_unresolved = true;
                    }
                }
            }
        }

        if followed_reexport {
            continue;
        }

        if cur == origin_module
            && let Some(alias) = cur_data.local_aliases.get(next_seg)
        {
            if !expanded_aliases.insert((cur.clone(), next_seg.clone())) {
                hit_cycle = true;
                continue;
            }
            let mut combined = alias.segments.clone();
            combined.extend_from_slice(tail);
            match anchor_in_module(&cur, &combined, &[], None, modules) {
                AnchorResult::Anchored(start_mod, next_tail) => {
                    queue.push_back(ResolveStep {
                        cur: start_mod,
                        remaining: next_tail,
                        edge_from,
                        edge_site,
                        hops,
                        mandatory,
                    });
                    continue;
                }
                AnchorResult::Unresolved => {
                    any_unresolved = true;
                    continue;
                }
                AnchorResult::External => {}
            }
        }

        if cur_data.declared.contains(next_seg) {
            record_edge(adjacency, &edge_from, &cur, &edge_site);
            record_chain(
                resolved_chains,
                origin_module,
                &cur,
                &edge_from,
                &edge_site,
                &hops,
            );
            any_resolved = true;
            continue;
        }

        if !cur_data.glob_reexports.is_empty() {
            record_edge(adjacency, &edge_from, &cur, &edge_site);
            let mut next_hops = hops.clone();
            if edge_from != cur {
                next_hops.push((edge_from.clone(), cur.clone(), edge_site.clone()));
            }
            for (glob_idx, glob) in cur_data.glob_reexports.iter().enumerate() {
                if !expanded_globs.insert((cur.clone(), glob_idx)) {
                    hit_cycle = true;
                    continue;
                }
                let mut combined = glob.segments.clone();
                combined.extend_from_slice(&remaining);
                match anchor_in_module(&cur, &combined, &[], None, modules) {
                    AnchorResult::Anchored(start_mod, next_tail) => {
                        queue.push_back(ResolveStep {
                            cur: start_mod,
                            remaining: next_tail,
                            edge_from: cur.clone(),
                            edge_site: glob.site.clone(),
                            hops: next_hops.clone(),
                            mandatory: false,
                        });
                    }
                    AnchorResult::Unresolved => {
                        hit_cycle = true;
                    }
                    AnchorResult::External => {}
                }
            }
            if mandatory {
                any_unresolved = true;
            }
            continue;
        }

        if mandatory {
            any_unresolved = true;
        }
    }

    if any_resolved {
        ResolveOutcome::Resolved
    } else if any_unresolved || hit_cycle {
        ResolveOutcome::Unresolved
    } else {
        ResolveOutcome::External
    }
}

fn record_chain(
    resolved_chains: &mut ResolvedChains,
    origin_module: &str,
    target_module: &str,
    edge_from: &str,
    edge_site: &EdgeSite,
    hops: &[Hop],
) {
    if origin_module == target_module || hops.is_empty() {
        return;
    }
    let mut full = hops.to_vec();
    if edge_from != target_module {
        full.push((
            edge_from.to_owned(),
            target_module.to_owned(),
            edge_site.clone(),
        ));
    }
    if full.is_empty() {
        return;
    }
    let entry = resolved_chains
        .entry(origin_module.to_owned())
        .or_default()
        .entry(target_module.to_owned());
    match entry {
        std::collections::btree_map::Entry::Vacant(slot) => {
            slot.insert(full);
        }
        std::collections::btree_map::Entry::Occupied(mut slot) => {
            if full.len() < slot.get().len() {
                slot.insert(full);
            }
        }
    }
}

enum AnchorResult {
    Anchored(String, Vec<String>),
    External,
    Unresolved,
}

enum AliasExpansion {
    Expanded(Vec<String>, usize),
    Cycle,
}

enum ScopedModule<'a> {
    Found(&'a str),
    Shadowed,
    None,
}

fn lookup_scoped_module<'a>(
    name: &str,
    max_level: usize,
    lexical_scopes: &'a [Arc<BlockScope>],
) -> ScopedModule<'a> {
    if max_level == 0 {
        return ScopedModule::None;
    }
    for level in (1..=max_level).rev() {
        let scope = &lexical_scopes[level - 1];
        if let Some(mod_path) = scope.local_modules.get(name) {
            return ScopedModule::Found(mod_path.as_str());
        }
        if scope.shadowed_non_aliases.contains(name) || scope.aliases.contains_key(name) {
            return ScopedModule::Shadowed;
        }
    }
    ScopedModule::None
}

fn lookup_scoped_alias<'a>(
    name: &str,
    max_level: usize,
    lexical_scopes: &'a [Arc<BlockScope>],
    module_data: Option<&'a ModuleData>,
) -> Option<(usize, &'a [String])> {
    for level in (0..=max_level).rev() {
        if level >= 1 {
            let scope = &lexical_scopes[level - 1];
            if let Some(segments) = scope.aliases.get(name) {
                return Some((level, segments.as_slice()));
            }
            if scope.local_modules.contains_key(name) || scope.shadowed_non_aliases.contains(name) {
                return None;
            }
        } else if let Some(alias) = module_data.and_then(|data| data.local_aliases.get(name)) {
            return Some((0, alias.segments.as_slice()));
        }
    }
    None
}

fn expand_chained_aliases(
    module: &str,
    segments: &[String],
    lexical_scopes: &[Arc<BlockScope>],
    self_binding: Option<&(usize, String)>,
    modules: &BTreeMap<String, ModuleData>,
) -> AliasExpansion {
    let module_data = modules.get(module);
    if module_data.is_none() && lexical_scopes.is_empty() {
        return AliasExpansion::Expanded(segments.to_vec(), 0);
    }
    let mut current = segments.to_vec();
    let mut max_level = lexical_scopes.len();
    let mut seen: BTreeSet<(usize, String)> = BTreeSet::new();
    let mut last_expanded: Option<(usize, String)> = self_binding.cloned();
    let mut anchored_self = false;

    loop {
        while current.first().is_some_and(|seg| seg == "self") {
            if current.len() == 1 {
                return AliasExpansion::Expanded(current, 0);
            }
            anchored_self = true;
            max_level = 0;
            current.remove(0);
        }

        let Some((first, rest)) = current.split_first() else {
            break;
        };
        if matches!(first.as_str(), "crate" | "super") {
            break;
        }

        let skip_self_binding = last_expanded
            .as_ref()
            .filter(|(lvl, prev_name)| *lvl >= 1 && prev_name == first)
            .map(|(lvl, _)| *lvl);

        let found = if let Some(skip_lvl) = skip_self_binding {
            let outer_max = skip_lvl - 1;
            if let Some(outer) = lookup_scoped_alias(first, outer_max, lexical_scopes, module_data)
            {
                Some(outer)
            } else {
                let is_outer_mod = match lookup_scoped_module(first, outer_max, lexical_scopes) {
                    ScopedModule::Found(_) => true,
                    ScopedModule::Shadowed => false,
                    ScopedModule::None => modules.contains_key(&format!("{module}::{first}")),
                };
                if is_outer_mod {
                    max_level = outer_max;
                    None
                } else {
                    return AliasExpansion::Cycle;
                }
            }
        } else {
            lookup_scoped_alias(first, max_level, lexical_scopes, module_data)
        };

        let Some((found_level, alias_segments)) = found else {
            break;
        };
        if !seen.insert((found_level, first.clone())) {
            return AliasExpansion::Cycle;
        }
        max_level = found_level;
        last_expanded = Some((found_level, first.clone()));
        let mut next = alias_segments.to_vec();
        next.extend_from_slice(rest);
        current = next;
    }

    if anchored_self
        && !matches!(
            current.first().map(String::as_str),
            Some("crate" | "self" | "super")
        )
    {
        let mut restored = Vec::with_capacity(current.len() + 1);
        restored.push("self".to_owned());
        restored.extend(current);
        current = restored;
    }

    AliasExpansion::Expanded(current, max_level)
}

fn anchor_in_module(
    module: &str,
    segments: &[String],
    lexical_scopes: &[Arc<BlockScope>],
    self_binding: Option<&(usize, String)>,
    modules: &BTreeMap<String, ModuleData>,
) -> AnchorResult {
    let (expanded, max_level) =
        match expand_chained_aliases(module, segments, lexical_scopes, self_binding, modules) {
            AliasExpansion::Expanded(segs, level) => (segs, level),
            AliasExpansion::Cycle => return AnchorResult::Unresolved,
        };
    let Some((first, rest)) = expanded.split_first() else {
        return AnchorResult::External;
    };
    match first.as_str() {
        "crate" => AnchorResult::Anchored("crate".to_owned(), rest.to_vec()),
        "self" => AnchorResult::Anchored(module.to_owned(), rest.to_vec()),
        "super" => match climb_super(module, &expanded) {
            Some((parent, tail)) => AnchorResult::Anchored(parent, tail),
            None => AnchorResult::Unresolved,
        },
        _ => match lookup_scoped_module(first, max_level, lexical_scopes) {
            ScopedModule::Found(local_mod) => {
                AnchorResult::Anchored(local_mod.to_owned(), rest.to_vec())
            }
            ScopedModule::Shadowed => AnchorResult::External,
            ScopedModule::None => {
                let child = format!("{module}::{first}");
                if modules.contains_key(&child) {
                    AnchorResult::Anchored(child, rest.to_vec())
                } else {
                    AnchorResult::External
                }
            }
        },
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
    resolved_chains: &ResolvedChains,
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
                        let bfs_hops = reconstruct_path(start.as_str(), next.as_str(), &parent);
                        let exact_chain = resolved_chains
                            .get(start)
                            .and_then(|targets| targets.get(next))
                            .filter(|chain| chain.len() <= bfs_hops.len());
                        let owned_hops: Vec<(&str, &str, &EdgeSite)> = match exact_chain {
                            Some(chain) => chain
                                .iter()
                                .map(|(from, to, hop_site)| (from.as_str(), to.as_str(), hop_site))
                                .collect(),
                            None => bfs_hops,
                        };
                        if let Some((_, _, first_site)) = owned_hops.first() {
                            let file = &parsed[first_site.file_idx];
                            let chain = format_path_chain(&owned_hops, parsed, snapshots);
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

fn display_module_name(module: &str) -> String {
    module
        .split("::")
        .map(|seg| seg.split_once('#').map_or(seg, |(base, _)| base))
        .collect::<Vec<_>>()
        .join("::")
}

fn format_path_chain(
    hops: &[(&str, &str, &EdgeSite)],
    parsed: &[ParsedFile],
    snapshots: &[Snapshot<'_>],
) -> String {
    let mut out = String::new();
    for (index, (from, to, site)) in hops.iter().enumerate() {
        if index == 0 {
            out.push_str(&display_module_name(from));
        }
        let path = wire_path(&parsed[site.file_idx].path);
        let loc = match snapshots[site.file_idx].position(site.bytes.start) {
            Some((line, col)) => format!("{path}:{line}:{col}"),
            None => path,
        };
        out.push_str(&format!(" ({loc}) -> {}", display_module_name(to)));
    }
    out
}
