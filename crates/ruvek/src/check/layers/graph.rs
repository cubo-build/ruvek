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
    local_enums: BTreeMap<String, BTreeSet<String>>,
    globs: Vec<Vec<String>>,
    shadowed_non_aliases: BTreeSet<String>,
}

impl BlockScope {
    fn is_empty(&self) -> bool {
        self.aliases.is_empty()
            && self.local_modules.is_empty()
            && self.local_enums.is_empty()
            && self.globs.is_empty()
            && self.shadowed_non_aliases.is_empty()
    }
}

#[derive(Clone, Debug)]
struct PathRef {
    segments: Vec<String>,
    site: EdgeSite,
    lexical_scopes: Vec<Arc<BlockScope>>,
    self_binding: Option<(usize, String)>,
    self_glob: Option<(usize, Vec<String>)>,
}

#[derive(Default)]
struct ModuleData {
    declared: BTreeSet<String>,
    pub_declared: BTreeSet<String>,
    declared_enums: BTreeMap<String, BTreeSet<String>>,
    local_aliases: BTreeMap<String, UseRef>,
    local_globs: Vec<UseRef>,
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
    let src_prefix = src_prefix.as_deref();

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

fn detect_src_prefix(indices: &[usize], parsed: &[ParsedFile]) -> Option<PathBuf> {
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
        return Some(PathBuf::from("src"));
    }

    let mut nested_src_roots: BTreeSet<PathBuf> = BTreeSet::new();
    for &idx in indices {
        let norm = normalize_relative(&parsed[idx].root_relative);
        let is_crate_root_file = matches!(
            norm.file_name().and_then(|name| name.to_str()),
            Some("lib.rs" | "main.rs")
        );
        if is_crate_root_file
            && let Some(parent) = norm.parent()
            && parent.file_name().and_then(|name| name.to_str()) == Some("src")
        {
            nested_src_roots.insert(parent.to_path_buf());
        }
    }
    if nested_src_roots.len() == 1 {
        return nested_src_roots.into_iter().next();
    }
    None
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
        if let Some((name, is_pub, enum_variants)) = declared_item_info(item) {
            let entry = modules.entry(module_name.to_owned()).or_default();
            entry.declared.insert(name.clone());
            if is_pub {
                entry.pub_declared.insert(name.clone());
            }
            if let Some(variants) = enum_variants {
                entry.declared_enums.insert(name, variants);
            }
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
    let leading_colon = item_use.leading_colon.is_some();
    let mut leaves = Vec::new();
    leaves_of(&item_use.tree, &[], &mut leaves);
    let site = EdgeSite {
        file_idx,
        bytes: original_bytes(item_use.use_token.span, prefix),
    };
    let is_reexport = module_level && !matches!(item_use.vis, Visibility::Inherited);
    for (alias, mut segments) in leaves {
        if segments.is_empty() {
            continue;
        }
        if leading_colon && let Some(first) = segments.first_mut() {
            *first = format!("::{first}");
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
        if module_level {
            let use_ref = UseRef {
                segments: segments.clone(),
                site: site.clone(),
            };
            if let Some(name) = alias.clone() {
                data.local_aliases.insert(name, use_ref);
            } else {
                data.local_globs.push(use_ref);
            }
        }
        if !leading_colon {
            let self_glob = if alias.is_none() {
                let level = if module_level {
                    0
                } else {
                    lexical_scopes.len()
                };
                Some((level, segments.clone()))
            } else {
                None
            };
            data.references.push(PathRef {
                segments,
                site: site.clone(),
                lexical_scopes: lexical_scopes.to_vec(),
                self_binding,
                self_glob,
            });
        }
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
            Item::Use(item_use) => {
                let leading_colon = item_use.leading_colon.is_some();
                let mut leaves = Vec::new();
                leaves_of(&item_use.tree, &[], &mut leaves);
                for (alias, mut segments) in leaves {
                    if segments.is_empty() {
                        continue;
                    }
                    if leading_colon && let Some(first) = segments.first_mut() {
                        *first = format!("::{first}");
                    }
                    if let Some(name) = alias {
                        scope.shadowed_non_aliases.remove(&name);
                        scope.local_modules.remove(&name);
                        scope.local_enums.remove(&name);
                        scope.aliases.insert(name, segments);
                    } else {
                        scope.globs.push(segments);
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
                scope.local_enums.remove(&ident);
                scope.local_modules.insert(ident, child_module.clone());
                block_mods.push((node, child_module));
            }
            Item::Enum(node) => {
                let name = node.ident.to_string();
                record_type_shadow(&mut scope, &name);
                if !scope.aliases.contains_key(&name) && !scope.local_modules.contains_key(&name) {
                    let variants = node
                        .variants
                        .iter()
                        .map(|variant| variant.ident.to_string())
                        .collect();
                    scope.local_enums.insert(name, variants);
                }
            }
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
                    self_glob: None,
                });
        }
        visit::visit_path(self, path);
    }
}

fn declared_item_info(item: &Item) -> Option<(String, bool, Option<BTreeSet<String>>)> {
    let is_pub = |vis: &Visibility| !matches!(vis, Visibility::Inherited);
    match item {
        Item::Const(node) => Some((node.ident.to_string(), is_pub(&node.vis), None)),
        Item::Enum(node) => {
            let variants = node
                .variants
                .iter()
                .map(|variant| variant.ident.to_string())
                .collect();
            Some((node.ident.to_string(), is_pub(&node.vis), Some(variants)))
        }
        Item::Fn(node) => Some((node.sig.ident.to_string(), is_pub(&node.vis), None)),
        Item::Macro(node) => node
            .ident
            .as_ref()
            .map(|ident| (ident.to_string(), false, None)),
        Item::Mod(node) => Some((node.ident.to_string(), is_pub(&node.vis), None)),
        Item::Static(node) => Some((node.ident.to_string(), is_pub(&node.vis), None)),
        Item::Struct(node) => Some((node.ident.to_string(), is_pub(&node.vis), None)),
        Item::Trait(node) => Some((node.ident.to_string(), is_pub(&node.vis), None)),
        Item::TraitAlias(node) => Some((node.ident.to_string(), is_pub(&node.vis), None)),
        Item::Type(node) => Some((node.ident.to_string(), is_pub(&node.vis), None)),
        Item::Union(node) => Some((node.ident.to_string(), is_pub(&node.vis), None)),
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
    let mut base = src_prefix.map_or_else(PathBuf::new, Path::to_path_buf);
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

    let mut ctx = GlobResolveCtx::new(modules);
    if let Some((lvl, segs)) = &reference.self_glob {
        ctx.active_globs
            .push((origin_module.to_owned(), *lvl, segs.clone()));
    }
    match anchor_in_module_with_globs(
        origin_module,
        &reference.segments,
        &reference.lexical_scopes,
        reference.self_binding.as_ref(),
        &mut ctx,
    ) {
        AnchorResult::Anchored(starts) => {
            for (start_mod, tail) in starts {
                queue.push_back(ResolveStep {
                    cur: start_mod,
                    remaining: tail,
                    edge_from: origin_module.to_owned(),
                    edge_site: reference.site.clone(),
                    hops: Vec::new(),
                    mandatory: true,
                });
            }
        }
        AnchorResult::Unresolved => return ResolveOutcome::Unresolved,
        AnchorResult::External(_) => return ResolveOutcome::External,
    }
    ctx.active_globs.clear();

    let mut resolved_origins: BTreeSet<ExportOrigin> = BTreeSet::new();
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
            resolved_origins.insert(ExportOrigin::Module(cur));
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
                match anchor_in_module_with_globs(&cur, &combined, &[], None, &mut ctx) {
                    AnchorResult::Anchored(starts) => {
                        for (start_mod, next_tail) in starts {
                            queue.push_back(ResolveStep {
                                cur: start_mod,
                                remaining: next_tail,
                                edge_from: cur.clone(),
                                edge_site: reexp.site.clone(),
                                hops: next_hops.clone(),
                                mandatory: true,
                            });
                        }
                        followed_reexport = true;
                    }
                    AnchorResult::External(ext_segs) => {
                        resolved_origins.insert(ExportOrigin::External(
                            normalize_external_segments(&ext_segs),
                        ));
                        followed_reexport = true;
                    }
                    AnchorResult::Unresolved => {
                        any_unresolved = true;
                    }
                }
            }
        }

        if followed_reexport {
            continue;
        }

        if is_same_or_descendant(origin_module, &cur)
            && let Some(alias) = cur_data.local_aliases.get(next_seg)
        {
            if !expanded_aliases.insert((cur.clone(), next_seg.clone())) {
                hit_cycle = true;
                continue;
            }
            let mut combined = alias.segments.clone();
            combined.extend_from_slice(tail);
            match anchor_in_module_with_globs(&cur, &combined, &[], None, &mut ctx) {
                AnchorResult::Anchored(starts) => {
                    for (start_mod, next_tail) in starts {
                        queue.push_back(ResolveStep {
                            cur: start_mod,
                            remaining: next_tail,
                            edge_from: edge_from.clone(),
                            edge_site: edge_site.clone(),
                            hops: hops.clone(),
                            mandatory,
                        });
                    }
                    continue;
                }
                AnchorResult::Unresolved => {
                    any_unresolved = true;
                    continue;
                }
                AnchorResult::External(ext_segs) => {
                    resolved_origins.insert(ExportOrigin::External(normalize_external_segments(
                        &ext_segs,
                    )));
                    continue;
                }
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
            resolved_origins.insert(declared_origin_for_tail(&cur, cur_data, next_seg, tail));
            continue;
        }

        let visible_globs = if is_same_or_descendant(origin_module, &cur) {
            &cur_data.local_globs
        } else {
            &cur_data.glob_reexports
        };
        if !visible_globs.is_empty() {
            let mut visited_mods = BTreeSet::new();
            let seg_export =
                module_glob_exports(&cur, origin_module, next_seg, &mut ctx, &mut visited_mods);
            if seg_export.origins.len() > 1 {
                any_unresolved = true;
                continue;
            }
            if seg_export.origins.is_empty() {
                if mandatory || seg_export.uncertain {
                    any_unresolved = true;
                }
                continue;
            }
            record_edge(adjacency, &edge_from, &cur, &edge_site);
            let mut next_hops = hops.clone();
            if edge_from != cur {
                next_hops.push((edge_from.clone(), cur.clone(), edge_site.clone()));
            }
            for (glob_idx, glob) in visible_globs.iter().enumerate() {
                if !expanded_globs.insert((cur.clone(), glob_idx)) {
                    hit_cycle = true;
                    continue;
                }
                let mut combined = glob.segments.clone();
                combined.extend_from_slice(&remaining);
                match anchor_in_module_with_globs(&cur, &combined, &[], None, &mut ctx) {
                    AnchorResult::Anchored(starts) => {
                        for (start_mod, next_tail) in starts {
                            queue.push_back(ResolveStep {
                                cur: start_mod,
                                remaining: next_tail,
                                edge_from: cur.clone(),
                                edge_site: glob.site.clone(),
                                hops: next_hops.clone(),
                                mandatory: false,
                            });
                        }
                    }
                    AnchorResult::Unresolved => {
                        hit_cycle = true;
                    }
                    AnchorResult::External(_) => {}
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

    if resolved_origins.len() > 1 {
        ResolveOutcome::Unresolved
    } else if resolved_origins.len() == 1 {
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

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ExportOrigin {
    Module(String),
    DeclaredItem { module: String, name: String },
    EnumVariant { enum_id: String, variant: String },
    External(Vec<String>),
}

#[derive(Default)]
struct OriginSet {
    origins: BTreeSet<ExportOrigin>,
    uncertain: bool,
}

fn normalize_external_segments(segments: &[String]) -> Vec<String> {
    let mut out = segments.to_vec();
    if let Some(first) = out.first_mut()
        && let Some(stripped) = first.strip_prefix("::")
    {
        *first = stripped.to_owned();
    }
    out
}

fn declared_origin_for_tail(
    cur: &str,
    cur_data: &ModuleData,
    next_seg: &str,
    tail: &[String],
) -> ExportOrigin {
    if let [variant] = tail
        && let Some(variants) = cur_data.declared_enums.get(next_seg)
        && variants.contains(variant)
    {
        return ExportOrigin::EnumVariant {
            enum_id: format!("{cur}::{next_seg}"),
            variant: variant.clone(),
        };
    }
    let name = if tail.is_empty() {
        next_seg.to_owned()
    } else {
        format!("{next_seg}::{}", tail.join("::"))
    };
    ExportOrigin::DeclaredItem {
        module: cur.to_owned(),
        name,
    }
}

enum AnchorResult {
    Anchored(Vec<(String, Vec<String>)>),
    External(Vec<String>),
    Unresolved,
}

impl AnchorResult {
    fn anchored_one(module: String, tail: Vec<String>) -> Self {
        Self::Anchored(vec![(module, tail)])
    }
}

fn is_same_or_descendant(viewer_module: &str, owner_module: &str) -> bool {
    viewer_module == owner_module
        || viewer_module
            .strip_prefix(owner_module)
            .is_some_and(|tail| tail.starts_with("::"))
}

type ActiveGlobKey = (String, usize, Vec<String>);

struct GlobResolveCtx<'a> {
    modules: &'a BTreeMap<String, ModuleData>,
    active_globs: Vec<ActiveGlobKey>,
    active_origin_queries: BTreeSet<(String, Vec<String>)>,
}

impl<'a> GlobResolveCtx<'a> {
    fn new(modules: &'a BTreeMap<String, ModuleData>) -> Self {
        Self {
            modules,
            active_globs: Vec::new(),
            active_origin_queries: BTreeSet::new(),
        }
    }
}

enum GlobMatch {
    ExportedFromModules(BTreeSet<String>),
    ExportedLocalEnumVariant,
    AmbiguousOrUncertain,
    NotExported,
}

enum ResolvedGlobTarget {
    Local {
        modules: BTreeSet<String>,
        enum_variants: BTreeMap<String, BTreeSet<String>>,
        has_open_tail: bool,
    },
    Enum {
        enum_id: String,
        variants: BTreeSet<String>,
    },
    OpenExternal,
    Uncertain,
}

fn anchor_in_module_with_globs(
    module: &str,
    segments: &[String],
    lexical_scopes: &[Arc<BlockScope>],
    self_binding: Option<&(usize, String)>,
    ctx: &mut GlobResolveCtx<'_>,
) -> AnchorResult {
    let modules = ctx.modules;
    let module_data = modules.get(module);
    let mut current = segments.to_vec();
    let mut max_level = lexical_scopes.len();
    let mut seen: BTreeSet<(usize, String)> = BTreeSet::new();
    let mut last_expanded: Option<(usize, String)> = self_binding.cloned();
    let mut anchored_self = false;

    'expand: loop {
        while current.first().is_some_and(|seg| seg == "self") {
            if current.len() == 1 {
                return AnchorResult::anchored_one(module.to_owned(), Vec::new());
            }
            anchored_self = true;
            max_level = 0;
            current.remove(0);
        }

        let Some((first, rest)) = current.split_first() else {
            return AnchorResult::External(Vec::new());
        };
        if first.starts_with("::") {
            return AnchorResult::External(current);
        }
        if first == "crate" {
            return AnchorResult::anchored_one("crate".to_owned(), rest.to_vec());
        }
        if first == "super" {
            return match climb_super(module, &current) {
                Some((parent, tail)) => AnchorResult::anchored_one(parent, tail),
                None => AnchorResult::Unresolved,
            };
        }

        let is_self_binding = last_expanded
            .as_ref()
            .is_some_and(|(lvl, prev_name)| *lvl >= 1 && prev_name == first);
        let search_top = if is_self_binding {
            last_expanded.as_ref().map_or(0, |(lvl, _)| lvl - 1)
        } else {
            max_level
        };

        for level in (0..=search_top).rev() {
            if level >= 1 {
                let scope = &lexical_scopes[level - 1];
                if let Some(alias_segments) = scope.aliases.get(first) {
                    if !seen.insert((level, first.clone())) {
                        return AnchorResult::Unresolved;
                    }
                    max_level = level;
                    last_expanded = Some((level, first.clone()));
                    let mut next = alias_segments.clone();
                    next.extend_from_slice(rest);
                    current = next;
                    continue 'expand;
                }
                if let Some(local_mod) = scope.local_modules.get(first) {
                    return AnchorResult::anchored_one(local_mod.clone(), rest.to_vec());
                }
                if scope.shadowed_non_aliases.contains(first) {
                    return AnchorResult::External(current);
                }
                if !anchored_self && !scope.globs.is_empty() {
                    match lookup_globs_at_level(
                        first,
                        module,
                        level,
                        &scope.globs,
                        lexical_scopes,
                        ctx,
                    ) {
                        GlobMatch::ExportedFromModules(target_mods) => {
                            let starts = target_mods
                                .into_iter()
                                .map(|target_mod| (target_mod, current.clone()))
                                .collect();
                            return AnchorResult::Anchored(starts);
                        }
                        GlobMatch::ExportedLocalEnumVariant => {
                            return AnchorResult::External(current);
                        }
                        GlobMatch::AmbiguousOrUncertain => {
                            return AnchorResult::Unresolved;
                        }
                        GlobMatch::NotExported => {}
                    }
                }
            } else {
                let child = format!("{module}::{first}");
                if !rest.is_empty() && modules.contains_key(&child) {
                    return AnchorResult::anchored_one(child, rest.to_vec());
                }
                if let Some(alias) = module_data.and_then(|data| data.local_aliases.get(first)) {
                    if !seen.insert((0, first.clone())) {
                        return AnchorResult::Unresolved;
                    }
                    max_level = 0;
                    last_expanded = Some((0, first.clone()));
                    let mut next = alias.segments.clone();
                    next.extend_from_slice(rest);
                    current = next;
                    continue 'expand;
                }
                if anchored_self {
                    return AnchorResult::anchored_one(module.to_owned(), current);
                }
                if modules.contains_key(&child) {
                    return AnchorResult::anchored_one(child, rest.to_vec());
                }
                if module_data.is_some_and(|data| data.declared.contains(first)) {
                    return AnchorResult::External(current);
                }
                if let Some(local_globs) = module_data
                    .map(|data| data.local_globs.as_slice())
                    .filter(|globs| !globs.is_empty())
                {
                    let glob_vecs: Vec<Vec<String>> = local_globs
                        .iter()
                        .map(|use_ref| use_ref.segments.clone())
                        .collect();
                    match lookup_globs_at_level(first, module, 0, &glob_vecs, lexical_scopes, ctx) {
                        GlobMatch::ExportedFromModules(target_mods) => {
                            let starts = target_mods
                                .into_iter()
                                .map(|target_mod| (target_mod, current.clone()))
                                .collect();
                            return AnchorResult::Anchored(starts);
                        }
                        GlobMatch::ExportedLocalEnumVariant => {
                            return AnchorResult::External(current);
                        }
                        GlobMatch::AmbiguousOrUncertain => {
                            return AnchorResult::Unresolved;
                        }
                        GlobMatch::NotExported => {}
                    }
                }
            }
        }

        if is_self_binding {
            return AnchorResult::Unresolved;
        }
        return AnchorResult::External(current);
    }
}

fn lookup_globs_at_level(
    query_name: &str,
    origin_module: &str,
    level: usize,
    globs: &[Vec<String>],
    lexical_scopes: &[Arc<BlockScope>],
    ctx: &mut GlobResolveCtx<'_>,
) -> GlobMatch {
    let mut matched_origins: BTreeSet<ExportOrigin> = BTreeSet::new();
    let mut matched_containers: BTreeSet<String> = BTreeSet::new();
    let mut saw_uncertain = false;

    for glob_segs in globs {
        let key = (origin_module.to_owned(), level, glob_segs.clone());
        if ctx.active_globs.last() == Some(&key) {
            continue;
        }
        if ctx.active_globs.contains(&key) {
            return GlobMatch::AmbiguousOrUncertain;
        }
        ctx.active_globs.push(key);
        let resolved = resolve_glob_target(origin_module, level, glob_segs, lexical_scopes, ctx);
        ctx.active_globs.pop();

        match resolved {
            ResolvedGlobTarget::Enum { enum_id, variants } => {
                if variants.contains(query_name) {
                    matched_origins.insert(ExportOrigin::EnumVariant {
                        enum_id,
                        variant: query_name.to_owned(),
                    });
                }
            }
            ResolvedGlobTarget::OpenExternal | ResolvedGlobTarget::Uncertain => {
                saw_uncertain = true;
            }
            ResolvedGlobTarget::Local {
                modules: target_mods,
                enum_variants,
                has_open_tail,
            } => {
                for (enum_id, variants) in enum_variants {
                    if variants.contains(query_name) {
                        matched_origins.insert(ExportOrigin::EnumVariant {
                            enum_id,
                            variant: query_name.to_owned(),
                        });
                    }
                }
                if has_open_tail {
                    saw_uncertain = true;
                }
                for target_mod in target_mods {
                    let mut visited_mods = BTreeSet::new();
                    let sub = module_glob_exports(
                        &target_mod,
                        origin_module,
                        query_name,
                        ctx,
                        &mut visited_mods,
                    );
                    if !sub.origins.is_empty() {
                        matched_containers.insert(target_mod);
                        matched_origins.extend(sub.origins);
                    }
                    if sub.uncertain {
                        saw_uncertain = true;
                    }
                }
            }
        }
    }

    if matched_origins.len() > 1 {
        GlobMatch::AmbiguousOrUncertain
    } else if matched_origins.len() == 1 {
        if matched_containers.is_empty() {
            GlobMatch::ExportedLocalEnumVariant
        } else {
            GlobMatch::ExportedFromModules(matched_containers)
        }
    } else if saw_uncertain {
        GlobMatch::AmbiguousOrUncertain
    } else {
        GlobMatch::NotExported
    }
}

fn resolve_glob_target(
    origin_module: &str,
    level: usize,
    glob_segments: &[String],
    lexical_scopes: &[Arc<BlockScope>],
    ctx: &mut GlobResolveCtx<'_>,
) -> ResolvedGlobTarget {
    if let [single] = glob_segments
        && level >= 1
    {
        for lvl in (1..=level).rev() {
            let scope = &lexical_scopes[lvl - 1];
            if scope.aliases.contains_key(single) || scope.local_modules.contains_key(single) {
                break;
            }
            if let Some(variants) = scope.local_enums.get(single) {
                return ResolvedGlobTarget::Enum {
                    enum_id: format!("{origin_module}::#block{lvl}::{single}"),
                    variants: variants.clone(),
                };
            }
            if scope.shadowed_non_aliases.contains(single) {
                return ResolvedGlobTarget::Uncertain;
            }
        }
    }

    let modules = ctx.modules;
    let scopes_at_glob = &lexical_scopes[..level];
    let starts = match anchor_in_module_with_globs(
        origin_module,
        glob_segments,
        scopes_at_glob,
        None,
        ctx,
    ) {
        AnchorResult::Anchored(starts) => starts,
        AnchorResult::External(_) => return ResolvedGlobTarget::OpenExternal,
        AnchorResult::Unresolved => return ResolvedGlobTarget::Uncertain,
    };

    let mut target_mods = BTreeSet::new();
    let mut enum_variants: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut queue: VecDeque<(String, Vec<String>, bool)> = starts
        .into_iter()
        .map(|(start, tail)| (start, tail, true))
        .collect();
    let mut visited: BTreeSet<(String, Vec<String>)> = BTreeSet::new();
    let mut expanded_reexports: BTreeSet<(String, String)> = BTreeSet::new();
    let mut expanded_aliases: BTreeSet<(String, String)> = BTreeSet::new();
    let mut expanded_globs: BTreeSet<(String, usize)> = BTreeSet::new();
    let mut any_resolved = false;
    let mut any_unresolved = false;
    let mut hit_cycle = false;
    let mut saw_open_external = false;

    while let Some((cur, remaining, mandatory)) = queue.pop_front() {
        if !visited.insert((cur.clone(), remaining.clone())) {
            hit_cycle = true;
            continue;
        }
        if remaining.is_empty() {
            target_mods.insert(cur);
            any_resolved = true;
            continue;
        }
        let next_seg = &remaining[0];
        let rest_tail = &remaining[1..];
        let child = format!("{cur}::{next_seg}");
        if modules.contains_key(&child) {
            queue.push_back((child, rest_tail.to_vec(), mandatory));
            continue;
        }
        let Some(cur_data) = modules.get(&cur) else {
            if mandatory {
                any_unresolved = true;
            }
            continue;
        };

        let mut followed = false;
        if let Some(reexports) = cur_data.reexports.get(next_seg) {
            if !expanded_reexports.insert((cur.clone(), next_seg.clone())) {
                hit_cycle = true;
                continue;
            }
            for reexp in reexports {
                let mut combined = reexp.segments.clone();
                combined.extend_from_slice(rest_tail);
                match anchor_in_module_with_globs(&cur, &combined, &[], None, ctx) {
                    AnchorResult::Anchored(next_starts) => {
                        for (next_mod, next_tail) in next_starts {
                            queue.push_back((next_mod, next_tail, true));
                        }
                        followed = true;
                    }
                    AnchorResult::External(_) => {
                        saw_open_external = true;
                        followed = true;
                    }
                    AnchorResult::Unresolved => {
                        any_unresolved = true;
                    }
                }
            }
        }
        if followed {
            continue;
        }

        if is_same_or_descendant(origin_module, &cur)
            && let Some(alias) = cur_data.local_aliases.get(next_seg)
        {
            if !expanded_aliases.insert((cur.clone(), next_seg.clone())) {
                hit_cycle = true;
                continue;
            }
            let mut combined = alias.segments.clone();
            combined.extend_from_slice(rest_tail);
            match anchor_in_module_with_globs(&cur, &combined, &[], None, ctx) {
                AnchorResult::Anchored(next_starts) => {
                    for (next_mod, next_tail) in next_starts {
                        queue.push_back((next_mod, next_tail, mandatory));
                    }
                    continue;
                }
                AnchorResult::External(_) => {
                    saw_open_external = true;
                    continue;
                }
                AnchorResult::Unresolved => {
                    any_unresolved = true;
                    continue;
                }
            }
        }

        if rest_tail.is_empty()
            && let Some(variants) = cur_data.declared_enums.get(next_seg)
        {
            enum_variants.insert(format!("{cur}::{next_seg}"), variants.clone());
            any_resolved = true;
            continue;
        }

        let visible_globs = if is_same_or_descendant(origin_module, &cur) {
            &cur_data.local_globs
        } else {
            &cur_data.glob_reexports
        };
        if !visible_globs.is_empty() {
            let mut visited_mods = BTreeSet::new();
            let seg_export =
                module_glob_exports(&cur, origin_module, next_seg, ctx, &mut visited_mods);
            if seg_export.origins.len() > 1 {
                any_unresolved = true;
                continue;
            }
            if seg_export.origins.is_empty() {
                if mandatory || seg_export.uncertain {
                    any_unresolved = true;
                }
                continue;
            }
            for (glob_idx, glob) in visible_globs.iter().enumerate() {
                if !expanded_globs.insert((cur.clone(), glob_idx)) {
                    hit_cycle = true;
                    continue;
                }
                let mut combined = glob.segments.clone();
                combined.extend_from_slice(&remaining);
                match anchor_in_module_with_globs(&cur, &combined, &[], None, ctx) {
                    AnchorResult::Anchored(next_starts) => {
                        for (next_mod, next_tail) in next_starts {
                            queue.push_back((next_mod, next_tail, false));
                        }
                    }
                    AnchorResult::External(_) => {
                        saw_open_external = true;
                    }
                    AnchorResult::Unresolved => {
                        hit_cycle = true;
                    }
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

    let total_targets = target_mods.len() + enum_variants.len();
    if !any_resolved {
        if saw_open_external && !any_unresolved && !hit_cycle {
            ResolvedGlobTarget::OpenExternal
        } else {
            ResolvedGlobTarget::Uncertain
        }
    } else if total_targets > 1 {
        ResolvedGlobTarget::Uncertain
    } else {
        ResolvedGlobTarget::Local {
            modules: target_mods,
            enum_variants,
            has_open_tail: saw_open_external || hit_cycle,
        }
    }
}

fn resolve_path_origins_in_module(
    owner_mod: &str,
    segments: &[String],
    ctx: &mut GlobResolveCtx<'_>,
) -> OriginSet {
    let query_key = (owner_mod.to_owned(), segments.to_vec());
    if !ctx.active_origin_queries.insert(query_key.clone()) {
        return OriginSet {
            origins: BTreeSet::new(),
            uncertain: true,
        };
    }

    let modules = ctx.modules;
    let mut origins = BTreeSet::new();
    let starts = match anchor_in_module_with_globs(owner_mod, segments, &[], None, ctx) {
        AnchorResult::Anchored(starts) => starts,
        AnchorResult::External(ext_segs) => {
            ctx.active_origin_queries.remove(&query_key);
            origins.insert(ExportOrigin::External(normalize_external_segments(
                &ext_segs,
            )));
            return OriginSet {
                origins,
                uncertain: false,
            };
        }
        AnchorResult::Unresolved => {
            ctx.active_origin_queries.remove(&query_key);
            return OriginSet {
                origins,
                uncertain: true,
            };
        }
    };

    let mut queue: VecDeque<(String, Vec<String>)> = VecDeque::from(starts);
    let mut visited: BTreeSet<(String, Vec<String>)> = BTreeSet::new();
    let mut expanded_reexports: BTreeSet<(String, String)> = BTreeSet::new();
    let mut expanded_aliases: BTreeSet<(String, String)> = BTreeSet::new();
    let mut expanded_globs: BTreeSet<(String, usize)> = BTreeSet::new();

    while let Some((cur, remaining)) = queue.pop_front() {
        if !visited.insert((cur.clone(), remaining.clone())) {
            continue;
        }
        if remaining.is_empty() {
            origins.insert(ExportOrigin::Module(cur));
            continue;
        }
        let next_seg = &remaining[0];
        let tail = &remaining[1..];
        let child = format!("{cur}::{next_seg}");
        if modules.contains_key(&child) {
            queue.push_back((child, tail.to_vec()));
            continue;
        }
        let Some(cur_data) = modules.get(&cur) else {
            continue;
        };

        let mut followed = false;
        if let Some(reexports) = cur_data.reexports.get(next_seg) {
            if !expanded_reexports.insert((cur.clone(), next_seg.clone())) {
                continue;
            }
            for reexp in reexports {
                let mut combined = reexp.segments.clone();
                combined.extend_from_slice(tail);
                match anchor_in_module_with_globs(&cur, &combined, &[], None, ctx) {
                    AnchorResult::Anchored(next_starts) => {
                        for (next_mod, next_tail) in next_starts {
                            queue.push_back((next_mod, next_tail));
                        }
                        followed = true;
                    }
                    AnchorResult::External(ext_segs) => {
                        origins.insert(ExportOrigin::External(normalize_external_segments(
                            &ext_segs,
                        )));
                        followed = true;
                    }
                    AnchorResult::Unresolved => {}
                }
            }
        }
        if followed {
            continue;
        }

        if is_same_or_descendant(owner_mod, &cur)
            && let Some(alias) = cur_data.local_aliases.get(next_seg)
        {
            if !expanded_aliases.insert((cur.clone(), next_seg.clone())) {
                continue;
            }
            let mut combined = alias.segments.clone();
            combined.extend_from_slice(tail);
            match anchor_in_module_with_globs(&cur, &combined, &[], None, ctx) {
                AnchorResult::Anchored(next_starts) => {
                    for (next_mod, next_tail) in next_starts {
                        queue.push_back((next_mod, next_tail));
                    }
                    continue;
                }
                AnchorResult::External(ext_segs) => {
                    origins.insert(ExportOrigin::External(normalize_external_segments(
                        &ext_segs,
                    )));
                    continue;
                }
                AnchorResult::Unresolved => continue,
            }
        }

        if cur_data.declared.contains(next_seg) {
            origins.insert(declared_origin_for_tail(&cur, cur_data, next_seg, tail));
            continue;
        }

        let visible_globs = if is_same_or_descendant(owner_mod, &cur) {
            &cur_data.local_globs
        } else {
            &cur_data.glob_reexports
        };
        if !visible_globs.is_empty() {
            let mut visited_mods = BTreeSet::new();
            let seg_export = module_glob_exports(&cur, owner_mod, next_seg, ctx, &mut visited_mods);
            if seg_export.origins.len() != 1 {
                origins.extend(seg_export.origins);
                continue;
            }
            if tail.is_empty() {
                origins.extend(seg_export.origins);
                continue;
            }
            for (glob_idx, glob) in visible_globs.iter().enumerate() {
                if !expanded_globs.insert((cur.clone(), glob_idx)) {
                    continue;
                }
                let mut combined = glob.segments.clone();
                combined.extend_from_slice(&remaining);
                if let AnchorResult::Anchored(next_starts) =
                    anchor_in_module_with_globs(&cur, &combined, &[], None, ctx)
                {
                    for (next_mod, next_tail) in next_starts {
                        queue.push_back((next_mod, next_tail));
                    }
                }
            }
        }
    }

    ctx.active_origin_queries.remove(&query_key);
    let uncertain = origins.len() != 1;
    OriginSet { origins, uncertain }
}

fn module_glob_exports(
    target_mod: &str,
    viewer_mod: &str,
    query_name: &str,
    ctx: &mut GlobResolveCtx<'_>,
    visited_mods: &mut BTreeSet<String>,
) -> OriginSet {
    if !visited_mods.insert(target_mod.to_owned()) {
        return OriginSet {
            origins: BTreeSet::new(),
            uncertain: true,
        };
    }
    let modules = ctx.modules;
    let Some(m_data) = modules.get(target_mod) else {
        return OriginSet {
            origins: BTreeSet::new(),
            uncertain: true,
        };
    };
    let can_see_private = is_same_or_descendant(viewer_mod, target_mod);

    let mut direct = OriginSet::default();
    let child = format!("{target_mod}::{query_name}");
    let child_visible = modules.contains_key(&child)
        && (can_see_private
            || m_data.pub_declared.contains(query_name)
            || !m_data.declared.contains(query_name));
    if child_visible {
        direct.origins.insert(ExportOrigin::Module(child.clone()));
    }

    let declared_visible = !modules.contains_key(&child)
        && (m_data.pub_declared.contains(query_name)
            || (can_see_private && m_data.declared.contains(query_name)));
    if declared_visible {
        direct.origins.insert(ExportOrigin::DeclaredItem {
            module: target_mod.to_owned(),
            name: query_name.to_owned(),
        });
    }

    if let Some(reexports) = m_data.reexports.get(query_name) {
        for reexp in reexports {
            let sub = resolve_path_origins_in_module(target_mod, &reexp.segments, ctx);
            direct.origins.extend(sub.origins);
            if sub.uncertain {
                direct.uncertain = true;
            }
        }
    } else if can_see_private && let Some(alias) = m_data.local_aliases.get(query_name) {
        let sub = resolve_path_origins_in_module(target_mod, &alias.segments, ctx);
        direct.origins.extend(sub.origins);
        if sub.uncertain {
            direct.uncertain = true;
        }
    }

    if !direct.origins.is_empty() || direct.uncertain {
        return direct;
    }

    let transitive_globs = if can_see_private {
        &m_data.local_globs
    } else {
        &m_data.glob_reexports
    };
    let mut out = OriginSet::default();
    for glob in transitive_globs {
        let key = (target_mod.to_owned(), 0, glob.segments.clone());
        if ctx.active_globs.contains(&key) {
            out.uncertain = true;
            continue;
        }
        ctx.active_globs.push(key);
        let sub_target = resolve_glob_target(target_mod, 0, &glob.segments, &[], ctx);
        ctx.active_globs.pop();

        match sub_target {
            ResolvedGlobTarget::Enum { enum_id, variants } => {
                if variants.contains(query_name) {
                    out.origins.insert(ExportOrigin::EnumVariant {
                        enum_id,
                        variant: query_name.to_owned(),
                    });
                }
            }
            ResolvedGlobTarget::OpenExternal | ResolvedGlobTarget::Uncertain => {
                out.uncertain = true;
            }
            ResolvedGlobTarget::Local {
                modules: sub_mods,
                enum_variants,
                has_open_tail,
            } => {
                for (enum_id, variants) in enum_variants {
                    if variants.contains(query_name) {
                        out.origins.insert(ExportOrigin::EnumVariant {
                            enum_id,
                            variant: query_name.to_owned(),
                        });
                    }
                }
                if has_open_tail {
                    out.uncertain = true;
                }
                for sub_mod in sub_mods {
                    let mut branch_visited = visited_mods.clone();
                    let sub_export = module_glob_exports(
                        &sub_mod,
                        target_mod,
                        query_name,
                        ctx,
                        &mut branch_visited,
                    );
                    out.origins.extend(sub_export.origins);
                    if sub_export.uncertain {
                        out.uncertain = true;
                    }
                }
            }
        }
    }

    out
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
