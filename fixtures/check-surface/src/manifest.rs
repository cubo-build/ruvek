use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use syn::punctuated::Punctuated;
use syn::{
    Attribute, FnArg, GenericArgument, GenericParam, Generics, ImplItem, Item, Meta, PathArguments,
    PointerMutability, ReceiverKind, ReturnType, Token, TraitItem, Type, TypeParamBound,
    Visibility, WherePredicate,
};

use crate::cfg::{CfgEval, evaluate_attrs};
use crate::leaks::{collect_imports, detect_impl_fn_leaks, detect_item_leaks};
use crate::surface::{self, ApiScope};
use crate::uses::leaves_of;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Location {
    pub file: String,
    pub line: usize,
    pub column: usize,
}

impl Location {
    pub fn new(file: impl Into<String>, line: usize, column: usize) -> Self {
        Self {
            file: file.into(),
            line,
            column,
        }
    }
}

impl std::fmt::Display for Location {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}:{}", self.file, self.line, self.column)
    }
}

pub struct ParsedRustFile {
    path: PathBuf,
    ast: syn::File,
}

impl ParsedRustFile {
    pub fn parse(path: PathBuf, source: &str) -> Result<Self, String> {
        let ast = syn::parse_file(source).map_err(|err| format!("{}: {err}", path.display()))?;
        Ok(Self { path, ast })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn ast(&self) -> &syn::File {
        &self.ast
    }

    pub fn span_location(&self, span: proc_macro2::Span) -> Location {
        let start = span.start();
        let file = self
            .path
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR_STR, "/");
        Location::new(file, start.line, start.column + 1)
    }
}

pub fn is_test_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(is_test_attr)
}

fn is_test_attr(attr: &Attribute) -> bool {
    if !attr.path().is_ident("cfg") {
        return false;
    }
    let Ok(meta) = attr.parse_args::<Meta>() else {
        return false;
    };
    holds_only_in_tests(&meta)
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceConfig {
    pub crate_name: String,
    pub enabled_features: BTreeSet<String>,
    pub allowed_crates: BTreeSet<String>,
}

impl SurfaceConfig {
    pub fn new(crate_name: impl Into<String>) -> Self {
        let name = crate_name.into();
        let mut allowed_crates = BTreeSet::new();
        allowed_crates.insert(name.replace('-', "_"));
        Self {
            crate_name: name,
            enabled_features: BTreeSet::new(),
            allowed_crates,
        }
    }

    pub fn with_features(mut self, features: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.enabled_features = features.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_allowed_crates(
        mut self,
        crates: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        for crate_name in crates {
            self.allowed_crates.insert(crate_name.into());
        }
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EntryKind {
    Fn,
    Method,
    Struct,
    Enum,
    Trait,
    Type,
    Const,
    Static,
    Mod,
    Reexport,
}

impl std::fmt::Display for EntryKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            Self::Fn => "fn",
            Self::Method => "method",
            Self::Struct => "struct",
            Self::Enum => "enum",
            Self::Trait => "trait",
            Self::Type => "type",
            Self::Const => "const",
            Self::Static => "static",
            Self::Mod => "mod",
            Self::Reexport => "reexport",
        };
        f.write_str(label)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    pub path: String,
    pub kind: EntryKind,
    pub visibility: String,
    pub signature: String,
    pub location: Location,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LeakedType {
    pub item_path: String,
    pub external_crate: String,
    pub type_path: String,
    pub location: Location,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CoverageGapKind {
    GeneratedMacroItem,
    GlobReexport,
    AmbiguousExport,
    UnsupportedCfg,
    UnreadableOrUnparseable,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CoverageGap {
    pub kind: CoverageGapKind,
    pub detail: String,
    pub location: Location,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlVerdict {
    Unchanged,
    Changed,
}

/// Control baseline: counts total public items across `src/` without tracking
/// paths, re-export targets, feature gates, method receivers, or type leaks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountOnlySurface {
    pub public_item_count: usize,
    pub files_scanned: usize,
}

impl CountOnlySurface {
    pub fn from_crate_dir(crate_dir: &Path) -> Result<Self, String> {
        let mut files = Vec::new();
        collect_rs_files(&crate_dir.join("src"), crate_dir, &mut files)?;
        files.sort();

        let mut public_item_count = 0usize;
        for rel in &files {
            let source = fs::read_to_string(crate_dir.join(rel))
                .map_err(|err| format!("read {}: {err}", rel.display()))?;
            let parsed = ParsedRustFile::parse(rel.clone(), &source)?;
            surface::walk(&parsed, ApiScope::Public, |_export, _nested| {
                public_item_count += 1;
            });
        }
        Ok(Self {
            public_item_count,
            files_scanned: files.len(),
        })
    }
}

pub fn compare_count_only(before: &CountOnlySurface, after: &CountOnlySurface) -> ControlVerdict {
    if before.public_item_count == after.public_item_count {
        ControlVerdict::Unchanged
    } else {
        ControlVerdict::Changed
    }
}

fn collect_rs_files(dir: &Path, root: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir).map_err(|err| format!("read_dir {}: {err}", dir.display()))? {
        let entry = entry.map_err(|err| format!("dir entry: {err}"))?;
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, root, out)?;
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            let rel = path
                .strip_prefix(root)
                .map_err(|err| format!("strip_prefix: {err}"))?;
            out.push(rel.to_path_buf());
        }
    }
    Ok(())
}

/// Candidate: bounded stable syntax manifest keyed by canonical public path for
/// an explicit feature set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StableSurfaceManifest {
    pub crate_name: String,
    pub enabled_features: BTreeSet<String>,
    pub entries: BTreeMap<String, ManifestEntry>,
    pub leaked_types: Vec<LeakedType>,
    pub coverage_gaps: Vec<CoverageGap>,
    pub files_scanned: usize,
}

impl StableSurfaceManifest {
    pub fn from_crate_dir(crate_dir: &Path, config: &SurfaceConfig) -> Self {
        let mut builder = ManifestBuilder {
            crate_dir,
            config,
            entries: BTreeMap::new(),
            leaked_types: Vec::new(),
            coverage_gaps: Vec::new(),
            files_scanned: 0,
        };
        let lib_rel = PathBuf::from("src/lib.rs");
        builder.visit_file(&lib_rel, "");
        builder.leaked_types.sort();
        builder.leaked_types.dedup();
        builder.coverage_gaps.sort();
        builder.coverage_gaps.dedup();
        Self {
            crate_name: config.crate_name.clone(),
            enabled_features: config.enabled_features.clone(),
            entries: builder.entries,
            leaked_types: builder.leaked_types,
            coverage_gaps: builder.coverage_gaps,
            files_scanned: builder.files_scanned,
        }
    }
}

struct ManifestBuilder<'a> {
    crate_dir: &'a Path,
    config: &'a SurfaceConfig,
    entries: BTreeMap<String, ManifestEntry>,
    leaked_types: Vec<LeakedType>,
    coverage_gaps: Vec<CoverageGap>,
    files_scanned: usize,
}

impl ManifestBuilder<'_> {
    fn visit_file(&mut self, rel_path: &Path, module_prefix: &str) {
        let full_path = self.crate_dir.join(rel_path);
        let rel_str = rel_path
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR_STR, "/");
        let source = match fs::read_to_string(&full_path) {
            Ok(text) => text,
            Err(err) => {
                self.coverage_gaps.push(CoverageGap {
                    kind: CoverageGapKind::UnreadableOrUnparseable,
                    detail: format!("cannot read `{rel_str}`: {err}"),
                    location: Location::new(rel_str, 1, 1),
                });
                return;
            }
        };
        let parsed = match ParsedRustFile::parse(rel_path.to_path_buf(), &source) {
            Ok(file) => file,
            Err(err) => {
                self.coverage_gaps.push(CoverageGap {
                    kind: CoverageGapKind::UnreadableOrUnparseable,
                    detail: format!("cannot parse `{rel_str}`: {err}"),
                    location: Location::new(rel_str, 1, 1),
                });
                return;
            }
        };
        self.files_scanned += 1;
        match evaluate_attrs(&parsed.ast().attrs, &self.config.enabled_features) {
            CfgEval::Included => {}
            CfgEval::Excluded => return,
            CfgEval::Unsupported(reason) => {
                self.coverage_gaps.push(CoverageGap {
                    kind: CoverageGapKind::UnsupportedCfg,
                    detail: reason,
                    location: Location::new(rel_str, 1, 1),
                });
                return;
            }
        }
        let parent_dir = rel_path.parent().unwrap_or_else(|| Path::new("src"));
        self.visit_items(&parsed, parent_dir, &parsed.ast().items, module_prefix);
    }

    fn visit_items(
        &mut self,
        file: &ParsedRustFile,
        parent_dir: &Path,
        items: &[Item],
        module_prefix: &str,
    ) {
        let imports = collect_imports(items);
        let mut public_types = BTreeSet::new();

        for item in items {
            let attrs = item_attrs(item);
            match evaluate_attrs(attrs, &self.config.enabled_features) {
                CfgEval::Included => {}
                CfgEval::Excluded => continue,
                CfgEval::Unsupported(reason) => {
                    if is_item_public_or_macro(item) {
                        self.coverage_gaps.push(CoverageGap {
                            kind: CoverageGapKind::UnsupportedCfg,
                            detail: reason,
                            location: file.span_location(item_span(item)),
                        });
                    }
                    continue;
                }
            }

            match item {
                Item::Macro(mac) => {
                    let macro_name = mac
                        .mac
                        .path
                        .segments
                        .iter()
                        .map(|seg| seg.ident.to_string())
                        .collect::<Vec<_>>()
                        .join("::");
                    let mac_span = mac
                        .mac
                        .path
                        .segments
                        .first()
                        .map_or_else(proc_macro2::Span::call_site, |seg| seg.ident.span());
                    self.coverage_gaps.push(CoverageGap {
                        kind: CoverageGapKind::GeneratedMacroItem,
                        detail: format!(
                            "module-level macro invocation `{macro_name}!` may generate public exports"
                        ),
                        location: file.span_location(mac_span),
                    });
                }
                Item::Use(item_use) if matches!(item_use.vis, Visibility::Public(_)) => {
                    let mut leaves = Vec::new();
                    leaves_of(&item_use.tree, &[], &mut leaves);
                    let leading = if item_use.leading_colon.is_some() {
                        "::"
                    } else {
                        ""
                    };
                    let use_span = item_use.use_token.span;
                    for (exported_name, target_segments) in leaves {
                        let target = format!("{leading}{}", target_segments.join("::"));
                        match exported_name {
                            None => {
                                self.coverage_gaps.push(CoverageGap {
                                    kind: CoverageGapKind::GlobReexport,
                                    detail: format!(
                                        "glob re-export `pub use {target}::*;` cannot be bounded syntactically"
                                    ),
                                    location: file.span_location(use_span),
                                });
                            }
                            Some(name) => {
                                let export_path = join_path(module_prefix, &name);
                                let entry = ManifestEntry {
                                    path: export_path.clone(),
                                    kind: EntryKind::Reexport,
                                    visibility: "pub".to_owned(),
                                    signature: format!("pub use {target} as {name}"),
                                    location: file.span_location(use_span),
                                };
                                self.insert_entry(entry);
                            }
                        }
                    }
                }
                Item::Mod(item_mod) if matches!(item_mod.vis, Visibility::Public(_)) => {
                    let mod_name = item_mod.ident.to_string();
                    let mod_path = join_path(module_prefix, &mod_name);
                    self.insert_entry(ManifestEntry {
                        path: mod_path.clone(),
                        kind: EntryKind::Mod,
                        visibility: "pub".to_owned(),
                        signature: format!("pub mod {mod_name}"),
                        location: file.span_location(item_mod.ident.span()),
                    });
                    if let Some((_, inline_items)) = &item_mod.content {
                        self.visit_items(file, parent_dir, inline_items, &mod_path);
                    } else {
                        let candidate_a = parent_dir.join(format!("{mod_name}.rs"));
                        let candidate_b = parent_dir.join(&mod_name).join("mod.rs");
                        if self.crate_dir.join(&candidate_a).exists() {
                            self.visit_file(&candidate_a, &mod_path);
                        } else if self.crate_dir.join(&candidate_b).exists() {
                            self.visit_file(&candidate_b, &mod_path);
                        } else {
                            self.coverage_gaps.push(CoverageGap {
                                kind: CoverageGapKind::UnreadableOrUnparseable,
                                detail: format!("missing module file for `pub mod {mod_name};`"),
                                location: file.span_location(item_mod.ident.span()),
                            });
                        }
                    }
                }
                Item::Fn(node) if matches!(node.vis, Visibility::Public(_)) => {
                    let path = join_path(module_prefix, &node.sig.ident.to_string());
                    self.insert_entry(ManifestEntry {
                        path: path.clone(),
                        kind: EntryKind::Fn,
                        visibility: "pub".to_owned(),
                        signature: format!("pub {}", render_signature(&node.sig)),
                        location: file.span_location(node.sig.ident.span()),
                    });
                    detect_item_leaks(
                        file,
                        &path,
                        item,
                        &imports,
                        &self.config.allowed_crates,
                        &mut self.leaked_types,
                    );
                }
                Item::Struct(node) if matches!(node.vis, Visibility::Public(_)) => {
                    let name = node.ident.to_string();
                    let path = join_path(module_prefix, &name);
                    public_types.insert(name);
                    self.insert_entry(ManifestEntry {
                        path: path.clone(),
                        kind: EntryKind::Struct,
                        visibility: "pub".to_owned(),
                        signature: render_struct(node),
                        location: file.span_location(node.ident.span()),
                    });
                    detect_item_leaks(
                        file,
                        &path,
                        item,
                        &imports,
                        &self.config.allowed_crates,
                        &mut self.leaked_types,
                    );
                }
                Item::Enum(node) if matches!(node.vis, Visibility::Public(_)) => {
                    let name = node.ident.to_string();
                    let path = join_path(module_prefix, &name);
                    public_types.insert(name);
                    self.insert_entry(ManifestEntry {
                        path: path.clone(),
                        kind: EntryKind::Enum,
                        visibility: "pub".to_owned(),
                        signature: render_enum(node),
                        location: file.span_location(node.ident.span()),
                    });
                    detect_item_leaks(
                        file,
                        &path,
                        item,
                        &imports,
                        &self.config.allowed_crates,
                        &mut self.leaked_types,
                    );
                }
                Item::Trait(node) if matches!(node.vis, Visibility::Public(_)) => {
                    let path = join_path(module_prefix, &node.ident.to_string());
                    self.insert_entry(ManifestEntry {
                        path: path.clone(),
                        kind: EntryKind::Trait,
                        visibility: "pub".to_owned(),
                        signature: render_trait(node),
                        location: file.span_location(node.ident.span()),
                    });
                    detect_item_leaks(
                        file,
                        &path,
                        item,
                        &imports,
                        &self.config.allowed_crates,
                        &mut self.leaked_types,
                    );
                }
                Item::Type(node) if matches!(node.vis, Visibility::Public(_)) => {
                    let path = join_path(module_prefix, &node.ident.to_string());
                    self.insert_entry(ManifestEntry {
                        path: path.clone(),
                        kind: EntryKind::Type,
                        visibility: "pub".to_owned(),
                        signature: format!(
                            "pub type {}{} = {}",
                            node.ident,
                            render_generics(&node.generics),
                            render_type(&node.ty)
                        ),
                        location: file.span_location(node.ident.span()),
                    });
                    detect_item_leaks(
                        file,
                        &path,
                        item,
                        &imports,
                        &self.config.allowed_crates,
                        &mut self.leaked_types,
                    );
                }
                Item::Const(node) if matches!(node.vis, Visibility::Public(_)) => {
                    let path = join_path(module_prefix, &node.ident.to_string());
                    self.insert_entry(ManifestEntry {
                        path: path.clone(),
                        kind: EntryKind::Const,
                        visibility: "pub".to_owned(),
                        signature: format!("pub const {}: {}", node.ident, render_type(&node.ty)),
                        location: file.span_location(node.ident.span()),
                    });
                    detect_item_leaks(
                        file,
                        &path,
                        item,
                        &imports,
                        &self.config.allowed_crates,
                        &mut self.leaked_types,
                    );
                }
                Item::Static(node) if matches!(node.vis, Visibility::Public(_)) => {
                    let path = join_path(module_prefix, &node.ident.to_string());
                    self.insert_entry(ManifestEntry {
                        path: path.clone(),
                        kind: EntryKind::Static,
                        visibility: "pub".to_owned(),
                        signature: format!("pub static {}: {}", node.ident, render_type(&node.ty)),
                        location: file.span_location(node.ident.span()),
                    });
                    detect_item_leaks(
                        file,
                        &path,
                        item,
                        &imports,
                        &self.config.allowed_crates,
                        &mut self.leaked_types,
                    );
                }
                _ => {}
            }
        }

        // Second pass for inherent impl blocks on public types in this module.
        for item in items {
            let Item::Impl(impl_block) = item else {
                continue;
            };
            if impl_block.trait_.is_some() {
                continue;
            }
            match evaluate_attrs(&impl_block.attrs, &self.config.enabled_features) {
                CfgEval::Included => {}
                CfgEval::Excluded => continue,
                CfgEval::Unsupported(reason) => {
                    self.coverage_gaps.push(CoverageGap {
                        kind: CoverageGapKind::UnsupportedCfg,
                        detail: reason,
                        location: file.span_location(impl_block.impl_token.span),
                    });
                    continue;
                }
            }
            let Some(type_name) = simple_type_ident(&impl_block.self_ty) else {
                continue;
            };
            if !public_types.contains(&type_name) {
                continue;
            }
            let owner_path = join_path(module_prefix, &type_name);
            for member in &impl_block.items {
                let ImplItem::Fn(method) = member else {
                    continue;
                };
                if !matches!(method.vis, Visibility::Public(_)) {
                    continue;
                }
                match evaluate_attrs(&method.attrs, &self.config.enabled_features) {
                    CfgEval::Included => {}
                    CfgEval::Excluded => continue,
                    CfgEval::Unsupported(reason) => {
                        self.coverage_gaps.push(CoverageGap {
                            kind: CoverageGapKind::UnsupportedCfg,
                            detail: reason,
                            location: file.span_location(method.sig.ident.span()),
                        });
                        continue;
                    }
                }
                let method_path = format!("{owner_path}::{}", method.sig.ident);
                self.insert_entry(ManifestEntry {
                    path: method_path.clone(),
                    kind: EntryKind::Method,
                    visibility: "pub".to_owned(),
                    signature: format!("pub {}", render_signature(&method.sig)),
                    location: file.span_location(method.sig.ident.span()),
                });
                detect_impl_fn_leaks(
                    file,
                    &method_path,
                    impl_block,
                    method,
                    &imports,
                    &self.config.allowed_crates,
                    &mut self.leaked_types,
                );
            }
        }
    }

    fn insert_entry(&mut self, entry: ManifestEntry) {
        if let Some(existing) = self.entries.get(&entry.path) {
            self.coverage_gaps.push(CoverageGap {
                kind: CoverageGapKind::AmbiguousExport,
                detail: format!(
                    "duplicate public export path `{}` (also at {})",
                    entry.path, existing.location
                ),
                location: entry.location.clone(),
            });
            return;
        }
        self.entries.insert(entry.path.clone(), entry);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangedEntry {
    pub path: String,
    pub before: ManifestEntry,
    pub after: ManifestEntry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurfaceVerdict {
    Unchanged,
    Changed,
    Incomplete,
}

/// Explicitly encodes that syntactic surface matching never proves semantic
/// compatibility (e.g., auto-trait Send/Sync loss via private fields).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SemanticCompatibility {
    NotInferred,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceDiff {
    pub removed: Vec<ManifestEntry>,
    pub added: Vec<ManifestEntry>,
    pub changed: Vec<ChangedEntry>,
    pub added_leaked_types: Vec<LeakedType>,
    pub removed_leaked_types: Vec<LeakedType>,
    pub persistent_leaked_types: Vec<LeakedType>,
    pub coverage_gaps: Vec<CoverageGap>,
    pub verdict: SurfaceVerdict,
    pub semantic_compatibility: SemanticCompatibility,
}

fn leak_identity(leak: &LeakedType) -> (&str, &str, &str) {
    (
        leak.item_path.as_str(),
        leak.external_crate.as_str(),
        leak.type_path.as_str(),
    )
}

pub fn compare_manifests(
    before: &StableSurfaceManifest,
    after: &StableSurfaceManifest,
) -> SurfaceDiff {
    let mut removed = Vec::new();
    let mut added = Vec::new();
    let mut changed = Vec::new();

    for (path, old_entry) in &before.entries {
        match after.entries.get(path) {
            None => removed.push(old_entry.clone()),
            Some(new_entry) => {
                if old_entry.kind != new_entry.kind
                    || old_entry.visibility != new_entry.visibility
                    || old_entry.signature != new_entry.signature
                {
                    changed.push(ChangedEntry {
                        path: path.clone(),
                        before: old_entry.clone(),
                        after: new_entry.clone(),
                    });
                }
            }
        }
    }

    for (path, new_entry) in &after.entries {
        if !before.entries.contains_key(path) {
            added.push(new_entry.clone());
        }
    }

    let before_leak_keys: BTreeSet<(&str, &str, &str)> =
        before.leaked_types.iter().map(leak_identity).collect();
    let after_leak_keys: BTreeSet<(&str, &str, &str)> =
        after.leaked_types.iter().map(leak_identity).collect();

    let mut added_leaked_types = Vec::new();
    let mut persistent_leaked_types = Vec::new();
    for leak in &after.leaked_types {
        if before_leak_keys.contains(&leak_identity(leak)) {
            persistent_leaked_types.push(leak.clone());
        } else {
            added_leaked_types.push(leak.clone());
        }
    }

    let removed_leaked_types: Vec<LeakedType> = before
        .leaked_types
        .iter()
        .filter(|leak| !after_leak_keys.contains(&leak_identity(leak)))
        .cloned()
        .collect();

    let mut coverage_gaps = before.coverage_gaps.clone();
    coverage_gaps.extend(after.coverage_gaps.iter().cloned());
    coverage_gaps.sort();
    coverage_gaps.dedup();

    let verdict = if !coverage_gaps.is_empty() {
        SurfaceVerdict::Incomplete
    } else if !removed.is_empty()
        || !added.is_empty()
        || !changed.is_empty()
        || !added_leaked_types.is_empty()
        || !removed_leaked_types.is_empty()
    {
        SurfaceVerdict::Changed
    } else {
        SurfaceVerdict::Unchanged
    };

    SurfaceDiff {
        removed,
        added,
        changed,
        added_leaked_types,
        removed_leaked_types,
        persistent_leaked_types,
        coverage_gaps,
        verdict,
        semantic_compatibility: SemanticCompatibility::NotInferred,
    }
}

fn join_path(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}::{name}")
    }
}

fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(node) => &node.attrs,
        Item::Enum(node) => &node.attrs,
        Item::ExternCrate(node) => &node.attrs,
        Item::Fn(node) => &node.attrs,
        Item::ForeignMod(node) => &node.attrs,
        Item::Impl(node) => &node.attrs,
        Item::Macro(node) => &node.attrs,
        Item::Mod(node) => &node.attrs,
        Item::Static(node) => &node.attrs,
        Item::Struct(node) => &node.attrs,
        Item::Trait(node) => &node.attrs,
        Item::TraitAlias(node) => &node.attrs,
        Item::Type(node) => &node.attrs,
        Item::Union(node) => &node.attrs,
        Item::Use(node) => &node.attrs,
        _ => &[],
    }
}

fn is_item_public_or_macro(item: &Item) -> bool {
    match item {
        Item::Macro(_) => true,
        Item::Const(node) => matches!(node.vis, Visibility::Public(_)),
        Item::Enum(node) => matches!(node.vis, Visibility::Public(_)),
        Item::Fn(node) => matches!(node.vis, Visibility::Public(_)),
        Item::Mod(node) => matches!(node.vis, Visibility::Public(_)),
        Item::Static(node) => matches!(node.vis, Visibility::Public(_)),
        Item::Struct(node) => matches!(node.vis, Visibility::Public(_)),
        Item::Trait(node) => matches!(node.vis, Visibility::Public(_)),
        Item::Type(node) => matches!(node.vis, Visibility::Public(_)),
        Item::Use(node) => matches!(node.vis, Visibility::Public(_)),
        _ => false,
    }
}

fn simple_type_ident(ty: &Type) -> Option<String> {
    let Type::Path(type_path) = ty else {
        return None;
    };
    type_path
        .path
        .segments
        .last()
        .map(|segment| segment.ident.to_string())
}

fn render_signature(sig: &syn::Signature) -> String {
    let mut out = String::new();
    if sig.constness.is_some() {
        out.push_str("const ");
    }
    if sig.asyncness.is_some() {
        out.push_str("async ");
    }
    if matches!(sig.safety, syn::Safety::Unsafe(_)) {
        out.push_str("unsafe ");
    }
    out.push_str("fn ");
    out.push_str(&sig.ident.to_string());
    out.push_str(&render_generics(&sig.generics));
    out.push('(');
    let params: Vec<String> = sig
        .inputs
        .iter()
        .map(|arg| match arg {
            FnArg::Receiver(receiver) => render_receiver(receiver),
            FnArg::Typed(pat_ty) => render_type(&pat_ty.ty),
        })
        .collect();
    out.push_str(&params.join(", "));
    out.push(')');
    if let ReturnType::Type(_, ty) = &sig.output {
        out.push_str(" -> ");
        out.push_str(&render_type(ty));
    }
    out.push_str(&render_where_clause(&sig.generics));
    out
}

fn item_span(item: &Item) -> proc_macro2::Span {
    match item {
        Item::Const(node) => node.ident.span(),
        Item::Enum(node) => node.ident.span(),
        Item::ExternCrate(node) => node.ident.span(),
        Item::Fn(node) => node.sig.ident.span(),
        Item::Impl(node) => node.impl_token.span,
        Item::Macro(node) => node
            .mac
            .path
            .segments
            .first()
            .map_or_else(proc_macro2::Span::call_site, |seg| seg.ident.span()),
        Item::Mod(node) => node.ident.span(),
        Item::Static(node) => node.ident.span(),
        Item::Struct(node) => node.ident.span(),
        Item::Trait(node) => node.ident.span(),
        Item::TraitAlias(node) => node.ident.span(),
        Item::Type(node) => node.ident.span(),
        Item::Union(node) => node.ident.span(),
        Item::Use(node) => node.use_token.span,
        _ => proc_macro2::Span::call_site(),
    }
}

fn render_receiver(receiver: &syn::Receiver) -> String {
    match &receiver.kind {
        ReceiverKind::Typed(_, ty) => format!("self: {}", render_type(ty)),
        ReceiverKind::Reference(_, lifetime, mutability) => {
            let mut out = "&".to_owned();
            if let Some(lt) = lifetime {
                out.push_str(&lt.to_string());
                out.push(' ');
            }
            if mutability.is_some() {
                out.push_str("mut ");
            }
            out.push_str("self");
            out
        }
        ReceiverKind::Value => {
            if receiver.mutability.is_some() {
                "mut self".to_owned()
            } else {
                "self".to_owned()
            }
        }
        _ => "self".to_owned(),
    }
}

fn render_struct(node: &syn::ItemStruct) -> String {
    let mut out = format!(
        "pub struct {}{}",
        node.ident,
        render_generics(&node.generics)
    );
    match &node.fields {
        syn::Fields::Named(named) => {
            let pub_fields: Vec<String> = named
                .named
                .iter()
                .filter(|field| matches!(field.vis, Visibility::Public(_)))
                .map(|field| {
                    let name = field
                        .ident
                        .as_ref()
                        .map_or_else(|| "_".to_owned(), ToString::to_string);
                    format!("pub {name}: {}", render_type(&field.ty))
                })
                .collect();
            if !pub_fields.is_empty() {
                out.push_str(" { ");
                out.push_str(&pub_fields.join(", "));
                out.push_str(" }");
            }
        }
        syn::Fields::Unnamed(unnamed) => {
            let pub_fields: Vec<String> = unnamed
                .unnamed
                .iter()
                .enumerate()
                .filter(|(_, field)| matches!(field.vis, Visibility::Public(_)))
                .map(|(idx, field)| format!("pub {idx}: {}", render_type(&field.ty)))
                .collect();
            if !pub_fields.is_empty() {
                out.push('(');
                out.push_str(&pub_fields.join(", "));
                out.push(')');
            }
        }
        syn::Fields::Unit => {}
    }
    out.push_str(&render_where_clause(&node.generics));
    out
}

fn render_enum(node: &syn::ItemEnum) -> String {
    let variants: Vec<String> = node
        .variants
        .iter()
        .filter(|variant| !is_test_only(&variant.attrs))
        .map(|variant| match &variant.fields {
            syn::Fields::Unit => variant.ident.to_string(),
            syn::Fields::Unnamed(unnamed) => {
                let tys: Vec<String> = unnamed
                    .unnamed
                    .iter()
                    .map(|field| render_type(&field.ty))
                    .collect();
                format!("{}({})", variant.ident, tys.join(", "))
            }
            syn::Fields::Named(named) => {
                let fields: Vec<String> = named
                    .named
                    .iter()
                    .map(|field| {
                        let name = field
                            .ident
                            .as_ref()
                            .map_or_else(|| "_".to_owned(), ToString::to_string);
                        format!("{name}: {}", render_type(&field.ty))
                    })
                    .collect();
                format!("{} {{ {} }}", variant.ident, fields.join(", "))
            }
        })
        .collect();
    format!(
        "pub enum {}{}{} {{ {} }}",
        node.ident,
        render_generics(&node.generics),
        render_where_clause(&node.generics),
        variants.join(", ")
    )
}

fn render_trait(node: &syn::ItemTrait) -> String {
    let members: Vec<String> = node
        .items
        .iter()
        .filter_map(|item| match item {
            TraitItem::Fn(func) if !is_test_only(&func.attrs) => Some(render_signature(&func.sig)),
            TraitItem::Type(assoc) if !is_test_only(&assoc.attrs) => {
                Some(format!("type {}", assoc.ident))
            }
            TraitItem::Const(constant) if !is_test_only(&constant.attrs) => Some(format!(
                "const {}: {}",
                constant.ident,
                render_type(&constant.ty)
            )),
            _ => None,
        })
        .collect();
    format!(
        "pub trait {}{}{} {{ {} }}",
        node.ident,
        render_generics(&node.generics),
        render_where_clause(&node.generics),
        members.join("; ")
    )
}

fn render_generics(generics: &Generics) -> String {
    if generics.params.is_empty() {
        return String::new();
    }
    let params: Vec<String> = generics
        .params
        .iter()
        .map(|param| match param {
            GenericParam::Lifetime(lt) => lt.lifetime.to_string(),
            GenericParam::Type(tp) => {
                if tp.bounds.is_empty() {
                    tp.ident.to_string()
                } else {
                    let bounds: Vec<String> = tp.bounds.iter().map(render_bound).collect();
                    format!("{}: {}", tp.ident, bounds.join(" + "))
                }
            }
            GenericParam::Const(cp) => {
                format!("const {}: {}", cp.ident, render_type(&cp.ty))
            }
        })
        .collect();
    format!("<{}>", params.join(", "))
}

fn render_where_clause(generics: &Generics) -> String {
    let Some(where_clause) = &generics.where_clause else {
        return String::new();
    };
    if where_clause.predicates.is_empty() {
        return String::new();
    }
    let preds: Vec<String> = where_clause
        .predicates
        .iter()
        .map(|pred| match pred {
            WherePredicate::Type(tp) => {
                let bounds: Vec<String> = tp.bounds.iter().map(render_bound).collect();
                format!("{}: {}", render_type(&tp.bounded_ty), bounds.join(" + "))
            }
            WherePredicate::Lifetime(lt) => {
                let bounds: Vec<String> = lt.bounds.iter().map(ToString::to_string).collect();
                format!("{}: {}", lt.lifetime, bounds.join(" + "))
            }
            _ => "<predicate>".to_owned(),
        })
        .collect();
    format!(" where {}", preds.join(", "))
}

fn render_bound(bound: &TypeParamBound) -> String {
    match bound {
        TypeParamBound::Trait(trait_bound) => render_path(&trait_bound.path),
        TypeParamBound::Lifetime(lt) => lt.to_string(),
        _ => "<bound>".to_owned(),
    }
}

fn render_path(path: &syn::Path) -> String {
    let mut out = if path.leading_colon.is_some() {
        "::".to_owned()
    } else {
        String::new()
    };
    let segments: Vec<String> = path
        .segments
        .iter()
        .map(|segment| {
            let mut seg = segment.ident.to_string();
            match &segment.arguments {
                PathArguments::None => {}
                PathArguments::AngleBracketed(args) => {
                    let rendered: Vec<String> = args
                        .args
                        .iter()
                        .map(|arg| match arg {
                            GenericArgument::Lifetime(lt) => lt.to_string(),
                            GenericArgument::Type(ty) => render_type(ty),
                            GenericArgument::AssocType(assoc) => {
                                format!("{} = {}", assoc.ident, render_type(&assoc.ty))
                            }
                            _ => "_".to_owned(),
                        })
                        .collect();
                    seg.push('<');
                    seg.push_str(&rendered.join(", "));
                    seg.push('>');
                }
                PathArguments::Parenthesized(args) => {
                    let inputs: Vec<String> =
                        args.inputs.iter().map(|arg| render_type(&arg.ty)).collect();
                    seg.push('(');
                    seg.push_str(&inputs.join(", "));
                    seg.push(')');
                    if let ReturnType::Type(_, ret) = &args.output {
                        seg.push_str(" -> ");
                        seg.push_str(&render_type(ret));
                    }
                }
            }
            seg
        })
        .collect();
    out.push_str(&segments.join("::"));
    out
}

fn render_type(ty: &Type) -> String {
    match ty {
        Type::Path(type_path) => render_path(&type_path.path),
        Type::Reference(reference) => {
            let mut out = "&".to_owned();
            if let Some(lt) = &reference.lifetime {
                out.push_str(&lt.to_string());
                out.push(' ');
            }
            if reference.mutability.is_some() {
                out.push_str("mut ");
            }
            out.push_str(&render_type(&reference.elem));
            out
        }
        Type::Tuple(tuple) => {
            let elems: Vec<String> = tuple.elems.iter().map(render_type).collect();
            format!("({})", elems.join(", "))
        }
        Type::Slice(slice) => format!("[{}]", render_type(&slice.elem)),
        Type::Array(array) => format!("[{}; _]", render_type(&array.elem)),
        Type::Ptr(ptr) => {
            let mutability = match ptr.mutability {
                PointerMutability::Mut(_) => "mut",
                PointerMutability::Const(_) => "const",
            };
            format!("*{mutability} {}", render_type(&ptr.elem))
        }
        Type::FnPtr(bare) => {
            let inputs: Vec<String> = bare.inputs.iter().map(|arg| render_type(&arg.ty)).collect();
            let ret = match &bare.output {
                ReturnType::Default => String::new(),
                ReturnType::Type(_, ty) => format!(" -> {}", render_type(ty)),
            };
            format!("fn({}){ret}", inputs.join(", "))
        }
        Type::ImplTrait(impl_trait) => {
            let bounds: Vec<String> = impl_trait.bounds.iter().map(render_bound).collect();
            format!("impl {}", bounds.join(" + "))
        }
        Type::TraitObject(trait_obj) => {
            let bounds: Vec<String> = trait_obj.bounds.iter().map(render_bound).collect();
            format!("dyn {}", bounds.join(" + "))
        }
        Type::Never(_) => "!".to_owned(),
        Type::Infer(_) => "_".to_owned(),
        _ => "<type>".to_owned(),
    }
}
