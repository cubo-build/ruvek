// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Revision-aware Rust symbol index with provenance, conditional compilation,
//! generated-declaration coverage reporting, and isolated external evidence.
//!
//! Reuses Ruvek's existing Cargo manifest inventory (`project::manifests`) and
//! source discovery (`check::sources`) with single-pass `syn` parsing. Text and
//! structured lookups execute the exact same library query path.

mod cfg;
mod external;
mod extract;
mod provenance;
mod query;
mod uses;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use crate::check::CheckErrorKind;
use crate::check::sources;
use crate::project::manifests::{self, ManifestOutcome};

pub use cfg::CfgState;
pub use external::{
    ExternalRecord, ExternalRejectionReason, RejectedExternalRecord, SupplementaryCoverage,
    SupplementaryFact, ValidityScope,
};
pub use extract::{
    CoverageGap, CoverageGapKind, SymbolKind, SymbolLocation, SymbolRecord, SymbolVisibility,
};
pub use provenance::{
    FeatureConfig, SnapshotRevision, WorkingChange, WorkingChangeKind, WorkingTreeState,
};
pub use query::{
    CoverageStatus, IndexCoverage, LookupStatus, QueryResult, SymbolMatch, SymbolQuery,
};

use provenance::Sha256;

/// Configuration for building a [`SymbolSnapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IndexOptions {
    revision_label: Option<String>,
    working_changes: Vec<WorkingChange>,
    working_status_known: bool,
    feature_config: FeatureConfig,
}

impl IndexOptions {
    /// Creates default indexing options (clean/unknown working tree, default features).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Attaches an optional VCS commit SHA or caller revision label.
    #[must_use]
    pub fn with_revision_label(mut self, label: impl Into<String>) -> Self {
        self.revision_label = Some(label.into());
        self
    }

    /// Records the observed local working-tree changes for this snapshot.
    #[must_use]
    pub fn with_working_changes<I>(mut self, changes: I) -> Self
    where
        I: IntoIterator<Item = WorkingChange>,
    {
        self.working_changes = changes.into_iter().collect();
        self.working_status_known = true;
        self
    }

    /// Sets the active feature and `cfg` configuration for this snapshot.
    #[must_use]
    pub fn with_feature_config(mut self, config: FeatureConfig) -> Self {
        self.feature_config = config;
        self
    }

    /// Configured revision label, if any.
    #[must_use]
    pub fn revision_label(&self) -> Option<&str> {
        self.revision_label.as_deref()
    }

    /// Configured feature and `cfg` set.
    #[must_use]
    pub fn feature_config(&self) -> &FeatureConfig {
        &self.feature_config
    }
}

/// Error returned when a previously built [`SymbolSnapshot`] no longer matches
/// the current workspace source state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaleSnapshotError {
    snapshot_fingerprint: String,
    current_fingerprint: String,
    detail: String,
}

impl StaleSnapshotError {
    /// Fingerprint recorded when the stale snapshot was built.
    #[must_use]
    pub fn snapshot_fingerprint(&self) -> &str {
        &self.snapshot_fingerprint
    }

    /// Fingerprint observed in the current workspace state.
    #[must_use]
    pub fn current_fingerprint(&self) -> &str {
        &self.current_fingerprint
    }

    /// Human-readable description of why the snapshot is stale.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for StaleSnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "stale symbol snapshot (snapshot={}, current={}): {}",
            self.snapshot_fingerprint, self.current_fingerprint, self.detail
        )
    }
}

impl std::error::Error for StaleSnapshotError {}

/// Immutable, revision-bound snapshot of indexed Rust symbols for a workspace or crate root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolSnapshot {
    revision: SnapshotRevision,
    coverage: IndexCoverage,
    symbols: Vec<SymbolRecord>,
    package_dependencies: BTreeMap<String, BTreeSet<String>>,
}

impl SymbolSnapshot {
    /// Builds a fresh symbol snapshot from `root` using existing manifest and source discovery.
    #[must_use]
    pub fn build(root: &Path, options: &IndexOptions) -> Self {
        let normalized_root: PathBuf = root.components().collect();
        let mut gaps = Vec::new();

        // Reuse `project::manifests` when a Cargo.toml exists at `root`.
        let mut package_roots: Vec<(PathBuf, String)> = Vec::new();
        let mut package_dependencies: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut package_features: BTreeMap<String, manifests::DeclaredFeatures> = BTreeMap::new();
        let manifest_fingerprint = if normalized_root.join("Cargo.toml").is_file() {
            let inventory = match options.revision_label() {
                Some(label) => manifests::reconcile_at_revision(&normalized_root, label),
                None => manifests::reconcile(&normalized_root),
            };
            if inventory.outcome() == ManifestOutcome::Incomplete {
                for issue in inventory.issues() {
                    gaps.push(CoverageGap::new(
                        issue.path().to_path_buf(),
                        CoverageGapKind::Discovery,
                        None,
                        format!(
                            "manifest issue ({}): {}",
                            issue.kind().as_str(),
                            issue.message()
                        ),
                    ));
                }
            }
            for member in inventory.members() {
                let crate_ident = member.declared_name().replace('-', "_");
                let pkg_dir = if member.package_dir() == Path::new(".") {
                    PathBuf::new()
                } else {
                    member.package_dir().to_path_buf()
                };
                package_roots.push((pkg_dir, crate_ident.clone()));
                package_features.insert(crate_ident.clone(), member.declared_features().clone());
                let deps = package_dependencies.entry(crate_ident).or_default();
                for opt_dep in member.declared_features().optional_dependencies() {
                    deps.insert(opt_dep.clone());
                }
            }
            Some(inventory.revision().fingerprint().to_owned())
        } else {
            None
        };

        // Sort package roots longest-first so nested workspace members match before root.
        package_roots.sort_by(|a, b| {
            b.0.components()
                .count()
                .cmp(&a.0.components().count())
                .then_with(|| a.0.cmp(&b.0))
        });

        let working_tree = WorkingTreeState::from_changes(
            options.working_changes.clone(),
            options.working_status_known,
        );

        let (discovery, check_report) = sources::discover_single_root_with_report(&normalized_root);
        for diagnostic in check_report.diagnostics() {
            let kind = match diagnostic.error_kind() {
                Some(CheckErrorKind::Read) => CoverageGapKind::Read,
                Some(CheckErrorKind::Parse) => CoverageGapKind::Parse,
                _ => CoverageGapKind::Discovery,
            };
            gaps.push(CoverageGap::new(
                diagnostic.location().path().to_path_buf(),
                kind,
                diagnostic.location().position().map(|(line, _)| line),
                diagnostic.message(),
            ));
        }

        let mut hasher = Sha256::new();
        hasher.update(b"ruvek-project-symbols-v1\0");
        if let Some(ref mf) = manifest_fingerprint {
            hasher.update(b"manifest:");
            hasher.update(mf.as_bytes());
            hasher.update(b"\0");
        }
        hasher.update(b"working:");
        hasher.update(working_tree.digest().as_bytes());
        hasher.update(b"\0");
        options.feature_config().hash_into(&mut hasher);

        let discovered_files = discovery.files.len();
        let mut parsed_files = 0usize;
        let mut parsed_map: BTreeMap<PathBuf, ParsedSource> = BTreeMap::new();
        let mut unparsed_files: BTreeSet<PathBuf> = BTreeSet::new();

        for file in discovery.files {
            let norm_display =
                normalize_rel_path(&file.display_path).unwrap_or_else(|| file.display_path.clone());
            hasher.update(b"file:");
            hasher.update(norm_display.to_string_lossy().as_bytes());
            hasher.update(b"\0");

            let text = match fs::read_to_string(&file.disk_path) {
                Ok(text) => text,
                Err(error) => {
                    hasher.update(b"read-err:");
                    hasher.update(error.to_string().as_bytes());
                    hasher.update(b"\0");
                    gaps.push(CoverageGap::new(
                        norm_display.clone(),
                        CoverageGapKind::Read,
                        None,
                        error.to_string(),
                    ));
                    unparsed_files.insert(norm_display);
                    continue;
                }
            };
            hasher.update(&(text.len() as u64).to_be_bytes());
            hasher.update(text.as_bytes());
            hasher.update(b"\0");

            match syn::parse_file(&text) {
                Ok(parsed) => {
                    parsed_files += 1;
                    parsed_map.insert(norm_display, ParsedSource { text, parsed });
                }
                Err(error) => {
                    let span = error.span().start();
                    gaps.push(CoverageGap::new(
                        norm_display.clone(),
                        CoverageGapKind::Parse,
                        Some(span.line),
                        error.to_string(),
                    ));
                    unparsed_files.insert(norm_display);
                }
            }
        }

        // Walk only the real Rust module tree starting from crate roots.
        // Orphan `.rs` files that are not attached via `mod` are never indexed as active modules.
        let mut symbols = Vec::new();
        let empty_deps = BTreeSet::new();
        let crate_roots = discover_crate_roots(
            &normalized_root,
            &package_roots,
            &parsed_map,
            &unparsed_files,
            &mut gaps,
        );
        if discovered_files > 0 && crate_roots.is_empty() {
            gaps.push(CoverageGap::new(
                PathBuf::from("."),
                CoverageGapKind::Discovery,
                None,
                "no crate root (lib.rs, main.rs, or declared [lib]/[[bin]] path) was found for discovered Rust source files",
            ));
        }
        let mut walker = ModuleWalker {
            parsed_map: &parsed_map,
            unparsed_files: &unparsed_files,
            symbols: &mut symbols,
            gaps: &mut gaps,
            visited: BTreeSet::new(),
        };

        for root_entry in crate_roots {
            let pkg_deps = root_entry
                .crate_name
                .as_deref()
                .and_then(|name| package_dependencies.get(name))
                .unwrap_or(&empty_deps);
            let declared_features = root_entry
                .crate_name
                .as_deref()
                .and_then(|name| package_features.get(name));
            let resolved_features = options
                .feature_config()
                .resolve_for_package(declared_features);
            walker.walk_file(
                &root_entry.file_path,
                &root_entry.module_root,
                &resolved_features,
                pkg_deps,
                CfgState::Active,
                &[],
                true,
                0,
            );
        }

        symbols.sort_by(|left, right| {
            left.qualified_name()
                .cmp(right.qualified_name())
                .then_with(|| left.location().cmp(right.location()))
                .then_with(|| left.signature().cmp(right.signature()))
        });

        let inactive_cfg_symbols = symbols
            .iter()
            .filter(|symbol| symbol.cfg_state() == CfgState::Inactive)
            .count();

        let revision = SnapshotRevision::new(
            hasher.finish_hex(),
            manifest_fingerprint,
            options.revision_label.clone(),
            working_tree,
            options.feature_config.clone(),
        );
        let coverage = IndexCoverage::new(
            discovered_files,
            parsed_files,
            symbols.len(),
            inactive_cfg_symbols,
            gaps,
        );

        Self {
            revision,
            coverage,
            symbols,
            package_dependencies,
        }
    }

    /// Snapshot revision, working-tree state, and feature configuration.
    #[must_use]
    pub fn revision(&self) -> &SnapshotRevision {
        &self.revision
    }

    /// Indexing coverage accounting for this snapshot.
    #[must_use]
    pub fn coverage(&self) -> &IndexCoverage {
        &self.coverage
    }

    /// All source-extracted symbols in deterministic order.
    #[must_use]
    pub fn symbols(&self) -> &[SymbolRecord] {
        &self.symbols
    }

    /// Known package-level optional dependencies keyed by crate identifier.
    #[must_use]
    pub fn package_dependencies(&self) -> &BTreeMap<String, BTreeSet<String>> {
        &self.package_dependencies
    }

    /// Executes a structured symbol query against this snapshot.
    #[must_use]
    pub fn query(&self, query: &SymbolQuery) -> QueryResult {
        QueryResult::execute(query, &self.symbols, &self.revision, &self.coverage)
    }

    /// Executes the exact same library query and renders its deterministic plain-text view.
    #[must_use]
    pub fn query_text(&self, query: &SymbolQuery) -> String {
        self.query(query).render_text()
    }

    /// Verifies that this snapshot's revision still matches the live workspace at `root`.
    pub fn verify_against(&self, root: &Path) -> Result<(), StaleSnapshotError> {
        let mut options =
            IndexOptions::new().with_feature_config(self.revision.feature_config().clone());
        if let Some(label) = self.revision.revision_label() {
            options = options.with_revision_label(label);
        }
        if self.revision.working_tree().status_known() {
            options = options
                .with_working_changes(self.revision.working_tree().changes().iter().cloned());
        }
        let current = Self::build(root, &options);
        self.verify_against_snapshot(&current)
    }

    /// Verifies that this snapshot's revision matches another freshly built snapshot.
    pub fn verify_against_snapshot(&self, current: &Self) -> Result<(), StaleSnapshotError> {
        if self.revision.source_fingerprint() != current.revision.source_fingerprint() {
            return Err(StaleSnapshotError {
                snapshot_fingerprint: self.revision.source_fingerprint().to_owned(),
                current_fingerprint: current.revision.source_fingerprint().to_owned(),
                detail: "workspace sources or manifests changed since snapshot was captured"
                    .to_owned(),
            });
        }
        Ok(())
    }

    /// Queries this snapshot only after verifying freshness against `root`.
    ///
    /// If the workspace changed since this snapshot was captured (for example a function
    /// was removed), stale matches are withheld and `LookupStatus::Stale` is returned
    /// with an explicit unavailable-coverage gap.
    #[must_use]
    pub fn query_fresh(&self, root: &Path, query: &SymbolQuery) -> QueryResult {
        match self.verify_against(root) {
            Ok(()) => self.query(query),
            Err(stale) => QueryResult::stale(
                query,
                self.revision.clone(),
                self.coverage.clone(),
                CoverageGap::new(
                    PathBuf::from("."),
                    CoverageGapKind::StaleSnapshot,
                    None,
                    stale.to_string(),
                ),
            ),
        }
    }
}

/// Convenience entry point for building a [`SymbolSnapshot`] with default options.
#[must_use]
pub fn index(root: &Path) -> SymbolSnapshot {
    SymbolSnapshot::build(root, &IndexOptions::new())
}

/// Convenience entry point for building a [`SymbolSnapshot`] with explicit options.
#[must_use]
pub fn index_with_options(root: &Path, options: &IndexOptions) -> SymbolSnapshot {
    SymbolSnapshot::build(root, options)
}

struct ParsedSource {
    text: String,
    parsed: syn::File,
}

struct CrateRoot {
    file_path: PathBuf,
    crate_name: Option<String>,
    module_root: String,
}

const MAX_MODULE_DEPTH: usize = 64;

struct ModuleWalker<'a> {
    parsed_map: &'a BTreeMap<PathBuf, ParsedSource>,
    unparsed_files: &'a BTreeSet<PathBuf>,
    symbols: &'a mut Vec<SymbolRecord>,
    gaps: &'a mut Vec<CoverageGap>,
    visited: BTreeSet<(PathBuf, String, CfgState)>,
}

impl ModuleWalker<'_> {
    #[expect(
        clippy::too_many_arguments,
        reason = "recursive module-graph walker tracking file, logical path, cfg, and depth"
    )]
    fn walk_file(
        &mut self,
        file_path: &Path,
        module_root: &str,
        resolved_features: &provenance::ResolvedFeatureConfig<'_>,
        pkg_deps: &BTreeSet<String>,
        inherited_cfg: CfgState,
        inherited_predicates: &[String],
        is_mod_dir_root: bool,
        depth: usize,
    ) {
        if depth > MAX_MODULE_DEPTH {
            self.gaps.push(CoverageGap::new(
                file_path.to_path_buf(),
                CoverageGapKind::Discovery,
                None,
                format!("module graph exceeded maximum depth of {MAX_MODULE_DEPTH}"),
            ));
            return;
        }
        if !self.visited.insert((
            file_path.to_path_buf(),
            module_root.to_owned(),
            inherited_cfg,
        )) {
            return;
        }
        let Some(source) = self.parsed_map.get(file_path) else {
            return;
        };

        let extracted = extract::extract_file(
            file_path,
            module_root,
            &source.text,
            &source.parsed,
            resolved_features,
            pkg_deps,
            inherited_cfg,
            inherited_predicates,
        );
        self.symbols.extend(extracted.symbols);
        self.gaps.extend(extracted.gaps);

        let file_parent = file_path.parent().unwrap_or_else(|| Path::new(""));
        let base_search_dir = if is_mod_dir_root
            || file_path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| matches!(n, "lib.rs" | "main.rs" | "mod.rs"))
        {
            file_parent.to_path_buf()
        } else {
            let stem = file_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            file_parent.join(stem)
        };

        for child in extracted.out_of_line_mods {
            let (resolved, child_is_mod_dir_root) = if let Some(ref explicit_path) = child.path_attr
            {
                let mut base = if child.inline_parents.is_empty() {
                    file_parent.to_path_buf()
                } else {
                    let mut dir = base_search_dir.clone();
                    for parent in &child.inline_parents {
                        dir.push(parent);
                    }
                    dir
                };
                base.push(explicit_path);
                let candidate = normalize_rel_path(&base);
                let found = candidate
                    .filter(|p| self.parsed_map.contains_key(p) || self.unparsed_files.contains(p));
                (found, true)
            } else {
                let mut dir = base_search_dir.clone();
                for parent in &child.inline_parents {
                    dir.push(parent);
                }
                let flat = normalize_rel_path(&dir.join(format!("{}.rs", child.name)));
                let nested = normalize_rel_path(&dir.join(&child.name).join("mod.rs"));
                if let Some(p) = flat
                    .filter(|p| self.parsed_map.contains_key(p) || self.unparsed_files.contains(p))
                {
                    (Some(p), false)
                } else if let Some(p) = nested
                    .filter(|p| self.parsed_map.contains_key(p) || self.unparsed_files.contains(p))
                {
                    (Some(p), true)
                } else {
                    (None, false)
                }
            };

            match resolved {
                Some(target_path) if self.parsed_map.contains_key(&target_path) => {
                    self.walk_file(
                        &target_path,
                        &child.logical_module_path,
                        resolved_features,
                        pkg_deps,
                        child.cfg_state,
                        &child.cfg_predicates,
                        child_is_mod_dir_root,
                        depth + 1,
                    );
                }
                Some(_) => {
                    // Already recorded as Read or Parse gap in `unparsed_files`.
                }
                None if child.cfg_state != CfgState::Inactive => {
                    self.gaps.push(CoverageGap::new(
                        file_path.to_path_buf(),
                        CoverageGapKind::Discovery,
                        Some(child.line),
                        format!(
                            "declared module '{}' could not be resolved to a discovered source file",
                            child.name
                        ),
                    ));
                }
                None => {}
            }
        }
    }
}

fn discover_crate_roots(
    workspace_root: &Path,
    package_roots: &[(PathBuf, String)],
    parsed_map: &BTreeMap<PathBuf, ParsedSource>,
    unparsed_files: &BTreeSet<PathBuf>,
    gaps: &mut Vec<CoverageGap>,
) -> Vec<CrateRoot> {
    let mut roots = Vec::new();
    let mut seen = BTreeSet::new();

    if !package_roots.is_empty() {
        for (pkg_dir, crate_name) in package_roots {
            let manifest_disk = if pkg_dir.as_os_str().is_empty() {
                workspace_root.join("Cargo.toml")
            } else {
                workspace_root.join(pkg_dir).join("Cargo.toml")
            };
            let manifest_targets = parse_manifest_targets(&manifest_disk);

            let src_dir = if pkg_dir.as_os_str().is_empty() {
                PathBuf::from("src")
            } else {
                pkg_dir.join("src")
            };

            // Library root: `[lib] name` and `[lib] path` are independent.
            let lib_mod_name = manifest_targets
                .lib_name
                .as_deref()
                .map(|n| n.replace('-', "_"))
                .unwrap_or_else(|| crate_name.clone());
            let (lib_candidate, lib_required) =
                if let Some(explicit_path) = manifest_targets.lib_path {
                    let full = if pkg_dir.as_os_str().is_empty() {
                        PathBuf::from(explicit_path)
                    } else {
                        pkg_dir.join(explicit_path)
                    };
                    (full, true)
                } else {
                    (src_dir.join("lib.rs"), false)
                };

            if let Some(norm) = normalize_rel_path(&lib_candidate) {
                if parsed_map.contains_key(&norm) {
                    if seen.insert(norm.clone()) {
                        roots.push(CrateRoot {
                            file_path: norm,
                            crate_name: Some(crate_name.clone()),
                            module_root: lib_mod_name,
                        });
                    }
                } else if lib_required && !unparsed_files.contains(&norm) {
                    gaps.push(CoverageGap::new(
                        norm,
                        CoverageGapKind::Discovery,
                        None,
                        format!(
                            "declared [lib] path for package '{crate_name}' was not found among discovered Rust sources"
                        ),
                    ));
                }
            } else if lib_required {
                gaps.push(CoverageGap::new(
                    lib_candidate,
                    CoverageGapKind::Discovery,
                    None,
                    format!(
                        "declared [lib] path for package '{crate_name}' escapes workspace root"
                    ),
                ));
            }

            // Explicit `[[bin]]` targets declared in `Cargo.toml`.
            for (explicit_path, explicit_name) in manifest_targets.bins {
                let full = if pkg_dir.as_os_str().is_empty() {
                    PathBuf::from(&explicit_path)
                } else {
                    pkg_dir.join(&explicit_path)
                };
                let mod_name = explicit_name
                    .map(|n| n.replace('-', "_"))
                    .unwrap_or_else(|| crate_name.clone());
                if let Some(norm) = normalize_rel_path(&full) {
                    if parsed_map.contains_key(&norm) {
                        if seen.insert(norm.clone()) {
                            roots.push(CrateRoot {
                                file_path: norm,
                                crate_name: Some(crate_name.clone()),
                                module_root: mod_name,
                            });
                        }
                    } else if !unparsed_files.contains(&norm) {
                        gaps.push(CoverageGap::new(
                            norm,
                            CoverageGapKind::Discovery,
                            None,
                            format!(
                                "declared [[bin]] path for package '{crate_name}' was not found among discovered Rust sources"
                            ),
                        ));
                    }
                }
            }

            // Conventional `src/main.rs` and `src/bin/*` only when `autobins` is enabled.
            if manifest_targets.autobins {
                if let Some(norm) = normalize_rel_path(&src_dir.join("main.rs"))
                    && parsed_map.contains_key(&norm)
                    && seen.insert(norm.clone())
                {
                    roots.push(CrateRoot {
                        file_path: norm,
                        crate_name: Some(crate_name.clone()),
                        module_root: crate_name.clone(),
                    });
                }
                let bin_dir = src_dir.join("bin");
                for path in parsed_map.keys() {
                    if let Ok(rel) = path.strip_prefix(&bin_dir) {
                        let comps: Vec<&str> = rel
                            .components()
                            .filter_map(|c| match c {
                                std::path::Component::Normal(p) => p.to_str(),
                                _ => None,
                            })
                            .collect();
                        let bin_name = match comps.as_slice() {
                            [file] if file.ends_with(".rs") => file.strip_suffix(".rs"),
                            [dir, "main.rs"] => Some(*dir),
                            _ => None,
                        };
                        if let Some(bin_name) = bin_name
                            && seen.insert(path.clone())
                        {
                            roots.push(CrateRoot {
                                file_path: path.clone(),
                                crate_name: Some(crate_name.clone()),
                                module_root: bin_name.replace('-', "_"),
                            });
                        }
                    }
                }
            }
        }
    } else {
        for candidate in [
            PathBuf::from("src/lib.rs"),
            PathBuf::from("src/main.rs"),
            PathBuf::from("lib.rs"),
            PathBuf::from("main.rs"),
        ] {
            if let Some(norm) = normalize_rel_path(&candidate)
                && parsed_map.contains_key(&norm)
                && seen.insert(norm.clone())
            {
                roots.push(CrateRoot {
                    file_path: norm,
                    crate_name: None,
                    module_root: String::new(),
                });
            }
        }
    }

    roots
}

struct ManifestTargets {
    lib_path: Option<String>,
    lib_name: Option<String>,
    bins: Vec<(String, Option<String>)>,
    autobins: bool,
}

impl Default for ManifestTargets {
    fn default() -> Self {
        Self {
            lib_path: None,
            lib_name: None,
            bins: Vec::new(),
            autobins: true,
        }
    }
}

fn parse_manifest_targets(manifest_path: &Path) -> ManifestTargets {
    let Ok(text) = fs::read_to_string(manifest_path) else {
        return ManifestTargets::default();
    };
    let mut targets = ManifestTargets::default();
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Other,
        Package,
        Lib,
        Bin,
    }
    let mut section = Section::Other;
    let mut cur_bin_path: Option<String> = None;
    let mut cur_bin_name: Option<String> = None;

    let flush_bin = |path: &mut Option<String>,
                     name: &mut Option<String>,
                     bins: &mut Vec<(String, Option<String>)>| {
        if let Some(p) = path.take() {
            bins.push((p, name.take()));
        } else {
            *name = None;
        }
    };

    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            if section == Section::Bin {
                flush_bin(&mut cur_bin_path, &mut cur_bin_name, &mut targets.bins);
            }
            section = match line {
                "[package]" => Section::Package,
                "[lib]" => Section::Lib,
                "[[bin]]" => Section::Bin,
                _ => Section::Other,
            };
            continue;
        }
        if let Some((key, val)) = line.split_once('=') {
            let key = key.trim();
            let val = val.trim();
            if section == Section::Package && key == "autobins" {
                if val == "false" {
                    targets.autobins = false;
                } else if val == "true" {
                    targets.autobins = true;
                }
            } else if let Some(parsed) = parse_toml_string(val) {
                match (section, key) {
                    (Section::Lib, "path") => targets.lib_path = Some(parsed),
                    (Section::Lib, "name") => targets.lib_name = Some(parsed),
                    (Section::Bin, "path") => cur_bin_path = Some(parsed),
                    (Section::Bin, "name") => cur_bin_name = Some(parsed),
                    _ => {}
                }
            }
        }
    }
    if section == Section::Bin {
        flush_bin(&mut cur_bin_path, &mut cur_bin_name, &mut targets.bins);
    }
    targets
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_toml_string(val: &str) -> Option<String> {
    if let Some(inner) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next()? {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    other => out.push(other),
                }
            } else {
                out.push(ch);
            }
        }
        Some(out)
    } else {
        val.strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
            .map(ToOwned::to_owned)
    }
}

fn normalize_rel_path(path: &Path) -> Option<PathBuf> {
    let mut normal = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::Normal(part) => normal.push(part),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !normal.pop() {
                    return None;
                }
            }
            std::path::Component::Prefix(_) | std::path::Component::RootDir => return None,
        }
    }
    Some(normal)
}
