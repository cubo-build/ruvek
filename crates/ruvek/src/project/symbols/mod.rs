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
        let has_cargo_manifest = normalized_root.join("Cargo.toml").is_file();
        let mut package_members: Vec<PackageMember> = Vec::new();
        let mut package_dependencies: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut member_dependencies: BTreeMap<PathBuf, BTreeSet<String>> = BTreeMap::new();
        let mut member_features: BTreeMap<PathBuf, manifests::DeclaredFeatures> = BTreeMap::new();
        let manifest_fingerprint = if has_cargo_manifest {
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
                let manifest_path = normalize_rel_path(member.manifest_path())
                    .unwrap_or_else(|| member.manifest_path().to_path_buf());
                let pkg_dir = if member.package_dir() == Path::new(".") {
                    PathBuf::new()
                } else {
                    normalize_rel_path(member.package_dir())
                        .unwrap_or_else(|| member.package_dir().to_path_buf())
                };
                let declared_name = member.declared_name().to_owned();
                let default_crate_ident = declared_name.replace('-', "_");
                package_members.push(PackageMember {
                    pkg_dir,
                    manifest_path: manifest_path.clone(),
                    declared_name,
                    default_crate_ident,
                });
                member_features.insert(manifest_path.clone(), member.declared_features().clone());
                let deps = member_dependencies.entry(manifest_path).or_default();
                for opt_dep in member.declared_features().optional_dependencies() {
                    deps.insert(opt_dep.clone());
                }
            }
            Some(inventory.revision().fingerprint().to_owned())
        } else {
            None
        };

        // Sort package roots longest-first so nested workspace members match before root.
        package_members.sort_by(|a, b| {
            b.pkg_dir
                .components()
                .count()
                .cmp(&a.pkg_dir.components().count())
                .then_with(|| a.pkg_dir.cmp(&b.pkg_dir))
                .then_with(|| a.manifest_path.cmp(&b.manifest_path))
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
            has_cargo_manifest,
            &package_members,
            &member_dependencies,
            &parsed_map,
            &unparsed_files,
            &mut package_dependencies,
            &mut gaps,
        );
        if crate_roots.is_empty() && gaps.is_empty() {
            gaps.push(CoverageGap::new(
                PathBuf::from("."),
                CoverageGapKind::Discovery,
                None,
                if discovered_files > 0 {
                    "no crate root (lib.rs, main.rs, or declared [lib]/[[bin]] target) was found for discovered Rust source files"
                } else {
                    "no Rust source files or crate roots were discovered"
                },
            ));
        }
        let walked_roots = crate_roots.len();
        let mut walker = ModuleWalker {
            parsed_map: &parsed_map,
            unparsed_files: &unparsed_files,
            symbols: &mut symbols,
            gaps: &mut gaps,
            visited: BTreeSet::new(),
        };

        for root_entry in crate_roots {
            let pkg_deps = root_entry
                .manifest_path
                .as_deref()
                .and_then(|path| member_dependencies.get(path))
                .unwrap_or(&empty_deps);
            let declared_features = root_entry
                .manifest_path
                .as_deref()
                .and_then(|path| member_features.get(path));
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
            walked_roots,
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

struct PackageMember {
    pkg_dir: PathBuf,
    manifest_path: PathBuf,
    declared_name: String,
    default_crate_ident: String,
}

struct CrateRoot {
    file_path: PathBuf,
    manifest_path: Option<PathBuf>,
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

#[expect(
    clippy::too_many_arguments,
    reason = "internal crate-root discovery reconciling manifests, targets, and coverage gaps"
)]
fn discover_crate_roots(
    workspace_root: &Path,
    has_cargo_manifest: bool,
    package_members: &[PackageMember],
    member_dependencies: &BTreeMap<PathBuf, BTreeSet<String>>,
    parsed_map: &BTreeMap<PathBuf, ParsedSource>,
    unparsed_files: &BTreeSet<PathBuf>,
    package_dependencies: &mut BTreeMap<String, BTreeSet<String>>,
    gaps: &mut Vec<CoverageGap>,
) -> Vec<CrateRoot> {
    let mut roots = Vec::new();
    let mut seen_roots: BTreeSet<(PathBuf, String)> = BTreeSet::new();

    if has_cargo_manifest {
        if package_members.is_empty() {
            if gaps.is_empty() {
                gaps.push(CoverageGap::new(
                    PathBuf::from("Cargo.toml"),
                    CoverageGapKind::Discovery,
                    None,
                    "Cargo manifest declared no package members to index",
                ));
            }
            return roots;
        }

        let owner_manifest_of = |path: &Path| -> Option<&Path> {
            package_members
                .iter()
                .find(|m| m.pkg_dir.as_os_str().is_empty() || path.starts_with(&m.pkg_dir))
                .map(|m| m.manifest_path.as_path())
        };

        for member in package_members {
            let manifest_disk = workspace_root.join(&member.manifest_path);
            let manifest_targets = match parse_manifest_targets(&manifest_disk) {
                Ok(targets) => targets,
                Err(error) => {
                    gaps.push(CoverageGap::new(
                        member.manifest_path.clone(),
                        CoverageGapKind::Read,
                        None,
                        format!(
                            "failed to read manifest '{}' for target discovery: {error}",
                            member.manifest_path.display()
                        ),
                    ));
                    continue;
                }
            };

            let mut member_had_target_or_gap = false;
            for issue in &manifest_targets.issues {
                gaps.push(CoverageGap::new(
                    member.manifest_path.clone(),
                    CoverageGapKind::Discovery,
                    None,
                    format!(
                        "invalid target configuration in '{}': {issue}",
                        member.manifest_path.display()
                    ),
                ));
                member_had_target_or_gap = true;
            }

            let src_dir = if member.pkg_dir.as_os_str().is_empty() {
                PathBuf::from("src")
            } else {
                member.pkg_dir.join("src")
            };

            let mut claimed_files: BTreeSet<PathBuf> = BTreeSet::new();
            let mut lib_crate_ident: Option<String> = None;
            let mut bin_crate_idents: Vec<String> = Vec::new();

            // Library root: `[lib]` without `path` still requires `src/lib.rs`.
            let valid_lib_name = match manifest_targets.lib_name.as_deref() {
                Some(raw_name) if !is_valid_target_name(raw_name) => {
                    gaps.push(CoverageGap::new(
                        member.manifest_path.clone(),
                        CoverageGapKind::Discovery,
                        None,
                        format!(
                            "declared [lib] name '{raw_name}' for package '{}' is invalid",
                            member.declared_name
                        ),
                    ));
                    member_had_target_or_gap = true;
                    false
                }
                _ => true,
            };

            if valid_lib_name {
                let lib_mod_name = manifest_targets
                    .lib_name
                    .as_deref()
                    .map(|n| n.replace('-', "_"))
                    .unwrap_or_else(|| member.default_crate_ident.clone());

                let lib_target = if let Some(ref explicit_path) = manifest_targets.lib_path {
                    Some((join_member_path(&member.pkg_dir, explicit_path), true))
                } else if manifest_targets.has_lib {
                    Some((src_dir.join("lib.rs"), true))
                } else if manifest_targets.autolib {
                    Some((src_dir.join("lib.rs"), false))
                } else {
                    None
                };

                if let Some((lib_candidate, lib_required)) = lib_target {
                    if let Some(norm) = normalize_rel_path(&lib_candidate) {
                        if parsed_map.contains_key(&norm) {
                            claimed_files.insert(norm.clone());
                            lib_crate_ident = Some(lib_mod_name.clone());
                            member_had_target_or_gap = true;
                            if seen_roots.insert((norm.clone(), lib_mod_name.clone())) {
                                roots.push(CrateRoot {
                                    file_path: norm,
                                    manifest_path: Some(member.manifest_path.clone()),
                                    module_root: lib_mod_name,
                                });
                            }
                        } else if unparsed_files.contains(&norm) {
                            claimed_files.insert(norm);
                            lib_crate_ident = Some(lib_mod_name);
                            member_had_target_or_gap = true;
                        } else if lib_required {
                            lib_crate_ident = Some(lib_mod_name.clone());
                            member_had_target_or_gap = true;
                            gaps.push(CoverageGap::new(
                                norm,
                                CoverageGapKind::Discovery,
                                None,
                                format!(
                                    "declared [lib] target '{lib_mod_name}' for package '{}' was not found among discovered Rust sources",
                                    member.declared_name
                                ),
                            ));
                        }
                    } else if lib_required {
                        lib_crate_ident = Some(lib_mod_name);
                        member_had_target_or_gap = true;
                        gaps.push(CoverageGap::new(
                            lib_candidate,
                            CoverageGapKind::Discovery,
                            None,
                            format!(
                                "declared [lib] path for package '{}' escapes workspace root",
                                member.declared_name
                            ),
                        ));
                    }
                }
            }

            // Explicit `[[bin]]` targets declared in `Cargo.toml` (active regardless of `autobins`).
            for bin in manifest_targets.bins {
                member_had_target_or_gap = true;
                let Some(bin_name) = bin.name else {
                    gaps.push(CoverageGap::new(
                        member.manifest_path.clone(),
                        CoverageGapKind::Discovery,
                        None,
                        format!(
                            "declared [[bin]] target in package '{}' is missing required 'name'",
                            member.declared_name
                        ),
                    ));
                    continue;
                };
                if !is_valid_target_name(&bin_name) {
                    gaps.push(CoverageGap::new(
                        member.manifest_path.clone(),
                        CoverageGapKind::Discovery,
                        None,
                        format!(
                            "declared [[bin]] name '{bin_name}' for package '{}' is invalid",
                            member.declared_name
                        ),
                    ));
                    continue;
                }
                let mod_name = bin_name.replace('-', "_");

                if let Some(explicit_path) = bin.path {
                    let full = join_member_path(&member.pkg_dir, &explicit_path);
                    if let Some(norm) = normalize_rel_path(&full) {
                        if parsed_map.contains_key(&norm) {
                            claimed_files.insert(norm.clone());
                            bin_crate_idents.push(mod_name.clone());
                            if seen_roots.insert((norm.clone(), mod_name.clone())) {
                                roots.push(CrateRoot {
                                    file_path: norm,
                                    manifest_path: Some(member.manifest_path.clone()),
                                    module_root: mod_name,
                                });
                            }
                        } else if unparsed_files.contains(&norm) {
                            claimed_files.insert(norm);
                            bin_crate_idents.push(mod_name);
                        } else {
                            gaps.push(CoverageGap::new(
                                norm,
                                CoverageGapKind::Discovery,
                                None,
                                format!(
                                    "declared [[bin]] path for target '{bin_name}' in package '{}' was not found among discovered Rust sources",
                                    member.declared_name
                                ),
                            ));
                        }
                    } else {
                        gaps.push(CoverageGap::new(
                            full,
                            CoverageGapKind::Discovery,
                            None,
                            format!(
                                "declared [[bin]] path for target '{bin_name}' in package '{}' escapes workspace root",
                                member.declared_name
                            ),
                        ));
                    }
                } else {
                    let mut candidates = Vec::new();
                    if let Some(p) =
                        normalize_rel_path(&src_dir.join("bin").join(format!("{bin_name}.rs")))
                    {
                        candidates.push(p);
                    }
                    if let Some(p) =
                        normalize_rel_path(&src_dir.join("bin").join(&bin_name).join("main.rs"))
                    {
                        candidates.push(p);
                    }
                    if bin_name == member.declared_name
                        && let Some(p) = normalize_rel_path(&src_dir.join("main.rs"))
                    {
                        candidates.push(p);
                    }

                    let present: Vec<PathBuf> = candidates
                        .iter()
                        .filter(|p| parsed_map.contains_key(*p) || unparsed_files.contains(*p))
                        .cloned()
                        .collect();

                    if present.len() == 1 {
                        let norm = present[0].clone();
                        claimed_files.insert(norm.clone());
                        bin_crate_idents.push(mod_name.clone());
                        if parsed_map.contains_key(&norm)
                            && seen_roots.insert((norm.clone(), mod_name.clone()))
                        {
                            roots.push(CrateRoot {
                                file_path: norm,
                                manifest_path: Some(member.manifest_path.clone()),
                                module_root: mod_name,
                            });
                        }
                    } else if present.len() > 1 {
                        gaps.push(CoverageGap::new(
                            member.manifest_path.clone(),
                            CoverageGapKind::Discovery,
                            None,
                            format!(
                                "declared [[bin]] target '{bin_name}' in package '{}' matches multiple candidate source files",
                                member.declared_name
                            ),
                        ));
                    } else {
                        let expected = if bin_name == member.declared_name {
                            src_dir.join("main.rs")
                        } else {
                            src_dir.join("bin").join(format!("{bin_name}.rs"))
                        };
                        let gap_path = normalize_rel_path(&expected).unwrap_or(expected);
                        gaps.push(CoverageGap::new(
                            gap_path,
                            CoverageGapKind::Discovery,
                            None,
                            format!(
                                "declared [[bin]] target '{bin_name}' for package '{}' was not found among discovered Rust sources",
                                member.declared_name
                            ),
                        ));
                    }
                }
            }

            // Conventional `src/main.rs` and `src/bin/*` only when `autobins` is enabled.
            if manifest_targets.autobins {
                if let Some(norm) = normalize_rel_path(&src_dir.join("main.rs"))
                    && !claimed_files.contains(&norm)
                {
                    if parsed_map.contains_key(&norm) {
                        claimed_files.insert(norm.clone());
                        member_had_target_or_gap = true;
                        let mod_name = member.default_crate_ident.clone();
                        bin_crate_idents.push(mod_name.clone());
                        if seen_roots.insert((norm.clone(), mod_name.clone())) {
                            roots.push(CrateRoot {
                                file_path: norm,
                                manifest_path: Some(member.manifest_path.clone()),
                                module_root: mod_name,
                            });
                        }
                    } else if unparsed_files.contains(&norm) {
                        claimed_files.insert(norm);
                        member_had_target_or_gap = true;
                    }
                }
                let bin_dir = src_dir.join("bin");
                for path in parsed_map.keys() {
                    if !claimed_files.contains(path)
                        && owner_manifest_of(path) == Some(member.manifest_path.as_path())
                        && let Some(bin_name) = autobin_name_under(path, &bin_dir)
                    {
                        claimed_files.insert(path.clone());
                        member_had_target_or_gap = true;
                        let mod_name = bin_name.replace('-', "_");
                        bin_crate_idents.push(mod_name.clone());
                        if seen_roots.insert((path.clone(), mod_name.clone())) {
                            roots.push(CrateRoot {
                                file_path: path.clone(),
                                manifest_path: Some(member.manifest_path.clone()),
                                module_root: mod_name,
                            });
                        }
                    }
                }
                for path in unparsed_files {
                    if !claimed_files.contains(path)
                        && owner_manifest_of(path) == Some(member.manifest_path.as_path())
                        && autobin_name_under(path, &bin_dir).is_some()
                    {
                        member_had_target_or_gap = true;
                    }
                }
            }

            if !member_had_target_or_gap {
                gaps.push(CoverageGap::new(
                    member.manifest_path.clone(),
                    CoverageGapKind::Discovery,
                    None,
                    format!(
                        "package '{}' has no resolved library or binary target root",
                        member.declared_name
                    ),
                ));
            }

            if let Some(deps) = member_dependencies.get(&member.manifest_path) {
                if let Some(lib_ident) = lib_crate_ident {
                    package_dependencies
                        .entry(lib_ident)
                        .or_default()
                        .extend(deps.iter().cloned());
                } else if !bin_crate_idents.is_empty() {
                    for ident in bin_crate_idents {
                        package_dependencies
                            .entry(ident)
                            .or_default()
                            .extend(deps.iter().cloned());
                    }
                } else {
                    package_dependencies
                        .entry(member.default_crate_ident.clone())
                        .or_default()
                        .extend(deps.iter().cloned());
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
                && seen_roots.insert((norm.clone(), String::new()))
            {
                roots.push(CrateRoot {
                    file_path: norm,
                    manifest_path: None,
                    module_root: String::new(),
                });
            }
        }
    }

    roots
}

fn join_member_path(pkg_dir: &Path, rel: &str) -> PathBuf {
    if pkg_dir.as_os_str().is_empty() {
        PathBuf::from(rel)
    } else {
        pkg_dir.join(rel)
    }
}

fn is_valid_target_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

fn autobin_name_under<'a>(path: &'a Path, bin_dir: &Path) -> Option<&'a str> {
    let rel = path.strip_prefix(bin_dir).ok()?;
    let comps: Vec<&str> = rel
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(p) => p.to_str(),
            _ => None,
        })
        .collect();
    match comps.as_slice() {
        [file] if file.ends_with(".rs") => file.strip_suffix(".rs"),
        [dir, "main.rs"] => Some(*dir),
        _ => None,
    }
}

#[derive(Default)]
struct DeclaredBin {
    name: Option<String>,
    path: Option<String>,
}

struct ManifestTargets {
    has_lib: bool,
    lib_path: Option<String>,
    lib_name: Option<String>,
    bins: Vec<DeclaredBin>,
    autolib: bool,
    autobins: bool,
    issues: Vec<String>,
}

impl Default for ManifestTargets {
    fn default() -> Self {
        Self {
            has_lib: false,
            lib_path: None,
            lib_name: None,
            bins: Vec::new(),
            autolib: true,
            autobins: true,
            issues: Vec::new(),
        }
    }
}

#[derive(Default)]
struct TomlScanState {
    in_multiline_basic: bool,
    in_multiline_literal: bool,
    value_nesting: usize,
}

fn parse_manifest_targets(manifest_path: &Path) -> Result<ManifestTargets, std::io::Error> {
    let raw_text = fs::read_to_string(manifest_path)?;
    let text = raw_text.strip_prefix('\u{feff}').unwrap_or(&raw_text);
    let mut targets = ManifestTargets::default();
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Root,
        Other,
        Package,
        Lib,
        Bin,
    }
    let mut section = Section::Root;
    let mut cur_bin = DeclaredBin::default();
    let mut scan_state = TomlScanState::default();

    for raw_line in text.lines() {
        if scan_state.in_multiline_basic {
            if let Some(after) = close_multiline_basic(raw_line) {
                scan_state.in_multiline_basic = false;
                update_rhs_scan_state(after, &mut scan_state);
            }
            continue;
        }
        if scan_state.in_multiline_literal {
            if let Some(idx) = raw_line.find("'''") {
                scan_state.in_multiline_literal = false;
                update_rhs_scan_state(&raw_line[idx + 3..], &mut scan_state);
            }
            continue;
        }
        if scan_state.value_nesting > 0 {
            update_rhs_scan_state(raw_line, &mut scan_state);
            continue;
        }

        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            if section == Section::Bin {
                targets.bins.push(std::mem::take(&mut cur_bin));
            }
            if let Some(inner) = line.strip_prefix("[[").and_then(|s| s.strip_suffix("]]")) {
                section = if inner.trim() == "bin" {
                    Section::Bin
                } else {
                    Section::Other
                };
            } else if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                section = match inner.trim() {
                    "package" => Section::Package,
                    "lib" => {
                        targets.has_lib = true;
                        Section::Lib
                    }
                    _ => Section::Other,
                };
            } else {
                section = Section::Other;
            }
            continue;
        }

        if let Some((raw_key, raw_val)) = split_toml_key_value(line) {
            let key = raw_key.trim();
            let val = raw_val.trim();
            update_rhs_scan_state(val, &mut scan_state);

            match (section, key) {
                (Section::Package, "autobins") | (Section::Root, "package.autobins") => match val {
                    "true" => targets.autobins = true,
                    "false" => targets.autobins = false,
                    _ => targets
                        .issues
                        .push("package.autobins must be a boolean".to_owned()),
                },
                (Section::Package, "autolib") | (Section::Root, "package.autolib") => match val {
                    "true" => targets.autolib = true,
                    "false" => targets.autolib = false,
                    _ => targets
                        .issues
                        .push("package.autolib must be a boolean".to_owned()),
                },
                (Section::Lib, "path") | (Section::Root, "lib.path") => {
                    targets.has_lib = true;
                    if let Some(parsed) = parse_toml_string(val) {
                        targets.lib_path = Some(parsed);
                    } else {
                        targets.issues.push("lib.path must be a string".to_owned());
                    }
                }
                (Section::Lib, "name") | (Section::Root, "lib.name") => {
                    targets.has_lib = true;
                    if let Some(parsed) = parse_toml_string(val) {
                        targets.lib_name = Some(parsed);
                    } else {
                        targets.issues.push("lib.name must be a string".to_owned());
                    }
                }
                (Section::Root, "lib") => {
                    targets.has_lib = true;
                    if let Some(inner) = val.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                        parse_inline_lib_table(inner, &mut targets);
                    } else {
                        targets
                            .issues
                            .push("lib must be a table in Cargo.toml".to_owned());
                    }
                }
                (Section::Bin, "path") => {
                    if let Some(parsed) = parse_toml_string(val) {
                        cur_bin.path = Some(parsed);
                    } else {
                        targets.issues.push("bin.path must be a string".to_owned());
                    }
                }
                (Section::Bin, "name") => {
                    if let Some(parsed) = parse_toml_string(val) {
                        cur_bin.name = Some(parsed);
                    } else {
                        targets.issues.push("bin.name must be a string".to_owned());
                    }
                }
                _ => {}
            }
        }
    }
    if section == Section::Bin {
        targets.bins.push(cur_bin);
    }
    Ok(targets)
}

fn parse_inline_lib_table(inner: &str, targets: &mut ManifestTargets) {
    for entry in split_outside_quotes(inner, ',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        if let Some((raw_k, raw_v)) = split_toml_key_value(entry) {
            match raw_k.trim() {
                "name" => {
                    if let Some(parsed) = parse_toml_string(raw_v.trim()) {
                        targets.lib_name = Some(parsed);
                    } else {
                        targets.issues.push("lib.name must be a string".to_owned());
                    }
                }
                "path" => {
                    if let Some(parsed) = parse_toml_string(raw_v.trim()) {
                        targets.lib_path = Some(parsed);
                    } else {
                        targets.issues.push("lib.path must be a string".to_owned());
                    }
                }
                _ => {}
            }
        }
    }
}

fn close_multiline_basic(line: &str) -> Option<&str> {
    let mut idx = 0;
    let bytes = line.as_bytes();
    while idx < bytes.len() {
        if bytes[idx] == b'\\' {
            idx += 1;
            if idx < bytes.len() {
                let ch = line[idx..].chars().next().map_or(1, char::len_utf8);
                idx += ch;
            }
            continue;
        }
        if line[idx..].starts_with("\"\"\"") {
            return Some(&line[idx + 3..]);
        }
        let ch = line[idx..].chars().next().map_or(1, char::len_utf8);
        idx += ch;
    }
    None
}

fn update_rhs_scan_state(segment: &str, state: &mut TomlScanState) {
    let mut idx = 0;
    let bytes = segment.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    while idx < bytes.len() {
        if state.in_multiline_basic {
            if bytes[idx] == b'\\' {
                idx += 1;
                if idx < bytes.len() {
                    idx += segment[idx..].chars().next().map_or(1, char::len_utf8);
                }
                continue;
            }
            if segment[idx..].starts_with("\"\"\"") {
                state.in_multiline_basic = false;
                idx += 3;
                continue;
            }
            idx += segment[idx..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if state.in_multiline_literal {
            if segment[idx..].starts_with("'''") {
                state.in_multiline_literal = false;
                idx += 3;
                continue;
            }
            idx += segment[idx..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if in_double {
            if bytes[idx] == b'\\' {
                idx += 1;
                if idx < bytes.len() {
                    idx += segment[idx..].chars().next().map_or(1, char::len_utf8);
                }
                continue;
            }
            if bytes[idx] == b'"' {
                in_double = false;
            }
            idx += 1;
            continue;
        }
        if in_single {
            if bytes[idx] == b'\'' {
                in_single = false;
            }
            idx += 1;
            continue;
        }
        if segment[idx..].starts_with("\"\"\"") {
            state.in_multiline_basic = true;
            idx += 3;
            continue;
        }
        if segment[idx..].starts_with("'''") {
            state.in_multiline_literal = true;
            idx += 3;
            continue;
        }
        match bytes[idx] {
            b'"' => {
                in_double = true;
                idx += 1;
            }
            b'\'' => {
                in_single = true;
                idx += 1;
            }
            b'#' => break,
            b'[' | b'{' => {
                state.value_nesting += 1;
                idx += 1;
            }
            b']' | b'}' => {
                state.value_nesting = state.value_nesting.saturating_sub(1);
                idx += 1;
            }
            _ => {
                idx += segment[idx..].chars().next().map_or(1, char::len_utf8);
            }
        }
    }
}

fn split_toml_key_value(line: &str) -> Option<(&str, &str)> {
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
            '=' if !in_double && !in_single => {
                return Some((&line[..idx], &line[idx + 1..]));
            }
            _ => {}
        }
    }
    None
}

fn split_outside_quotes(input: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            c if c == sep && !in_double && !in_single => {
                parts.push(&input[start..idx]);
                start = idx + c.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(&input[start..]);
    parts
}

fn strip_toml_comment(line: &str) -> &str {
    let mut idx = 0;
    let bytes = line.as_bytes();
    let mut in_ml_basic = false;
    let mut in_ml_lit = false;
    let mut in_double = false;
    let mut in_single = false;
    while idx < bytes.len() {
        if in_ml_basic {
            if bytes[idx] == b'\\' {
                idx += 1;
                if idx < bytes.len() {
                    idx += line[idx..].chars().next().map_or(1, char::len_utf8);
                }
                continue;
            }
            if line[idx..].starts_with("\"\"\"") {
                in_ml_basic = false;
                idx += 3;
                continue;
            }
            idx += line[idx..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if in_ml_lit {
            if line[idx..].starts_with("'''") {
                in_ml_lit = false;
                idx += 3;
                continue;
            }
            idx += line[idx..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if in_double {
            if bytes[idx] == b'\\' {
                idx += 1;
                if idx < bytes.len() {
                    idx += line[idx..].chars().next().map_or(1, char::len_utf8);
                }
                continue;
            }
            if bytes[idx] == b'"' {
                in_double = false;
            }
            idx += 1;
            continue;
        }
        if in_single {
            if bytes[idx] == b'\'' {
                in_single = false;
            }
            idx += 1;
            continue;
        }
        if line[idx..].starts_with("\"\"\"") {
            in_ml_basic = true;
            idx += 3;
            continue;
        }
        if line[idx..].starts_with("'''") {
            in_ml_lit = true;
            idx += 3;
            continue;
        }
        match bytes[idx] {
            b'"' => {
                in_double = true;
                idx += 1;
            }
            b'\'' => {
                in_single = true;
                idx += 1;
            }
            b'#' => return &line[..idx],
            _ => {
                idx += line[idx..].chars().next().map_or(1, char::len_utf8);
            }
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
