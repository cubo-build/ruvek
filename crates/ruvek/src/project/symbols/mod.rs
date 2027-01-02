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
        let mut symbols = Vec::new();
        let empty_deps = BTreeSet::new();

        for file in discovery.files {
            hasher.update(b"file:");
            hasher.update(file.display_path.to_string_lossy().as_bytes());
            hasher.update(b"\0");

            let text = match fs::read_to_string(&file.disk_path) {
                Ok(text) => text,
                Err(error) => {
                    hasher.update(b"read-err:");
                    hasher.update(error.to_string().as_bytes());
                    hasher.update(b"\0");
                    gaps.push(CoverageGap::new(
                        file.display_path.clone(),
                        CoverageGapKind::Read,
                        None,
                        error.to_string(),
                    ));
                    continue;
                }
            };
            hasher.update(&(text.len() as u64).to_be_bytes());
            hasher.update(text.as_bytes());
            hasher.update(b"\0");

            match syn::parse_file(&text) {
                Ok(parsed) => {
                    parsed_files += 1;
                    let (crate_name, module_root) =
                        resolve_module_root(&file.display_path, &package_roots);
                    let pkg_deps = crate_name
                        .as_deref()
                        .and_then(|name| package_dependencies.get(name))
                        .unwrap_or(&empty_deps);
                    let extracted = extract::extract_file(
                        &file.display_path,
                        &module_root,
                        &text,
                        &parsed,
                        options.feature_config(),
                        pkg_deps,
                    );
                    symbols.extend(extracted.symbols);
                    gaps.extend(extracted.gaps);
                }
                Err(error) => {
                    let span = error.span().start();
                    gaps.push(CoverageGap::new(
                        file.display_path.clone(),
                        CoverageGapKind::Parse,
                        Some(span.line),
                        error.to_string(),
                    ));
                }
            }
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

fn resolve_module_root(
    display_path: &Path,
    package_roots: &[(PathBuf, String)],
) -> (Option<String>, String) {
    let mut crate_name = None;
    let mut rel_path = display_path;

    for (pkg_dir, name) in package_roots {
        if pkg_dir.as_os_str().is_empty() {
            crate_name = Some(name.clone());
            rel_path = display_path;
            break;
        }
        if let Ok(stripped) = display_path.strip_prefix(pkg_dir) {
            crate_name = Some(name.clone());
            rel_path = stripped;
            break;
        }
    }

    let inner = rel_path.strip_prefix("src").unwrap_or(rel_path);
    let mut segments: Vec<String> = Vec::new();
    if let Some(ref name) = crate_name {
        segments.push(name.clone());
    }

    let components: Vec<String> = inner
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(part) => part.to_str().map(ToOwned::to_owned),
            _ => None,
        })
        .collect();

    if let Some((last, parents)) = components.split_last() {
        segments.extend(parents.iter().cloned());
        let stem = last.strip_suffix(".rs").unwrap_or(last);
        if !matches!(stem, "lib" | "main" | "mod") {
            segments.push(stem.to_owned());
        }
    }

    (crate_name, segments.join("::"))
}
