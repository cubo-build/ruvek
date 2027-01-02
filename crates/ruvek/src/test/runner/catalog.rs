// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::cache::completion::ArtifactRecord;

use super::identity::{IdentityError, TargetId, TestId};

/// Compiled artifact metadata discovered for one target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredTarget {
    target: TargetId,
    executable: Option<PathBuf>,
    fresh: bool,
    has_doctests: bool,
}

impl DiscoveredTarget {
    /// Creates metadata for a discovered Cargo target.
    #[must_use]
    pub fn new(
        target: TargetId,
        executable: Option<PathBuf>,
        fresh: bool,
        has_doctests: bool,
    ) -> Self {
        Self {
            target,
            executable,
            fresh,
            has_doctests,
        }
    }

    /// Qualified target identity.
    #[must_use]
    pub fn target(&self) -> &TargetId {
        &self.target
    }

    /// Compiled test binary path, if Cargo emitted one.
    #[must_use]
    pub fn executable(&self) -> Option<&Path> {
        self.executable.as_deref()
    }

    /// Whether Cargo reported this artifact as fresh.
    #[must_use]
    pub const fn is_fresh(&self) -> bool {
        self.fresh
    }

    /// Whether this target's library exposes doctests.
    #[must_use]
    pub const fn has_doctests(&self) -> bool {
        self.has_doctests
    }

    /// Converts this discovered target into a completion-proof [`ArtifactRecord`].
    #[must_use]
    pub fn to_artifact_record(&self) -> ArtifactRecord {
        ArtifactRecord::new(
            self.target.to_completion_target(),
            self.executable.clone(),
            self.fresh,
            self.has_doctests,
        )
    }
}

/// One discovered entry in a test catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogEntry {
    pub id: TestId,
    pub ignored: bool,
}

impl CatalogEntry {
    #[must_use]
    pub fn new(id: TestId) -> Self {
        Self { id, ignored: false }
    }

    #[must_use]
    pub fn ignored(id: TestId) -> Self {
        Self { id, ignored: true }
    }
}

/// Discovered test catalog keyed by `(package, target, test)`.
///
/// Exact duplicate identities encountered during discovery are preserved explicitly in
/// [`TestCatalog::duplicates`] rather than silently overwritten.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TestCatalog {
    entries: BTreeMap<TestId, CatalogEntry>,
    targets: BTreeMap<TargetId, DiscoveredTarget>,
    duplicates: Vec<TestId>,
}

impl TestCatalog {
    #[must_use]
    pub fn builder() -> CatalogBuilder {
        CatalogBuilder::default()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn contains(&self, id: &TestId) -> bool {
        self.entries.contains_key(id)
    }

    #[must_use]
    pub fn get(&self, id: &TestId) -> Option<&CatalogEntry> {
        self.entries.get(id)
    }

    pub fn entries(&self) -> impl Iterator<Item = &CatalogEntry> {
        self.entries.values()
    }

    pub fn ids(&self) -> impl Iterator<Item = &TestId> {
        self.entries.keys()
    }

    #[must_use]
    pub fn targets(&self) -> BTreeSet<TargetId> {
        self.entries.keys().map(|id| id.target().clone()).collect()
    }

    /// Returns discovered Cargo target metadata, when available.
    #[must_use]
    pub fn target_metadata(&self, target: &TargetId) -> Option<&DiscoveredTarget> {
        self.targets.get(target)
    }

    /// All discovered target metadata records indexed by [`TargetId`].
    #[must_use]
    pub fn discovered_targets(&self) -> &BTreeMap<TargetId, DiscoveredTarget> {
        &self.targets
    }

    #[must_use]
    pub fn duplicates(&self) -> &[TestId] {
        &self.duplicates
    }
}

/// Incremental builder for a [`TestCatalog`].
#[derive(Debug, Clone, Default)]
pub struct CatalogBuilder {
    catalog: TestCatalog,
}

impl CatalogBuilder {
    pub fn add(&mut self, id: TestId) -> &mut Self {
        self.add_entry(CatalogEntry::new(id))
    }

    pub fn add_entry(&mut self, entry: CatalogEntry) -> &mut Self {
        if self.catalog.entries.contains_key(&entry.id) {
            self.catalog.duplicates.push(entry.id);
        } else {
            self.catalog.entries.insert(entry.id.clone(), entry);
        }
        self
    }

    /// Registers discovered Cargo metadata (executable path, freshness, doctest flag) for a target.
    pub fn register_target(&mut self, discovered: DiscoveredTarget) -> &mut Self {
        self.catalog
            .targets
            .insert(discovered.target.clone(), discovered);
        self
    }

    /// Parses `libtest --list --format terse` output for a single target.
    ///
    /// Lines ending in `: test` are registered under `target`. Benchmark entries
    /// (`: benchmark`) and summary/blank lines are ignored.
    pub fn add_libtest_listing(
        &mut self,
        target: &TargetId,
        listing: &str,
    ) -> Result<&mut Self, IdentityError> {
        self.add_libtest_listing_with_ignored(target, listing, "")
    }

    /// Parses `libtest --list --format terse` output alongside `--list --format terse --ignored`
    /// so `#[ignore]` tests are distinguished accurately during catalog discovery.
    pub fn add_libtest_listing_with_ignored(
        &mut self,
        target: &TargetId,
        all_listing: &str,
        ignored_listing: &str,
    ) -> Result<&mut Self, IdentityError> {
        let mut ignored_names = BTreeSet::new();
        for raw_line in ignored_listing.lines() {
            let line = raw_line.trim();
            if let Some(name) = line.strip_suffix(": test") {
                ignored_names.insert(name.trim());
            }
        }
        for raw_line in all_listing.lines() {
            let line = raw_line.trim();
            if let Some(name) = line.strip_suffix(": test") {
                let test_name = name.trim();
                let id = TestId::new(target.clone(), test_name)?;
                let entry = if ignored_names.contains(test_name) {
                    CatalogEntry::ignored(id)
                } else {
                    CatalogEntry::new(id)
                };
                self.add_entry(entry);
            }
        }
        Ok(self)
    }

    #[must_use]
    pub fn build(self) -> TestCatalog {
        self.catalog
    }
}
