// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};

use super::identity::{IdentityError, TargetId, TestId};

/// One discovered entry in a test catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CatalogEntry {
    pub(crate) id: TestId,
    pub(crate) ignored: bool,
}

impl CatalogEntry {
    pub(crate) fn new(id: TestId) -> Self {
        Self { id, ignored: false }
    }

    pub(crate) fn ignored(id: TestId) -> Self {
        Self { id, ignored: true }
    }
}

/// Discovered test catalog keyed by `(package, target, test)`.
///
/// Exact duplicate identities encountered during discovery are preserved explicitly in
/// [`TestCatalog::duplicates`] rather than silently overwritten.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct TestCatalog {
    entries: BTreeMap<TestId, CatalogEntry>,
    duplicates: Vec<TestId>,
}

impl TestCatalog {
    pub(crate) fn builder() -> CatalogBuilder {
        CatalogBuilder::default()
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn contains(&self, id: &TestId) -> bool {
        self.entries.contains_key(id)
    }

    pub(crate) fn get(&self, id: &TestId) -> Option<&CatalogEntry> {
        self.entries.get(id)
    }

    pub(crate) fn entries(&self) -> impl Iterator<Item = &CatalogEntry> {
        self.entries.values()
    }

    pub(crate) fn ids(&self) -> impl Iterator<Item = &TestId> {
        self.entries.keys()
    }

    pub(crate) fn targets(&self) -> BTreeSet<TargetId> {
        self.entries.keys().map(|id| id.target().clone()).collect()
    }

    pub(crate) fn duplicates(&self) -> &[TestId] {
        &self.duplicates
    }
}

/// Incremental builder for a [`TestCatalog`].
#[derive(Debug, Clone, Default)]
pub(crate) struct CatalogBuilder {
    catalog: TestCatalog,
}

impl CatalogBuilder {
    pub(crate) fn add(&mut self, id: TestId) -> &mut Self {
        self.add_entry(CatalogEntry::new(id))
    }

    pub(crate) fn add_entry(&mut self, entry: CatalogEntry) -> &mut Self {
        if self.catalog.entries.contains_key(&entry.id) {
            self.catalog.duplicates.push(entry.id);
        } else {
            self.catalog.entries.insert(entry.id.clone(), entry);
        }
        self
    }

    /// Parses `libtest --list --format terse` output for a single target.
    ///
    /// Lines ending in `: test` are registered under `target`. Benchmark entries
    /// (`: benchmark`) and summary/blank lines are ignored.
    pub(crate) fn add_libtest_listing(
        &mut self,
        target: &TargetId,
        listing: &str,
    ) -> Result<&mut Self, IdentityError> {
        for raw_line in listing.lines() {
            let line = raw_line.trim();
            if let Some(name) = line.strip_suffix(": test") {
                let id = TestId::new(target.clone(), name.trim())?;
                self.add(id);
            }
        }
        Ok(self)
    }

    pub(crate) fn build(self) -> TestCatalog {
        self.catalog
    }
}
