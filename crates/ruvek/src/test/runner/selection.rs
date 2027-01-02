// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use super::catalog::{DiscoveredTarget, TestCatalog};
use super::identity::{TargetId, TestId, valid_package_name};
use super::routing::{Phase, RoutingPlan, RunnerKind};

/// Why a selection specification could not be constructed or resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SelectionError {
    EmptyPackageSelection,
    InvalidPackage(String),
    EmptySelection,
}

impl fmt::Display for SelectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPackageSelection => {
                f.write_str("an empty package selection would run no test")
            }
            Self::InvalidPackage(name) => write!(f, "{name:?} is not a valid package name"),
            Self::EmptySelection => f.write_str("selection matched no tests in the catalog"),
        }
    }
}

impl Error for SelectionError {}

/// Declarative filter over a [`TestCatalog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionSpec {
    packages: Option<BTreeSet<String>>,
    targets: Option<BTreeSet<TargetId>>,
    tests: Option<BTreeSet<TestId>>,
    include_doctests: bool,
    include_ignored: bool,
}

impl Default for SelectionSpec {
    fn default() -> Self {
        Self::all()
    }
}

impl SelectionSpec {
    /// Selects every non-ignored test in the catalog, including doctests.
    #[must_use]
    pub fn all() -> Self {
        Self {
            packages: None,
            targets: None,
            tests: None,
            include_doctests: true,
            include_ignored: false,
        }
    }

    /// Restricts selection to the given validated Cargo package names.
    ///
    /// Rejects an empty package list so a misconfigured filter cannot silently run zero tests.
    pub fn with_packages<I, S>(mut self, packages: I) -> Result<Self, SelectionError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut set = BTreeSet::new();
        for package in packages {
            let name = package.into();
            if !valid_package_name(&name) {
                return Err(SelectionError::InvalidPackage(name));
            }
            set.insert(name);
        }
        if set.is_empty() {
            return Err(SelectionError::EmptyPackageSelection);
        }
        self.packages = Some(set);
        Ok(self)
    }

    /// Restricts selection to the specified qualified targets.
    #[must_use]
    pub fn with_targets<I>(mut self, targets: I) -> Self
    where
        I: IntoIterator<Item = TargetId>,
    {
        self.targets = Some(targets.into_iter().collect());
        self
    }

    /// Restricts selection to an explicit set of qualified test identities.
    #[must_use]
    pub fn with_tests<I>(mut self, tests: I) -> Self
    where
        I: IntoIterator<Item = TestId>,
    {
        self.tests = Some(tests.into_iter().collect());
        self
    }

    /// Controls whether doctest targets are included in the selection.
    #[must_use]
    pub fn include_doctests(mut self, include: bool) -> Self {
        self.include_doctests = include;
        self
    }

    /// Controls whether catalog entries marked `#[ignore]` are included in the selection.
    #[must_use]
    pub fn include_ignored(mut self, include: bool) -> Self {
        self.include_ignored = include;
        self
    }

    /// Applies this specification against `catalog`, producing a deterministic [`SelectedPlan`].
    pub fn select(&self, catalog: &TestCatalog) -> Result<SelectedPlan, SelectionError> {
        let mut selected = Vec::new();
        let mut excluded = Vec::new();
        let mut catalog_ignored = BTreeSet::new();

        for entry in catalog.entries() {
            let explicitly_requested = self
                .tests
                .as_ref()
                .is_some_and(|tests| tests.contains(&entry.id));
            let matches_package = self
                .packages
                .as_ref()
                .is_none_or(|packages| packages.contains(entry.id.package()));
            let matches_target = self
                .targets
                .as_ref()
                .is_none_or(|targets| targets.contains(entry.id.target()));
            let matches_test = self.tests.as_ref().is_none() || explicitly_requested;
            let matches_doctest = self.include_doctests || !entry.id.is_doctest();
            let matches_ignored = self.include_ignored || !entry.ignored || explicitly_requested;

            if matches_package
                && matches_target
                && matches_test
                && matches_doctest
                && matches_ignored
            {
                if entry.ignored {
                    catalog_ignored.insert(entry.id.clone());
                }
                selected.push(entry.id.clone());
            } else {
                excluded.push(entry.id.clone());
            }
        }

        let selected_set: BTreeSet<&TestId> = selected.iter().collect();
        let mut missing_requested = Vec::new();
        if let Some(requested) = &self.tests {
            for id in requested {
                if !selected_set.contains(id) {
                    missing_requested.push(id.clone());
                }
            }
        }

        if selected.is_empty() && missing_requested.is_empty() {
            return Err(SelectionError::EmptySelection);
        }

        let target_metadata = selected
            .iter()
            .filter_map(|id| {
                catalog
                    .target_metadata(id.target())
                    .map(|meta| (id.target().clone(), meta.clone()))
            })
            .collect();

        Ok(SelectedPlan {
            selected,
            excluded,
            missing_requested,
            catalog_duplicates: catalog.duplicates().to_vec(),
            catalog_ignored,
            target_metadata,
        })
    }
}

/// Concrete shard expectation handed to the JUnit validator (`test/junit`).
///
/// Each identifier in `expected_ids` matches `QualifiedCaseId`'s `"{suite}::{name}"` format,
/// where `suite` is `target.suite_name()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardExpectation {
    pub shard_key: String,
    pub target: TargetId,
    pub runner: RunnerKind,
    pub expected_ids: Vec<String>,
}

/// Resolved test selection ready for runner routing, JUnit shard alignment, and reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedPlan {
    selected: Vec<TestId>,
    excluded: Vec<TestId>,
    missing_requested: Vec<TestId>,
    catalog_duplicates: Vec<TestId>,
    catalog_ignored: BTreeSet<TestId>,
    target_metadata: BTreeMap<TargetId, DiscoveredTarget>,
}

impl SelectedPlan {
    #[must_use]
    pub fn selected(&self) -> &[TestId] {
        &self.selected
    }

    #[must_use]
    pub fn excluded(&self) -> &[TestId] {
        &self.excluded
    }

    #[must_use]
    pub fn missing_requested(&self) -> &[TestId] {
        &self.missing_requested
    }

    #[must_use]
    pub fn catalog_duplicates(&self) -> &[TestId] {
        &self.catalog_duplicates
    }

    /// Selected test identities that were marked `#[ignore]` in the originating [`TestCatalog`].
    #[must_use]
    pub fn catalog_ignored(&self) -> &BTreeSet<TestId> {
        &self.catalog_ignored
    }

    /// Returns `true` when `id` was selected from a catalog entry marked `#[ignore]`.
    #[must_use]
    pub fn is_catalog_ignored(&self, id: &TestId) -> bool {
        self.catalog_ignored.contains(id)
    }

    #[must_use]
    pub fn selected_targets(&self) -> BTreeSet<TargetId> {
        self.selected.iter().map(|id| id.target().clone()).collect()
    }

    /// Discovered Cargo target metadata for `target`, when the plan came from real discovery.
    #[must_use]
    pub fn target_metadata(&self, target: &TargetId) -> Option<&DiscoveredTarget> {
        self.target_metadata.get(target)
    }

    #[must_use]
    pub fn doctests(&self) -> Vec<TestId> {
        self.selected
            .iter()
            .filter(|id| id.is_doctest())
            .cloned()
            .collect()
    }

    #[must_use]
    pub fn non_doctests(&self) -> Vec<TestId> {
        self.selected
            .iter()
            .filter(|id| !id.is_doctest())
            .cloned()
            .collect()
    }

    /// Returns expected qualified case identifiers in the `"{suite}::{name}"` format consumed
    /// by `test::junit::reconcile_shards(paths, expected)`.
    #[must_use]
    pub fn expected_shard_ids(&self, include_doctests: bool) -> Vec<String> {
        self.selected
            .iter()
            .filter(|id| include_doctests || !id.is_doctest())
            .map(|id| id.junit_qualified_id(None))
            .collect()
    }

    /// Groups expected qualified case identifiers per routed target shard for JUnit consumers.
    #[must_use]
    pub fn shard_expectations(&self, routing: &RoutingPlan) -> Vec<ShardExpectation> {
        let mut runner_by_target: BTreeMap<&TargetId, RunnerKind> = BTreeMap::new();
        for phase in routing.phases() {
            match phase {
                Phase::Harness {
                    runner, targets, ..
                }
                | Phase::Doctest {
                    runner, targets, ..
                } => {
                    for target in targets {
                        runner_by_target.insert(target, *runner);
                    }
                }
            }
        }
        for unavailable in routing.unavailable() {
            for target in &unavailable.targets {
                runner_by_target.insert(target, unavailable.runner);
            }
        }

        let mut grouped: BTreeMap<&TargetId, Vec<String>> = BTreeMap::new();
        for id in &self.selected {
            grouped
                .entry(id.target())
                .or_default()
                .push(id.junit_qualified_id(None));
        }

        grouped
            .into_iter()
            .map(|(target, expected_ids)| ShardExpectation {
                shard_key: target.suite_name(),
                target: target.clone(),
                runner: runner_by_target
                    .get(&target)
                    .copied()
                    .unwrap_or(routing.configured()),
                expected_ids,
            })
            .collect()
    }
}
