// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use super::catalog::TestCatalog;
use super::identity::{TargetId, TestId, valid_package_name};
use super::routing::{Phase, RoutingPlan, RunnerKind};

/// Why a selection specification could not be constructed or resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SelectionError {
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
pub(crate) struct SelectionSpec {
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
    pub(crate) fn all() -> Self {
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
    pub(crate) fn with_packages<I, S>(mut self, packages: I) -> Result<Self, SelectionError>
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
    pub(crate) fn with_targets<I>(mut self, targets: I) -> Self
    where
        I: IntoIterator<Item = TargetId>,
    {
        self.targets = Some(targets.into_iter().collect());
        self
    }

    /// Restricts selection to an explicit set of qualified test identities.
    pub(crate) fn with_tests<I>(mut self, tests: I) -> Self
    where
        I: IntoIterator<Item = TestId>,
    {
        self.tests = Some(tests.into_iter().collect());
        self
    }

    /// Controls whether doctest targets are included in the selection.
    pub(crate) fn include_doctests(mut self, include: bool) -> Self {
        self.include_doctests = include;
        self
    }

    /// Controls whether catalog entries marked `#[ignore]` are included in the selection.
    pub(crate) fn include_ignored(mut self, include: bool) -> Self {
        self.include_ignored = include;
        self
    }

    /// Applies this specification against `catalog`, producing a deterministic [`SelectedPlan`].
    pub(crate) fn select(&self, catalog: &TestCatalog) -> Result<SelectedPlan, SelectionError> {
        let mut selected = Vec::new();
        let mut excluded = Vec::new();

        for entry in catalog.entries() {
            let matches_package = self
                .packages
                .as_ref()
                .is_none_or(|packages| packages.contains(entry.id.package()));
            let matches_target = self
                .targets
                .as_ref()
                .is_none_or(|targets| targets.contains(entry.id.target()));
            let matches_test = self
                .tests
                .as_ref()
                .is_none_or(|tests| tests.contains(&entry.id));
            let matches_doctest = self.include_doctests || !entry.id.is_doctest();
            let matches_ignored = self.include_ignored || !entry.ignored;

            if matches_package
                && matches_target
                && matches_test
                && matches_doctest
                && matches_ignored
            {
                selected.push(entry.id.clone());
            } else {
                excluded.push(entry.id.clone());
            }
        }

        let mut missing_requested = Vec::new();
        if let Some(requested) = &self.tests {
            for id in requested {
                if !catalog.contains(id) {
                    missing_requested.push(id.clone());
                }
            }
        }

        if selected.is_empty() && missing_requested.is_empty() {
            return Err(SelectionError::EmptySelection);
        }

        Ok(SelectedPlan {
            selected,
            excluded,
            missing_requested,
            catalog_duplicates: catalog.duplicates().to_vec(),
        })
    }
}

/// Concrete shard expectation handed to the JUnit validator (`test/junit`).
///
/// Each identifier in `expected_ids` matches `QualifiedCaseId`'s `"{suite}::{name}"` format,
/// where `suite` is `target.suite_name()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShardExpectation {
    pub(crate) shard_key: String,
    pub(crate) target: TargetId,
    pub(crate) runner: RunnerKind,
    pub(crate) expected_ids: Vec<String>,
}

/// Resolved test selection ready for runner routing, JUnit shard alignment, and reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SelectedPlan {
    selected: Vec<TestId>,
    excluded: Vec<TestId>,
    missing_requested: Vec<TestId>,
    catalog_duplicates: Vec<TestId>,
}

impl SelectedPlan {
    pub(crate) fn selected(&self) -> &[TestId] {
        &self.selected
    }

    pub(crate) fn excluded(&self) -> &[TestId] {
        &self.excluded
    }

    pub(crate) fn missing_requested(&self) -> &[TestId] {
        &self.missing_requested
    }

    pub(crate) fn catalog_duplicates(&self) -> &[TestId] {
        &self.catalog_duplicates
    }

    pub(crate) fn selected_targets(&self) -> BTreeSet<TargetId> {
        self.selected.iter().map(|id| id.target().clone()).collect()
    }

    pub(crate) fn doctests(&self) -> Vec<TestId> {
        self.selected
            .iter()
            .filter(|id| id.is_doctest())
            .cloned()
            .collect()
    }

    pub(crate) fn non_doctests(&self) -> Vec<TestId> {
        self.selected
            .iter()
            .filter(|id| !id.is_doctest())
            .cloned()
            .collect()
    }

    /// Returns expected qualified case identifiers in the `"{suite}::{name}"` format consumed
    /// by `test::junit::reconcile_shards(paths, expected)`.
    pub(crate) fn expected_shard_ids(&self, include_doctests: bool) -> Vec<String> {
        self.selected
            .iter()
            .filter(|id| include_doctests || !id.is_doctest())
            .map(|id| id.junit_qualified_id(None))
            .collect()
    }

    /// Groups expected qualified case identifiers per routed target shard for JUnit consumers.
    pub(crate) fn shard_expectations(&self, routing: &RoutingPlan) -> Vec<ShardExpectation> {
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
