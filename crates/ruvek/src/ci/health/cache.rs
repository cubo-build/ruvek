// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use super::adapter::UpstreamMetadata;
use super::evaluate::{HealthLimits, HealthMode, HealthReport};
use super::fingerprint::SnapshotFingerprint;
use super::model::{PackageName, PackageVersion, RegistrySource};

/// Cache key partitioned by registry source, canonical package name, and exact version.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CacheKey {
    source: RegistrySource,
    name: PackageName,
    version: PackageVersion,
}

impl CacheKey {
    /// Creates a cache key for one exact `(source, name, version)` triple.
    #[must_use]
    pub fn new(source: RegistrySource, name: PackageName, version: PackageVersion) -> Self {
        Self {
            source,
            name,
            version,
        }
    }

    /// Registry source partition.
    #[must_use]
    pub fn source(&self) -> &RegistrySource {
        &self.source
    }

    /// Canonical package name.
    #[must_use]
    pub fn name(&self) -> &PackageName {
        &self.name
    }

    /// Exact pinned package version.
    #[must_use]
    pub fn version(&self) -> &PackageVersion {
        &self.version
    }
}

/// Why a previously cached snapshot result was invalidated and recomputed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidationReason {
    /// A dependency was added, removed, or changed in the pinned package list.
    DependencyListChanged,
    /// Evaluation mode or request/package limits changed.
    ConfigurationChanged,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum CachedStatus {
    Available(UpstreamMetadata),
    Withdrawn { reason: Option<String> },
    Unknown,
}

#[derive(Clone, Debug)]
pub(super) struct CachedSnapshot {
    pub(super) fingerprint: SnapshotFingerprint,
    pub(super) mode: HealthMode,
    pub(super) limits: HealthLimits,
    pub(super) report: HealthReport,
}

/// In-memory cache of definitive per-`(source, name, version)` registry answers
/// and the most recent reusable snapshot evaluation.
///
/// Outages, timeouts, budget exhaustion, and other transient [`Unavailable`](super::PackageHealth::Unavailable)
/// outcomes are never cached so a subsequent control run never inherits leaked failure state.
#[derive(Clone, Debug, Default)]
pub struct HealthCache {
    entries: BTreeMap<CacheKey, CachedStatus>,
    last_snapshot: Option<CachedSnapshot>,
}

impl HealthCache {
    /// Creates an empty health cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of definitive `(source, name, version)` entries currently cached.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the per-package cache is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Whether a definitive answer for `key` is currently cached.
    #[must_use]
    pub fn contains(&self, key: &CacheKey) -> bool {
        self.entries.contains_key(key)
    }

    /// Whether a prior snapshot result is currently cached.
    #[must_use]
    pub fn has_snapshot(&self) -> bool {
        self.last_snapshot.is_some()
    }

    /// Clears all cached per-package entries and any prior snapshot result.
    pub fn invalidate_all(&mut self) {
        self.entries.clear();
        self.last_snapshot = None;
    }

    pub(super) fn get(&self, key: &CacheKey) -> Option<&CachedStatus> {
        self.entries.get(key)
    }

    pub(super) fn insert(&mut self, key: CacheKey, status: CachedStatus) {
        self.entries.insert(key, status);
    }

    pub(super) fn last_snapshot(&self) -> Option<&CachedSnapshot> {
        self.last_snapshot.as_ref()
    }

    pub(super) fn set_snapshot(&mut self, snapshot: Option<CachedSnapshot>) {
        self.last_snapshot = snapshot;
    }
}
