// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Dependency health verification with an opt-in upstream registry adapter.
//!
//! Offline resolution and live upstream availability answer different questions.
//! This module accepts a pinned package list, keeps network access disabled by
//! default, bounds upstream requests when an adapter is explicitly opted in,
//! caches definitive outcomes by `(source, name, version)`, invalidates prior
//! snapshot results whenever the pinned dependency set changes, and classifies
//! `Unavailable`, `Withdrawn`, and `Unknown` outcomes separately so outages
//! leave required coverage explicitly incomplete.

mod adapter;
mod cache;
mod evaluate;
mod fingerprint;
mod model;

pub use adapter::{
    RegistryAdapter, RegistryError, RegistryQuery, RegistryResponse, UpstreamMetadata,
};
pub use cache::{CacheKey, HealthCache, InvalidationReason};
pub use evaluate::{
    HealthConfig, HealthCoverage, HealthLimits, HealthMode, HealthOutcome, HealthReport,
    PackageHealth, PackageHealthEntry, UnavailableReason, evaluate, evaluate_with_cache,
};
pub use fingerprint::SnapshotFingerprint;
pub use model::{
    HealthInputError, PackageName, PackageRequirement, PackageVersion, PinnedPackage,
    PinnedPackageList, RegistrySource,
};

#[cfg(test)]
mod tests;
