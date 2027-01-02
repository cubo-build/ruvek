// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use super::cache::CacheKey;
use super::fingerprint::{Sha256, SnapshotFingerprint};

const MAX_PACKAGE_NAME_LEN: usize = 64;
const MAX_VERSION_LEN: usize = 128;
const MAX_SOURCE_LEN: usize = 256;
const CHECKSUM_HEX_LEN: usize = 64;

/// Why a pinned package input or configuration bound was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HealthInputError {
    /// Package name does not satisfy Cargo/registry identifier rules.
    InvalidPackageName,
    /// Package version is empty, too long, or contains whitespace/control characters.
    InvalidVersion,
    /// Registry source is empty, too long, or contains whitespace/control characters.
    InvalidSource,
    /// Optional checksum is not a 64-character lowercase hexadecimal digest.
    InvalidChecksum,
    /// The pinned list contains more than one entry for the same `(source, name, version)`.
    DuplicatePackage {
        /// Registry source of the duplicate entry.
        source: RegistrySource,
        /// Canonical package name of the duplicate entry.
        name: PackageName,
        /// Exact package version of the duplicate entry.
        version: PackageVersion,
    },
    /// Request budget must be at least 1.
    ZeroRequestBudget,
    /// Package limit must be at least 1.
    ZeroPackageLimit,
}

impl fmt::Display for HealthInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPackageName => f.write_str("invalid package name"),
            Self::InvalidVersion => f.write_str("invalid pinned package version"),
            Self::InvalidSource => f.write_str("invalid registry source identifier"),
            Self::InvalidChecksum => {
                f.write_str("invalid package checksum (expected 64 lowercase hex characters)")
            }
            Self::DuplicatePackage {
                source,
                name,
                version,
            } => write!(
                f,
                "duplicate pinned package `{name}@{version}` from `{source}`"
            ),
            Self::ZeroRequestBudget => f.write_str("request budget must be greater than zero"),
            Self::ZeroPackageLimit => f.write_str("package limit must be greater than zero"),
        }
    }
}

impl Error for HealthInputError {}

/// Validated exact package name preserving hyphens, underscores, and case.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageName(String);

impl PackageName {
    /// Validates an exact package name without folding `-`, `_`, or ASCII case.
    ///
    /// # Errors
    ///
    /// Returns [`HealthInputError::InvalidPackageName`] when the name is empty,
    /// exceeds 64 bytes, does not start with an ASCII letter, or contains
    /// characters outside `[A-Za-z0-9_-]`.
    pub fn parse(raw: &str) -> Result<Self, HealthInputError> {
        let mut bytes = raw.bytes();
        let Some(first) = bytes.next() else {
            return Err(HealthInputError::InvalidPackageName);
        };
        if raw.len() > MAX_PACKAGE_NAME_LEN
            || !first.is_ascii_alphabetic()
            || !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(HealthInputError::InvalidPackageName);
        }
        Ok(Self(raw.to_owned()))
    }

    /// Exact validated package name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PackageName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated concrete pinned SemVer 2.0.0 package version (for example `1.2.3`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageVersion(String);

impl PackageVersion {
    /// Validates a concrete SemVer 2.0.0 version (`MAJOR.MINOR.PATCH`, with
    /// optional `-prerelease` and `+build` segments).
    ///
    /// Version ranges, wildcards, partial versions, and leading-zero numeric
    /// identifiers are rejected.
    ///
    /// # Errors
    ///
    /// Returns [`HealthInputError::InvalidVersion`] when `raw` is not a
    /// concrete SemVer 2.0.0 version or exceeds 128 bytes.
    pub fn parse(raw: &str) -> Result<Self, HealthInputError> {
        if !is_concrete_semver(raw) {
            return Err(HealthInputError::InvalidVersion);
        }
        Ok(Self(raw.to_owned()))
    }

    /// Exact version string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn is_concrete_semver(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > MAX_VERSION_LEN {
        return false;
    }
    let (without_build, build) = match raw.split_once('+') {
        Some((before, after)) => (before, Some(after)),
        None => (raw, None),
    };
    if let Some(build_meta) = build
        && !is_valid_build_metadata(build_meta)
    {
        return false;
    }
    let (core, pre) = match without_build.split_once('-') {
        Some((before, after)) => (before, Some(after)),
        None => (without_build, None),
    };
    if let Some(prerelease) = pre
        && !is_valid_prerelease(prerelease)
    {
        return false;
    }
    let mut parts = core.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    is_valid_numeric_ident(major) && is_valid_numeric_ident(minor) && is_valid_numeric_ident(patch)
}

fn is_valid_numeric_ident(part: &str) -> bool {
    !part.is_empty()
        && part.bytes().all(|b| b.is_ascii_digit())
        && (part.len() == 1 || !part.starts_with('0'))
}

fn is_valid_prerelease(pre: &str) -> bool {
    if pre.is_empty() {
        return false;
    }
    pre.split('.').all(|ident| {
        if ident.is_empty()
            || !ident
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
        if ident.bytes().all(|b| b.is_ascii_digit()) {
            ident.len() == 1 || !ident.starts_with('0')
        } else {
            true
        }
    })
}

fn is_valid_build_metadata(build: &str) -> bool {
    if build.is_empty() {
        return false;
    }
    build.split('.').all(|ident| {
        !ident.is_empty()
            && ident
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

impl fmt::Display for PackageVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated registry source identifier used to partition cache keys and queries.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RegistrySource(String);

impl RegistrySource {
    /// Validates a registry source identifier.
    ///
    /// # Errors
    ///
    /// Returns [`HealthInputError::InvalidSource`] when the source is empty,
    /// exceeds 256 bytes, or contains whitespace or control characters.
    pub fn parse(raw: &str) -> Result<Self, HealthInputError> {
        if raw.is_empty()
            || raw.len() > MAX_SOURCE_LEN
            || raw.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(HealthInputError::InvalidSource);
        }
        Ok(Self(raw.to_owned()))
    }

    /// Source identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RegistrySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Whether a pinned package is required for complete coverage or optional.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum PackageRequirement {
    /// A required dependency: withdrawal/unknown blocks and unavailability makes
    /// required coverage incomplete.
    Required,
    /// An optional dependency: classified and reported without making required
    /// coverage incomplete.
    Optional,
}

impl PackageRequirement {
    #[must_use]
    pub const fn is_required(self) -> bool {
        matches!(self, Self::Required)
    }

    pub(super) const fn tag(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Optional => "optional",
        }
    }
}

/// One pinned dependency identity to check against an opt-in registry adapter.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PinnedPackage {
    source: RegistrySource,
    name: PackageName,
    version: PackageVersion,
    requirement: PackageRequirement,
    checksum: Option<String>,
}

impl PinnedPackage {
    /// Creates a required pinned package entry.
    #[must_use]
    pub fn required(source: RegistrySource, name: PackageName, version: PackageVersion) -> Self {
        Self {
            source,
            name,
            version,
            requirement: PackageRequirement::Required,
            checksum: None,
        }
    }

    /// Creates an optional pinned package entry.
    #[must_use]
    pub fn optional(source: RegistrySource, name: PackageName, version: PackageVersion) -> Self {
        Self {
            source,
            name,
            version,
            requirement: PackageRequirement::Optional,
            checksum: None,
        }
    }

    /// Attaches an optional 64-character lowercase SHA-256 checksum to this pin.
    ///
    /// # Errors
    ///
    /// Returns [`HealthInputError::InvalidChecksum`] when `checksum` is not
    /// 64 lowercase hexadecimal ASCII characters.
    pub fn with_checksum(mut self, checksum: &str) -> Result<Self, HealthInputError> {
        if checksum.len() != CHECKSUM_HEX_LEN
            || !checksum
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(HealthInputError::InvalidChecksum);
        }
        self.checksum = Some(checksum.to_owned());
        Ok(self)
    }

    /// Registry source identifier.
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

    /// Whether this package is required or optional.
    #[must_use]
    pub fn requirement(&self) -> PackageRequirement {
        self.requirement
    }

    /// Optional pinned checksum.
    #[must_use]
    pub fn checksum(&self) -> Option<&str> {
        self.checksum.as_deref()
    }

    /// Cache key partitioned by registry source, canonical name, and exact version.
    #[must_use]
    pub fn cache_key(&self) -> CacheKey {
        CacheKey::new(self.source.clone(), self.name.clone(), self.version.clone())
    }
}

/// Canonical, duplicate-free pinned package list with a deterministic fingerprint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedPackageList {
    packages: Vec<PinnedPackage>,
    fingerprint: SnapshotFingerprint,
}

impl PinnedPackageList {
    /// Builds a canonical pinned package list sorted by `(source, name, version)`.
    ///
    /// # Errors
    ///
    /// Returns [`HealthInputError::DuplicatePackage`] if two entries share the
    /// same `(source, name, version)` tuple.
    pub fn new(
        packages: impl IntoIterator<Item = PinnedPackage>,
    ) -> Result<Self, HealthInputError> {
        let mut sorted: Vec<PinnedPackage> = packages.into_iter().collect();
        sorted.sort();

        let mut seen = BTreeSet::new();
        for pkg in &sorted {
            let key = pkg.cache_key();
            if !seen.insert(key) {
                return Err(HealthInputError::DuplicatePackage {
                    source: pkg.source.clone(),
                    name: pkg.name.clone(),
                    version: pkg.version.clone(),
                });
            }
        }

        let mut hasher = Sha256::new();
        hasher.update(b"ruvek-ci-health-pinned-v1\0");
        hasher.update(&(sorted.len() as u64).to_be_bytes());
        for pkg in &sorted {
            hasher.update_len_prefixed(pkg.source.as_str().as_bytes());
            hasher.update_len_prefixed(pkg.name.as_str().as_bytes());
            hasher.update_len_prefixed(pkg.version.as_str().as_bytes());
            hasher.update_len_prefixed(pkg.requirement.tag().as_bytes());
            match pkg.checksum.as_deref() {
                Some(sum) => {
                    hasher.update(&[1]);
                    hasher.update_len_prefixed(sum.as_bytes());
                }
                None => hasher.update(&[0]),
            }
        }
        let fingerprint = SnapshotFingerprint::from_digest(hasher.finish_hex());

        Ok(Self {
            packages: sorted,
            fingerprint,
        })
    }

    /// Deterministic SHA-256 fingerprint over the entire pinned list.
    #[must_use]
    pub fn fingerprint(&self) -> &SnapshotFingerprint {
        &self.fingerprint
    }

    /// Canonical slice of pinned packages.
    #[must_use]
    pub fn packages(&self) -> &[PinnedPackage] {
        &self.packages
    }

    /// Number of pinned packages in the list.
    #[must_use]
    pub fn len(&self) -> usize {
        self.packages.len()
    }

    /// Whether the pinned list contains zero packages.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.packages.is_empty()
    }

    /// Number of required packages in the list.
    #[must_use]
    pub fn required_count(&self) -> usize {
        self.packages
            .iter()
            .filter(|pkg| pkg.requirement().is_required())
            .count()
    }
}
