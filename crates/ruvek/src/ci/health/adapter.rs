// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::error::Error;
use std::fmt;

use super::model::{PackageName, PackageVersion, RegistrySource};

/// Exact pinned package lookup passed to an opt-in [`RegistryAdapter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryQuery {
    source: RegistrySource,
    name: PackageName,
    version: PackageVersion,
}

impl RegistryQuery {
    pub(super) fn new(source: RegistrySource, name: PackageName, version: PackageVersion) -> Self {
        Self {
            source,
            name,
            version,
        }
    }

    /// Registry source being queried.
    #[must_use]
    pub fn source(&self) -> &RegistrySource {
        &self.source
    }

    /// Canonical package name being queried.
    #[must_use]
    pub fn name(&self) -> &PackageName {
        &self.name
    }

    /// Exact pinned version being queried.
    #[must_use]
    pub fn version(&self) -> &PackageVersion {
        &self.version
    }
}

/// Optional upstream metadata returned alongside an available exact version.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpstreamMetadata {
    recent_downloads: Option<u64>,
    published_at_unix: Option<u64>,
    checksum: Option<String>,
}

impl UpstreamMetadata {
    /// Creates an empty metadata record.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records recent downloads reported by the upstream registry.
    #[must_use]
    pub fn with_recent_downloads(mut self, count: u64) -> Self {
        self.recent_downloads = Some(count);
        self
    }

    /// Records publication timestamp in Unix seconds.
    #[must_use]
    pub fn with_published_at_unix(mut self, unix_seconds: u64) -> Self {
        self.published_at_unix = Some(unix_seconds);
        self
    }

    /// Records the upstream checksum reported for this exact version.
    #[must_use]
    pub fn with_checksum(mut self, checksum: impl Into<String>) -> Self {
        self.checksum = Some(checksum.into());
        self
    }

    /// Recent downloads reported by the registry, if any.
    #[must_use]
    pub fn recent_downloads(&self) -> Option<u64> {
        self.recent_downloads
    }

    /// Publication timestamp in Unix seconds, if any.
    #[must_use]
    pub fn published_at_unix(&self) -> Option<u64> {
        self.published_at_unix
    }

    /// Checksum reported by the registry, if any.
    #[must_use]
    pub fn checksum(&self) -> Option<&str> {
        self.checksum.as_deref()
    }
}

/// Definitive answer returned by an opt-in [`RegistryAdapter`] for one query.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegistryResponse {
    /// The exact `(source, name, version)` exists and is not withdrawn.
    Available {
        source: RegistrySource,
        name: PackageName,
        version: PackageVersion,
        metadata: UpstreamMetadata,
    },
    /// The exact `(source, name, version)` exists in the registry but has been withdrawn (yanked).
    Withdrawn {
        source: RegistrySource,
        name: PackageName,
        version: PackageVersion,
        reason: Option<String>,
    },
    /// Either the package or the requested exact version does not exist in the registry.
    Unknown {
        source: RegistrySource,
        name: PackageName,
        version: PackageVersion,
    },
}

impl RegistryResponse {
    pub(super) fn matches_query(&self, query: &RegistryQuery) -> bool {
        let (source, name, version) = match self {
            Self::Available {
                source,
                name,
                version,
                ..
            }
            | Self::Withdrawn {
                source,
                name,
                version,
                ..
            }
            | Self::Unknown {
                source,
                name,
                version,
            } => (source, name, version),
        };
        source == query.source() && name == query.name() && version == query.version()
    }
}

/// Transport, protocol, or outage error returned by a [`RegistryAdapter`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegistryError {
    /// The upstream registry request timed out.
    TimedOut,
    /// The upstream registry rate-limited the request.
    RateLimited,
    /// The upstream registry returned a non-success HTTP status code.
    HttpStatus(u16),
    /// The upstream registry is unreachable or experiencing an outage.
    Outage(String),
    /// A transport-level error prevented reading a response.
    Transport(String),
    /// The upstream registry returned malformed or unreadable data.
    Malformed(String),
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TimedOut => f.write_str("upstream registry request timed out"),
            Self::RateLimited => f.write_str("upstream registry rate-limited the request"),
            Self::HttpStatus(code) => write!(f, "upstream registry returned HTTP {code}"),
            Self::Outage(detail) => write!(f, "upstream registry outage: {detail}"),
            Self::Transport(detail) => write!(f, "upstream registry transport error: {detail}"),
            Self::Malformed(detail) => write!(f, "upstream registry malformed response: {detail}"),
        }
    }
}

impl Error for RegistryError {}

/// Opt-in boundary for querying an upstream package registry.
///
/// The library never opens sockets or performs network I/O on its own; callers
/// supply an implementation (or a local synthetic fixture in tests) only when
/// upstream checks are explicitly enabled.
pub trait RegistryAdapter {
    /// Resolves the health status of one exact pinned `(source, name, version)`.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] when the upstream registry cannot provide a
    /// trustworthy answer (outage, timeout, rate limit, transport, or malformed
    /// payload).
    fn query(&self, query: &RegistryQuery) -> Result<RegistryResponse, RegistryError>;
}
