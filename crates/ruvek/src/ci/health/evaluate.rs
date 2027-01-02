// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fmt::{self, Write as _};

use super::adapter::{
    RegistryAdapter, RegistryError, RegistryQuery, RegistryResponse, UpstreamMetadata,
};
use super::cache::{CachedSnapshot, CachedStatus, HealthCache, InvalidationReason};
use super::fingerprint::SnapshotFingerprint;
use super::model::{
    HealthInputError, PackageName, PackageRequirement, PackageVersion, PinnedPackage,
    PinnedPackageList, RegistrySource,
};

const DEFAULT_MAX_REQUESTS: usize = 64;
const DEFAULT_MAX_PACKAGES: usize = 256;

/// Whether upstream registry lookups are disabled (default) or explicitly opted in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum HealthMode {
    /// Offline mode (default): sends zero upstream requests and marks upstream
    /// availability as explicitly unchecked.
    #[default]
    Offline,
    /// Opt-in registry mode: queries the caller-supplied [`RegistryAdapter`]
    /// within configured request bounds.
    OptInRegistry,
}

impl HealthMode {
    /// Stable lowercase label for structured summaries.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::OptInRegistry => "opt_in_registry",
        }
    }
}

/// Request and input size bounds enforced fail-closed during health evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HealthLimits {
    max_requests: usize,
    max_packages: usize,
}

impl Default for HealthLimits {
    fn default() -> Self {
        Self {
            max_requests: DEFAULT_MAX_REQUESTS,
            max_packages: DEFAULT_MAX_PACKAGES,
        }
    }
}

impl HealthLimits {
    /// Creates validated request and package bounds.
    ///
    /// # Errors
    ///
    /// Returns [`HealthInputError::ZeroRequestBudget`] if `max_requests == 0`,
    /// or [`HealthInputError::ZeroPackageLimit`] if `max_packages == 0`.
    pub fn new(max_requests: usize, max_packages: usize) -> Result<Self, HealthInputError> {
        if max_requests == 0 {
            return Err(HealthInputError::ZeroRequestBudget);
        }
        if max_packages == 0 {
            return Err(HealthInputError::ZeroPackageLimit);
        }
        Ok(Self {
            max_requests,
            max_packages,
        })
    }

    /// Maximum number of live upstream adapter requests permitted in one run.
    #[must_use]
    pub const fn max_requests(self) -> usize {
        self.max_requests
    }

    /// Maximum number of pinned packages accepted in one run.
    #[must_use]
    pub const fn max_packages(self) -> usize {
        self.max_packages
    }
}

/// Policy configuration for [`evaluate`] and [`evaluate_with_cache`].
///
/// Defaults to [`HealthMode::Offline`] with bounded request and package limits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HealthConfig {
    mode: HealthMode,
    limits: HealthLimits,
}

impl HealthConfig {
    /// Creates an offline-by-default configuration.
    #[must_use]
    pub fn offline() -> Self {
        Self {
            mode: HealthMode::Offline,
            limits: HealthLimits::default(),
        }
    }

    /// Creates an opt-in registry configuration with default bounds.
    #[must_use]
    pub fn opt_in_registry() -> Self {
        Self {
            mode: HealthMode::OptInRegistry,
            limits: HealthLimits::default(),
        }
    }

    /// Overrides request and package bounds.
    #[must_use]
    pub fn with_limits(mut self, limits: HealthLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Active evaluation mode.
    #[must_use]
    pub const fn mode(self) -> HealthMode {
        self.mode
    }

    /// Active request and package bounds.
    #[must_use]
    pub const fn limits(self) -> HealthLimits {
        self.limits
    }
}

/// Specific reason a package could not be verified against the upstream registry.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnavailableReason {
    /// Opt-in registry mode was selected without providing an adapter.
    AdapterMissing,
    /// The pinned package list exceeded [`HealthLimits::max_packages`].
    PackageLimitExceeded {
        /// Number of pinned packages supplied.
        packages: usize,
        /// Configured upper bound.
        limit: usize,
    },
    /// The live request budget [`HealthLimits::max_requests`] was exhausted.
    RequestBudgetExceeded {
        /// Configured request limit.
        limit: usize,
    },
    /// The adapter returned a response for a different `(source, name, version)`.
    ResponseMismatch,
    /// The upstream checksum did not match the pinned package checksum.
    ChecksumMismatch,
    /// The upstream registry response omitted a checksum required by the pinned package.
    ChecksumMissing,
    /// The upstream registry request timed out.
    TimedOut,
    /// The upstream registry rate-limited the request.
    RateLimited,
    /// The upstream registry returned an unexpected HTTP status.
    HttpStatus(u16),
    /// The upstream registry experienced an outage.
    Outage(String),
    /// A transport failure prevented reaching the registry.
    Transport(String),
    /// The registry returned malformed data.
    Malformed(String),
}

impl From<RegistryError> for UnavailableReason {
    fn from(error: RegistryError) -> Self {
        match error {
            RegistryError::TimedOut => Self::TimedOut,
            RegistryError::RateLimited => Self::RateLimited,
            RegistryError::HttpStatus(code) => Self::HttpStatus(code),
            RegistryError::Outage(detail) => Self::Outage(detail),
            RegistryError::Transport(detail) => Self::Transport(detail),
            RegistryError::Malformed(detail) => Self::Malformed(detail),
        }
    }
}

impl fmt::Display for UnavailableReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AdapterMissing => f.write_str("opt-in registry mode enabled without an adapter"),
            Self::PackageLimitExceeded { packages, limit } => {
                write!(f, "pinned package count {packages} exceeds limit {limit}")
            }
            Self::RequestBudgetExceeded { limit } => {
                write!(f, "upstream request budget exhausted (limit {limit})")
            }
            Self::ResponseMismatch => {
                f.write_str("registry response did not match requested source, package, or version")
            }
            Self::ChecksumMismatch => {
                f.write_str("registry checksum did not match pinned package checksum")
            }
            Self::ChecksumMissing => {
                f.write_str("registry response omitted checksum required by pinned package")
            }
            Self::TimedOut => f.write_str("upstream registry request timed out"),
            Self::RateLimited => f.write_str("upstream registry rate-limited the request"),
            Self::HttpStatus(code) => write!(f, "upstream registry returned HTTP {code}"),
            Self::Outage(detail) => write!(f, "upstream registry outage: {detail}"),
            Self::Transport(detail) => write!(f, "upstream registry transport error: {detail}"),
            Self::Malformed(detail) => write!(f, "upstream registry malformed response: {detail}"),
        }
    }
}

/// Classification of one pinned package version.
///
/// `Unavailable`, `Withdrawn`, and `Unknown` are strictly separated from each
/// other and from `NotCheckedOffline`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PackageHealth {
    /// Offline mode was active; zero upstream calls were made.
    NotCheckedOffline,
    /// Exact `(source, name, version)` resolved as available upstream.
    Available(UpstreamMetadata),
    /// Exact `(source, name, version)` exists upstream and is withdrawn (yanked).
    Withdrawn {
        /// Optional withdrawal reason reported by the registry.
        reason: Option<String>,
    },
    /// Package or exact version does not exist in the upstream registry.
    Unknown,
    /// Upstream verification could not complete (outage, timeout, budget, or mismatch).
    Unavailable(UnavailableReason),
}

impl PackageHealth {
    /// Stable lowercase classification label.
    #[must_use]
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::NotCheckedOffline => "not_checked_offline",
            Self::Available(_) => "available",
            Self::Withdrawn { .. } => "withdrawn",
            Self::Unknown => "unknown",
            Self::Unavailable(_) => "unavailable",
        }
    }
}

/// Evaluation record for one pinned package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageHealthEntry {
    source: RegistrySource,
    name: PackageName,
    version: PackageVersion,
    requirement: PackageRequirement,
    status: PackageHealth,
    from_cache: bool,
}

impl PackageHealthEntry {
    /// Registry source of the pinned package.
    #[must_use]
    pub fn source(&self) -> &RegistrySource {
        &self.source
    }

    /// Canonical package name.
    #[must_use]
    pub fn name(&self) -> &PackageName {
        &self.name
    }

    /// Exact pinned version.
    #[must_use]
    pub fn version(&self) -> &PackageVersion {
        &self.version
    }

    /// Whether this package was required or optional.
    #[must_use]
    pub const fn requirement(&self) -> PackageRequirement {
        self.requirement
    }

    /// Classified health outcome for this package.
    #[must_use]
    pub fn status(&self) -> &PackageHealth {
        &self.status
    }

    /// Whether this entry was served from the `(source, name, version)` cache.
    #[must_use]
    pub const fn from_cache(&self) -> bool {
        self.from_cache
    }
}

/// Coverage and classification counts across all pinned packages in one run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HealthCoverage {
    total_packages: usize,
    required_total: usize,
    required_covered: usize,
    required_available: usize,
    required_withdrawn: usize,
    required_unknown: usize,
    required_unavailable: usize,
    required_not_checked_offline: usize,
    optional_total: usize,
    optional_available: usize,
    optional_withdrawn: usize,
    optional_unknown: usize,
    optional_unavailable: usize,
    optional_not_checked_offline: usize,
}

impl HealthCoverage {
    /// Total pinned packages evaluated.
    #[must_use]
    pub const fn total_packages(&self) -> usize {
        self.total_packages
    }

    /// Total required packages in the pinned list.
    #[must_use]
    pub const fn required_total(&self) -> usize {
        self.required_total
    }

    /// Required packages with a definitive upstream answer (`Available`, `Withdrawn`, or `Unknown`).
    #[must_use]
    pub const fn required_covered(&self) -> usize {
        self.required_covered
    }

    /// Required packages resolved as `Available`.
    #[must_use]
    pub const fn required_available(&self) -> usize {
        self.required_available
    }

    /// Required packages classified as `Withdrawn` (yanked).
    #[must_use]
    pub const fn required_withdrawn(&self) -> usize {
        self.required_withdrawn
    }

    /// Required packages classified as `Unknown` (missing crate or exact version).
    #[must_use]
    pub const fn required_unknown(&self) -> usize {
        self.required_unknown
    }

    /// Required packages classified as `Unavailable` (outage, timeout, budget, or mismatch).
    #[must_use]
    pub const fn required_unavailable(&self) -> usize {
        self.required_unavailable
    }

    /// Required packages skipped because offline mode was active.
    #[must_use]
    pub const fn required_not_checked_offline(&self) -> usize {
        self.required_not_checked_offline
    }

    /// Total optional packages in the pinned list.
    #[must_use]
    pub const fn optional_total(&self) -> usize {
        self.optional_total
    }

    /// Optional packages resolved as `Available`.
    #[must_use]
    pub const fn optional_available(&self) -> usize {
        self.optional_available
    }

    /// Optional packages classified as `Withdrawn`.
    #[must_use]
    pub const fn optional_withdrawn(&self) -> usize {
        self.optional_withdrawn
    }

    /// Optional packages classified as `Unknown`.
    #[must_use]
    pub const fn optional_unknown(&self) -> usize {
        self.optional_unknown
    }

    /// Optional packages classified as `Unavailable`.
    #[must_use]
    pub const fn optional_unavailable(&self) -> usize {
        self.optional_unavailable
    }

    /// Optional packages skipped because offline mode was active.
    #[must_use]
    pub const fn optional_not_checked_offline(&self) -> usize {
        self.optional_not_checked_offline
    }

    /// Whether every required package received a definitive upstream answer.
    #[must_use]
    pub const fn required_coverage_complete(&self) -> bool {
        self.required_covered == self.required_total
            && self.required_unavailable == 0
            && self.required_not_checked_offline == 0
    }

    /// Whether any package (required or optional) was classified as `Unavailable`.
    #[must_use]
    pub const fn has_unavailable(&self) -> bool {
        self.required_unavailable > 0 || self.optional_unavailable > 0
    }
}

/// Overall decision of a dependency health check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HealthOutcome {
    /// Offline mode was active: zero upstream requests were sent and live
    /// availability remains explicitly unverified.
    Offline,
    /// Opt-in upstream check completed and every required pinned package is available.
    Passed,
    /// Opt-in upstream check completed all required coverage and blocked because
    /// at least one required package is withdrawn or unknown.
    Blocked,
    /// Opt-in upstream check could not complete required coverage due to an
    /// outage, timeout, missing adapter, response mismatch, or exceeded budget.
    Incomplete,
}

impl HealthOutcome {
    /// Stable lowercase outcome label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::Passed => "passed",
            Self::Blocked => "blocked",
            Self::Incomplete => "incomplete",
        }
    }
}

/// Complete, self-describing report from evaluating a pinned package list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthReport {
    mode: HealthMode,
    outcome: HealthOutcome,
    fingerprint: SnapshotFingerprint,
    coverage: HealthCoverage,
    entries: Vec<PackageHealthEntry>,
    requests_sent: usize,
    cache_hits: usize,
    snapshot_reused: bool,
    snapshot_invalidated: bool,
    invalidation_reason: Option<InvalidationReason>,
}

impl HealthReport {
    /// Active evaluation mode used for this report.
    #[must_use]
    pub const fn mode(&self) -> HealthMode {
        self.mode
    }

    /// Overall health gate outcome.
    #[must_use]
    pub const fn outcome(&self) -> HealthOutcome {
        self.outcome
    }

    /// Shorthand for `self.outcome() == HealthOutcome::Offline`.
    #[must_use]
    pub const fn is_offline(&self) -> bool {
        matches!(self.outcome, HealthOutcome::Offline)
    }

    /// Shorthand for `self.outcome() == HealthOutcome::Passed`.
    #[must_use]
    pub const fn is_passed(&self) -> bool {
        matches!(self.outcome, HealthOutcome::Passed)
    }

    /// Shorthand for `self.outcome() == HealthOutcome::Blocked`.
    #[must_use]
    pub const fn is_blocked(&self) -> bool {
        matches!(self.outcome, HealthOutcome::Blocked)
    }

    /// Shorthand for `self.outcome() == HealthOutcome::Incomplete`.
    #[must_use]
    pub const fn is_incomplete(&self) -> bool {
        matches!(self.outcome, HealthOutcome::Incomplete)
    }

    /// Whether every required pinned package received a definitive upstream answer.
    #[must_use]
    pub const fn required_coverage_complete(&self) -> bool {
        self.coverage.required_coverage_complete()
    }

    /// Deterministic SHA-256 fingerprint of the evaluated pinned package list.
    #[must_use]
    pub fn fingerprint(&self) -> &SnapshotFingerprint {
        &self.fingerprint
    }

    /// Coverage and classification counts.
    #[must_use]
    pub fn coverage(&self) -> &HealthCoverage {
        &self.coverage
    }

    /// Per-package evaluation entries in canonical `(source, name, version)` order.
    #[must_use]
    pub fn entries(&self) -> &[PackageHealthEntry] {
        &self.entries
    }

    /// Number of live upstream requests sent during this evaluation.
    #[must_use]
    pub const fn requests_sent(&self) -> usize {
        self.requests_sent
    }

    /// Number of per-`(source, name, version)` cache hits during this evaluation.
    #[must_use]
    pub const fn cache_hits(&self) -> usize {
        self.cache_hits
    }

    /// Whether this report was served directly from a matching cached snapshot.
    #[must_use]
    pub const fn snapshot_reused(&self) -> bool {
        self.snapshot_reused
    }

    /// Whether a prior cached snapshot was invalidated before this evaluation.
    #[must_use]
    pub const fn snapshot_invalidated(&self) -> bool {
        self.snapshot_invalidated
    }

    /// Why a prior cached snapshot was invalidated, if applicable.
    #[must_use]
    pub const fn invalidation_reason(&self) -> Option<InvalidationReason> {
        self.invalidation_reason
    }

    /// Deterministic multi-line text summary of the health evaluation.
    #[must_use]
    pub fn render_summary(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            &mut out,
            "mode={} outcome={} required_coverage_complete={} requests_sent={} cache_hits={} snapshot_reused={} snapshot_invalidated={}",
            self.mode.as_str(),
            self.outcome.as_str(),
            self.required_coverage_complete(),
            self.requests_sent,
            self.cache_hits,
            self.snapshot_reused,
            self.snapshot_invalidated,
        );
        let _ = writeln!(
            &mut out,
            "required total={} covered={} available={} withdrawn={} unknown={} unavailable={} offline={}",
            self.coverage.required_total,
            self.coverage.required_covered,
            self.coverage.required_available,
            self.coverage.required_withdrawn,
            self.coverage.required_unknown,
            self.coverage.required_unavailable,
            self.coverage.required_not_checked_offline,
        );
        for entry in &self.entries {
            let _ = writeln!(
                &mut out,
                "{} {}@{} [{}] status={} from_cache={}",
                entry.source(),
                entry.name(),
                entry.version(),
                entry.requirement().tag(),
                entry.status().kind_str(),
                entry.from_cache(),
            );
        }
        out
    }
}

/// Evaluates a pinned package list without reusing state across calls.
#[must_use]
pub fn evaluate(
    list: &PinnedPackageList,
    config: HealthConfig,
    adapter: Option<&dyn RegistryAdapter>,
) -> HealthReport {
    let mut cache = HealthCache::new();
    evaluate_with_cache(list, config, adapter, &mut cache)
}

/// Evaluates a pinned package list using a caller-owned [`HealthCache`].
///
/// - When [`HealthMode::Offline`] is active (the default), zero requests are sent
///   to `adapter` even if `Some(adapter)` is supplied.
/// - When the pinned list fingerprint changes (for example, a newly added
///   dependency), any prior snapshot result in `cache` is invalidated and
///   recomputed.
/// - Definitive answers (`Available`, `Withdrawn`, `Unknown`) are cached by
///   `(source, name, version)`. Transient failures (`Unavailable`) are never
///   cached.
#[must_use]
pub fn evaluate_with_cache(
    list: &PinnedPackageList,
    config: HealthConfig,
    adapter: Option<&dyn RegistryAdapter>,
    cache: &mut HealthCache,
) -> HealthReport {
    let (snapshot_invalidated, invalidation_reason) = if let Some(previous) = cache.last_snapshot()
    {
        if previous.fingerprint != *list.fingerprint() {
            cache.set_snapshot(None);
            (true, Some(InvalidationReason::DependencyListChanged))
        } else if previous.mode != config.mode() || previous.limits != config.limits() {
            cache.set_snapshot(None);
            (true, Some(InvalidationReason::ConfigurationChanged))
        } else if previous.report.coverage().has_unavailable() {
            cache.set_snapshot(None);
            (false, None)
        } else {
            let mut reused = previous.report.clone();
            reused.requests_sent = 0;
            reused.snapshot_reused = true;
            reused.snapshot_invalidated = false;
            reused.invalidation_reason = None;
            return reused;
        }
    } else {
        (false, None)
    };

    if config.mode() == HealthMode::Offline {
        let report = evaluate_offline(list, snapshot_invalidated, invalidation_reason);
        cache.set_snapshot(Some(CachedSnapshot {
            fingerprint: list.fingerprint().clone(),
            mode: config.mode(),
            limits: config.limits(),
            report: report.clone(),
        }));
        return report;
    }

    let report = evaluate_opt_in(
        list,
        config.limits(),
        adapter,
        cache,
        snapshot_invalidated,
        invalidation_reason,
    );

    if report.required_coverage_complete() && !report.coverage().has_unavailable() {
        cache.set_snapshot(Some(CachedSnapshot {
            fingerprint: list.fingerprint().clone(),
            mode: config.mode(),
            limits: config.limits(),
            report: report.clone(),
        }));
    } else {
        cache.set_snapshot(None);
    }

    report
}

fn evaluate_offline(
    list: &PinnedPackageList,
    snapshot_invalidated: bool,
    invalidation_reason: Option<InvalidationReason>,
) -> HealthReport {
    let mut entries = Vec::with_capacity(list.len());
    for pkg in list.packages() {
        entries.push(PackageHealthEntry {
            source: pkg.source().clone(),
            name: pkg.name().clone(),
            version: pkg.version().clone(),
            requirement: pkg.requirement(),
            status: PackageHealth::NotCheckedOffline,
            from_cache: false,
        });
    }
    let coverage = summarize_coverage(&entries);
    HealthReport {
        mode: HealthMode::Offline,
        outcome: HealthOutcome::Offline,
        fingerprint: list.fingerprint().clone(),
        coverage,
        entries,
        requests_sent: 0,
        cache_hits: 0,
        snapshot_reused: false,
        snapshot_invalidated,
        invalidation_reason,
    }
}

fn evaluate_opt_in(
    list: &PinnedPackageList,
    limits: HealthLimits,
    adapter: Option<&dyn RegistryAdapter>,
    cache: &mut HealthCache,
    snapshot_invalidated: bool,
    invalidation_reason: Option<InvalidationReason>,
) -> HealthReport {
    let mut entries = Vec::with_capacity(list.len());
    let mut requests_sent = 0usize;
    let mut cache_hits = 0usize;

    if list.len() > limits.max_packages() {
        for pkg in list.packages() {
            entries.push(PackageHealthEntry {
                source: pkg.source().clone(),
                name: pkg.name().clone(),
                version: pkg.version().clone(),
                requirement: pkg.requirement(),
                status: PackageHealth::Unavailable(UnavailableReason::PackageLimitExceeded {
                    packages: list.len(),
                    limit: limits.max_packages(),
                }),
                from_cache: false,
            });
        }
        return finish_opt_in(
            list,
            entries,
            requests_sent,
            cache_hits,
            snapshot_invalidated,
            invalidation_reason,
        );
    }

    for pkg in list.packages() {
        let key = pkg.cache_key();
        if let Some(cached) = cache.get(&key)
            && !cache_entry_lacks_required_checksum(pkg, cached)
        {
            cache_hits += 1;
            let status = status_from_cache(pkg, cached);
            entries.push(PackageHealthEntry {
                source: pkg.source().clone(),
                name: pkg.name().clone(),
                version: pkg.version().clone(),
                requirement: pkg.requirement(),
                status,
                from_cache: true,
            });
            continue;
        }

        let Some(registry) = adapter else {
            entries.push(PackageHealthEntry {
                source: pkg.source().clone(),
                name: pkg.name().clone(),
                version: pkg.version().clone(),
                requirement: pkg.requirement(),
                status: PackageHealth::Unavailable(UnavailableReason::AdapterMissing),
                from_cache: false,
            });
            continue;
        };

        if requests_sent >= limits.max_requests() {
            entries.push(PackageHealthEntry {
                source: pkg.source().clone(),
                name: pkg.name().clone(),
                version: pkg.version().clone(),
                requirement: pkg.requirement(),
                status: PackageHealth::Unavailable(UnavailableReason::RequestBudgetExceeded {
                    limit: limits.max_requests(),
                }),
                from_cache: false,
            });
            continue;
        }

        requests_sent += 1;
        let query = RegistryQuery::new(
            pkg.source().clone(),
            pkg.name().clone(),
            pkg.version().clone(),
        );
        let status = match registry.query(&query) {
            Ok(response) if !response.matches_query(&query) => {
                PackageHealth::Unavailable(UnavailableReason::ResponseMismatch)
            }
            Ok(RegistryResponse::Available { metadata, .. }) => {
                match (pkg.checksum(), metadata.checksum()) {
                    (Some(_), None) => {
                        PackageHealth::Unavailable(UnavailableReason::ChecksumMissing)
                    }
                    (Some(expected), Some(actual)) if expected != actual => {
                        PackageHealth::Unavailable(UnavailableReason::ChecksumMismatch)
                    }
                    _ => {
                        cache.insert(key, CachedStatus::Available(metadata.clone()));
                        PackageHealth::Available(metadata)
                    }
                }
            }
            Ok(RegistryResponse::Withdrawn { reason, .. }) => {
                cache.insert(
                    key,
                    CachedStatus::Withdrawn {
                        reason: reason.clone(),
                    },
                );
                PackageHealth::Withdrawn { reason }
            }
            Ok(RegistryResponse::Unknown { .. }) => {
                cache.insert(key, CachedStatus::Unknown);
                PackageHealth::Unknown
            }
            Err(error) => PackageHealth::Unavailable(UnavailableReason::from(error)),
        };

        entries.push(PackageHealthEntry {
            source: pkg.source().clone(),
            name: pkg.name().clone(),
            version: pkg.version().clone(),
            requirement: pkg.requirement(),
            status,
            from_cache: false,
        });
    }

    finish_opt_in(
        list,
        entries,
        requests_sent,
        cache_hits,
        snapshot_invalidated,
        invalidation_reason,
    )
}

fn cache_entry_lacks_required_checksum(pkg: &PinnedPackage, cached: &CachedStatus) -> bool {
    matches!(
        (pkg.checksum(), cached),
        (Some(_), CachedStatus::Available(metadata)) if metadata.checksum().is_none()
    )
}

fn status_from_cache(pkg: &PinnedPackage, cached: &CachedStatus) -> PackageHealth {
    match cached {
        CachedStatus::Available(metadata) => match (pkg.checksum(), metadata.checksum()) {
            (Some(expected), Some(actual)) if expected != actual => {
                PackageHealth::Unavailable(UnavailableReason::ChecksumMismatch)
            }
            (Some(_), None) => PackageHealth::Unavailable(UnavailableReason::ChecksumMissing),
            _ => PackageHealth::Available(metadata.clone()),
        },
        CachedStatus::Withdrawn { reason } => PackageHealth::Withdrawn {
            reason: reason.clone(),
        },
        CachedStatus::Unknown => PackageHealth::Unknown,
    }
}

fn finish_opt_in(
    list: &PinnedPackageList,
    entries: Vec<PackageHealthEntry>,
    requests_sent: usize,
    cache_hits: usize,
    snapshot_invalidated: bool,
    invalidation_reason: Option<InvalidationReason>,
) -> HealthReport {
    let coverage = summarize_coverage(&entries);
    let outcome = if !coverage.required_coverage_complete() {
        HealthOutcome::Incomplete
    } else if coverage.required_withdrawn > 0 || coverage.required_unknown > 0 {
        HealthOutcome::Blocked
    } else {
        HealthOutcome::Passed
    };

    HealthReport {
        mode: HealthMode::OptInRegistry,
        outcome,
        fingerprint: list.fingerprint().clone(),
        coverage,
        entries,
        requests_sent,
        cache_hits,
        snapshot_reused: false,
        snapshot_invalidated,
        invalidation_reason,
    }
}

fn summarize_coverage(entries: &[PackageHealthEntry]) -> HealthCoverage {
    let mut coverage = HealthCoverage {
        total_packages: entries.len(),
        ..HealthCoverage::default()
    };

    for entry in entries {
        match entry.requirement {
            PackageRequirement::Required => {
                coverage.required_total += 1;
                match entry.status {
                    PackageHealth::Available(_) => {
                        coverage.required_covered += 1;
                        coverage.required_available += 1;
                    }
                    PackageHealth::Withdrawn { .. } => {
                        coverage.required_covered += 1;
                        coverage.required_withdrawn += 1;
                    }
                    PackageHealth::Unknown => {
                        coverage.required_covered += 1;
                        coverage.required_unknown += 1;
                    }
                    PackageHealth::Unavailable(_) => {
                        coverage.required_unavailable += 1;
                    }
                    PackageHealth::NotCheckedOffline => {
                        coverage.required_not_checked_offline += 1;
                    }
                }
            }
            PackageRequirement::Optional => {
                coverage.optional_total += 1;
                match entry.status {
                    PackageHealth::Available(_) => coverage.optional_available += 1,
                    PackageHealth::Withdrawn { .. } => coverage.optional_withdrawn += 1,
                    PackageHealth::Unknown => coverage.optional_unknown += 1,
                    PackageHealth::Unavailable(_) => coverage.optional_unavailable += 1,
                    PackageHealth::NotCheckedOffline => {
                        coverage.optional_not_checked_offline += 1;
                    }
                }
            }
        }
    }

    coverage
}
