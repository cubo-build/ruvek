// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Focused synthetic-registry regressions for `ruvek::ci::health`.

#![cfg(feature = "ci")]

use std::cell::RefCell;
use std::collections::BTreeMap;

use ruvek::ci::health::{
    HealthCache, HealthConfig, HealthLimits, HealthMode, HealthOutcome, InvalidationReason,
    PackageHealth, PackageName, PackageVersion, PinnedPackage, PinnedPackageList, RegistryAdapter,
    RegistryError, RegistryQuery, RegistryResponse, RegistrySource, UnavailableReason,
    UpstreamMetadata, evaluate, evaluate_with_cache,
};

#[derive(Clone, Debug)]
enum FixtureEntry {
    Available(UpstreamMetadata),
    Withdrawn(Option<String>),
    Error(RegistryError),
    WrongResponse(RegistryResponse),
}

struct SyntheticRegistry {
    records: RefCell<BTreeMap<(String, String, String), FixtureEntry>>,
    calls: RefCell<Vec<(String, String, String)>>,
    global_outage: RefCell<Option<RegistryError>>,
}

impl SyntheticRegistry {
    fn new() -> Self {
        Self {
            records: RefCell::new(BTreeMap::new()),
            calls: RefCell::new(Vec::new()),
            global_outage: RefCell::new(None),
        }
    }

    fn publish_available(
        &self,
        source: &str,
        name: &str,
        version: &str,
        metadata: UpstreamMetadata,
    ) {
        self.records.borrow_mut().insert(
            (source.to_owned(), name.to_owned(), version.to_owned()),
            FixtureEntry::Available(metadata),
        );
    }

    fn publish_withdrawn(&self, source: &str, name: &str, version: &str, reason: Option<&str>) {
        self.records.borrow_mut().insert(
            (source.to_owned(), name.to_owned(), version.to_owned()),
            FixtureEntry::Withdrawn(reason.map(str::to_owned)),
        );
    }

    fn publish_error(&self, source: &str, name: &str, version: &str, error: RegistryError) {
        self.records.borrow_mut().insert(
            (source.to_owned(), name.to_owned(), version.to_owned()),
            FixtureEntry::Error(error),
        );
    }

    fn publish_wrong_response(
        &self,
        source: &str,
        name: &str,
        version: &str,
        response: RegistryResponse,
    ) {
        self.records.borrow_mut().insert(
            (source.to_owned(), name.to_owned(), version.to_owned()),
            FixtureEntry::WrongResponse(response),
        );
    }

    fn set_global_outage(&self, outage: Option<RegistryError>) {
        *self.global_outage.borrow_mut() = outage;
    }

    fn total_calls(&self) -> usize {
        self.calls.borrow().len()
    }

    fn clear_calls(&self) {
        self.calls.borrow_mut().clear();
    }
}

impl RegistryAdapter for SyntheticRegistry {
    fn query(&self, query: &RegistryQuery) -> Result<RegistryResponse, RegistryError> {
        let key = (
            query.source().as_str().to_owned(),
            query.name().as_str().to_owned(),
            query.version().as_str().to_owned(),
        );
        self.calls.borrow_mut().push(key.clone());

        if let Some(error) = self.global_outage.borrow().clone() {
            return Err(error);
        }

        match self.records.borrow().get(&key).cloned() {
            Some(FixtureEntry::Available(metadata)) => Ok(RegistryResponse::Available {
                source: query.source().clone(),
                name: query.name().clone(),
                version: query.version().clone(),
                metadata,
            }),
            Some(FixtureEntry::Withdrawn(reason)) => Ok(RegistryResponse::Withdrawn {
                source: query.source().clone(),
                name: query.name().clone(),
                version: query.version().clone(),
                reason,
            }),
            Some(FixtureEntry::Error(error)) => Err(error),
            Some(FixtureEntry::WrongResponse(response)) => Ok(response),
            None => Ok(RegistryResponse::Unknown {
                source: query.source().clone(),
                name: query.name().clone(),
                version: query.version().clone(),
            }),
        }
    }
}

fn pin_required(source: &str, name: &str, version: &str) -> PinnedPackage {
    PinnedPackage::required(
        RegistrySource::parse(source).expect("valid source"),
        PackageName::parse(name).expect("valid name"),
        PackageVersion::parse(version).expect("valid version"),
    )
}

fn pin_optional(source: &str, name: &str, version: &str) -> PinnedPackage {
    PinnedPackage::optional(
        RegistrySource::parse(source).expect("valid source"),
        PackageName::parse(name).expect("valid name"),
        PackageVersion::parse(version).expect("valid version"),
    )
}

#[test]
fn control_local_registry_resolves_exact_available_dependency() {
    let registry = SyntheticRegistry::new();
    let source = "local://synthetic-index";
    let metadata = UpstreamMetadata::new()
        .with_recent_downloads(42_000)
        .with_published_at_unix(1_735_689_600);
    registry.publish_available(source, "alpha-core", "1.2.3", metadata.clone());
    registry.publish_available(source, "alpha-core", "1.2.4", UpstreamMetadata::new());

    let exact_list =
        PinnedPackageList::new([pin_required(source, "alpha-core", "1.2.3")]).expect("pinned list");
    let report = evaluate(
        &exact_list,
        HealthConfig::opt_in_registry(),
        Some(&registry),
    );
    assert_eq!(report.outcome(), HealthOutcome::Passed);
    assert!(report.is_passed());
    assert!(report.required_coverage_complete());
    assert_eq!(report.requests_sent(), 1);
    assert_eq!(registry.total_calls(), 1);
    assert_eq!(report.coverage().required_available(), 1);
    assert_eq!(report.coverage().required_withdrawn(), 0);
    assert_eq!(report.coverage().required_unknown(), 0);
    assert_eq!(report.coverage().required_unavailable(), 0);
    assert_eq!(
        report.entries()[0].status(),
        &PackageHealth::Available(metadata)
    );

    // Exact name preservation: underscore spelling does not alias hyphen spelling.
    let underscore_list =
        PinnedPackageList::new([pin_required(source, "alpha_core", "1.2.3")]).expect("pinned list");
    let underscore_report = evaluate(
        &underscore_list,
        HealthConfig::opt_in_registry(),
        Some(&registry),
    );
    assert_eq!(underscore_report.outcome(), HealthOutcome::Blocked);
    assert_eq!(
        underscore_report.entries()[0].status(),
        &PackageHealth::Unknown
    );

    // Exact version matching: an unrequested/absent version resolves as Unknown and blocks.
    let missing_version =
        PinnedPackageList::new([pin_required(source, "alpha-core", "9.9.9")]).expect("pinned list");
    let unknown_report = evaluate(
        &missing_version,
        HealthConfig::opt_in_registry(),
        Some(&registry),
    );
    assert_eq!(unknown_report.outcome(), HealthOutcome::Blocked);
    assert!(unknown_report.required_coverage_complete());
    assert_eq!(unknown_report.coverage().required_unknown(), 1);
    assert_eq!(
        unknown_report.entries()[0].status(),
        &PackageHealth::Unknown
    );
}

#[test]
fn negative_withdrawn_blocks_outage_leaves_coverage_incomplete_and_post_failure_control_passes() {
    let registry = SyntheticRegistry::new();
    let source = "local://synthetic-index";
    registry.publish_available(source, "healthy-dep", "1.0.0", UpstreamMetadata::new());
    registry.publish_withdrawn(source, "yanked-dep", "2.1.0", Some("critical unsoundness"));

    let mut cache = HealthCache::new();
    let config = HealthConfig::opt_in_registry();

    // 1. Withdrawn required version blocks with complete coverage.
    let withdrawn_list =
        PinnedPackageList::new([pin_required(source, "yanked-dep", "2.1.0")]).expect("list");
    let withdrawn_report =
        evaluate_with_cache(&withdrawn_list, config, Some(&registry), &mut cache);
    assert_eq!(withdrawn_report.outcome(), HealthOutcome::Blocked);
    assert!(withdrawn_report.is_blocked());
    assert!(withdrawn_report.required_coverage_complete());
    assert_eq!(withdrawn_report.coverage().required_withdrawn(), 1);
    assert_eq!(withdrawn_report.coverage().required_unavailable(), 0);
    assert_eq!(withdrawn_report.coverage().required_unknown(), 0);
    assert_eq!(
        withdrawn_report.entries()[0].status(),
        &PackageHealth::Withdrawn {
            reason: Some("critical unsoundness".to_owned()),
        }
    );

    // 2. Outage leaves required coverage explicitly incomplete and is never cached.
    registry.set_global_outage(Some(RegistryError::Outage(
        "synthetic 503 upstream outage".to_owned(),
    )));
    let control_list =
        PinnedPackageList::new([pin_required(source, "healthy-dep", "1.0.0")]).expect("list");
    let outage_report = evaluate_with_cache(&control_list, config, Some(&registry), &mut cache);
    assert_eq!(outage_report.outcome(), HealthOutcome::Incomplete);
    assert!(outage_report.is_incomplete());
    assert!(!outage_report.required_coverage_complete());
    assert_eq!(outage_report.coverage().required_unavailable(), 1);
    assert_eq!(outage_report.coverage().required_withdrawn(), 0);
    assert_eq!(outage_report.coverage().required_unknown(), 0);
    assert_eq!(
        outage_report.entries()[0].status(),
        &PackageHealth::Unavailable(UnavailableReason::Outage(
            "synthetic 503 upstream outage".to_owned()
        ))
    );
    assert!(!cache.has_snapshot());

    // 3. Repeat control after failure to confirm zero leaked failure state.
    registry.set_global_outage(None);
    registry.clear_calls();
    let recovered_report = evaluate_with_cache(&control_list, config, Some(&registry), &mut cache);
    assert_eq!(recovered_report.outcome(), HealthOutcome::Passed);
    assert!(recovered_report.required_coverage_complete());
    assert_eq!(recovered_report.requests_sent(), 1);
    assert_eq!(registry.total_calls(), 1);
    assert_eq!(
        recovered_report.entries()[0].status(),
        &PackageHealth::Available(UpstreamMetadata::new())
    );
}

#[test]
fn regression_offline_mode_sends_zero_requests_by_default() {
    let registry = SyntheticRegistry::new();
    let source = "local://synthetic-index";
    registry.publish_available(source, "alpha", "1.0.0", UpstreamMetadata::new());
    registry.publish_withdrawn(source, "beta", "0.2.0", None);

    let list = PinnedPackageList::new([
        pin_required(source, "alpha", "1.0.0"),
        pin_required(source, "beta", "0.2.0"),
    ])
    .expect("list");

    let config = HealthConfig::default();
    assert_eq!(config.mode(), HealthMode::Offline);

    let report = evaluate(&list, config, Some(&registry));
    assert_eq!(report.outcome(), HealthOutcome::Offline);
    assert!(report.is_offline());
    assert!(!report.required_coverage_complete());
    assert_eq!(report.requests_sent(), 0);
    assert_eq!(registry.total_calls(), 0);
    assert_eq!(report.coverage().required_not_checked_offline(), 2);
    assert!(
        report
            .entries()
            .iter()
            .all(|entry| entry.status() == &PackageHealth::NotCheckedOffline)
    );
    let summary = report.render_summary();
    assert!(summary.contains("mode=offline outcome=offline"));
    assert!(summary.contains("requests_sent=0"));
}

#[test]
fn regression_newly_added_dependency_invalidates_prior_results() {
    let registry = SyntheticRegistry::new();
    let source = "local://synthetic-index";
    registry.publish_available(source, "alpha", "1.0.0", UpstreamMetadata::new());
    registry.publish_withdrawn(source, "gamma", "0.5.0", Some("withdrawn"));

    let mut cache = HealthCache::new();
    let config = HealthConfig::opt_in_registry();

    let initial_list =
        PinnedPackageList::new([pin_required(source, "alpha", "1.0.0")]).expect("initial list");
    let first = evaluate_with_cache(&initial_list, config, Some(&registry), &mut cache);
    assert_eq!(first.outcome(), HealthOutcome::Passed);
    assert_eq!(first.requests_sent(), 1);
    assert!(!first.snapshot_reused());
    assert!(!first.snapshot_invalidated());

    // Re-evaluating the identical pinned list reuses the cached snapshot with zero requests.
    let second = evaluate_with_cache(&initial_list, config, Some(&registry), &mut cache);
    assert_eq!(second.outcome(), HealthOutcome::Passed);
    assert_eq!(second.requests_sent(), 0);
    assert!(second.snapshot_reused());
    assert!(!second.snapshot_invalidated());
    assert_eq!(registry.total_calls(), 1);

    // Adding a new dependency invalidates the prior passing result and queries only the new pin.
    let expanded_list = PinnedPackageList::new([
        pin_required(source, "alpha", "1.0.0"),
        pin_required(source, "gamma", "0.5.0"),
    ])
    .expect("expanded list");
    assert_ne!(initial_list.fingerprint(), expanded_list.fingerprint());

    let third = evaluate_with_cache(&expanded_list, config, Some(&registry), &mut cache);
    assert!(third.snapshot_invalidated());
    assert_eq!(
        third.invalidation_reason(),
        Some(InvalidationReason::DependencyListChanged)
    );
    assert!(!third.snapshot_reused());
    assert_eq!(third.cache_hits(), 1);
    assert_eq!(third.requests_sent(), 1);
    assert_eq!(registry.total_calls(), 2);
    assert_eq!(third.outcome(), HealthOutcome::Blocked);
    assert_eq!(third.coverage().required_available(), 1);
    assert_eq!(third.coverage().required_withdrawn(), 1);
}

#[test]
fn cache_partitions_entries_by_source_and_version() {
    let registry = SyntheticRegistry::new();
    let source_a = "local://mirror-a";
    let source_b = "local://mirror-b";
    registry.publish_available(source_a, "shared", "1.0.0", UpstreamMetadata::new());
    registry.publish_withdrawn(source_b, "shared", "1.0.0", Some("mirror-b yanked"));
    registry.publish_withdrawn(source_a, "shared", "1.0.1", Some("version 1.0.1 yanked"));

    let mut cache = HealthCache::new();
    let config = HealthConfig::opt_in_registry();

    let list_a_v1 =
        PinnedPackageList::new([pin_required(source_a, "shared", "1.0.0")]).expect("list");
    let report_a_v1 = evaluate_with_cache(&list_a_v1, config, Some(&registry), &mut cache);
    assert_eq!(report_a_v1.outcome(), HealthOutcome::Passed);

    // Same name and version, different source -> distinct cache key, not served from mirror-a.
    let list_b_v1 =
        PinnedPackageList::new([pin_required(source_b, "shared", "1.0.0")]).expect("list");
    let report_b_v1 = evaluate_with_cache(&list_b_v1, config, Some(&registry), &mut cache);
    assert_eq!(report_b_v1.outcome(), HealthOutcome::Blocked);
    assert_eq!(report_b_v1.cache_hits(), 0);
    assert_eq!(report_b_v1.requests_sent(), 1);

    // Same source and name, different version -> distinct cache key.
    let list_a_v2 =
        PinnedPackageList::new([pin_required(source_a, "shared", "1.0.1")]).expect("list");
    let report_a_v2 = evaluate_with_cache(&list_a_v2, config, Some(&registry), &mut cache);
    assert_eq!(report_a_v2.outcome(), HealthOutcome::Blocked);
    assert_eq!(report_a_v2.cache_hits(), 0);
    assert_eq!(report_a_v2.requests_sent(), 1);
}

#[test]
fn bounded_request_and_package_limits_fail_closed_with_incomplete_coverage() {
    let registry = SyntheticRegistry::new();
    let source = "local://synthetic-index";
    registry.publish_available(source, "alpha", "1.0.0", UpstreamMetadata::new());
    registry.publish_available(source, "beta", "1.0.0", UpstreamMetadata::new());

    let list = PinnedPackageList::new([
        pin_required(source, "alpha", "1.0.0"),
        pin_required(source, "beta", "1.0.0"),
    ])
    .expect("list");

    // Request budget = 1 stops before calling the adapter for the second package.
    let budget_config =
        HealthConfig::opt_in_registry().with_limits(HealthLimits::new(1, 10).expect("limits"));
    let budget_report = evaluate(&list, budget_config, Some(&registry));
    assert_eq!(budget_report.outcome(), HealthOutcome::Incomplete);
    assert!(!budget_report.required_coverage_complete());
    assert_eq!(budget_report.requests_sent(), 1);
    assert_eq!(registry.total_calls(), 1);
    assert_eq!(budget_report.coverage().required_available(), 1);
    assert_eq!(budget_report.coverage().required_unavailable(), 1);
    assert_eq!(
        budget_report.entries()[1].status(),
        &PackageHealth::Unavailable(UnavailableReason::RequestBudgetExceeded { limit: 1 })
    );

    // Package limit = 1 rejects the batch before sending any request.
    registry.clear_calls();
    let pkg_limit_config =
        HealthConfig::opt_in_registry().with_limits(HealthLimits::new(10, 1).expect("limits"));
    let pkg_limit_report = evaluate(&list, pkg_limit_config, Some(&registry));
    assert_eq!(pkg_limit_report.outcome(), HealthOutcome::Incomplete);
    assert_eq!(pkg_limit_report.requests_sent(), 0);
    assert_eq!(registry.total_calls(), 0);
    assert_eq!(
        pkg_limit_report.entries()[0].status(),
        &PackageHealth::Unavailable(UnavailableReason::PackageLimitExceeded {
            packages: 2,
            limit: 1,
        })
    );
}

#[test]
fn response_mismatch_and_checksum_mismatch_fail_closed_without_caching() {
    let registry = SyntheticRegistry::new();
    let source = "local://synthetic-index";
    let expected_sum = "a".repeat(64);
    let wrong_sum = "b".repeat(64);

    // 1. Adapter answers with a different package identity.
    registry.publish_wrong_response(
        source,
        "alpha",
        "1.0.0",
        RegistryResponse::Available {
            source: RegistrySource::parse(source).expect("source"),
            name: PackageName::parse("other-crate").expect("name"),
            version: PackageVersion::parse("1.0.0").expect("version"),
            metadata: UpstreamMetadata::new(),
        },
    );
    let mut cache = HealthCache::new();
    let list = PinnedPackageList::new([pin_required(source, "alpha", "1.0.0")
        .with_checksum(&expected_sum)
        .expect("checksum")])
    .expect("list");
    let mismatch = evaluate_with_cache(
        &list,
        HealthConfig::opt_in_registry(),
        Some(&registry),
        &mut cache,
    );
    assert_eq!(mismatch.outcome(), HealthOutcome::Incomplete);
    assert_eq!(
        mismatch.entries()[0].status(),
        &PackageHealth::Unavailable(UnavailableReason::ResponseMismatch)
    );
    assert!(cache.is_empty());

    // 2. Adapter answers with matching identity but wrong checksum.
    registry.publish_available(
        source,
        "alpha",
        "1.0.0",
        UpstreamMetadata::new().with_checksum(wrong_sum),
    );
    let bad_sum = evaluate_with_cache(
        &list,
        HealthConfig::opt_in_registry(),
        Some(&registry),
        &mut cache,
    );
    assert_eq!(bad_sum.outcome(), HealthOutcome::Incomplete);
    assert_eq!(
        bad_sum.entries()[0].status(),
        &PackageHealth::Unavailable(UnavailableReason::ChecksumMismatch)
    );
    assert!(cache.is_empty());

    // 3. Repeat control with matching identity and checksum -> passes cleanly.
    registry.publish_available(
        source,
        "alpha",
        "1.0.0",
        UpstreamMetadata::new().with_checksum(expected_sum),
    );
    let control = evaluate_with_cache(
        &list,
        HealthConfig::opt_in_registry(),
        Some(&registry),
        &mut cache,
    );
    assert_eq!(control.outcome(), HealthOutcome::Passed);
    assert!(control.required_coverage_complete());
    assert_eq!(cache.len(), 1);
}

#[test]
fn missing_required_checksum_requeries_cache_fails_incomplete_and_recovers_hot() {
    let registry = SyntheticRegistry::new();
    let source = "local://synthetic-index";
    let expected_sum = "c".repeat(64);

    // 1. First run without a pinned checksum caches Available without checksum evidence.
    registry.publish_available(source, "alpha", "1.0.0", UpstreamMetadata::new());
    let mut cache = HealthCache::new();
    let config = HealthConfig::opt_in_registry();
    let unpinned_sum_list =
        PinnedPackageList::new([pin_required(source, "alpha", "1.0.0")]).expect("list");
    let first = evaluate_with_cache(&unpinned_sum_list, config, Some(&registry), &mut cache);
    assert_eq!(first.outcome(), HealthOutcome::Passed);
    assert_eq!(first.requests_sent(), 1);
    assert_eq!(cache.len(), 1);

    // 2. Second run requires a checksum: cache lacks checksum evidence, so it MUST requery
    //    the adapter and return Incomplete when upstream still omits the checksum.
    let pinned_sum_list = PinnedPackageList::new([pin_required(source, "alpha", "1.0.0")
        .with_checksum(&expected_sum)
        .expect("checksum")])
    .expect("list");
    let missing = evaluate_with_cache(&pinned_sum_list, config, Some(&registry), &mut cache);
    assert!(missing.snapshot_invalidated());
    assert_eq!(missing.cache_hits(), 0);
    assert_eq!(missing.requests_sent(), 1);
    assert_eq!(registry.total_calls(), 2);
    assert_eq!(missing.outcome(), HealthOutcome::Incomplete);
    assert!(!missing.required_coverage_complete());
    assert_eq!(
        missing.entries()[0].status(),
        &PackageHealth::Unavailable(UnavailableReason::ChecksumMissing)
    );
    assert!(!cache.has_snapshot());

    // 3. Hot recovery: once upstream supplies the matching checksum, requery succeeds and caches it.
    registry.publish_available(
        source,
        "alpha",
        "1.0.0",
        UpstreamMetadata::new().with_checksum(expected_sum),
    );
    let recovered = evaluate_with_cache(&pinned_sum_list, config, Some(&registry), &mut cache);
    assert_eq!(recovered.outcome(), HealthOutcome::Passed);
    assert!(recovered.required_coverage_complete());
    assert_eq!(recovered.requests_sent(), 1);
    assert_eq!(registry.total_calls(), 3);
    assert!(cache.has_snapshot());

    // 4. Subsequent identical run reuses the verified snapshot with zero requests.
    let reused = evaluate_with_cache(&pinned_sum_list, config, Some(&registry), &mut cache);
    assert_eq!(reused.outcome(), HealthOutcome::Passed);
    assert!(reused.snapshot_reused());
    assert_eq!(reused.requests_sent(), 0);
    assert_eq!(registry.total_calls(), 3);
}

#[test]
fn optional_package_outage_does_not_persist_snapshot_and_recovers_hot() {
    let registry = SyntheticRegistry::new();
    let source = "local://synthetic-index";
    registry.publish_available(source, "core-dep", "1.0.0", UpstreamMetadata::new());
    registry.publish_error(source, "opt-dep", "0.1.0", RegistryError::TimedOut);

    let list = PinnedPackageList::new([
        pin_required(source, "core-dep", "1.0.0"),
        pin_optional(source, "opt-dep", "0.1.0"),
    ])
    .expect("list");
    let mut cache = HealthCache::new();
    let config = HealthConfig::opt_in_registry();

    // 1. Optional outage keeps required coverage complete, but does NOT persist a snapshot.
    let first = evaluate_with_cache(&list, config, Some(&registry), &mut cache);
    assert_eq!(first.outcome(), HealthOutcome::Passed);
    assert!(first.required_coverage_complete());
    assert!(first.coverage().has_unavailable());
    assert_eq!(first.coverage().required_available(), 1);
    assert_eq!(first.coverage().optional_unavailable(), 1);
    assert_eq!(
        first.entries()[1].status(),
        &PackageHealth::Unavailable(UnavailableReason::TimedOut)
    );
    assert!(!cache.has_snapshot());

    // 2. Hot recovery on the same cache: core-dep is served from cache, opt-dep is requeried.
    registry.publish_available(source, "opt-dep", "0.1.0", UpstreamMetadata::new());
    let recovered = evaluate_with_cache(&list, config, Some(&registry), &mut cache);
    assert_eq!(recovered.outcome(), HealthOutcome::Passed);
    assert!(recovered.required_coverage_complete());
    assert!(!recovered.coverage().has_unavailable());
    assert_eq!(recovered.cache_hits(), 1);
    assert_eq!(recovered.requests_sent(), 1);
    assert_eq!(recovered.coverage().optional_available(), 1);
    assert_eq!(recovered.coverage().optional_unavailable(), 0);
    assert!(cache.has_snapshot());

    // 3. Repeat control reuses the clean snapshot with zero requests.
    let reused = evaluate_with_cache(&list, config, Some(&registry), &mut cache);
    assert_eq!(reused.outcome(), HealthOutcome::Passed);
    assert!(reused.snapshot_reused());
    assert_eq!(reused.requests_sent(), 0);
}
