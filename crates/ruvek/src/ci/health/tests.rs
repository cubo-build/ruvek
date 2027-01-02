// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::cell::Cell;

use super::fingerprint::Sha256;
use super::{
    HealthCache, HealthConfig, HealthInputError, HealthLimits, HealthMode, HealthOutcome,
    PackageHealth, PackageName, PackageVersion, PinnedPackage, PinnedPackageList, RegistryAdapter,
    RegistryError, RegistryQuery, RegistryResponse, RegistrySource, UnavailableReason,
    UpstreamMetadata, evaluate, evaluate_with_cache,
};

struct CountingAdapter {
    calls: Cell<usize>,
}

impl CountingAdapter {
    fn new() -> Self {
        Self {
            calls: Cell::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.calls.get()
    }
}

impl RegistryAdapter for CountingAdapter {
    fn query(&self, query: &RegistryQuery) -> Result<RegistryResponse, RegistryError> {
        self.calls.set(self.calls.get() + 1);
        Ok(RegistryResponse::Available {
            source: query.source().clone(),
            name: query.name().clone(),
            version: query.version().clone(),
            metadata: UpstreamMetadata::new(),
        })
    }
}

#[test]
fn package_name_preserves_exact_spelling_and_rejects_invalid_names() {
    let hyphen = PackageName::parse("My-Crate-1").expect("valid hyphenated name");
    let underscore = PackageName::parse("My_Crate-1").expect("valid underscored name");
    assert_eq!(hyphen.as_str(), "My-Crate-1");
    assert_eq!(underscore.as_str(), "My_Crate-1");
    assert_ne!(hyphen, underscore);

    for invalid in ["", "1crate", "-crate", "../etc", "has space", "a/b"] {
        assert_eq!(
            PackageName::parse(invalid),
            Err(HealthInputError::InvalidPackageName),
            "expected `{invalid}` to be rejected"
        );
    }

    let too_long = "a".repeat(65);
    assert_eq!(
        PackageName::parse(&too_long),
        Err(HealthInputError::InvalidPackageName)
    );
}

#[test]
fn version_source_and_checksum_validation_fail_closed() {
    for valid in ["0.0.0", "1.2.3", "1.2.3-rc.1", "1.2.3-alpha.0+build.001"] {
        assert_eq!(
            PackageVersion::parse(valid)
                .expect("concrete semver")
                .as_str(),
            valid
        );
    }

    for invalid in [
        "",
        "1",
        "1.2",
        "01.2.3",
        "^1.2.3",
        "~1.2.3",
        ">=1.0.0",
        "=1.2.3",
        "*",
        "1.2.x",
        "latest",
        "1.2.3-",
        "1.2.3+",
        "1.2.3-01",
        "1.0.0/extra",
    ] {
        assert_eq!(
            PackageVersion::parse(invalid),
            Err(HealthInputError::InvalidVersion),
            "expected `{invalid}` to be rejected"
        );
    }
    assert_eq!(
        RegistrySource::parse("has space"),
        Err(HealthInputError::InvalidSource)
    );
    assert_eq!(
        HealthLimits::new(0, 10),
        Err(HealthInputError::ZeroRequestBudget)
    );
    assert_eq!(
        HealthLimits::new(10, 0),
        Err(HealthInputError::ZeroPackageLimit)
    );

    let pkg = PinnedPackage::required(
        RegistrySource::parse("local://synthetic").expect("source"),
        PackageName::parse("alpha").expect("name"),
        PackageVersion::parse("1.0.0").expect("version"),
    );
    assert_eq!(
        pkg.clone().with_checksum("not-hex"),
        Err(HealthInputError::InvalidChecksum)
    );
    let valid_sum = "a".repeat(64);
    assert_eq!(
        pkg.with_checksum(&valid_sum).expect("valid sum").checksum(),
        Some(valid_sum.as_str())
    );
}

#[test]
fn duplicate_pinned_packages_are_rejected_while_hyphen_and_underscore_remain_distinct() {
    let source = RegistrySource::parse("local://synthetic").expect("source");
    let underscore = PinnedPackage::required(
        source.clone(),
        PackageName::parse("my_pkg").expect("name"),
        PackageVersion::parse("1.2.3").expect("version"),
    );
    let hyphen = PinnedPackage::optional(
        source.clone(),
        PackageName::parse("my-pkg").expect("distinct exact name"),
        PackageVersion::parse("1.2.3").expect("version"),
    );
    let distinct = PinnedPackageList::new([underscore.clone(), hyphen])
        .expect("distinct hyphen and underscore names are preserved");
    assert_eq!(distinct.len(), 2);

    let exact_duplicate = PinnedPackage::optional(
        source,
        PackageName::parse("my_pkg").expect("exact duplicate"),
        PackageVersion::parse("1.2.3").expect("version"),
    );
    assert!(matches!(
        PinnedPackageList::new([underscore, exact_duplicate]),
        Err(HealthInputError::DuplicatePackage { .. })
    ));
}

#[test]
fn sha256_matches_standard_test_vectors() {
    let mut empty = Sha256::new();
    empty.update(b"");
    assert_eq!(
        empty.finish_hex(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    let mut abc = Sha256::new();
    abc.update(b"abc");
    assert_eq!(
        abc.finish_hex(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn default_config_is_offline_and_makes_zero_adapter_calls() {
    let list = PinnedPackageList::new([PinnedPackage::required(
        RegistrySource::parse("local://synthetic").expect("source"),
        PackageName::parse("alpha").expect("name"),
        PackageVersion::parse("1.0.0").expect("version"),
    )])
    .expect("list");
    let adapter = CountingAdapter::new();
    let config = HealthConfig::default();
    assert_eq!(config.mode(), HealthMode::Offline);

    let report = evaluate(&list, config, Some(&adapter));
    assert_eq!(report.outcome(), HealthOutcome::Offline);
    assert_eq!(report.requests_sent(), 0);
    assert_eq!(adapter.calls(), 0);
    assert!(!report.required_coverage_complete());
    assert_eq!(
        report.entries()[0].status(),
        &PackageHealth::NotCheckedOffline
    );
}

#[test]
fn opt_in_without_adapter_marks_required_coverage_incomplete() {
    let list = PinnedPackageList::new([PinnedPackage::required(
        RegistrySource::parse("local://synthetic").expect("source"),
        PackageName::parse("alpha").expect("name"),
        PackageVersion::parse("1.0.0").expect("version"),
    )])
    .expect("list");
    let mut cache = HealthCache::new();
    let report = evaluate_with_cache(&list, HealthConfig::opt_in_registry(), None, &mut cache);
    assert_eq!(report.outcome(), HealthOutcome::Incomplete);
    assert!(!report.required_coverage_complete());
    assert_eq!(
        report.entries()[0].status(),
        &PackageHealth::Unavailable(UnavailableReason::AdapterMissing)
    );
    assert!(cache.is_empty());
    assert!(!cache.has_snapshot());
}
