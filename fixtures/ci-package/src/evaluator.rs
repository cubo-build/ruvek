//! Paired control (`NameOnlyControl`) vs. candidate (`PackageInventoryCandidate`)
//! evaluators for local package inventory completeness.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;
use std::time::Instant;

use crate::inventory::{
    ComponentInventory, ComponentRole, InventoryBundlePaths, InventoryComponent, NoticeInventory,
    NoticeRecord, ProvenanceStatus, classify_reachable_packages, feature_set,
};
use crate::lockfile::LockfileState;
use crate::metadata::{
    ResolveOptions, ResolvedPackage, naive_manifest_dep_names, resolve_workspace,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverallVerdict {
    /// Complete local match with verified external provenance classification.
    CompleteVerified,
    /// Complete local match, but inventory is unsigned locally — distribution remains deferred.
    LocalCompleteUnsigned,
    /// Mismatch or omission detected between resolved package graph and inventories.
    Mismatch,
    /// Coverage or lockfile/checksum evidence is incomplete — fails closed.
    Incomplete,
}

impl OverallVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CompleteVerified => "CompleteVerified",
            Self::LocalCompleteUnsigned => "LocalCompleteUnsigned",
            Self::Mismatch => "Mismatch",
            Self::Incomplete => "Incomplete",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DistributionDecision {
    DeferredWithoutProvenance,
    BlockedByMismatch,
    BlockedByIncompleteCoverage,
    EligiblePendingExternalPolicy,
}

impl DistributionDecision {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeferredWithoutProvenance => "DeferredWithoutProvenance",
            Self::BlockedByMismatch => "BlockedByMismatch",
            Self::BlockedByIncompleteCoverage => "BlockedByIncompleteCoverage",
            Self::EligiblePendingExternalPolicy => "EligiblePendingExternalPolicy",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FindingKind {
    MissingComponent {
        name: String,
        version: String,
        role: ComponentRole,
        dependency_path: String,
    },
    UnexpectedComponent {
        name: String,
        version: String,
        role: ComponentRole,
    },
    IdentityMismatch {
        name: String,
        field: &'static str,
        expected: String,
        observed: String,
    },
    MissingNotice {
        name: String,
        version: String,
        notice_filename: String,
    },
    NoticeDigestMismatch {
        name: String,
        version: String,
        notice_filename: String,
        expected: String,
        observed: String,
    },
    NoticeIdentityMismatch {
        name: String,
        version: String,
        notice_filename: String,
        field: &'static str,
        expected: String,
        observed: String,
    },
    DuplicateComponent {
        name: String,
        version: String,
        source: Option<String>,
        roles: Vec<ComponentRole>,
    },
    DuplicateNotice {
        name: String,
        version: String,
        source: Option<String>,
        notice_filename: String,
    },
    UnexpectedNotice {
        name: String,
        version: String,
        source: Option<String>,
        license: Option<String>,
        notice_filename: String,
    },
    RevisionMismatch {
        expected: String,
        observed: String,
    },
    TargetCoverageMismatch {
        expected: String,
        observed: String,
    },
    FeatureCoverageMismatch {
        expected: Vec<String>,
        observed: Vec<String>,
    },
    DevOnlyMisclassifiedAsShipped {
        name: String,
        version: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoverageGap {
    MissingLockfile,
    MalformedLockfile(String),
    MissingChecksum {
        name: String,
        version: String,
    },
    MissingLicenseMetadata {
        name: String,
        version: String,
    },
    InvalidInventoryFile(String),
    ProvenanceMismatchBetweenInventories {
        components: ProvenanceStatus,
        notices: ProvenanceStatus,
    },
    MissingOrInvalidProvenance,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PhaseTimings {
    pub lockfile_us: u128,
    pub metadata_us: u128,
    pub inventory_parse_us: u128,
    pub compare_us: u128,
    pub total_us: u128,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EvaluationCounts {
    pub shipped_pkgs: usize,
    pub build_pkgs: usize,
    pub dev_only_pkgs: usize,
    pub notices_checked: usize,
    pub findings: usize,
    pub coverage_gaps: usize,
}

#[derive(Clone, Debug)]
pub struct EvaluationReport {
    pub evaluator: &'static str,
    pub verdict: OverallVerdict,
    pub distribution_decision: DistributionDecision,
    pub provenance: ProvenanceStatus,
    pub findings: Vec<FindingKind>,
    pub coverage_gaps: Vec<CoverageGap>,
    pub dev_only_components: BTreeSet<String>,
    pub counts: EvaluationCounts,
    pub timings: PhaseTimings,
}

/// Control evaluator: reads direct `[dependencies]` from the root `Cargo.toml` and checks
/// only whether crate names appear in `components.json`. It ignores transitive dependencies,
/// versions, checksums, target triples, feature sets, license notices, dev-only separation,
/// lockfile completeness, and provenance/signature status.
pub fn evaluate_control(
    workspace_root: &Path,
    bundle: &InventoryBundlePaths,
) -> io::Result<EvaluationReport> {
    let total_start = Instant::now();
    let meta_start = Instant::now();
    let direct_names = naive_manifest_dep_names(&workspace_root.join("Cargo.toml"))?;
    let metadata_us = meta_start.elapsed().as_micros();

    let parse_start = Instant::now();
    let raw_components = fs::read_to_string(&bundle.components_path)?;
    let comp_inv = ComponentInventory::from_json_str(&raw_components).map_err(io::Error::other)?;
    let inventory_parse_us = parse_start.elapsed().as_micros();

    let cmp_start = Instant::now();
    let observed_names: BTreeSet<&str> = comp_inv
        .components
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    let mut findings = Vec::new();
    for name in &direct_names {
        if !observed_names.contains(name.as_str()) {
            findings.push(FindingKind::MissingComponent {
                name: name.clone(),
                version: "<ignored>".to_owned(),
                role: ComponentRole::Shipped,
                dependency_path: format!("direct:{name}"),
            });
        }
    }
    let compare_us = cmp_start.elapsed().as_micros();
    let total_us = total_start.elapsed().as_micros();

    let verdict = if findings.is_empty() {
        OverallVerdict::CompleteVerified
    } else {
        OverallVerdict::Mismatch
    };
    let distribution_decision = if findings.is_empty() {
        DistributionDecision::EligiblePendingExternalPolicy
    } else {
        DistributionDecision::BlockedByMismatch
    };

    Ok(EvaluationReport {
        evaluator: "control",
        verdict,
        distribution_decision,
        provenance: comp_inv.provenance,
        counts: EvaluationCounts {
            shipped_pkgs: direct_names.len(),
            build_pkgs: 0,
            dev_only_pkgs: 0,
            notices_checked: 0,
            findings: findings.len(),
            coverage_gaps: 0,
        },
        findings,
        coverage_gaps: Vec::new(),
        dev_only_components: BTreeSet::new(),
        timings: PhaseTimings {
            lockfile_us: 0,
            metadata_us,
            inventory_parse_us,
            compare_us,
            total_us,
        },
    })
}

/// Candidate evaluator: resolves the offline Cargo dependency graph for `(revision, target, features)`,
/// verifies lockfile & checksum completeness without mutating the workspace, checks every
/// shipped/build-time transitive component identity and required notice, keeps `DevOnly`
/// dependencies distinctly classified, and refuses to treat unsigned local inventories as
/// distribution-ready.
pub fn evaluate_candidate(
    workspace_root: &Path,
    options: &ResolveOptions,
    bundle: &InventoryBundlePaths,
) -> io::Result<EvaluationReport> {
    let total_start = Instant::now();
    let graph = resolve_workspace(workspace_root, options)?;

    let mut coverage_gaps = Vec::new();
    match &graph.lockfile_state {
        LockfileState::Present(_) => {}
        LockfileState::Missing => coverage_gaps.push(CoverageGap::MissingLockfile),
        LockfileState::Malformed(reason) => {
            coverage_gaps.push(CoverageGap::MalformedLockfile(reason.clone()))
        }
    }

    let parse_start = Instant::now();
    let comp_inv = match fs::read_to_string(&bundle.components_path)
        .map_err(|e| e.to_string())
        .and_then(|raw| ComponentInventory::from_json_str(&raw))
    {
        Ok(inv) => Some(inv),
        Err(err) => {
            coverage_gaps.push(CoverageGap::InvalidInventoryFile(format!(
                "components.json: {err}"
            )));
            None
        }
    };
    let notice_inv = match fs::read_to_string(&bundle.notices_path)
        .map_err(|e| e.to_string())
        .and_then(|raw| NoticeInventory::from_json_str(&raw))
    {
        Ok(inv) => Some(inv),
        Err(err) => {
            coverage_gaps.push(CoverageGap::InvalidInventoryFile(format!(
                "notices.json: {err}"
            )));
            None
        }
    };
    let inventory_parse_us = parse_start.elapsed().as_micros();

    if !coverage_gaps.is_empty() {
        let total_us = total_start.elapsed().as_micros();
        return Ok(EvaluationReport {
            evaluator: "candidate",
            verdict: OverallVerdict::Incomplete,
            distribution_decision: DistributionDecision::BlockedByIncompleteCoverage,
            provenance: ProvenanceStatus::MissingOrInvalid,
            findings: Vec::new(),
            counts: EvaluationCounts {
                coverage_gaps: coverage_gaps.len(),
                ..EvaluationCounts::default()
            },
            coverage_gaps,
            dev_only_components: BTreeSet::new(),
            timings: PhaseTimings {
                lockfile_us: graph.lockfile_us,
                metadata_us: graph.metadata_us,
                inventory_parse_us,
                compare_us: 0,
                total_us,
            },
        });
    }

    let comp_inv = comp_inv.expect("checked non-empty coverage_gaps");
    let notice_inv = notice_inv.expect("checked non-empty coverage_gaps");

    let cmp_start = Instant::now();
    let mut findings = Vec::new();
    let mut counts = EvaluationCounts::default();
    let mut dev_only_components = BTreeSet::new();

    // 1. Provenance consistency & fail-closed check
    let provenance = if comp_inv.provenance != notice_inv.provenance {
        coverage_gaps.push(CoverageGap::ProvenanceMismatchBetweenInventories {
            components: comp_inv.provenance,
            notices: notice_inv.provenance,
        });
        ProvenanceStatus::MissingOrInvalid
    } else if comp_inv.provenance == ProvenanceStatus::MissingOrInvalid {
        coverage_gaps.push(CoverageGap::MissingOrInvalidProvenance);
        ProvenanceStatus::MissingOrInvalid
    } else {
        comp_inv.provenance
    };

    // 2. Revision, target, and feature coverage binding
    for observed_rev in [&comp_inv.revision, &notice_inv.revision] {
        if observed_rev != &graph.revision {
            findings.push(FindingKind::RevisionMismatch {
                expected: graph.revision.clone(),
                observed: observed_rev.clone(),
            });
        }
    }
    for observed_target in [&comp_inv.target_triple, &notice_inv.target_triple] {
        if observed_target != &graph.target_triple {
            findings.push(FindingKind::TargetCoverageMismatch {
                expected: graph.target_triple.clone(),
                observed: observed_target.clone(),
            });
        }
    }
    let expected_feats = feature_set(&graph.requested_features);
    for observed_feats in [&comp_inv.features, &notice_inv.features] {
        if feature_set(observed_feats) != expected_feats {
            findings.push(FindingKind::FeatureCoverageMismatch {
                expected: graph.requested_features.clone(),
                observed: observed_feats.clone(),
            });
        }
    }

    // 3. Classify resolved graph dependencies
    let classified = classify_reachable_packages(&graph);

    // Detect duplicate component keys `(name, version, source)` before matching
    let mut comp_roles_by_key: BTreeMap<(&str, &str, Option<&str>), Vec<ComponentRole>> =
        BTreeMap::new();
    let mut inv_by_name_ver: BTreeMap<(&str, &str), Vec<(usize, &InventoryComponent)>> =
        BTreeMap::new();
    for (idx, comp) in comp_inv.components.iter().enumerate() {
        comp_roles_by_key
            .entry((
                comp.name.as_str(),
                comp.version.as_str(),
                comp.source.as_deref(),
            ))
            .or_default()
            .push(comp.role);
        inv_by_name_ver
            .entry((comp.name.as_str(), comp.version.as_str()))
            .or_default()
            .push((idx, comp));
    }
    for ((name, version, source), roles) in &comp_roles_by_key {
        if roles.len() > 1 {
            findings.push(FindingKind::DuplicateComponent {
                name: (*name).to_owned(),
                version: (*version).to_owned(),
                source: source.map(str::to_owned),
                roles: roles.clone(),
            });
        }
    }

    // Detect duplicate notice keys `(name, version, source, notice_filename)` and index all notices by index
    type NoticeIndexMap<'a> = BTreeMap<(&'a str, &'a str, &'a str), Vec<(usize, &'a NoticeRecord)>>;
    let mut notice_counts_by_full_key: BTreeMap<(&str, &str, Option<&str>, &str), usize> =
        BTreeMap::new();
    let mut notices_by_name_ver_file: NoticeIndexMap<'_> = BTreeMap::new();
    for (idx, rec) in notice_inv.notices.iter().enumerate() {
        *notice_counts_by_full_key
            .entry((
                rec.name.as_str(),
                rec.version.as_str(),
                rec.source.as_deref(),
                rec.notice_filename.as_str(),
            ))
            .or_insert(0) += 1;
        notices_by_name_ver_file
            .entry((
                rec.name.as_str(),
                rec.version.as_str(),
                rec.notice_filename.as_str(),
            ))
            .or_default()
            .push((idx, rec));
    }
    for ((name, version, source, filename), count) in &notice_counts_by_full_key {
        if *count > 1 {
            findings.push(FindingKind::DuplicateNotice {
                name: (*name).to_owned(),
                version: (*version).to_owned(),
                source: source.map(str::to_owned),
                notice_filename: (*filename).to_owned(),
            });
        }
    }

    let mut matched_inv_indices: BTreeSet<usize> = BTreeSet::new();
    let mut matched_notice_indices: BTreeSet<usize> = BTreeSet::new();

    for (pkg_id, (role, dep_path)) in &classified {
        let Some(pkg) = graph.packages.get(pkg_id) else {
            continue;
        };
        match role {
            ComponentRole::Shipped => counts.shipped_pkgs += 1,
            ComponentRole::BuildTime => counts.build_pkgs += 1,
            ComponentRole::DevOnly => {
                counts.dev_only_pkgs += 1;
                dev_only_components.insert(format!("{}@{}", pkg.name, pkg.version));
            }
        }

        // Require lockfile checksum for every shipped / build-time package (fail closed on path/unchecksummed)
        if matches!(role, ComponentRole::Shipped | ComponentRole::BuildTime) {
            if pkg.checksum.is_none() {
                coverage_gaps.push(CoverageGap::MissingChecksum {
                    name: pkg.name.clone(),
                    version: pkg.version.clone(),
                });
            }
            if pkg.license.is_none() && pkg.license_file.is_none() {
                coverage_gaps.push(CoverageGap::MissingLicenseMetadata {
                    name: pkg.name.clone(),
                    version: pkg.version.clone(),
                });
            }
        }

        // Match component inventory entry (checking all matching-source entries so duplicate
        // entries such as `Shipped` after `DevOnly` are never masked)
        let candidates = inv_by_name_ver
            .get(&(pkg.name.as_str(), pkg.version.as_str()))
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let matched_entries = find_matching_components(candidates, pkg);
        if !matched_entries.is_empty() {
            for (idx, entry) in matched_entries {
                matched_inv_indices.insert(idx);
                if *role == ComponentRole::DevOnly && entry.role != ComponentRole::DevOnly {
                    findings.push(FindingKind::DevOnlyMisclassifiedAsShipped {
                        name: pkg.name.clone(),
                        version: pkg.version.clone(),
                    });
                } else if entry.role != *role {
                    findings.push(FindingKind::IdentityMismatch {
                        name: pkg.name.clone(),
                        field: "role",
                        expected: role.as_str().to_owned(),
                        observed: entry.role.as_str().to_owned(),
                    });
                }
                if entry.source != pkg.source {
                    findings.push(FindingKind::IdentityMismatch {
                        name: pkg.name.clone(),
                        field: "source",
                        expected: pkg.source.clone().unwrap_or_else(|| "<none>".to_owned()),
                        observed: entry.source.clone().unwrap_or_else(|| "<none>".to_owned()),
                    });
                }
                if entry.checksum != pkg.checksum {
                    findings.push(FindingKind::IdentityMismatch {
                        name: pkg.name.clone(),
                        field: "checksum",
                        expected: pkg.checksum.clone().unwrap_or_else(|| "<none>".to_owned()),
                        observed: entry
                            .checksum
                            .clone()
                            .unwrap_or_else(|| "<none>".to_owned()),
                    });
                }
                if entry.license != pkg.license {
                    findings.push(FindingKind::IdentityMismatch {
                        name: pkg.name.clone(),
                        field: "license",
                        expected: pkg.license.clone().unwrap_or_else(|| "<none>".to_owned()),
                        observed: entry.license.clone().unwrap_or_else(|| "<none>".to_owned()),
                    });
                }
            }
        } else if matches!(role, ComponentRole::Shipped | ComponentRole::BuildTime) {
            findings.push(FindingKind::MissingComponent {
                name: pkg.name.clone(),
                version: pkg.version.clone(),
                role: *role,
                dependency_path: dep_path.clone(),
            });
        }

        // Verify required notice evidence (source, license, and content digest)
        // for shipped & build-time components
        if matches!(role, ComponentRole::Shipped | ComponentRole::BuildTime) {
            for expected_notice in &pkg.notices {
                counts.notices_checked += 1;
                let notice_candidates = notices_by_name_ver_file
                    .get(&(
                        pkg.name.as_str(),
                        pkg.version.as_str(),
                        expected_notice.filename.as_str(),
                    ))
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);

                let matched_notices = find_matching_notices(notice_candidates, pkg);
                if matched_notices.is_empty() {
                    findings.push(FindingKind::MissingNotice {
                        name: pkg.name.clone(),
                        version: pkg.version.clone(),
                        notice_filename: expected_notice.filename.clone(),
                    });
                } else {
                    for (notice_idx, observed) in matched_notices {
                        matched_notice_indices.insert(notice_idx);
                        if observed.source != pkg.source {
                            findings.push(FindingKind::NoticeIdentityMismatch {
                                name: pkg.name.clone(),
                                version: pkg.version.clone(),
                                notice_filename: expected_notice.filename.clone(),
                                field: "source",
                                expected: pkg.source.clone().unwrap_or_else(|| "<none>".to_owned()),
                                observed: observed
                                    .source
                                    .clone()
                                    .unwrap_or_else(|| "<none>".to_owned()),
                            });
                        }
                        if observed.license != pkg.license {
                            findings.push(FindingKind::NoticeIdentityMismatch {
                                name: pkg.name.clone(),
                                version: pkg.version.clone(),
                                notice_filename: expected_notice.filename.clone(),
                                field: "license",
                                expected: pkg
                                    .license
                                    .clone()
                                    .unwrap_or_else(|| "<none>".to_owned()),
                                observed: observed
                                    .license
                                    .clone()
                                    .unwrap_or_else(|| "<none>".to_owned()),
                            });
                        }
                        if observed.digest_hex != expected_notice.digest_hex
                            || observed.byte_len != expected_notice.byte_len
                        {
                            findings.push(FindingKind::NoticeDigestMismatch {
                                name: pkg.name.clone(),
                                version: pkg.version.clone(),
                                notice_filename: expected_notice.filename.clone(),
                                expected: format!(
                                    "{}:{}",
                                    expected_notice.digest_hex, expected_notice.byte_len
                                ),
                                observed: format!("{}:{}", observed.digest_hex, observed.byte_len),
                            });
                        }
                    }
                }
            }
        }
    }

    // 4. Detect unexpected components and unmatched/extra notices in the inventories by index
    for (idx, entry) in comp_inv.components.iter().enumerate() {
        if !matched_inv_indices.contains(&idx) {
            findings.push(FindingKind::UnexpectedComponent {
                name: entry.name.clone(),
                version: entry.version.clone(),
                role: entry.role,
            });
        }
    }
    for (idx, rec) in notice_inv.notices.iter().enumerate() {
        if !matched_notice_indices.contains(&idx) {
            findings.push(FindingKind::UnexpectedNotice {
                name: rec.name.clone(),
                version: rec.version.clone(),
                source: rec.source.clone(),
                license: rec.license.clone(),
                notice_filename: rec.notice_filename.clone(),
            });
        }
    }

    let compare_us = cmp_start.elapsed().as_micros();
    let total_us = total_start.elapsed().as_micros();

    counts.findings = findings.len();
    counts.coverage_gaps = coverage_gaps.len();

    let (verdict, distribution_decision) = if !coverage_gaps.is_empty() {
        (
            OverallVerdict::Incomplete,
            DistributionDecision::BlockedByIncompleteCoverage,
        )
    } else if !findings.is_empty() {
        (
            OverallVerdict::Mismatch,
            DistributionDecision::BlockedByMismatch,
        )
    } else {
        match provenance {
            ProvenanceStatus::UnsignedLocal => (
                OverallVerdict::LocalCompleteUnsigned,
                DistributionDecision::DeferredWithoutProvenance,
            ),
            ProvenanceStatus::VerifiedExternalReceipt => (
                OverallVerdict::CompleteVerified,
                DistributionDecision::EligiblePendingExternalPolicy,
            ),
            ProvenanceStatus::MissingOrInvalid => (
                OverallVerdict::Incomplete,
                DistributionDecision::BlockedByIncompleteCoverage,
            ),
        }
    };

    Ok(EvaluationReport {
        evaluator: "candidate",
        verdict,
        distribution_decision,
        provenance,
        findings,
        coverage_gaps,
        dev_only_components,
        counts,
        timings: PhaseTimings {
            lockfile_us: graph.lockfile_us,
            metadata_us: graph.metadata_us,
            inventory_parse_us,
            compare_us,
            total_us,
        },
    })
}

fn find_matching_components<'a>(
    candidates: &'a [(usize, &'a InventoryComponent)],
    pkg: &ResolvedPackage,
) -> Vec<(usize, &'a InventoryComponent)> {
    let exact: Vec<_> = candidates
        .iter()
        .copied()
        .filter(|(_, c)| c.source == pkg.source)
        .collect();
    if !exact.is_empty() {
        exact
    } else {
        candidates.first().copied().into_iter().collect()
    }
}

fn find_matching_notices<'a>(
    candidates: &'a [(usize, &'a NoticeRecord)],
    pkg: &ResolvedPackage,
) -> Vec<(usize, &'a NoticeRecord)> {
    let exact: Vec<_> = candidates
        .iter()
        .copied()
        .filter(|(_, r)| r.source == pkg.source)
        .collect();
    if !exact.is_empty() {
        exact
    } else {
        candidates.first().copied().into_iter().collect()
    }
}
