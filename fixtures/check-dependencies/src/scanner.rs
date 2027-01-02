//! Control (`NameOnlyScanner`) and Candidate (`IdentityScanner`) evaluators
//! for dependency capability auditing.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::path::Path;
use std::time::Instant;

use crate::capabilities::{Capability, Evidence, scan_package_sources};
use crate::identity::{BypassReason, CacheEligibility, CacheKey, PackageIdentity, ScanPolicy};
use crate::lockfile::LockfileState;
use crate::metadata::{
    DepKind, MetadataOptions, ResolvedGraph, ResolvedPackage, resolve_workspace,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanOutcome {
    Passed,
    Violation,
    Incomplete,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathStep {
    pub package_name: String,
    pub package_version: String,
    pub via_edge: Option<DepKind>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FindingKind {
    ForbiddenPackage,
    ForbiddenCapability {
        capability: Capability,
        file: String,
        line: usize,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub identity: PackageIdentity,
    pub kind: FindingKind,
    pub dependency_path: Vec<PathStep>,
}

impl Finding {
    pub fn format_path(&self) -> String {
        let mut parts = Vec::with_capacity(self.dependency_path.len());
        for step in &self.dependency_path {
            match step.via_edge {
                None => parts.push(format!("{}@{}", step.package_name, step.package_version)),
                Some(kind) => parts.push(format!(
                    "--[{}]--> {}@{}",
                    kind.as_str(),
                    step.package_name,
                    step.package_version
                )),
            }
        }
        parts.join(" ")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoverageGap {
    MissingLockfile,
    MalformedLockfile(String),
    MissingChecksum {
        package_name: String,
        package_version: String,
    },
    UnreadableSource {
        package_name: String,
        package_version: String,
        reason: String,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanMetrics {
    pub packages_evaluated: usize,
    pub cache_hits: usize,
    pub cache_misses: usize,
    pub cache_bypasses: usize,
    pub files_parsed: usize,
    pub lockfile_micros: u128,
    pub metadata_micros: u128,
    pub traverse_micros: u128,
    pub ast_scan_micros: u128,
    pub total_micros: u128,
}

#[derive(Clone, Debug)]
pub struct ScanReport {
    pub outcome: ScanOutcome,
    pub evaluated_identities: Vec<PackageIdentity>,
    pub findings: Vec<Finding>,
    pub coverage_gaps: Vec<CoverageGap>,
    pub metrics: ScanMetrics,
}

#[derive(Clone, Debug)]
struct CachedPackageVerdict {
    evidence: Evidence,
}

#[derive(Clone, Debug)]
struct CachedNameOnlyVerdict {
    findings: Vec<FindingKind>,
}

/// Control scanner: keys its verdict cache solely by `package.name`.
/// Demonstrates how a name-only scan reuses verdicts across incompatible versions,
/// changed checksums, different sources, changed features, or stricter policies.
#[derive(Default)]
pub struct NameOnlyScanner {
    cache: BTreeMap<String, CachedNameOnlyVerdict>,
}

impl NameOnlyScanner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn scan(
        &mut self,
        workspace_root: &Path,
        metadata_options: &MetadataOptions,
        policy: &ScanPolicy,
    ) -> io::Result<ScanReport> {
        let total_start = Instant::now();
        let graph = resolve_workspace(workspace_root, metadata_options)?;

        let traverse_start = Instant::now();
        let reachable = traverse_reachable(&graph, policy.traverse_dev_dependencies);
        let traverse_micros = traverse_start.elapsed().as_micros();

        let mut metrics = ScanMetrics {
            lockfile_micros: graph.lockfile_micros,
            metadata_micros: graph.metadata_micros,
            traverse_micros,
            ..ScanMetrics::default()
        };
        let mut findings = Vec::new();
        let mut coverage_gaps = Vec::new();
        let mut evaluated_identities = Vec::new();

        for (pkg_id, dep_path) in reachable {
            let pkg = &graph.packages[&pkg_id];
            if pkg.is_workspace_member {
                continue;
            }
            metrics.packages_evaluated += 1;
            let identity = package_identity(pkg);
            evaluated_identities.push(identity.clone());

            if let Some(cached) = self.cache.get(&pkg.name) {
                metrics.cache_hits += 1;
                for kind in &cached.findings {
                    findings.push(Finding {
                        identity: identity.clone(),
                        kind: kind.clone(),
                        dependency_path: dep_path.clone(),
                    });
                }
                continue;
            }

            metrics.cache_misses += 1;
            let mut pkg_finding_kinds = Vec::new();
            if policy.forbidden_packages.contains(&pkg.name) {
                pkg_finding_kinds.push(FindingKind::ForbiddenPackage);
            }

            let ast_start = Instant::now();
            let scan_res = scan_package_sources(&pkg.root, &pkg.targets, &pkg.aliases);
            metrics.ast_scan_micros += ast_start.elapsed().as_micros();

            match scan_res {
                Ok(res) => {
                    metrics.files_parsed += res.files_parsed;
                    for (&capability, location) in &res.evidence {
                        if policy.is_capability_forbidden(&identity.name, capability) {
                            pkg_finding_kinds.push(FindingKind::ForbiddenCapability {
                                capability,
                                file: location.path.display().to_string(),
                                line: location.line,
                            });
                        }
                    }
                    self.cache.insert(
                        pkg.name.clone(),
                        CachedNameOnlyVerdict {
                            findings: pkg_finding_kinds.clone(),
                        },
                    );
                    for kind in pkg_finding_kinds {
                        findings.push(Finding {
                            identity: identity.clone(),
                            kind,
                            dependency_path: dep_path.clone(),
                        });
                    }
                }
                Err(error) => {
                    coverage_gaps.push(CoverageGap::UnreadableSource {
                        package_name: pkg.name.clone(),
                        package_version: pkg.version.clone(),
                        reason: error.to_string(),
                    });
                }
            }
        }

        metrics.total_micros = total_start.elapsed().as_micros();

        let outcome = classify_outcome(&findings, &coverage_gaps);
        Ok(ScanReport {
            outcome,
            evaluated_identities,
            findings,
            coverage_gaps,
            metrics,
        })
    }
}

/// Candidate scanner: identifies every dependency by `(name, version, source, checksum, features)`
/// and binds cache entries to full identity + policy fingerprint, failing closed on uncertainty.
#[derive(Default)]
pub struct IdentityScanner {
    cache: BTreeMap<CacheKey, CachedPackageVerdict>,
}

impl IdentityScanner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }

    pub fn scan(
        &mut self,
        workspace_root: &Path,
        metadata_options: &MetadataOptions,
        policy: &ScanPolicy,
    ) -> io::Result<ScanReport> {
        let total_start = Instant::now();
        let graph = resolve_workspace(workspace_root, metadata_options)?;

        let traverse_start = Instant::now();
        let reachable = traverse_reachable(&graph, policy.traverse_dev_dependencies);
        let traverse_micros = traverse_start.elapsed().as_micros();

        let mut metrics = ScanMetrics {
            lockfile_micros: graph.lockfile_micros,
            metadata_micros: graph.metadata_micros,
            traverse_micros,
            ..ScanMetrics::default()
        };
        let mut findings = Vec::new();
        let mut coverage_gaps = Vec::new();
        let mut evaluated_identities = Vec::new();

        let (lockfile_present, lockfile_malformed) = match &graph.lockfile_state {
            LockfileState::Present(_) => (true, false),
            LockfileState::Missing => {
                if policy.require_lockfile {
                    coverage_gaps.push(CoverageGap::MissingLockfile);
                }
                (false, false)
            }
            LockfileState::Malformed(reason) => {
                coverage_gaps.push(CoverageGap::MalformedLockfile(reason.clone()));
                (false, true)
            }
        };

        for (pkg_id, dep_path) in reachable {
            let pkg = &graph.packages[&pkg_id];
            if pkg.is_workspace_member {
                continue;
            }
            metrics.packages_evaluated += 1;
            let identity = package_identity(pkg);
            evaluated_identities.push(identity.clone());

            if policy.forbidden_packages.contains(&pkg.name) {
                findings.push(Finding {
                    identity: identity.clone(),
                    kind: FindingKind::ForbiddenPackage,
                    dependency_path: dep_path.clone(),
                });
            }

            let eligibility =
                identity.cache_eligibility(lockfile_present, lockfile_malformed, policy);

            let evidence = match eligibility {
                CacheEligibility::Eligible(key) => {
                    if let Some(cached) = self.cache.get(&key) {
                        metrics.cache_hits += 1;
                        cached.evidence.clone()
                    } else {
                        metrics.cache_misses += 1;
                        let ast_start = Instant::now();
                        let scan_res = scan_package_sources(&pkg.root, &pkg.targets, &pkg.aliases);
                        metrics.ast_scan_micros += ast_start.elapsed().as_micros();
                        match scan_res {
                            Ok(res) => {
                                metrics.files_parsed += res.files_parsed;
                                self.cache.insert(
                                    key,
                                    CachedPackageVerdict {
                                        evidence: res.evidence.clone(),
                                    },
                                );
                                res.evidence
                            }
                            Err(error) => {
                                coverage_gaps.push(CoverageGap::UnreadableSource {
                                    package_name: pkg.name.clone(),
                                    package_version: pkg.version.clone(),
                                    reason: error.to_string(),
                                });
                                continue;
                            }
                        }
                    }
                }
                CacheEligibility::Bypass(reason) => {
                    metrics.cache_bypasses += 1;
                    if matches!(reason, BypassReason::MissingChecksum) && policy.require_checksum {
                        coverage_gaps.push(CoverageGap::MissingChecksum {
                            package_name: pkg.name.clone(),
                            package_version: pkg.version.clone(),
                        });
                    }
                    let ast_start = Instant::now();
                    let scan_res = scan_package_sources(&pkg.root, &pkg.targets, &pkg.aliases);
                    metrics.ast_scan_micros += ast_start.elapsed().as_micros();
                    match scan_res {
                        Ok(res) => {
                            metrics.files_parsed += res.files_parsed;
                            res.evidence
                        }
                        Err(error) => {
                            coverage_gaps.push(CoverageGap::UnreadableSource {
                                package_name: pkg.name.clone(),
                                package_version: pkg.version.clone(),
                                reason: error.to_string(),
                            });
                            continue;
                        }
                    }
                }
            };

            collect_capability_findings(&identity, &evidence, &dep_path, policy, &mut findings);
        }

        metrics.total_micros = total_start.elapsed().as_micros();

        let outcome = classify_outcome(&findings, &coverage_gaps);
        Ok(ScanReport {
            outcome,
            evaluated_identities,
            findings,
            coverage_gaps,
            metrics,
        })
    }
}

fn package_identity(pkg: &ResolvedPackage) -> PackageIdentity {
    PackageIdentity {
        name: pkg.name.clone(),
        version: pkg.version.clone(),
        source: pkg.source_id.clone(),
        checksum: pkg.checksum.clone(),
        enabled_features: pkg.enabled_features.clone(),
    }
}

fn collect_capability_findings(
    identity: &PackageIdentity,
    evidence: &Evidence,
    dep_path: &[PathStep],
    policy: &ScanPolicy,
    findings: &mut Vec<Finding>,
) {
    for (&capability, location) in evidence {
        if policy.is_capability_forbidden(&identity.name, capability) {
            findings.push(Finding {
                identity: identity.clone(),
                kind: FindingKind::ForbiddenCapability {
                    capability,
                    file: location.path.display().to_string(),
                    line: location.line,
                },
                dependency_path: dep_path.to_vec(),
            });
        }
    }
}

fn classify_outcome(findings: &[Finding], coverage_gaps: &[CoverageGap]) -> ScanOutcome {
    if !coverage_gaps.is_empty() {
        // Required evidence unavailable -> never silently pass.
        // If violations were also found, Incomplete still signals missing required evidence,
        // while preserving all findings in `report.findings`.
        return ScanOutcome::Incomplete;
    }
    if !findings.is_empty() {
        return ScanOutcome::Violation;
    }
    ScanOutcome::Passed
}

/// Deterministic BFS from sorted workspace members over enabled `normal`, `build`, and
/// (optionally) `dev` edges, recording the shortest concrete dependency path to each package.
fn traverse_reachable(graph: &ResolvedGraph, include_dev: bool) -> Vec<(String, Vec<PathStep>)> {
    let mut visited = BTreeSet::new();
    let mut order = Vec::new();
    let mut queue = VecDeque::new();

    let mut roots = graph.workspace_members.clone();
    roots.sort();
    for root_id in roots {
        if let Some(pkg) = graph.packages.get(&root_id) {
            visited.insert(root_id.clone());
            let initial_path = vec![PathStep {
                package_name: pkg.name.clone(),
                package_version: pkg.version.clone(),
                via_edge: None,
            }];
            queue.push_back((root_id, initial_path));
        }
    }

    while let Some((current_id, path)) = queue.pop_front() {
        let Some(pkg) = graph.packages.get(&current_id) else {
            continue;
        };
        if !pkg.is_workspace_member {
            order.push((current_id.clone(), path.clone()));
        }
        for edge in &pkg.deps {
            if edge.kind == DepKind::Dev && !include_dev {
                continue;
            }
            if !visited.insert(edge.target_id.clone()) {
                continue;
            }
            if let Some(target_pkg) = graph.packages.get(&edge.target_id) {
                let mut next_path = path.clone();
                next_path.push(PathStep {
                    package_name: target_pkg.name.clone(),
                    package_version: target_pkg.version.clone(),
                    via_edge: Some(edge.kind),
                });
                queue.push_back((edge.target_id.clone(), next_path));
            }
        }
    }

    order
}
