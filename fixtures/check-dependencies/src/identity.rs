//! Resolved package identity, scan policy, and fail-closed cache key construction.

use std::collections::{BTreeMap, BTreeSet};

use crate::capabilities::Capability;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PackageIdentity {
    pub name: String,
    pub version: String,
    pub source: String,
    pub checksum: Option<String>,
    pub enabled_features: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanPolicy {
    pub forbidden_packages: BTreeSet<String>,
    pub forbidden_capabilities: BTreeSet<Capability>,
    pub allowed_capabilities: BTreeMap<String, BTreeSet<Capability>>,
    pub traverse_dev_dependencies: bool,
    /// When true, a missing `Cargo.lock` marks the scan `Incomplete` and bypasses cache.
    pub require_lockfile: bool,
    /// When true, every dependency must carry a non-empty lockfile checksum to be cached
    /// and considered complete.
    pub require_checksum: bool,
}

impl Default for ScanPolicy {
    fn default() -> Self {
        Self {
            forbidden_packages: BTreeSet::new(),
            forbidden_capabilities: BTreeSet::from([
                Capability::Network,
                Capability::Process,
                Capability::Ffi,
            ]),
            allowed_capabilities: BTreeMap::new(),
            traverse_dev_dependencies: false,
            require_lockfile: true,
            require_checksum: true,
        }
    }
}

impl ScanPolicy {
    /// Produces a canonical, collision-free policy fingerprint string covering every field
    /// that affects whether a package passes or violates policy.
    pub fn canonical_fingerprint(&self) -> String {
        let mut out = String::new();
        out.push_str("v1|fp:");
        for pkg in &self.forbidden_packages {
            out.push_str(pkg);
            out.push(',');
        }
        out.push_str("|fc:");
        for cap in &self.forbidden_capabilities {
            out.push_str(cap.name());
            out.push(',');
        }
        out.push_str("|ac:");
        for (pkg, caps) in &self.allowed_capabilities {
            out.push_str(pkg);
            out.push('=');
            for cap in caps {
                out.push_str(cap.name());
                out.push('+');
            }
            out.push(';');
        }
        out.push_str(if self.traverse_dev_dependencies {
            "|dev:1"
        } else {
            "|dev:0"
        });
        out.push_str(if self.require_lockfile {
            "|lock:1"
        } else {
            "|lock:0"
        });
        out.push_str(if self.require_checksum {
            "|chk:1"
        } else {
            "|chk:0"
        });
        out
    }

    pub fn is_capability_forbidden(&self, package_name: &str, cap: Capability) -> bool {
        if !self.forbidden_capabilities.contains(&cap) {
            return false;
        }
        !self
            .allowed_capabilities
            .get(package_name)
            .is_some_and(|allowed| allowed.contains(&cap))
    }
}

/// Complete, collision-free cache key bound to `(name, source, version, checksum, features, policy)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CacheKey {
    pub name: String,
    pub version: String,
    pub source: String,
    pub checksum: String,
    pub enabled_features: Vec<String>,
    pub policy_fingerprint: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CacheEligibility {
    Eligible(CacheKey),
    Bypass(BypassReason),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BypassReason {
    MissingLockfile,
    MalformedLockfile,
    MissingChecksum,
}

impl PackageIdentity {
    /// Determines whether this package identity is sufficiently grounded to read/write cache.
    /// Uncertain identities (missing/malformed lockfile or absent checksum) MUST bypass cache.
    pub fn cache_eligibility(
        &self,
        lockfile_present: bool,
        lockfile_malformed: bool,
        policy: &ScanPolicy,
    ) -> CacheEligibility {
        if lockfile_malformed {
            return CacheEligibility::Bypass(BypassReason::MalformedLockfile);
        }
        if !lockfile_present {
            return CacheEligibility::Bypass(BypassReason::MissingLockfile);
        }
        let Some(checksum) = self.checksum.as_deref().filter(|s| !s.is_empty()) else {
            return CacheEligibility::Bypass(BypassReason::MissingChecksum);
        };
        CacheEligibility::Eligible(CacheKey {
            name: self.name.clone(),
            version: self.version.clone(),
            source: self.source.clone(),
            checksum: checksum.to_owned(),
            enabled_features: self.enabled_features.iter().cloned().collect(),
            policy_fingerprint: policy.canonical_fingerprint(),
        })
    }
}
