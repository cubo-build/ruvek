//! Resolved package identity and fail-closed unused-dependency verdict types.
//!
//! Applies the resolved-identity lessons from ADR 0002 (`name`, `version`, `source`,
//! `checksum`) without requiring ADR 0002 adoption or depending on `fixtures/check-dependencies`.

use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DepKind {
    Normal,
    Dev,
    Build,
}

impl DepKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Dev => "dev",
            Self::Build => "build",
        }
    }

    pub const fn manifest_section(self) -> &'static str {
        match self {
            Self::Normal => "dependencies",
            Self::Dev => "dev-dependencies",
            Self::Build => "build-dependencies",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResolvedPackageIdentity {
    pub name: String,
    pub version: String,
    pub source: String,
    pub checksum: Option<String>,
}

impl ResolvedPackageIdentity {
    pub fn short_label(&self) -> String {
        format!("{}@{}", self.name, self.version)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectDependency {
    pub member_name: String,
    pub member_manifest_rel: PathBuf,
    /// Key as written in `Cargo.toml` (equals `rename` if renamed, else `package_name`).
    pub manifest_key: String,
    /// Actual Cargo package name.
    pub package_name: String,
    /// Resolved package identity from `cargo metadata` + `Cargo.lock`.
    pub resolved: Option<ResolvedPackageIdentity>,
    pub kind: DepKind,
    pub optional: bool,
    /// `Some("cfg(...)")` when declared under `[target.'...'.*dependencies]`.
    pub target_cfg: Option<String>,
    /// Workspace member feature names that activate this optional dependency.
    pub enabling_features: Vec<String>,
}

impl DirectDependency {
    pub fn is_renamed(&self) -> bool {
        self.manifest_key != self.package_name
    }

    pub fn display_id(&self) -> String {
        let resolved_tag = self
            .resolved
            .as_ref()
            .map(ResolvedPackageIdentity::short_label)
            .unwrap_or_else(|| format!("{}@unresolved", self.package_name));
        format!(
            "{}::{} ({}, {})",
            self.member_name,
            self.manifest_key,
            resolved_tag,
            self.kind.as_str()
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnusedVerdict {
    /// Removing this dependency in an exclusive copy broke at least one covered target/feature build.
    Necessary { broken_checks: Vec<String> },
    /// Every applicable target and feature build passed after removing this dependency in a copy.
    Unused { checks_passed: usize },
    /// Coverage is incomplete (e.g. unavailable target cfg or missing/malformed lockfile).
    /// Incomplete coverage MUST NOT justify deletion.
    IncompleteCoverage {
        reason: String,
        host_checks_passed: usize,
    },
}

impl UnusedVerdict {
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Necessary { .. } => "Necessary",
            Self::Unused { .. } => "Unused",
            Self::IncompleteCoverage { .. } => "IncompleteCoverage",
        }
    }
}

/// Evaluates whether a `target_cfg` expression from `Cargo.toml` / `cargo metadata`
/// is covered by the current host platform. Returns `None` if covered, or `Some(reason)`
/// if the target is unavailable on this host (fail-closed).
pub fn unavailable_target_reason(target_cfg: Option<&str>) -> Option<String> {
    let cfg = target_cfg?.trim();
    if cfg.is_empty() {
        return None;
    }
    let host_os = std::env::consts::OS;
    let host_arch = std::env::consts::ARCH;

    if let Some(target_os) = extract_cfg_value(cfg, "target_os") {
        if target_os != host_os {
            return Some(format!(
                "target '{cfg}' requires target_os='{target_os}' (host is '{host_os}')"
            ));
        }
        return None;
    }
    if let Some(target_arch) = extract_cfg_value(cfg, "target_arch") {
        if target_arch != host_arch {
            return Some(format!(
                "target '{cfg}' requires target_arch='{target_arch}' (host is '{host_arch}')"
            ));
        }
        return None;
    }
    // Fail closed for any complex or unrecognized cfg/target-triple expression.
    Some(format!(
        "target '{cfg}' is not provably covered on host ({host_os}/{host_arch})"
    ))
}

fn extract_cfg_value<'a>(cfg: &'a str, key: &str) -> Option<&'a str> {
    let inner = cfg.strip_prefix("cfg(")?.strip_suffix(')')?.trim();
    let (lhs, rhs) = inner.split_once('=')?;
    if lhs.trim() != key {
        return None;
    }
    rhs.trim().strip_prefix('"')?.strip_suffix('"')
}
