//! Non-mutating offline `cargo metadata --format-version=1` resolver with target filtering,
//! feature selection, license/notice discovery, and `Cargo.lock` checksum binding.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use crate::json::Json;
use crate::lockfile::{Lockfile, LockfileState};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DepKind {
    Normal,
    Build,
    Dev,
}

impl DepKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Build => "build",
            Self::Dev => "dev",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepEdge {
    pub target_id: String,
    pub dep_name: String,
    pub kind: DepKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoticeEvidence {
    pub filename: String,
    pub byte_len: usize,
    pub digest_hex: String,
}

#[derive(Clone, Debug)]
pub struct ResolvedPackage {
    pub id: String,
    pub name: String,
    pub version: String,
    pub source: Option<String>,
    pub checksum: Option<String>,
    pub license: Option<String>,
    pub license_file: Option<String>,
    pub root: PathBuf,
    pub enabled_features: BTreeSet<String>,
    pub deps: Vec<DepEdge>,
    pub notices: Vec<NoticeEvidence>,
    pub is_workspace_member: bool,
}

#[derive(Clone, Debug)]
pub struct ResolveOptions {
    pub revision: String,
    pub target_triple: String,
    pub features: Vec<String>,
    pub no_default_features: bool,
    pub all_features: bool,
    pub cargo_home: Option<PathBuf>,
}

impl ResolveOptions {
    pub fn canonical_features(&self) -> Vec<String> {
        let mut set: BTreeSet<String> = self.features.iter().cloned().collect();
        if self.all_features {
            set.insert("*all*".to_owned());
        } else if !self.no_default_features {
            set.insert("default".to_owned());
        }
        set.into_iter().collect()
    }
}

#[derive(Clone, Debug)]
pub struct ResolvedGraph {
    pub revision: String,
    pub target_triple: String,
    pub requested_features: Vec<String>,
    pub workspace_root: PathBuf,
    pub workspace_members: Vec<String>,
    pub packages: BTreeMap<String, ResolvedPackage>,
    pub lockfile_state: LockfileState,
    pub lockfile_us: u128,
    pub metadata_us: u128,
}

/// Resolves the package graph completely offline without mutating `Cargo.lock`.
/// When `Cargo.lock` is missing or malformed, returns early without invoking `cargo metadata`
/// so the workspace is never mutated as a side effect.
pub fn resolve_workspace(
    workspace_root: &Path,
    options: &ResolveOptions,
) -> io::Result<ResolvedGraph> {
    let canonical_root = fs::canonicalize(workspace_root)?;
    let lock_start = Instant::now();
    let lockfile_state = Lockfile::load(&canonical_root);
    let lockfile_us = lock_start.elapsed().as_micros();

    let lockfile = match &lockfile_state {
        LockfileState::Present(lf) => lf,
        LockfileState::Missing | LockfileState::Malformed(_) => {
            return Ok(ResolvedGraph {
                revision: options.revision.clone(),
                target_triple: options.target_triple.clone(),
                requested_features: options.canonical_features(),
                workspace_root: canonical_root,
                workspace_members: Vec::new(),
                packages: BTreeMap::new(),
                lockfile_state,
                lockfile_us,
                metadata_us: 0,
            });
        }
    };

    let meta_start = Instant::now();
    let raw_json = run_cargo_metadata(&canonical_root, options)?;
    let data = Json::parse(&raw_json).map_err(io::Error::other)?;

    let workspace_members: Vec<String> = array_texts(&data, "workspace_members")
        .map(str::to_owned)
        .collect();
    let workspace_set: BTreeSet<&str> = workspace_members.iter().map(String::as_str).collect();

    let mut resolve_edges: BTreeMap<String, (BTreeSet<String>, Vec<DepEdge>)> = BTreeMap::new();
    if let Some(nodes) = data
        .get("resolve")
        .and_then(|r| r.get("nodes"))
        .and_then(Json::as_array)
    {
        for node in nodes {
            let Some(id) = node.get("id").and_then(Json::as_str) else {
                continue;
            };
            let enabled_features: BTreeSet<String> =
                array_texts(node, "features").map(str::to_owned).collect();
            let mut edges = Vec::new();
            if let Some(deps) = node.get("deps").and_then(Json::as_array) {
                for dep in deps {
                    let Some(pkg_id) = dep.get("pkg").and_then(Json::as_str) else {
                        continue;
                    };
                    let dep_name = dep
                        .get("name")
                        .and_then(Json::as_str)
                        .unwrap_or(pkg_id)
                        .to_owned();
                    let kinds = parse_dep_kinds(dep);
                    for kind in kinds {
                        edges.push(DepEdge {
                            target_id: pkg_id.to_owned(),
                            dep_name: dep_name.clone(),
                            kind,
                        });
                    }
                }
            }
            resolve_edges.insert(id.to_owned(), (enabled_features, edges));
        }
    }

    let mut packages = BTreeMap::new();
    if let Some(raw_packages) = data.get("packages").and_then(Json::as_array) {
        for pkg in raw_packages {
            let Some(id) = pkg.get("id").and_then(Json::as_str) else {
                continue;
            };
            let Some(name) = pkg.get("name").and_then(Json::as_str) else {
                continue;
            };
            let Some(version) = pkg.get("version").and_then(Json::as_str) else {
                continue;
            };
            let source = pkg.get("source").and_then(Json::as_str).map(str::to_owned);
            let license = pkg.get("license").and_then(Json::as_str).map(str::to_owned);
            let license_file = pkg
                .get("license_file")
                .and_then(Json::as_str)
                .map(str::to_owned);
            let manifest_path = pkg
                .get("manifest_path")
                .and_then(Json::as_str)
                .map(PathBuf::from)
                .unwrap_or_default();
            let root = manifest_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_default();

            let checksum = lockfile
                .checksum_for(name, version, source.as_deref())
                .map(str::to_owned);
            let (enabled_features, deps) = resolve_edges.remove(id).unwrap_or_default();
            let notices = collect_notice_files(&root, license_file.as_deref())?;

            packages.insert(
                id.to_owned(),
                ResolvedPackage {
                    id: id.to_owned(),
                    name: name.to_owned(),
                    version: version.to_owned(),
                    source,
                    checksum,
                    license,
                    license_file,
                    root,
                    enabled_features,
                    deps,
                    notices,
                    is_workspace_member: workspace_set.contains(id),
                },
            );
        }
    }

    let metadata_us = meta_start.elapsed().as_micros();
    Ok(ResolvedGraph {
        revision: options.revision.clone(),
        target_triple: options.target_triple.clone(),
        requested_features: options.canonical_features(),
        workspace_root: canonical_root,
        workspace_members,
        packages,
        lockfile_state,
        lockfile_us,
        metadata_us,
    })
}

fn run_cargo_metadata(workspace_root: &Path, options: &ResolveOptions) -> io::Result<String> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(workspace_root)
        .arg("metadata")
        .arg("--format-version=1")
        .arg("--offline")
        .arg("--locked")
        .arg("--filter-platform")
        .arg(&options.target_triple);
    if options.no_default_features {
        cmd.arg("--no-default-features");
    }
    if options.all_features {
        cmd.arg("--all-features");
    }
    if !options.features.is_empty() {
        cmd.arg("--features").arg(options.features.join(","));
    }
    if let Some(cargo_home) = &options.cargo_home {
        cmd.env("CARGO_HOME", cargo_home);
    }
    let output = cmd.output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(io::Error::other(format!(
            "cargo metadata failed ({}): {}",
            output.status,
            stderr.trim()
        )));
    }
    String::from_utf8(output.stdout).map_err(io::Error::other)
}

fn array_texts<'a>(value: &'a Json, key: &str) -> impl Iterator<Item = &'a str> {
    value
        .get(key)
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
        .filter_map(Json::as_str)
}

fn parse_dep_kinds(dep: &Json) -> Vec<DepKind> {
    let Some(dep_kinds) = dep.get("dep_kinds").and_then(Json::as_array) else {
        return vec![DepKind::Normal];
    };
    let mut kinds = BTreeSet::new();
    for entry in dep_kinds {
        match entry.get("kind").and_then(Json::as_str) {
            None => {
                kinds.insert(DepKind::Normal);
            }
            Some("build") => {
                kinds.insert(DepKind::Build);
            }
            Some("dev") => {
                kinds.insert(DepKind::Dev);
            }
            Some(_) => {}
        }
    }
    if kinds.is_empty() {
        vec![DepKind::Normal]
    } else {
        kinds.into_iter().collect()
    }
}

fn collect_notice_files(
    pkg_root: &Path,
    explicit_license_file: Option<&str>,
) -> io::Result<Vec<NoticeEvidence>> {
    if !pkg_root.is_dir() {
        return Ok(Vec::new());
    }
    let mut candidate_names = BTreeSet::new();
    if let Some(explicit) = explicit_license_file {
        candidate_names.insert(explicit.to_owned());
    }
    for entry in fs::read_dir(pkg_root)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let upper = name.to_ascii_uppercase();
        if upper.starts_with("LICENSE")
            || upper.starts_with("NOTICE")
            || upper.starts_with("COPYING")
        {
            candidate_names.insert(name);
        }
    }

    let mut out = Vec::new();
    for filename in candidate_names {
        let full = pkg_root.join(&filename);
        if !full.is_file() {
            continue;
        }
        let bytes = fs::read(&full)?;
        out.push(NoticeEvidence {
            filename,
            byte_len: bytes.len(),
            digest_hex: fnv1a_64_hex(&bytes),
        });
    }
    Ok(out)
}

/// Deterministic 64-bit FNV-1a hex digest for offline fixture content verification.
/// (Not a cryptographic signature or security hash.)
pub fn fnv1a_64_hex(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// Naive direct-dependency reader for the control evaluator: scans `[dependencies]`,
/// `[build-dependencies]`, and `[dev-dependencies]` headers in a single `Cargo.toml`
/// without resolving transitive graphs, target filters, or feature sets.
pub fn naive_manifest_dep_names(manifest_path: &Path) -> io::Result<BTreeSet<String>> {
    let text = fs::read_to_string(manifest_path)?;
    let mut deps = BTreeSet::new();
    let mut in_dep_section = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            in_dep_section = line == "[dependencies]"
                || line == "[build-dependencies]"
                || line == "[dev-dependencies]"
                || line.ends_with(".dependencies]");
            continue;
        }
        if in_dep_section && let Some((key, _)) = line.split_once('=') {
            let name = key.trim().trim_matches('"');
            if !name.is_empty() {
                deps.insert(name.to_owned());
            }
        }
    }
    Ok(deps)
}
