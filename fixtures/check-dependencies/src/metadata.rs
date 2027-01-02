//! Offline `cargo metadata --format-version=1` resolver with `normal`/`build`/`dev` edge kinds
//! and `Cargo.lock` checksum binding.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use crate::capabilities::TargetSource;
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

#[derive(Clone, Debug)]
pub struct ResolvedPackage {
    pub id: String,
    pub name: String,
    pub version: String,
    /// `None` for local path dependencies; `Some("registry+...")` / `Some("git+...")` for external.
    pub metadata_source: Option<String>,
    /// Canonicalized source descriptor used in identity: either the Cargo source URI or
    /// `path:<relative-or-canonical-root>` so two local paths with the same name & version
    /// remain distinct.
    pub source_id: String,
    pub root: PathBuf,
    pub targets: Vec<TargetSource>,
    pub aliases: BTreeMap<String, String>,
    pub enabled_features: BTreeSet<String>,
    pub deps: Vec<DepEdge>,
    pub checksum: Option<String>,
    pub is_workspace_member: bool,
}

#[derive(Clone, Debug)]
pub struct MetadataOptions {
    pub features: Vec<String>,
    pub no_default_features: bool,
    pub all_features: bool,
    /// When true, passes `--locked` to `cargo metadata` if `Cargo.lock` is present.
    pub locked_when_present: bool,
    /// Optional isolated `CARGO_HOME` for offline synthetic workspace tests.
    pub cargo_home: Option<PathBuf>,
}

impl Default for MetadataOptions {
    fn default() -> Self {
        Self {
            features: Vec::new(),
            no_default_features: false,
            all_features: false,
            locked_when_present: true,
            cargo_home: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ResolvedGraph {
    pub workspace_root: PathBuf,
    pub workspace_members: Vec<String>,
    pub packages: BTreeMap<String, ResolvedPackage>,
    pub lockfile_state: LockfileState,
    pub lockfile_micros: u128,
    pub metadata_micros: u128,
}

pub fn resolve_workspace(
    workspace_root: &Path,
    options: &MetadataOptions,
) -> io::Result<ResolvedGraph> {
    let canonical_root = std::fs::canonicalize(workspace_root)?;
    let lock_start = Instant::now();
    let lockfile_state = Lockfile::load(&canonical_root);
    let lockfile_micros = lock_start.elapsed().as_micros();
    if matches!(lockfile_state, LockfileState::Malformed(_)) {
        return Ok(ResolvedGraph {
            workspace_root: canonical_root,
            workspace_members: Vec::new(),
            packages: BTreeMap::new(),
            lockfile_state,
            lockfile_micros,
            metadata_micros: 0,
        });
    }
    let meta_start = Instant::now();
    let use_locked =
        options.locked_when_present && matches!(lockfile_state, LockfileState::Present(_));

    let raw_json = run_cargo_metadata(&canonical_root, options, use_locked)?;
    let data = Json::parse(&raw_json).map_err(io::Error::other)?;

    let workspace_members: Vec<String> = array_texts(&data, "workspace_members")
        .map(str::to_owned)
        .collect();
    let workspace_set: BTreeSet<&str> = workspace_members.iter().map(String::as_str).collect();

    let pkg_entries = required_array(&data, "packages")?;
    let mut id_to_crate_ident = BTreeMap::new();
    for entry in pkg_entries {
        let id = field(entry, "id")?;
        let name = field(entry, "name")?;
        id_to_crate_ident.insert(id.to_owned(), name.replace('-', "_"));
    }

    let resolve = data
        .get("resolve")
        .ok_or_else(|| io::Error::other("missing `resolve` in cargo metadata"))?;
    let nodes = required_array(resolve, "nodes")?;
    let mut node_map = BTreeMap::new();
    for node in nodes {
        let id = field(node, "id")?;
        node_map.insert(id, node);
    }

    let lockfile_ref = match &lockfile_state {
        LockfileState::Present(lf) => Some(lf),
        _ => None,
    };

    let mut packages = BTreeMap::new();
    for entry in pkg_entries {
        let id = field(entry, "id")?.to_owned();
        let Some(node) = node_map.get(id.as_str()).copied() else {
            continue;
        };
        let name = field(entry, "name")?.to_owned();
        let version = field(entry, "version")?.to_owned();
        let manifest_path = PathBuf::from(field(entry, "manifest_path")?);
        let root = manifest_path
            .parent()
            .ok_or_else(|| io::Error::other("manifest_path has no parent directory"))?
            .to_path_buf();
        let metadata_source = entry.get("source").and_then(Json::text).map(str::to_owned);
        let source_id = match &metadata_source {
            Some(src) => src.clone(),
            None => {
                let rel = root.strip_prefix(&canonical_root).unwrap_or(&root);
                format!("path:{}", rel.display())
            }
        };

        let mut targets = Vec::new();
        for target in required_array(entry, "targets")? {
            let kind = array_texts(target, "kind")
                .next()
                .ok_or_else(|| io::Error::other("target missing kind"))?;
            if !matches!(kind, "test" | "bench" | "example") {
                targets.push(TargetSource {
                    path: PathBuf::from(field(target, "src_path")?),
                    kind: kind.to_owned(),
                });
            }
        }
        targets.sort_by(|a, b| (&a.path, &a.kind).cmp(&(&b.path, &b.kind)));

        let enabled_features: BTreeSet<String> =
            array_texts(node, "features").map(str::to_owned).collect();

        let mut aliases = BTreeMap::new();
        let mut deps = Vec::new();
        for dep in required_array(node, "deps")? {
            let target_id = field(dep, "pkg")?.to_owned();
            let dep_name = field(dep, "name")?.to_owned();
            if let Some(target_crate) = id_to_crate_ident.get(&target_id) {
                aliases.insert(dep_name.clone(), target_crate.clone());
            }
            let dep_kinds = dep.get("dep_kinds").and_then(Json::as_array).unwrap_or(&[]);
            if dep_kinds.is_empty() {
                deps.push(DepEdge {
                    target_id: target_id.clone(),
                    dep_name: dep_name.clone(),
                    kind: DepKind::Normal,
                });
            } else {
                let mut seen_kinds = BTreeSet::new();
                for dk in dep_kinds {
                    let kind = match dk.get("kind").and_then(Json::text) {
                        None => DepKind::Normal,
                        Some("build") => DepKind::Build,
                        Some("dev") => DepKind::Dev,
                        Some(_) => DepKind::Normal,
                    };
                    if seen_kinds.insert(kind) {
                        deps.push(DepEdge {
                            target_id: target_id.clone(),
                            dep_name: dep_name.clone(),
                            kind,
                        });
                    }
                }
            }
        }
        deps.sort_by(|a, b| {
            (&a.target_id, a.kind, &a.dep_name).cmp(&(&b.target_id, b.kind, &b.dep_name))
        });

        let checksum = lockfile_ref.and_then(|lf| {
            lf.checksum_for(&name, &version, metadata_source.as_deref())
                .map(str::to_owned)
        });

        let is_workspace_member = workspace_set.contains(id.as_str());
        packages.insert(
            id.clone(),
            ResolvedPackage {
                id,
                name,
                version,
                metadata_source,
                source_id,
                root,
                targets,
                aliases,
                enabled_features,
                deps,
                checksum,
                is_workspace_member,
            },
        );
    }

    let metadata_micros = meta_start.elapsed().as_micros();

    Ok(ResolvedGraph {
        workspace_root: canonical_root,
        workspace_members,
        packages,
        lockfile_state,
        lockfile_micros,
        metadata_micros,
    })
}

fn run_cargo_metadata(
    workspace_root: &Path,
    options: &MetadataOptions,
    locked: bool,
) -> io::Result<String> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(workspace_root)
        .env("CARGO_NET_OFFLINE", "true")
        .env("CARGO_CACHE_RUSTC_INFO", "0")
        .env("RUSTUP_AUTO_INSTALL", "0")
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_NO_LAZY_FETCH", "1")
        .args(["metadata", "--format-version=1", "--offline"]);
    if let Some(cargo_home) = &options.cargo_home {
        cmd.env("CARGO_HOME", cargo_home);
    }
    if locked {
        cmd.arg("--locked");
    }
    if options.no_default_features {
        cmd.arg("--no-default-features");
    }
    if options.all_features {
        cmd.arg("--all-features");
    }
    if !options.features.is_empty() {
        cmd.arg("--features").arg(options.features.join(","));
    }
    let output = cmd.output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    String::from_utf8(output.stdout).map_err(io::Error::other)
}

fn field<'a>(value: &'a Json, key: &str) -> io::Result<&'a str> {
    value
        .get(key)
        .and_then(Json::text)
        .ok_or_else(|| io::Error::other(format!("missing string field `{key}` in cargo metadata")))
}

fn required_array<'a>(value: &'a Json, key: &str) -> io::Result<&'a [Json]> {
    value
        .get(key)
        .and_then(Json::as_array)
        .ok_or_else(|| io::Error::other(format!("missing array field `{key}` in cargo metadata")))
}

fn array_texts<'a>(value: &'a Json, key: &str) -> impl Iterator<Item = &'a str> {
    value
        .get(key)
        .into_iter()
        .flat_map(Json::items)
        .filter_map(Json::text)
}
