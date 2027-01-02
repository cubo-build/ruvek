//! Offline `cargo metadata --format-version=1` resolver with non-mutating fail-closed
//! lockfile checks and resolved package identity binding.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use crate::identity::{DepKind, DirectDependency, ResolvedPackageIdentity};
use crate::json::Json;
use crate::lockfile::{Lockfile, LockfileState};

#[derive(Clone, Debug)]
pub struct MemberTargetInfo {
    pub name: String,
    pub manifest_rel: PathBuf,
    pub features: Vec<String>,
    pub has_lib: bool,
    pub has_bins: bool,
    pub has_tests: bool,
    pub has_examples: bool,
    pub has_benches: bool,
    pub has_build_script: bool,
}

#[derive(Clone, Debug)]
pub enum WorkspaceResolution {
    Resolved(ResolvedWorkspace),
    Incomplete {
        reason: String,
        lockfile_micros: u128,
    },
}

#[derive(Clone, Debug)]
pub struct ResolvedWorkspace {
    pub workspace_root: PathBuf,
    pub members: Vec<MemberTargetInfo>,
    pub direct_dependencies: Vec<DirectDependency>,
    pub lockfile_micros: u128,
    pub metadata_micros: u128,
}

pub fn resolve_workspace(
    workspace_root: &Path,
    cargo_home: Option<&Path>,
) -> io::Result<WorkspaceResolution> {
    let canonical_root = std::fs::canonicalize(workspace_root)?;
    let lock_start = Instant::now();
    let lockfile_state = Lockfile::load(&canonical_root);
    let lockfile_micros = lock_start.elapsed().as_micros();

    // Lesson from ADR 0002: fail closed BEFORE calling `cargo metadata` when `Cargo.lock`
    // is missing or malformed, so we never mutate the workspace by generating a lockfile.
    let lockfile = match lockfile_state {
        LockfileState::Present(lf) => lf,
        LockfileState::Missing => {
            return Ok(WorkspaceResolution::Incomplete {
                reason: "Cargo.lock is missing; refusing to mutate workspace or justify deletion"
                    .to_owned(),
                lockfile_micros,
            });
        }
        LockfileState::Malformed(err) => {
            return Ok(WorkspaceResolution::Incomplete {
                reason: format!("Cargo.lock is malformed ({err}); failing closed"),
                lockfile_micros,
            });
        }
    };

    let meta_start = Instant::now();
    let raw_json = run_cargo_metadata(&canonical_root, cargo_home)?;
    let data = Json::parse(&raw_json).map_err(io::Error::other)?;
    let metadata_micros = meta_start.elapsed().as_micros();

    let member_ids: BTreeSet<String> = data
        .get("workspace_members")
        .and_then(Json::as_array)
        .ok_or_else(|| io::Error::other("missing workspace_members in cargo metadata"))?
        .iter()
        .filter_map(Json::as_str)
        .map(str::to_owned)
        .collect();

    let packages = data
        .get("packages")
        .and_then(Json::as_array)
        .ok_or_else(|| io::Error::other("missing packages in cargo metadata"))?;

    let mut pkg_identities: BTreeMap<String, ResolvedPackageIdentity> = BTreeMap::new();
    for pkg in packages {
        let id = req_str(pkg, "id")?.to_owned();
        let name = req_str(pkg, "name")?.to_owned();
        let version = req_str(pkg, "version")?.to_owned();
        let metadata_source = pkg.get("source").and_then(Json::as_str);
        let source = match metadata_source {
            Some(src) => src.to_owned(),
            None => {
                let manifest = PathBuf::from(req_str(pkg, "manifest_path")?);
                let dir = manifest.parent().unwrap_or(&manifest);
                format!("path:{}", dir.display())
            }
        };
        let checksum = lockfile
            .checksum_for(&name, &version, metadata_source)
            .map(str::to_owned);
        pkg_identities.insert(
            id,
            ResolvedPackageIdentity {
                name,
                version,
                source,
                checksum,
            },
        );
    }

    // Build lookup from `(member_pkg_id, crate_ident, DepKind, target_cfg)` -> `Vec<ResolvedPackageIdentity>`
    let resolve_nodes = data
        .get("resolve")
        .and_then(|r| r.get("nodes"))
        .and_then(Json::as_array)
        .ok_or_else(|| io::Error::other("missing resolve.nodes in cargo metadata"))?;

    let mut resolved_edges: BTreeMap<
        (String, String, DepKind, Option<String>),
        Vec<ResolvedPackageIdentity>,
    > = BTreeMap::new();

    for node in resolve_nodes {
        let node_id = req_str(node, "id")?;
        if !member_ids.contains(node_id) {
            continue;
        }
        let Some(deps) = node.get("deps").and_then(Json::as_array) else {
            continue;
        };
        for dep in deps {
            let crate_ident = req_str(dep, "name")?;
            let target_pkg_id = req_str(dep, "pkg")?;
            let Some(identity) = pkg_identities.get(target_pkg_id).cloned() else {
                continue;
            };
            let dep_kinds = dep
                .get("dep_kinds")
                .and_then(Json::as_array)
                .map(Vec::from)
                .unwrap_or_default();
            for dk in dep_kinds {
                let kind = parse_dep_kind(dk.get("kind").and_then(Json::as_str));
                let target = dk.get("target").and_then(Json::as_str).map(str::to_owned);
                resolved_edges
                    .entry((node_id.to_owned(), crate_ident.to_owned(), kind, target))
                    .or_default()
                    .push(identity.clone());
            }
        }
    }

    let mut members = Vec::new();
    let mut direct_dependencies = Vec::new();

    for pkg in packages {
        let id = req_str(pkg, "id")?;
        if !member_ids.contains(id) {
            continue;
        }
        let member_name = req_str(pkg, "name")?.to_owned();
        let manifest_abs = PathBuf::from(req_str(pkg, "manifest_path")?);
        let manifest_rel = relative_manifest_path(&canonical_root, &manifest_abs)?;

        let features_map = pkg
            .get("features")
            .and_then(Json::as_object)
            .cloned()
            .unwrap_or_default();
        let features: Vec<String> = features_map
            .keys()
            .filter(|k| k.as_str() != "default")
            .cloned()
            .collect();

        let mut has_lib = false;
        let mut has_bins = false;
        let mut has_tests = false;
        let mut has_examples = false;
        let mut has_benches = false;
        let mut has_build_script = false;

        if let Some(targets) = pkg.get("targets").and_then(Json::as_array) {
            for target in targets {
                if let Some(kinds) = target.get("kind").and_then(Json::as_array) {
                    for k in kinds.iter().filter_map(Json::as_str) {
                        match k {
                            "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro" => {
                                has_lib = true;
                            }
                            "bin" => has_bins = true,
                            "test" => has_tests = true,
                            "example" => has_examples = true,
                            "bench" => has_benches = true,
                            "custom-build" => has_build_script = true,
                            _ => {}
                        }
                    }
                }
            }
        }

        members.push(MemberTargetInfo {
            name: member_name.clone(),
            manifest_rel: manifest_rel.clone(),
            features: features.clone(),
            has_lib,
            has_bins,
            has_tests,
            has_examples,
            has_benches,
            has_build_script,
        });

        let Some(declared_deps) = pkg.get("dependencies").and_then(Json::as_array) else {
            continue;
        };
        for dep in declared_deps {
            let package_name = req_str(dep, "name")?.to_owned();
            let rename = dep.get("rename").and_then(Json::as_str).map(str::to_owned);
            let manifest_key = rename.unwrap_or_else(|| package_name.clone());
            let kind = parse_dep_kind(dep.get("kind").and_then(Json::as_str));
            let optional = dep.get("optional").and_then(Json::as_bool).unwrap_or(false);
            let target_cfg = dep.get("target").and_then(Json::as_str).map(str::to_owned);

            let crate_ident = manifest_key.replace('-', "_");
            let resolved = resolved_edges
                .get(&(id.to_owned(), crate_ident, kind, target_cfg.clone()))
                .and_then(|list| {
                    list.iter()
                        .find(|cand| cand.name == package_name)
                        .or_else(|| list.first())
                        .cloned()
                });

            let mut enabling_features = Vec::new();
            if optional {
                let dep_syntax = format!("dep:{manifest_key}");
                for (feat_name, values) in &features_map {
                    if let Some(items) = values.as_array() {
                        let activates = items.iter().filter_map(Json::as_str).any(|v| {
                            v == dep_syntax
                                || v == manifest_key
                                || v.starts_with(&format!("{manifest_key}/"))
                        });
                        if activates {
                            enabling_features.push(feat_name.clone());
                        }
                    }
                }
            }

            direct_dependencies.push(DirectDependency {
                member_name: member_name.clone(),
                member_manifest_rel: manifest_rel.clone(),
                manifest_key,
                package_name,
                resolved,
                kind,
                optional,
                target_cfg,
                enabling_features,
            });
        }
    }

    members.sort_by(|a, b| a.name.cmp(&b.name));
    direct_dependencies.sort_by(|a, b| {
        (
            &a.member_name,
            a.kind,
            &a.manifest_key,
            &a.package_name,
            &a.target_cfg,
        )
            .cmp(&(
                &b.member_name,
                b.kind,
                &b.manifest_key,
                &b.package_name,
                &b.target_cfg,
            ))
    });

    Ok(WorkspaceResolution::Resolved(ResolvedWorkspace {
        workspace_root: canonical_root,
        members,
        direct_dependencies,
        lockfile_micros,
        metadata_micros,
    }))
}

/// Resolves a member manifest path strictly relative to `canonical_root`.
/// Rejects manifests outside `canonical_root` (including via symlinks) and never falls back
/// to the original/absolute path.
pub fn relative_manifest_path(canonical_root: &Path, manifest_path: &Path) -> io::Result<PathBuf> {
    let canonical_manifest = std::fs::canonicalize(manifest_path)?;
    let rel = canonical_manifest
        .strip_prefix(canonical_root)
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "manifest '{}' is outside workspace root '{}'",
                    canonical_manifest.display(),
                    canonical_root.display()
                ),
            )
        })?
        .to_path_buf();
    if rel.as_os_str().is_empty() || rel.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid relative manifest path '{}'", rel.display()),
        ));
    }
    Ok(rel)
}

fn parse_dep_kind(raw: Option<&str>) -> DepKind {
    match raw {
        Some("dev") => DepKind::Dev,
        Some("build") => DepKind::Build,
        _ => DepKind::Normal,
    }
}

fn req_str<'a>(obj: &'a Json, field: &str) -> io::Result<&'a str> {
    obj.get(field)
        .and_then(Json::as_str)
        .ok_or_else(|| io::Error::other(format!("missing string field '{field}'")))
}

fn run_cargo_metadata(workspace_root: &Path, cargo_home: Option<&Path>) -> io::Result<String> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(workspace_root)
        .args([
            "metadata",
            "--format-version=1",
            "--offline",
            "--locked",
            "--all-features",
        ])
        .env("CARGO_NET_OFFLINE", "true");
    if let Some(home) = cargo_home {
        cmd.env("CARGO_HOME", home);
    }
    let output = cmd.output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "cargo metadata failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    String::from_utf8(output.stdout).map_err(io::Error::other)
}
