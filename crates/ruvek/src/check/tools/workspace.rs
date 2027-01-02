// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Cargo metadata loading and deterministic package, target and feature request planning.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use super::json::Json;
use super::runner::CommandRunner;

/// Stable identity of a Cargo target used to reconcile metadata against tool records.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TargetIdentity {
    pub package_id: String,
    pub name: String,
    pub kinds: Vec<String>,
}

impl TargetIdentity {
    pub(crate) fn from_record(record: &Json) -> Result<Self, String> {
        let target = record
            .get("target")
            .ok_or_else(|| "Cargo record has no `target`".to_owned())?;
        let package_id = required_text(record, "package_id")?;
        let name = required_text(target, "name")?;
        let kinds = string_array(target, "kind")?;
        Ok(Self {
            package_id: package_id.to_owned(),
            name: name.to_owned(),
            kinds,
        })
    }

    pub(crate) fn artifact_from_record(record: &Json) -> Result<(Self, BTreeSet<String>), String> {
        let identity = Self::from_record(record)?;
        let features = optional_string_array(record, "features")?
            .into_iter()
            .collect();
        Ok((identity, features))
    }
}

/// A Cargo target discovered from `cargo metadata`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CargoTarget {
    pub package_id: String,
    pub package_name: String,
    pub name: String,
    pub kinds: Vec<String>,
    pub required_features: Vec<String>,
    pub available_features: Option<BTreeSet<String>>,
    pub(crate) manifest_path: Option<PathBuf>,
    pub(crate) src_path: Option<PathBuf>,
}

impl CargoTarget {
    /// Returns the identity used to match compiler records to this metadata target.
    #[must_use]
    pub fn identity(&self) -> TargetIdentity {
        TargetIdentity {
            package_id: self.package_id.clone(),
            name: self.name.clone(),
            kinds: self.kinds.clone(),
        }
    }

    /// Returns whether every feature required by this target is enabled in `features`.
    #[must_use]
    pub fn features_satisfied(&self, features: &BTreeSet<String>) -> bool {
        self.required_features
            .iter()
            .all(|required| features.contains(required))
    }

    /// Returns the Cargo CLI selector flags for this target when it can be targeted directly.
    #[must_use]
    pub fn selector_args(&self) -> Option<Vec<String>> {
        if self.kinds.iter().any(|kind| {
            matches!(
                kind.as_str(),
                "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro"
            )
        }) {
            Some(vec!["--lib".to_owned()])
        } else if self.kinds.iter().any(|kind| kind == "bin") {
            Some(vec!["--bin".to_owned(), self.name.clone()])
        } else if self.kinds.iter().any(|kind| kind == "example") {
            Some(vec!["--example".to_owned(), self.name.clone()])
        } else if self.kinds.iter().any(|kind| kind == "test") {
            Some(vec!["--test".to_owned(), self.name.clone()])
        } else if self.kinds.iter().any(|kind| kind == "bench") {
            Some(vec!["--bench".to_owned(), self.name.clone()])
        } else {
            None
        }
    }
}

/// Caller-supplied package, target, feature and lockfile selection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TargetRequest {
    /// Restrict checks to these workspace package names. Empty selects all workspace members.
    pub packages: BTreeSet<String>,
    /// Explicitly enabled Cargo features. Feature-gated targets whose `required-features`
    /// are all present here are included in required coverage.
    pub features: BTreeSet<String>,
    /// Optional explicit target names to include (empty selects all eligible targets).
    pub target_names: BTreeSet<String>,
    /// Override `--locked` behavior. `None` passes `--locked` only when `Cargo.lock` exists.
    pub locked: Option<bool>,
}

impl TargetRequest {
    /// Whether `--locked` should be passed for a workspace rooted at `root`.
    #[must_use]
    pub fn use_locked(&self, root: &Path) -> bool {
        self.locked
            .unwrap_or_else(|| root.join("Cargo.lock").is_file())
    }
}

/// Error returned while loading Cargo workspace metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MetadataError {
    Missing(String),
    Spawn(String),
    Failed(String),
    Malformed(String),
}

/// Parsed workspace root and member targets from `cargo metadata`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WorkspaceMetadata {
    pub(crate) root: PathBuf,
    pub(crate) raw_root: PathBuf,
    pub(crate) package_manifests: BTreeMap<String, PathBuf>,
    pub(crate) targets: BTreeSet<CargoTarget>,
}

impl WorkspaceMetadata {
    pub(crate) fn load(
        dir: &Path,
        request: &TargetRequest,
        runner: &dyn CommandRunner,
    ) -> Result<Self, MetadataError> {
        let mut args = vec!["metadata", "--format-version=1", "--no-deps"];
        if request.use_locked(dir) {
            args.push("--locked");
        }
        args.extend(["--manifest-path", "Cargo.toml"]);

        let output = runner.run(dir, "cargo", &args).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                MetadataError::Missing(format!("`cargo` is not installed: {error}"))
            } else {
                MetadataError::Spawn(format!("cargo metadata could not run: {error}"))
            }
        })?;
        if !output.succeeded() {
            let detail = output.stderr.trim();
            let message = if detail.is_empty() {
                "cargo metadata failed without diagnostic output".to_owned()
            } else {
                format!("cargo metadata failed: {detail}")
            };
            return Err(MetadataError::Failed(message));
        }

        let metadata = Json::parse(&output.stdout).map_err(|error| {
            MetadataError::Malformed(format!("invalid Cargo metadata: {error}"))
        })?;
        let workspace_root =
            required_text(&metadata, "workspace_root").map_err(MetadataError::Malformed)?;
        let ws_path = Path::new(workspace_root);
        let raw_root = if ws_path.is_absolute() || ws_path.has_root() {
            ws_path.to_path_buf()
        } else {
            dir.join(ws_path)
        };
        let root = fs::canonicalize(&raw_root).unwrap_or_else(|_| raw_root.clone());

        let (package_manifests, targets) =
            parse_workspace_targets(&metadata).map_err(MetadataError::Malformed)?;
        Ok(Self {
            root,
            raw_root,
            package_manifests,
            targets,
        })
    }

    pub(crate) fn member_package_names(&self) -> BTreeSet<&str> {
        let mut names: BTreeSet<&str> = self.package_manifests.keys().map(String::as_str).collect();
        names.extend(
            self.targets
                .iter()
                .map(|target| target.package_name.as_str()),
        );
        names
    }

    /// Computes the deterministic sorted set of required targets for `request`.
    pub(crate) fn required_targets(&self, request: &TargetRequest) -> BTreeSet<CargoTarget> {
        self.targets
            .iter()
            .filter(|target| {
                request.packages.is_empty() || request.packages.contains(&target.package_name)
            })
            .filter(|target| {
                request.target_names.is_empty() || request.target_names.contains(&target.name)
            })
            .filter(|target| target.features_satisfied(&request.features))
            .cloned()
            .collect()
    }

    /// Resolves required targets and validates that every explicitly requested package
    /// and target exists and has its `required-features` satisfied.
    pub(crate) fn resolve_targets(
        &self,
        request: &TargetRequest,
    ) -> (BTreeSet<CargoTarget>, Vec<String>) {
        let mut errors = Vec::new();
        let member_packages: BTreeSet<&str> = self
            .targets
            .iter()
            .map(|target| target.package_name.as_str())
            .collect();

        for package in &request.packages {
            if !member_packages.contains(package.as_str()) {
                errors.push(format!(
                    "requested Cargo package `{package}` was not found in workspace metadata"
                ));
            }
        }

        let selected_targets: Vec<&CargoTarget> = self
            .targets
            .iter()
            .filter(|target| {
                request.packages.is_empty() || request.packages.contains(&target.package_name)
            })
            .collect();
        if !selected_targets.is_empty()
            && selected_targets
                .iter()
                .all(|target| target.available_features.is_some())
        {
            for feature in &request.features {
                let declared_anywhere = selected_targets.iter().any(|target| {
                    target
                        .available_features
                        .as_ref()
                        .is_some_and(|available| available.contains(feature))
                });
                if !declared_anywhere {
                    errors.push(format!(
                        "requested Cargo feature `{feature}` was not found in selected workspace package(s)"
                    ));
                }
            }
        }

        for name in &request.target_names {
            let matching: Vec<&CargoTarget> = self
                .targets
                .iter()
                .filter(|target| {
                    request.packages.is_empty() || request.packages.contains(&target.package_name)
                })
                .filter(|target| target.name == *name)
                .collect();
            if matching.is_empty() {
                errors.push(format!(
                    "requested Cargo target `{name}` was not found in workspace metadata"
                ));
            } else if !matching
                .iter()
                .any(|target| target.features_satisfied(&request.features))
            {
                let missing_features: Vec<&str> = matching[0]
                    .required_features
                    .iter()
                    .filter(|feature| !request.features.contains(*feature))
                    .map(String::as_str)
                    .collect();
                errors.push(format!(
                    "requested Cargo target `{name}` requires feature(s) [{}] that were not enabled",
                    missing_features.join(", ")
                ));
            }
        }

        (self.required_targets(request), errors)
    }
}

pub(crate) fn required_text<'a>(json: &'a Json, key: &str) -> Result<&'a str, String> {
    json.get(key)
        .and_then(Json::text)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("Cargo data has no text `{key}`"))
}

pub(crate) fn required_array<'a>(json: &'a Json, key: &str) -> Result<&'a [Json], String> {
    match json.get(key) {
        Some(Json::Array(items)) => Ok(items),
        _ => Err(format!("Cargo data has no `{key}` array")),
    }
}

fn string_array(json: &Json, key: &str) -> Result<Vec<String>, String> {
    required_array(json, key)?
        .iter()
        .map(|item| {
            item.text()
                .map(str::to_owned)
                .ok_or_else(|| format!("Cargo target `{key}` contains a non-text item"))
        })
        .collect()
}

fn optional_string_array(json: &Json, key: &str) -> Result<Vec<String>, String> {
    match json.get(key) {
        None | Some(Json::Null) => Ok(Vec::new()),
        Some(Json::Array(items)) => items
            .iter()
            .map(|item| {
                item.text()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("Cargo target `{key}` contains a non-text item"))
            })
            .collect(),
        _ => Err(format!("Cargo target `{key}` is not an array")),
    }
}

fn parse_workspace_targets(
    metadata: &Json,
) -> Result<(BTreeMap<String, PathBuf>, BTreeSet<CargoTarget>), String> {
    let packages = required_array(metadata, "packages")?;
    let mut package_manifests = BTreeMap::new();
    let mut targets = BTreeSet::new();

    for member in required_array(metadata, "workspace_members")? {
        let id = member
            .text()
            .ok_or_else(|| "Cargo workspace member has no package id".to_owned())?;
        let package = packages
            .iter()
            .find(|pkg| pkg.get("id").and_then(Json::text) == Some(id))
            .ok_or_else(|| format!("Cargo metadata omitted workspace member `{id}`"))?;
        let package_name = required_text(package, "name")?;
        let manifest_path = package
            .get("manifest_path")
            .and_then(Json::text)
            .filter(|text| !text.is_empty())
            .map(PathBuf::from);
        if let Some(manifest) = &manifest_path {
            package_manifests.insert(package_name.to_owned(), manifest.clone());
        } else {
            package_manifests
                .entry(package_name.to_owned())
                .or_insert_with(|| PathBuf::from("Cargo.toml"));
        }
        let available_features = parse_package_features(package);
        for target in required_array(package, "targets")? {
            let name = required_text(target, "name")?;
            let kinds = string_array(target, "kind")?;
            let src_path = target
                .get("src_path")
                .and_then(Json::text)
                .filter(|text| !text.is_empty())
                .map(PathBuf::from);
            let mut required_features = optional_string_array(target, "required-features")?;
            required_features.sort();
            required_features.dedup();
            targets.insert(CargoTarget {
                package_id: id.to_owned(),
                package_name: package_name.to_owned(),
                name: name.to_owned(),
                kinds,
                required_features,
                available_features: available_features.clone(),
                manifest_path: manifest_path.clone(),
                src_path,
            });
        }
    }

    Ok((package_manifests, targets))
}

fn parse_package_features(package: &Json) -> Option<BTreeSet<String>> {
    let Json::Object(members) = package.get("features")? else {
        return None;
    };
    Some(members.iter().map(|(name, _)| name.clone()).collect())
}
