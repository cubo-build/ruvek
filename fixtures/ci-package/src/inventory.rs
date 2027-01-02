//! Component inventory, license/notice inventory, provenance status, and disposable-copy
//! serialization/mutation helpers for offline package completeness evaluation.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::json::Json;
use crate::metadata::{DepKind, ResolvedGraph};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ComponentRole {
    Shipped,
    BuildTime,
    DevOnly,
}

impl ComponentRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shipped => "shipped",
            Self::BuildTime => "build-time",
            Self::DevOnly => "dev-only",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "shipped" => Ok(Self::Shipped),
            "build-time" => Ok(Self::BuildTime),
            "dev-only" => Ok(Self::DevOnly),
            other => Err(format!("unknown component role `{other}`")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProvenanceStatus {
    /// Locally generated unsigned inventory file (cannot authorize distribution).
    UnsignedLocal,
    /// Placeholder classification representing an externally verified provenance receipt
    /// (signing and cryptographic verification infrastructure are out of scope for #69).
    VerifiedExternalReceipt,
    /// Provenance metadata missing, malformed, or unrecognized (fail closed).
    MissingOrInvalid,
}

impl ProvenanceStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsignedLocal => "unsigned-local",
            Self::VerifiedExternalReceipt => "verified-external-receipt",
            Self::MissingOrInvalid => "missing-or-invalid",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "unsigned-local" => Ok(Self::UnsignedLocal),
            "verified-external-receipt" => Ok(Self::VerifiedExternalReceipt),
            "missing-or-invalid" => Ok(Self::MissingOrInvalid),
            other => Err(format!("unknown provenance status `{other}`")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InventoryComponent {
    pub name: String,
    pub version: String,
    pub source: Option<String>,
    pub checksum: Option<String>,
    pub license: Option<String>,
    pub role: ComponentRole,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComponentInventory {
    pub schema_version: String,
    pub revision: String,
    pub target_triple: String,
    pub features: Vec<String>,
    pub provenance: ProvenanceStatus,
    pub components: Vec<InventoryComponent>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoticeRecord {
    pub name: String,
    pub version: String,
    pub source: Option<String>,
    pub license: Option<String>,
    pub notice_filename: String,
    pub byte_len: usize,
    pub digest_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoticeInventory {
    pub schema_version: String,
    pub revision: String,
    pub target_triple: String,
    pub features: Vec<String>,
    pub provenance: ProvenanceStatus,
    pub notices: Vec<NoticeRecord>,
}

#[derive(Clone, Debug)]
pub struct InventoryBundlePaths {
    pub dir: PathBuf,
    pub components_path: PathBuf,
    pub notices_path: PathBuf,
}

impl ComponentInventory {
    pub fn to_json(&self) -> Json {
        let mut root = BTreeMap::new();
        root.insert(
            "schema_version".to_owned(),
            Json::String(self.schema_version.clone()),
        );
        root.insert("revision".to_owned(), Json::String(self.revision.clone()));
        root.insert(
            "target_triple".to_owned(),
            Json::String(self.target_triple.clone()),
        );
        root.insert(
            "features".to_owned(),
            Json::Array(self.features.iter().cloned().map(Json::String).collect()),
        );
        root.insert(
            "provenance".to_owned(),
            Json::String(self.provenance.as_str().to_owned()),
        );
        let comps = self
            .components
            .iter()
            .map(|c| {
                let mut obj = BTreeMap::new();
                obj.insert("name".to_owned(), Json::String(c.name.clone()));
                obj.insert("version".to_owned(), Json::String(c.version.clone()));
                obj.insert(
                    "source".to_owned(),
                    c.source.clone().map_or(Json::Null, Json::String),
                );
                obj.insert(
                    "checksum".to_owned(),
                    c.checksum.clone().map_or(Json::Null, Json::String),
                );
                obj.insert(
                    "license".to_owned(),
                    c.license.clone().map_or(Json::Null, Json::String),
                );
                obj.insert("role".to_owned(), Json::String(c.role.as_str().to_owned()));
                Json::Object(obj)
            })
            .collect();
        root.insert("components".to_owned(), Json::Array(comps));
        Json::Object(root)
    }

    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let doc = Json::parse(raw)?;
        let schema_version = required_str(&doc, "schema_version")?;
        let revision = required_str(&doc, "revision")?;
        let target_triple = required_str(&doc, "target_triple")?;
        let features = doc
            .get("features")
            .and_then(Json::as_array)
            .ok_or_else(|| "component inventory missing `features` array".to_owned())?
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| "non-string feature in component inventory".to_owned())
            })
            .collect::<Result<Vec<_>, _>>()?;
        let provenance = match doc.get("provenance").and_then(Json::as_str) {
            Some(raw) => ProvenanceStatus::parse(raw)?,
            None => ProvenanceStatus::MissingOrInvalid,
        };
        let raw_comps = doc
            .get("components")
            .and_then(Json::as_array)
            .ok_or_else(|| "component inventory missing `components` array".to_owned())?;
        let mut components = Vec::with_capacity(raw_comps.len());
        for entry in raw_comps {
            components.push(InventoryComponent {
                name: required_str(entry, "name")?,
                version: required_str(entry, "version")?,
                source: optional_str(entry, "source")?,
                checksum: optional_str(entry, "checksum")?,
                license: optional_str(entry, "license")?,
                role: ComponentRole::parse(&required_str(entry, "role")?)?,
            });
        }
        Ok(Self {
            schema_version,
            revision,
            target_triple,
            features,
            provenance,
            components,
        })
    }
}

impl NoticeInventory {
    pub fn to_json(&self) -> Json {
        let mut root = BTreeMap::new();
        root.insert(
            "schema_version".to_owned(),
            Json::String(self.schema_version.clone()),
        );
        root.insert("revision".to_owned(), Json::String(self.revision.clone()));
        root.insert(
            "target_triple".to_owned(),
            Json::String(self.target_triple.clone()),
        );
        root.insert(
            "features".to_owned(),
            Json::Array(self.features.iter().cloned().map(Json::String).collect()),
        );
        root.insert(
            "provenance".to_owned(),
            Json::String(self.provenance.as_str().to_owned()),
        );
        let records = self
            .notices
            .iter()
            .map(|n| {
                let mut obj = BTreeMap::new();
                obj.insert("name".to_owned(), Json::String(n.name.clone()));
                obj.insert("version".to_owned(), Json::String(n.version.clone()));
                obj.insert(
                    "source".to_owned(),
                    n.source.clone().map_or(Json::Null, Json::String),
                );
                obj.insert(
                    "license".to_owned(),
                    n.license.clone().map_or(Json::Null, Json::String),
                );
                obj.insert(
                    "notice_filename".to_owned(),
                    Json::String(n.notice_filename.clone()),
                );
                obj.insert("byte_len".to_owned(), Json::Number(n.byte_len.to_string()));
                obj.insert("digest_hex".to_owned(), Json::String(n.digest_hex.clone()));
                Json::Object(obj)
            })
            .collect();
        root.insert("notices".to_owned(), Json::Array(records));
        Json::Object(root)
    }

    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let doc = Json::parse(raw)?;
        let schema_version = required_str(&doc, "schema_version")?;
        let revision = required_str(&doc, "revision")?;
        let target_triple = required_str(&doc, "target_triple")?;
        let features = doc
            .get("features")
            .and_then(Json::as_array)
            .ok_or_else(|| "notice inventory missing `features` array".to_owned())?
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| "non-string feature in notice inventory".to_owned())
            })
            .collect::<Result<Vec<_>, _>>()?;
        let provenance = match doc.get("provenance").and_then(Json::as_str) {
            Some(raw) => ProvenanceStatus::parse(raw)?,
            None => ProvenanceStatus::MissingOrInvalid,
        };
        let raw_notices = doc
            .get("notices")
            .and_then(Json::as_array)
            .ok_or_else(|| "notice inventory missing `notices` array".to_owned())?;
        let mut notices = Vec::with_capacity(raw_notices.len());
        for entry in raw_notices {
            let byte_len = match entry.get("byte_len") {
                Some(Json::Number(raw_num)) => raw_num
                    .parse::<usize>()
                    .map_err(|_| format!("invalid byte_len `{raw_num}`"))?,
                _ => return Err("notice record missing numeric `byte_len`".to_owned()),
            };
            notices.push(NoticeRecord {
                name: required_str(entry, "name")?,
                version: required_str(entry, "version")?,
                source: optional_str(entry, "source")?,
                license: optional_str(entry, "license")?,
                notice_filename: required_str(entry, "notice_filename")?,
                byte_len,
                digest_hex: required_str(entry, "digest_hex")?,
            });
        }
        Ok(Self {
            schema_version,
            revision,
            target_triple,
            features,
            provenance,
            notices,
        })
    }
}

/// Classifies all non-workspace dependencies reachable from `workspace_members` into
/// `Shipped` (reachable via `normal`), `BuildTime` (reachable via `build` but not `normal`),
/// or `DevOnly` (reachable only via `dev`), recording a deterministic shortest path for each.
pub fn classify_reachable_packages(
    graph: &ResolvedGraph,
) -> BTreeMap<String, (ComponentRole, String)> {
    let normal_paths = bfs_paths(graph, &[DepKind::Normal]);
    let build_paths = bfs_paths(graph, &[DepKind::Normal, DepKind::Build]);
    let all_paths = bfs_paths(graph, &[DepKind::Normal, DepKind::Build, DepKind::Dev]);

    let mut classified = BTreeMap::new();
    for (pkg_id, path) in all_paths {
        let Some(pkg) = graph.packages.get(&pkg_id) else {
            continue;
        };
        if pkg.is_workspace_member {
            continue;
        }
        if let Some(normal_path) = normal_paths.get(&pkg_id) {
            classified.insert(pkg_id, (ComponentRole::Shipped, normal_path.clone()));
        } else if let Some(build_path) = build_paths.get(&pkg_id) {
            classified.insert(pkg_id, (ComponentRole::BuildTime, build_path.clone()));
        } else {
            classified.insert(pkg_id, (ComponentRole::DevOnly, path));
        }
    }
    classified
}

fn bfs_paths(graph: &ResolvedGraph, allowed_kinds: &[DepKind]) -> BTreeMap<String, String> {
    let mut visited: BTreeMap<String, String> = BTreeMap::new();
    let mut queue: VecDeque<(String, String)> = VecDeque::new();

    let mut roots = graph.workspace_members.clone();
    roots.sort();
    for root_id in roots {
        if let Some(pkg) = graph.packages.get(&root_id) {
            let label = format!("{}@{}", pkg.name, pkg.version);
            visited.insert(root_id.clone(), label.clone());
            queue.push_back((root_id, label));
        }
    }

    while let Some((current_id, current_path)) = queue.pop_front() {
        let Some(pkg) = graph.packages.get(&current_id) else {
            continue;
        };
        let mut edges: Vec<_> = pkg
            .deps
            .iter()
            .filter(|edge| allowed_kinds.contains(&edge.kind))
            .collect();
        edges.sort_by(|a, b| {
            a.target_id
                .cmp(&b.target_id)
                .then_with(|| a.kind.cmp(&b.kind))
        });
        for edge in edges {
            if visited.contains_key(&edge.target_id) {
                continue;
            }
            if let Some(target_pkg) = graph.packages.get(&edge.target_id) {
                let next_path = format!(
                    "{current_path} --[{}]--> {}@{}",
                    edge.kind.as_str(),
                    target_pkg.name,
                    target_pkg.version
                );
                visited.insert(edge.target_id.clone(), next_path.clone());
                queue.push_back((edge.target_id.clone(), next_path));
            }
        }
    }

    visited
}

/// Generates a complete local (unsigned by default) component and notice inventory pair
/// from a resolved graph.
pub fn generate_inventories(
    graph: &ResolvedGraph,
    provenance: ProvenanceStatus,
) -> (ComponentInventory, NoticeInventory) {
    let classified = classify_reachable_packages(graph);
    let mut components = Vec::new();
    let mut notices = Vec::new();

    for (pkg_id, (role, _path)) in classified {
        let Some(pkg) = graph.packages.get(&pkg_id) else {
            continue;
        };
        components.push(InventoryComponent {
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            source: pkg.source.clone(),
            checksum: pkg.checksum.clone(),
            license: pkg.license.clone(),
            role,
        });
        if matches!(role, ComponentRole::Shipped | ComponentRole::BuildTime) {
            for notice in &pkg.notices {
                notices.push(NoticeRecord {
                    name: pkg.name.clone(),
                    version: pkg.version.clone(),
                    source: pkg.source.clone(),
                    license: pkg.license.clone(),
                    notice_filename: notice.filename.clone(),
                    byte_len: notice.byte_len,
                    digest_hex: notice.digest_hex.clone(),
                });
            }
        }
    }

    components.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.source.cmp(&b.source))
    });
    notices.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.notice_filename.cmp(&b.notice_filename))
    });

    (
        ComponentInventory {
            schema_version: "1".to_owned(),
            revision: graph.revision.clone(),
            target_triple: graph.target_triple.clone(),
            features: graph.requested_features.clone(),
            provenance,
            components,
        },
        NoticeInventory {
            schema_version: "1".to_owned(),
            revision: graph.revision.clone(),
            target_triple: graph.target_triple.clone(),
            features: graph.requested_features.clone(),
            provenance,
            notices,
        },
    )
}

pub fn write_bundle(
    dir: &Path,
    components: &ComponentInventory,
    notices: &NoticeInventory,
) -> io::Result<InventoryBundlePaths> {
    fs::create_dir_all(dir)?;
    let components_path = dir.join("components.json");
    let notices_path = dir.join("notices.json");
    fs::write(&components_path, components.to_json().to_json_string())?;
    fs::write(&notices_path, notices.to_json().to_json_string())?;
    Ok(InventoryBundlePaths {
        dir: dir.to_path_buf(),
        components_path,
        notices_path,
    })
}

/// Copies an inventory bundle into an exclusive disposable directory so negative mutations
/// never alter the original bundle.
pub fn copy_bundle(
    source: &InventoryBundlePaths,
    dest_dir: &Path,
) -> io::Result<InventoryBundlePaths> {
    fs::create_dir_all(dest_dir)?;
    let components_path = dest_dir.join("components.json");
    let notices_path = dest_dir.join("notices.json");
    fs::copy(&source.components_path, &components_path)?;
    fs::copy(&source.notices_path, &notices_path)?;
    Ok(InventoryBundlePaths {
        dir: dest_dir.to_path_buf(),
        components_path,
        notices_path,
    })
}

/// Captures a byte-for-byte snapshot of all files under `dir` to prove immutability.
pub fn snapshot_dir(dir: &Path) -> io::Result<BTreeMap<PathBuf, Vec<u8>>> {
    let mut files = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in fs::read_dir(&current)? {
            let entry = entry?;
            let path = entry.path();
            let ft = entry.file_type()?;
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let rel = path.strip_prefix(dir).unwrap_or(&path).to_path_buf();
                files.insert(rel, fs::read(&path)?);
            }
        }
    }
    Ok(files)
}

pub fn feature_set(features: &[String]) -> BTreeSet<&str> {
    features.iter().map(String::as_str).collect()
}

fn required_str(obj: &Json, key: &str) -> Result<String, String> {
    obj.get(key)
        .and_then(Json::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("missing string field `{key}`"))
}

fn optional_str(obj: &Json, key: &str) -> Result<Option<String>, String> {
    match obj.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::String(val)) => Ok(Some(val.clone())),
        Some(_) => Err(format!("expected string or null for `{key}`")),
    }
}
