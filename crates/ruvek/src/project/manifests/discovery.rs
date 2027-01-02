// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Workspace boundary validation and member manifest discovery.
//!
//! Enforces the same boundary guarantees as source root discovery:
//! canonical path deduplication, normalized relative display paths,
//! separation of exclusions from errors, and no symlink escapes.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use super::path_glob;
use super::{ManifestIssue, ManifestIssueKind};

const GIT_DIR: &str = ".git";
const TARGET_DIR: &str = "target";

#[derive(Debug)]
pub(super) struct DiscoveredMember {
    pub(super) relative_dir: PathBuf,
    pub(super) relative_manifest: PathBuf,
    pub(super) canonical_manifest: PathBuf,
}

#[derive(Debug, Default)]
pub(super) struct MemberDiscovery {
    pub(super) members: Vec<DiscoveredMember>,
    pub(super) excluded_members: Vec<PathBuf>,
    pub(super) missing_members: Vec<PathBuf>,
    pub(super) issues: Vec<ManifestIssue>,
}

/// Validates a workspace root directory without following symbolic links.
pub(super) fn validate_workspace_root(root: &Path) -> io::Result<PathBuf> {
    if root.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "workspace root path is empty",
        ));
    }
    let normalized: PathBuf = root.components().collect();
    let ancestors: Vec<_> = normalized.ancestors().collect();
    for path in ancestors
        .into_iter()
        .rev()
        .filter(|path| !path.as_os_str().is_empty())
    {
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_dir() {
            return Err(io::Error::other(
                "expected a workspace directory without symbolic links",
            ));
        }
    }
    normalized.canonicalize()
}

/// Reads a required regular file inside the workspace without following symlinks.
pub(super) fn read_regular_file(path: &Path) -> io::Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::other(
            "refused to follow symbolic link for required manifest",
        ));
    }
    if !meta.is_file() {
        return Err(io::Error::other("expected a regular file"));
    }
    fs::read(path)
}

/// Resolves declared workspace member patterns and exclusions against `canonical_root`.
pub(super) fn discover_workspace_members(
    canonical_root: &Path,
    has_root_package: bool,
    member_patterns: &[String],
    exclude_patterns: &[String],
) -> MemberDiscovery {
    let mut result = MemberDiscovery::default();
    let normalized_excludes: Vec<String> = exclude_patterns
        .iter()
        .map(|pattern| normalize_pattern(pattern))
        .filter(|pattern| !pattern.is_empty())
        .collect();

    let mut by_canonical: BTreeMap<PathBuf, DiscoveredMember> = BTreeMap::new();
    let mut excluded_set: BTreeSet<PathBuf> = BTreeSet::new();
    let mut missing_set: BTreeSet<PathBuf> = BTreeSet::new();

    if has_root_package {
        let root_manifest = canonical_root.join("Cargo.toml");
        by_canonical.insert(
            root_manifest.clone(),
            DiscoveredMember {
                relative_dir: PathBuf::from("."),
                relative_manifest: PathBuf::from("Cargo.toml"),
                canonical_manifest: root_manifest,
            },
        );
    }

    let normalized_globs: Vec<String> = member_patterns
        .iter()
        .map(|pattern| normalize_pattern(pattern))
        .filter(|pattern| !pattern.is_empty() && is_glob(pattern))
        .collect();
    let mut walked_dirs: Option<Vec<String>> = None;
    let mut walked_symlinks: Option<Vec<String>> = None;
    if !normalized_globs.is_empty() {
        let skip_root_target = !glob_patterns_may_match_root_target(&normalized_globs);
        let mut dirs = Vec::new();
        let mut symlinks = Vec::new();
        walk_directories(
            canonical_root,
            Path::new(""),
            skip_root_target,
            &mut dirs,
            &mut symlinks,
            &mut result.issues,
        );
        dirs.sort();
        dirs.dedup();
        symlinks.sort();
        symlinks.dedup();
        walked_dirs = Some(dirs);
        walked_symlinks = Some(symlinks);
    }
    let mut reported_symlink_candidates: BTreeSet<PathBuf> = BTreeSet::new();

    for raw_pattern in member_patterns {
        let pattern = normalize_pattern(raw_pattern);
        if pattern.is_empty() {
            result.issues.push(ManifestIssue::new(
                PathBuf::from("Cargo.toml"),
                ManifestIssueKind::InvalidManifest,
                "workspace.members contains an empty entry",
            ));
            continue;
        }

        if is_glob(&pattern) {
            if let Some(symlinks) = walked_symlinks.as_deref() {
                for sym_str in symlinks {
                    let rel_sym = PathBuf::from(sym_str);
                    match classify_glob_symlink(&pattern, sym_str, &normalized_excludes) {
                        GlobSymlinkMatch::NoMatch => {}
                        GlobSymlinkMatch::Excluded => {
                            if !reported_symlink_candidates.contains(&rel_sym) {
                                excluded_set.insert(rel_sym);
                            }
                        }
                        GlobSymlinkMatch::UnexcludedTerminal => {
                            excluded_set.remove(&rel_sym);
                            if reported_symlink_candidates.insert(rel_sym.clone()) {
                                result.issues.push(ManifestIssue::new(
                                    rel_sym,
                                    ManifestIssueKind::Boundary,
                                    format!(
                                        "workspace glob '{raw_pattern}' matched symbolic link '{sym_str}'; refusing to follow symbolic links"
                                    ),
                                ));
                            }
                        }
                        GlobSymlinkMatch::UnexcludedPrefix => {
                            excluded_set.remove(&rel_sym);
                            if reported_symlink_candidates.insert(rel_sym.clone()) {
                                result.issues.push(ManifestIssue::new(
                                    rel_sym,
                                    ManifestIssueKind::Boundary,
                                    format!(
                                        "workspace glob '{raw_pattern}' has viable prefix blocked by symbolic link '{sym_str}'; refusing to follow symbolic links"
                                    ),
                                ));
                            }
                        }
                    }
                }
            }
            let Some(dirs) = walked_dirs.as_deref() else {
                continue;
            };
            for dir_str in dirs {
                if !matches_member_pattern(&pattern, dir_str) {
                    continue;
                }
                let rel_dir = PathBuf::from(dir_str);
                if is_excluded(dir_str, &normalized_excludes) {
                    excluded_set.insert(rel_dir);
                    continue;
                }
                let candidate_dir = canonical_root.join(&rel_dir);
                let candidate_manifest = candidate_dir.join("Cargo.toml");
                match fs::symlink_metadata(&candidate_manifest) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            result.issues.push(ManifestIssue::new(
                                rel_dir.join("Cargo.toml"),
                                ManifestIssueKind::Boundary,
                                "member manifest is a symbolic link",
                            ));
                            continue;
                        }
                        if !meta.is_file() {
                            result.issues.push(ManifestIssue::new(
                                rel_dir.join("Cargo.toml"),
                                ManifestIssueKind::Read,
                                "member manifest is not a regular file",
                            ));
                            continue;
                        }
                        match candidate_manifest.canonicalize() {
                            Ok(canonical_manifest) => {
                                if !canonical_manifest.starts_with(canonical_root) {
                                    result.issues.push(ManifestIssue::new(
                                        rel_dir.join("Cargo.toml"),
                                        ManifestIssueKind::Boundary,
                                        "member manifest escapes the workspace boundary",
                                    ));
                                    continue;
                                }
                                let relative_manifest = rel_dir.join("Cargo.toml");
                                by_canonical.entry(canonical_manifest.clone()).or_insert(
                                    DiscoveredMember {
                                        relative_dir: rel_dir,
                                        relative_manifest,
                                        canonical_manifest,
                                    },
                                );
                            }
                            Err(error) => {
                                result.issues.push(ManifestIssue::new(
                                    rel_dir.join("Cargo.toml"),
                                    ManifestIssueKind::Read,
                                    error.to_string(),
                                ));
                            }
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        let missing = rel_dir.join("Cargo.toml");
                        missing_set.insert(missing.clone());
                        result.issues.push(ManifestIssue::new(
                            missing,
                            ManifestIssueKind::MissingMember,
                            format!(
                                "workspace glob '{raw_pattern}' matched directory '{dir_str}' without a Cargo.toml"
                            ),
                        ));
                    }
                    Err(error) => {
                        result.issues.push(ManifestIssue::new(
                            rel_dir.join("Cargo.toml"),
                            ManifestIssueKind::Read,
                            error.to_string(),
                        ));
                    }
                }
            }
            continue;
        }

        // Literal member path.
        if pattern == "." {
            let root_manifest = canonical_root.join("Cargo.toml");
            by_canonical
                .entry(root_manifest.clone())
                .or_insert(DiscoveredMember {
                    relative_dir: PathBuf::from("."),
                    relative_manifest: PathBuf::from("Cargo.toml"),
                    canonical_manifest: root_manifest,
                });
            continue;
        }

        if is_excluded(&pattern, &normalized_excludes) {
            excluded_set.insert(PathBuf::from(&pattern));
            continue;
        }

        let Some(rel_dir) = clean_relative_path(&pattern) else {
            result.issues.push(ManifestIssue::new(
                PathBuf::from(&pattern).join("Cargo.toml"),
                ManifestIssueKind::Boundary,
                format!("workspace member '{raw_pattern}' escapes the workspace boundary"),
            ));
            continue;
        };

        let rel_manifest = rel_dir.join("Cargo.toml");
        if let Err(error) = check_no_symlink_components(canonical_root, &rel_dir) {
            if error.kind() == io::ErrorKind::NotFound {
                missing_set.insert(rel_manifest.clone());
                result.issues.push(ManifestIssue::new(
                    rel_manifest,
                    ManifestIssueKind::MissingMember,
                    format!("declared workspace member '{pattern}' is missing"),
                ));
            } else {
                result.issues.push(ManifestIssue::new(
                    rel_manifest,
                    ManifestIssueKind::Boundary,
                    error.to_string(),
                ));
            }
            continue;
        }

        let candidate_manifest = canonical_root.join(&rel_manifest);
        match fs::symlink_metadata(&candidate_manifest) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    result.issues.push(ManifestIssue::new(
                        rel_manifest,
                        ManifestIssueKind::Boundary,
                        "member manifest is a symbolic link",
                    ));
                    continue;
                }
                if !meta.is_file() {
                    result.issues.push(ManifestIssue::new(
                        rel_manifest,
                        ManifestIssueKind::Read,
                        "member manifest is not a regular file",
                    ));
                    continue;
                }
                match candidate_manifest.canonicalize() {
                    Ok(canonical_manifest) => {
                        if !canonical_manifest.starts_with(canonical_root) {
                            result.issues.push(ManifestIssue::new(
                                rel_manifest,
                                ManifestIssueKind::Boundary,
                                "member manifest escapes the workspace boundary",
                            ));
                            continue;
                        }
                        by_canonical.entry(canonical_manifest.clone()).or_insert(
                            DiscoveredMember {
                                relative_dir: rel_dir,
                                relative_manifest: rel_manifest,
                                canonical_manifest,
                            },
                        );
                    }
                    Err(error) => {
                        result.issues.push(ManifestIssue::new(
                            rel_manifest,
                            ManifestIssueKind::Read,
                            error.to_string(),
                        ));
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                missing_set.insert(rel_manifest.clone());
                result.issues.push(ManifestIssue::new(
                    rel_manifest,
                    ManifestIssueKind::MissingMember,
                    format!("declared workspace member '{pattern}' has no Cargo.toml"),
                ));
            }
            Err(error) => {
                result.issues.push(ManifestIssue::new(
                    rel_manifest,
                    ManifestIssueKind::Read,
                    error.to_string(),
                ));
            }
        }
    }

    let mut members: Vec<DiscoveredMember> = by_canonical.into_values().collect();
    members.sort_by(|left, right| left.relative_manifest.cmp(&right.relative_manifest));
    result.members = members;
    result.excluded_members = excluded_set.into_iter().collect();
    result.missing_members = missing_set.into_iter().collect();
    result
}

fn walk_directories(
    canonical_root: &Path,
    relative: &Path,
    skip_root_target: bool,
    dirs: &mut Vec<String>,
    symlinks: &mut Vec<String>,
    issues: &mut Vec<ManifestIssue>,
) {
    let dir = if relative.as_os_str().is_empty() {
        canonical_root.to_path_buf()
    } else {
        canonical_root.join(relative)
    };
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) => {
            let display = if relative.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                relative.to_path_buf()
            };
            issues.push(ManifestIssue::new(
                display,
                ManifestIssueKind::Discovery,
                error.to_string(),
            ));
            return;
        }
    };

    let mut child_names = Vec::new();
    for entry in entries {
        match entry {
            Ok(entry) => child_names.push(entry),
            Err(error) => {
                let display = if relative.as_os_str().is_empty() {
                    PathBuf::from(".")
                } else {
                    relative.to_path_buf()
                };
                issues.push(ManifestIssue::new(
                    display,
                    ManifestIssueKind::Discovery,
                    error.to_string(),
                ));
            }
        }
    }
    child_names.sort_by_key(fs::DirEntry::file_name);

    for entry in child_names {
        let name = entry.file_name();
        if should_skip_dir(relative, &name, skip_root_target) {
            continue;
        }
        let child_rel = if relative.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            relative.join(&name)
        };
        let file_type = match entry.file_type() {
            Ok(kind) => kind,
            Err(error) => {
                issues.push(ManifestIssue::new(
                    child_rel,
                    ManifestIssueKind::Discovery,
                    error.to_string(),
                ));
                continue;
            }
        };
        if file_type.is_symlink() {
            if let Some(rel_str) = path_to_slash(&child_rel) {
                symlinks.push(rel_str);
            }
            continue;
        }
        if !file_type.is_dir() {
            continue;
        }
        if let Some(rel_str) = path_to_slash(&child_rel) {
            dirs.push(rel_str);
        }
        walk_directories(
            canonical_root,
            &child_rel,
            skip_root_target,
            dirs,
            symlinks,
            issues,
        );
    }
}

fn check_no_symlink_components(canonical_root: &Path, relative: &Path) -> io::Result<()> {
    let mut current = canonical_root.to_path_buf();
    for component in relative.components() {
        current.push(component);
        let meta = fs::symlink_metadata(&current)?;
        if meta.file_type().is_symlink() {
            return Err(io::Error::other(
                "workspace member path traverses a symbolic link",
            ));
        }
        if !meta.is_dir() {
            return Err(io::Error::other("workspace member path is not a directory"));
        }
    }
    Ok(())
}

fn clean_relative_path(pattern: &str) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for component in Path::new(pattern).components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => out.push(part),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

fn normalize_pattern(raw: &str) -> String {
    let mut normalized = raw.replace('\\', "/");
    while let Some(stripped) = normalized.strip_prefix("./") {
        normalized = stripped.to_owned();
    }
    while normalized.len() > 1 && normalized.ends_with('/') {
        normalized.pop();
    }
    normalized
}

fn is_glob(pattern: &str) -> bool {
    path_glob::is_glob(pattern)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GlobSymlinkMatch {
    NoMatch,
    Excluded,
    UnexcludedTerminal,
    UnexcludedPrefix,
}

fn classify_glob_symlink(pattern: &str, sym_str: &str, excludes: &[String]) -> GlobSymlinkMatch {
    let terminal_matches = matches_member_pattern(pattern, sym_str);
    if terminal_matches && !is_excluded(sym_str, excludes) {
        return GlobSymlinkMatch::UnexcludedTerminal;
    }
    match path_glob::match_viable_prefix(pattern, sym_str, excludes) {
        path_glob::PrefixMatch::HasUnexcluded => GlobSymlinkMatch::UnexcludedPrefix,
        path_glob::PrefixMatch::AllExcluded => GlobSymlinkMatch::Excluded,
        path_glob::PrefixMatch::NoMatch => {
            if terminal_matches {
                GlobSymlinkMatch::Excluded
            } else {
                GlobSymlinkMatch::NoMatch
            }
        }
    }
}

fn matches_member_pattern(pattern: &str, dir: &str) -> bool {
    if pattern.contains("**") {
        path_glob::recursive_glob(pattern, dir)
    } else {
        path_glob::glob(pattern, dir)
    }
}

fn is_excluded(dir: &str, excludes: &[String]) -> bool {
    excludes.iter().any(|pattern| {
        if is_glob(pattern) {
            matches_member_pattern(pattern, dir)
        } else {
            dir == pattern || dir.starts_with(&format!("{pattern}/"))
        }
    })
}

fn should_skip_dir(parent_relative: &Path, name: &OsStr, skip_root_target: bool) -> bool {
    if name == OsStr::new(GIT_DIR) {
        return true;
    }
    skip_root_target && parent_relative.as_os_str().is_empty() && name == OsStr::new(TARGET_DIR)
}

fn glob_patterns_may_match_root_target(patterns: &[String]) -> bool {
    patterns.iter().any(|pattern| {
        let first = pattern.split('/').next().unwrap_or("");
        first == "**" || path_glob::glob(first, TARGET_DIR)
    })
}

fn path_to_slash(path: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_str()?),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(parts.join("/"))
}
