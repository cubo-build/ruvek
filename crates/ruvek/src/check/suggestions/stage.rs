// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Disposable workspace staging for suggestion validation with RAII cleanup.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::SuggestionError;

/// Exclusive disposable copy of a workspace that always cleans itself up on [`Drop`].
#[derive(Debug)]
pub(super) struct StagingDir {
    root: PathBuf,
}

impl StagingDir {
    /// Root path of the staged disposable copy.
    pub(super) fn path(&self) -> &Path {
        &self.root
    }

    /// Default disposable `target/` path inside this staging copy.
    pub(super) fn default_target_dir(&self) -> PathBuf {
        self.root.join(".ruvek-stage-target")
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Create a disposable copy of `workspace_root` (skipping `.git`, `target`, and symlinks)
/// and write `proposed_bytes` to `target_rel` inside the staged copy.
///
/// Refuses any `stage_parent` located inside (or equal to) `workspace_root` to prevent
/// recursive self-copying or polluting the workspace under inspection.
pub(super) fn create_staging_copy(
    workspace_root: &Path,
    stage_parent: Option<&Path>,
    target_rel: &Path,
    proposed_bytes: &[u8],
) -> Result<StagingDir, SuggestionError> {
    static NEXT_STAGE: AtomicUsize = AtomicUsize::new(0);

    let canonical_root = fs::canonicalize(workspace_root).map_err(|error| SuggestionError::Io {
        path: Some(workspace_root.to_path_buf()),
        message: format!("could not resolve workspace root for staging: {error}"),
    })?;

    let parent = match stage_parent {
        Some(path) => {
            if path_is_within_or_equal(path, &canonical_root)? {
                return Err(SuggestionError::UnauthorizedSource {
                    path: path.to_path_buf(),
                    reason: "disposable staging parent directory must be outside workspace root"
                        .to_owned(),
                });
            }
            fs::create_dir_all(path).map_err(|error| SuggestionError::Io {
                path: Some(path.to_path_buf()),
                message: format!("could not create staging parent directory: {error}"),
            })?;
            let canonical_parent = fs::canonicalize(path).map_err(|error| SuggestionError::Io {
                path: Some(path.to_path_buf()),
                message: format!("could not canonicalize staging parent directory: {error}"),
            })?;
            if canonical_parent.starts_with(&canonical_root) {
                return Err(SuggestionError::UnauthorizedSource {
                    path: canonical_parent,
                    reason: "disposable staging parent directory must be outside workspace root"
                        .to_owned(),
                });
            }
            canonical_parent
        }
        None => {
            let temp =
                fs::canonicalize(std::env::temp_dir()).map_err(|error| SuggestionError::Io {
                    path: None,
                    message: format!("could not resolve system temp directory: {error}"),
                })?;
            if temp.starts_with(&canonical_root) {
                return Err(SuggestionError::UnauthorizedSource {
                    path: temp,
                    reason: "system temp directory is inside workspace root".to_owned(),
                });
            }
            temp
        }
    };

    let stage_root = loop {
        let candidate = parent.join(format!(
            "ruvek-suggest-stage-{}-{}",
            std::process::id(),
            NEXT_STAGE.fetch_add(1, Ordering::Relaxed)
        ));
        match fs::create_dir(&candidate) {
            Ok(()) => break candidate,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(SuggestionError::Io {
                    path: Some(candidate),
                    message: format!("could not create staging directory: {error}"),
                });
            }
        }
    };

    let staging = StagingDir { root: stage_root };
    copy_workspace_tree(&canonical_root, staging.path(), staging.path())?;

    let staged_target = staging.path().join(target_rel);
    if let Some(target_parent) = staged_target.parent() {
        fs::create_dir_all(target_parent).map_err(|error| SuggestionError::Io {
            path: Some(target_rel.to_path_buf()),
            message: format!("could not create staged parent directory: {error}"),
        })?;
    }
    fs::write(&staged_target, proposed_bytes).map_err(|error| SuggestionError::Io {
        path: Some(target_rel.to_path_buf()),
        message: format!("could not write staged candidate source: {error}"),
    })?;

    Ok(staging)
}

fn path_is_within_or_equal(
    candidate: &Path,
    canonical_root: &Path,
) -> Result<bool, SuggestionError> {
    if let Ok(canonical) = fs::canonicalize(candidate) {
        return Ok(canonical.starts_with(canonical_root));
    }
    // Walk up to the nearest existing ancestor so non-existent nested paths inside
    // workspace_root are rejected BEFORE `create_dir_all` creates anything there.
    let mut probe = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| SuggestionError::Io {
                path: Some(candidate.to_path_buf()),
                message: format!("could not resolve current directory: {error}"),
            })?
            .join(candidate)
    };
    let mut tail = Vec::new();
    while !probe.exists() {
        let Some(name) = probe.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        if !probe.pop() {
            break;
        }
    }
    if let Ok(mut resolved) = fs::canonicalize(&probe) {
        for part in tail.into_iter().rev() {
            resolved.push(part);
        }
        return Ok(resolved.starts_with(canonical_root));
    }
    Ok(false)
}

fn copy_workspace_tree(src: &Path, dst: &Path, skip_dir: &Path) -> Result<(), SuggestionError> {
    let entries = fs::read_dir(src).map_err(|error| SuggestionError::Io {
        path: Some(src.to_path_buf()),
        message: format!("could not read directory while staging: {error}"),
    })?;

    for entry in entries {
        let entry = entry.map_err(|error| SuggestionError::Io {
            path: Some(src.to_path_buf()),
            message: format!("could not read directory entry while staging: {error}"),
        })?;
        let name = entry.file_name();
        if name == ".git" || name == "target" {
            continue;
        }
        let file_type = entry.file_type().map_err(|error| SuggestionError::Io {
            path: Some(entry.path()),
            message: format!("could not inspect entry type while staging: {error}"),
        })?;
        if file_type.is_symlink() {
            continue;
        }
        let src_path = entry.path();
        if src_path == skip_dir
            || fs::canonicalize(&src_path).is_ok_and(|canonical| canonical == skip_dir)
        {
            continue;
        }
        let dst_path = dst.join(&name);
        if file_type.is_dir() {
            fs::create_dir_all(&dst_path).map_err(|error| SuggestionError::Io {
                path: Some(dst_path.clone()),
                message: format!("could not create staged subdirectory: {error}"),
            })?;
            copy_workspace_tree(&src_path, &dst_path, skip_dir)?;
        } else if file_type.is_file() {
            fs::copy(&src_path, &dst_path).map_err(|error| SuggestionError::Io {
                path: Some(src_path),
                message: format!("could not copy file into staging copy: {error}"),
            })?;
        }
    }
    Ok(())
}
