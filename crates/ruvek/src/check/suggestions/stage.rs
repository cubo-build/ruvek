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
            fs::create_dir_all(path).map_err(|error| SuggestionError::Io {
                path: Some(path.to_path_buf()),
                message: format!("could not create staging parent directory: {error}"),
            })?;
            fs::canonicalize(path).map_err(|error| SuggestionError::Io {
                path: Some(path.to_path_buf()),
                message: format!("could not canonicalize staging parent directory: {error}"),
            })?
        }
        None => fs::canonicalize(std::env::temp_dir()).map_err(|error| SuggestionError::Io {
            path: None,
            message: format!("could not resolve system temp directory: {error}"),
        })?,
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
    copy_workspace_tree(&canonical_root, staging.path())?;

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

fn copy_workspace_tree(src: &Path, dst: &Path) -> Result<(), SuggestionError> {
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
        let dst_path = dst.join(&name);
        if file_type.is_dir() {
            fs::create_dir_all(&dst_path).map_err(|error| SuggestionError::Io {
                path: Some(dst_path.clone()),
                message: format!("could not create staged subdirectory: {error}"),
            })?;
            copy_workspace_tree(&src_path, &dst_path)?;
        } else if file_type.is_file() {
            fs::copy(&src_path, &dst_path).map_err(|error| SuggestionError::Io {
                path: Some(src_path),
                message: format!("could not copy file into staging copy: {error}"),
            })?;
        }
    }
    Ok(())
}
