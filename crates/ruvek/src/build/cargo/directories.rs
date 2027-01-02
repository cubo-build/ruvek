use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::build::process::{CancellationToken, ProcessPolicy};

use super::{Error, SupervisedPlanError, json};

pub(super) struct Workspace {
    pub(super) root: PathBuf,
    pub(super) target_dir: PathBuf,
}

impl Workspace {
    pub(super) fn discover(mut command: Command, args: &[&OsStr]) -> Result<Self, Error> {
        command
            .args(["metadata", "--no-deps", "--format-version", "1"])
            .args(args);
        let output = super::probe(command, "metadata")?;
        Self::parse_metadata(&output)
    }

    pub(super) fn discover_supervised(
        mut command: Command,
        args: &[&OsStr],
        policy: &ProcessPolicy,
        cancel: &CancellationToken,
    ) -> Result<Self, SupervisedPlanError> {
        command
            .args(["metadata", "--no-deps", "--format-version", "1"])
            .args(args);
        let output = super::probe_supervised(command, "metadata", policy, cancel)?;
        Self::parse_metadata(&output).map_err(SupervisedPlanError::Cargo)
    }

    fn parse_metadata(output: &[u8]) -> Result<Self, Error> {
        let data = std::str::from_utf8(output)
            .ok()
            .and_then(json::parse)
            .filter(|value| value.field("version").and_then(json::JsonValue::as_u64) == Some(1))
            .ok_or(Error::InvalidMetadata)?;
        let path = |name| {
            data.field(name)?
                .as_str()
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
        };
        Ok(Self {
            root: path("workspace_root").ok_or(Error::InvalidMetadata)?,
            target_dir: path("target_directory").ok_or(Error::InvalidMetadata)?,
        })
    }
}

pub(super) fn locate_manifest(mut command: Command) -> Result<PathBuf, Error> {
    command.arg("locate-project");
    let output = super::probe(command, "locate-project")?;
    parse_manifest_path(&output)
}

pub(super) fn locate_manifest_supervised(
    mut command: Command,
    policy: &ProcessPolicy,
    cancel: &CancellationToken,
) -> Result<PathBuf, SupervisedPlanError> {
    command.arg("locate-project");
    let output = super::probe_supervised(command, "locate-project", policy, cancel)?;
    parse_manifest_path(&output).map_err(SupervisedPlanError::Cargo)
}

fn parse_manifest_path(output: &[u8]) -> Result<PathBuf, Error> {
    let data = std::str::from_utf8(output).ok().and_then(json::parse);
    data.as_ref()
        .and_then(|data| data.field("root"))
        .and_then(json::JsonValue::as_str)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or(Error::InvalidMetadata)
}

pub(super) fn check_target_overrides(choices: &[(&str, PathBuf)]) -> Result<(), Error> {
    if let Some(((first, path), rest)) = choices.split_first() {
        let identity = path_identity(path);
        for (other, other_path) in rest {
            if !same_target(&identity, &path_identity(other_path)) {
                return Err(Error::ConflictingTarget(format!(
                    "{first} ({}) and {other} ({}) disagree; use one target directory",
                    path.display(),
                    other_path.display()
                )));
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn same_target(first: &Path, second: &Path) -> bool {
    first == second || super::windows::same_target(first, second)
}

#[cfg(not(windows))]
pub(super) fn same_target(first: &Path, second: &Path) -> bool {
    first == second
}

pub(super) fn path_identity(path: &Path) -> PathBuf {
    resolve_identity(path, 0)
}

fn resolve_identity(path: &Path, links: usize) -> PathBuf {
    const MAX_LINKS: usize = 40;

    // New targets may not exist yet. Resolve symlinks in the existing prefix.
    if let Ok(resolved) = fs::canonicalize(path) {
        return resolved;
    }
    if links < MAX_LINKS
        && let Ok(target) = fs::read_link(path)
    {
        let next = match path.parent() {
            Some(parent) => parent.join(target),
            None => target,
        };
        return resolve_identity(&next, links + 1);
    }
    let Some(parent) = path.parent() else {
        return path.to_path_buf();
    };
    let mut prefix = resolve_identity(parent, links);
    match path.components().next_back() {
        Some(std::path::Component::ParentDir) => {
            prefix.pop();
        }
        Some(std::path::Component::Normal(name)) => prefix.push(name),
        _ => {}
    }
    prefix
}
