// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use super::{CheckErrorKind, CheckReport};

const EXCLUDED: &[&str] = &[".git", "target", "fixtures", "testdata", "test-data"];

pub(super) fn discover(root: &Path, report: &mut CheckReport) -> Vec<PathBuf> {
    if let Err(error) = validate_root(root) {
        report.record(
            Path::new("."),
            None,
            Some(CheckErrorKind::Discovery),
            error.to_string(),
        );
        return Vec::new();
    }

    let mut pending = vec![PathBuf::from(".")];
    let mut files = Vec::new();
    while let Some(directory) = pending.pop() {
        let entries = match fs::read_dir(root.join(&directory)) {
            Ok(entries) => entries,
            Err(error) => {
                report.record(
                    &directory,
                    None,
                    Some(CheckErrorKind::Discovery),
                    error.to_string(),
                );
                continue;
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    report.record(
                        &directory,
                        None,
                        Some(CheckErrorKind::Discovery),
                        error.to_string(),
                    );
                    continue;
                }
            };
            let name = entry.file_name();
            if excluded(&name) {
                continue;
            }
            let path = if directory == Path::new(".") {
                PathBuf::from(name)
            } else {
                directory.join(name)
            };
            match entry.file_type() {
                Ok(kind) if kind.is_symlink() => {}
                Ok(kind) if kind.is_dir() => pending.push(path),
                Ok(kind) if path.extension() == Some(OsStr::new("rs")) => {
                    if kind.is_file() {
                        files.push(path);
                    } else {
                        report.record(
                            &path,
                            None,
                            Some(CheckErrorKind::Read),
                            "expected a regular file",
                        );
                    }
                }
                Ok(_) => {}
                Err(error) => report.record(
                    &path,
                    None,
                    Some(CheckErrorKind::Discovery),
                    error.to_string(),
                ),
            }
        }
    }
    files.sort();
    files
}

pub(crate) fn collect_verifiable_sources(root: &Path) -> Option<(PathBuf, Vec<PathBuf>)> {
    if root.as_os_str().is_empty() {
        return None;
    }
    let root: PathBuf = root.components().collect();
    validate_root(&root).ok()?;
    let canonical_root = root.canonicalize().ok()?;

    let mut pending = vec![PathBuf::from(".")];
    let mut files = Vec::new();
    while let Some(directory) = pending.pop() {
        let entries = fs::read_dir(root.join(&directory)).ok()?;
        for entry in entries {
            let entry = entry.ok()?;
            let name = entry.file_name();
            if excluded(&name) {
                continue;
            }
            let path = if directory == Path::new(".") {
                PathBuf::from(name)
            } else {
                directory.join(name)
            };
            let kind = entry.file_type().ok()?;
            if kind.is_symlink() {
                continue;
            }
            if kind.is_dir() {
                pending.push(path);
            } else if path.extension() == Some(OsStr::new("rs")) {
                if kind.is_file() {
                    files.push(path);
                } else {
                    return None;
                }
            }
        }
    }
    files.sort();
    Some((canonical_root, files))
}

fn validate_root(root: &Path) -> std::io::Result<()> {
    let ancestors: Vec<_> = root.ancestors().collect();
    for path in ancestors
        .into_iter()
        .rev()
        .filter(|path| !path.as_os_str().is_empty())
    {
        if !fs::symlink_metadata(path)?.is_dir() {
            return Err(std::io::Error::other(
                "expected a directory without symbolic links",
            ));
        }
    }
    if root
        .canonicalize()?
        .components()
        .any(|part| excluded(part.as_os_str()))
        || root.components().any(|part| excluded(part.as_os_str()))
    {
        return Err(std::io::Error::other(
            "directory is outside the source scope",
        ));
    }
    Ok(())
}

fn excluded(name: &OsStr) -> bool {
    EXCLUDED.iter().any(|part| name == OsStr::new(part))
}
