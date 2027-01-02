use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Normalized I/O error classification for unreadable directory evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WalkErrorKind {
    PermissionDenied,
    NotFound,
    Other,
}

impl WalkErrorKind {
    pub fn from_io(kind: ErrorKind) -> Self {
        match kind {
            ErrorKind::PermissionDenied => Self::PermissionDenied,
            ErrorKind::NotFound => Self::NotFound,
            _ => Self::Other,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PermissionDenied => "permission_denied",
            Self::NotFound => "not_found",
            Self::Other => "other",
        }
    }
}

/// Explicit incomplete-coverage gap encountered while traversing the fixture tree.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum CoverageGap {
    UnreadableDirectory {
        path: PathBuf,
        error_kind: WalkErrorKind,
    },
    UnreadableEntry {
        directory: PathBuf,
        error_kind: WalkErrorKind,
    },
}

/// Deterministic snapshot of files grouped by repository-relative directory.
#[derive(Debug, Clone, Default)]
pub struct WalkResult {
    pub directories: BTreeMap<PathBuf, Vec<PathBuf>>,
    pub coverage_gaps: Vec<CoverageGap>,
    pub dirs_visited: usize,
    pub files_visited: usize,
}

/// Walk `root` deterministically.
///
/// When `skip_dirs` is non-empty, directories whose file name matches an entry
/// in `skip_dirs` are pruned before descending (modeling legacy naive skipping).
/// When `record_gaps` is false, unreadable directories are silently skipped
/// (modeling fail-open control behavior); when true, every unreadable directory
/// is recorded in `coverage_gaps`.
pub fn walk_tree(root: &Path, skip_dirs: &[String], record_gaps: bool) -> WalkResult {
    let mut result = WalkResult::default();
    walk_dir(root, Path::new(""), skip_dirs, record_gaps, &mut result);
    for files in result.directories.values_mut() {
        files.sort();
    }
    result.coverage_gaps.sort();
    result
}

fn walk_dir(
    root: &Path,
    rel_dir: &Path,
    skip_dirs: &[String],
    record_gaps: bool,
    out: &mut WalkResult,
) {
    let abs_dir = if rel_dir.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel_dir)
    };
    out.dirs_visited += 1;

    let read_dir = match fs::read_dir(&abs_dir) {
        Ok(entries) => entries,
        Err(err) => {
            if record_gaps {
                out.coverage_gaps.push(CoverageGap::UnreadableDirectory {
                    path: display_dir(rel_dir),
                    error_kind: WalkErrorKind::from_io(err.kind()),
                });
            }
            return;
        }
    };

    let mut subdirs = Vec::new();
    let mut files = Vec::new();

    for entry_res in read_dir {
        let entry = match entry_res {
            Ok(entry) => entry,
            Err(err) => {
                if record_gaps {
                    out.coverage_gaps.push(CoverageGap::UnreadableEntry {
                        directory: display_dir(rel_dir),
                        error_kind: WalkErrorKind::from_io(err.kind()),
                    });
                }
                continue;
            }
        };

        let file_name = entry.file_name();
        let rel_path = if rel_dir.as_os_str().is_empty() {
            PathBuf::from(&file_name)
        } else {
            rel_dir.join(&file_name)
        };

        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(err) => {
                if record_gaps {
                    out.coverage_gaps.push(CoverageGap::UnreadableEntry {
                        directory: display_dir(rel_dir),
                        error_kind: WalkErrorKind::from_io(err.kind()),
                    });
                }
                continue;
            }
        };

        if file_type.is_dir() {
            let name_str = file_name.to_string_lossy();
            if skip_dirs.iter().any(|skip| skip == name_str.as_ref()) {
                continue;
            }
            subdirs.push(rel_path);
        } else if file_type.is_file() {
            out.files_visited += 1;
            files.push(rel_path);
        }
    }

    subdirs.sort();
    if !files.is_empty() {
        out.directories
            .entry(display_dir(rel_dir))
            .or_default()
            .extend(files);
    }

    for subdir in subdirs {
        walk_dir(root, &subdir, skip_dirs, record_gaps, out);
    }
}

fn display_dir(rel_dir: &Path) -> PathBuf {
    if rel_dir.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        rel_dir.to_path_buf()
    }
}
