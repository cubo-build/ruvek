// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

mod glob;
mod ignore;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use self::ignore::Ignore;
use super::{CheckErrorKind, CheckReport};

const EXCLUDED: &[&str] = &[".git", "target", "fixtures", "testdata", "test-data"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DiscoveredFile {
    pub(super) disk_path: PathBuf,
    pub(super) display_path: PathBuf,
}

#[derive(Debug, Default)]
pub(super) struct Discovery {
    pub(super) files: Vec<DiscoveredFile>,
    #[cfg(test)]
    pub(super) excluded_paths: Vec<PathBuf>,
    #[cfg(test)]
    pub(super) skipped_symlinks: Vec<PathBuf>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScopeMode {
    SingleRoot,
    MultiRoot,
}

impl ScopeMode {
    fn root_path(self, requested: &Path) -> &Path {
        match self {
            Self::SingleRoot => Path::new("."),
            Self::MultiRoot => requested,
        }
    }
}

struct ValidRoot<'a> {
    requested: &'a Path,
    canonical: PathBuf,
    ignore_base: PathBuf,
    ignore_layers: Vec<Ignore>,
}

pub(super) fn discover_single_root(root: &Path, report: &mut CheckReport) -> Discovery {
    discover_roots_in_workspace(
        None,
        std::slice::from_ref(&root),
        ScopeMode::SingleRoot,
        report,
    )
}

pub(super) fn discover_roots(roots: &[PathBuf], report: &mut CheckReport) -> Discovery {
    discover_roots_in_workspace(None, roots, ScopeMode::MultiRoot, report)
}

fn discover_roots_in_workspace<P: AsRef<Path>>(
    workspace: Option<&Path>,
    roots: &[P],
    mode: ScopeMode,
    report: &mut CheckReport,
) -> Discovery {
    let mut discovery = Discovery::default();
    if roots.is_empty() {
        report.record(
            Path::new("."),
            None,
            Some(CheckErrorKind::Discovery),
            "no source roots were requested",
        );
        return discovery;
    }

    let canonical_workspace = match workspace {
        Some(path) => match path.canonicalize() {
            Ok(canonical) => Some(canonical),
            Err(error) => {
                report.record(
                    mode.root_path(path),
                    None,
                    Some(CheckErrorKind::Discovery),
                    error.to_string(),
                );
                return discovery;
            }
        },
        None => None,
    };

    let mut valid_roots = Vec::new();
    for root in roots {
        let root = root.as_ref();
        match validate_root(root, canonical_workspace.as_deref()) {
            Ok(valid) => valid_roots.push(valid),
            Err(error) => {
                report.record(
                    mode.root_path(root),
                    None,
                    Some(CheckErrorKind::Discovery),
                    error.to_string(),
                );
            }
        }
    }

    let display_base = common_ancestor(valid_roots.iter().map(|root| root.canonical.as_path()));
    let mut state = WalkState {
        mode,
        display_base: display_base.as_deref(),
        files: BTreeMap::new(),
        visited_dirs: BTreeSet::new(),
        failed_dirs: BTreeSet::new(),
        #[cfg(test)]
        discovery: &mut discovery,
        report,
    };

    for valid_root in &mut valid_roots {
        state.walk_root(valid_root);
    }

    let files = state.files;
    let failed_dirs = state.failed_dirs;
    let mut reported_empty = BTreeSet::new();
    for valid_root in &valid_roots {
        let has_files = files
            .keys()
            .any(|path| path.starts_with(&valid_root.canonical));
        let has_error = failed_dirs
            .iter()
            .any(|path| path.starts_with(&valid_root.canonical));
        if !has_files && !has_error && reported_empty.insert(valid_root.canonical.as_path()) {
            report.record(
                mode.root_path(valid_root.requested),
                None,
                Some(CheckErrorKind::Empty),
                "no Rust source files were selected",
            );
        }
    }

    let mut discovered: Vec<DiscoveredFile> = files
        .into_iter()
        .map(|(disk_path, display_path)| DiscoveredFile {
            disk_path,
            display_path,
        })
        .collect();
    discovered.sort_by(|left, right| {
        left.display_path
            .cmp(&right.display_path)
            .then_with(|| left.disk_path.cmp(&right.disk_path))
    });
    discovery.files = discovered;
    #[cfg(test)]
    {
        discovery.excluded_paths.sort();
        discovery.skipped_symlinks.sort();
    }
    discovery
}

struct WalkState<'a> {
    mode: ScopeMode,
    display_base: Option<&'a Path>,
    files: BTreeMap<PathBuf, PathBuf>,
    visited_dirs: BTreeSet<PathBuf>,
    failed_dirs: BTreeSet<PathBuf>,
    #[cfg(test)]
    discovery: &'a mut Discovery,
    report: &'a mut CheckReport,
}

impl WalkState<'_> {
    fn record_error(&mut self, canonical_dir: &Path, display_path: &Path, message: String) {
        self.failed_dirs.insert(canonical_dir.to_path_buf());
        self.report
            .record(display_path, None, Some(CheckErrorKind::Discovery), message);
    }

    fn walk_root(&mut self, valid_root: &mut ValidRoot<'_>) {
        let git_prefix = valid_root
            .canonical
            .strip_prefix(&valid_root.ignore_base)
            .unwrap_or(Path::new(""))
            .to_path_buf();
        let mut layers = std::mem::take(&mut valid_root.ignore_layers);
        let mut pending = vec![PathBuf::new()];

        while let Some(directory) = pending.pop() {
            let canonical_dir = if directory.as_os_str().is_empty() {
                valid_root.canonical.clone()
            } else {
                valid_root.canonical.join(&directory)
            };
            if !self.visited_dirs.insert(canonical_dir.clone()) {
                continue;
            }
            let display_dir = if directory.as_os_str().is_empty() {
                self.mode.root_path(valid_root.requested).to_path_buf()
            } else {
                relative_display(self.display_base, &canonical_dir)
            };
            let entries = match fs::read_dir(&canonical_dir) {
                Ok(entries) => entries,
                Err(error) => {
                    self.record_error(&canonical_dir, &display_dir, error.to_string());
                    continue;
                }
            };

            let git_dir = if directory.as_os_str().is_empty() {
                git_prefix.clone()
            } else {
                git_prefix.join(&directory)
            };
            while layers.last().is_some_and(|layer| !layer.contains(&git_dir)) {
                layers.pop();
            }
            match Ignore::load(&canonical_dir, &git_dir) {
                Ok(Some(layer)) => layers.push(layer),
                Ok(None) => {}
                Err(error) => {
                    let ignore_display =
                        relative_display(self.display_base, &canonical_dir.join(".gitignore"));
                    self.record_error(&canonical_dir, &ignore_display, error.to_string());
                }
            }

            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(error) => {
                        self.record_error(&canonical_dir, &display_dir, error.to_string());
                        continue;
                    }
                };
                let name = entry.file_name();
                let rel_path = directory.join(&name);
                let canonical_entry = canonical_dir.join(&name);
                let display_entry = relative_display(self.display_base, &canonical_entry);

                if excluded(&name) {
                    #[cfg(test)]
                    self.discovery.excluded_paths.push(display_entry);
                    continue;
                }

                let kind = match entry.file_type() {
                    Ok(kind) => kind,
                    Err(error) => {
                        self.record_error(&canonical_dir, &display_entry, error.to_string());
                        continue;
                    }
                };
                if kind.is_symlink() {
                    #[cfg(test)]
                    self.discovery.skipped_symlinks.push(display_entry);
                    continue;
                }
                let entry_git_path = git_prefix.join(&rel_path);
                if Ignore::excluded(&layers, &entry_git_path, kind.is_dir()) {
                    #[cfg(test)]
                    self.discovery.excluded_paths.push(display_entry);
                    continue;
                }
                if kind.is_dir() {
                    pending.push(rel_path);
                } else if rel_path.extension() == Some(OsStr::new("rs")) {
                    if kind.is_file() {
                        self.files.entry(canonical_entry).or_insert(display_entry);
                    } else {
                        self.report.record(
                            &display_entry,
                            None,
                            Some(CheckErrorKind::Read),
                            "expected a regular file",
                        );
                    }
                }
            }
        }
    }
}

fn validate_root<'a>(root: &'a Path, workspace: Option<&Path>) -> io::Result<ValidRoot<'a>> {
    if root.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "source root path is empty",
        ));
    }
    let ancestors: Vec<_> = root.ancestors().collect();
    for path in ancestors
        .into_iter()
        .rev()
        .filter(|path| !path.as_os_str().is_empty())
    {
        if !fs::symlink_metadata(path)?.is_dir() {
            return Err(io::Error::other(
                "expected a directory without symbolic links",
            ));
        }
    }
    let canonical = root.canonicalize()?;
    if let Some(boundary) = workspace {
        if !canonical.starts_with(boundary) {
            return Err(io::Error::other("directory escapes the workspace boundary"));
        }
    } else if root.is_relative()
        && let Ok(cwd) = std::env::current_dir().and_then(|dir| dir.canonicalize())
        && !canonical.starts_with(&cwd)
    {
        return Err(io::Error::other("directory escapes the workspace boundary"));
    }
    if canonical
        .components()
        .any(|part| excluded(part.as_os_str()))
        || root.components().any(|part| excluded(part.as_os_str()))
    {
        return Err(io::Error::other("directory is outside the source scope"));
    }
    let (ignore_base, ignore_layers) = load_ancestor_ignores(&canonical, workspace)?;
    Ok(ValidRoot {
        requested: root,
        canonical,
        ignore_base,
        ignore_layers,
    })
}

fn load_ancestor_ignores(
    canonical: &Path,
    workspace: Option<&Path>,
) -> io::Result<(PathBuf, Vec<Ignore>)> {
    let boundary = ignore_boundary(canonical, workspace);
    let Ok(prefix) = canonical.strip_prefix(&boundary) else {
        return Ok((canonical.to_path_buf(), Vec::new()));
    };
    let mut layers = Vec::new();
    let ancestors: Vec<_> = prefix.ancestors().collect();
    for pair in ancestors.windows(2).rev() {
        let [child, parent] = pair else { continue };
        let location = if parent.as_os_str().is_empty() {
            boundary.clone()
        } else {
            boundary.join(parent)
        };
        match Ignore::load(&location, parent) {
            Ok(Some(layer)) => layers.push(layer),
            Ok(None) => {}
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {}
            Err(error) => return Err(error),
        }
        if Ignore::excluded(&layers, child, true) {
            return Err(io::Error::other("directory is ignored by .gitignore"));
        }
    }
    Ok((boundary, layers))
}

fn ignore_boundary(canonical: &Path, workspace: Option<&Path>) -> PathBuf {
    for dir in canonical.ancestors() {
        if fs::symlink_metadata(dir.join(".git")).is_ok() {
            return dir.to_path_buf();
        }
        if workspace.is_some_and(|boundary| dir == boundary) {
            return dir.to_path_buf();
        }
    }
    if let Some(boundary) = workspace
        && canonical.starts_with(boundary)
    {
        return boundary.to_path_buf();
    }
    canonical
        .ancestors()
        .last()
        .map_or_else(|| canonical.to_path_buf(), Path::to_path_buf)
}

fn common_ancestor<'a>(paths: impl IntoIterator<Item = &'a Path>) -> Option<PathBuf> {
    let mut iter = paths.into_iter();
    let first = iter.next()?;
    let mut prefix: Vec<Component<'_>> = first.components().collect();
    for path in iter {
        let mut shared = 0;
        for (left, right) in prefix.iter().zip(path.components()) {
            if left == &right {
                shared += 1;
            } else {
                break;
            }
        }
        prefix.truncate(shared);
        if prefix.is_empty() {
            return None;
        }
    }
    let result: PathBuf = prefix.into_iter().collect();
    if result.as_os_str().is_empty() {
        None
    } else {
        Some(result)
    }
}

fn relative_display(display_base: Option<&Path>, canonical: &Path) -> PathBuf {
    display_base
        .and_then(|base| canonical.strip_prefix(base).ok())
        .filter(|path| !path.as_os_str().is_empty())
        .map_or_else(|| canonical.to_path_buf(), Path::to_path_buf)
}

fn excluded(name: &OsStr) -> bool {
    EXCLUDED.iter().any(|part| name == OsStr::new(part))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::CheckOutcome;

    struct TempTree(PathBuf);

    impl TempTree {
        fn new(label: &str) -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};

            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let temp = std::env::temp_dir().canonicalize().unwrap();
            loop {
                let path = temp.join(format!(
                    "ruvek-sources-{label}-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                match fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => panic!("could not create temp tree: {error}"),
                }
            }
        }

        fn write(&self, relative: &str, content: &str) {
            let path = self.0.join(relative);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, content).unwrap();
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn tracks_exclusions_separately_from_discovery_errors() {
        let tree = TempTree::new("exclusions");
        tree.write(".gitignore", "ignored/\n*.gen.rs\n!keep.gen.rs\n");
        tree.write("src/lib.rs", "fn clean() {}\n");
        tree.write("src/skip.gen.rs", "fn broken(\n");
        tree.write("src/keep.gen.rs", "fn clean() {}\n");
        tree.write("ignored/hidden.rs", "fn broken(\n");
        tree.write("target/generated.rs", "fn broken(\n");

        let mut report = CheckReport::new();
        let discovery = discover_roots(std::slice::from_ref(&tree.0), &mut report);
        assert_eq!(report.coverage().discovery_errors(), 0);
        assert!(report.diagnostics().is_empty());
        let selected: Vec<_> = discovery
            .files
            .iter()
            .map(|file| file.display_path.clone())
            .collect();
        assert_eq!(
            selected,
            [
                Path::new("src").join("keep.gen.rs"),
                Path::new("src").join("lib.rs"),
            ]
        );
        assert!(discovery.excluded_paths.contains(&PathBuf::from("ignored")));
        assert!(discovery.excluded_paths.contains(&PathBuf::from("target")));
        assert!(
            discovery
                .excluded_paths
                .contains(&Path::new("src").join("skip.gen.rs"))
        );
        assert!(discovery.skipped_symlinks.is_empty());
    }

    #[test]
    fn rejects_root_escaping_workspace_boundary() {
        let workspace = TempTree::new("ws");
        let outside = TempTree::new("outside");
        outside.write("lib.rs", "fn clean() {}\n");

        let mut report = CheckReport::new();
        let discovery = discover_roots_in_workspace(
            Some(workspace.0.as_path()),
            std::slice::from_ref(&outside.0),
            ScopeMode::MultiRoot,
            &mut report,
        );
        assert!(discovery.files.is_empty());
        assert_eq!(report.coverage().discovery_errors(), 1);
        assert_eq!(report.outcome(), CheckOutcome::Incomplete);
        assert_eq!(report.diagnostics().len(), 1);
        assert_eq!(
            report.diagnostics()[0].location().path(),
            outside.0.as_path()
        );
        assert_eq!(
            report.diagnostics()[0].error_kind(),
            Some(CheckErrorKind::Discovery)
        );
        assert!(
            report.diagnostics()[0]
                .message()
                .contains("escapes the workspace boundary")
        );
    }

    #[test]
    fn rejects_empty_root_list() {
        let mut report = CheckReport::new();
        let discovery = discover_roots(&[], &mut report);
        assert!(discovery.files.is_empty());
        assert_eq!(report.coverage().discovery_errors(), 1);
        assert_eq!(report.outcome(), CheckOutcome::Incomplete);
        assert_eq!(report.diagnostics()[0].location().path(), Path::new("."));
        assert_eq!(
            report.diagnostics()[0].error_kind(),
            Some(CheckErrorKind::Discovery)
        );
        assert!(
            report.diagnostics()[0]
                .message()
                .contains("no source roots were requested")
        );
    }
}
