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
pub(crate) struct DiscoveredFile {
    pub(crate) disk_path: PathBuf,
    pub(crate) display_path: PathBuf,
}

pub(crate) struct VerifiedRustSources {
    pub(crate) canonical_roots: Vec<PathBuf>,
    pub(crate) files: Vec<DiscoveredFile>,
}

#[derive(Debug, Default)]
pub(crate) struct Discovery {
    pub(super) canonical_roots: Vec<PathBuf>,
    pub(crate) files: Vec<DiscoveredFile>,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntryKind {
    Directory,
    Symlink,
    RegularFile,
    Other,
}

trait FsOps {
    fn read_dir(&mut self, path: &Path) -> io::Result<fs::ReadDir> {
        fs::read_dir(path)
    }

    fn read_ignore(&mut self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() => fs::read(path).map(Some),
            Ok(_) => Ok(None),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn entry_kind(&mut self, entry: &fs::DirEntry) -> io::Result<EntryKind> {
        let kind = entry.file_type()?;
        Ok(if kind.is_symlink() {
            EntryKind::Symlink
        } else if kind.is_dir() {
            EntryKind::Directory
        } else if kind.is_file() {
            EntryKind::RegularFile
        } else {
            EntryKind::Other
        })
    }
}

struct RealFs;

impl FsOps for RealFs {}

struct ValidRoot<'a> {
    requested: &'a Path,
    canonical: PathBuf,
    ignore_base: PathBuf,
    ignore_layers: Vec<Ignore>,
}

struct RepoScope {
    canonical_root: PathBuf,
    ignore_base: PathBuf,
    ignore_layers: Vec<Ignore>,
}

#[derive(Default)]
struct DirNode {
    has_direct_files: bool,
    has_direct_error: bool,
    has_direct_unreadable: bool,
    child_dirs: Vec<PathBuf>,
}

pub(crate) fn discover_single_root(root: &Path, report: &mut CheckReport) -> Discovery {
    discover_roots_in_workspace(
        None,
        std::slice::from_ref(&root),
        ScopeMode::SingleRoot,
        report,
    )
}

pub(crate) fn discover_single_root_with_report(root: &Path) -> (Discovery, CheckReport) {
    let mut report = CheckReport::new();
    let discovery = discover_single_root(root, &mut report);
    (discovery, report)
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
    let mut real_fs = RealFs;
    discover_roots_in_workspace_with(workspace, roots, mode, &mut real_fs, report)
}

fn discover_roots_in_workspace_with<P: AsRef<Path>, F: FsOps>(
    workspace: Option<&Path>,
    roots: &[P],
    mode: ScopeMode,
    io: &mut F,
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
        match validate_root(root, canonical_workspace.as_deref(), io) {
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

    discovery.canonical_roots = valid_roots
        .iter()
        .map(|root| root.canonical.clone())
        .collect();
    let root_labels = build_root_labels(&valid_roots, mode);
    let display_base = common_ancestor(valid_roots.iter().map(|root| root.canonical.as_path()));
    let mut state = WalkState {
        display_base: display_base.as_deref(),
        root_labels: &root_labels,
        files: BTreeMap::new(),
        visited_dirs: BTreeSet::new(),
        dir_nodes: BTreeMap::new(),
        io,
        #[cfg(test)]
        discovery: &mut discovery,
        report,
    };

    for valid_root in &mut valid_roots {
        state.walk_root(valid_root);
    }

    let files = state.files;
    let dir_nodes = state.dir_nodes;
    let mut reported_empty = BTreeSet::new();
    for valid_root in &valid_roots {
        if !reachable_has_activity(&valid_root.canonical, &dir_nodes)
            && reported_empty.insert(valid_root.canonical.as_path())
        {
            let label = root_labels
                .get(&valid_root.canonical)
                .map_or(mode.root_path(valid_root.requested), PathBuf::as_path);
            report.record(
                label,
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

fn build_root_labels(valid_roots: &[ValidRoot<'_>], mode: ScopeMode) -> BTreeMap<PathBuf, PathBuf> {
    let mut labels: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    for valid in valid_roots {
        let candidate = mode.root_path(valid.requested).to_path_buf();
        match labels.get_mut(&valid.canonical) {
            Some(existing) => {
                let candidate_len = candidate.as_os_str().len();
                let existing_len = existing.as_os_str().len();
                if candidate_len < existing_len
                    || (candidate_len == existing_len && candidate < *existing)
                {
                    *existing = candidate;
                }
            }
            None => {
                labels.insert(valid.canonical.clone(), candidate);
            }
        }
    }
    labels
}

fn reachable_has_activity(start: &Path, dir_nodes: &BTreeMap<PathBuf, DirNode>) -> bool {
    let mut stack = vec![start];
    let mut seen = BTreeSet::new();
    while let Some(dir) = stack.pop() {
        if !seen.insert(dir) {
            continue;
        }
        let Some(node) = dir_nodes.get(dir) else {
            continue;
        };
        if node.has_direct_files || node.has_direct_error || node.has_direct_unreadable {
            return true;
        }
        for child in &node.child_dirs {
            stack.push(child.as_path());
        }
    }
    false
}

struct WalkState<'a, F> {
    display_base: Option<&'a Path>,
    root_labels: &'a BTreeMap<PathBuf, PathBuf>,
    files: BTreeMap<PathBuf, PathBuf>,
    visited_dirs: BTreeSet<PathBuf>,
    dir_nodes: BTreeMap<PathBuf, DirNode>,
    io: &'a mut F,
    #[cfg(test)]
    discovery: &'a mut Discovery,
    report: &'a mut CheckReport,
}

impl<F: FsOps> WalkState<'_, F> {
    fn record_error(&mut self, canonical_dir: &Path, display_path: &Path, message: String) {
        self.dir_nodes
            .entry(canonical_dir.to_path_buf())
            .or_default()
            .has_direct_error = true;
        self.report
            .record(display_path, None, Some(CheckErrorKind::Discovery), message);
    }

    fn walk_root(&mut self, valid_root: &mut ValidRoot<'_>) {
        let mut scopes = vec![RepoScope {
            canonical_root: valid_root.canonical.clone(),
            ignore_base: valid_root.ignore_base.clone(),
            ignore_layers: std::mem::take(&mut valid_root.ignore_layers),
        }];

        while let Some(scope) = scopes.pop() {
            self.walk_repo_scope(scope, &mut scopes);
        }
    }

    fn walk_repo_scope(&mut self, scope: RepoScope, scopes: &mut Vec<RepoScope>) {
        let git_prefix = scope
            .canonical_root
            .strip_prefix(&scope.ignore_base)
            .unwrap_or(Path::new(""))
            .to_path_buf();
        let mut layers = scope.ignore_layers;
        let mut pending = vec![PathBuf::new()];

        while let Some(directory) = pending.pop() {
            let is_scope_root = directory.as_os_str().is_empty();
            let canonical_dir = if is_scope_root {
                scope.canonical_root.clone()
            } else {
                scope.canonical_root.join(&directory)
            };
            if !is_scope_root && has_git_boundary(&canonical_dir) {
                scopes.push(RepoScope {
                    canonical_root: canonical_dir.clone(),
                    ignore_base: canonical_dir,
                    ignore_layers: Vec::new(),
                });
                continue;
            }
            if !self.visited_dirs.insert(canonical_dir.clone()) {
                continue;
            }
            self.dir_nodes.entry(canonical_dir.clone()).or_default();
            let display_dir = self
                .root_labels
                .get(&canonical_dir)
                .cloned()
                .unwrap_or_else(|| relative_display(self.display_base, &canonical_dir));
            let entries = match self.io.read_dir(&canonical_dir) {
                Ok(entries) => entries,
                Err(error) => {
                    self.record_error(&canonical_dir, &display_dir, error.to_string());
                    continue;
                }
            };

            let git_dir = if is_scope_root {
                git_prefix.clone()
            } else {
                git_prefix.join(&directory)
            };
            while layers.last().is_some_and(|layer| !layer.contains(&git_dir)) {
                layers.pop();
            }
            match Ignore::load(&canonical_dir, &git_dir, |path| self.io.read_ignore(path)) {
                Ok(Some(layer)) => layers.push(layer),
                Ok(None) => {}
                Err(error) => {
                    let ignore_display =
                        relative_display(self.display_base, &canonical_dir.join(".gitignore"));
                    self.record_error(&canonical_dir, &ignore_display, error.to_string());
                    continue;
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

                let kind = match self.io.entry_kind(&entry) {
                    Ok(kind) => kind,
                    Err(error) => {
                        self.record_error(&canonical_dir, &display_entry, error.to_string());
                        continue;
                    }
                };
                if kind == EntryKind::Symlink {
                    #[cfg(test)]
                    self.discovery.skipped_symlinks.push(display_entry);
                    continue;
                }
                let entry_git_path = git_prefix.join(&rel_path);
                let is_dir = kind == EntryKind::Directory;
                if Ignore::excluded(&layers, &entry_git_path, is_dir) {
                    #[cfg(test)]
                    self.discovery.excluded_paths.push(display_entry);
                    continue;
                }
                if is_dir {
                    self.dir_nodes
                        .entry(canonical_dir.clone())
                        .or_default()
                        .child_dirs
                        .push(canonical_entry);
                    pending.push(rel_path);
                } else if rel_path.extension() == Some(OsStr::new("rs")) {
                    if kind == EntryKind::RegularFile {
                        self.dir_nodes
                            .entry(canonical_dir.clone())
                            .or_default()
                            .has_direct_files = true;
                        self.files.entry(canonical_entry).or_insert(display_entry);
                    } else {
                        self.dir_nodes
                            .entry(canonical_dir.clone())
                            .or_default()
                            .has_direct_unreadable = true;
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

pub(crate) fn validate_requested_root(root: &Path) -> io::Result<PathBuf> {
    let normalized: PathBuf = root.components().collect();
    let mut io = RealFs;
    validate_root(&normalized, None, &mut io).map(|valid| valid.canonical)
}

pub(crate) fn collect_verifiable_single_root(root: &Path) -> Option<VerifiedRustSources> {
    let normalized: PathBuf = root.components().collect();
    collect_verifiable_in_mode(std::slice::from_ref(&normalized), ScopeMode::SingleRoot)
}

pub(crate) fn collect_verifiable_roots<I, P>(roots: I) -> Option<VerifiedRustSources>
where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    let normalized: Vec<PathBuf> = roots
        .into_iter()
        .map(|root| root.as_ref().components().collect())
        .collect();
    collect_verifiable_in_mode(&normalized, ScopeMode::MultiRoot)
}

fn collect_verifiable_in_mode(
    normalized_roots: &[PathBuf],
    mode: ScopeMode,
) -> Option<VerifiedRustSources> {
    if normalized_roots.is_empty() {
        return None;
    }
    let mut io = RealFs;
    let mut canonical_roots = Vec::with_capacity(normalized_roots.len());
    for root in normalized_roots {
        let valid = validate_root(root, None, &mut io).ok()?;
        canonical_roots.push(valid.canonical);
    }

    let mut probe_report = CheckReport::new();
    let discovery =
        discover_roots_in_workspace_with(None, normalized_roots, mode, &mut io, &mut probe_report);
    if !probe_report.diagnostics().is_empty() {
        return None;
    }

    canonical_roots.sort();
    canonical_roots.dedup();
    Some(VerifiedRustSources {
        canonical_roots,
        files: discovery.files,
    })
}

fn validate_root<'a, F: FsOps>(
    root: &'a Path,
    workspace: Option<&Path>,
    io: &mut F,
) -> io::Result<ValidRoot<'a>> {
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
    let (ignore_base, ignore_layers) = load_ancestor_ignores(&canonical, workspace, io)?;
    Ok(ValidRoot {
        requested: root,
        canonical,
        ignore_base,
        ignore_layers,
    })
}

fn load_ancestor_ignores<F: FsOps>(
    canonical: &Path,
    workspace: Option<&Path>,
    io: &mut F,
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
        if let Some(layer) = Ignore::load(&location, parent, |path| io.read_ignore(path))? {
            layers.push(layer);
        }
        if Ignore::excluded(&layers, child, true) {
            return Err(io::Error::other("directory is ignored by .gitignore"));
        }
    }
    Ok((boundary, layers))
}

fn has_git_boundary(dir: &Path) -> bool {
    fs::symlink_metadata(dir.join(".git")).is_ok_and(|meta| !meta.file_type().is_symlink())
}

fn ignore_boundary(canonical: &Path, workspace: Option<&Path>) -> PathBuf {
    for dir in canonical.ancestors() {
        if has_git_boundary(dir) {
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

        fn mkdir(&self, relative: &str) -> PathBuf {
            let path = self.0.join(relative);
            fs::create_dir_all(&path).unwrap();
            path
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn render_pair(report: &CheckReport) -> (String, String) {
        let mut text = Vec::new();
        let mut json = Vec::new();
        report.write_text(&mut text).unwrap();
        report.write_json(&mut json).unwrap();
        (
            String::from_utf8(text).unwrap(),
            String::from_utf8(json).unwrap(),
        )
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

    #[test]
    fn nested_git_boundary_is_order_invariant_and_preserves_parent_exclusions() {
        let tree = TempTree::new("nested-git");
        tree.write("top.rs", "fn clean() {}\n");
        tree.write(".gitignore", "*.gen.rs\n");
        tree.write("other/legit.gen.rs", "fn broken(\n");
        tree.mkdir("sub/.git");
        tree.write(
            "sub/bad.gen.rs",
            "#[test] fn subject() { if ready() { assert!(ready()); } }\n",
        );

        let parent = tree.0.clone();
        let sub = tree.0.join("sub");
        let expected = [Path::new("sub").join("bad.gen.rs"), PathBuf::from("top.rs")];

        let mut forward_report = CheckReport::new();
        let forward_roots = [parent.clone(), sub.clone()];
        let forward = discover_roots(&forward_roots, &mut forward_report);
        assert!(forward_report.diagnostics().is_empty());
        let forward_paths: Vec<_> = forward
            .files
            .iter()
            .map(|file| file.display_path.clone())
            .collect();
        assert_eq!(forward_paths, expected);
        assert!(
            forward
                .excluded_paths
                .contains(&Path::new("other").join("legit.gen.rs"))
        );

        let mut reverse_report = CheckReport::new();
        let reverse_roots = [sub, parent];
        let reverse = discover_roots(&reverse_roots, &mut reverse_report);
        assert!(reverse_report.diagnostics().is_empty());
        let reverse_paths: Vec<_> = reverse
            .files
            .iter()
            .map(|file| file.display_path.clone())
            .collect();
        assert_eq!(reverse_paths, expected);
        assert_eq!(forward.files, reverse.files);
    }

    #[test]
    fn pruned_nested_git_child_does_not_mask_empty_parent_in_either_order() {
        let tree = TempTree::new("pruned-nested-git");
        let parent = tree.mkdir("parent");
        tree.write("parent/.gitignore", "/sub/\n");
        let sub = tree.mkdir("parent/sub");
        tree.mkdir("parent/sub/.git");
        tree.write("parent/sub/lib.rs", "fn clean() {}\n");

        let mut solo_parent_report = CheckReport::new();
        let solo_parent = discover_single_root(&parent, &mut solo_parent_report);
        assert!(solo_parent.files.is_empty());
        assert_eq!(solo_parent_report.outcome(), CheckOutcome::Incomplete);
        assert_eq!(
            solo_parent_report.diagnostics()[0].error_kind(),
            Some(CheckErrorKind::Empty)
        );

        let mut forward_report = CheckReport::new();
        let forward_roots = [parent.clone(), sub.clone()];
        let forward = discover_roots(&forward_roots, &mut forward_report);

        let mut reverse_report = CheckReport::new();
        let reverse_roots = [sub, parent.clone()];
        let reverse = discover_roots(&reverse_roots, &mut reverse_report);

        assert_eq!(forward.files, reverse.files);
        assert_eq!(forward.files.len(), 1);
        assert_eq!(
            forward.files[0].display_path,
            Path::new("sub").join("lib.rs")
        );
        assert_eq!(forward_report.diagnostics(), reverse_report.diagnostics());
        assert_eq!(render_pair(&forward_report), render_pair(&reverse_report));
        assert_eq!(forward_report.outcome(), CheckOutcome::Incomplete);
        assert_eq!(forward_report.diagnostics().len(), 1);
        assert_eq!(
            forward_report.diagnostics()[0].error_kind(),
            Some(CheckErrorKind::Empty)
        );
        assert_eq!(
            forward_report.diagnostics()[0].location().path(),
            parent.as_path()
        );
    }

    #[test]
    fn precomputed_root_labels_keep_unreadable_child_diagnostics_identical_across_orders() {
        struct DenyReadDir(PathBuf);

        impl FsOps for DenyReadDir {
            fn read_dir(&mut self, path: &Path) -> io::Result<fs::ReadDir> {
                if path == self.0 {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "permission denied listing directory",
                    ));
                }
                RealFs.read_dir(path)
            }
        }

        let tree = TempTree::new("unreadable-child-order");
        tree.write("top.rs", "fn clean() {}\n");
        let child = tree.mkdir("locked_child");
        tree.write("locked_child/lib.rs", "fn clean() {}\n");
        let denied_canonical = child.canonicalize().unwrap();

        let normal_child = {
            #[cfg(windows)]
            {
                child
                    .to_str()
                    .and_then(|text| text.strip_prefix(r"\\?\"))
                    .map_or(child.as_path(), Path::new)
            }
            #[cfg(not(windows))]
            {
                child.as_path()
            }
        };
        let child_alias = normal_child.join("..").join("locked_child");

        let mut forward_fs = DenyReadDir(denied_canonical.clone());
        let mut forward_report = CheckReport::new();
        let forward_roots = [tree.0.clone(), child.clone(), child_alias.clone()];
        let forward = discover_roots_in_workspace_with(
            None,
            &forward_roots,
            ScopeMode::MultiRoot,
            &mut forward_fs,
            &mut forward_report,
        );
        forward_report.sort_diagnostics();

        let mut reverse_fs = DenyReadDir(denied_canonical.clone());
        let mut reverse_report = CheckReport::new();
        let reverse_roots = [child_alias, child.clone(), tree.0.clone()];
        let reverse = discover_roots_in_workspace_with(
            None,
            &reverse_roots,
            ScopeMode::MultiRoot,
            &mut reverse_fs,
            &mut reverse_report,
        );
        reverse_report.sort_diagnostics();

        assert_eq!(forward.files, reverse.files);
        assert_eq!(forward.files.len(), 1);
        assert_eq!(forward.files[0].display_path, Path::new("top.rs"));
        assert_eq!(forward_report.outcome(), CheckOutcome::Incomplete);
        assert_eq!(forward_report.coverage().discovery_errors(), 1);
        assert_eq!(forward_report.diagnostics().len(), 1);
        assert_eq!(
            forward_report.diagnostics()[0].location().path(),
            child.as_path()
        );
        assert_eq!(
            forward_report.diagnostics()[0].error_kind(),
            Some(CheckErrorKind::Discovery)
        );
        assert_eq!(forward_report.diagnostics(), reverse_report.diagnostics());
        assert_eq!(render_pair(&forward_report), render_pair(&reverse_report));

        // When only the parent is requested, the unreadable child keeps its relative label.
        let mut parent_only_fs = DenyReadDir(denied_canonical);
        let mut parent_only_report = CheckReport::new();
        let parent_only = discover_roots_in_workspace_with(
            None,
            std::slice::from_ref(&tree.0),
            ScopeMode::SingleRoot,
            &mut parent_only_fs,
            &mut parent_only_report,
        );
        assert_eq!(parent_only.files.len(), 1);
        assert_eq!(parent_only_report.diagnostics().len(), 1);
        assert_eq!(
            parent_only_report.diagnostics()[0].location().path(),
            Path::new("locked_child")
        );
    }

    #[test]
    fn propagates_permission_denied_on_ancestor_gitignore_and_allows_absent_file() {
        struct DenyGitignore(PathBuf);

        impl FsOps for DenyGitignore {
            fn read_ignore(&mut self, path: &Path) -> io::Result<Option<Vec<u8>>> {
                if path == self.0 {
                    return Err(io::Error::from(io::ErrorKind::PermissionDenied));
                }
                RealFs.read_ignore(path)
            }
        }

        let locked_ws = TempTree::new("denied-ancestor-ignore");
        locked_ws.write(".gitignore", "/sub/\n");
        let locked_sub = locked_ws.mkdir("sub");
        locked_ws.write("sub/lib.rs", "fn clean() {}\n");

        let mut deny = DenyGitignore(locked_ws.0.canonicalize().unwrap().join(".gitignore"));
        let mut denied_report = CheckReport::new();
        let denied_discovery = discover_roots_in_workspace_with(
            Some(locked_ws.0.as_path()),
            std::slice::from_ref(&locked_sub),
            ScopeMode::SingleRoot,
            &mut deny,
            &mut denied_report,
        );
        assert!(denied_discovery.files.is_empty());
        assert_eq!(denied_report.outcome(), CheckOutcome::Incomplete);
        assert_eq!(denied_report.coverage().discovery_errors(), 1);
        assert_eq!(denied_report.coverage().selected(), 0);
        assert_eq!(denied_report.diagnostics().len(), 1);
        assert_eq!(
            denied_report.diagnostics()[0].location().path(),
            Path::new(".")
        );
        assert_eq!(
            denied_report.diagnostics()[0].error_kind(),
            Some(CheckErrorKind::Discovery)
        );

        // Absent ancestor .gitignore (NotFound) remains a clean discovery.
        let clean_ws = TempTree::new("absent-ancestor-ignore");
        let clean_sub = clean_ws.mkdir("sub");
        clean_ws.write("sub/lib.rs", "fn clean() {}\n");

        let mut clean_report = CheckReport::new();
        let clean_discovery = discover_roots_in_workspace_with(
            Some(clean_ws.0.as_path()),
            std::slice::from_ref(&clean_sub),
            ScopeMode::SingleRoot,
            &mut deny,
            &mut clean_report,
        );
        assert_eq!(clean_report.coverage().discovery_errors(), 0);
        assert!(clean_report.diagnostics().is_empty());
        assert_eq!(clean_discovery.files.len(), 1);
        assert_eq!(clean_discovery.files[0].display_path, Path::new("lib.rs"));
    }

    #[test]
    fn non_regular_rust_entry_records_read_error_without_empty_diagnostic() {
        struct SpecialFileFs(PathBuf);

        impl FsOps for SpecialFileFs {
            fn entry_kind(&mut self, entry: &fs::DirEntry) -> io::Result<EntryKind> {
                if entry.path() == self.0 {
                    return Ok(EntryKind::Other);
                }
                RealFs.entry_kind(entry)
            }
        }

        let fixture = TempTree::new("special-rs");
        let fifo_root = fixture.mkdir("fifo");
        fixture.write("fifo/x.rs", "");
        let empty_root = fixture.mkdir("empty");
        let special_path = fifo_root.canonicalize().unwrap().join("x.rs");

        // Single root containing only a special .rs file emits Read, never Empty, and never queues x.rs.
        let mut single_fs = SpecialFileFs(special_path.clone());
        let mut single_report = CheckReport::new();
        let single_discovery = discover_roots_in_workspace_with(
            None,
            std::slice::from_ref(&fifo_root),
            ScopeMode::SingleRoot,
            &mut single_fs,
            &mut single_report,
        );
        assert!(single_discovery.files.is_empty());
        assert_eq!(single_report.outcome(), CheckOutcome::Incomplete);
        assert_eq!(single_report.coverage().selected(), 1);
        assert_eq!(single_report.coverage().read_errors(), 1);
        assert_eq!(single_report.coverage().examined(), 0);
        assert_eq!(single_report.coverage().discovery_errors(), 0);
        assert_eq!(single_report.diagnostics().len(), 1);
        assert_eq!(
            single_report.diagnostics()[0].error_kind(),
            Some(CheckErrorKind::Read)
        );
        assert_eq!(
            single_report.diagnostics()[0].location().path(),
            Path::new("x.rs")
        );

        // Multi-root preserves Empty for a genuinely empty sibling root while attributing Read to fifo/x.rs.
        let mut multi_fs = SpecialFileFs(special_path);
        let mut multi_report = CheckReport::new();
        let multi_roots = [fifo_root, empty_root.clone()];
        let multi_discovery = discover_roots_in_workspace_with(
            None,
            &multi_roots,
            ScopeMode::MultiRoot,
            &mut multi_fs,
            &mut multi_report,
        );
        assert!(multi_discovery.files.is_empty());
        assert_eq!(multi_report.outcome(), CheckOutcome::Incomplete);
        assert_eq!(multi_report.coverage().selected(), 1);
        assert_eq!(multi_report.coverage().read_errors(), 1);
        assert_eq!(multi_report.diagnostics().len(), 2);
        assert!(multi_report.diagnostics().iter().any(|item| {
            item.error_kind() == Some(CheckErrorKind::Read)
                && item.location().path() == Path::new("fifo").join("x.rs")
        }));
        assert!(multi_report.diagnostics().iter().any(|item| {
            item.error_kind() == Some(CheckErrorKind::Empty)
                && item.location().path() == empty_root.as_path()
        }));
    }
}
