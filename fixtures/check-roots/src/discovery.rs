// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use crate::accounting::{AccountingCounters, DirNode, Strategy, evaluate_empty_roots};
use crate::alloc_tracker::{AllocMetrics, TrackingAllocator};
use crate::ignore::Ignore;
use crate::report::{ErrorKind, FixtureReport, capture_source_span};

const EXCLUDED: &[&str] = &[".git", "target", "fixtures", "testdata", "test-data"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeMode {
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
pub enum EntryKind {
    Directory,
    Symlink,
    RegularFile,
    Other,
}

pub trait FsOps {
    /// List entries in `path`.
    ///
    /// # Errors
    /// Returns any underlying I/O error.
    fn read_dir(&mut self, path: &Path) -> io::Result<fs::ReadDir> {
        fs::read_dir(path)
    }

    /// Read a `.gitignore` file if present as a regular file.
    ///
    /// # Errors
    /// Returns any non-`NotFound` I/O error.
    fn read_ignore(&mut self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() => fs::read(path).map(Some),
            Ok(_) => Ok(None),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Classify a directory entry without following symlinks.
    ///
    /// # Errors
    /// Returns any underlying I/O error.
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

    /// Read a discovered Rust source file as UTF-8.
    ///
    /// # Errors
    /// Returns any underlying I/O error.
    fn read_source(&mut self, path: &Path) -> io::Result<String> {
        fs::read_to_string(path)
    }
}

pub struct RealFs;

impl FsOps for RealFs {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredFile {
    pub disk_path: PathBuf,
    pub display_path: PathBuf,
}

/// Physical discovery, per-root accounting, and source-scan metrics separated by phase.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RunMetrics {
    pub physical_dir_visits: usize,
    pub unique_dir_nodes: usize,
    pub total_retained_edges: usize,
    pub accounting: AccountingCounters,
    pub file_reads: usize,
    pub file_parses: usize,
    pub discovery_us: u128,
    pub accounting_us: u128,
    pub scan_us: u128,
    pub total_us: u128,
    pub accounting_alloc: AllocMetrics,
}

/// Complete output of one instrumented fixture run.
#[derive(Debug)]
pub struct RunResult {
    pub files: Vec<DiscoveredFile>,
    pub report: FixtureReport,
    pub metrics: RunMetrics,
}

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

struct WalkState<'a, F> {
    display_base: Option<&'a Path>,
    root_labels: &'a BTreeMap<PathBuf, PathBuf>,
    files: BTreeMap<PathBuf, PathBuf>,
    visited_dirs: BTreeSet<PathBuf>,
    dir_nodes: BTreeMap<PathBuf, DirNode>,
    physical_dir_visits: usize,
    io: &'a mut F,
    report: &'a mut FixtureReport,
}

/// Run physical discovery, per-root accounting (`strategy`), and `syn::parse_file` scanning.
pub fn run_scan<P: AsRef<Path>, F: FsOps>(
    workspace: Option<&Path>,
    roots: &[P],
    mode: ScopeMode,
    strategy: Strategy,
    io: &mut F,
    allocator: Option<&TrackingAllocator>,
) -> RunResult {
    let total_start = Instant::now();
    let discovery_start = Instant::now();
    let mut report = FixtureReport::new();
    let mut metrics = RunMetrics::default();

    let normalized_roots: Vec<PathBuf> = roots
        .iter()
        .map(|root| root.as_ref().components().collect())
        .collect();

    if normalized_roots.is_empty() {
        report.record(
            Path::new("."),
            Some(ErrorKind::Discovery),
            "no source roots were requested",
        );
        metrics.discovery_us = discovery_start.elapsed().as_micros();
        metrics.total_us = total_start.elapsed().as_micros();
        return RunResult {
            files: Vec::new(),
            report,
            metrics,
        };
    }

    let canonical_workspace = match workspace {
        Some(path) => match path.canonicalize() {
            Ok(canonical) => Some(canonical),
            Err(error) => {
                report.record(
                    mode.root_path(path),
                    Some(ErrorKind::Discovery),
                    error.to_string(),
                );
                metrics.discovery_us = discovery_start.elapsed().as_micros();
                metrics.total_us = total_start.elapsed().as_micros();
                return RunResult {
                    files: Vec::new(),
                    report,
                    metrics,
                };
            }
        },
        None => None,
    };

    let mut valid_roots = Vec::new();
    for root in &normalized_roots {
        match validate_root(root, canonical_workspace.as_deref(), io) {
            Ok(valid) => valid_roots.push(valid),
            Err(error) => {
                report.record(
                    mode.root_path(root),
                    Some(ErrorKind::Discovery),
                    error.to_string(),
                );
            }
        }
    }

    let root_labels = build_root_labels(&valid_roots, mode);
    let display_base = common_ancestor(valid_roots.iter().map(|root| root.canonical.as_path()));
    let mut state = WalkState {
        display_base: display_base.as_deref(),
        root_labels: &root_labels,
        files: BTreeMap::new(),
        visited_dirs: BTreeSet::new(),
        dir_nodes: BTreeMap::new(),
        physical_dir_visits: 0,
        io,
        report: &mut report,
    };

    for valid_root in &mut valid_roots {
        state.walk_root(valid_root);
    }

    let files = state.files;
    let dir_nodes = state.dir_nodes;
    metrics.physical_dir_visits = state.physical_dir_visits;
    metrics.unique_dir_nodes = dir_nodes.len();
    metrics.total_retained_edges = dir_nodes.values().map(|node| node.child_dirs.len()).sum();
    metrics.discovery_us = discovery_start.elapsed().as_micros();

    let requested_pairs: Vec<(PathBuf, PathBuf)> = valid_roots
        .iter()
        .map(|valid| {
            (
                valid.canonical.clone(),
                mode.root_path(valid.requested).to_path_buf(),
            )
        })
        .collect();

    let accounting_start = Instant::now();
    let ((empty_roots, accounting_counters), accounting_alloc) = match allocator {
        Some(tracker) => tracker
            .measure(|| evaluate_empty_roots(strategy, &requested_pairs, &root_labels, &dir_nodes)),
        None => (
            evaluate_empty_roots(strategy, &requested_pairs, &root_labels, &dir_nodes),
            AllocMetrics::default(),
        ),
    };
    metrics.accounting_us = accounting_start.elapsed().as_micros();
    metrics.accounting = accounting_counters;
    metrics.accounting_alloc = accounting_alloc;

    for (_canonical, label) in empty_roots {
        report.record(
            &label,
            Some(ErrorKind::Empty),
            "no Rust source files were selected",
        );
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

    let scan_start = Instant::now();
    for file in &discovered {
        metrics.file_reads += 1;
        let text = match io.read_source(&file.disk_path) {
            Ok(text) => text,
            Err(error) => {
                report.record(&file.display_path, Some(ErrorKind::Read), error.to_string());
                continue;
            }
        };
        metrics.file_parses += 1;
        let without_bom = text.strip_prefix('\u{feff}').unwrap_or(&text);
        let bom_len = text.len() - without_bom.len();
        match syn::parse_file(&text) {
            Ok(_parsed) => {
                report.examined_file();
            }
            Err(error) => {
                let source = failed_parse_prefix(without_bom).and_then(|shebang_len| {
                    let bytes = error.span().byte_range();
                    let prefix = bom_len + shebang_len;
                    capture_source_span(&text, prefix + bytes.start..prefix + bytes.end)
                });
                report.record_with_source(
                    &file.display_path,
                    source,
                    Some(ErrorKind::Parse),
                    error.to_string(),
                );
            }
        }
    }
    report.sort_diagnostics();
    metrics.scan_us = scan_start.elapsed().as_micros();
    metrics.total_us = total_start.elapsed().as_micros();

    RunResult {
        files: discovered,
        report,
        metrics,
    }
}

impl<F: FsOps> WalkState<'_, F> {
    fn record_error(&mut self, canonical_dir: &Path, display_path: &Path, message: String) {
        self.dir_nodes
            .entry(canonical_dir.to_path_buf())
            .or_default()
            .has_direct_error = true;
        self.report
            .record(display_path, Some(ErrorKind::Discovery), message);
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
            self.physical_dir_visits += 1;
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
                    continue;
                }
                let entry_git_path = git_prefix.join(&rel_path);
                let is_dir = kind == EntryKind::Directory;
                if Ignore::excluded(&layers, &entry_git_path, is_dir) {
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
                            Some(ErrorKind::Read),
                            "expected a regular file",
                        );
                    }
                }
            }
        }
    }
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

fn failed_parse_prefix(source: &str) -> Option<usize> {
    let Some(tail) = source.strip_prefix("#!") else {
        return Some(0);
    };
    let tail = tail
        .trim_start_matches(|ch: char| ch.is_whitespace() || matches!(ch, '\u{200e}' | '\u{200f}'));
    if tail.starts_with('[') {
        Some(0)
    } else if tail.starts_with("//") || tail.starts_with("/*") {
        None
    } else {
        Some(source.find('\n').unwrap_or(source.len()))
    }
}
