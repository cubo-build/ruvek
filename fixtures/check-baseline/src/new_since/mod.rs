//! The baseline-free ratchet: compare the findings of a workspace with the findings at the
//! merge base of a git reference, and fail only on the findings in excess of the base.
//!
//! A [`BaseTree`] materializes the merge base in a temporary directory. Both trees are
//! scanned with the same rules, and [`Comparison::between`] keys every finding by rule,
//! logical location, and message with its numbers normalized. The logical location of a
//! located Rust finding is its Cargo target, module, and enclosing item, such as
//! `Queue::push` in module `session` of the `lib` target; file-scoped findings
//! ([`FindingScope::File`](crate::FindingScope::File)) and other files use their path after
//! git rename detection. For each key, the findings past the base count are
//! [`FindingStatus::New`]. Debt follows an item to another module only when the item is gone
//! from its old module and is the one new item with that name.
//!
//! ```
//! use std::collections::BTreeMap;
//! use std::path::Path;
//!
//! use ruvek_baseline_fixture::new_since::{BaseLayout, Comparison, FindingStatus, ScannedTree};
//! use ruvek_baseline_fixture::{Finding, Location, Preset, RuleAliases, RuleMetadata, Severity};
//!
//! const LONG: RuleMetadata =
//!     RuleMetadata::new("clean-long-file", "Split.", Severity::Error, Preset::Recommended);
//! let long = |path: &str, lines| Finding::new(&LONG, Location::new(path, 1, 1), format!("{lines} lines"));
//!
//! let layout = BaseLayout::new("abc123")
//!     .with_renames(BTreeMap::from([("old.toml".into(), "new.toml".into())]));
//! let comparison = Comparison::between(
//!     &layout,
//!     ScannedTree::new(Path::new("base"), vec![long("old.toml", 310)]),
//!     ScannedTree::new(Path::new("head"), vec![long("new.toml", 312), long("other.toml", 9)]),
//!     &RuleAliases::default(),
//!     ruvek_baseline_fixture::host::system(),
//! );
//! let statuses: Vec<_> = comparison.findings().iter().map(|(_, status)| *status).collect();
//! assert_eq!(statuses, [FindingStatus::Existing, FindingStatus::New]);
//! assert_eq!((comparison.new_count(), comparison.existing_count(), comparison.fixed_count()), (1, 1, 0));
//! ```

mod blobs;
mod error;
mod git;
mod identities;
mod item_nodes;
mod keys;
mod matching;
mod modules;
mod nodes;
mod scratch;
mod syntax;
mod type_names;

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

pub use error::{NewSinceError, NewSinceStep};
pub use git::{BasePlan, BaseTree};
pub use identities::{ModuleIdentity, RustModules};

use crate::{Finding, Host, Location, Preset, RuleAliases, RuleMetadata, ScanError, Severity};
use matching::{Matches, Sides};
use modules::SourceTree;

/// The identity of the finding for a base tree the rules could not scan: nothing on it can
/// be trusted, so every current finding counts as new.
pub const BASE_SCAN_ERROR: RuleMetadata = RuleMetadata::new(
    "core-new-since-base-error",
    "The merge base tree scans cleanly, so the current findings can be compared with it.",
    Severity::Error,
    Preset::Recommended,
);

fn kept(findings: Vec<Finding>, excluded: &[PathBuf]) -> Vec<Finding> {
    findings
        .into_iter()
        .filter(|finding| !keys::under(finding.location().path(), excluded))
        .collect()
}

fn marked(findings: Vec<Finding>, matched: Vec<bool>) -> Vec<(Finding, FindingStatus)> {
    findings
        .into_iter()
        .zip(matched)
        .map(|(finding, matched)| {
            let status = if matched {
                FindingStatus::Existing
            } else {
                FindingStatus::New
            };
            (finding, status)
        })
        .collect()
}

/// Whether a current finding is in excess of the base or was already there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FindingStatus {
    /// In excess of the findings with the same key at the base; it fails the check.
    New,
    /// Matched by a finding with the same key at the base.
    Existing,
}

impl fmt::Display for FindingStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::New => "new",
            Self::Existing => "existing",
        })
    }
}

/// The findings of one tree and the directory the tree lives in, where its files are read.
#[derive(Clone, Debug)]
pub struct ScannedTree<'a> {
    root: &'a Path,
    findings: Vec<Finding>,
}

impl<'a> ScannedTree<'a> {
    /// Pairs the findings of a scan with the root that was scanned.
    #[must_use]
    pub const fn new(root: &'a Path, findings: Vec<Finding>) -> Self {
        Self { root, findings }
    }
}

/// The merge base commit, the files renamed since, from their base path to their current
/// path, and the submodule paths left out of the comparison, all relative to the workspace.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseLayout {
    commit: String,
    renames: BTreeMap<PathBuf, PathBuf>,
    excluded: Vec<PathBuf>,
}

impl BaseLayout {
    /// The layout of `commit` with no renames and no excluded paths.
    pub fn new(commit: impl Into<String>) -> Self {
        Self {
            commit: commit.into(),
            ..Self::default()
        }
    }

    /// Sets the renames, from base path to current path.
    #[must_use]
    pub fn with_renames(mut self, renames: BTreeMap<PathBuf, PathBuf>) -> Self {
        self.renames = renames;
        self
    }

    /// Leaves the findings under these paths, such as submodules, out of the comparison.
    #[must_use]
    pub fn excluding(mut self, excluded: Vec<PathBuf>) -> Self {
        self.excluded = excluded;
        self
    }

    /// The merge base commit.
    #[must_use]
    pub fn commit(&self) -> &str {
        &self.commit
    }

    /// The renames, from base path to current path.
    #[must_use]
    pub const fn renames(&self) -> &BTreeMap<PathBuf, PathBuf> {
        &self.renames
    }

    /// The paths whose findings are left out.
    #[must_use]
    pub fn excluded(&self) -> &[PathBuf] {
        &self.excluded
    }
}

/// The current findings, each marked [`FindingStatus::New`] or [`FindingStatus::Existing`],
/// and the number of base findings that are gone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Comparison {
    base: String,
    findings: Vec<(Finding, FindingStatus)>,
    fixed: usize,
}

impl Comparison {
    /// Compares `head` with `base`, the tree described by `layout`; rule ids are compared
    /// through `aliases`.
    /// Compares two scans using the supplied filesystem capability.
    #[must_use]
    pub fn between(
        layout: &BaseLayout,
        base: ScannedTree<'_>,
        head: ScannedTree<'_>,
        aliases: &RuleAliases,
        host: Host,
    ) -> Self {
        let base_findings = kept(base.findings, layout.excluded());
        let head_findings = kept(head.findings, layout.excluded());
        let mut base_tree = SourceTree::new(base.root, host.clone());
        let mut head_tree = SourceTree::new(head.root, host);
        let head_keys: Vec<_> = head_findings
            .iter()
            .map(|finding| keys::keys(finding, &mut head_tree, None, aliases))
            .collect();
        let mut renamed = keys::Renamed {
            renames: layout.renames(),
            head: &mut head_tree,
        };
        let base_keys: Vec<_> = base_findings
            .iter()
            .map(|finding| keys::keys(finding, &mut base_tree, Some(&mut renamed), aliases))
            .collect();
        let sides = Sides {
            head: &head_keys,
            base: &base_keys,
        };
        let mut matches = Matches::exact(&sides);
        matches.moves(
            &sides,
            &mut |moved| !head_tree.has_item(&moved.module, &moved.item),
            &mut |moved| !base_tree.has_item(&moved.module, &moved.item),
        );
        let fixed = matches.fixed();
        let findings = marked(head_findings, matches.head);
        Self {
            base: layout.commit().to_owned(),
            findings,
            fixed,
        }
    }

    /// Records that the base tree at `root` could not be scanned: a new
    /// [`BASE_SCAN_ERROR`] finding.
    pub fn record_base_failure(&mut self, root: &Path, error: &ScanError) {
        let path = error.path().strip_prefix(root).unwrap_or(error.path());
        let message = format!("cannot scan the base tree `{}`: {error}", self.base);
        let finding = Finding::new(&BASE_SCAN_ERROR, Location::new(path, 1, 1), message);
        self.findings.push((finding, FindingStatus::New));
    }

    /// The base commit.
    #[must_use]
    pub fn base(&self) -> &str {
        &self.base
    }

    /// Every current finding with its status, in the order of the scan.
    #[must_use]
    pub fn findings(&self) -> &[(Finding, FindingStatus)] {
        &self.findings
    }

    /// How many findings are new.
    #[must_use]
    pub fn new_count(&self) -> usize {
        self.count(FindingStatus::New)
    }

    /// How many findings were already at the base.
    #[must_use]
    pub fn existing_count(&self) -> usize {
        self.count(FindingStatus::Existing)
    }

    /// How many base findings are gone.
    #[must_use]
    pub const fn fixed_count(&self) -> usize {
        self.fixed
    }

    fn count(&self, wanted: FindingStatus) -> usize {
        self.findings
            .iter()
            .filter(|(_, status)| *status == wanted)
            .count()
    }
}

#[cfg(test)]
mod tests;
