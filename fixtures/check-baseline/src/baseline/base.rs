use std::collections::BTreeMap;

use super::ratchet::{Counts, EntryId, effective_id, normalized};
use super::{
    BASELINE_DIR, Baseline, BaselineDiff, BaselineEntry, BaselineError, BaselineStore, EntryFile,
    InMemoryBaselineStore,
};
use crate::{Finding, Location, Preset, RuleMetadata, Severity};

/// The identity of the finding for a baseline entry that was added or raised since the base
/// reference: accepted debt that no ratchet could have produced.
pub const BASE_RATCHET_INTEGRITY: RuleMetadata = RuleMetadata::new(
    "core-base-ratchet-integrity",
    "Accepted debt never grows: no baseline entry is added or raised after the baseline is \
     first adopted.",
    Severity::Error,
    Preset::Recommended,
);

/// The identity of the finding for a baseline entry that should be lowered or removed.
pub const STALE_EXEMPTIONS: RuleMetadata = RuleMetadata::new(
    "core-stale-exemptions",
    "Every baseline entry accepts exactly the findings that remain; run `ruvek baseline update`.",
    Severity::Error,
    Preset::Recommended,
);

/// The baseline files of a workspace as they were at a base reference, such as `origin/main`.
///
/// ```
/// use ruvek_baseline_fixture::baseline::{BaseSnapshot, Baseline, EntryFile, InMemoryBaselineStore};
/// use ruvek_baseline_fixture::{Finding, Location, PARSE_ERROR};
///
/// let base = BaseSnapshot::new("origin/main", Vec::<EntryFile>::new());
/// let added = Finding::new(&PARSE_ERROR, Location::new("src/app.rs", 1, 1), "expected an item");
/// let current = Baseline::initialize(InMemoryBaselineStore::new(), &[added])?;
/// assert_eq!(base.integrity(&current)?[0].rule_id(), "core-base-ratchet-integrity");
/// let current = Baseline::load(InMemoryBaselineStore::new())?;
/// assert!(base.integrity(&current)?.is_empty());
/// # Ok::<(), ruvek_baseline_fixture::baseline::BaselineError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseSnapshot {
    reference: String,
    files: Vec<EntryFile>,
}

impl BaseSnapshot {
    /// Creates the snapshot of `reference` from the baseline files it holds.
    pub fn new(reference: impl Into<String>, files: impl IntoIterator<Item = EntryFile>) -> Self {
        Self {
            reference: reference.into(),
            files: files.into_iter().collect(),
        }
    }

    /// The reference the files were read at.
    #[must_use]
    pub fn reference(&self) -> &str {
        &self.reference
    }

    /// The baseline files at the reference.
    #[must_use]
    pub fn files(&self) -> &[EntryFile] {
        &self.files
    }

    /// The entries the base accepts, sorted by rule and key.
    ///
    /// # Errors
    ///
    /// [`BaselineError::Base`] when a file of the snapshot is not one well-formed entry.
    pub fn entries(&self) -> Result<Vec<BaselineEntry>, BaselineError> {
        self.baseline().map(|baseline| baseline.entries())
    }

    fn baseline(&self) -> Result<Baseline<InMemoryBaselineStore>, BaselineError> {
        let store = self
            .files
            .iter()
            .fold(InMemoryBaselineStore::new(), |store, file| {
                store.with_file(file.path(), file.text())
            });
        Baseline::load(store)
            .map_err(|error| BaselineError::base(&self.reference, error.to_string()))
    }

    /// One [`BASE_RATCHET_INTEGRITY`] finding per entry of `current` that the base does not
    /// have or that accepts more than the base does, using the current baseline's rule aliases.
    ///
    /// # Errors
    ///
    /// As [`entries`](Self::entries): nothing is trusted when the base cannot be read.
    pub fn integrity(
        &self,
        current: &Baseline<impl BaselineStore>,
    ) -> Result<Vec<Finding>, BaselineError> {
        let base = normalized(&self.baseline()?.entries, &current.aliases);
        Ok(current
            .entries()
            .iter()
            .filter_map(|entry| {
                let id = effective_id(&EntryId::from(entry), &current.entries, &current.aliases)?;
                self.grown(entry, &base, &id)
            })
            .collect())
    }

    fn grown(&self, entry: &BaselineEntry, base: &Counts, id: &EntryId) -> Option<Finding> {
        let message = match base.get(id) {
            Some(&accepted) if entry.count() > accepted => format!(
                "{} was raised from {accepted} to {} since `{}`",
                debt(entry.rule(), entry.key()),
                entry.count(),
                self.reference
            ),
            Some(_) => return None,
            None => format!(
                "{} was added since `{}`; a baseline only shrinks",
                debt(entry.rule(), entry.key()),
                self.reference
            ),
        };
        Some(Finding::new(
            &BASE_RATCHET_INTEGRITY,
            entry_location(entry),
            message,
        ))
    }
}

/// Reads the baseline of a workspace as it was at a base reference.
///
/// Implement it to compare against something other than a git commit.
pub trait BaseLoader {
    /// Loads the baseline files at `reference`; no baseline there is an empty snapshot.
    ///
    /// # Errors
    ///
    /// [`BaselineError::Base`] when `reference` cannot be resolved or read.
    fn load(&self, reference: &str) -> Result<BaseSnapshot, BaselineError>;
}

/// A [`BaseLoader`] that serves snapshots kept in memory, for tests.
///
/// ```
/// use ruvek_baseline_fixture::baseline::{BaseLoader, EntryFile, InMemoryBaseLoader};
///
/// let loader = InMemoryBaseLoader::new().with_base("main", [EntryFile::new("r/a.toml", "x")]);
/// assert_eq!(loader.load("main")?.files().len(), 1);
/// assert!(loader.load("gone").is_err());
/// # Ok::<(), ruvek_baseline_fixture::baseline::BaselineError>(())
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InMemoryBaseLoader {
    bases: BTreeMap<String, Vec<EntryFile>>,
}

impl InMemoryBaseLoader {
    /// Creates a loader that knows no reference.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or replaces the baseline files at `reference`.
    #[must_use]
    pub fn with_base(
        mut self,
        reference: impl Into<String>,
        files: impl IntoIterator<Item = EntryFile>,
    ) -> Self {
        self.bases
            .insert(reference.into(), files.into_iter().collect());
        self
    }
}

impl BaseLoader for InMemoryBaseLoader {
    fn load(&self, reference: &str) -> Result<BaseSnapshot, BaselineError> {
        self.bases
            .get(reference)
            .map(|files| BaseSnapshot::new(reference, files.iter().cloned()))
            .ok_or_else(|| BaselineError::base(reference, "unknown reference"))
    }
}

/// One [`STALE_EXEMPTIONS`] finding per entry of `stale`, the
/// [`BaselineOutcome::stale`](super::BaselineOutcome::stale) entries to lower or remove.
#[must_use]
pub fn stale_exemptions(stale: &[BaselineDiff]) -> Vec<Finding> {
    stale.iter().map(stale_exemption).collect()
}

fn stale_exemption(diff: &BaselineDiff) -> Finding {
    let entry = BaselineEntry::new(diff.rule(), diff.key(), diff.baselined());
    let mut message = if let Some(canonical) = &diff.superseded_by {
        format!(
            "`{}` entry for `{}` is superseded by `{canonical}`",
            diff.rule(),
            diff.key()
        )
    } else {
        format!(
            "{} accepts {} findings, found {}",
            debt(diff.rule(), diff.key()),
            diff.baselined(),
            diff.found()
        )
    };
    if diff.rule().starts_with("clippy::") {
        message.push_str(". Run `ruvek baseline update --clippy`.");
    }
    Finding::new(&STALE_EXEMPTIONS, entry_location(&entry), message)
}

fn debt(rule: &str, key: &str) -> String {
    format!("`{rule}` debt of `{key}`")
}

fn entry_location(entry: &BaselineEntry) -> Location {
    Location::new(format!("{BASELINE_DIR}/{}", entry.file_name()), 1, 1)
}
