use std::collections::{BTreeMap, BTreeSet};

use super::entry::valid_baseline_rule;
use super::{
    BaselineDiff, BaselineEntry, BaselineError, BaselineOutcome, BaselineStore, EntryFile, format,
};
use crate::{FILE_READ_ERROR, Finding, RuleAliases};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct EntryId {
    pub(super) rule: String,
    pub(super) key: String,
}

impl From<&BaselineEntry> for EntryId {
    fn from(entry: &BaselineEntry) -> Self {
        Self {
            rule: entry.rule().to_owned(),
            key: entry.key().to_owned(),
        }
    }
}

impl EntryId {
    pub(super) fn resolve(mut self, aliases: &RuleAliases) -> Self {
        let canonical = aliases.resolve(&self.rule);
        if canonical != self.rule {
            self.rule = canonical.to_owned();
        }
        self
    }

    fn is_superseded_by(&self, canonical: &Self, entries: &Counts) -> bool {
        self != canonical && entries.contains_key(canonical)
    }
}

pub(super) type Counts = BTreeMap<EntryId, usize>;

pub(super) fn effective_id(
    id: &EntryId,
    entries: &Counts,
    aliases: &RuleAliases,
) -> Option<EntryId> {
    let canonical = id.clone().resolve(aliases);
    (!id.is_superseded_by(&canonical, entries)).then_some(canonical)
}

pub(super) fn normalized(entries: &Counts, aliases: &RuleAliases) -> Counts {
    let mut counts = Counts::new();
    for (id, &amount) in entries {
        if let Some(canonical) = effective_id(id, entries, aliases) {
            let accepted = counts.entry(canonical).or_default();
            *accepted = (*accepted).max(amount);
        }
    }
    counts
}

/// The accepted debt of a workspace, backed by a [`BaselineStore`].
#[derive(Clone, Debug)]
pub struct Baseline<S> {
    store: S,
    pub(super) entries: Counts,
    pub(super) aliases: RuleAliases,
}

impl<S: BaselineStore> Baseline<S> {
    /// Loads the baseline in `store`; an empty store is a baseline that accepts nothing.
    ///
    /// # Errors
    ///
    /// When the store cannot be read, or a file is not exactly one well-formed entry stored
    /// under [`BaselineEntry::file_name`]. Nothing is accepted from a baseline that fails.
    pub fn load(store: S) -> Result<Self, BaselineError> {
        let entries = read_entries(&store)?;
        Ok(Self {
            store,
            entries,
            aliases: RuleAliases::default(),
        })
    }

    /// Freezes `findings` as the first baseline of `store`: the only way debt is adopted.
    ///
    /// # Errors
    ///
    /// [`BaselineError::AlreadyInitialized`] when the store already has entries, and
    /// otherwise as [`load`](Self::load), when a finding has no key, or when an entry cannot
    /// be written.
    pub fn initialize(store: S, findings: &[Finding]) -> Result<Self, BaselineError> {
        let mut baseline = Self::load(store)?;
        if !baseline.entries.is_empty() {
            return Err(BaselineError::AlreadyInitialized);
        }
        let found = count(findings)?;
        if let Some(id) = found.keys().find(|id| !valid_baseline_rule(&id.rule)) {
            return Err(BaselineError::InvalidRuleId(id.rule.clone()));
        }
        for (id, amount) in found {
            let entry = BaselineEntry::new(&id.rule, &id.key, amount);
            baseline
                .store
                .write(&entry.file_name(), &format::render(&entry))?;
            baseline.entries.insert(id, amount);
        }
        Ok(baseline)
    }

    /// Sets the alias table used to match stored entries with canonical rule ids.
    pub fn set_rule_aliases(&mut self, aliases: RuleAliases) {
        self.aliases = aliases;
    }

    /// Splits `findings` into accepted debt and blocking violations, and lists the entries
    /// that accept more than was found or have been superseded by canonical entries.
    /// Unreadable paths are excluded from stale entries.
    ///
    /// # Errors
    ///
    /// [`BaselineError::NonUtf8Path`] when a finding has no key; nothing is accepted then.
    pub fn evaluate(&self, findings: Vec<Finding>) -> Result<BaselineOutcome, BaselineError> {
        let entries = normalized(&self.entries, &self.aliases);
        let accepted = |id: &EntryId| entries.get(id).copied().unwrap_or(0);
        let found = count(&findings)?;
        let mut outcome = BaselineOutcome::default();
        for (id, &amount) in &found {
            let baselined = accepted(id);
            if amount > baselined {
                let diff = BaselineDiff::new(id, baselined, amount);
                outcome.exceeded.push(diff);
            }
        }
        outcome.stale = self.reduced(&found, &unreadable_keys(&findings));
        for finding in findings {
            if finding.rule_id() == FILE_READ_ERROR.id() {
                outcome.blocking.push(finding);
                continue;
            }
            let id = id_of(&finding)?;
            if found.get(&id).copied().unwrap_or(0) > accepted(&id) {
                outcome.blocking.push(finding);
            } else {
                outcome.accepted.push(finding);
            }
        }
        Ok(outcome)
    }

    /// Lowers entries to what `findings` still needs, removing zero counts and superseded
    /// former ids. Entries for unreadable paths are preserved.
    ///
    /// The store is read again first, so a baseline loaded before another one lowered or
    /// deleted an entry cannot raise or restore it.
    ///
    /// # Errors
    ///
    /// As [`load`](Self::load), when a finding has no key, or when an entry cannot be
    /// written or removed; entries already lowered stay lowered.
    pub fn update_monotonic(
        &mut self,
        findings: &[Finding],
    ) -> Result<Vec<BaselineDiff>, BaselineError> {
        self.update_monotonic_selected(findings, |_| true)
    }

    /// Lowers only entries whose rules were scanned, otherwise as [`Self::update_monotonic`].
    ///
    /// # Errors
    ///
    /// As [`Self::update_monotonic`].
    pub fn update_monotonic_selected(
        &mut self,
        findings: &[Finding],
        scanned: impl Fn(&str) -> bool,
    ) -> Result<Vec<BaselineDiff>, BaselineError> {
        let found = count(findings)?;
        self.entries = read_entries(&self.store)?;
        let reduced = self.reduced(&found, &unreadable_keys(findings));
        let selected: Vec<_> = reduced
            .into_iter()
            .filter(|diff| scanned(diff.rule()))
            .collect();
        for diff in &selected {
            let entry = BaselineEntry::new(diff.rule(), diff.key(), diff.found());
            let id = EntryId {
                rule: diff.rule().to_owned(),
                key: diff.key().to_owned(),
            };
            if diff.found() == 0 {
                self.store.remove(&entry.file_name())?;
                self.entries.remove(&id);
            } else {
                self.store
                    .write(&entry.file_name(), &format::render(&entry))?;
                self.entries.insert(id, diff.found());
            }
        }
        Ok(selected)
    }

    /// The entries, sorted by rule and key.
    #[must_use]
    pub fn entries(&self) -> Vec<BaselineEntry> {
        let entries = self.entries.iter();
        entries
            .map(|(EntryId { rule, key }, &count)| BaselineEntry::new(rule, key, count))
            .collect()
    }

    /// The store behind the baseline.
    #[must_use]
    pub const fn store(&self) -> &S {
        &self.store
    }

    fn reduced(&self, found: &Counts, unreadable: &BTreeSet<String>) -> Vec<BaselineDiff> {
        self.entries
            .iter()
            .filter_map(|(id, &baselined)| self.reduction(id, baselined, found, unreadable))
            .collect()
    }

    fn reduction(
        &self,
        id: &EntryId,
        baselined: usize,
        found: &Counts,
        unreadable: &BTreeSet<String>,
    ) -> Option<BaselineDiff> {
        let canonical = id.clone().resolve(&self.aliases);
        if unreadable.contains(&id.key) {
            return None;
        }
        if id.is_superseded_by(&canonical, &self.entries) {
            return Some(BaselineDiff::superseded(id, baselined, canonical.rule));
        }
        let amount = found.get(&canonical).copied().unwrap_or(0);
        (amount < baselined).then(|| BaselineDiff::new(id, baselined, amount))
    }
}

fn read_entries<S: BaselineStore>(store: &S) -> Result<Counts, BaselineError> {
    let mut entries = Counts::new();
    for file in store.load()? {
        let entry = read_entry(&file)?;
        let id = EntryId::from(&entry);
        if entries.insert(id, entry.count()).is_some() {
            return Err(BaselineError::malformed(file.path(), "duplicate entry"));
        }
    }
    Ok(entries)
}

fn read_entry(file: &EntryFile) -> Result<BaselineEntry, BaselineError> {
    let fail = |reason: String| BaselineError::malformed(file.path(), reason);
    let entry = format::parse(file.text()).map_err(fail)?;
    if !valid_baseline_rule(entry.rule()) {
        return Err(fail(format!("`{}` is not a rule id", entry.rule())));
    }
    let expected = entry.file_name();
    if expected != file.path() {
        return Err(fail(format!("this entry belongs in `{expected}`")));
    }
    Ok(entry)
}

fn id_of(finding: &Finding) -> Result<EntryId, BaselineError> {
    let key = BaselineEntry::key_of(finding)?;
    Ok(EntryId {
        rule: finding.rule_id().to_owned(),
        key,
    })
}

fn unreadable_keys(findings: &[Finding]) -> BTreeSet<String> {
    findings
        .iter()
        .filter(|finding| finding.rule_id() == FILE_READ_ERROR.id())
        .filter_map(|finding| BaselineEntry::key_of(finding).ok())
        .collect()
}

fn count(findings: &[Finding]) -> Result<Counts, BaselineError> {
    let mut found = Counts::new();
    for finding in findings
        .iter()
        .filter(|finding| finding.rule_id() != FILE_READ_ERROR.id())
    {
        *found.entry(id_of(finding)?).or_default() += 1;
    }
    Ok(found)
}
