// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};

/// A deprecated rule id and the canonical id that replaced it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RuleAlias {
    /// The deprecated spelling.
    pub former: &'static str,
    /// The id to use in findings and new configuration.
    pub canonical: &'static str,
}

impl RuleAlias {
    /// Declares a rename from the former id to the canonical id.
    #[must_use]
    pub const fn new(former: &'static str, canonical: &'static str) -> Self {
        Self { former, canonical }
    }
}

/// Rule id renames and the deprecated spellings encountered during an operation.
#[derive(Clone, Debug, Default)]
pub struct RuleAliases {
    renames: Cow<'static, [RuleAlias]>,
    // INVARIANT: cloned alias handles record into one set for the operation.
    used: Arc<Mutex<BTreeSet<RuleAlias>>>,
}

impl RuleAliases {
    /// Starts tracking aliases from a table sorted by former id. Clones share the tracking.
    #[must_use]
    pub fn new(renames: &'static [RuleAlias]) -> Self {
        Self {
            renames: Cow::Borrowed(renames),
            used: Arc::default(),
        }
    }

    /// Starts tracking aliases from an owned list, sorting by former id.
    #[must_use]
    pub fn from_aliases(mut renames: Vec<RuleAlias>) -> Self {
        renames.sort_by(|left, right| left.former.cmp(right.former));
        Self {
            renames: Cow::Owned(renames),
            used: Arc::default(),
        }
    }

    fn rename(&self, id: &str) -> Option<RuleAlias> {
        let index = self
            .renames
            .binary_search_by(|alias| alias.former.cmp(id))
            .ok()?;
        self.renames.get(index).copied()
    }

    /// Resolves a former id without recording its use.
    #[must_use]
    pub fn canonical<'a>(&self, id: &'a str) -> &'a str {
        self.rename(id).map_or(id, |alias| alias.canonical)
    }

    /// Resolves a former id and records its use for deprecation reporting.
    #[must_use]
    pub fn resolve<'a>(&self, id: &'a str) -> &'a str {
        self.rename(id).map_or(id, |rename| {
            self.record(rename);
            rename.canonical
        })
    }

    /// Records use of `id` if it is a former spelling.
    pub fn record_use(&self, id: &str) {
        if let Some(rename) = self.rename(id) {
            self.record(rename);
        }
    }

    fn record(&self, rename: RuleAlias) {
        self.used
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(rename);
    }

    /// The deprecated spellings used, in alphabetical order with duplicates removed.
    #[must_use]
    pub fn used(&self) -> Vec<RuleAlias> {
        self.used
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .copied()
            .collect()
    }
}
