use super::BaselineDiff;
use crate::Finding;

/// Findings split by a [`Baseline`](super::Baseline) into accepted debt and new violations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaselineOutcome {
    pub(crate) accepted: Vec<Finding>,
    pub(crate) blocking: Vec<Finding>,
    pub(crate) exceeded: Vec<BaselineDiff>,
    pub(crate) stale: Vec<BaselineDiff>,
}

impl BaselineOutcome {
    /// Whether nothing blocks: every finding is accepted debt. Stale entries do not block.
    #[must_use]
    pub fn passes(&self) -> bool {
        self.blocking.is_empty()
    }

    /// Findings within the accepted count of their entry, in the order they were given.
    #[must_use]
    pub fn accepted(&self) -> &[Finding] {
        &self.accepted
    }

    /// Findings of keys that are new or over their accepted count. Every finding of such a
    /// key is listed, since none can be told apart as the new one.
    #[must_use]
    pub fn blocking(&self) -> &[Finding] {
        &self.blocking
    }

    /// The keys behind [`blocking`](Self::blocking), with the accepted and found counts.
    #[must_use]
    pub fn exceeded(&self) -> &[BaselineDiff] {
        &self.exceeded
    }

    /// Entries that [`Baseline::update_monotonic`](super::Baseline::update_monotonic) would
    /// lower or remove because their debt shrank or a canonical entry replaced them.
    #[must_use]
    pub fn stale(&self) -> &[BaselineDiff] {
        &self.stale
    }
}
