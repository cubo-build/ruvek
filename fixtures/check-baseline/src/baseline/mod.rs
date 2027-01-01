//! The ratchet baseline: accepted debt, one file per entry.
//!
//! A [`Baseline`] freezes the findings a repository already has, so a check fails only on
//! new ones. Each entry is the number of findings of one rule in one file, stored alone in
//! `.ruvek/baseline/<rule>/<key>.toml`, so two branches that pay off different debt never
//! conflict. Entries only shrink: [`Baseline::update_monotonic`] lowers counts and deletes
//! entries that reached zero, and never raises one.
//!
//! A file can still be edited by hand, so a [`BaseLoader`] reads the baseline as it was at a
//! base reference and [`BaseSnapshot::integrity`] reports every entry added or raised since:
//! [`BASE_RATCHET_INTEGRITY`]. [`stale_exemptions`] reports the entries that accept more than
//! is left: [`STALE_EXEMPTIONS`].
//!
//! ```
//! use ruvek_baseline_fixture::baseline::{Baseline, InMemoryBaselineStore};
//! use ruvek_baseline_fixture::{Finding, Location, Preset, RuleMetadata, Severity};
//!
//! const NO_PANIC: RuleMetadata =
//!     RuleMetadata::new("safety-no-panic", "Return errors.", Severity::Error, Preset::Recommended);
//! let finding = |line| Finding::new(&NO_PANIC, Location::new("src/app.rs", line, 1), "`unwrap`");
//!
//! let debt = [finding(3), finding(9)];
//! let mut baseline = Baseline::initialize(InMemoryBaselineStore::new(), &debt)?;
//! assert!(baseline.evaluate(debt.to_vec())?.passes());
//! assert!(!baseline.evaluate(vec![finding(3), finding(9), finding(12)])?.passes());
//!
//! let lowered = baseline.update_monotonic(&[finding(3)])?;
//! assert_eq!(lowered[0].to_string(), "safety-no-panic `src/app.rs`: 2 -> 1");
//! # Ok::<(), ruvek_baseline_fixture::baseline::BaselineError>(())
//! ```

mod base;
mod entry;
mod error;
mod format;
mod fs_store;
mod git;
mod outcome;
mod ratchet;
mod store;

pub use base::{
    BASE_RATCHET_INTEGRITY, BaseLoader, BaseSnapshot, InMemoryBaseLoader, STALE_EXEMPTIONS,
    stale_exemptions,
};
pub(crate) use entry::valid_rule_id;
pub use entry::{BaselineDiff, BaselineEntry};
pub use error::BaselineError;
pub use fs_store::{BASELINE_DIR, FsBaselineStore};
pub use git::{GitBaseLoader, GitTree};
pub use outcome::BaselineOutcome;
pub use ratchet::Baseline;
pub use store::{BaselineStore, EntryFile, InMemoryBaselineStore};
