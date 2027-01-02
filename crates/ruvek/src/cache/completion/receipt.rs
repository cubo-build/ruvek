// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Test counts, and how they are read from libtest and nextest output.

use std::fmt;

/// The structured test-count outcome of one test run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Receipt {
    /// Tests the harnesses know of, including those filtered out.
    pub listed: u64,
    /// Tests the selection kept, including tests in incomplete runs.
    pub picked: u64,
    /// Tests that ran in this invocation.
    pub executed: u64,
    /// Executed tests that passed.
    pub passed: u64,
    /// Executed tests that failed.
    pub failed: u64,
    /// Picked tests that did not run, such as `#[ignore]` tests.
    pub skipped: u64,
    /// Passing tests answered from the cache instead of running.
    pub cached: u64,
}

impl Receipt {
    /// Whether this outcome may be cached: something ran and nothing failed.
    #[must_use]
    pub const fn is_cacheable_pass(&self) -> bool {
        self.failed == 0 && self.executed > 0 && self.passed == self.executed
    }

    /// The receipt of serving this recorded pass from the cache.
    #[must_use]
    pub const fn served_from_cache(&self) -> Self {
        Self {
            executed: 0,
            passed: 0,
            failed: 0,
            cached: self.passed,
            ..*self
        }
    }

    /// Accumulates another target's receipt counts into `self`.
    pub fn accumulate(&mut self, other: Self) {
        self.listed = self.listed.saturating_add(other.listed);
        self.picked = self.picked.saturating_add(other.picked);
        self.executed = self.executed.saturating_add(other.executed);
        self.passed = self.passed.saturating_add(other.passed);
        self.failed = self.failed.saturating_add(other.failed);
        self.skipped = self.skipped.saturating_add(other.skipped);
        self.cached = self.cached.saturating_add(other.cached);
    }
}

impl fmt::Display for Receipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "listed={} picked={} executed={} passed={} failed={} skipped={} cached={}",
            self.listed,
            self.picked,
            self.executed,
            self.passed,
            self.failed,
            self.skipped,
            self.cached
        )
    }
}

/// Nextest status words that end a test as failed.
const NEXTEST_FAILURES: [&str; 9] = [
    "FAIL",
    "SIGSEGV",
    "SIGABRT",
    "SIGBUS",
    "SIGILL",
    "SIGKILL",
    "TIMEOUT",
    "ABORT",
    "LEAK-FAIL",
];

/// A test, and the target label it ran in, named as nextest names binaries:
/// `pkg` for library tests, `pkg::it` for integration tests, `pkg::bin/x`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TestCaseId {
    pub target: String,
    pub name: String,
}

/// Counts and test names gathered from harness output.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    pub(super) picked: u64,
    pub(super) executed: u64,
    pub(super) passed: u64,
    pub(super) failed: u64,
    pub(super) skipped: u64,
    pub(super) filtered: u64,
    /// Result lines that named the test they report.
    pub(super) named: u64,
    pub(super) failed_tests: Vec<TestCaseId>,
    pub(super) passed_tests: Vec<TestCaseId>,
    pub(super) ignored_tests: Vec<TestCaseId>,
    /// Target labels observed on completed libtest batches, including terse batches
    /// that emit dots instead of individual test names.
    pub(super) batch_targets: Vec<String>,
}

impl Tally {
    /// Reads one line of `cargo nextest run` output (its standard error).
    pub fn nextest_line(&mut self, line: &str) {
        let line = line.trim_start();
        if let Some(summary) = line.strip_prefix("Summary [") {
            self.nextest_summary(summary);
            return;
        }
        let Some((status, rest)) = line.split_once(" [") else {
            return;
        };
        let mut words = rest.rsplit(' ');
        let name = words.next().unwrap_or_default();
        let target = words.next().filter(|word| !word.starts_with('('));
        if name.is_empty() || !rest.contains(']') {
            return;
        }
        let id = TestCaseId {
            target: target.unwrap_or_default().to_owned(),
            name: name.to_owned(),
        };
        if status == "PASS" || status == "LEAK" {
            push_unique(&mut self.passed_tests, id);
        } else if NEXTEST_FAILURES.contains(&status) {
            push_unique(&mut self.failed_tests, id);
        }
    }

    /// `0.071s] 3 tests run: 2 passed, 1 failed, 1 skipped`; a cancelled
    /// run reads `2/3 tests run: ...`.
    fn nextest_summary(&mut self, summary: &str) {
        let Some((_, rest)) = summary.split_once("] ") else {
            return;
        };
        let Some((run, counts)) = rest.split_once(':') else {
            return;
        };
        let run = run
            .split(['/', ' '])
            .next()
            .and_then(|n| n.parse::<u64>().ok());
        let mut passed = 0;
        for (count, word) in counts.split(',').filter_map(count_and_word) {
            match word {
                "passed" => passed += count,
                "skipped" => self.skipped += count,
                _ => {}
            }
        }
        let run = run.unwrap_or(0).max(passed);
        self.executed += run;
        self.passed += passed;
        self.failed += run - passed;
        self.picked = self.executed + self.skipped;
    }

    /// Whether any test that ran is a doctest, named like
    /// `src/lib.rs - item (line 3)`.
    #[must_use]
    pub fn ran_doctests(&self) -> bool {
        self.passed_tests
            .iter()
            .chain(&self.failed_tests)
            .any(|id| id.name.contains(" - ") && id.name.contains(" (line "))
    }

    /// Whether every executed libtest test was named in the output. Quiet
    /// or terse output (`--quiet`, `cargo test -q`, `term.quiet`) prints a
    /// dot per test, so it cannot show which tests were doctests.
    #[must_use]
    pub fn names_every_test(&self) -> bool {
        self.named >= self.executed
    }

    /// Adds another tally, such as doctests run after nextest.
    pub fn merge(&mut self, other: Self) {
        self.picked += other.picked;
        self.executed += other.executed;
        self.passed += other.passed;
        self.failed += other.failed;
        self.skipped += other.skipped;
        self.filtered += other.filtered;
        self.named += other.named;
        for id in other.failed_tests {
            push_unique(&mut self.failed_tests, id);
        }
        for id in other.passed_tests {
            push_unique(&mut self.passed_tests, id);
        }
        for id in other.ignored_tests {
            push_unique(&mut self.ignored_tests, id);
        }
        for target in other.batch_targets {
            push_unique_str(&mut self.batch_targets, target);
        }
    }

    /// The names of the failed tests, each once.
    #[must_use]
    pub fn failed_names(&self) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        for id in &self.failed_tests {
            if !names.contains(&id.name) {
                names.push(id.name.clone());
            }
        }
        names
    }

    /// Passed test cases observed in this tally (immutable view).
    #[must_use]
    pub fn passed_tests(&self) -> &[TestCaseId] {
        &self.passed_tests
    }

    /// Failed test cases observed in this tally (immutable view).
    #[must_use]
    pub fn failed_tests(&self) -> &[TestCaseId] {
        &self.failed_tests
    }

    /// Ignored test cases observed in this tally (immutable view).
    #[must_use]
    pub fn ignored_tests(&self) -> &[TestCaseId] {
        &self.ignored_tests
    }

    /// Originating target labels observed on completed batches (immutable view).
    #[must_use]
    pub fn batch_targets(&self) -> &[String] {
        &self.batch_targets
    }

    /// The receipt of this executed run.
    #[must_use]
    pub fn receipt(&self) -> Receipt {
        Receipt {
            listed: self.picked.saturating_add(self.filtered),
            picked: self.picked,
            executed: self.executed,
            passed: self.passed,
            failed: self.failed,
            skipped: self.skipped,
            cached: 0,
        }
    }
}

pub(super) fn push_unique(ids: &mut Vec<TestCaseId>, id: TestCaseId) {
    if !ids.contains(&id) {
        ids.push(id);
    }
}

pub(super) fn push_unique_str(items: &mut Vec<String>, item: String) {
    if !items.contains(&item) {
        items.push(item);
    }
}

/// `" 2 passed"` as `(2, "passed")`.
pub(super) fn count_and_word(segment: &str) -> Option<(u64, &str)> {
    let mut words = segment.split_whitespace();
    let count = words.next()?.parse().ok()?;
    Some((count, words.next()?))
}

#[cfg(test)]
mod tests {
    use super::{Receipt, Tally, TestCaseId};

    #[test]
    fn nextest_output_is_counted() {
        let mut tally = Tally::default();
        for line in [
            "        FAIL [   0.062s] (1/3) fx tests::boom",
            "    test result: FAILED. 0 passed; 1 failed; 0 ignored",
            "        PASS [   0.066s] (2/3) fx::it integ",
            "     Summary [   0.092s] 3 tests run: 2 passed, 1 failed, 1 skipped",
            "        FAIL [   0.062s] (1/3) fx tests::boom",
        ] {
            tally.nextest_line(line);
        }
        let receipt = tally.receipt();
        assert_eq!(
            (receipt.executed, receipt.passed, receipt.failed),
            (3, 2, 1)
        );
        assert_eq!(receipt.skipped, 1);
        assert_eq!(tally.failed_names(), ["tests::boom"]);
        let integ = TestCaseId {
            target: "fx::it".to_owned(),
            name: "integ".to_owned(),
        };
        assert_eq!(tally.passed_tests, [integ]);
        assert_eq!(tally.failed_tests[0].target, "fx");
    }

    #[test]
    fn cancelled_nextest_runs_count_unknown_tests_as_failed() {
        let mut tally = Tally::default();
        tally.nextest_line("Summary [ 0.1s] 2/5 tests run: 1 passed, 1 failed, 0 skipped");
        assert_eq!(tally.receipt().failed, 1);
        assert_eq!(tally.receipt().executed, 2);
    }

    #[test]
    fn cached_receipts_move_passes_to_cached() {
        let ran = Receipt {
            listed: 4,
            picked: 3,
            executed: 2,
            passed: 2,
            failed: 0,
            skipped: 1,
            cached: 0,
        };
        assert!(ran.is_cacheable_pass());
        let served = ran.served_from_cache();
        assert_eq!(
            served.to_string(),
            "listed=4 picked=3 executed=0 passed=0 failed=0 skipped=1 cached=2"
        );
        assert!(!Receipt::default().is_cacheable_pass());
    }
}
