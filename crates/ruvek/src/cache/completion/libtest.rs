// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Libtest output parser and per-target terminality corroboration.

mod results;

use self::results::{Outcome, Results, Summary, SummaryCheck};
use super::receipt::{Tally, TestCaseId, push_unique, push_unique_str};

/// Whether a libtest stream corroborated its own run headers, individual
/// results, and terminal summary.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum LibtestCompletion {
    #[default]
    Complete,
    Uncacheable(String),
    Incomplete(String),
}

impl LibtestCompletion {
    /// Merges a stricter completion status into `self` (`Incomplete` > `Uncacheable` > `Complete`).
    pub fn merge(&mut self, other: Self) {
        if matches!(
            (&*self, &other),
            (Self::Complete, _) | (Self::Uncacheable(_), Self::Incomplete(_))
        ) {
            *self = other;
        }
    }

    /// Returns `true` only when libtest corroborated complete execution.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        matches!(self, Self::Complete)
    }
}

#[derive(Default)]
enum Progress {
    #[default]
    NoOutput,
    Running(u64),
    Finished,
}

/// Target label associated with a libtest stream segment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum LibtestTarget {
    #[default]
    Unnamed,
    Test(String),
    Doctest(String),
}

impl LibtestTarget {
    fn name(&self) -> &str {
        match self {
            Self::Unnamed => "",
            Self::Test(name) | Self::Doctest(name) => name,
        }
    }
}

/// How strictly to corroborate libtest result lines against the final summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verification {
    Corroborate,
    CountOnly,
}

/// Incremental parser for libtest output with per-target terminality checks.
#[derive(Default)]
pub struct Libtest {
    tally: Tally,
    completion: LibtestCompletion,
    target: LibtestTarget,
    progress: Progress,
    completed_batches: usize,
    results: Option<Results>,
}

impl Libtest {
    /// Creates a new parser with the requested verification strictness.
    #[must_use]
    pub fn new(verification: Verification) -> Self {
        Self {
            results: (verification == Verification::Corroborate).then(Results::default),
            ..Self::default()
        }
    }

    /// Transitions the parser to a new Cargo target boundary.
    pub fn enter_target(&mut self, target: LibtestTarget) {
        self.finish_target();
        if self.results.is_some()
            && self.target == LibtestTarget::Unnamed
            && self.completed_batches > 0
        {
            self.fail("reported a libtest batch before Cargo identified its target");
        }
        self.target = target;
        self.progress = Progress::NoOutput;
    }

    /// Feeds one line of libtest output.
    pub fn line(&mut self, line: &str) {
        if let Some(count) = header(line) {
            self.start_batch(count);
        } else if let Some(summary) = line.strip_prefix("test result: ") {
            self.finish_summary(summary);
        } else {
            self.result_line(line);
        }
    }

    /// Finishes parsing and checks batch count against Cargo's test executable inventory.
    #[must_use]
    pub fn finish_with_inventory(
        mut self,
        executables: usize,
        may_include_doctests: bool,
    ) -> (Tally, LibtestCompletion) {
        let unnamed = self.target == LibtestTarget::Unnamed;
        self.finish_target();
        if unnamed && may_include_doctests {
            self.completion.merge(LibtestCompletion::Uncacheable(
                "Cargo did not identify the test targets and doctests may have run".to_owned(),
            ));
        } else if (unnamed || self.results.is_some()) && self.completed_batches != executables {
            self.completion.merge(LibtestCompletion::Uncacheable(format!(
                "Cargo reported {executables} test executables but libtest completed {} batches",
                self.completed_batches
            )));
        }
        (self.tally, self.completion)
    }

    /// Finishes parsing for a single target without an external executable inventory.
    #[must_use]
    pub fn finish(mut self) -> (Tally, LibtestCompletion) {
        self.finish_target();
        (self.tally, self.completion)
    }

    fn start_batch(&mut self, count: u64) {
        if matches!(self.progress, Progress::Running(_)) {
            self.finish_target();
        } else if self.results.is_some()
            && matches!(self.target, LibtestTarget::Test(_))
            && matches!(self.progress, Progress::Finished)
        {
            self.fail("reported more than one libtest batch for a test executable");
        }
        if let Some(results) = &mut self.results {
            *results = Results::default();
        }
        self.progress = Progress::Running(count);
        self.tally.picked = self.tally.picked.saturating_add(count);
    }

    fn result_line(&mut self, line: &str) {
        let result = match &mut self.results {
            Some(results) if matches!(self.progress, Progress::Running(_)) => results.read(line),
            Some(_) => None,
            None => count_only_result(line),
        };
        if let Some((name, outcome)) = result {
            self.test_result(name, outcome);
        }
    }

    fn test_result(&mut self, name: String, outcome: Outcome) {
        let ids = match outcome {
            Outcome::Passed => &mut self.tally.passed_tests,
            Outcome::Failed => &mut self.tally.failed_tests,
            Outcome::Ignored => {
                push_unique(
                    &mut self.tally.ignored_tests,
                    TestCaseId {
                        target: self.target.name().to_owned(),
                        name,
                    },
                );
                return;
            }
            Outcome::Measured => return,
        };
        push_unique(
            ids,
            TestCaseId {
                target: self.target.name().to_owned(),
                name,
            },
        );
        self.tally.named += 1;
    }

    fn finish_summary(&mut self, summary: &str) {
        let progress = std::mem::replace(&mut self.progress, Progress::Finished);
        let Progress::Running(expected) = progress else {
            return self.fail("reported a libtest summary without a running header");
        };
        let Some(counts) =
            Summary::parse(summary).filter(|counts| counts.total() == Some(expected))
        else {
            return self.fail(&format!(
                "reported a libtest summary that does not match its header of {expected} tests"
            ));
        };
        match self.results.as_ref().map(|results| results.check(&counts)) {
            Some(SummaryCheck::Inconsistent) => {
                return self
                    .fail("reported a libtest summary that does not match its test results");
            }
            Some(SummaryCheck::Obscured) => {
                self.completion
                    .merge(LibtestCompletion::Uncacheable(format!(
                        "{} emitted output that obscured its libtest results",
                        self.target_description()
                    )));
            }
            Some(SummaryCheck::Matches) | None => {}
        }
        if !matches!(self.target, LibtestTarget::Doctest(_)) {
            self.completed_batches += 1;
        }
        let target_label = self.target.name().to_owned();
        let tally = &mut self.tally;
        push_unique_str(&mut tally.batch_targets, target_label);
        tally.executed = tally
            .executed
            .saturating_add(counts.results.passed + counts.results.failed);
        tally.passed = tally.passed.saturating_add(counts.results.passed);
        tally.failed = tally.failed.saturating_add(counts.results.failed);
        tally.skipped = tally.skipped.saturating_add(counts.results.ignored);
        tally.filtered = tally.filtered.saturating_add(counts.filtered);
    }

    fn finish_target(&mut self) {
        match self.progress {
            Progress::Running(_) => self.fail(
                "ended without a libtest summary, or its output contained another libtest header",
            ),
            Progress::NoOutput if !self.target.name().is_empty() => {
                self.completion
                    .merge(LibtestCompletion::Uncacheable(format!(
                        "target '{}' emitted no libtest run header or summary",
                        self.target.name()
                    )));
            }
            _ => {}
        }
    }

    fn fail(&mut self, reason: &str) {
        if !matches!(self.completion, LibtestCompletion::Incomplete(_)) {
            self.completion.merge(LibtestCompletion::Incomplete(format!(
                "{} {reason}",
                self.target_description()
            )));
        }
    }

    fn target_description(&self) -> String {
        if self.target == LibtestTarget::Unnamed {
            "an unidentified target".to_owned()
        } else {
            format!("target '{}'", self.target.name())
        }
    }
}

fn count_only_result(line: &str) -> Option<(String, Outcome)> {
    let (name, status) = line.strip_prefix("test ")?.rsplit_once(" ... ")?;
    let outcome = match status {
        "ok" => Outcome::Passed,
        "FAILED" => Outcome::Failed,
        _ => return None,
    };
    Some((name.to_owned(), outcome))
}

fn header(line: &str) -> Option<u64> {
    let (count, suffix) = line.strip_prefix("running ")?.split_once(' ')?;
    matches!(suffix, "test" | "tests").then_some(())?;
    count.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::{Libtest, LibtestCompletion, LibtestTarget, Verification};

    #[test]
    fn libtest_output_is_counted() {
        let mut libtest = Libtest::new(Verification::Corroborate);
        libtest.enter_target(LibtestTarget::Doctest("fx::doctest".to_owned()));
        for line in [
            "running 3 tests",
            "test tests::ig ... ignored",
            "test tests::boom ... FAILED",
            "test src/lib.rs - doc (line 3) ... ok",
            "test result: FAILED. 1 passed; 1 failed; 1 ignored; 0 measured; 2 filtered out; finished in 0.00s",
        ] {
            libtest.line(line);
        }
        let (tally, completion) = libtest.finish();
        assert_eq!(completion, LibtestCompletion::Complete);
        let receipt = tally.receipt();
        assert_eq!(
            receipt.to_string(),
            "listed=5 picked=3 executed=2 passed=1 failed=1 skipped=1 cached=0"
        );
        assert_eq!(tally.failed_names(), ["tests::boom"]);
        assert_eq!(tally.passed_tests[0].name, "src/lib.rs - doc (line 3)");
        assert_eq!(tally.ignored_tests[0].name, "tests::ig");
        assert!(!receipt.is_cacheable_pass());
        assert!(tally.names_every_test());
    }

    #[test]
    fn terse_output_names_no_test() {
        let mut libtest = Libtest::new(Verification::Corroborate);
        libtest.enter_target(LibtestTarget::Test("fx".to_owned()));
        libtest.line("running 2 tests");
        libtest.line("..");
        libtest.line("test result: ok. 2 passed; 0 failed; 0 ignored");
        let (tally, completion) = libtest.finish();
        assert_eq!(completion, LibtestCompletion::Complete);
        assert!(tally.receipt().is_cacheable_pass());
        assert!(!tally.names_every_test());
        assert!(!tally.ran_doctests());
        assert_eq!(tally.batch_targets, ["fx"]);
    }

    #[test]
    fn unnamed_terse_batch_records_empty_target_identity() {
        let mut libtest = Libtest::new(Verification::Corroborate);
        libtest.line("running 2 tests");
        libtest.line("..");
        libtest.line("test result: ok. 2 passed; 0 failed; 0 ignored");
        let (tally, completion) = libtest.finish();
        assert_eq!(completion, LibtestCompletion::Complete);
        assert_eq!(tally.batch_targets, [""]);
    }

    #[test]
    fn terse_failure_markers_preserve_the_result_counts() {
        let mut libtest = Libtest::new(Verification::Corroborate);
        libtest.enter_target(LibtestTarget::Test("fx".to_owned()));
        libtest.line("running 3 tests");
        libtest.line(".Fi");
        libtest.line("test result: FAILED. 1 passed; 1 failed; 1 ignored");
        let (tally, completion) = libtest.finish();
        let receipt = tally.receipt();
        assert_eq!(completion, LibtestCompletion::Complete);
        assert_eq!((receipt.passed, receipt.failed, receipt.skipped), (1, 1, 1));
    }

    #[test]
    fn a_failure_status_on_its_own_line_preserves_the_test_name() {
        let mut libtest = Libtest::new(Verification::Corroborate);
        libtest.enter_target(LibtestTarget::Test("fx".to_owned()));
        libtest.line("running 1 test");
        libtest.line("test tests::broken ... raw output");
        libtest.line("FAILED");
        libtest.line("test result: FAILED. 0 passed; 1 failed; 0 ignored");
        let (tally, completion) = libtest.finish();
        assert_eq!(completion, LibtestCompletion::Complete);
        assert_eq!(tally.failed_names(), ["tests::broken"]);
    }

    #[test]
    fn a_batch_before_the_first_named_target_is_rejected() {
        let mut libtest = Libtest::new(Verification::Corroborate);
        for line in [
            "running 1 test",
            "test unnamed ... ok",
            "test result: ok. 1 passed; 0 failed; 0 ignored",
        ] {
            libtest.line(line);
        }
        libtest.enter_target(LibtestTarget::Test("fx".to_owned()));
        for line in [
            "running 1 test",
            "test named ... ok",
            "test result: ok. 1 passed; 0 failed; 0 ignored",
        ] {
            libtest.line(line);
        }
        let (_, completion) = libtest.finish_with_inventory(1, false);
        assert!(
            matches!(completion, LibtestCompletion::Incomplete(reason) if reason.contains("before Cargo identified its target"))
        );
    }

    #[test]
    fn measured_benchmarks_complete_a_batch() {
        let mut libtest = Libtest::new(Verification::Corroborate);
        libtest.enter_target(LibtestTarget::Test("fx".to_owned()));
        libtest.line("running 1 test");
        libtest.line("test bench ... bench:          10 ns/iter (+/- 2)");
        libtest.line("test result: ok. 0 passed; 0 failed; 0 ignored; 1 measured; 2 filtered out");
        let (tally, completion) = libtest.finish();
        assert_eq!(completion, LibtestCompletion::Complete);
        let receipt = tally.receipt();
        assert_eq!((receipt.listed, receipt.picked, receipt.passed), (3, 1, 0));
    }

    #[test]
    fn mismatched_summary_fails_even_if_a_later_target_finishes() {
        let mut libtest = Libtest::new(Verification::Corroborate);
        libtest.enter_target(LibtestTarget::Test("fx::b".to_owned()));
        libtest.line("running 3 tests");
        libtest.line("test result: ok. 1 passed; 0 failed; 1 ignored");
        libtest.enter_target(LibtestTarget::Test("fx::a".to_owned()));
        libtest.line("running 1 test");
        libtest.line("test a ... ok");
        libtest.line("test result: ok. 1 passed; 0 failed; 0 ignored");
        let (tally, completion) = libtest.finish();
        assert!(
            matches!(completion, LibtestCompletion::Incomplete(reason) if reason.contains("'fx::b'") && reason.contains("does not match"))
        );
        assert_eq!((tally.receipt().listed, tally.receipt().passed), (4, 1));
    }

    #[test]
    fn forged_summary_without_individual_results_is_rejected() {
        let mut libtest = Libtest::new(Verification::Corroborate);
        libtest.enter_target(LibtestTarget::Test("fx::it".to_owned()));
        libtest.line("running 1 test");
        libtest.line("test result: ok. 1 passed; 0 failed; 0 ignored");
        let (_, completion) = libtest.finish();
        assert!(
            matches!(completion, LibtestCompletion::Incomplete(reason) if reason.contains("does not match its test results"))
        );
    }

    #[test]
    fn early_exit_without_summary_is_rejected() {
        let mut libtest = Libtest::new(Verification::Corroborate);
        libtest.enter_target(LibtestTarget::Test("fx::b".to_owned()));
        libtest.line("running 2 tests");
        libtest.line("test a ... ok");
        let (_, completion) = libtest.finish();
        assert!(
            matches!(completion, LibtestCompletion::Incomplete(reason) if reason.contains("ended without a libtest summary"))
        );
    }

    #[test]
    fn failed_status_with_zero_failures_is_rejected() {
        let mut libtest = Libtest::new(Verification::Corroborate);
        libtest.enter_target(LibtestTarget::Test("fx::it".to_owned()));
        libtest.line("running 1 test");
        libtest.line("test a ... ok");
        libtest.line("test result: FAILED. 1 passed; 0 failed; 0 ignored");
        let (_, completion) = libtest.finish();
        assert!(
            matches!(completion, LibtestCompletion::Incomplete(reason) if reason.contains("does not match"))
        );
    }

    #[test]
    fn ok_status_with_nonzero_failures_is_rejected() {
        let mut libtest = Libtest::new(Verification::Corroborate);
        libtest.enter_target(LibtestTarget::Test("fx::it".to_owned()));
        libtest.line("running 1 test");
        libtest.line("test a ... FAILED");
        libtest.line("test result: ok. 0 passed; 1 failed; 0 ignored");
        let (_, completion) = libtest.finish();
        assert!(
            matches!(completion, LibtestCompletion::Incomplete(reason) if reason.contains("does not match"))
        );
    }
}
