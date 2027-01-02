// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use super::super::receipt::count_and_word;

#[derive(Default, PartialEq, Eq)]
pub(super) struct Counts {
    pub(super) passed: u64,
    pub(super) failed: u64,
    pub(super) ignored: u64,
    measured: u64,
}

#[derive(Default)]
pub(super) struct Results {
    counts: Counts,
    in_output: bool,
    obscured: bool,
    pending_name: Option<String>,
}

pub(super) enum SummaryCheck {
    Matches,
    Obscured,
    Inconsistent,
}

#[derive(Clone, Copy)]
pub(super) enum Outcome {
    Passed,
    Failed,
    Ignored,
    Measured,
}

impl Outcome {
    fn parse(status: &str) -> Option<Self> {
        let status = status
            .split_once(" <")
            .filter(|(_, time)| time.ends_with("s>"))
            .map_or(status, |(status, _)| status);
        match status {
            "ok" => Some(Self::Passed),
            "FAILED" => Some(Self::Failed),
            "ignored" => Some(Self::Ignored),
            status if status.starts_with("ignored, ") => Some(Self::Ignored),
            status if status.starts_with("bench: ") => Some(Self::Measured),
            _ => None,
        }
    }
}

impl Results {
    pub(super) fn read(&mut self, line: &str) -> Option<(String, Outcome)> {
        self.in_output |= matches!(line, "successes:" | "failures:");
        if self.in_output {
            self.obscured |= !line.trim().is_empty();
            return None;
        }
        if let Some((name, status)) = line
            .strip_prefix("test ")
            .and_then(|named| named.split_once(" ... "))
        {
            return self.read_named(name, status);
        }
        self.read_continuation(line)
    }

    pub(super) fn check(&self, summary: &Summary) -> SummaryCheck {
        if self.counts == summary.results {
            SummaryCheck::Matches
        } else if self.obscured {
            SummaryCheck::Obscured
        } else {
            SummaryCheck::Inconsistent
        }
    }

    fn read_named(&mut self, name: &str, status: &str) -> Option<(String, Outcome)> {
        self.pending_name = None;
        if let Some(outcome) = Outcome::parse(status) {
            self.record(outcome);
            return Some((name.to_owned(), outcome));
        }
        self.pending_name = Some(name.to_owned());
        self.obscured |= !status.is_empty();
        None
    }

    fn read_continuation(&mut self, line: &str) -> Option<(String, Outcome)> {
        if let Some(outcome) = Outcome::parse(line)
            && let Some(name) = self.pending_name.take()
        {
            self.record(outcome);
            return Some((name, outcome));
        }
        if line.ends_with(" --- FAILED") {
            self.record(Outcome::Failed);
        } else if let Some(short) = terse_results(line.trim()) {
            for result in short.bytes() {
                self.record(match result {
                    b'.' => Outcome::Passed,
                    b'F' => Outcome::Failed,
                    _ => Outcome::Ignored,
                });
            }
        } else {
            self.obscured = true;
        }
        None
    }

    fn record(&mut self, outcome: Outcome) {
        let count = match outcome {
            Outcome::Passed => &mut self.counts.passed,
            Outcome::Failed => &mut self.counts.failed,
            Outcome::Ignored => &mut self.counts.ignored,
            Outcome::Measured => &mut self.counts.measured,
        };
        *count = count.saturating_add(1);
    }
}

fn terse_results(line: &str) -> Option<&str> {
    let (results, progress) = line.split_once(' ').unwrap_or((line, ""));
    if !progress.is_empty() {
        let (done, total) = progress.split_once('/')?;
        done.parse::<u64>().ok()?;
        total.parse::<u64>().ok()?;
    }
    results
        .bytes()
        .all(|result| matches!(result, b'.' | b'i' | b'F'))
        .then_some(results)
}

pub(super) struct Summary {
    pub(super) results: Counts,
    pub(super) filtered: u64,
}

impl Summary {
    pub(super) fn parse(summary: &str) -> Option<Self> {
        let (status, counts) = summary.split_once(". ")?;
        let mut counts = counts.split(';').filter_map(count_and_word);
        let mut summary = Self {
            results: Counts {
                passed: expect_count(counts.next()?, "passed")?,
                failed: expect_count(counts.next()?, "failed")?,
                ignored: expect_count(counts.next()?, "ignored")?,
                measured: 0,
            },
            filtered: 0,
        };
        for (count, kind) in counts {
            match kind {
                "measured" => summary.results.measured = count,
                "filtered" => summary.filtered = count,
                _ => {}
            }
        }
        let status_matches = match status {
            "ok" => summary.results.failed == 0,
            "FAILED" => summary.results.failed > 0,
            _ => false,
        };
        status_matches.then_some(summary)
    }

    pub(super) fn total(&self) -> Option<u64> {
        let counts = &self.results;
        counts
            .passed
            .checked_add(counts.failed)?
            .checked_add(counts.ignored)?
            .checked_add(counts.measured)
    }
}

fn expect_count((count, word): (u64, &str), expected: &str) -> Option<u64> {
    (word == expected).then_some(count)
}
