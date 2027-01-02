// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Minimal line-level diff representation for configuration previews.

use std::fmt;

/// Classification of a single line in a [`ConfigDiff`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DiffKind {
    Context,
    Removed,
    Added,
}

/// One line in a minimal configuration diff.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffLine {
    kind: DiffKind,
    text: String,
}

impl DiffLine {
    /// Whether this line is context, removed, or added.
    #[must_use]
    pub const fn kind(&self) -> DiffKind {
        self.kind
    }

    /// Line text without a trailing newline.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }
}

/// Minimal line-level diff between original and proposed configuration text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigDiff {
    lines: Vec<DiffLine>,
}

impl ConfigDiff {
    /// Builds a minimal diff between `before` and `after`.
    ///
    /// Returns an empty diff when `before == after`.
    pub(super) fn between(before: &str, after: &str) -> Self {
        if before == after {
            return Self { lines: Vec::new() };
        }
        let old_lines: Vec<&str> = split_lines(before);
        let new_lines: Vec<&str> = split_lines(after);

        let prefix = old_lines
            .iter()
            .zip(new_lines.iter())
            .take_while(|(a, b)| a == b)
            .count();

        let old_rem = old_lines.len() - prefix;
        let new_rem = new_lines.len() - prefix;
        let suffix = old_lines[prefix..]
            .iter()
            .rev()
            .zip(new_lines[prefix..].iter().rev())
            .take(old_rem.min(new_rem))
            .take_while(|(a, b)| a == b)
            .count();

        let old_mid_end = old_lines.len() - suffix;
        let new_mid_end = new_lines.len() - suffix;

        let mut lines = Vec::new();
        let ctx_before_start = prefix.saturating_sub(1);
        for &line in &old_lines[ctx_before_start..prefix] {
            lines.push(DiffLine {
                kind: DiffKind::Context,
                text: line.to_owned(),
            });
        }
        for &line in &old_lines[prefix..old_mid_end] {
            lines.push(DiffLine {
                kind: DiffKind::Removed,
                text: line.to_owned(),
            });
        }
        for &line in &new_lines[prefix..new_mid_end] {
            lines.push(DiffLine {
                kind: DiffKind::Added,
                text: line.to_owned(),
            });
        }
        let ctx_after_end = (old_mid_end + 1).min(old_lines.len());
        for &line in &old_lines[old_mid_end..ctx_after_end] {
            lines.push(DiffLine {
                kind: DiffKind::Context,
                text: line.to_owned(),
            });
        }

        Self { lines }
    }

    /// Returns `true` when there are no differences.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    /// Ordered diff lines.
    #[must_use]
    pub fn lines(&self) -> &[DiffLine] {
        &self.lines
    }
}

impl fmt::Display for ConfigDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for line in &self.lines {
            let prefix = match line.kind {
                DiffKind::Context => ' ',
                DiffKind::Removed => '-',
                DiffKind::Added => '+',
            };
            writeln!(f, "{prefix}{}", line.text)?;
        }
        Ok(())
    }
}

fn split_lines(text: &str) -> Vec<&str> {
    text.split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect()
}
