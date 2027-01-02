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
    /// Builds a minimal, sanitized diff representing only the `build.target-dir`
    /// change. Never copies raw lines, inline comments, or sibling fields from
    /// the source file into previews or `Debug` output.
    pub(super) fn for_target_dir(before_value: Option<&str>, after_value: Option<&str>) -> Self {
        if before_value == after_value {
            return Self { lines: Vec::new() };
        }
        let mut lines = Vec::new();
        if let Some(old) = before_value {
            lines.push(DiffLine {
                kind: DiffKind::Removed,
                text: format!("target-dir = {}", encode_toml_value(old)),
            });
        }
        if let Some(new) = after_value {
            lines.push(DiffLine {
                kind: DiffKind::Added,
                text: format!("target-dir = {}", encode_toml_value(new)),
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

fn encode_toml_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
