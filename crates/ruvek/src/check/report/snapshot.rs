// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::cell::OnceCell;
use std::ops::Range;

use super::Excerpt;
use super::line_index::{LineColumn, LineIndex};

const MAX_WIDTH: usize = 120;

pub(in crate::check) struct Snapshot<'a> {
    text: &'a str,
    lines: OnceCell<LineIndex>,
}

type Captured = ((usize, usize), (usize, usize), Option<Excerpt>);

impl<'a> Snapshot<'a> {
    pub(in crate::check) fn new(text: &'a str) -> Self {
        Self {
            text,
            lines: OnceCell::new(),
        }
    }

    pub(super) fn capture(&self, bytes: Range<usize>) -> Option<Captured> {
        self.text.get(bytes.clone())?;
        let lines = self.lines.get_or_init(|| LineIndex::new(self.text));
        let LineColumn { line, column } = lines.line_column(self.text, bytes.start);
        let excerpt = clipped(lines.line_text(self.text, line), column);
        Some(((line, column), (bytes.start, bytes.end), excerpt))
    }

    pub(in crate::check) fn position(&self, offset: usize) -> Option<(usize, usize)> {
        self.text.get(offset..)?;
        let lines = self.lines.get_or_init(|| LineIndex::new(self.text));
        let LineColumn { line, column } = lines.line_column(self.text, offset);
        Some((line, column))
    }
}

fn clipped(line: &str, column: usize) -> Option<Excerpt> {
    if line.is_empty() {
        return None;
    }
    // Keep the beginning of short lines and shift long lines to include the location.
    let skip = if column > MAX_WIDTH {
        (column - 1 - MAX_WIDTH / 2).min(line.chars().count().saturating_sub(MAX_WIDTH))
    } else {
        0
    };
    let start = line
        .char_indices()
        .nth(skip)
        .map_or(line.len(), |(at, _)| at);
    let rest = &line[start..];
    let end = rest
        .char_indices()
        .nth(MAX_WIDTH)
        .map_or(rest.len(), |(at, _)| at);
    Some(Excerpt {
        text: rest[..end].into(),
        column: skip + 1,
        truncated: start > 0 || end < rest.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clips_a_long_line_on_a_character_boundary() {
        let text = "é".repeat(MAX_WIDTH + 30);
        let excerpt = clipped(&text, 146).unwrap();
        assert_eq!(excerpt.column(), 31);
        assert_eq!(excerpt.text().chars().count(), MAX_WIDTH);
        assert!(excerpt.is_truncated());
    }
}
