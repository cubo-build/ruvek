// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

/// A one-based source position measured in characters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LineColumn {
    /// One-based line number.
    pub line: usize,
    /// One-based character position within the line.
    pub column: usize,
}

/// Maps byte offsets of a text to 1-based lines and columns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineIndex {
    starts: Vec<usize>,
    len: usize,
}

impl LineIndex {
    /// Indexes the line starts of `text`.
    #[must_use]
    pub fn new(text: &str) -> Self {
        let breaks = text.match_indices('\n').map(|(at, _)| at + 1);
        let starts = std::iter::once(0).chain(breaks).collect();
        Self {
            starts,
            len: text.len(),
        }
    }

    /// The 1-based line that holds byte `offset`; offsets past the end map to the last line.
    #[must_use]
    pub fn line(&self, offset: usize) -> usize {
        self.starts.partition_point(|start| *start <= offset).max(1)
    }

    /// The 1-based line and column of byte `offset` in `text`, the column in characters.
    #[must_use]
    pub fn line_column(&self, text: &str, offset: usize) -> LineColumn {
        let line = self.line(offset);
        let range = self.line_range(line);
        let end = offset.clamp(range.start, range.end);
        let before = text.get(range.start..end).unwrap_or_default();
        LineColumn {
            line,
            column: before.chars().count() + 1,
        }
    }

    /// The text of 1-based `line` in `text`, without its line terminator.
    #[must_use]
    pub fn line_text<'a>(&self, text: &'a str, line: usize) -> &'a str {
        let line = text.get(self.line_range(line)).unwrap_or_default();
        line.trim_end_matches(['\n', '\r'])
    }

    fn line_range(&self, line: usize) -> std::ops::Range<usize> {
        let start = line.checked_sub(1).and_then(|index| self.starts.get(index));
        let Some(start) = start.copied() else {
            return self.len..self.len;
        };
        let end = self.starts.get(line).copied().unwrap_or(self.len);
        start..end
    }
}

#[cfg(test)]
mod tests {
    use super::{LineColumn, LineIndex};

    #[test]
    fn puts_eof_after_a_trailing_newline_on_the_next_line() {
        let text = "a\n";
        assert_eq!(
            LineIndex::new(text).line_column(text, 2),
            LineColumn { line: 2, column: 1 }
        );
    }

    #[test]
    fn maps_offsets_to_lines_and_character_columns() {
        let text = "ab\né = 1\r\nz";
        let index = LineIndex::new(text);
        assert_eq!(
            index.line_column(text, 0),
            LineColumn { line: 1, column: 1 }
        );
        assert_eq!(
            index.line_column(text, 2),
            LineColumn { line: 1, column: 3 }
        );
        assert_eq!(
            index.line_column(text, 3),
            LineColumn { line: 2, column: 1 }
        );
        assert_eq!(
            index.line_column(text, 5),
            LineColumn { line: 2, column: 2 }
        );
        assert_eq!(
            index.line_column(text, text.len() - 1),
            LineColumn { line: 3, column: 1 }
        );
        assert_eq!(
            index.line_column(text, 999),
            LineColumn { line: 3, column: 2 }
        );
    }

    #[test]
    fn returns_line_text_without_the_terminator() {
        let text = "ab\né = 1\r\nz";
        let index = LineIndex::new(text);
        assert_eq!(index.line_text(text, 1), "ab");
        assert_eq!(index.line_text(text, 2), "é = 1");
        assert_eq!(index.line_text(text, 3), "z");
        assert_eq!(index.line_text(text, 0), "");
        assert_eq!(index.line_text(text, 4), "");
    }
}
