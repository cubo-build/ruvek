// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Minimal fenced code-block delimiter matching for Markdown example extraction.

pub(super) struct Fence {
    marker: char,
    width: usize,
}

impl Fence {
    pub(super) fn open(_line: usize, text: &str) -> Option<Self> {
        let marker = text.chars().next()?;
        if marker == '`' && text.trim_start_matches(marker).contains(marker) {
            return None;
        }
        let width = run(text, marker);
        (matches!(marker, '`' | '~') && width >= 3).then_some(Self { marker, width })
    }

    pub(super) fn closes(&self, text: &str) -> bool {
        run(text, self.marker) >= self.width
            && text.trim_start_matches(self.marker).trim().is_empty()
    }
}

fn run(text: &str, marker: char) -> usize {
    text.chars()
        .take_while(|character| *character == marker)
        .count()
}
