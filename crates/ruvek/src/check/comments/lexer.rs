// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::ops::Range;

#[expect(
    dead_code,
    reason = "mechanically ported scanner retains token and last_line fields"
)]
#[path = "scan.rs"]
mod scan;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokenKind {
    Ident,
    Lifetime,
    Number,
    String,
    RawString,
    Char,
    Open,
    Close,
    Punct,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Token {
    kind: TokenKind,
    span: Span,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CommentKind {
    Line,
    Block,
    Doc,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Comment {
    pub(super) kind: CommentKind,
    pub(super) span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Span {
    pub(super) range: Range<usize>,
    pub(super) line: usize,
    pub(super) column: usize,
    pub(super) end_line: usize,
}

impl Comment {
    pub(super) fn text<'a>(&self, source: &'a str) -> &'a str {
        source.get(self.span.range.clone()).unwrap_or_default()
    }
}

/// Scans `source` starting at byte offset `prefix` (after BOM and shebang) and returns all
/// comment tokens with byte ranges adjusted to the full `source` coordinate space.
pub(super) fn scan_comments(source: &str, prefix: usize) -> Vec<Comment> {
    let body = source.get(prefix..).unwrap_or_default();
    let mut comments = scan::scan(body).comments;
    for comment in &mut comments {
        let start = prefix + comment.span.range.start;
        let mut end = prefix + comment.span.range.end;
        if comment.kind != CommentKind::Block
            && source.as_bytes().get(end.saturating_sub(1)) == Some(&b'\r')
        {
            end = end.saturating_sub(1);
        }
        comment.span.range = start..end;
    }
    comments
}
