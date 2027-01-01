// Copyright 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0
// Modified to retain only statement boundaries and PostgreSQL keywords.

use super::{Incomplete, IncompleteReason};

#[derive(Clone, Copy)]
pub(super) enum Token<'a> {
    Word(&'a str),
    OpenParen,
    CloseParen,
    Semicolon,
    Comma,
    Identifier,
    String,
    Other,
}

impl Token<'_> {
    pub(super) fn is(self, keyword: &str) -> bool {
        matches!(self, Self::Word(word) if word.eq_ignore_ascii_case(keyword))
    }
}

pub(super) struct Lexer<'a> {
    rest: &'a str,
    line: usize,
    offset: usize,
}

impl<'a> Lexer<'a> {
    pub(super) fn new(text: &'a str) -> Self {
        Self {
            rest: text,
            line: 1,
            offset: 0,
        }
    }

    pub(super) fn next(&mut self) -> Result<Option<(usize, usize, Token<'a>)>, Incomplete> {
        while let Some(character) = self.rest.chars().next() {
            let line = self.line;
            let offset = self.offset;
            let token = match character {
                '-' if self.rest.starts_with("--") => {
                    self.advance(self.rest.find(['\n', '\r']).unwrap_or(self.rest.len()));
                    continue;
                }
                '/' if self.rest.starts_with("/*") => {
                    self.block_comment(line)?;
                    continue;
                }
                ' ' | '\t' | '\n' | '\r' | '\x0c' | '\x0b' => {
                    self.advance(1);
                    continue;
                }
                'e' | 'E' if self.rest.as_bytes().get(1) == Some(&b'\'') => {
                    self.advance(1);
                    self.quoted('\'', true, line)?;
                    Token::String
                }
                '\'' | '"' => {
                    self.quoted(character, false, line)?;
                    if character == '\'' {
                        Token::String
                    } else {
                        Token::Identifier
                    }
                }
                '$' => {
                    if let Some(tag) = dollar_tag(self.rest) {
                        let Some(end) = self.rest[tag.len()..].find(tag) else {
                            return Err(Incomplete {
                                line,
                                reason: IncompleteReason::UnterminatedDollarQuote,
                            });
                        };
                        self.advance(end + 2 * tag.len());
                        Token::String
                    } else {
                        self.advance(1);
                        Token::Other
                    }
                }
                character if word_start(character) => {
                    let end = self
                        .rest
                        .find(|c: char| !(word_start(c) || c.is_ascii_digit() || c == '$'))
                        .unwrap_or(self.rest.len());
                    let word = &self.rest[..end];
                    self.advance(end);
                    Token::Word(word)
                }
                '\\' => {
                    return Err(Incomplete {
                        line,
                        reason: IncompleteReason::ClientCommand,
                    });
                }
                character => {
                    self.advance(character.len_utf8());
                    match character {
                        '(' => Token::OpenParen,
                        ')' => Token::CloseParen,
                        ';' => Token::Semicolon,
                        ',' => Token::Comma,
                        _ => Token::Other,
                    }
                }
            };
            return Ok(Some((line, offset, token)));
        }
        Ok(None)
    }

    fn advance(&mut self, bytes: usize) {
        let (consumed, rest) = self.rest.split_at(bytes);
        for (offset, newline) in consumed.match_indices(['\r', '\n']) {
            if newline == "\n" || self.rest.as_bytes().get(offset + 1) != Some(&b'\n') {
                self.line += 1;
            }
        }
        self.offset += bytes;
        self.rest = rest;
    }

    fn block_comment(&mut self, line: usize) -> Result<(), Incomplete> {
        self.advance(2);
        let mut depth = 1;
        while let Some(offset) = self.rest.find(['/', '*']) {
            self.advance(offset);
            if self.rest.starts_with("/*") {
                self.advance(2);
                depth += 1;
            } else if self.rest.starts_with("*/") {
                self.advance(2);
                depth -= 1;
                if depth == 0 {
                    return Ok(());
                }
            } else {
                self.advance(1);
            }
        }
        Err(Incomplete {
            line,
            reason: IncompleteReason::UnterminatedBlockComment,
        })
    }

    fn quoted(&mut self, quote: char, escapes: bool, line: usize) -> Result<(), Incomplete> {
        self.advance(1);
        while let Some(character) = self.rest.chars().next() {
            self.advance(character.len_utf8());
            if character == '\\' && quote == '\'' {
                if !escapes {
                    // Ordinary string escapes depend on standard_conforming_strings.
                    return Err(Incomplete {
                        line,
                        reason: IncompleteReason::AmbiguousStringEscape,
                    });
                }
                if let Some(escaped) = self.rest.chars().next() {
                    self.advance(escaped.len_utf8());
                }
            } else if character == quote {
                if !self.rest.starts_with(quote) {
                    return Ok(());
                }
                self.advance(1);
            }
        }
        let reason = if quote == '\'' {
            IncompleteReason::UnterminatedString
        } else {
            IncompleteReason::UnterminatedIdentifier
        };
        Err(Incomplete { line, reason })
    }
}

fn word_start(character: char) -> bool {
    character.is_ascii_alphabetic() || character == '_' || !character.is_ascii()
}

fn dollar_tag(text: &str) -> Option<&str> {
    let rest = text.strip_prefix('$')?;
    if rest.starts_with('$') {
        return Some(&text[..2]);
    }
    if !rest.starts_with(word_start) {
        return None;
    }
    let end = rest.find(|c: char| !(word_start(c) || c.is_ascii_digit()))?;
    rest[end..].starts_with('$').then(|| &text[..end + 2])
}
