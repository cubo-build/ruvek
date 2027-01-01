//! Checks SQL text from an explicitly selected PostgreSQL migration.

// Copyright 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0
// Modified for explicit PostgreSQL transaction blocks.

mod lexer;
#[cfg(test)]
mod tests;
mod transaction;

use lexer::{Lexer, Token};
use std::ops::Range;
use transaction::Boundary;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Finding {
    pub(crate) line: usize,
    pub(crate) span: Range<usize>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Incomplete {
    pub(crate) line: usize,
    pub(crate) reason: IncompleteReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IncompleteReason {
    UnterminatedBlockComment,
    UnterminatedString,
    UnterminatedIdentifier,
    UnterminatedDollarQuote,
    AmbiguousStringEscape,
    UnbalancedParentheses,
    ClientCommand,
    CopyFromStdin,
    AtomicBlock,
    InvalidTransactionCommand,
    UnclosedTransaction,
}

/// Returns the one-based line and UTF-8 byte range of `CREATE` for each top-level
/// `CREATE [UNIQUE] INDEX CONCURRENTLY` inside an explicit transaction block.
/// The caller must identify the input as a PostgreSQL migration and supply the
/// plain SQL that will be submitted, after any templating or client expansion.
/// The scan starts outside a transaction and tracks commands in this file.
///
/// This recognizes statement prefixes and transaction boundaries in otherwise
/// valid SQL. It does not parse full command syntax, inspect dynamic SQL or
/// commands nested in other statements, or model runner transactions,
/// batching, server execution, or locking. An empty list means no match within
/// this scope. If statement boundaries cannot be analyzed, the error replaces
/// the entire file result.
pub(crate) fn check_postgres_migration(sql: &str) -> Result<Vec<Finding>, Incomplete> {
    let mut lexer = Lexer::new(sql);
    let mut transaction_open = None;
    let mut findings = Vec::new();
    let mut statement = Vec::new();
    let mut first_line = 1;
    let mut first_offset = 0;
    let mut parentheses = 0;
    let mut open_paren_line = 1;

    while let Some((line, offset, token)) = lexer.next()? {
        match token {
            Token::OpenParen => {
                parentheses += 1;
                if parentheses > 1 {
                    continue;
                }
                open_paren_line = line;
            }
            Token::CloseParen => {
                if parentheses == 0 {
                    return Err(Incomplete {
                        line,
                        reason: IncompleteReason::UnbalancedParentheses,
                    });
                }
                parentheses -= 1;
                continue;
            }
            _ if parentheses > 0 => continue,
            Token::Semicolon => {
                inspect(
                    &statement,
                    first_line,
                    first_offset,
                    &mut transaction_open,
                    &mut findings,
                )?;
                statement.clear();
                continue;
            }
            _ => {}
        }
        // Keep one token for a parenthesized group so it cannot join keywords.
        if statement.is_empty() {
            first_line = line;
            first_offset = offset;
        }
        statement.push(token);
    }

    if parentheses > 0 {
        return Err(Incomplete {
            line: open_paren_line,
            reason: IncompleteReason::UnbalancedParentheses,
        });
    }
    inspect(
        &statement,
        first_line,
        first_offset,
        &mut transaction_open,
        &mut findings,
    )?;
    if let Some(line) = transaction_open {
        return Err(Incomplete {
            line,
            reason: IncompleteReason::UnclosedTransaction,
        });
    }
    Ok(findings)
}

fn inspect(
    statement: &[Token<'_>],
    line: usize,
    offset: usize,
    transaction_open: &mut Option<usize>,
    findings: &mut Vec<Finding>,
) -> Result<(), Incomplete> {
    let starts = |words: &[&str]| starts_with(statement, words);
    let contains = |words: &[&str]| {
        statement
            .windows(words.len())
            .any(|tokens| starts_with(tokens, words))
    };

    if starts(&["COPY"]) && contains(&["FROM", "STDIN"]) {
        return Err(Incomplete {
            line,
            reason: IncompleteReason::CopyFromStdin,
        });
    }

    let routine = if starts(&["CREATE", "OR", "REPLACE"]) {
        &statement[3..]
    } else if starts(&["CREATE"]) {
        &statement[1..]
    } else {
        &[]
    };
    if starts(&["BEGIN", "ATOMIC"])
        || ((starts_with(routine, &["FUNCTION"]) || starts_with(routine, &["PROCEDURE"]))
            && contains(&["BEGIN", "ATOMIC"]))
    {
        return Err(Incomplete {
            line,
            reason: IncompleteReason::AtomicBlock,
        });
    }

    match transaction::boundary(statement) {
        Some(Boundary::Open) => {
            transaction_open.get_or_insert(line);
        }
        Some(Boundary::Close) => *transaction_open = None,
        Some(Boundary::Chain) if transaction_open.is_some() => *transaction_open = Some(line),
        Some(Boundary::Chain | Boundary::Invalid) => {
            return Err(Incomplete {
                line,
                reason: IncompleteReason::InvalidTransactionCommand,
            });
        }
        Some(Boundary::Keep) => {}
        None if transaction_open.is_some()
            && (starts(&["CREATE", "INDEX", "CONCURRENTLY"])
                || starts(&["CREATE", "UNIQUE", "INDEX", "CONCURRENTLY"])) =>
        {
            findings.push(Finding {
                line,
                span: offset..offset + "CREATE".len(),
            });
        }
        None => {}
    }
    Ok(())
}

fn starts_with(statement: &[Token<'_>], words: &[&str]) -> bool {
    statement.len() >= words.len()
        && statement
            .iter()
            .zip(words)
            .all(|(token, word)| token.is(word))
}
