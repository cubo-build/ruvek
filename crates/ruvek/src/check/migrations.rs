use std::fs;
use std::path::{Path, PathBuf};

use super::sql::{IncompleteReason, check_postgres_migration};
use super::{CheckReport, Kind};

/// Check files explicitly declared to be PostgreSQL migrations by the caller.
///
/// Paths are taken literally. The check does not discover files or infer a
/// dialect. An empty selection, unreadable input or unresolved analysis makes
/// the report incomplete.
pub fn check_postgres_migrations(paths: &[PathBuf]) -> CheckReport {
    let mut report = CheckReport {
        postgres: true,
        ..CheckReport::default()
    };
    if paths.is_empty() {
        report.record(
            Path::new("."),
            None,
            Kind::PostgresInput,
            "at least one PostgreSQL migration file is required",
        );
    }
    let mut paths: Vec<_> = paths.iter().collect();
    paths.sort_unstable();
    paths.dedup();
    for path in paths {
        let text = match fs::symlink_metadata(path).and_then(|metadata| {
            if metadata.is_file() {
                fs::read_to_string(path)
            } else {
                Err(std::io::Error::other("expected a regular migration file"))
            }
        }) {
            Ok(text) if !text.trim().is_empty() => text,
            Ok(_) => {
                report.record(path, None, Kind::PostgresInput, "migration file is empty");
                continue;
            }
            Err(error) => {
                report.record(path, None, Kind::PostgresInput, error.to_string());
                continue;
            }
        };
        match check_postgres_migration(&text) {
            Ok(findings) => {
                report.examined += 1;
                for finding in findings {
                    let column = text[..finding.span.start]
                        .rsplit(['\r', '\n'])
                        .next()
                        .unwrap_or_default()
                        .chars()
                        .count()
                        + 1;
                    report.record(
                        path,
                        Some((finding.line, column)),
                        Kind::PostgresViolation,
                        "CREATE INDEX CONCURRENTLY is inside an explicit transaction",
                    );
                }
            }
            Err(error) => report.record(
                path,
                Some((error.line, 1)),
                Kind::PostgresAnalysis,
                match error.reason {
                    IncompleteReason::UnterminatedBlockComment => "unterminated block comment",
                    IncompleteReason::UnterminatedString => "unterminated string",
                    IncompleteReason::UnterminatedIdentifier => "unterminated quoted identifier",
                    IncompleteReason::UnterminatedDollarQuote => "unterminated dollar quote",
                    IncompleteReason::AmbiguousStringEscape => {
                        "ambiguous escape in an ordinary string"
                    }
                    IncompleteReason::UnbalancedParentheses => "unbalanced parentheses",
                    IncompleteReason::ClientCommand => {
                        "client commands are outside the SQL analysis scope"
                    }
                    IncompleteReason::CopyFromStdin => {
                        "COPY FROM STDIN is outside the SQL analysis scope"
                    }
                    IncompleteReason::AtomicBlock => {
                        "BEGIN ATOMIC is outside the SQL analysis scope"
                    }
                    IncompleteReason::InvalidTransactionCommand => "unresolved transaction command",
                    IncompleteReason::UnclosedTransaction => {
                        "explicit transaction has no closing boundary"
                    }
                },
            ),
        }
    }
    report.diagnostics.sort();
    report
}
