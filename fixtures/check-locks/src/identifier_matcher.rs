use std::collections::BTreeSet;
use std::time::Instant;

use proc_macro2::{TokenStream, TokenTree};

use crate::justification::justified_lines;
use crate::{EvalReport, LocatedViolation, Location, Policy, Verdict};

/// Lexical identifier-matching baseline.
///
/// Scans `proc_macro2::TokenStream` identifiers against the short names of
/// built-in and configured lock types, ignoring `use` statements, without
/// resolving imports, aliases, type positions, or homonymous constructors.
#[must_use]
pub fn evaluate(source: &str, policy: &Policy) -> EvalReport {
    let started = Instant::now();
    let justified = justified_lines(source, &policy.tag);
    let short_names: BTreeSet<&str> = policy.short_names().into_iter().collect();

    let stream = match source.parse::<TokenStream>() {
        Ok(stream) => stream,
        Err(err) => {
            return EvalReport {
                verdict: Verdict::ParseError(err.to_string()),
                elapsed_us: started.elapsed().as_micros(),
                visited_units: 0,
            };
        }
    };

    let mut violations = Vec::new();
    let mut visited = 0usize;
    let mut in_use_stmt = false;
    scan_stream(
        stream,
        &short_names,
        &justified,
        &mut in_use_stmt,
        &mut visited,
        &mut violations,
    );

    EvalReport {
        verdict: Verdict::from_parts(violations, Vec::new()),
        elapsed_us: started.elapsed().as_micros(),
        visited_units: visited,
    }
}

fn scan_stream(
    stream: TokenStream,
    short_names: &BTreeSet<&str>,
    justified: &BTreeSet<usize>,
    in_use_stmt: &mut bool,
    visited: &mut usize,
    violations: &mut Vec<LocatedViolation>,
) {
    for tree in stream {
        *visited += 1;
        match tree {
            TokenTree::Ident(ident) => {
                let name = ident.to_string();
                if name == "use" {
                    *in_use_stmt = true;
                    continue;
                }
                if *in_use_stmt {
                    continue;
                }
                if short_names.contains(name.as_str()) {
                    let start = ident.span().start();
                    if !justified.contains(&start.line) {
                        violations.push(LocatedViolation {
                            target: name,
                            location: Location {
                                line: start.line,
                                column: start.column + 1,
                            },
                        });
                    }
                }
            }
            TokenTree::Punct(punct) => {
                if punct.as_char() == ';' {
                    *in_use_stmt = false;
                }
            }
            TokenTree::Group(group) => {
                let mut inner_use = *in_use_stmt;
                scan_stream(
                    group.stream(),
                    short_names,
                    justified,
                    &mut inner_use,
                    visited,
                    violations,
                );
            }
            TokenTree::Literal(_) => {}
        }
    }
}
