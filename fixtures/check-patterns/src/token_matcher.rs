use std::time::Instant;

use proc_macro2::{TokenStream, TokenTree};

use crate::{EvalOutcome, Verdict};

const LOCK_TOKENS: &[&str] = &[
    "Mutex",
    "RwLock",
    "MutexGuard",
    "RwLockReadGuard",
    "RwLockWriteGuard",
    "Lock",
    "lock",
    "read",
    "write",
];

/// Lexical token/name-matching baseline without AST scope or lifetime tracking.
pub fn evaluate(source: &str) -> EvalOutcome {
    let start = Instant::now();
    let stream: TokenStream = match source.parse() {
        Ok(tokens) => tokens,
        Err(err) => {
            return EvalOutcome {
                verdict: Verdict::Inconclusive {
                    await_line: 0,
                    binding: None,
                    reason: format!("lex error: {err}"),
                },
                findings_count: 0,
                elapsed_micros: start.elapsed().as_micros(),
            };
        }
    };

    let mut saw_async = false;
    let mut lock_tokens: Vec<(String, usize)> = Vec::new();
    let mut await_lines: Vec<usize> = Vec::new();

    collect_tokens(stream, &mut saw_async, &mut lock_tokens, &mut await_lines);

    let elapsed_micros = start.elapsed().as_micros();
    if saw_async
        && !lock_tokens.is_empty()
        && let Some(&await_line) = await_lines.first()
    {
        let (first_token, _) = &lock_tokens[0];
        return EvalOutcome {
            verdict: Verdict::Detected {
                await_line,
                binding: first_token.clone(),
                reason: format!("token `{first_token}` co-occurs with `.await`"),
            },
            findings_count: lock_tokens.len(),
            elapsed_micros,
        };
    }

    EvalOutcome {
        verdict: Verdict::Clean,
        findings_count: 0,
        elapsed_micros,
    }
}

fn collect_tokens(
    stream: TokenStream,
    saw_async: &mut bool,
    lock_tokens: &mut Vec<(String, usize)>,
    await_lines: &mut Vec<usize>,
) {
    let mut prev_dot = false;
    for tree in stream {
        match tree {
            TokenTree::Ident(ident) => {
                let text = ident.to_string();
                let line = ident.span().start().line;
                if text == "async" {
                    *saw_async = true;
                } else if prev_dot && text == "await" {
                    await_lines.push(line);
                } else if LOCK_TOKENS.contains(&text.as_str()) {
                    lock_tokens.push((text, line));
                }
                prev_dot = false;
            }
            TokenTree::Punct(punct) => {
                prev_dot = punct.as_char() == '.';
            }
            TokenTree::Group(group) => {
                prev_dot = false;
                collect_tokens(group.stream(), saw_async, lock_tokens, await_lines);
            }
            TokenTree::Literal(_) => {
                prev_dot = false;
            }
        }
    }
}
