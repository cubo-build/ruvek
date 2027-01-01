use super::{Token, starts_with};

pub(super) enum Boundary {
    Open,
    Close,
    Keep,
    Chain,
    Invalid,
}

pub(super) fn boundary(statement: &[Token<'_>]) -> Option<Boundary> {
    let [first, rest @ ..] = statement else {
        return None;
    };
    if first.is("BEGIN") {
        return Some(open(without_transaction_keyword(rest)));
    }
    if first.is("START") {
        return Some(if starts_with(rest, &["TRANSACTION"]) {
            open(&rest[1..])
        } else {
            Boundary::Invalid
        });
    }
    if first.is("PREPARE") && starts_with(rest, &["TRANSACTION"]) {
        return match &rest[1..] {
            [Token::String] => Some(Boundary::Close),
            [Token::OpenParen, ..] => None,
            remainder if starts_with(remainder, &["AS"]) => None,
            _ => Some(Boundary::Invalid),
        };
    }
    if ["COMMIT", "END", "ROLLBACK", "ABORT"]
        .iter()
        .any(|word| first.is(word))
    {
        return Some(close(*first, rest));
    }
    None
}

fn without_transaction_keyword<'a, 'sql>(tokens: &'a [Token<'sql>]) -> &'a [Token<'sql>] {
    if starts_with(tokens, &["WORK"]) || starts_with(tokens, &["TRANSACTION"]) {
        &tokens[1..]
    } else {
        tokens
    }
}

fn open(mut modes: &[Token<'_>]) -> Boundary {
    const MODES: &[&[&str]] = &[
        &["ISOLATION", "LEVEL", "SERIALIZABLE"],
        &["ISOLATION", "LEVEL", "REPEATABLE", "READ"],
        &["ISOLATION", "LEVEL", "READ", "COMMITTED"],
        &["ISOLATION", "LEVEL", "READ", "UNCOMMITTED"],
        &["READ", "WRITE"],
        &["READ", "ONLY"],
        &["DEFERRABLE"],
        &["NOT", "DEFERRABLE"],
    ];
    while !modes.is_empty() {
        let Some(mode) = MODES.iter().find(|mode| starts_with(modes, mode)) else {
            return Boundary::Invalid;
        };
        modes = &modes[mode.len()..];
        if let [Token::Comma, rest @ ..] = modes {
            if rest.is_empty() {
                return Boundary::Invalid;
            }
            modes = rest;
        }
    }
    Boundary::Open
}

fn close(first: Token<'_>, rest: &[Token<'_>]) -> Boundary {
    if (first.is("COMMIT") || first.is("ROLLBACK")) && starts_with(rest, &["PREPARED"]) {
        return match &rest[1..] {
            [Token::String] => Boundary::Keep,
            _ => Boundary::Invalid,
        };
    }
    let rest = without_transaction_keyword(rest);
    if first.is("ROLLBACK") && starts_with(rest, &["TO"]) {
        let name = if starts_with(rest, &["TO", "SAVEPOINT"]) {
            &rest[2..]
        } else {
            &rest[1..]
        };
        return match name {
            [Token::Word(_) | Token::Identifier] => Boundary::Keep,
            _ => Boundary::Invalid,
        };
    }
    match rest {
        [] => Boundary::Close,
        [and, chain] if and.is("AND") && chain.is("CHAIN") => Boundary::Chain,
        [and, no, chain] if and.is("AND") && no.is("NO") && chain.is("CHAIN") => Boundary::Close,
        _ => Boundary::Invalid,
    }
}
