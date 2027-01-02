use super::{Comment, CommentKind, Span, Token, TokenKind};

pub(super) struct Scan {
    pub(super) tokens: Vec<Token>,
    pub(super) comments: Vec<Comment>,
    pub(super) last_line: usize,
}
pub(super) fn scan(text: &str) -> Scan {
    let mut scanner = Scanner {
        text,
        pos: 0,
        line: 1,
        column: 1,
        tokens: Vec::new(),
        comments: Vec::new(),
    };
    while scanner.step() {}
    Scan {
        tokens: scanner.tokens,
        comments: scanner.comments,
        last_line: scanner.line,
    }
}

enum Lexeme {
    Token(TokenKind),
    Comment(CommentKind),
}

struct Scanner<'a> {
    text: &'a str,
    pos: usize,
    line: usize,
    column: usize,
    tokens: Vec<Token>,
    comments: Vec<Comment>,
}

impl<'a> Scanner<'a> {
    fn rest(&self) -> &'a str {
        self.text.get(self.pos..).unwrap_or_default()
    }

    fn peek(&self, ahead: usize) -> Option<char> {
        self.rest().chars().nth(ahead)
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek(0)?;
        self.pos += ch.len_utf8();
        if ch == '\n' {
            self.line += 1;
            self.column = 1;
        } else {
            self.column += 1;
        }
        Some(ch)
    }

    fn skip(&mut self, len: usize) {
        let skipped = self.rest().get(..len).unwrap_or_default();
        match skipped.rsplit_once('\n') {
            Some((before, after)) => {
                self.line += 1 + before.matches('\n').count();
                self.column = 1 + after.chars().count();
            }
            None => self.column += skipped.chars().count(),
        }
        self.pos += skipped.len();
    }

    fn eat_while(&mut self, keep: impl Fn(char) -> bool) {
        let rest = self.rest();
        self.skip(rest.find(|ch| !keep(ch)).unwrap_or(rest.len()));
    }

    fn since(&self, start: usize) -> &'a str {
        self.text.get(start..self.pos).unwrap_or_default()
    }

    fn step(&mut self) -> bool {
        self.eat_while(char::is_whitespace);
        let (start, line, column) = (self.pos, self.line, self.column);
        let Some(first) = self.peek(0) else {
            return false;
        };
        let lexeme = self.lexeme(first);
        let span = Span {
            range: start..self.pos,
            line,
            column,
            end_line: self.line,
        };
        match lexeme {
            Lexeme::Token(kind) => self.tokens.push(Token { kind, span }),
            Lexeme::Comment(kind) => self.comments.push(Comment { kind, span }),
        }
        true
    }

    fn lexeme(&mut self, first: char) -> Lexeme {
        match (first, self.peek(1)) {
            ('/', Some('/')) => Lexeme::Comment(self.line_comment()),
            ('/', Some('*')) => Lexeme::Comment(self.block_comment()),
            _ => Lexeme::Token(self.token(first)),
        }
    }

    fn token(&mut self, first: char) -> TokenKind {
        match first {
            '"' => self.quoted('"', TokenKind::String),
            '\'' => self.char_or_lifetime(),
            '(' | '[' | '{' => self.single(TokenKind::Open),
            ')' | ']' | '}' => self.single(TokenKind::Close),
            ch if is_ident_start(ch) => self.word(),
            ch if ch.is_ascii_digit() => self.number(),
            _ => self.single(TokenKind::Punct),
        }
    }

    fn single(&mut self, kind: TokenKind) -> TokenKind {
        self.bump();
        kind
    }

    fn line_comment(&mut self) -> CommentKind {
        let start = self.pos;
        self.eat_while(|ch| ch != '\n');
        let text = self.since(start);
        let outer = text.starts_with("///") && !text.starts_with("////");
        if outer || text.starts_with("//!") {
            CommentKind::Doc
        } else {
            CommentKind::Line
        }
    }

    fn block_comment(&mut self) -> CommentKind {
        let start = self.pos;
        self.skip(2);
        let mut depth = 1_usize;
        while depth > 0 {
            if self.rest().starts_with("/*") {
                self.skip(2);
                depth += 1;
            } else if self.rest().starts_with("*/") {
                self.skip(2);
                depth -= 1;
            } else if self.bump().is_none() {
                break;
            }
        }
        let text = self.since(start);
        let outer = text.starts_with("/**") && !text.starts_with("/***") && text != "/**/";
        if outer || text.starts_with("/*!") {
            CommentKind::Doc
        } else {
            CommentKind::Block
        }
    }

    fn quoted(&mut self, delimiter: char, kind: TokenKind) -> TokenKind {
        self.bump();
        while let Some(ch) = self.bump() {
            if ch == '\\' {
                self.bump();
            } else if ch == delimiter {
                break;
            }
        }
        kind
    }

    fn char_or_lifetime(&mut self) -> TokenKind {
        if self.peek(1) == Some('\\') || self.peek(2) == Some('\'') {
            return self.quoted('\'', TokenKind::Char);
        }
        self.bump();
        if self.peek(0).is_some_and(is_ident_start) {
            self.eat_while(is_ident_continue);
            TokenKind::Lifetime
        } else {
            TokenKind::Punct
        }
    }

    fn word(&mut self) -> TokenKind {
        let start = self.pos;
        self.eat_while(is_ident_continue);
        match (self.since(start), self.peek(0)) {
            (word @ ("r" | "br" | "cr"), Some('"' | '#')) => self.raw(word),
            ("b" | "c", Some('"')) => self.quoted('"', TokenKind::String),
            ("b", Some('\'')) => self.quoted('\'', TokenKind::Char),
            _ => TokenKind::Ident,
        }
    }

    fn raw(&mut self, prefix: &str) -> TokenKind {
        let rest = self.rest();
        let after = rest.trim_start_matches('#');
        let hashes = rest.len() - after.len();
        if after.starts_with('"') {
            self.skip(hashes + 1);
            let closing = format!("\"{}", "#".repeat(hashes));
            let rest = self.rest();
            let len = rest
                .find(&closing)
                .map_or(rest.len(), |end| end + closing.len());
            self.skip(len);
            return TokenKind::RawString;
        }
        if prefix == "r" && hashes == 1 && after.starts_with(is_ident_start) {
            self.skip(1);
            self.eat_while(is_ident_continue);
        }
        TokenKind::Ident
    }

    fn number(&mut self) -> TokenKind {
        let start = self.pos;
        let before = self.text.get(..start).unwrap_or_default();
        let tuple_index = before.ends_with('.') && !before.ends_with("..");
        loop {
            self.eat_while(is_ident_continue);
            let next_is_digit = self.peek(1).is_some_and(|ch| ch.is_ascii_digit());
            let fraction = self.peek(0) == Some('.') && next_is_digit;
            let signed = matches!(self.peek(0), Some('+' | '-')) && next_is_digit;
            let exponent = signed && ends_in_exponent(self.since(start));
            if tuple_index || !(fraction || exponent) {
                return TokenKind::Number;
            }
            self.bump();
        }
    }
}

fn ends_in_exponent(number: &str) -> bool {
    let radix_prefixed = ["0x", "0X", "0b", "0B", "0o", "0O"]
        .iter()
        .any(|prefix| number.starts_with(prefix));
    !radix_prefixed && number.ends_with(['e', 'E'])
}

fn is_ident_start(ch: char) -> bool {
    ch == '_' || ch.is_alphabetic()
}

fn is_ident_continue(ch: char) -> bool {
    ch == '_' || ch.is_alphanumeric()
}
