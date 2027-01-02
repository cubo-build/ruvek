// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Minimal, zero-dependency RFC 8259 JSON parser and deterministic encoder
//! used by `sdk::upgrade` so it compiles with `--no-default-features`.

use std::fmt::{self, Write as _};

const MAX_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum JsonValue {
    Null,
    Bool(bool),
    Uint(u64),
    String(String),
    Array(Vec<Self>),
    Object(Vec<(String, Self)>),
}

impl JsonValue {
    pub(crate) fn as_object(&self) -> Option<&[(String, Self)]> {
        match self {
            Self::Object(entries) => Some(entries),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(text) => Some(text),
            _ => None,
        }
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(flag) => Some(*flag),
            _ => None,
        }
    }

    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint(value) => Some(*value),
            _ => None,
        }
    }
}

pub(crate) fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut parser = Parser {
        input,
        bytes: input.as_bytes(),
        pos: 0,
    };
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("unexpected trailing characters after JSON value".to_owned());
    }
    Ok(value)
}

struct Parser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_DEPTH {
            return Err("JSON nesting depth exceeded".to_owned());
        }
        self.skip_ws();
        let Some(next) = self.peek() else {
            return Err("unexpected end of JSON input".to_owned());
        };
        match next {
            b'n' => self.consume_literal(b"null").map(|()| JsonValue::Null),
            b't' => self
                .consume_literal(b"true")
                .map(|()| JsonValue::Bool(true)),
            b'f' => self
                .consume_literal(b"false")
                .map(|()| JsonValue::Bool(false)),
            b'"' => self.parse_string().map(JsonValue::String),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'0'..=b'9' => self.parse_uint().map(JsonValue::Uint),
            b'-' => Err("negative numbers are not supported in report schemas".to_owned()),
            _ => Err(format!("unexpected token at byte {}", self.pos)),
        }
    }

    fn consume_literal(&mut self, literal: &[u8]) -> Result<(), String> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + literal.len()) else {
            return Err(format!("unexpected end of input at byte {}", self.pos));
        };
        if slice == literal {
            self.pos += literal.len();
            Ok(())
        } else {
            Err(format!("invalid literal at byte {}", self.pos))
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.bump();
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bump() {
                Some(b',') => {}
                Some(b']') => return Ok(JsonValue::Array(items)),
                _ => return Err(format!("expected `,` or `]` at byte {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.bump();
        self.skip_ws();
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bump() != Some(b':') {
                return Err(format!("expected `:` at byte {}", self.pos));
            }
            let value = self.parse_value(depth)?;
            entries.push((key, value));
            self.skip_ws();
            match self.bump() {
                Some(b',') => {}
                Some(b'}') => return Ok(JsonValue::Object(entries)),
                _ => return Err(format!("expected `,` or `}}` at byte {}", self.pos)),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.bump() != Some(b'"') {
            return Err(format!("expected string at byte {}", self.pos));
        }
        let mut out = String::new();
        let mut chunk_start = self.pos;
        while let Some(byte) = self.peek() {
            match byte {
                b'"' => {
                    let chunk = self
                        .input
                        .get(chunk_start..self.pos)
                        .ok_or_else(|| "invalid UTF-8 boundary".to_owned())?;
                    out.push_str(chunk);
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    let chunk = self
                        .input
                        .get(chunk_start..self.pos)
                        .ok_or_else(|| "invalid UTF-8 boundary".to_owned())?;
                    out.push_str(chunk);
                    self.pos += 1;
                    self.parse_escape(&mut out)?;
                    chunk_start = self.pos;
                }
                0x00..=0x1F => return Err("unescaped control character in JSON string".to_owned()),
                _ => self.pos += 1,
            }
        }
        Err("unterminated JSON string".to_owned())
    }

    fn parse_escape(&mut self, out: &mut String) -> Result<(), String> {
        let Some(next) = self.bump() else {
            return Err("unterminated escape sequence".to_owned());
        };
        let ch = match next {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{0008}',
            b'f' => '\u{000C}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => self.parse_unicode_escape()?,
            _ => return Err("unsupported JSON escape sequence".to_owned()),
        };
        out.push(ch);
        Ok(())
    }

    fn parse_unicode_escape(&mut self) -> Result<char, String> {
        let first = self.parse_hex4()?;
        if (0xD800..=0xDBFF).contains(&first) {
            self.consume_literal(b"\\u")?;
            let second = self.parse_hex4()?;
            if !(0xDC00..=0xDFFF).contains(&second) {
                return Err("invalid low surrogate in JSON unicode escape".to_owned());
            }
            let code = 0x10000 + ((u32::from(first) - 0xD800) << 10) + (u32::from(second) - 0xDC00);
            char::from_u32(code).ok_or_else(|| "invalid unicode scalar".to_owned())
        } else {
            char::from_u32(u32::from(first)).ok_or_else(|| "invalid unicode scalar".to_owned())
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let text = self
            .input
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| "truncated unicode escape".to_owned())?;
        let value = u16::from_str_radix(text, 16)
            .map_err(|_| "invalid hex in unicode escape".to_owned())?;
        self.pos += 4;
        Ok(value)
    }

    fn parse_uint(&mut self) -> Result<u64, String> {
        let start = self.pos;
        if self.peek() == Some(b'0') {
            self.pos += 1;
            if self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err("leading zeros are not allowed in JSON numbers".to_owned());
            }
        } else {
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err("non-integer numbers are not supported in report schemas".to_owned());
        }
        let text = self
            .input
            .get(start..self.pos)
            .ok_or_else(|| "invalid integer slice".to_owned())?;
        text.parse::<u64>()
            .map_err(|_| format!("integer out of range at byte {start}"))
    }
}

pub(crate) struct Quoted<'a>(pub(crate) &'a str);

impl fmt::Display for Quoted<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_char('"')?;
        for ch in self.0.chars() {
            match ch {
                '"' => out.write_str("\\\"")?,
                '\\' => out.write_str("\\\\")?,
                '\n' => out.write_str("\\n")?,
                '\r' => out.write_str("\\r")?,
                '\t' => out.write_str("\\t")?,
                '\0'..='\u{1f}' => write!(out, "\\u{:04x}", u32::from(ch))?,
                _ => out.write_char(ch)?,
            }
        }
        out.write_char('"')
    }
}
