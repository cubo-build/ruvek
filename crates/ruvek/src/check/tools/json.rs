// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! A strict RFC 8259 JSON reader for Cargo metadata and tool output.

use std::fmt;

const MAX_DEPTH: usize = 128;

/// A parsed JSON value; numbers keep their source text and objects keep member order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Json {
    /// The literal `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number as written in the source.
    Number(String),
    /// A decoded string.
    String(String),
    /// Values in source order.
    Array(Vec<Json>),
    /// An object's members in source order.
    Object(Vec<(String, Json)>),
}

/// Why a text is not valid JSON, and the byte offset where reading stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SyntaxError {
    offset: usize,
    reason: &'static str,
}

impl std::error::Error for SyntaxError {}

impl fmt::Display for SyntaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid JSON at byte {}: {}", self.offset, self.reason)
    }
}

impl Json {
    /// Parses one JSON text, rejecting trailing characters.
    pub(crate) fn parse(text: &str) -> Result<Self, SyntaxError> {
        let mut parser = Parser {
            bytes: text.as_bytes(),
            at: 0,
        };
        let value = parser.value(0)?;
        parser.skip_space();
        if parser.at == parser.bytes.len() {
            Ok(value)
        } else {
            Err(parser.error("trailing characters"))
        }
    }

    /// The member named `key` of an object.
    #[must_use]
    pub(crate) fn get(&self, key: &str) -> Option<&Self> {
        let Self::Object(members) = self else {
            return None;
        };
        members
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }

    /// The value at a path of nested object keys.
    #[must_use]
    pub(crate) fn at(&self, keys: &[&str]) -> Option<&Self> {
        keys.iter().try_fold(self, |value, key| value.get(key))
    }

    /// The contents of a string.
    #[must_use]
    pub(crate) fn text(&self) -> Option<&str> {
        if let Self::String(text) = self {
            Some(text)
        } else {
            None
        }
    }

    /// A number that fits in a `usize`.
    #[must_use]
    pub(crate) fn usize_number(&self) -> Option<usize> {
        if let Self::Number(digits) = self {
            digits.parse().ok()
        } else {
            None
        }
    }

    /// The items of an array, or nothing for other values.
    #[must_use]
    pub(crate) fn items(&self) -> &[Self] {
        if let Self::Array(items) = self {
            items
        } else {
            &[]
        }
    }
}

pub(crate) fn json_trim(text: &str) -> &str {
    text.trim_matches([' ', '\t', '\n', '\r'])
}

pub(crate) fn json_lines<'a>(
    lines: impl Iterator<Item = &'a str>,
) -> impl Iterator<Item = Result<Json, String>> {
    lines
        .map(json_trim)
        .filter(|line| !line.is_empty())
        .map(|line| Json::parse(line).map_err(|error| format!("{error} in `{line}`")))
}

struct Parser<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    const fn error(&self, reason: &'static str) -> SyntaxError {
        SyntaxError {
            offset: self.at,
            reason,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn next(&mut self) -> Result<u8, SyntaxError> {
        let byte = self.peek().ok_or_else(|| self.error("unexpected end"))?;
        self.at += 1;
        Ok(byte)
    }

    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn literal(&mut self, word: &'static str, value: Json) -> Result<Json, SyntaxError> {
        let end = self.at + word.len();
        if self.bytes.get(self.at..end) == Some(word.as_bytes()) {
            self.at = end;
            Ok(value)
        } else {
            Err(self.error("unknown literal"))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, SyntaxError> {
        if depth > MAX_DEPTH {
            return Err(self.error("nested too deeply"));
        }
        self.skip_space();
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => self.string().map(Json::String),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(self.error("expected a value")),
        }
    }

    fn eat(&mut self, accepted: &[u8]) -> bool {
        let found = self.peek().is_some_and(|byte| accepted.contains(&byte));
        if found {
            self.at += 1;
        }
        found
    }

    fn digits(&mut self) -> Result<(), SyntaxError> {
        let start = self.at;
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.at += 1;
        }
        if self.at == start {
            Err(self.error("expected a digit"))
        } else {
            Ok(())
        }
    }

    fn number(&mut self) -> Result<Json, SyntaxError> {
        let start = self.at;
        self.eat(b"-");
        if !self.eat(b"0") {
            self.digits()?;
        }
        if self.eat(b".") {
            self.digits()?;
        }
        if self.eat(b"eE") {
            self.eat(b"+-");
            self.digits()?;
        }
        let digits = self.bytes.get(start..self.at).unwrap_or_default();
        Ok(Json::Number(String::from_utf8_lossy(digits).into_owned()))
    }

    fn separated(
        &mut self,
        close: u8,
        mut item: impl FnMut(&mut Self) -> Result<(), SyntaxError>,
    ) -> Result<(), SyntaxError> {
        self.at += 1;
        self.skip_space();
        if self.peek() == Some(close) {
            self.at += 1;
            return Ok(());
        }
        loop {
            item(self)?;
            self.skip_space();
            match self.next()? {
                b',' => {}
                byte if byte == close => return Ok(()),
                _ => return Err(self.error("expected `,` or a closing bracket")),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Json, SyntaxError> {
        let mut items = Vec::new();
        self.separated(b']', |parser| {
            items.push(parser.value(depth + 1)?);
            Ok(())
        })?;
        Ok(Json::Array(items))
    }

    fn object(&mut self, depth: usize) -> Result<Json, SyntaxError> {
        let mut members = Vec::new();
        self.separated(b'}', |parser| {
            parser.skip_space();
            let key = parser.string()?;
            parser.skip_space();
            if parser.next()? != b':' {
                return Err(parser.error("expected `:`"));
            }
            members.push((key, parser.value(depth + 1)?));
            Ok(())
        })?;
        Ok(Json::Object(members))
    }

    fn string(&mut self) -> Result<String, SyntaxError> {
        if self.next()? != b'"' {
            return Err(self.error("expected a string"));
        }
        let mut text = Vec::new();
        loop {
            match self.next()? {
                b'"' => break,
                b'\\' => self.escape(&mut text)?,
                0..0x20 => return Err(self.error("unescaped control character")),
                byte => text.push(byte),
            }
        }
        String::from_utf8(text).map_err(|_| self.error("invalid UTF-8"))
    }

    fn escape(&mut self, text: &mut Vec<u8>) -> Result<(), SyntaxError> {
        let decoded = match self.next()? {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => self.unicode()?,
            _ => return Err(self.error("unknown escape")),
        };
        let mut buffer = [0; 4];
        text.extend_from_slice(decoded.encode_utf8(&mut buffer).as_bytes());
        Ok(())
    }

    fn unicode(&mut self) -> Result<char, SyntaxError> {
        let high = self.hex()?;
        let code = if (0xD800..0xDC00).contains(&high) {
            if self.next()? != b'\\' || self.next()? != b'u' {
                return Err(self.error("unpaired surrogate"));
            }
            let low = self.hex()?;
            if !(0xDC00..0xE000).contains(&low) {
                return Err(self.error("unpaired surrogate"));
            }
            0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)
        } else {
            high
        };
        char::from_u32(code).ok_or_else(|| self.error("invalid code point"))
    }

    fn hex(&mut self) -> Result<u32, SyntaxError> {
        (0..4).try_fold(0, |code, _| {
            let digit = char::from(self.next()?)
                .to_digit(16)
                .ok_or_else(|| self.error("invalid hex digit"))?;
            Ok(code * 16 + digit)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Json;

    #[test]
    fn parses_nested_values() {
        let json =
            Json::parse(r#" {"a": [1, true, null, "x\n\u00e9\ud83d\ude00"], "b": {"c": -2.5e3}} "#)
                .unwrap();
        let items = json.get("a").unwrap().items();
        assert_eq!(items[0].usize_number(), Some(1));
        assert_eq!(items[1], Json::Bool(true));
        assert_eq!(items[2], Json::Null);
        assert_eq!(items[3].text(), Some("x\né😀"));
        assert_eq!(
            json.at(&["b", "c"]),
            Some(&Json::Number("-2.5e3".to_owned()))
        );
        assert_eq!(json.at(&["b", "missing"]), None);
    }

    #[test]
    fn parses_empty_containers() {
        assert_eq!(Json::parse("[]").unwrap(), Json::Array(Vec::new()));
        assert_eq!(Json::parse("{ }").unwrap(), Json::Object(Vec::new()));
    }

    #[test]
    fn rejects_malformed_input() {
        for text in ["", "[1,", "{\"a\" 1}", "[1] x", "tru", "\"\\q\"", "[1 2]"] {
            assert!(Json::parse(text).is_err(), "{text}");
        }
        let error = Json::parse("[1] x").unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid JSON at byte 4: trailing characters"
        );
    }
}
