//! Minimal, zero-dependency RFC 8259 JSON parser.
//!
//! Reads machine-readable Cargo project metadata.

/// Maximum nesting depth accepted while parsing untrusted JSON metadata.
const MAX_DEPTH: usize = 128;

/// A parsed JSON value.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<Self>),
    Object(Vec<(String, Self)>),
}

impl JsonValue {
    /// Looks up a field on a JSON object by exact key name.
    pub(crate) fn field(&self, key: &str) -> Option<&Self> {
        let Self::Object(entries) = self else {
            return None;
        };
        entries
            .iter()
            .rev()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }

    /// Returns this value as a string slice if it is a JSON string.
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(text) => Some(text.as_str()),
            _ => None,
        }
    }

    /// Returns this value as a non-negative `u64` if it is a finite JSON number.
    pub(crate) fn as_u64(&self) -> Option<u64> {
        let Self::Number(number) = self else {
            return None;
        };
        if !number.is_finite() || *number < 0.0 || number.fract() != 0.0 {
            return None;
        }
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "bounds checked to be finite, non-negative, and integral"
        )]
        let value = (*number <= 9_007_199_254_740_992.0).then_some(*number as u64);
        value
    }

    /// Returns this value as a finite `f64` if it is a JSON number.
    #[cfg(test)]
    pub(crate) fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Number(number) if number.is_finite() => Some(*number),
            _ => None,
        }
    }

    /// Returns this value as a slice if it is a JSON array.
    #[cfg(test)]
    pub(crate) fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }
}

/// Parses a single RFC 8259 JSON document in linear time.
pub(crate) fn parse(input: &str) -> Option<JsonValue> {
    let mut parser = Parser {
        input,
        bytes: input.as_bytes(),
        pos: 0,
    };
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    (parser.pos == parser.bytes.len()).then_some(value)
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

    fn parse_value(&mut self, depth: usize) -> Option<JsonValue> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            b'n' => self.consume_literal(b"null").then_some(JsonValue::Null),
            b't' => self
                .consume_literal(b"true")
                .then_some(JsonValue::Bool(true)),
            b'f' => self
                .consume_literal(b"false")
                .then_some(JsonValue::Bool(false)),
            b'"' => self.parse_string().map(JsonValue::String),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonValue::Number),
            _ => None,
        }
    }

    fn consume_literal(&mut self, literal: &[u8]) -> bool {
        let Some(slice) = self.bytes.get(self.pos..self.pos + literal.len()) else {
            return false;
        };
        if slice == literal {
            self.pos += literal.len();
            true
        } else {
            false
        }
    }

    fn parse_array(&mut self, depth: usize) -> Option<JsonValue> {
        self.bump()?;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Some(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bump()? {
                b',' => {}
                b']' => return Some(JsonValue::Array(items)),
                _ => return None,
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Option<JsonValue> {
        self.bump()?;
        self.skip_ws();
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Some(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bump()? != b':' {
                return None;
            }
            let value = self.parse_value(depth)?;
            entries.push((key, value));
            self.skip_ws();
            match self.bump()? {
                b',' => {}
                b'}' => return Some(JsonValue::Object(entries)),
                _ => return None,
            }
        }
    }

    /// Scans unescaped UTF-8 chunks directly from the validated `&str` so
    /// multibyte strings parse in `O(n)` without re-validating the suffix.
    fn parse_string(&mut self) -> Option<String> {
        if self.bump()? != b'"' {
            return None;
        }
        let mut out = String::new();
        let mut chunk_start = self.pos;
        while let Some(byte) = self.peek() {
            match byte {
                b'"' => {
                    out.push_str(self.input.get(chunk_start..self.pos)?);
                    self.pos += 1;
                    return Some(out);
                }
                b'\\' => {
                    out.push_str(self.input.get(chunk_start..self.pos)?);
                    self.pos += 1;
                    self.parse_escape(&mut out)?;
                    chunk_start = self.pos;
                }
                0x00..=0x1F => return None,
                _ => self.pos += 1,
            }
        }
        None
    }

    fn parse_escape(&mut self, out: &mut String) -> Option<()> {
        let ch = match self.bump()? {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{0008}',
            b'f' => '\u{000C}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => self.parse_unicode_escape()?,
            _ => return None,
        };
        out.push(ch);
        Some(())
    }

    fn parse_unicode_escape(&mut self) -> Option<char> {
        let first = self.parse_hex4()?;
        if (0xD800..=0xDBFF).contains(&first) {
            if !self.consume_literal(b"\\u") {
                return None;
            }
            let second = self.parse_hex4()?;
            if !(0xDC00..=0xDFFF).contains(&second) {
                return None;
            }
            let code = 0x10000 + ((u32::from(first) - 0xD800) << 10) + (u32::from(second) - 0xDC00);
            char::from_u32(code)
        } else {
            char::from_u32(u32::from(first))
        }
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        let text = self.input.get(self.pos..self.pos + 4)?;
        let value = u16::from_str_radix(text, 16).ok()?;
        self.pos += 4;
        Some(value)
    }

    fn parse_number(&mut self) -> Option<f64> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        self.consume_digits()?;
        if self.peek() == Some(b'.') {
            self.pos += 1;
            self.consume_digits()?;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            self.consume_digits()?;
        }
        let text = self.input.get(start..self.pos)?;
        let value: f64 = text.parse().ok()?;
        value.is_finite().then_some(value)
    }

    fn consume_digits(&mut self) -> Option<()> {
        let start = self.pos;
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
        (self.pos > start).then_some(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{JsonValue, parse};

    #[test]
    fn parses_objects_arrays_strings_and_numbers() {
        let doc =
            r#"{"path":"/tmp/ws\n1","hits":42,"rate":0.75,"ok":true,"none":null,"arr":[1,2.5]}"#;
        let parsed = parse(doc).unwrap();
        assert_eq!(
            parsed.field("path").and_then(JsonValue::as_str),
            Some("/tmp/ws\n1")
        );
        assert_eq!(parsed.field("hits").and_then(JsonValue::as_u64), Some(42));
        assert_eq!(parsed.field("rate").and_then(JsonValue::as_f64), Some(0.75));
        assert_eq!(parsed.field("ok"), Some(&JsonValue::Bool(true)));
        assert_eq!(parsed.field("none"), Some(&JsonValue::Null));
        assert_eq!(
            parsed
                .field("arr")
                .and_then(JsonValue::as_array)
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn parses_unicode_and_rejects_malformed_json() {
        let parsed = parse(r#"{"s":"\u0041\uD83D\uDE00"}"#).unwrap();
        assert_eq!(parsed.field("s").and_then(JsonValue::as_str), Some("A😀"));
        assert!(parse("{bad}").is_none());
        assert!(parse("123 trailing").is_none());
    }

    #[test]
    fn parses_32kib_multibyte_utf8_in_linear_time() {
        let payload = "é".repeat(16_384);
        let doc = format!(r#"{{"note":"{payload}","metadata":{{"count":7,"other":3}}}}"#);
        let start = Instant::now();
        let parsed = parse(&doc).unwrap();
        let elapsed = start.elapsed();
        assert_eq!(
            parsed.field("note").and_then(JsonValue::as_str),
            Some(payload.as_str())
        );
        assert!(
            elapsed < Duration::from_millis(10),
            "32 KiB multibyte UTF-8 JSON parse took {elapsed:?} (limit < 10 ms)"
        );
    }
}
