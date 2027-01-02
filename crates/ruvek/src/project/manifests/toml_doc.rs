// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Strict zero-dependency TOML parser for Cargo manifests.
//!
//! Handles dotted keys, escaped basic strings, literal strings, multiline
//! strings, inline tables, nested arrays, standard `[table]` headers, and
//! `[[array-of-tables]]` headers. Rejects truncated or malformed inputs.

use std::collections::{BTreeMap, BTreeSet};

const MAX_DEPTH: usize = 64;

/// A parsed TOML value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::project) enum TomlValue {
    String(String),
    Bool(bool),
    Scalar(String),
    Array(Vec<Self>),
    Table(TomlTable),
}

impl TomlValue {
    pub(in crate::project) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value.as_str()),
            _ => None,
        }
    }

    pub(in crate::project) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    pub(in crate::project) fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub(in crate::project) fn as_table(&self) -> Option<&TomlTable> {
        match self {
            Self::Table(table) => Some(table),
            _ => None,
        }
    }
}

/// A parsed TOML table with sorted keys.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::project) struct TomlTable {
    entries: BTreeMap<String, TomlValue>,
}

impl TomlTable {
    pub(in crate::project) fn get(&self, key: &str) -> Option<&TomlValue> {
        self.entries.get(key)
    }

    pub(in crate::project) fn get_table(&self, key: &str) -> Option<&Self> {
        self.entries.get(key).and_then(TomlValue::as_table)
    }

    pub(in crate::project) fn iter(&self) -> impl Iterator<Item = (&str, &TomlValue)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v))
    }

    pub(in crate::project) fn contains_key(&self, key: &str) -> bool {
        self.entries.contains_key(key)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::project) struct ParseError {
    pub(in crate::project) message: String,
}

impl ParseError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

pub(in crate::project) fn parse(input: &str) -> Result<TomlTable, ParseError> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut parser = Parser {
        chars: input.chars().collect(),
        pos: 0,
        root: TomlTable::default(),
        current_path: Vec::new(),
        defined_tables: BTreeSet::new(),
        inline_tables: BTreeSet::new(),
    };
    parser.parse_document()?;
    Ok(parser.root)
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
    root: TomlTable,
    current_path: Vec<PathStep>,
    defined_tables: BTreeSet<Vec<String>>,
    inline_tables: BTreeSet<Vec<String>>,
}

#[derive(Clone, Debug)]
enum PathStep {
    Key(String),
    LastArrayElement(String),
}

impl Parser {
    fn peek(&self, ahead: usize) -> Option<char> {
        self.chars.get(self.pos + ahead).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek(0)?;
        self.pos += 1;
        Some(ch)
    }

    fn starts_with(&self, text: &str) -> bool {
        text.chars()
            .enumerate()
            .all(|(i, expected)| self.peek(i) == Some(expected))
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(0), Some(' ' | '\t')) {
            self.pos += 1;
        }
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while matches!(self.peek(0), Some(' ' | '\t' | '\r' | '\n')) {
                self.pos += 1;
            }
            if self.peek(0) == Some('#') {
                while let Some(ch) = self.peek(0) {
                    self.pos += 1;
                    if ch == '\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn expect_line_end(&mut self) -> Result<(), ParseError> {
        self.skip_ws();
        if self.peek(0) == Some('#') {
            while let Some(ch) = self.peek(0) {
                self.pos += 1;
                if ch == '\n' {
                    return Ok(());
                }
            }
            return Ok(());
        }
        match self.peek(0) {
            None => Ok(()),
            Some('\n') => {
                self.pos += 1;
                Ok(())
            }
            Some('\r') if self.peek(1) == Some('\n') => {
                self.pos += 2;
                Ok(())
            }
            Some(ch) => Err(ParseError::new(format!(
                "unexpected trailing character '{ch}' at end of line"
            ))),
        }
    }

    fn parse_document(&mut self) -> Result<(), ParseError> {
        loop {
            self.skip_ws_and_comments();
            let Some(ch) = self.peek(0) else {
                return Ok(());
            };
            if ch == '[' {
                self.parse_header()?;
            } else {
                self.parse_key_value()?;
            }
            self.expect_line_end()?;
        }
    }

    fn parse_header(&mut self) -> Result<(), ParseError> {
        let is_array = self.starts_with("[[");
        self.pos += if is_array { 2 } else { 1 };
        let keys = self.parse_dotted_key()?;
        self.skip_ws();
        if is_array {
            if !self.starts_with("]]") {
                return Err(ParseError::new("unterminated array-of-tables header"));
            }
            self.pos += 2;
            self.open_array_table(&keys)?;
        } else {
            if self.bump() != Some(']') {
                return Err(ParseError::new("unterminated table header"));
            }
            self.open_table(&keys)?;
        }
        Ok(())
    }

    fn open_table(&mut self, keys: &[String]) -> Result<(), ParseError> {
        if self.inline_tables.contains(keys) {
            return Err(ParseError::new(format!(
                "cannot extend inline table '{}'",
                keys.join(".")
            )));
        }
        if !self.defined_tables.insert(keys.to_vec()) {
            return Err(ParseError::new(format!(
                "duplicate table header '[{}]'",
                keys.join(".")
            )));
        }
        let mut table = &mut self.root;
        let mut path = Vec::with_capacity(keys.len());
        for (index, key) in keys.iter().enumerate() {
            let is_last = index + 1 == keys.len();
            match table.entries.get_mut(key) {
                Some(TomlValue::Table(_)) => {
                    path.push(PathStep::Key(key.clone()));
                }
                Some(TomlValue::Array(items)) if !is_last => {
                    if items.is_empty() {
                        return Err(ParseError::new(format!(
                            "cannot index empty array '{key}' as table"
                        )));
                    }
                    path.push(PathStep::LastArrayElement(key.clone()));
                }
                Some(_) => {
                    return Err(ParseError::new(format!(
                        "key '{key}' is already defined as a non-table value"
                    )));
                }
                None => {
                    table
                        .entries
                        .insert(key.clone(), TomlValue::Table(TomlTable::default()));
                    path.push(PathStep::Key(key.clone()));
                }
            }
            table = match table.entries.get_mut(key) {
                Some(TomlValue::Table(next)) => next,
                Some(TomlValue::Array(items)) => match items.last_mut() {
                    Some(TomlValue::Table(next)) => next,
                    _ => {
                        return Err(ParseError::new(format!(
                            "array '{key}' does not contain tables"
                        )));
                    }
                },
                _ => unreachable!("handled above"),
            };
        }
        self.current_path = path;
        Ok(())
    }

    fn open_array_table(&mut self, keys: &[String]) -> Result<(), ParseError> {
        let Some((last, parents)) = keys.split_last() else {
            return Err(ParseError::new("empty array-of-tables header"));
        };
        let mut table = &mut self.root;
        let mut path = Vec::with_capacity(keys.len());
        for key in parents {
            if !table.entries.contains_key(key) {
                table
                    .entries
                    .insert(key.clone(), TomlValue::Table(TomlTable::default()));
            }
            match table.entries.get_mut(key) {
                Some(TomlValue::Table(next)) => {
                    path.push(PathStep::Key(key.clone()));
                    table = next;
                }
                Some(TomlValue::Array(items)) => match items.last_mut() {
                    Some(TomlValue::Table(next)) => {
                        path.push(PathStep::LastArrayElement(key.clone()));
                        table = next;
                    }
                    _ => {
                        return Err(ParseError::new(format!(
                            "array '{key}' does not contain tables"
                        )));
                    }
                },
                _ => {
                    return Err(ParseError::new(format!(
                        "key '{key}' is already defined as a non-table value"
                    )));
                }
            }
        }
        let entry = table
            .entries
            .entry(last.clone())
            .or_insert_with(|| TomlValue::Array(Vec::new()));
        let TomlValue::Array(items) = entry else {
            return Err(ParseError::new(format!(
                "key '{last}' is already defined as a non-array value"
            )));
        };
        items.push(TomlValue::Table(TomlTable::default()));
        path.push(PathStep::LastArrayElement(last.clone()));
        self.current_path = path;
        Ok(())
    }

    fn parse_key_value(&mut self) -> Result<(), ParseError> {
        let keys = self.parse_dotted_key()?;
        self.skip_ws();
        if self.bump() != Some('=') {
            return Err(ParseError::new("expected '=' after key"));
        }
        self.skip_ws();
        let value = self.parse_value(0)?;
        let is_inline = matches!(value, TomlValue::Table(_));
        let full_path = self.current_key_prefix(&keys);
        if is_inline {
            self.inline_tables.insert(full_path);
        }
        let target = self.current_table_mut()?;
        insert_dotted(target, &keys, value)
    }

    fn current_key_prefix(&self, keys: &[String]) -> Vec<String> {
        let mut prefix: Vec<String> = self
            .current_path
            .iter()
            .map(|step| match step {
                PathStep::Key(key) | PathStep::LastArrayElement(key) => key.clone(),
            })
            .collect();
        prefix.extend(keys.iter().cloned());
        prefix
    }

    fn current_table_mut(&mut self) -> Result<&mut TomlTable, ParseError> {
        let mut table = &mut self.root;
        for step in &self.current_path {
            table = match step {
                PathStep::Key(key) => match table.entries.get_mut(key) {
                    Some(TomlValue::Table(next)) => next,
                    _ => return Err(ParseError::new(format!("table '{key}' disappeared"))),
                },
                PathStep::LastArrayElement(key) => match table.entries.get_mut(key) {
                    Some(TomlValue::Array(items)) => match items.last_mut() {
                        Some(TomlValue::Table(next)) => next,
                        _ => {
                            return Err(ParseError::new(format!(
                                "array table '{key}' is missing its active entry"
                            )));
                        }
                    },
                    _ => return Err(ParseError::new(format!("array '{key}' disappeared"))),
                },
            };
        }
        Ok(table)
    }

    fn parse_dotted_key(&mut self) -> Result<Vec<String>, ParseError> {
        let mut keys = Vec::new();
        loop {
            self.skip_ws();
            keys.push(self.parse_key_segment()?);
            self.skip_ws();
            if self.peek(0) == Some('.') {
                self.pos += 1;
            } else {
                break;
            }
        }
        if keys.is_empty() {
            return Err(ParseError::new("expected a key"));
        }
        Ok(keys)
    }

    fn parse_key_segment(&mut self) -> Result<String, ParseError> {
        match self.peek(0) {
            Some('"') => self.parse_basic_string(false),
            Some('\'') => self.parse_literal_string(false),
            Some(_) => {
                let mut key = String::new();
                while let Some(ch) = self.peek(0) {
                    if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                        key.push(ch);
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                if key.is_empty() {
                    return Err(ParseError::new("invalid bare key"));
                }
                Ok(key)
            }
            None => Err(ParseError::new("unexpected end of input while reading key")),
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<TomlValue, ParseError> {
        if depth > MAX_DEPTH {
            return Err(ParseError::new("maximum TOML nesting depth exceeded"));
        }
        match self.peek(0) {
            None => Err(ParseError::new(
                "unexpected end of input while reading value",
            )),
            Some('"') => self.parse_string('"').map(TomlValue::String),
            Some('\'') => self.parse_string('\'').map(TomlValue::String),
            Some('[') => self.parse_array(depth + 1),
            Some('{') => self.parse_inline_table(depth + 1),
            Some(_) => self.parse_bare_value(),
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<TomlValue, ParseError> {
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            match self.peek(0) {
                None => return Err(ParseError::new("unterminated array")),
                Some(']') => {
                    self.pos += 1;
                    return Ok(TomlValue::Array(items));
                }
                Some(_) => {
                    items.push(self.parse_value(depth)?);
                    self.skip_ws_and_comments();
                    match self.peek(0) {
                        Some(',') => {
                            self.pos += 1;
                        }
                        Some(']') => {
                            self.pos += 1;
                            return Ok(TomlValue::Array(items));
                        }
                        None => return Err(ParseError::new("unterminated array")),
                        Some(ch) => {
                            return Err(ParseError::new(format!(
                                "expected ',' or ']' in array, found '{ch}'"
                            )));
                        }
                    }
                }
            }
        }
    }

    fn parse_inline_table(&mut self, depth: usize) -> Result<TomlValue, ParseError> {
        self.pos += 1;
        let mut table = TomlTable::default();
        self.skip_ws();
        if self.peek(0) == Some('}') {
            self.pos += 1;
            return Ok(TomlValue::Table(table));
        }
        loop {
            self.skip_ws();
            let keys = self.parse_dotted_key()?;
            self.skip_ws();
            if self.bump() != Some('=') {
                return Err(ParseError::new("expected '=' inside inline table"));
            }
            self.skip_ws();
            let value = self.parse_value(depth)?;
            insert_dotted(&mut table, &keys, value)?;
            self.skip_ws();
            match self.peek(0) {
                Some(',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek(0) == Some('}') {
                        self.pos += 1;
                        return Ok(TomlValue::Table(table));
                    }
                }
                Some('}') => {
                    self.pos += 1;
                    return Ok(TomlValue::Table(table));
                }
                None => return Err(ParseError::new("unterminated inline table")),
                Some(ch) => {
                    return Err(ParseError::new(format!(
                        "expected ',' or '}}' in inline table, found '{ch}'"
                    )));
                }
            }
        }
    }

    fn parse_bare_value(&mut self) -> Result<TomlValue, ParseError> {
        let mut token = String::new();
        while let Some(ch) = self.peek(0) {
            if matches!(ch, ' ' | '\t' | '\r' | '\n' | ',' | ']' | '}' | '#') {
                break;
            }
            token.push(ch);
            self.pos += 1;
        }
        if token.is_empty() {
            return Err(ParseError::new("missing value"));
        }
        match token.as_str() {
            "true" => Ok(TomlValue::Bool(true)),
            "false" => Ok(TomlValue::Bool(false)),
            _ => {
                if is_valid_scalar(&token) {
                    Ok(TomlValue::Scalar(token))
                } else {
                    Err(ParseError::new(format!("invalid bare value '{token}'")))
                }
            }
        }
    }

    fn parse_string(&mut self, quote: char) -> Result<String, ParseError> {
        let triple = [quote, quote, quote];
        let is_multi = self.peek(0) == Some(triple[0])
            && self.peek(1) == Some(triple[1])
            && self.peek(2) == Some(triple[2]);
        if quote == '"' {
            self.parse_basic_string(is_multi)
        } else {
            self.parse_literal_string(is_multi)
        }
    }

    fn parse_basic_string(&mut self, multi: bool) -> Result<String, ParseError> {
        self.pos += if multi { 3 } else { 1 };
        if multi {
            if self.starts_with("\r\n") {
                self.pos += 2;
            } else if self.peek(0) == Some('\n') {
                self.pos += 1;
            }
        }
        let mut out = String::new();
        loop {
            if multi {
                if self.starts_with("\"\"\"") {
                    let mut quote_run = 0;
                    while self.peek(quote_run) == Some('"') {
                        quote_run += 1;
                    }
                    if quote_run > 5 {
                        return Err(ParseError::new("too many quotes in multiline string"));
                    }
                    for _ in 0..(quote_run - 3) {
                        out.push('"');
                    }
                    self.pos += quote_run;
                    return Ok(out);
                }
            } else if self.peek(0) == Some('"') {
                self.pos += 1;
                return Ok(out);
            }

            match self.peek(0) {
                None => return Err(ParseError::new("unterminated basic string")),
                Some('\n' | '\r') if !multi => {
                    return Err(ParseError::new("newline inside single-line basic string"));
                }
                Some('\\') => self.parse_escape(&mut out, multi)?,
                Some(ch)
                    if (ch as u32) < 0x20
                        && ch != '\t'
                        && (!multi || (ch != '\n' && ch != '\r')) =>
                {
                    return Err(ParseError::new("unescaped control character in string"));
                }
                Some(ch) => {
                    out.push(ch);
                    self.pos += 1;
                }
            }
        }
    }

    fn parse_literal_string(&mut self, multi: bool) -> Result<String, ParseError> {
        self.pos += if multi { 3 } else { 1 };
        if multi {
            if self.starts_with("\r\n") {
                self.pos += 2;
            } else if self.peek(0) == Some('\n') {
                self.pos += 1;
            }
        }
        let mut out = String::new();
        loop {
            if multi {
                if self.starts_with("'''") {
                    let mut quote_run = 0;
                    while self.peek(quote_run) == Some('\'') {
                        quote_run += 1;
                    }
                    if quote_run > 5 {
                        return Err(ParseError::new(
                            "too many quotes in multiline literal string",
                        ));
                    }
                    for _ in 0..(quote_run - 3) {
                        out.push('\'');
                    }
                    self.pos += quote_run;
                    return Ok(out);
                }
            } else if self.peek(0) == Some('\'') {
                self.pos += 1;
                return Ok(out);
            }

            match self.peek(0) {
                None => return Err(ParseError::new("unterminated literal string")),
                Some('\n' | '\r') if !multi => {
                    return Err(ParseError::new("newline inside single-line literal string"));
                }
                Some(ch) => {
                    out.push(ch);
                    self.pos += 1;
                }
            }
        }
    }

    fn parse_escape(&mut self, out: &mut String, multi: bool) -> Result<(), ParseError> {
        let Some(next) = self.peek(1) else {
            return Err(ParseError::new("unterminated escape sequence"));
        };
        self.pos += 2;
        match next {
            'b' => out.push('\u{0008}'),
            't' => out.push('\t'),
            'n' => out.push('\n'),
            'f' => out.push('\u{000C}'),
            'r' => out.push('\r'),
            'e' => out.push('\u{001B}'),
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            'u' | 'U' | 'x' => {
                let width = match next {
                    'x' => 2,
                    'u' => 4,
                    _ => 8,
                };
                let mut hex = String::with_capacity(width);
                for _ in 0..width {
                    let Some(ch) = self.bump() else {
                        return Err(ParseError::new("truncated unicode escape"));
                    };
                    hex.push(ch);
                }
                let code = u32::from_str_radix(&hex, 16)
                    .map_err(|_| ParseError::new("invalid hex in unicode escape"))?;
                let ch = char::from_u32(code)
                    .ok_or_else(|| ParseError::new("invalid unicode scalar in escape"))?;
                out.push(ch);
            }
            ' ' | '\t' | '\r' | '\n' if multi => {
                let mut saw_newline = next == '\n';
                while let Some(ch) = self.peek(0) {
                    if ch == '\n' {
                        saw_newline = true;
                        self.pos += 1;
                    } else if matches!(ch, ' ' | '\t' | '\r') {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                if !saw_newline {
                    return Err(ParseError::new(
                        "line-ending backslash must be followed by a newline",
                    ));
                }
            }
            other => {
                return Err(ParseError::new(format!(
                    "unknown escape sequence '\\{other}'"
                )));
            }
        }
        Ok(())
    }
}

fn insert_dotted(
    table: &mut TomlTable,
    keys: &[String],
    value: TomlValue,
) -> Result<(), ParseError> {
    let Some((last, parents)) = keys.split_last() else {
        return Err(ParseError::new("empty dotted key"));
    };
    let mut current = table;
    for key in parents {
        if !current.entries.contains_key(key) {
            current
                .entries
                .insert(key.clone(), TomlValue::Table(TomlTable::default()));
        }
        match current.entries.get_mut(key) {
            Some(TomlValue::Table(next)) => current = next,
            _ => {
                return Err(ParseError::new(format!(
                    "cannot insert dotted key under non-table '{key}'"
                )));
            }
        }
    }
    if current.entries.contains_key(last) {
        return Err(ParseError::new(format!("duplicate key '{last}'")));
    }
    current.entries.insert(last.clone(), value);
    Ok(())
}

fn is_valid_scalar(token: &str) -> bool {
    if !token.is_ascii() {
        return false;
    }
    if matches!(token, "inf" | "+inf" | "-inf" | "nan" | "+nan" | "-nan") {
        return true;
    }
    is_valid_integer(token) || is_valid_float(token) || is_valid_datetime_or_time(token)
}

fn is_valid_integer(token: &str) -> bool {
    if let Some(rest) = token.strip_prefix("0x") {
        return is_valid_digits(rest, |b| b.is_ascii_hexdigit());
    }
    if let Some(rest) = token.strip_prefix("0o") {
        return is_valid_digits(rest, |b| matches!(b, b'0'..=b'7'));
    }
    if let Some(rest) = token.strip_prefix("0b") {
        return is_valid_digits(rest, |b| matches!(b, b'0' | b'1'));
    }
    is_valid_signed_decimal_int(token)
}

fn is_valid_signed_decimal_int(token: &str) -> bool {
    let body = token
        .strip_prefix('+')
        .or_else(|| token.strip_prefix('-'))
        .unwrap_or(token);
    is_valid_unsigned_decimal_int(body)
}

fn is_valid_unsigned_decimal_int(body: &str) -> bool {
    if body == "0" {
        return true;
    }
    let bytes = body.as_bytes();
    if bytes.is_empty() || !matches!(bytes[0], b'1'..=b'9') {
        return false;
    }
    is_valid_digits(body, |b| b.is_ascii_digit())
}

fn is_valid_float(token: &str) -> bool {
    let body = token
        .strip_prefix('+')
        .or_else(|| token.strip_prefix('-'))
        .unwrap_or(token);
    let (mantissa, exponent) = match body.find(['e', 'E']) {
        Some(index) => (&body[..index], Some(&body[index + 1..])),
        None => (body, None),
    };
    let (int_part, frac_part) = match mantissa.find('.') {
        Some(index) => (&mantissa[..index], Some(&mantissa[index + 1..])),
        None => (mantissa, None),
    };
    if frac_part.is_none() && exponent.is_none() {
        return false;
    }
    if !is_valid_unsigned_decimal_int(int_part) {
        return false;
    }
    if let Some(frac) = frac_part
        && !is_valid_digits(frac, |b| b.is_ascii_digit())
    {
        return false;
    }
    if let Some(exp) = exponent {
        let exp_digits = exp
            .strip_prefix('+')
            .or_else(|| exp.strip_prefix('-'))
            .unwrap_or(exp);
        if !is_valid_digits(exp_digits, |b| b.is_ascii_digit()) {
            return false;
        }
    }
    true
}

fn is_valid_digits(s: &str, is_digit: impl Fn(u8) -> bool) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !is_digit(bytes[0]) || !is_digit(bytes[bytes.len() - 1]) {
        return false;
    }
    let mut prev_underscore = false;
    for &b in bytes {
        if b == b'_' {
            if prev_underscore {
                return false;
            }
            prev_underscore = true;
        } else if is_digit(b) {
            prev_underscore = false;
        } else {
            return false;
        }
    }
    true
}

fn is_valid_datetime_or_time(token: &str) -> bool {
    if is_valid_local_date(token) || is_valid_local_time(token) {
        return true;
    }
    let Some(sep) = token.find(['T', 't']) else {
        return false;
    };
    let date = &token[..sep];
    let rest = &token[sep + 1..];
    if !is_valid_local_date(date) {
        return false;
    }
    if let Some(time) = rest.strip_suffix('Z').or_else(|| rest.strip_suffix('z')) {
        return is_valid_local_time(time);
    }
    if let Some(offset_pos) = rest.rfind(['+', '-']) {
        let time = &rest[..offset_pos];
        let offset = &rest[offset_pos + 1..];
        return is_valid_local_time(time) && is_valid_time_offset(offset);
    }
    is_valid_local_time(rest)
}

fn is_valid_local_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    if parse_u8_or_u16(&s[0..4]).is_none() {
        return false;
    }
    let Some(month) = parse_u8_or_u16(&s[5..7]) else {
        return false;
    };
    let Some(day) = parse_u8_or_u16(&s[8..10]) else {
        return false;
    };
    (1..=12).contains(&month) && (1..=31).contains(&day)
}

fn is_valid_local_time(s: &str) -> bool {
    let (hms, frac) = match s.find('.') {
        Some(index) => (&s[..index], Some(&s[index + 1..])),
        None => (s, None),
    };
    let b = hms.as_bytes();
    if b.len() != 8 || b[2] != b':' || b[5] != b':' {
        return false;
    }
    let Some(hour) = parse_u8_or_u16(&hms[0..2]) else {
        return false;
    };
    let Some(minute) = parse_u8_or_u16(&hms[3..5]) else {
        return false;
    };
    let Some(second) = parse_u8_or_u16(&hms[6..8]) else {
        return false;
    };
    if hour > 23 || minute > 59 || second > 60 {
        return false;
    }
    if let Some(frac) = frac {
        return !frac.is_empty() && frac.bytes().all(|byte| byte.is_ascii_digit());
    }
    true
}

fn is_valid_time_offset(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 5 || b[2] != b':' {
        return false;
    }
    let Some(hour) = parse_u8_or_u16(&s[0..2]) else {
        return false;
    };
    let Some(minute) = parse_u8_or_u16(&s[3..5]) else {
        return false;
    };
    hour <= 23 && minute <= 59
}

fn parse_u8_or_u16(s: &str) -> Option<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u16>().ok()
}
