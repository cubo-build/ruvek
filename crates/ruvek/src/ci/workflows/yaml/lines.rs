// Logical YAML line scanner with block scalars, anchors, and configurable limits.

use std::str::Chars;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum YamlError {
    FileSizeLimit { max_bytes: usize },
    DepthLimit { line: usize, max_depth: usize },
    RecursiveAlias { line: usize, name: String },
    AliasLimit { line: usize, max_aliases: usize },
    AliasDepthLimit { line: usize, max_alias_depth: usize },
    UnknownAlias { line: usize, name: String },
    Parse { line: usize, message: String },
}

impl YamlError {
    pub(crate) fn parse(line: usize, message: impl Into<String>) -> Self {
        Self::Parse {
            line,
            message: message.into(),
        }
    }

    pub(crate) fn line(&self) -> usize {
        match self {
            Self::FileSizeLimit { .. } => 1,
            Self::DepthLimit { line, .. }
            | Self::RecursiveAlias { line, .. }
            | Self::AliasLimit { line, .. }
            | Self::AliasDepthLimit { line, .. }
            | Self::UnknownAlias { line, .. }
            | Self::Parse { line, .. } => *line,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct Line {
    pub(super) number: usize,
    pub(super) indent: usize,
    pub(super) text: String,
    pub(super) block: Option<BlockScalar>,
}

#[derive(Debug, Clone)]
pub(super) struct BlockScalar {
    pub(super) text: String,
    /// 1-based line number of the first content line in the block scalar.
    pub(super) content_line: usize,
}

pub(super) struct Entry<'a> {
    pub(super) key: &'a str,
    pub(super) value: &'a str,
}

pub(super) fn enter_collection(
    depth: &mut usize,
    max_depth: usize,
    line: usize,
) -> Result<(), YamlError> {
    *depth += 1;
    if *depth > max_depth {
        Err(YamlError::DepthLimit { line, max_depth })
    } else {
        Ok(())
    }
}

pub(super) fn logical_lines(text: &str) -> Result<Vec<Line>, YamlError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let raw: Vec<&str> = text.lines().collect();
    let mut lines = Vec::new();
    let mut i = 0;
    let mut seen_content = false;
    while i < raw.len() {
        let number = i + 1;
        let line = raw[i];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        if trimmed == "---" || trimmed.starts_with("--- ") {
            if seen_content {
                return Err(YamlError::parse(
                    number,
                    "multi-document YAML streams are not supported",
                ));
            }
            i += 1;
            continue;
        }
        if trimmed == "..." {
            i += 1;
            while i < raw.len() {
                let tail = raw[i].trim();
                if !tail.is_empty() && !tail.starts_with('#') {
                    return Err(YamlError::parse(
                        i + 1,
                        "multi-document YAML streams are not supported",
                    ));
                }
                i += 1;
            }
            break;
        }
        seen_content = true;
        let indent = leading_spaces(line, number)?;
        let body = strip_comment(&line[indent..]).trim_end().to_owned();
        if body.is_empty() {
            i += 1;
            continue;
        }
        if let Some((indicator, folded)) = trailing_block_indicator(&body) {
            let (block, next_i) =
                read_block_scalar(&raw, i + 1, indent, indicator, folded, number)?;
            lines.push(Line {
                number,
                indent,
                text: body,
                block: Some(block),
            });
            i = next_i;
            continue;
        }
        let mut combined = body;
        let mut next_i = i + 1;
        while needs_continuation(&combined) && next_i < raw.len() {
            let next_raw = raw[next_i];
            let next_trimmed = next_raw.trim();
            if next_trimmed.is_empty() || next_trimmed.starts_with('#') {
                next_i += 1;
                continue;
            }
            let next_body = strip_comment(next_trimmed).trim_end();
            if combined.ends_with('\\') && in_double_quote(&combined) {
                combined.pop();
                combined.push_str(next_body);
            } else {
                combined.push(' ');
                combined.push_str(next_body);
            }
            next_i += 1;
        }
        lines.push(Line {
            number,
            indent,
            text: combined,
            block: None,
        });
        i = next_i;
    }
    Ok(lines)
}

fn leading_spaces(line: &str, number: usize) -> Result<usize, YamlError> {
    let mut spaces = 0;
    for byte in line.bytes() {
        match byte {
            b' ' => spaces += 1,
            b'\t' => {
                return Err(YamlError::parse(
                    number,
                    "tabs cannot be used for YAML indentation",
                ));
            }
            _ => break,
        }
    }
    Ok(spaces)
}

pub(super) fn is_block_indicator(value: &str) -> bool {
    parse_block_header(value).is_some()
}

fn trailing_block_indicator(body: &str) -> Option<(String, bool)> {
    let value = if let Some(entry) = split_key(body) {
        entry.value
    } else {
        let rest = body.strip_prefix('-')?;
        if rest.is_empty() || rest.starts_with(' ') {
            rest.trim_start()
        } else {
            return None;
        }
    };
    let (_, rest) = split_leading_anchor(value);
    parse_block_header(rest).map(|folded| (rest.to_owned(), folded))
}

fn parse_block_header(raw: &str) -> Option<bool> {
    let trimmed = raw.trim();
    let (folded, rest) = match trimmed.as_bytes().first()? {
        b'|' => (false, &trimmed[1..]),
        b'>' => (true, &trimmed[1..]),
        _ => return None,
    };
    let mut seen_chomp = false;
    let mut seen_indent = false;
    for ch in rest.chars() {
        match ch {
            '+' | '-' if !seen_chomp => seen_chomp = true,
            '1'..='9' if !seen_indent => seen_indent = true,
            _ => return None,
        }
    }
    Some(folded)
}

fn read_block_scalar(
    raw: &[&str],
    start: usize,
    parent_indent: usize,
    header: String,
    folded: bool,
    header_line: usize,
) -> Result<(BlockScalar, usize), YamlError> {
    let explicit_indent = header
        .chars()
        .find_map(|ch| ch.to_digit(10).map(|d| parent_indent + d as usize));
    let chomp_strip = header.contains('-');
    let chomp_keep = header.contains('+');

    let mut content_indent = explicit_indent;
    let mut content_line = start + 1;
    let mut collected: Vec<&str> = Vec::new();
    let mut i = start;
    while i < raw.len() {
        let line = raw[i];
        if line.trim().is_empty() {
            collected.push("");
            i += 1;
            continue;
        }
        let spaces = line.bytes().take_while(|b| *b == b' ').count();
        let target_indent = match content_indent {
            Some(indent) => indent,
            None => {
                if spaces <= parent_indent {
                    break;
                }
                content_indent = Some(spaces);
                content_line = i + 1;
                spaces
            }
        };
        if spaces < target_indent {
            break;
        }
        collected.push(&line[target_indent..]);
        i += 1;
    }

    let mut trailing_blanks = 0;
    while collected.last().is_some_and(|l| l.is_empty()) {
        collected.pop();
        trailing_blanks += 1;
    }

    if collected.is_empty() {
        let text = if chomp_keep {
            "\n".repeat(trailing_blanks)
        } else {
            String::new()
        };
        return Ok((
            BlockScalar {
                text,
                content_line: header_line + 1,
            },
            i,
        ));
    }

    let mut out = String::new();
    if folded {
        for (idx, line) in collected.iter().enumerate() {
            if idx > 0 {
                if line.is_empty() || collected[idx - 1].is_empty() {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
            }
            out.push_str(line);
        }
    } else {
        out.push_str(&collected.join("\n"));
    }

    if chomp_keep {
        out.push('\n');
        for _ in 0..trailing_blanks {
            out.push('\n');
        }
    } else if !chomp_strip {
        out.push('\n');
    }

    Ok((
        BlockScalar {
            text: out,
            content_line,
        },
        i,
    ))
}

fn needs_continuation(text: &str) -> bool {
    let mut quote: Option<char> = None;
    let mut flow_depth: usize = 0;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some('"'), '\\') => {
                chars.next();
            }
            (Some('\''), '\'') if chars.peek() == Some(&'\'') => {
                chars.next();
            }
            (Some(open), ch) if ch == open => quote = None,
            (None, '"' | '\'') => quote = Some(c),
            (None, '[' | '{') => flow_depth += 1,
            (None, ']' | '}') => flow_depth = flow_depth.saturating_sub(1),
            _ => {}
        }
    }
    quote.is_some() || flow_depth > 0
}

fn in_double_quote(text: &str) -> bool {
    let mut quote: Option<char> = None;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some('"'), '\\') => {
                chars.next();
            }
            (Some('\''), '\'') if chars.peek() == Some(&'\'') => {
                chars.next();
            }
            (Some(open), ch) if ch == open => quote = None,
            (None, '"' | '\'') => quote = Some(c),
            _ => {}
        }
    }
    quote == Some('"')
}

pub(super) fn split_key(body: &str) -> Option<Entry<'_>> {
    if body.starts_with(['[', '{', '-', '*']) {
        return None;
    }
    if body.starts_with(['"', '\'']) && !quoted_key(body) {
        return None;
    }
    let mut quote = None;
    let mut previous = ' ';
    for (index, c) in body.char_indices() {
        if quote == Some('"') && previous == '\\' {
            previous = ' ';
            continue;
        }
        match (quote, c) {
            (None, '"' | '\'') if index == 0 => quote = Some(c),
            (Some(open), _) if c == open => quote = None,
            (None, ':') => {
                let (key, rest) = body.split_at(index);
                let value = rest.get(1..).unwrap_or_default();
                if value.is_empty() || value.starts_with([' ', '\t']) {
                    return Some(Entry {
                        key: key.trim_end(),
                        value: value.trim_start(),
                    });
                }
            }
            _ => {}
        }
        previous = c;
    }
    None
}

fn quoted_key(body: &str) -> bool {
    let mut chars = body.chars();
    let Some(open) = chars.next().filter(|c| matches!(c, '"' | '\'')) else {
        return false;
    };
    let mut escaped = false;
    while let Some(c) = chars.next() {
        if escaped {
            escaped = false;
        } else if open == '"' && c == '\\' {
            escaped = true;
        } else if c == open && !(open == '\'' && chars.as_str().starts_with('\'')) {
            return chars.as_str().trim_start().starts_with(':');
        } else if c == open {
            chars.next();
        }
    }
    false
}

pub(super) fn split_leading_anchor(raw: &str) -> (Option<&str>, &str) {
    let trimmed = raw.trim_start();
    let Some(after_amp) = trimmed.strip_prefix('&') else {
        return (None, trimmed);
    };
    let end = after_amp
        .find(|c: char| c.is_whitespace() || matches!(c, ',' | '[' | ']' | '{' | '}'))
        .unwrap_or(after_amp.len());
    if end == 0 {
        return (None, trimmed);
    }
    let name = &after_amp[..end];
    let rest = after_amp[end..].trim_start();
    (Some(name), rest)
}

pub(super) fn parse_alias(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let name = trimmed.strip_prefix('*')?;
    if !name.is_empty()
        && !name
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, ',' | '[' | ']' | '{' | '}'))
    {
        Some(name)
    } else {
        None
    }
}

pub(super) fn parse_key(raw: &str, line: usize) -> Result<String, YamlError> {
    let raw = raw.trim();
    let escaped = (raw.starts_with('"') && raw.contains('\\'))
        || (raw.starts_with('\'') && unquote(raw).contains('\''));
    if escaped {
        return Err(YamlError::parse(line, "escaped keys are not supported"));
    }
    let key = unquote(raw);
    if key.starts_with(['?', '&', '*', '!']) {
        return Err(YamlError::parse(
            line,
            "anchored, aliased, tagged, and complex keys are not supported",
        ));
    }
    Ok(key)
}

pub(super) fn strip_comment(raw: &str) -> &str {
    let mut quote = None;
    let mut previous = ' ';
    for (index, c) in raw.char_indices() {
        if quote == Some('"') && previous == '\\' {
            previous = ' ';
            continue;
        }
        match (quote, c) {
            (None, '#') if previous.is_whitespace() => return raw.split_at(index).0,
            (None, '"' | '\'') if previous.is_whitespace() || ":([{,".contains(previous) => {
                quote = Some(c);
            }
            (Some(open), _) if c == open => quote = None,
            _ => {}
        }
        previous = c;
    }
    raw
}

pub(super) fn unquote(text: &str) -> String {
    let text = text.trim();
    for quote in ['"', '\''] {
        if let Some(inner) = text.strip_prefix(quote).and_then(|t| t.strip_suffix(quote)) {
            return inner.to_owned();
        }
    }
    text.to_owned()
}

pub(super) fn scalar(raw: &str, line: usize) -> Result<String, YamlError> {
    let text = raw.trim();
    if let Some(inner) = text.strip_prefix('"').and_then(|t| t.strip_suffix('"')) {
        return decode_double(inner, line);
    }
    if let Some(inner) = text.strip_prefix('\'').and_then(|t| t.strip_suffix('\'')) {
        return Ok(inner.replace("''", "'"));
    }
    if text.starts_with('!') {
        return Err(YamlError::parse(line, "YAML tags are not supported"));
    }
    Ok(text.to_owned())
}

fn decode_double(inner: &str, line: usize) -> Result<String, YamlError> {
    let mut decoded = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            decoded.push(c);
            continue;
        }
        let escaped = match chars.next() {
            Some('0') => '\0',
            Some('a') => '\u{7}',
            Some('b') => '\u{8}',
            Some('t' | '\t') => '\t',
            Some('n') => '\n',
            Some('v') => '\u{b}',
            Some('f') => '\u{c}',
            Some('r') => '\r',
            Some('e') => '\u{1b}',
            Some(other @ (' ' | '"' | '/' | '\\')) => other,
            Some('N') => '\u{85}',
            Some('_') => '\u{a0}',
            Some('L') => '\u{2028}',
            Some('P') => '\u{2029}',
            Some('x') => hex_escape(&mut chars, 2, line)?,
            Some('u') => hex_escape(&mut chars, 4, line)?,
            Some('U') => hex_escape(&mut chars, 8, line)?,
            _ => {
                return Err(YamlError::parse(
                    line,
                    "a double-quoted scalar has an unknown escape",
                ));
            }
        };
        decoded.push(escaped);
    }
    Ok(decoded)
}

fn hex_escape(chars: &mut Chars<'_>, digits: usize, line: usize) -> Result<char, YamlError> {
    let text: String = chars.by_ref().take(digits).collect();
    let valid = text.len() == digits && text.bytes().all(|b| b.is_ascii_hexdigit());
    u32::from_str_radix(&text, 16)
        .ok()
        .filter(|_| valid)
        .and_then(char::from_u32)
        .ok_or_else(|| YamlError::parse(line, "a double-quoted scalar has an invalid escape"))
}
