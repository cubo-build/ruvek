// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Span-preserving TOML inspection and minimal editing for `build.target-dir`.
//!
//! Preserves comments, formatting, line endings, UTF-8 BOM, and unrelated
//! settings. Fails closed on `include` directives, duplicate `[build]` tables,
//! duplicate `build.target-dir` keys, non-string values, or malformed syntax.

use super::TargetDirRepair;

/// Result of inspecting a Cargo TOML config for `build.target-dir`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Inspection {
    pub(super) target_dir: Option<TargetDirEntry>,
    pub(super) build_table_end: Option<usize>,
    pub(super) build_inline_table: Option<InlineTableSpan>,
    pub(super) root_build_dotted_end: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TargetDirEntry {
    pub(super) value: String,
    pub(super) location: EntryLocation,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum EntryLocation {
    /// Standalone line statement (`target-dir = "..."` under `[build]` or
    /// `build.target-dir = "..."` at root).
    Statement {
        line_start: usize,
        stmt_end: usize,
        line_end: usize,
        value_start: usize,
        value_end: usize,
    },
    /// Entry inside an inline table `build = { ... }`.
    InlineField {
        table_line_start: usize,
        table_stmt_end: usize,
        table_line_end: usize,
        field_start: usize,
        field_end: usize,
        value_start: usize,
        value_end: usize,
        only_field: bool,
        has_prev: bool,
        prev_end: usize,
        has_next: bool,
        next_start: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct InlineTableSpan {
    pub(super) open_brace: usize,
    pub(super) close_brace: usize,
    pub(super) has_fields: bool,
    pub(super) has_trailing_comma: bool,
    pub(super) is_multiline: bool,
    pub(super) has_internal_comment: bool,
}

/// Inspects `text` for `build.target-dir`, rejecting `include` and ambiguous forms.
pub(super) fn inspect_config(text: &str) -> Result<Inspection, String> {
    let body_offset = if text.starts_with('\u{feff}') { 3 } else { 0 };
    let lexed = lex(text, body_offset)?;
    let tokens = &lexed.tokens;

    let mut current_section: Vec<String> = Vec::new();
    let mut build_section_count = 0usize;
    let mut build_table_end: Option<usize> = None;
    let mut build_inline_table: Option<InlineTableSpan> = None;
    let mut root_build_dotted_end: Option<usize> = None;
    let mut in_build_section = false;
    let mut target_dir: Option<TargetDirEntry> = None;

    for stmt in split_statements(tokens) {
        if stmt.is_empty() {
            continue;
        }
        if let Some(header) = parse_table_header(stmt)? {
            if in_build_section {
                build_table_end = Some(line_start_of(text, stmt[0].start, body_offset));
                in_build_section = false;
            }
            current_section = header;
            if current_section.first().map(String::as_str) == Some("build")
                && build_inline_table.is_some()
            {
                return Err("both inline `build = { ... }` and `[build]` table exist".to_owned());
            }
            if current_section.len() >= 2
                && current_section[0] == "build"
                && current_section[1] == "target-dir"
            {
                return Err("`build.target-dir` must be a string, not a table".to_owned());
            }
            if current_section.len() == 1 && current_section[0] == "build" {
                build_section_count += 1;
                if build_section_count > 1 {
                    return Err("duplicate [build] table".to_owned());
                }
                if root_build_dotted_end.is_some() {
                    return Err("both dotted `build.*` key and `[build]` table exist".to_owned());
                }
                in_build_section = true;
            }
            continue;
        }

        let Some(eq_idx) = stmt.iter().position(|t| matches!(t.kind, Kind::Equals)) else {
            return Err("expected `=` in assignment".to_owned());
        };
        let key_tokens = &stmt[..eq_idx];
        let val_tokens = &stmt[eq_idx + 1..];
        let key_path = parse_key_path(key_tokens)?;
        if val_tokens.is_empty() {
            return Err("missing value after `=`".to_owned());
        }

        let stmt_line_start = line_start_of(text, stmt[0].start, body_offset);
        let stmt_end = stmt.last().expect("non-empty").end;
        let stmt_line_end = line_end_of(text, stmt_end);

        if current_section.is_empty() && key_path.len() == 1 && key_path[0] == "include" {
            return Err(
                "Cargo config uses `include`; flatten includes before applying automated repair"
                    .to_owned(),
            );
        }

        let is_root_build_dotted =
            current_section.is_empty() && key_path.len() >= 2 && key_path[0] == "build";
        if is_root_build_dotted {
            if build_inline_table.is_some() {
                return Err(
                    "both inline `build = { ... }` and dotted `build.*` key exist".to_owned(),
                );
            }
            root_build_dotted_end = Some(stmt_line_end);
        }

        let mut full_path = current_section.clone();
        full_path.extend(key_path);

        if full_path.len() > 2 && full_path[0] == "build" && full_path[1] == "target-dir" {
            return Err("`build.target-dir` must be a string, not a table".to_owned());
        }

        if full_path.len() == 2 && full_path[0] == "build" && full_path[1] == "target-dir" {
            let (value, value_start, value_end) = expect_single_string(val_tokens)?;
            if target_dir.is_some() {
                return Err("duplicate `build.target-dir` declaration".to_owned());
            }
            target_dir = Some(TargetDirEntry {
                value,
                location: EntryLocation::Statement {
                    line_start: stmt_line_start,
                    stmt_end,
                    line_end: stmt_line_end,
                    value_start,
                    value_end,
                },
            });
        } else if full_path.len() == 1 && full_path[0] == "build" {
            if build_section_count > 0
                || build_inline_table.is_some()
                || root_build_dotted_end.is_some()
            {
                return Err("duplicate `build` table declaration".to_owned());
            }
            let (open_tok, close_tok, inner) = expect_inline_table(val_tokens)?;
            let (fields, has_trailing_comma) = parse_inline_fields(inner, 1)?;
            let between = &text[open_tok.start + 1..close_tok.start];
            let is_multiline = between.contains(['\n', '\r']);
            let has_internal_comment = lexed
                .comment_spans
                .iter()
                .any(|&(start, _)| start > open_tok.start && start < close_tok.start);
            build_inline_table = Some(InlineTableSpan {
                open_brace: open_tok.start,
                close_brace: close_tok.start,
                has_fields: !fields.is_empty(),
                has_trailing_comma,
                is_multiline,
                has_internal_comment,
            });
            for (idx, field) in fields.iter().enumerate() {
                if field.key_path.first().map(String::as_str) == Some("target-dir") {
                    if field.key_path.len() > 1 {
                        return Err("`build.target-dir` must be a string, not a table".to_owned());
                    }
                    let (value, value_start, value_end) = expect_single_string(field.val_tokens)?;
                    if target_dir.is_some() {
                        return Err("duplicate `build.target-dir` declaration".to_owned());
                    }
                    let has_prev = idx > 0;
                    let prev_end = if has_prev { fields[idx - 1].end } else { 0 };
                    let has_next = idx + 1 < fields.len();
                    let next_start = if has_next { fields[idx + 1].start } else { 0 };
                    target_dir = Some(TargetDirEntry {
                        value,
                        location: EntryLocation::InlineField {
                            table_line_start: stmt_line_start,
                            table_stmt_end: stmt_end,
                            table_line_end: stmt_line_end,
                            field_start: field.start,
                            field_end: field.end,
                            value_start,
                            value_end,
                            only_field: fields.len() == 1,
                            has_prev,
                            prev_end,
                            has_next,
                            next_start,
                        },
                    });
                }
            }
        } else {
            validate_value(val_tokens, 0)?;
        }
    }

    if in_build_section {
        build_table_end = Some(text.len());
    }

    Ok(Inspection {
        target_dir,
        build_table_end,
        build_inline_table,
        root_build_dotted_end,
    })
}

/// Applies `action` to `text` with minimal byte edits, preserving comments,
/// unrelated settings, BOM, and line endings.
pub(super) fn apply_edit(text: &str, action: &TargetDirRepair) -> Result<String, String> {
    let info = inspect_config(text)?;
    if let Some(inline) = info.build_inline_table
        && (inline.is_multiline || inline.has_internal_comment)
    {
        return Err(
            "multiline or commented inline `build` table cannot be safely edited".to_owned(),
        );
    }
    let eol = detect_eol(text);

    match action {
        TargetDirRepair::Remove => {
            let Some(entry) = info.target_dir else {
                return Ok(text.to_owned());
            };
            let out = match entry.location {
                EntryLocation::Statement {
                    line_start,
                    stmt_end,
                    line_end,
                    ..
                } => remove_statement_preserving_comment(text, line_start, stmt_end, line_end),
                EntryLocation::InlineField {
                    table_line_start,
                    table_stmt_end,
                    table_line_end,
                    field_start,
                    field_end,
                    only_field,
                    has_prev,
                    prev_end,
                    has_next,
                    next_start,
                    ..
                } => {
                    if only_field {
                        remove_statement_preserving_comment(
                            text,
                            table_line_start,
                            table_stmt_end,
                            table_line_end,
                        )
                    } else {
                        let mut out = String::with_capacity(text.len());
                        if has_prev {
                            out.push_str(&text[..prev_end]);
                            out.push_str(&text[field_end..]);
                        } else if has_next {
                            out.push_str(&text[..field_start]);
                            out.push_str(&text[next_start..]);
                        } else {
                            out.push_str(&text[..field_start]);
                            out.push_str(&text[field_end..]);
                        }
                        out
                    }
                }
            };
            inspect_config(&out)?;
            Ok(out)
        }
        TargetDirRepair::Set(desired) => {
            let encoded = encode_toml_string(desired);
            if let Some(entry) = info.target_dir {
                if entry.value == *desired {
                    return Ok(text.to_owned());
                }
                let (val_start, val_end) = match entry.location {
                    EntryLocation::Statement {
                        value_start,
                        value_end,
                        ..
                    }
                    | EntryLocation::InlineField {
                        value_start,
                        value_end,
                        ..
                    } => (value_start, value_end),
                };
                let mut out = String::with_capacity(text.len() + encoded.len());
                out.push_str(&text[..val_start]);
                out.push_str(&encoded);
                out.push_str(&text[val_end..]);
                inspect_config(&out)?;
                return Ok(out);
            }

            if let Some(inline) = info.build_inline_table {
                let mut out = String::with_capacity(text.len() + encoded.len() + 20);
                if inline.has_fields {
                    let before_close = text[..inline.close_brace].trim_end_matches([' ', '\t']);
                    out.push_str(before_close);
                    if inline.has_trailing_comma || before_close.ends_with(',') {
                        out.push_str(" target-dir = ");
                        out.push_str(&encoded);
                        out.push_str(", ");
                    } else {
                        out.push_str(", target-dir = ");
                        out.push_str(&encoded);
                        out.push(' ');
                    }
                    out.push_str(&text[inline.close_brace..]);
                } else {
                    out.push_str(&text[..inline.open_brace + 1]);
                    out.push_str(" target-dir = ");
                    out.push_str(&encoded);
                    out.push(' ');
                    out.push_str(&text[inline.close_brace..]);
                }
                inspect_config(&out)?;
                return Ok(out);
            }

            if let Some(insert_at) = info.build_table_end {
                let mut out = String::with_capacity(text.len() + encoded.len() + 24);
                let prefix = &text[..insert_at];
                out.push_str(prefix);
                if !prefix.is_empty() && !prefix.ends_with('\n') {
                    out.push_str(eol);
                }
                out.push_str("target-dir = ");
                out.push_str(&encoded);
                out.push_str(eol);
                out.push_str(&text[insert_at..]);
                inspect_config(&out)?;
                return Ok(out);
            }

            if let Some(insert_at) = info.root_build_dotted_end {
                let mut out = String::with_capacity(text.len() + encoded.len() + 30);
                let prefix = &text[..insert_at];
                out.push_str(prefix);
                if !prefix.is_empty() && !prefix.ends_with('\n') {
                    out.push_str(eol);
                }
                out.push_str("build.target-dir = ");
                out.push_str(&encoded);
                out.push_str(eol);
                out.push_str(&text[insert_at..]);
                inspect_config(&out)?;
                return Ok(out);
            }

            let mut out = String::with_capacity(text.len() + encoded.len() + 32);
            out.push_str(text);
            if !text.is_empty() {
                if !text.ends_with('\n') {
                    out.push_str(eol);
                }
                out.push_str(eol);
            }
            out.push_str("[build]");
            out.push_str(eol);
            out.push_str("target-dir = ");
            out.push_str(&encoded);
            out.push_str(eol);
            inspect_config(&out)?;
            Ok(out)
        }
    }
}

fn detect_eol(text: &str) -> &'static str {
    if text.contains("\r\n") { "\r\n" } else { "\n" }
}

fn encode_toml_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn remove_statement_preserving_comment(
    text: &str,
    line_start: usize,
    stmt_end: usize,
    line_end: usize,
) -> String {
    let mut out = String::with_capacity(text.len());
    out.push_str(&text[..line_start]);
    let trailing = &text[stmt_end..line_end];
    let (body, ending) = if let Some(stripped) = trailing.strip_suffix("\r\n") {
        (stripped, "\r\n")
    } else if let Some(stripped) = trailing.strip_suffix('\n') {
        (stripped, "\n")
    } else {
        (trailing, "")
    };
    let comment = body.trim_start_matches([' ', '\t']);
    if comment.starts_with('#') {
        out.push_str(comment);
        out.push_str(ending);
    }
    out.push_str(&text[line_end..]);
    out
}

fn line_start_of(text: &str, pos: usize, body_offset: usize) -> usize {
    text[..pos].rfind('\n').map_or(body_offset, |idx| idx + 1)
}

fn line_end_of(text: &str, pos: usize) -> usize {
    match text[pos..].find('\n') {
        Some(rel) => pos + rel + 1,
        None => text.len(),
    }
}

#[derive(Clone, Debug)]
enum Kind {
    Newline,
    Open,
    Close,
    OpenBrace,
    CloseBrace,
    Equals,
    Comma,
    Dot,
    Str(String),
    Bare(String),
}

#[derive(Clone, Debug)]
struct SpanToken {
    kind: Kind,
    start: usize,
    end: usize,
}

fn split_statements(tokens: &[SpanToken]) -> Vec<&[SpanToken]> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, tok) in tokens.iter().enumerate() {
        match tok.kind {
            Kind::Open | Kind::OpenBrace => depth += 1,
            Kind::Close | Kind::CloseBrace => depth = depth.saturating_sub(1),
            Kind::Newline if depth == 0 => {
                if start < idx {
                    out.push(&tokens[start..idx]);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start < tokens.len() {
        out.push(&tokens[start..]);
    }
    out
}

fn parse_table_header(stmt: &[SpanToken]) -> Result<Option<Vec<String>>, String> {
    if !matches!(stmt.first().map(|t| &t.kind), Some(Kind::Open)) {
        return Ok(None);
    }
    if !matches!(stmt.last().map(|t| &t.kind), Some(Kind::Close)) {
        return Err("unterminated table header".to_owned());
    }
    let inner = if stmt.len() >= 4
        && matches!(stmt[1].kind, Kind::Open)
        && matches!(stmt[stmt.len() - 2].kind, Kind::Close)
    {
        &stmt[2..stmt.len() - 2]
    } else {
        &stmt[1..stmt.len() - 1]
    };
    parse_key_path(inner).map(Some)
}

fn parse_key_path(tokens: &[SpanToken]) -> Result<Vec<String>, String> {
    if tokens.is_empty() {
        return Err("empty TOML key".to_owned());
    }
    let mut parts = Vec::new();
    let mut expect_key = true;
    for tok in tokens {
        if expect_key {
            match &tok.kind {
                Kind::Bare(s) | Kind::Str(s) => parts.push(s.clone()),
                _ => return Err("unexpected token in TOML key".to_owned()),
            }
            expect_key = false;
        } else if matches!(tok.kind, Kind::Dot) {
            expect_key = true;
        } else {
            return Err("expected `.` between dotted TOML keys".to_owned());
        }
    }
    if expect_key {
        return Err("trailing `.` in TOML key".to_owned());
    }
    Ok(parts)
}

fn expect_single_string(tokens: &[SpanToken]) -> Result<(String, usize, usize), String> {
    match tokens {
        [tok] => match &tok.kind {
            Kind::Str(val) => Ok((val.clone(), tok.start, tok.end)),
            _ => Err("`build.target-dir` must be a string".to_owned()),
        },
        _ => Err("`build.target-dir` must be a single string value".to_owned()),
    }
}

/// Maximum allowed nesting depth for TOML arrays and inline tables.
///
/// Prevents call-stack exhaustion on pathological or corrupted inputs while
/// leaving generous headroom for real Cargo configuration structures.
pub(super) const MAX_NESTING_DEPTH: usize = 32;

fn expect_inline_table(
    tokens: &[SpanToken],
) -> Result<(&SpanToken, &SpanToken, &[SpanToken]), String> {
    if tokens.len() >= 2
        && matches!(tokens.first().map(|t| &t.kind), Some(Kind::OpenBrace))
        && matches!(tokens.last().map(|t| &t.kind), Some(Kind::CloseBrace))
    {
        let close_idx = matching_close_index(tokens, 0)?;
        if close_idx != tokens.len() - 1 {
            return Err("unexpected extra tokens after inline `build` table".to_owned());
        }
        Ok((
            &tokens[0],
            &tokens[tokens.len() - 1],
            &tokens[1..tokens.len() - 1],
        ))
    } else {
        Err("`build` must be an inline table when assigned directly".to_owned())
    }
}

struct InlineField<'a> {
    key_path: Vec<String>,
    val_tokens: &'a [SpanToken],
    start: usize,
    end: usize,
}

fn split_comma_segments(
    inner: &[SpanToken],
    current_depth: usize,
) -> Result<Vec<&[SpanToken]>, String> {
    if current_depth > MAX_NESTING_DEPTH {
        return Err("TOML nesting depth exceeds safety limit".to_owned());
    }
    let mut stack = Vec::new();
    let mut seg_start = 0usize;
    let mut segments = Vec::new();
    for (idx, tok) in inner.iter().enumerate() {
        match tok.kind {
            Kind::Open => {
                stack.push('[');
                if current_depth + stack.len() > MAX_NESTING_DEPTH {
                    return Err("TOML nesting depth exceeds safety limit".to_owned());
                }
            }
            Kind::OpenBrace => {
                stack.push('{');
                if current_depth + stack.len() > MAX_NESTING_DEPTH {
                    return Err("TOML nesting depth exceeds safety limit".to_owned());
                }
            }
            Kind::Close => {
                if stack.pop() != Some('[') {
                    return Err("mismatched `]` in TOML value".to_owned());
                }
            }
            Kind::CloseBrace => {
                if stack.pop() != Some('{') {
                    return Err("mismatched `}` in TOML value".to_owned());
                }
            }
            Kind::Comma if stack.is_empty() => {
                segments.push(&inner[seg_start..idx]);
                seg_start = idx + 1;
            }
            _ => {}
        }
    }
    if !stack.is_empty() {
        return Err("unterminated array or inline table in TOML value".to_owned());
    }
    if seg_start < inner.len() {
        segments.push(&inner[seg_start..]);
    } else if !segments.is_empty() {
        segments.push(&[]);
    }
    Ok(segments)
}

fn parse_inline_fields(
    inner: &[SpanToken],
    depth: usize,
) -> Result<(Vec<InlineField<'_>>, bool), String> {
    if depth > MAX_NESTING_DEPTH {
        return Err("TOML nesting depth exceeds safety limit".to_owned());
    }
    let segments = split_comma_segments(inner, depth)?;
    let mut fields = Vec::new();
    let mut leaf_keys: Vec<Vec<String>> = Vec::new();
    let mut table_prefixes: Vec<Vec<String>> = Vec::new();
    let last_seg_idx = segments.len().saturating_sub(1);
    let mut has_trailing_comma = false;
    for (idx, seg) in segments.iter().enumerate() {
        let trimmed: Vec<&SpanToken> = seg
            .iter()
            .filter(|t| !matches!(t.kind, Kind::Newline))
            .collect();
        if trimmed.is_empty() {
            if idx == last_seg_idx && !fields.is_empty() {
                has_trailing_comma = true;
                continue;
            }
            if segments.len() == 1 {
                continue;
            }
            return Err("unexpected empty entry in inline `build` table".to_owned());
        }
        let first_idx = seg
            .iter()
            .position(|t| !matches!(t.kind, Kind::Newline))
            .expect("non-empty");
        let last_idx = seg
            .iter()
            .rposition(|t| !matches!(t.kind, Kind::Newline))
            .expect("non-empty");
        let slice = &seg[first_idx..=last_idx];
        let Some(eq_idx) = slice.iter().position(|t| matches!(t.kind, Kind::Equals)) else {
            return Err("expected `=` in inline table field".to_owned());
        };
        let key_path = parse_key_path(&slice[..eq_idx])?;
        let val_tokens = &slice[eq_idx + 1..];
        if val_tokens.is_empty() {
            return Err("missing value in inline table field".to_owned());
        }
        validate_value(val_tokens, depth)?;

        for prefix_len in 1..key_path.len() {
            let prefix = &key_path[..prefix_len];
            if leaf_keys.iter().any(|leaf| leaf.as_slice() == prefix) {
                return Err("conflicting dotted key in inline table".to_owned());
            }
        }
        if leaf_keys.contains(&key_path) || table_prefixes.contains(&key_path) {
            return Err("duplicate or conflicting key in inline table".to_owned());
        }
        for prefix_len in 1..key_path.len() {
            let prefix = key_path[..prefix_len].to_vec();
            if !table_prefixes.contains(&prefix) {
                table_prefixes.push(prefix);
            }
        }
        leaf_keys.push(key_path.clone());

        fields.push(InlineField {
            key_path,
            val_tokens,
            start: slice[0].start,
            end: slice.last().expect("non-empty").end,
        });
    }
    Ok((fields, has_trailing_comma))
}

fn matching_close_index(tokens: &[SpanToken], current_depth: usize) -> Result<usize, String> {
    let mut stack = Vec::new();
    for (idx, tok) in tokens.iter().enumerate() {
        match tok.kind {
            Kind::Open => {
                stack.push('[');
                if current_depth + stack.len() > MAX_NESTING_DEPTH {
                    return Err("TOML nesting depth exceeds safety limit".to_owned());
                }
            }
            Kind::OpenBrace => {
                stack.push('{');
                if current_depth + stack.len() > MAX_NESTING_DEPTH {
                    return Err("TOML nesting depth exceeds safety limit".to_owned());
                }
            }
            Kind::Close => {
                if stack.pop() != Some('[') {
                    return Err("mismatched `]` in TOML value".to_owned());
                }
                if stack.is_empty() {
                    return Ok(idx);
                }
            }
            Kind::CloseBrace => {
                if stack.pop() != Some('{') {
                    return Err("mismatched `}` in TOML value".to_owned());
                }
                if stack.is_empty() {
                    return Ok(idx);
                }
            }
            _ => {}
        }
    }
    Err("unterminated array or inline table in TOML value".to_owned())
}

fn validate_value(tokens: &[SpanToken], depth: usize) -> Result<(), String> {
    if depth > MAX_NESTING_DEPTH {
        return Err("TOML nesting depth exceeds safety limit".to_owned());
    }
    let Some(first) = tokens.first() else {
        return Err("missing TOML value".to_owned());
    };
    match &first.kind {
        Kind::Str(_) => {
            if tokens.len() == 1 {
                Ok(())
            } else {
                Err("unexpected extra tokens after string value".to_owned())
            }
        }
        Kind::Open => {
            let next_depth = depth + 1;
            if next_depth > MAX_NESTING_DEPTH {
                return Err("TOML nesting depth exceeds safety limit".to_owned());
            }
            let close_idx = matching_close_index(tokens, depth)?;
            if close_idx != tokens.len() - 1 {
                return Err("unexpected extra tokens after array value".to_owned());
            }
            validate_array_elements(&tokens[1..close_idx], next_depth)
        }
        Kind::OpenBrace => {
            let next_depth = depth + 1;
            if next_depth > MAX_NESTING_DEPTH {
                return Err("TOML nesting depth exceeds safety limit".to_owned());
            }
            let close_idx = matching_close_index(tokens, depth)?;
            if close_idx != tokens.len() - 1 {
                return Err("unexpected extra tokens after inline table value".to_owned());
            }
            let _ = parse_inline_fields(&tokens[1..close_idx], next_depth)?;
            Ok(())
        }
        Kind::Bare(_) => validate_bare_scalar(tokens),
        Kind::Newline | Kind::Close | Kind::CloseBrace | Kind::Equals | Kind::Comma | Kind::Dot => {
            Err("invalid TOML value".to_owned())
        }
    }
}

fn validate_array_elements(inner: &[SpanToken], depth: usize) -> Result<(), String> {
    if depth > MAX_NESTING_DEPTH {
        return Err("TOML nesting depth exceeds safety limit".to_owned());
    }
    let segments = split_comma_segments(inner, depth)?;
    let last_seg_idx = segments.len().saturating_sub(1);
    let mut elem_count = 0usize;
    for (idx, seg) in segments.iter().enumerate() {
        let Some(first_idx) = seg.iter().position(|t| !matches!(t.kind, Kind::Newline)) else {
            if idx == last_seg_idx && elem_count > 0 {
                continue;
            }
            if segments.len() == 1 {
                continue;
            }
            return Err("unexpected empty element in TOML array".to_owned());
        };
        let last_idx = seg
            .iter()
            .rposition(|t| !matches!(t.kind, Kind::Newline))
            .expect("non-empty");
        validate_value(&seg[first_idx..=last_idx], depth)?;
        elem_count += 1;
    }
    Ok(())
}

fn validate_bare_scalar(tokens: &[SpanToken]) -> Result<(), String> {
    if tokens
        .iter()
        .any(|tok| matches!(&tok.kind, Kind::Bare(s) if !s.is_ascii()))
    {
        return Err("invalid bare TOML scalar value".to_owned());
    }
    match tokens {
        [
            SpanToken {
                kind: Kind::Bare(s),
                ..
            },
        ] => {
            if s == "true"
                || s == "false"
                || is_toml_integer(s)
                || is_toml_single_token_float(s)
                || is_toml_single_token_datetime(s)
            {
                Ok(())
            } else {
                Err("invalid bare TOML scalar value".to_owned())
            }
        }
        [
            t0 @ SpanToken {
                kind: Kind::Bare(lhs),
                ..
            },
            t1 @ SpanToken {
                kind: Kind::Dot, ..
            },
            t2 @ SpanToken {
                kind: Kind::Bare(rhs),
                ..
            },
        ] if t0.end == t1.start && t1.end == t2.start => {
            if is_toml_dotted_float(lhs, rhs) || is_toml_fractional_datetime(lhs, rhs) {
                Ok(())
            } else {
                Err("invalid dotted TOML scalar value".to_owned())
            }
        }
        [
            SpanToken {
                kind: Kind::Bare(date),
                ..
            },
            SpanToken {
                kind: Kind::Bare(time),
                ..
            },
        ] if is_ymd_bytes(date.as_bytes()) && is_time_no_frac_bytes(time.as_bytes()) => Ok(()),
        [
            SpanToken {
                kind: Kind::Bare(date),
                ..
            },
            t1 @ SpanToken {
                kind: Kind::Bare(hms),
                ..
            },
            t2 @ SpanToken {
                kind: Kind::Dot, ..
            },
            t3 @ SpanToken {
                kind: Kind::Bare(frac_tz),
                ..
            },
        ] if t1.end == t2.start
            && t2.end == t3.start
            && is_ymd_bytes(date.as_bytes())
            && is_hms_bytes(hms.as_bytes())
            && is_frac_and_tz_bytes(frac_tz.as_bytes()) =>
        {
            Ok(())
        }
        _ => Err("unexpected extra tokens or assignment in TOML value".to_owned()),
    }
}

fn is_valid_digits(s: &str, pred: fn(char) -> bool) -> bool {
    !s.is_empty()
        && !s.starts_with('_')
        && !s.ends_with('_')
        && !s.contains("__")
        && s.chars().all(|c| c == '_' || pred(c))
}

fn is_unsigned_decimal_int(s: &str) -> bool {
    s == "0"
        || (s.starts_with(|c: char| matches!(c, '1'..='9'))
            && is_valid_digits(s, |c| c.is_ascii_digit()))
}

fn is_signed_decimal_int(s: &str) -> bool {
    let rest = s.strip_prefix(['+', '-']).unwrap_or(s);
    is_unsigned_decimal_int(rest)
}

fn is_toml_integer(s: &str) -> bool {
    if let Some(hex) = s.strip_prefix("0x") {
        is_valid_digits(hex, |c| c.is_ascii_hexdigit())
    } else if let Some(oct) = s.strip_prefix("0o") {
        is_valid_digits(oct, |c| matches!(c, '0'..='7'))
    } else if let Some(bin) = s.strip_prefix("0b") {
        is_valid_digits(bin, |c| matches!(c, '0' | '1'))
    } else {
        is_signed_decimal_int(s)
    }
}

fn is_exponent_suffix(s: &str) -> bool {
    let rest = s.strip_prefix(['+', '-']).unwrap_or(s);
    is_valid_digits(rest, |c| c.is_ascii_digit())
}

fn is_toml_single_token_float(s: &str) -> bool {
    let unsigned = s.strip_prefix(['+', '-']).unwrap_or(s);
    if unsigned == "inf" || unsigned == "nan" {
        return true;
    }
    if let Some((mantissa, exp)) = unsigned.split_once(['e', 'E']) {
        is_unsigned_decimal_int(mantissa) && is_exponent_suffix(exp)
    } else {
        false
    }
}

fn is_toml_dotted_float(lhs: &str, rhs: &str) -> bool {
    if !is_signed_decimal_int(lhs) {
        return false;
    }
    if let Some((frac, exp)) = rhs.split_once(['e', 'E']) {
        is_valid_digits(frac, |c| c.is_ascii_digit()) && is_exponent_suffix(exp)
    } else {
        is_valid_digits(rhs, |c| c.is_ascii_digit())
    }
}

fn is_ymd_bytes(b: &[u8]) -> bool {
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn is_hm_bytes(b: &[u8]) -> bool {
    b.len() == 5
        && b[2] == b':'
        && b[..2].iter().all(u8::is_ascii_digit)
        && b[3..5].iter().all(u8::is_ascii_digit)
}

fn is_hms_bytes(b: &[u8]) -> bool {
    b.get(..5).is_some_and(is_hm_bytes)
        && b.len() == 8
        && b[5] == b':'
        && b[6..8].iter().all(u8::is_ascii_digit)
}

fn is_tz_offset_bytes(b: &[u8]) -> bool {
    b.is_empty()
        || b == b"Z"
        || b == b"z"
        || (b.len() == 6 && matches!(b[0], b'+' | b'-') && is_hm_bytes(&b[1..]))
}

fn is_time_no_frac_bytes(b: &[u8]) -> bool {
    (b.get(..8).is_some_and(is_hms_bytes) && b.get(8..).is_some_and(is_tz_offset_bytes))
        || (b.get(..5).is_some_and(is_hm_bytes) && b.get(5..).is_some_and(is_tz_offset_bytes))
}

fn is_frac_and_tz_bytes(b: &[u8]) -> bool {
    let digit_len = b.iter().take_while(|&&c| c.is_ascii_digit()).count();
    digit_len > 0 && b.get(digit_len..).is_some_and(is_tz_offset_bytes)
}

fn is_toml_single_token_datetime(s: &str) -> bool {
    let b = s.as_bytes();
    is_ymd_bytes(b)
        || is_time_no_frac_bytes(b)
        || (b.len() > 11
            && b.get(..10).is_some_and(is_ymd_bytes)
            && matches!(b[10], b'T' | b't')
            && b.get(11..).is_some_and(is_time_no_frac_bytes))
}

fn is_toml_fractional_datetime(lhs: &str, rhs: &str) -> bool {
    let lb = lhs.as_bytes();
    let rb = rhs.as_bytes();
    let valid_lhs = is_hms_bytes(lb)
        || (lb.len() == 19
            && lb.get(..10).is_some_and(is_ymd_bytes)
            && matches!(lb[10], b'T' | b't')
            && lb.get(11..).is_some_and(is_hms_bytes));
    valid_lhs && is_frac_and_tz_bytes(rb)
}

struct Lexed {
    tokens: Vec<SpanToken>,
    comment_spans: Vec<(usize, usize)>,
}

fn lex(text: &str, start_offset: usize) -> Result<Lexed, String> {
    let mut tokens = Vec::new();
    let mut comment_spans = Vec::new();
    let bytes = text.as_bytes();
    let mut i = start_offset;
    while i < bytes.len() {
        let ch = text[i..].chars().next().expect("valid utf-8");
        let ch_len = ch.len_utf8();
        let simple = match ch {
            '\n' => Some(Kind::Newline),
            '[' => Some(Kind::Open),
            ']' => Some(Kind::Close),
            '{' => Some(Kind::OpenBrace),
            '}' => Some(Kind::CloseBrace),
            '=' => Some(Kind::Equals),
            ',' => Some(Kind::Comma),
            '.' => Some(Kind::Dot),
            _ => None,
        };
        if let Some(kind) = simple {
            tokens.push(SpanToken {
                kind,
                start: i,
                end: i + ch_len,
            });
            i += ch_len;
        } else if ch == '#' {
            let comment_start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            comment_spans.push((comment_start, i));
        } else if ch == '"' || ch == '\'' {
            let start = i;
            let (val, end) = lex_string(text, i, ch)?;
            tokens.push(SpanToken {
                kind: Kind::Str(val),
                start,
                end,
            });
            i = end;
        } else if ch.is_whitespace() {
            i += ch_len;
        } else {
            let start = i;
            while i < bytes.len() {
                let c = text[i..].chars().next().expect("valid utf-8");
                if c.is_whitespace() || "[]{}=,.\"'#".contains(c) {
                    break;
                }
                i += c.len_utf8();
            }
            tokens.push(SpanToken {
                kind: Kind::Bare(text[start..i].to_owned()),
                start,
                end: i,
            });
        }
    }
    Ok(Lexed {
        tokens,
        comment_spans,
    })
}

fn lex_string(text: &str, mut i: usize, quote: char) -> Result<(String, usize), String> {
    let triple = if quote == '"' { "\"\"\"" } else { "'''" };
    let multi = text[i..].starts_with(triple);
    i += if multi { 3 } else { 1 };
    if multi {
        if text[i..].starts_with("\r\n") {
            i += 2;
        } else if text[i..].starts_with('\n') {
            i += 1;
        }
    }
    let mut out = String::new();
    while i < text.len() {
        if multi {
            if text[i..].starts_with(triple)
                && text
                    .get(i + 3..)
                    .is_none_or(|rest| !rest.starts_with(quote))
            {
                return Ok((out, i + 3));
            }
        } else if text[i..].starts_with(quote) {
            return Ok((out, i + 1));
        }
        let ch = text[i..].chars().next().expect("valid utf-8");
        if ch == '\n' && !multi {
            return Err("newline inside single-line TOML string".to_owned());
        }
        if ch == '\\' && quote == '"' {
            i += 1;
            let esc = text[i..]
                .chars()
                .next()
                .ok_or_else(|| "unterminated escape in TOML string".to_owned())?;
            i += esc.len_utf8();
            match esc {
                'b' => out.push('\u{8}'),
                't' => out.push('\t'),
                'n' => out.push('\n'),
                'f' => out.push('\u{c}'),
                'r' => out.push('\r'),
                'e' => out.push('\u{1b}'),
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'x' | 'u' | 'U' => {
                    let width = match esc {
                        'x' => 2,
                        'u' => 4,
                        _ => 8,
                    };
                    let hex = text
                        .get(i..i + width)
                        .ok_or_else(|| "short unicode escape in TOML string".to_owned())?;
                    let code = u32::from_str_radix(hex, 16)
                        .ok()
                        .and_then(char::from_u32)
                        .ok_or_else(|| "invalid unicode escape in TOML string".to_owned())?;
                    out.push(code);
                    i += width;
                }
                c if multi && c.is_whitespace() => {
                    while i < text.len() {
                        let w = text[i..].chars().next().expect("valid utf-8");
                        if w.is_whitespace() {
                            i += w.len_utf8();
                        } else {
                            break;
                        }
                    }
                }
                _ => return Err("unknown escape sequence in TOML string".to_owned()),
            }
        } else {
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Err("unterminated TOML string".to_owned())
}
