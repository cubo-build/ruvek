use std::collections::BTreeSet;

/// Collects 1-based line numbers that are directly justified by a standalone
/// `// <tag> <non-empty alphanumeric reason>` line comment on the preceding line.
///
/// Comments inside string literals, raw string literals, block comments,
/// doc comments (`///`, `//!`), trailing inline comments (`code; // TAG: ...`),
/// empty tags (`// TAG:`), or separated by blank lines are NOT accepted.
#[must_use]
pub fn justified_lines(source: &str, tag: &str) -> BTreeSet<usize> {
    let mut justified = BTreeSet::new();
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut only_ws_on_line = true;
    let mut block_depth = 0usize;

    while i < len {
        let b = bytes[i];

        if block_depth > 0 {
            if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
                only_ws_on_line = false;
                continue;
            }
            if b == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
                only_ws_on_line = false;
                continue;
            }
            if b == b'\n' {
                line += 1;
                only_ws_on_line = true;
            } else if !b.is_ascii_whitespace() {
                only_ws_on_line = false;
            }
            i += 1;
            continue;
        }

        // Line comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            let start = i;
            let mut end = i + 2;
            while end < len && bytes[end] != b'\n' {
                end += 1;
            }
            if only_ws_on_line {
                let text = &source[start..end];
                let is_doc = text.starts_with("///") || text.starts_with("//!");
                if !is_doc
                    && let Some(after_slashes) = text.strip_prefix("//")
                    && let Some(reason) = after_slashes.trim_start().strip_prefix(tag)
                    && reason.chars().any(char::is_alphanumeric)
                {
                    justified.insert(line + 1);
                }
            }
            i = end;
            only_ws_on_line = false;
            continue;
        }

        // Block comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            block_depth = 1;
            i += 2;
            only_ws_on_line = false;
            continue;
        }

        // Raw string literal: r"...", r#"..."#, br"...", br#"..."#
        if let Some(after_raw) = try_skip_raw_string(bytes, i, &mut line) {
            i = after_raw;
            only_ws_on_line = false;
            continue;
        }

        // Normal string literal
        if b == b'"' {
            i += 1;
            while i < len {
                match bytes[i] {
                    b'\\' => {
                        i = (i + 2).min(len);
                    }
                    b'"' => {
                        i += 1;
                        break;
                    }
                    b'\n' => {
                        line += 1;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            only_ws_on_line = false;
            continue;
        }

        if b == b'\n' {
            line += 1;
            only_ws_on_line = true;
        } else if !b.is_ascii_whitespace() {
            only_ws_on_line = false;
        }
        i += 1;
    }

    justified
}

fn try_skip_raw_string(bytes: &[u8], start: usize, line: &mut usize) -> Option<usize> {
    let len = bytes.len();
    let mut pos = start;
    if pos < len && bytes[pos] == b'b' {
        pos += 1;
    }
    if pos >= len || bytes[pos] != b'r' {
        return None;
    }
    pos += 1;
    let mut hashes = 0usize;
    while pos < len && bytes[pos] == b'#' {
        hashes += 1;
        pos += 1;
    }
    if pos >= len || bytes[pos] != b'"' {
        return None;
    }
    pos += 1;
    while pos < len {
        if bytes[pos] == b'\n' {
            *line += 1;
            pos += 1;
            continue;
        }
        if bytes[pos] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && pos + 1 + matched < len && bytes[pos + 1 + matched] == b'#' {
                matched += 1;
            }
            if matched == hashes {
                return Some(pos + 1 + hashes);
            }
        }
        pos += 1;
    }
    Some(len)
}
