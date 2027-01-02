// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Control method: stateless exact source search over Rust files.
//!
//! Reads workspace `.rs` files directly via `SourceFile` (from capability W01)
//! without maintaining a persisted disk index (`disk_bytes = 0`, `update_cost = 0`).
//! Declaration lines matching the exact identifier rank before call sites.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::source_text::{SourceFile, is_rust};

/// One ranked or exact search hit pointing to a relative path and 1-indexed line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchHit {
    pub path: String,
    pub line: usize,
    pub symbol_name: String,
    pub score_milli: u64,
}

/// Discovers all `.rs` files under `root` in deterministic relative-path order.
pub fn discover_rust_sources(root: &Path) -> io::Result<Vec<SourceFile>> {
    let mut rel_paths = Vec::new();
    collect_rust_files(root, root, &mut rel_paths)?;
    rel_paths.sort();

    let mut files = Vec::with_capacity(rel_paths.len());
    for rel in rel_paths {
        let disk_path = root.join(&rel);
        let text = fs::read_to_string(&disk_path)?;
        files.push(SourceFile::new(rel, text));
    }
    Ok(files)
}

fn collect_rust_files(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            if entry
                .file_name()
                .to_str()
                .is_some_and(|name| matches!(name, "target" | ".git"))
            {
                continue;
            }
            collect_rust_files(root, &path, out)?;
        } else if file_type.is_file() && is_rust(&path) {
            let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
            out.push(rel);
        }
    }
    Ok(())
}

/// Normalizes a relative path to forward slashes for deterministic comparisons.
#[must_use]
pub fn wire_rel_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Stateless exact source search (control).
///
/// Matches the exact query string at identifier boundaries across live `.rs` files.
/// Declaration lines (`fn`, `struct`, `enum`, `trait`, `type`, `const`, `mod`)
/// are ordered before non-declaration references.
pub fn exact_search(root: &Path, query: &str) -> io::Result<Vec<SearchHit>> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let files = discover_rust_sources(root)?;
    Ok(exact_search_in_sources(&files, trimmed))
}

/// Runs exact source search over pre-loaded `SourceFile` entries.
#[must_use]
pub fn exact_search_in_sources(files: &[SourceFile], query: &str) -> Vec<SearchHit> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    for file in files {
        let rel = wire_rel_path(file.path());
        for (idx, line) in file.text().lines().enumerate() {
            if contains_exact_boundary(line, trimmed) {
                let is_decl = is_declaration_line(line, trimmed);
                let score_milli = if is_decl { 2_000 } else { 1_000 };
                hits.push(SearchHit {
                    path: rel.clone(),
                    line: idx + 1,
                    symbol_name: trimmed.to_owned(),
                    score_milli,
                });
            }
        }
    }
    hits.sort_by(|left, right| {
        right
            .score_milli
            .cmp(&left.score_milli)
            .then_with(|| left.path.cmp(&right.path))
            .then_with(|| left.line.cmp(&right.line))
    });
    hits
}

fn contains_exact_boundary(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let needle_len = needle.len();
    let mut offset = 0;
    while let Some(pos) = haystack[offset..].find(needle) {
        let start = offset + pos;
        let end = start + needle_len;
        let left_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
        let right_ok = end == bytes.len() || !is_ident_byte(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        offset = start + 1;
    }
    false
}

fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn is_declaration_line(line: &str, ident: &str) -> bool {
    let trimmed = line.trim_start();
    for kw in [
        "fn ", "struct ", "enum ", "trait ", "type ", "const ", "static ", "mod ",
    ] {
        if let Some(pos) = trimmed.find(kw) {
            let after = &trimmed[pos + kw.len()..];
            if after.starts_with(ident)
                && after
                    .as_bytes()
                    .get(ident.len())
                    .is_none_or(|b| !is_ident_byte(*b))
            {
                return true;
            }
        }
    }
    false
}
