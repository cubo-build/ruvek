// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Deterministic workspace fingerprinting and atomic, checksummed disk cache for symbol lookup.

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ruvek::project::symbols::{CfgState, SymbolSnapshot};

use crate::protocol::{ResolvedLocation, escape_field, unescape_field};
use crate::source_text::{SourceFile, is_rust};

const CACHE_MAGIC: &str = "RUVEK-LOOKUP-CACHE-V1";
const CACHE_FILENAME: &str = "index.cache";
const TMP_PREFIX: &str = "index.cache.tmp.";
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// One symbol record stored in the disk or in-memory lookup index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedSymbol {
    pub qualified_name: String,
    pub name: String,
    pub module_path: String,
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub signature: String,
    pub cfg_active: bool,
}

/// Revision-bound symbol index derived from a [`SymbolSnapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedIndex {
    pub workspace_digest: String,
    pub snapshot_fingerprint: String,
    pub coverage_complete: bool,
    pub symbols: Vec<CachedSymbol>,
}

/// Outcome of attempting to load a cached index from disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CacheLoad {
    /// Valid cache matching the live workspace digest.
    Hit(CachedIndex),
    /// No cache file exists yet.
    Miss,
    /// Cache file is structurally valid, but its workspace digest does not match.
    Stale,
    /// Cache file is missing integrity, truncated, or malformed; must be rebuilt.
    Corrupt(String),
}

impl CachedIndex {
    /// Converts a freshly built [`SymbolSnapshot`] into a serializable [`CachedIndex`].
    #[must_use]
    pub fn from_snapshot(workspace_digest: String, snapshot: &SymbolSnapshot) -> Self {
        let symbols = snapshot
            .symbols()
            .iter()
            .map(|sym| CachedSymbol {
                qualified_name: sym.qualified_name().to_owned(),
                name: sym.name().to_owned(),
                module_path: sym.module_path().to_owned(),
                path: normalize_display_path(sym.location().path()),
                line: sym.location().line(),
                column: sym.location().column(),
                signature: sym.signature().to_owned(),
                cfg_active: sym.cfg_state() != CfgState::Inactive,
            })
            .collect();
        Self {
            workspace_digest,
            snapshot_fingerprint: snapshot.revision().source_fingerprint().to_owned(),
            coverage_complete: snapshot.coverage().is_complete(),
            symbols,
        }
    }

    /// Executes the same bare-or-suffix symbol lookup semantics as `SymbolQuery::by_name`.
    #[must_use]
    pub fn query_by_name(&self, pattern: &str) -> (String, Vec<ResolvedLocation>) {
        let mut matches: Vec<ResolvedLocation> = self
            .symbols
            .iter()
            .filter(|sym| sym.cfg_active)
            .filter(|sym| {
                sym.name == pattern
                    || sym.qualified_name == pattern
                    || sym
                        .qualified_name
                        .strip_suffix(pattern)
                        .is_some_and(|head| head.ends_with("::"))
            })
            .map(|sym| ResolvedLocation {
                qualified_name: sym.qualified_name.clone(),
                path: sym.path.clone(),
                line: sym.line,
                column: sym.column,
                signature: sym.signature.clone(),
            })
            .collect();

        matches.sort_by(|left, right| {
            left.qualified_name
                .cmp(&right.qualified_name)
                .then_with(|| left.path.cmp(&right.path))
                .then_with(|| left.line.cmp(&right.line))
                .then_with(|| left.column.cmp(&right.column))
                .then_with(|| left.signature.cmp(&right.signature))
        });

        let status = if !matches.is_empty() {
            "found"
        } else if self.coverage_complete {
            "not_found"
        } else {
            "not_found_incomplete"
        };
        (status.to_owned(), matches)
    }
}

/// Normalizes a relative path to forward-slash display form across platforms.
#[must_use]
pub fn normalize_display_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Computes a deterministic 64-bit FNV-1a digest over `bytes`.
#[must_use]
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Computes a fast, content-addressed fingerprint of `Cargo.toml` and all `.rs` files under `root`
/// without invoking `syn` parsing.
pub fn compute_workspace_digest(root: &Path) -> io::Result<String> {
    let mut rel_paths = Vec::new();
    collect_relevant_files(root, root, &mut rel_paths)?;
    rel_paths.sort();

    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for rel in rel_paths {
        let disk = root.join(&rel);
        let text = fs::read_to_string(&disk)?;
        let source = SourceFile::new(rel, text);
        let file_digest = source
            .index(|| fnv1a_64(source.text().as_bytes()))
            .map_or_else(|| fnv1a_64(source.text().as_bytes()), |d| *d);
        let norm_path = normalize_display_path(source.path());
        let (owned_path, owned_text) = source.into_text();
        let _ = owned_path;

        hash = fnv1a_extend(hash, b"file:");
        hash = fnv1a_extend(hash, norm_path.as_bytes());
        hash = fnv1a_extend(hash, b"\0");
        hash = fnv1a_extend(hash, &(owned_text.len() as u64).to_be_bytes());
        hash = fnv1a_extend(hash, &file_digest.to_be_bytes());
        hash = fnv1a_extend(hash, b"\0");
    }

    Ok(format!("{hash:016x}"))
}

fn fnv1a_extend(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn collect_relevant_files(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<io::Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.file_name());

    for entry in entries {
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if file_type.is_dir() {
            if matches!(name_str.as_ref(), ".git" | "target") || name_str.starts_with(".lookup") {
                continue;
            }
            collect_relevant_files(root, &path, out)?;
        } else if file_type.is_file() && (is_rust(&path) || name_str == "Cargo.toml") {
            let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
            out.push(rel);
        }
    }
    Ok(())
}

/// Persists `index` atomically under `cache_dir/index.cache` using a temporary file, `sync_all`,
/// and `fs::rename`.
pub fn write_cache_atomic(cache_dir: &Path, index: &CachedIndex) -> io::Result<PathBuf> {
    fs::create_dir_all(cache_dir)?;
    cleanup_stale_tmp_files(cache_dir)?;

    let body = serialize_body(index);
    let checksum = fnv1a_64(body.as_bytes());
    let payload = format!("{CACHE_MAGIC}\t{checksum:016x}\n{body}");

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!("{TMP_PREFIX}{}.{seq}", std::process::id());
    let tmp_path = cache_dir.join(tmp_name);
    let final_path = cache_dir.join(CACHE_FILENAME);

    {
        let mut file = File::create(&tmp_path)?;
        file.write_all(payload.as_bytes())?;
        file.sync_all()?;
    }

    fs::rename(&tmp_path, &final_path)?;
    Ok(final_path)
}

/// Loads and validates `cache_dir/index.cache` against `expected_workspace_digest`.
#[must_use]
pub fn load_cache(cache_dir: &Path, expected_workspace_digest: &str) -> CacheLoad {
    let final_path = cache_dir.join(CACHE_FILENAME);
    let raw = match fs::read_to_string(&final_path) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return CacheLoad::Miss,
        Err(err) => return CacheLoad::Corrupt(format!("failed to read cache file: {err}")),
    };

    let Some((header, body)) = raw.split_once('\n') else {
        return CacheLoad::Corrupt("missing header newline".to_owned());
    };

    let header_parts: Vec<&str> = header.trim_end_matches('\r').split('\t').collect();
    if header_parts.len() != 2 || header_parts[0] != CACHE_MAGIC {
        return CacheLoad::Corrupt("invalid cache magic header".to_owned());
    }
    let expected_checksum = format!("{:016x}", fnv1a_64(body.as_bytes()));
    if header_parts[1] != expected_checksum {
        return CacheLoad::Corrupt(format!(
            "checksum mismatch (header={}, computed={expected_checksum})",
            header_parts[1]
        ));
    }

    match parse_body(body) {
        Ok(index) => {
            if index.workspace_digest == expected_workspace_digest {
                CacheLoad::Hit(index)
            } else {
                CacheLoad::Stale
            }
        }
        Err(reason) => CacheLoad::Corrupt(reason),
    }
}

/// Simulates an interrupted disk-cache update by leaving an incomplete temp file and a truncated
/// primary cache file inside `cache_dir`.
pub fn simulate_interrupted_update(cache_dir: &Path) -> io::Result<()> {
    fs::create_dir_all(cache_dir)?;
    let orphan_tmp = cache_dir.join(format!("{TMP_PREFIX}interrupted"));
    fs::write(
        &orphan_tmp,
        b"RUVEK-LOOKUP-CACHE-V1\tdeadbeef\nMETA\tpartial",
    )?;
    let primary = cache_dir.join(CACHE_FILENAME);
    fs::write(
        &primary,
        b"RUVEK-LOOKUP-CACHE-V1\t0000000000000000\nMETA\tcorrupted",
    )?;
    Ok(())
}

fn cleanup_stale_tmp_files(cache_dir: &Path) -> io::Result<()> {
    let Ok(entries) = fs::read_dir(cache_dir) else {
        return Ok(());
    };
    for entry in entries {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let name = entry.file_name();
        if name.to_string_lossy().starts_with(TMP_PREFIX) {
            let _ = fs::remove_file(entry.path());
        }
    }
    Ok(())
}

fn serialize_body(index: &CachedIndex) -> String {
    let mut out = String::new();
    let complete_flag = if index.coverage_complete { "1" } else { "0" };
    let _ = writeln!(
        out,
        "META\t{}\t{}\t{complete_flag}",
        escape_field(&index.workspace_digest),
        escape_field(&index.snapshot_fingerprint)
    );
    for sym in &index.symbols {
        let active_flag = if sym.cfg_active { "1" } else { "0" };
        let _ = writeln!(
            out,
            "SYM\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{active_flag}",
            escape_field(&sym.qualified_name),
            escape_field(&sym.name),
            escape_field(&sym.module_path),
            escape_field(&sym.path),
            sym.line,
            sym.column,
            escape_field(&sym.signature)
        );
    }
    out
}

fn parse_body(body: &str) -> Result<CachedIndex, String> {
    let mut lines = body.lines();
    let Some(meta_line) = lines.next() else {
        return Err("missing META record".to_owned());
    };
    let meta: Vec<&str> = meta_line.split('\t').collect();
    if meta.len() != 4 || meta[0] != "META" {
        return Err("malformed META record".to_owned());
    }
    let workspace_digest = unescape_field(meta[1]).map_err(|e| e.to_string())?;
    let snapshot_fingerprint = unescape_field(meta[2]).map_err(|e| e.to_string())?;
    let coverage_complete = match meta[3] {
        "1" => true,
        "0" => false,
        other => return Err(format!("invalid coverage_complete flag '{other}'")),
    };

    let mut symbols = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() != 9 || parts[0] != "SYM" {
            return Err("malformed SYM record".to_owned());
        }
        let line_num = parts[5]
            .parse::<usize>()
            .map_err(|e| format!("invalid line number: {e}"))?;
        let col_num = parts[6]
            .parse::<usize>()
            .map_err(|e| format!("invalid column number: {e}"))?;
        let cfg_active = match parts[8] {
            "1" => true,
            "0" => false,
            other => return Err(format!("invalid cfg_active flag '{other}'")),
        };
        symbols.push(CachedSymbol {
            qualified_name: unescape_field(parts[1]).map_err(|e| e.to_string())?,
            name: unescape_field(parts[2]).map_err(|e| e.to_string())?,
            module_path: unescape_field(parts[3]).map_err(|e| e.to_string())?,
            path: unescape_field(parts[4]).map_err(|e| e.to_string())?,
            line: line_num,
            column: col_num,
            signature: unescape_field(parts[7]).map_err(|e| e.to_string())?,
            cfg_active,
        });
    }

    Ok(CachedIndex {
        workspace_digest,
        snapshot_fingerprint,
        coverage_complete,
        symbols,
    })
}
