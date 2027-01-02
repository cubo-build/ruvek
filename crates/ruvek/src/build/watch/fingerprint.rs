// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Deterministic workspace input fingerprinting using pure-Rust SHA-256.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use super::WatchError;

const DEFAULT_MAX_FILES: usize = 10_000;
const DEFAULT_MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
const READ_BUFFER_BYTES: usize = 16 * 1024;

/// Bounds and exclusion rules for workspace input fingerprinting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FingerprintPolicy {
    excluded_dirs: Vec<String>,
    max_files: usize,
    max_file_bytes: u64,
}

impl Default for FingerprintPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl FingerprintPolicy {
    /// Create a policy excluding `.git` and `target` with bounded file and byte limits.
    pub fn new() -> Self {
        Self {
            excluded_dirs: vec![".git".to_owned(), "target".to_owned()],
            max_files: DEFAULT_MAX_FILES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        }
    }

    /// Replace the excluded top-level or nested directory names.
    pub fn with_excluded_dirs(mut self, dirs: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.excluded_dirs = dirs.into_iter().map(Into::into).collect();
        self
    }

    /// Set the maximum number of regular files scanned in a workspace snapshot.
    pub fn with_max_files(mut self, max_files: usize) -> Self {
        self.max_files = max_files;
        self
    }

    /// Set the maximum size in bytes of any single fingerprinted file.
    pub fn with_max_file_bytes(mut self, max_file_bytes: u64) -> Self {
        self.max_file_bytes = max_file_bytes;
        self
    }

    /// Excluded directory names.
    pub fn excluded_dirs(&self) -> &[String] {
        &self.excluded_dirs
    }

    /// Maximum number of regular files allowed in a snapshot.
    pub fn max_files(&self) -> usize {
        self.max_files
    }

    /// Maximum byte size of a single fingerprinted file.
    pub fn max_file_bytes(&self) -> u64 {
        self.max_file_bytes
    }

    fn is_excluded(&self, relative: &Path) -> bool {
        relative.components().any(|component| match component {
            Component::Normal(name) => name
                .to_str()
                .is_some_and(|text| self.excluded_dirs.iter().any(|dir| dir == text)),
            _ => false,
        })
    }
}

/// Content-derived SHA-256 digest of all in-scope workspace inputs.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkspaceFingerprint([u8; 32]);

impl WorkspaceFingerprint {
    /// Raw 32-byte SHA-256 digest.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Lowercase 64-character hexadecimal representation.
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        for byte in self.0 {
            let _ = fmt::Write::write_fmt(&mut out, format_args!("{byte:02x}"));
        }
        out
    }
}

impl fmt::Debug for WorkspaceFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WorkspaceFingerprint({})", self.to_hex())
    }
}

impl fmt::Display for WorkspaceFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Deterministic snapshot of fingerprinted workspace files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceSnapshot {
    entries: BTreeMap<PathBuf, [u8; 32]>,
    fingerprint: WorkspaceFingerprint,
}

impl WorkspaceSnapshot {
    /// Perform a full recursive scan of `root`, skipping excluded directories and symlinks.
    pub fn scan(root: &Path, policy: &FingerprintPolicy) -> Result<Self, WatchError> {
        let canonical = canonical_root(root)?;
        let mut entries = BTreeMap::new();
        scan_dir(&canonical, &canonical, policy, &mut entries)?;
        let fingerprint = aggregate_fingerprint(&entries);
        Ok(Self {
            entries,
            fingerprint,
        })
    }

    /// Update the snapshot for a specific set of changed paths, falling back to a full scan
    /// if a path is a directory, has a non-directory ancestor, is outside the root, or is
    /// removed with children.
    pub fn refresh_paths(
        &self,
        root: &Path,
        paths: &[PathBuf],
        policy: &FingerprintPolicy,
    ) -> Result<Self, WatchError> {
        if paths.is_empty() {
            return Ok(self.clone());
        }
        let canonical = canonical_root(root)?;
        let mut entries = self.entries.clone();
        for raw_path in paths {
            let full = if raw_path.is_absolute() {
                raw_path.clone()
            } else {
                canonical.join(raw_path)
            };
            let Ok(raw_relative) = full.strip_prefix(&canonical) else {
                return Self::scan(&canonical, policy);
            };
            let Some(relative) = normalize_relative(raw_relative) else {
                return Self::scan(&canonical, policy);
            };
            if relative.as_os_str().is_empty() {
                return Self::scan(&canonical, policy);
            }
            if policy.is_excluded(&relative) {
                continue;
            }
            match inspect_ancestors(&canonical, &relative)? {
                AncestorDisposition::Clear => {}
                AncestorDisposition::Symlink(ancestor) => {
                    entries.remove(&ancestor);
                    entries.retain(|existing, _| !existing.starts_with(&ancestor));
                    continue;
                }
                AncestorDisposition::NonDirectory => {
                    return Self::scan(&canonical, policy);
                }
                AncestorDisposition::Missing(ancestor) => {
                    let had_other_tracked = entries
                        .keys()
                        .any(|existing| existing != &relative && existing.starts_with(&ancestor));
                    if had_other_tracked {
                        return Self::scan(&canonical, policy);
                    }
                    entries.remove(&relative);
                    continue;
                }
            }
            let normalized_full = canonical.join(&relative);
            match fs::symlink_metadata(&normalized_full) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    entries.remove(&relative);
                    entries.retain(|existing, _| !existing.starts_with(&relative));
                }
                Ok(meta) if meta.is_dir() => {
                    return Self::scan(&canonical, policy);
                }
                Ok(meta) if meta.is_file() => {
                    entries.retain(|existing, _| {
                        existing == &relative || !existing.starts_with(&relative)
                    });
                    if !entries.contains_key(&relative) && entries.len() >= policy.max_files {
                        return Self::scan(&canonical, policy);
                    }
                    let digest =
                        match hash_file(&normalized_full, meta.len(), policy.max_file_bytes) {
                            Ok(digest) => digest,
                            Err(WatchError::Io(error))
                                if error.kind() == io::ErrorKind::NotADirectory =>
                            {
                                return Self::scan(&canonical, policy);
                            }
                            Err(error) => return Err(error),
                        };
                    entries.insert(relative, digest);
                }
                Ok(_) => {
                    entries.remove(&relative);
                    entries.retain(|existing, _| !existing.starts_with(&relative));
                }
                Err(error) if error.kind() == io::ErrorKind::NotADirectory => {
                    return Self::scan(&canonical, policy);
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    let had_nested = entries
                        .keys()
                        .any(|existing| existing != &relative && existing.starts_with(&relative));
                    if had_nested {
                        return Self::scan(&canonical, policy);
                    }
                    entries.remove(&relative);
                }
                Err(error) => return Err(WatchError::Io(error)),
            }
        }
        let fingerprint = aggregate_fingerprint(&entries);
        Ok(Self {
            entries,
            fingerprint,
        })
    }

    /// Aggregate SHA-256 fingerprint of all entries in this snapshot.
    pub fn fingerprint(&self) -> WorkspaceFingerprint {
        self.fingerprint
    }

    /// Number of regular files included in this snapshot.
    pub fn file_count(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the snapshot contains `relative`.
    pub fn contains(&self, relative: &Path) -> bool {
        self.entries.contains_key(relative)
    }
}

fn normalize_relative(relative: &Path) -> Option<PathBuf> {
    let mut normalized = PathBuf::new();
    for component in relative.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => normalized.push(part),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(normalized)
}

enum AncestorDisposition {
    Clear,
    Symlink(PathBuf),
    NonDirectory,
    Missing(PathBuf),
}

fn inspect_ancestors(
    canonical_root: &Path,
    relative: &Path,
) -> Result<AncestorDisposition, WatchError> {
    let mut current = canonical_root.to_path_buf();
    let mut ancestor_rel = PathBuf::new();
    let components: Vec<_> = relative.components().collect();
    if components.len() <= 1 {
        return Ok(AncestorDisposition::Clear);
    }
    for component in &components[..components.len() - 1] {
        current.push(component.as_os_str());
        ancestor_rel.push(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Ok(AncestorDisposition::Symlink(ancestor_rel));
            }
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => return Ok(AncestorDisposition::NonDirectory),
            Err(error) if error.kind() == io::ErrorKind::NotADirectory => {
                return Ok(AncestorDisposition::NonDirectory);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(AncestorDisposition::Missing(ancestor_rel));
            }
            Err(error) => return Err(WatchError::Io(error)),
        }
    }
    Ok(AncestorDisposition::Clear)
}

fn canonical_root(root: &Path) -> Result<PathBuf, WatchError> {
    let canonical = root.canonicalize().map_err(|error| {
        WatchError::InvalidRoot(format!(
            "cannot resolve watch root `{}`: {error}",
            root.display()
        ))
    })?;
    if !canonical.is_dir() {
        return Err(WatchError::InvalidRoot(format!(
            "watch root `{}` is not a directory",
            canonical.display()
        )));
    }
    Ok(canonical)
}

fn scan_dir(
    root: &Path,
    dir: &Path,
    policy: &FingerprintPolicy,
    entries: &mut BTreeMap<PathBuf, [u8; 32]>,
) -> Result<(), WatchError> {
    let mut children = Vec::new();
    for entry in fs::read_dir(dir)? {
        children.push(entry?.path());
    }
    children.sort();
    for path in children {
        let Ok(relative) = path.strip_prefix(root) else {
            continue;
        };
        if policy.is_excluded(relative) {
            continue;
        }
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            scan_dir(root, &path, policy, entries)?;
        } else if meta.is_file() {
            if entries.len() >= policy.max_files {
                return Err(WatchError::FingerprintLimit(format!(
                    "workspace file count exceeds limit of {}",
                    policy.max_files
                )));
            }
            let digest = hash_file(&path, meta.len(), policy.max_file_bytes)?;
            entries.insert(relative.to_path_buf(), digest);
        }
    }
    Ok(())
}

fn hash_file(path: &Path, declared_len: u64, max_bytes: u64) -> Result<[u8; 32], WatchError> {
    if declared_len > max_bytes {
        return Err(WatchError::FingerprintLimit(format!(
            "file `{}` ({declared_len} bytes) exceeds max file size {max_bytes}",
            path.display()
        )));
    }
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; READ_BUFFER_BYTES];
    let mut total: u64 = 0;
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > max_bytes {
            return Err(WatchError::FingerprintLimit(format!(
                "file `{}` exceeded max file size {max_bytes} while reading",
                path.display()
            )));
        }
        hasher.update(&buf[..read]);
    }
    Ok(hasher.finalize())
}

fn aggregate_fingerprint(entries: &BTreeMap<PathBuf, [u8; 32]>) -> WorkspaceFingerprint {
    let mut hasher = Sha256::new();
    hasher.update(&(entries.len() as u64).to_le_bytes());
    for (relative, file_hash) in entries {
        let normalized = normalized_path_bytes(relative);
        hasher.update(&(normalized.len() as u64).to_le_bytes());
        hasher.update(&normalized);
        hasher.update(file_hash);
    }
    WorkspaceFingerprint(hasher.finalize())
}

fn normalized_path_bytes(path: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    for (idx, component) in path.components().enumerate() {
        if idx > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(component.as_os_str().as_encoded_bytes());
    }
    out
}

/// Minimal pure-Rust SHA-256 implementation (FIPS 180-4) with zero external dependencies.
struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_len: u64,
}

impl Sha256 {
    const INITIAL: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    fn new() -> Self {
        Self {
            state: Self::INITIAL,
            buffer: [0; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buffer_len > 0 {
            let take = (64 - self.buffer_len).min(data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];
            if self.buffer_len == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buffer_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0_u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffer_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        if self.buffer_len > 56 {
            let pad = [0_u8; 64];
            let rem = 64 - self.buffer_len;
            self.update(&pad[..rem]);
        }
        let pad = [0_u8; 56];
        let rem = 56 - self.buffer_len;
        self.update(&pad[..rem]);
        self.update(&bit_len.to_be_bytes());
        let mut out = [0_u8; 32];
        for (idx, word) in self.state.iter().enumerate() {
            out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0_u32; 64];
        for (idx, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[idx] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (&k, &word) in Self::K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}
