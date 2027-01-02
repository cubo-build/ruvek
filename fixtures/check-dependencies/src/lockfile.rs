//! Pure-`std` `Cargo.lock` parser for extracting package checksums and lockfile state.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LockPackageKey {
    pub name: String,
    pub version: String,
    pub source: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lockfile {
    pub version: Option<u32>,
    pub checksums: BTreeMap<LockPackageKey, Option<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LockfileState {
    Present(Lockfile),
    Missing,
    Malformed(String),
}

impl Lockfile {
    pub fn load(workspace_root: &Path) -> LockfileState {
        let path = workspace_root.join("Cargo.lock");
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return LockfileState::Missing,
            Err(error) => return LockfileState::Malformed(error.to_string()),
        };
        match parse(&text) {
            Ok(lockfile) => LockfileState::Present(lockfile),
            Err(reason) => LockfileState::Malformed(reason),
        }
    }

    /// Looks up the lockfile checksum for a resolved package.
    /// Matches `(name, version, source)` first, then falls back to `(name, version, None)`
    /// only when the package itself has no external source (e.g., local path dependency).
    pub fn checksum_for(&self, name: &str, version: &str, source: Option<&str>) -> Option<&str> {
        let exact = LockPackageKey {
            name: name.to_owned(),
            version: version.to_owned(),
            source: source.map(str::to_owned),
        };
        if let Some(entry) = self.checksums.get(&exact) {
            return entry.as_deref();
        }
        None
    }

    pub fn has_package(&self, name: &str, version: &str, source: Option<&str>) -> bool {
        let exact = LockPackageKey {
            name: name.to_owned(),
            version: version.to_owned(),
            source: source.map(str::to_owned),
        };
        self.checksums.contains_key(&exact)
    }
}

pub fn parse(text: &str) -> Result<Lockfile, String> {
    let mut version = None;
    let mut checksums = BTreeMap::new();
    let mut in_package = false;
    let mut current_name: Option<String> = None;
    let mut current_version: Option<String> = None;
    let mut current_source: Option<String> = None;
    let mut current_checksum: Option<String> = None;

    let flush = |checksums: &mut BTreeMap<LockPackageKey, Option<String>>,
                 name: &mut Option<String>,
                 ver: &mut Option<String>,
                 src: &mut Option<String>,
                 chk: &mut Option<String>|
     -> Result<(), String> {
        let pkg_name = name
            .take()
            .ok_or_else(|| "Cargo.lock [[package]] missing name".to_owned())?;
        let pkg_ver = ver
            .take()
            .ok_or_else(|| format!("Cargo.lock [[package]] `{pkg_name}` missing version"))?;
        let key = LockPackageKey {
            name: pkg_name,
            version: pkg_ver,
            source: src.take(),
        };
        if checksums.insert(key, chk.take()).is_some() {
            return Err("Cargo.lock contains duplicate [[package]] identity".to_owned());
        }
        Ok(())
    };

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[package]]" {
            if in_package {
                flush(
                    &mut checksums,
                    &mut current_name,
                    &mut current_version,
                    &mut current_source,
                    &mut current_checksum,
                )?;
            }
            in_package = true;
            continue;
        }
        if line.starts_with('[') {
            if in_package {
                flush(
                    &mut checksums,
                    &mut current_name,
                    &mut current_version,
                    &mut current_source,
                    &mut current_checksum,
                )?;
                in_package = false;
            }
            continue;
        }
        if !in_package {
            if let Some(rest) = line.strip_prefix("version") {
                let rest = rest.trim_start();
                if let Some(val) = rest.strip_prefix('=') {
                    let parsed = val
                        .trim()
                        .parse::<u32>()
                        .map_err(|_| format!("invalid Cargo.lock version `{}`", val.trim()))?;
                    version = Some(parsed);
                }
            }
            continue;
        }
        if let Some((key, raw_val)) = line.split_once('=') {
            let key = key.trim();
            let raw_val = raw_val.trim();
            match key {
                "name" => current_name = Some(parse_toml_string(raw_val)?),
                "version" => current_version = Some(parse_toml_string(raw_val)?),
                "source" => current_source = Some(parse_toml_string(raw_val)?),
                "checksum" => current_checksum = Some(parse_toml_string(raw_val)?),
                _ => {}
            }
        }
    }

    if in_package {
        flush(
            &mut checksums,
            &mut current_name,
            &mut current_version,
            &mut current_source,
            &mut current_checksum,
        )?;
    }

    Ok(Lockfile { version, checksums })
}

fn parse_toml_string(raw: &str) -> Result<String, String> {
    let inner = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| format!("expected quoted string in Cargo.lock, found `{raw}`"))?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => return Err("unterminated escape in Cargo.lock string".to_owned()),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}
