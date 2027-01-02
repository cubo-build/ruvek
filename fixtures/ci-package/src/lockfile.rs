//! Pure-`std` `Cargo.lock` parser for binding `(name, version, source)` checksums
//! with fail-closed missing and malformed lockfile diagnostics.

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

    pub fn checksum_for(&self, name: &str, version: &str, source: Option<&str>) -> Option<&str> {
        let key = LockPackageKey {
            name: name.to_owned(),
            version: version.to_owned(),
            source: source.map(str::to_owned),
        };
        self.checksums.get(&key).and_then(Option::as_deref)
    }

    pub fn has_package(&self, name: &str, version: &str, source: Option<&str>) -> bool {
        let key = LockPackageKey {
            name: name.to_owned(),
            version: version.to_owned(),
            source: source.map(str::to_owned),
        };
        self.checksums.contains_key(&key)
    }
}

pub fn parse(text: &str) -> Result<Lockfile, String> {
    let mut version = None;
    let mut checksums = BTreeMap::new();
    let mut in_package = false;
    let mut in_array = false;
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
        if in_array {
            if line.ends_with(']') {
                in_array = false;
            }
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
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(format!("malformed Cargo.lock line: `{line}`"));
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        if !in_package {
            if key == "version" {
                let parsed = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid Cargo.lock version `{val}`"))?;
                version = Some(parsed);
            }
            continue;
        }
        match key {
            "name" => current_name = Some(parse_toml_string(val)?),
            "version" => current_version = Some(parse_toml_string(val)?),
            "source" => current_source = Some(parse_toml_string(val)?),
            "checksum" => current_checksum = Some(parse_toml_string(val)?),
            "dependencies" => {
                if val.starts_with('[') && !val.ends_with(']') {
                    in_array = true;
                }
            }
            _ => {
                if val.starts_with('[') && !val.ends_with(']') {
                    in_array = true;
                }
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

    if checksums.is_empty() {
        return Err("Cargo.lock contains no [[package]] entries".to_owned());
    }

    Ok(Lockfile { version, checksums })
}

fn parse_toml_string(val: &str) -> Result<String, String> {
    let trimmed = val.trim();
    if trimmed.len() < 2 || !trimmed.starts_with('"') || !trimmed.ends_with('"') {
        return Err(format!("expected quoted string in Cargo.lock, got `{val}`"));
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some(other) => return Err(format!("unsupported escape `\\{other}` in Cargo.lock")),
                None => return Err("unterminated escape in Cargo.lock string".to_owned()),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}
