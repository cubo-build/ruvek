//! Pure-`std` `Cargo.lock` parser binding `(name, version, source)` to `Option<checksum>`,
//! failing closed on missing or malformed lockfiles without mutating the workspace.

use std::collections::BTreeMap;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LockKey {
    pub name: String,
    pub version: String,
    pub source: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lockfile {
    pub checksums: BTreeMap<LockKey, Option<String>>,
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
        let content = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return LockfileState::Missing;
            }
            Err(err) => return LockfileState::Malformed(format!("cannot read Cargo.lock: {err}")),
        };
        match Self::parse(&content) {
            Ok(lf) => LockfileState::Present(lf),
            Err(reason) => LockfileState::Malformed(reason),
        }
    }

    pub fn parse(content: &str) -> Result<Self, String> {
        let mut checksums = BTreeMap::new();
        let mut in_package = false;
        let mut saw_package = false;
        let mut saw_version_header = false;
        let mut name: Option<String> = None;
        let mut version: Option<String> = None;
        let mut source: Option<String> = None;
        let mut checksum: Option<String> = None;

        let flush = |checksums: &mut BTreeMap<LockKey, Option<String>>,
                     name: &mut Option<String>,
                     version: &mut Option<String>,
                     source: &mut Option<String>,
                     checksum: &mut Option<String>|
         -> Result<(), String> {
            let Some(pkg_name) = name.take() else {
                return Err("[[package]] entry missing name".to_owned());
            };
            let Some(pkg_version) = version.take() else {
                return Err(format!("[[package]] entry '{pkg_name}' missing version"));
            };
            let key = LockKey {
                name: pkg_name,
                version: pkg_version,
                source: source.take(),
            };
            checksums.insert(key, checksum.take());
            Ok(())
        };

        for (idx, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line == "[[package]]" {
                if in_package {
                    flush(
                        &mut checksums,
                        &mut name,
                        &mut version,
                        &mut source,
                        &mut checksum,
                    )?;
                }
                in_package = true;
                saw_package = true;
                continue;
            }
            if line.starts_with('[') {
                if in_package {
                    flush(
                        &mut checksums,
                        &mut name,
                        &mut version,
                        &mut source,
                        &mut checksum,
                    )?;
                    in_package = false;
                }
                continue;
            }
            if !in_package {
                if let Some((k, v)) = line.split_once('=')
                    && k.trim() == "version"
                    && v.trim().parse::<u32>().is_ok()
                {
                    saw_version_header = true;
                    continue;
                }
                if !line.contains('=') {
                    return Err(format!("malformed Cargo.lock line {}: '{line}'", idx + 1));
                }
                continue;
            }
            let Some((key, val)) = line.split_once('=') else {
                // Skip array continuation lines like ` "dep 1.0.0",` or `]`.
                if line.starts_with('"') || line == "]" {
                    continue;
                }
                return Err(format!("malformed Cargo.lock line {}: '{line}'", idx + 1));
            };
            let key = key.trim();
            let val = val.trim();
            match key {
                "name" => name = Some(parse_toml_string(val)?),
                "version" => version = Some(parse_toml_string(val)?),
                "source" => source = Some(parse_toml_string(val)?),
                "checksum" => checksum = Some(parse_toml_string(val)?),
                _ => {}
            }
        }
        if in_package {
            flush(
                &mut checksums,
                &mut name,
                &mut version,
                &mut source,
                &mut checksum,
            )?;
        }
        if !saw_package && !saw_version_header {
            return Err("Cargo.lock contains no [[package]] entries or version header".to_owned());
        }
        Ok(Self { checksums })
    }

    pub fn checksum_for(&self, name: &str, version: &str, source: Option<&str>) -> Option<&str> {
        let key = LockKey {
            name: name.to_owned(),
            version: version.to_owned(),
            source: source.map(str::to_owned),
        };
        self.checksums.get(&key).and_then(|c| c.as_deref())
    }
}

fn parse_toml_string(raw: &str) -> Result<String, String> {
    let stripped = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| format!("expected quoted TOML string, got '{raw}'"))?;
    Ok(stripped.replace("\\\"", "\"").replace("\\\\", "\\"))
}
