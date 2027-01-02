//! Runner for the stable unused-dependency tool `cargo-machete` (offline, JSON output).

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use crate::json::Json;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacheteMode {
    DefaultFast,
    WithMetadata,
}

impl MacheteMode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::DefaultFast => "cargo-machete (default)",
            Self::WithMetadata => "cargo-machete (--with-metadata)",
        }
    }
}

#[derive(Clone, Debug)]
pub struct MacheteRun {
    pub mode: MacheteMode,
    pub tool_version: String,
    pub exit_code: Option<i32>,
    /// Map of relative `Cargo.toml` path -> sorted set of flagged dependency names.
    pub flagged_by_manifest: BTreeMap<PathBuf, BTreeSet<String>>,
    pub duration_micros: u128,
    pub raw_stdout: String,
    pub raw_stderr: String,
}

impl MacheteRun {
    pub fn is_flagged(&self, member_manifest_rel: &Path, dep_key: &str) -> bool {
        self.flagged_by_manifest
            .get(member_manifest_rel)
            .is_some_and(|set| set.contains(dep_key))
    }

    pub fn total_flagged(&self) -> usize {
        self.flagged_by_manifest.values().map(BTreeSet::len).sum()
    }
}

pub fn cargo_machete_version() -> Option<String> {
    let output = Command::new("cargo-machete")
        .arg("--version")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

pub fn run_cargo_machete(
    workspace_root: &Path,
    mode: MacheteMode,
    cargo_home: Option<&Path>,
) -> io::Result<MacheteRun> {
    let canonical_root = std::fs::canonicalize(workspace_root)?;
    let tool_version = cargo_machete_version()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "cargo-machete not found"))?;

    let mut cmd = Command::new("cargo-machete");
    cmd.current_dir(&canonical_root)
        .arg("--json")
        .arg("--skip-target-dir")
        .env("CARGO_NET_OFFLINE", "true");
    if mode == MacheteMode::WithMetadata {
        cmd.arg("--with-metadata");
    }
    if let Some(home) = cargo_home {
        cmd.env("CARGO_HOME", home);
    }
    cmd.arg(&canonical_root);

    let start = Instant::now();
    let output = cmd.output()?;
    let duration_micros = start.elapsed().as_micros();

    let raw_stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let raw_stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let exit_code = output.status.code();

    // Exit code 0 = no unused deps; 1 = unused deps found; 2 = error.
    let flagged_by_manifest = parse_machete_json(&raw_stdout, &canonical_root)?;

    Ok(MacheteRun {
        mode,
        tool_version,
        exit_code,
        flagged_by_manifest,
        duration_micros,
        raw_stdout,
        raw_stderr,
    })
}

fn parse_machete_json(
    stdout: &str,
    workspace_root: &Path,
) -> io::Result<BTreeMap<PathBuf, BTreeSet<String>>> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(BTreeMap::new());
    }
    let parsed = Json::parse(trimmed).map_err(|err| {
        io::Error::other(format!(
            "failed to parse cargo-machete JSON ({err}): {trimmed}"
        ))
    })?;
    let mut out = BTreeMap::new();
    let Some(obj) = parsed.as_object() else {
        return Err(io::Error::other(format!(
            "expected JSON object from cargo-machete, got: {trimmed}"
        )));
    };

    // cargo-machete 0.10.x emits `{"crates": [{"package_name": "...", "manifest_path": "...", "unused": [...], "ignored_used": [...]}]}`.
    if let Some(crates) = obj.get("crates").and_then(Json::as_array) {
        for entry in crates {
            let Some(manifest_str) = entry.get("manifest_path").and_then(Json::as_str) else {
                continue;
            };
            let abs =
                std::fs::canonicalize(manifest_str).unwrap_or_else(|_| PathBuf::from(manifest_str));
            let rel = abs
                .strip_prefix(workspace_root)
                .unwrap_or(&abs)
                .to_path_buf();
            let mut names = BTreeSet::new();
            if let Some(arr) = entry.get("unused").and_then(Json::as_array) {
                for item in arr {
                    if let Some(name) = item.as_str() {
                        names.insert(name.to_owned());
                    }
                }
            }
            if !names.is_empty() {
                out.insert(rel, names);
            }
        }
        return Ok(out);
    }

    for (manifest_str, deps_val) in obj {
        let abs =
            std::fs::canonicalize(manifest_str).unwrap_or_else(|_| PathBuf::from(manifest_str));
        let rel = abs
            .strip_prefix(workspace_root)
            .unwrap_or(&abs)
            .to_path_buf();
        let mut names = BTreeSet::new();
        if let Some(arr) = deps_val.as_array() {
            for item in arr {
                if let Some(name) = item.as_str() {
                    names.insert(name.to_owned());
                }
            }
        }
        if !names.is_empty() {
            out.insert(rel, names);
        }
    }
    Ok(out)
}
