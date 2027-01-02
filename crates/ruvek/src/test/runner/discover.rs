// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Real Cargo test catalog discovery via supervised `cargo metadata`,
//! `cargo test --no-run --message-format=json`, and `--list --format terse`.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::build::process::{CancellationToken, ProcessPolicy, run_supervised};

use super::catalog::{CatalogBuilder, DiscoveredTarget, TestCatalog};
use super::identity::{IdentityError, TargetId, TargetKind};

/// Why Cargo test catalog discovery failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum DiscoveryError {
    Io {
        command: String,
        source: io::Error,
    },
    CommandFailed {
        command: String,
        exit_code: Option<i32>,
        stderr: String,
    },
    MalformedOutput {
        detail: String,
    },
    Identity(IdentityError),
}

impl fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { command, source } => write!(f, "failed to launch `{command}`: {source}"),
            Self::CommandFailed {
                command,
                exit_code,
                stderr,
            } => write!(
                f,
                "`{command}` failed with exit code {exit_code:?}: {}",
                stderr.trim()
            ),
            Self::MalformedOutput { detail } => {
                write!(f, "malformed Cargo discovery output: {detail}")
            }
            Self::Identity(error) => write!(f, "invalid discovered test identity: {error}"),
        }
    }
}

impl Error for DiscoveryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Identity(error) => Some(error),
            Self::CommandFailed { .. } | Self::MalformedOutput { .. } => None,
        }
    }
}

impl From<IdentityError> for DiscoveryError {
    fn from(error: IdentityError) -> Self {
        Self::Identity(error)
    }
}

struct WorkspaceInfo {
    member_names: BTreeMap<String, String>,
    doctest_packages: BTreeSet<String>,
}

/// Discovers a real [`TestCatalog`] keyed by `(package, target, test)` from the Cargo
/// workspace or package rooted at `manifest_dir`.
pub fn discover_catalog(
    manifest_dir: &Path,
    cargo: &Path,
    target_dir: Option<&Path>,
    policy: &ProcessPolicy,
    cancel: &CancellationToken,
) -> Result<TestCatalog, DiscoveryError> {
    let workspace = load_workspace_info(manifest_dir, cargo, policy, cancel)?;

    let mut build_cmd = Command::new(cargo);
    build_cmd
        .current_dir(manifest_dir)
        .args([
            "test",
            "--no-run",
            "--workspace",
            "--message-format=json",
            "--color=never",
            "--offline",
        ])
        .env("CARGO_TERM_PROGRESS_WHEN", "never");
    if let Some(dir) = target_dir {
        build_cmd.env("CARGO_TARGET_DIR", dir);
    }
    let build_stdout = run_checked(
        build_cmd,
        "cargo test --no-run --workspace --message-format=json",
        policy,
        cancel,
    )?;

    let mut builder = CatalogBuilder::default();
    let compiled_targets = parse_compiled_targets(&build_stdout, &workspace.member_names)?;

    for discovered in compiled_targets {
        let Some(exe) = discovered.executable() else {
            continue;
        };
        let mut list_cmd = Command::new(exe);
        list_cmd
            .current_dir(manifest_dir)
            .args(["--list", "--format", "terse"]);
        let listing = run_checked(
            list_cmd,
            &format!("{} --list --format terse", exe.display()),
            policy,
            cancel,
        )?;
        let mut ignored_cmd = Command::new(exe);
        ignored_cmd
            .current_dir(manifest_dir)
            .args(["--list", "--format", "terse", "--ignored"]);
        let ignored_listing = run_checked(
            ignored_cmd,
            &format!("{} --list --format terse --ignored", exe.display()),
            policy,
            cancel,
        )?;
        let target_id = discovered.target().clone();
        builder.register_target(discovered);
        builder.add_libtest_listing_with_ignored(&target_id, &listing, &ignored_listing)?;
    }

    for package in &workspace.doctest_packages {
        let mut doc_cmd = Command::new(cargo);
        doc_cmd
            .current_dir(manifest_dir)
            .args([
                "test",
                "--doc",
                "-p",
                package,
                "--color=never",
                "--offline",
                "--",
                "--list",
                "--format",
                "terse",
            ])
            .env("CARGO_TERM_PROGRESS_WHEN", "never");
        if let Some(dir) = target_dir {
            doc_cmd.env("CARGO_TARGET_DIR", dir);
        }
        let listing = run_checked(
            doc_cmd,
            &format!("cargo test --doc -p {package} -- --list --format terse"),
            policy,
            cancel,
        )?;
        let mut doc_ignored_cmd = Command::new(cargo);
        doc_ignored_cmd
            .current_dir(manifest_dir)
            .args([
                "test",
                "--doc",
                "-p",
                package,
                "--color=never",
                "--offline",
                "--",
                "--list",
                "--format",
                "terse",
                "--ignored",
            ])
            .env("CARGO_TERM_PROGRESS_WHEN", "never");
        if let Some(dir) = target_dir {
            doc_ignored_cmd.env("CARGO_TARGET_DIR", dir);
        }
        let ignored_listing = run_checked(
            doc_ignored_cmd,
            &format!("cargo test --doc -p {package} -- --list --format terse --ignored"),
            policy,
            cancel,
        )?;
        let doctest_target = TargetId::doctest(package)?;
        builder.register_target(DiscoveredTarget::new(
            doctest_target.clone(),
            None,
            false,
            true,
        ));
        builder.add_libtest_listing_with_ignored(&doctest_target, &listing, &ignored_listing)?;
    }

    Ok(builder.build())
}

/// Parses unique test-profile `compiler-artifact` lines for workspace members, failing
/// closed on duplicate target artifacts or empty executable paths.
pub(super) fn parse_compiled_targets(
    build_stdout: &str,
    member_names: &BTreeMap<String, String>,
) -> Result<Vec<DiscoveredTarget>, DiscoveryError> {
    let mut compiled_targets = Vec::new();
    let mut seen_targets = BTreeSet::new();

    for line in build_stdout.lines() {
        let Some(value) = parse_json(line) else {
            continue;
        };
        if value.field("reason").and_then(Json::as_str) != Some("compiler-artifact") {
            continue;
        }
        let Some(package_id) = value.field("package_id").and_then(Json::as_str) else {
            continue;
        };
        let Some(package_name) = member_names.get(package_id) else {
            continue;
        };
        let is_test_profile = value
            .field("profile")
            .and_then(|p| p.field("test"))
            .and_then(Json::as_bool)
            .unwrap_or(false);
        if !is_test_profile {
            continue;
        }
        let Some(executable) = value.field("executable").and_then(Json::as_str) else {
            continue;
        };
        if executable.trim().is_empty() {
            return Err(DiscoveryError::MalformedOutput {
                detail: format!("empty test executable path emitted for package '{package_name}'"),
            });
        }
        let Some(target_obj) = value.field("target") else {
            continue;
        };
        let Some(target_name) = target_obj.field("name").and_then(Json::as_str) else {
            continue;
        };
        let Some(kinds) = target_obj.field("kind").and_then(Json::as_array) else {
            continue;
        };
        let Some(target_kind) = map_target_kind(kinds, target_name) else {
            continue;
        };
        let fresh = value
            .field("fresh")
            .and_then(Json::as_bool)
            .unwrap_or(false);
        let has_doctests = target_obj
            .field("doctest")
            .and_then(Json::as_bool)
            .unwrap_or(false);

        let target_id = TargetId::new(package_name.clone(), target_kind)?;
        if !seen_targets.insert(target_id.clone()) {
            return Err(DiscoveryError::MalformedOutput {
                detail: format!("duplicate compiler-artifact emitted for target '{target_id}'"),
            });
        }
        compiled_targets.push(DiscoveredTarget::new(
            target_id,
            Some(PathBuf::from(executable)),
            fresh,
            has_doctests,
        ));
    }

    Ok(compiled_targets)
}

/// Extracts the unique compiled artifact metadata for `target` (keyed by both package
/// name and target kind) from Cargo JSON artifact lines emitted on stdout.
///
/// Returns `None` if no matching artifact was emitted or if multiple artifact lines
/// matched the same `(package, target)` pair.
pub(super) fn extract_target_artifact(stdout: &str, target: &TargetId) -> Option<DiscoveredTarget> {
    let mut matched: Option<DiscoveredTarget> = None;
    for line in stdout.lines() {
        let Some(value) = parse_json(line) else {
            continue;
        };
        if value.field("reason").and_then(Json::as_str) != Some("compiler-artifact") {
            continue;
        }
        let is_test_profile = value
            .field("profile")
            .and_then(|p| p.field("test"))
            .and_then(Json::as_bool)
            .unwrap_or(false);
        if !is_test_profile {
            continue;
        }
        let Some(package_id) = value.field("package_id").and_then(Json::as_str) else {
            continue;
        };
        if package_name_from_id(package_id) != Some(target.package()) {
            continue;
        }
        let Some(executable) = value.field("executable").and_then(Json::as_str) else {
            continue;
        };
        if executable.trim().is_empty() {
            return None;
        }
        let Some(target_obj) = value.field("target") else {
            continue;
        };
        let Some(target_name) = target_obj.field("name").and_then(Json::as_str) else {
            continue;
        };
        let Some(kinds) = target_obj.field("kind").and_then(Json::as_array) else {
            continue;
        };
        let Some(kind) = map_target_kind(kinds, target_name) else {
            continue;
        };
        if &kind != target.kind() {
            continue;
        }
        let fresh = value
            .field("fresh")
            .and_then(Json::as_bool)
            .unwrap_or(false);
        let has_doctests = target_obj
            .field("doctest")
            .and_then(Json::as_bool)
            .unwrap_or(false);
        if matched.is_some() {
            return None;
        }
        matched = Some(DiscoveredTarget::new(
            target.clone(),
            Some(PathBuf::from(executable)),
            fresh,
            has_doctests,
        ));
    }
    matched
}

fn package_name_from_id(package_id: &str) -> Option<&str> {
    if let Some((prefix, fragment)) = package_id.split_once('#') {
        if let Some((name, _version)) = fragment.split_once('@') {
            return (!name.is_empty()).then_some(name);
        }
        let path_part = prefix.trim_end_matches('/');
        let name = path_part.rsplit('/').next()?;
        return (!name.is_empty()).then_some(name);
    }
    let name = package_id.split_whitespace().next()?;
    (!name.is_empty()).then_some(name)
}

fn load_workspace_info(
    manifest_dir: &Path,
    cargo: &Path,
    policy: &ProcessPolicy,
    cancel: &CancellationToken,
) -> Result<WorkspaceInfo, DiscoveryError> {
    let mut cmd = Command::new(cargo);
    cmd.current_dir(manifest_dir).args([
        "metadata",
        "--no-deps",
        "--format-version",
        "1",
        "--offline",
    ]);
    let stdout = run_checked(
        cmd,
        "cargo metadata --no-deps --format-version 1",
        policy,
        cancel,
    )?;
    let root = parse_json(&stdout).ok_or_else(|| DiscoveryError::MalformedOutput {
        detail: "cargo metadata returned invalid JSON".to_owned(),
    })?;
    let member_ids: BTreeSet<String> = root
        .field("workspace_members")
        .and_then(Json::as_array)
        .ok_or_else(|| DiscoveryError::MalformedOutput {
            detail: "cargo metadata missing workspace_members".to_owned(),
        })?
        .iter()
        .filter_map(|item| item.as_str().map(str::to_owned))
        .collect();
    let packages = root
        .field("packages")
        .and_then(Json::as_array)
        .ok_or_else(|| DiscoveryError::MalformedOutput {
            detail: "cargo metadata missing packages".to_owned(),
        })?;

    let mut member_names = BTreeMap::new();
    let mut doctest_packages = BTreeSet::new();
    for package in packages {
        let Some(id) = package.field("id").and_then(Json::as_str) else {
            continue;
        };
        if !member_ids.contains(id) {
            continue;
        }
        let Some(name) = package.field("name").and_then(Json::as_str) else {
            continue;
        };
        member_names.insert(id.to_owned(), name.to_owned());
        if let Some(targets) = package.field("targets").and_then(Json::as_array) {
            let has_doctest_lib = targets.iter().any(|target| {
                let is_lib = target
                    .field("kind")
                    .and_then(Json::as_array)
                    .is_some_and(|kinds| {
                        kinds.iter().any(|k| {
                            matches!(
                                k.as_str(),
                                Some(
                                    "lib"
                                        | "rlib"
                                        | "dylib"
                                        | "cdylib"
                                        | "staticlib"
                                        | "proc-macro"
                                )
                            )
                        })
                    });
                let doctest_enabled = target
                    .field("doctest")
                    .and_then(Json::as_bool)
                    .unwrap_or(false);
                is_lib && doctest_enabled
            });
            if has_doctest_lib {
                doctest_packages.insert(name.to_owned());
            }
        }
    }

    Ok(WorkspaceInfo {
        member_names,
        doctest_packages,
    })
}

fn map_target_kind(kinds: &[Json], name: &str) -> Option<TargetKind> {
    for kind in kinds {
        match kind.as_str()? {
            "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro" => {
                return Some(TargetKind::Lib);
            }
            "bin" => return Some(TargetKind::Bin(name.to_owned())),
            "test" => return Some(TargetKind::Integration(name.to_owned())),
            "example" => return Some(TargetKind::Example(name.to_owned())),
            "bench" => return Some(TargetKind::Bench(name.to_owned())),
            _ => {}
        }
    }
    None
}

fn run_checked(
    command: Command,
    label: &str,
    policy: &ProcessPolicy,
    cancel: &CancellationToken,
) -> Result<String, DiscoveryError> {
    let outcome = run_supervised(command, policy, cancel).map_err(|source| DiscoveryError::Io {
        command: label.to_owned(),
        source,
    })?;
    if !outcome.is_success() {
        return Err(DiscoveryError::CommandFailed {
            command: label.to_owned(),
            exit_code: outcome.terminal_record().exit_code(),
            stderr: String::from_utf8_lossy(outcome.stderr().bytes()).into_owned(),
        });
    }
    Ok(String::from_utf8_lossy(outcome.stdout().bytes()).into_owned())
}

/// Minimal RFC 8259 JSON parser for reading Cargo metadata and JSON artifact lines.
#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Number,
    String(String),
    Array(Vec<Self>),
    Object(Vec<(String, Self)>),
}

impl Json {
    fn field(&self, key: &str) -> Option<&Self> {
        let Self::Object(entries) = self else {
            return None;
        };
        entries
            .iter()
            .rev()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }
}

fn parse_json(input: &str) -> Option<Json> {
    let mut parser = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    (parser.pos == parser.bytes.len()).then_some(value)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl JsonParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self, depth: usize) -> Option<Json> {
        if depth > 128 {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            b'n' => self.consume(b"null").then_some(Json::Null),
            b't' => self.consume(b"true").then_some(Json::Bool(true)),
            b'f' => self.consume(b"false").then_some(Json::Bool(false)),
            b'"' => self.parse_string().map(Json::String),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => self.skip_number().then_some(Json::Number),
            _ => None,
        }
    }

    fn consume(&mut self, literal: &[u8]) -> bool {
        if self.bytes.get(self.pos..self.pos + literal.len()) == Some(literal) {
            self.pos += literal.len();
            true
        } else {
            false
        }
    }

    fn skip_number(&mut self) -> bool {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.pos == start {
            return false;
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let frac_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return false;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return false;
            }
        }
        true
    }

    fn parse_string(&mut self) -> Option<String> {
        if self.bump() != Some(b'"') {
            return None;
        }
        let mut out = String::new();
        while let Some(b) = self.bump() {
            match b {
                b'"' => return Some(out),
                b'\\' => match self.bump()? {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.bump() != Some(b'\\') || self.bump() != Some(b'u') {
                                return None;
                            }
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return None;
                            }
                            let combined = 0x10000
                                + (((u32::from(code) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                            out.push(char::from_u32(combined)?);
                        } else {
                            out.push(char::from_u32(u32::from(code))?);
                        }
                    }
                    _ => return None,
                },
                0x00..=0x1F => return None,
                byte => {
                    let start = self.pos - 1;
                    if byte.is_ascii() {
                        out.push(char::from(byte));
                    } else {
                        let rest = std::str::from_utf8(&self.bytes[start..]).ok()?;
                        let ch = rest.chars().next()?;
                        self.pos = start + ch.len_utf8();
                        out.push(ch);
                    }
                }
            }
        }
        None
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        let slice = self.bytes.get(self.pos..self.pos + 4)?;
        let text = std::str::from_utf8(slice).ok()?;
        let value = u16::from_str_radix(text, 16).ok()?;
        self.pos += 4;
        Some(value)
    }

    fn parse_array(&mut self, depth: usize) -> Option<Json> {
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Some(Json::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bump()? {
                b',' => {}
                b']' => return Some(Json::Array(items)),
                _ => return None,
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Option<Json> {
        self.pos += 1;
        self.skip_ws();
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Some(Json::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bump() != Some(b':') {
                return None;
            }
            let value = self.parse_value(depth)?;
            entries.push((key, value));
            self.skip_ws();
            match self.bump()? {
                b',' => {}
                b'}' => return Some(Json::Object(entries)),
                _ => return None,
            }
        }
    }
}
