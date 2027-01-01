// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Isolated comparison fixture for occurrence-level baseline evaluation against a
//! trusted Git base. Kept outside `crates/ruvek/src/` so production behavior
//! remains unchanged during evaluation.

pub mod baseline;
pub mod new_since;
pub mod report_bridge;

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions, ReadDir};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Rule severity used by the fixture boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Error,
    Warning,
}

/// Rule preset used by the fixture boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Preset {
    Recommended,
}

/// Whether a finding is anchored to a source position or to a whole file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FindingScope {
    Located,
    File,
}

/// Static metadata for a check rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleMetadata {
    id: &'static str,
    action: &'static str,
    severity: Severity,
    preset: Preset,
    scope: FindingScope,
}

impl RuleMetadata {
    #[must_use]
    pub const fn new(
        id: &'static str,
        action: &'static str,
        severity: Severity,
        preset: Preset,
    ) -> Self {
        Self {
            id,
            action,
            severity,
            preset,
            scope: FindingScope::Located,
        }
    }

    #[must_use]
    pub const fn file_scoped(mut self) -> Self {
        self.scope = FindingScope::File;
        self
    }

    #[must_use]
    pub const fn id(&self) -> &'static str {
        self.id
    }

    #[must_use]
    pub const fn action(&self) -> &'static str {
        self.action
    }

    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.severity
    }

    #[must_use]
    pub const fn preset(&self) -> Preset {
        self.preset
    }

    #[must_use]
    pub const fn scope(&self) -> FindingScope {
        self.scope
    }
}

/// Built-in metadata for an unreadable source file.
pub const FILE_READ_ERROR: RuleMetadata = RuleMetadata::new(
    "check-read-error",
    "Restore the readable UTF-8 Rust source and retry.",
    Severity::Error,
    Preset::Recommended,
);

/// Built-in metadata for a syntax parse error.
pub const PARSE_ERROR: RuleMetadata = RuleMetadata::new(
    "check-parse-error",
    "Fix the Rust syntax and retry.",
    Severity::Error,
    Preset::Recommended,
);

/// Source location of a finding (one-based line and column).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Location {
    path: PathBuf,
    line: u32,
    column: u32,
}

impl Location {
    pub fn new(path: impl Into<PathBuf>, line: u32, column: u32) -> Self {
        Self {
            path: path.into(),
            line,
            column,
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub const fn line(&self) -> u32 {
        self.line
    }

    #[must_use]
    pub const fn column(&self) -> u32 {
        self.column
    }
}

/// One diagnostic finding evaluated by the baseline or occurrence comparator.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    rule_id: String,
    location: Location,
    message: String,
    scope: FindingScope,
}

impl Finding {
    pub fn new(rule: &RuleMetadata, location: Location, message: impl Into<String>) -> Self {
        Self {
            rule_id: rule.id().to_owned(),
            location,
            message: message.into(),
            scope: rule.scope(),
        }
    }

    #[must_use]
    pub fn from_parts(
        rule_id: impl Into<String>,
        location: Location,
        message: impl Into<String>,
        scope: FindingScope,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            location,
            message: message.into(),
            scope,
        }
    }

    #[must_use]
    pub fn rule_id(&self) -> &str {
        &self.rule_id
    }

    #[must_use]
    pub const fn location(&self) -> &Location {
        &self.location
    }

    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    #[must_use]
    pub const fn scope(&self) -> FindingScope {
        self.scope
    }
}

/// Mapping from former rule ids to their canonical rule id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleAliases {
    aliases: BTreeMap<String, String>,
}

impl RuleAliases {
    #[must_use]
    pub fn with_alias(mut self, alias: impl Into<String>, canonical: impl Into<String>) -> Self {
        self.aliases.insert(alias.into(), canonical.into());
        self
    }

    #[must_use]
    pub fn resolve<'a>(&'a self, rule: &'a str) -> &'a str {
        self.aliases.get(rule).map_or(rule, String::as_str)
    }

    #[must_use]
    pub fn canonical<'a>(&'a self, rule: &'a str) -> &'a str {
        self.resolve(rule)
    }
}

/// Error reported when a base or head tree cannot be scanned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanError {
    path: PathBuf,
    message: String,
}

impl ScanError {
    pub fn new(path: impl Into<PathBuf>, message: impl fmt::Display) -> Self {
        Self {
            path: path.into(),
            message: message.to_string(),
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path.display(), self.message)
    }
}

impl std::error::Error for ScanError {}

/// Source file helpers.
pub mod source {
    use std::path::Path;

    #[must_use]
    pub fn is_rust(path: &Path) -> bool {
        path.extension().is_some_and(|ext| ext == "rs")
    }
}

/// Minimal filesystem and process host capability boundary.
#[derive(Clone, Debug, Default)]
pub struct Host;

impl Host {
    pub fn command(&self, program: impl AsRef<OsStr>) -> io::Result<Command> {
        Ok(Command::new(program))
    }

    pub fn wall_time(&self) -> io::Result<std::time::SystemTime> {
        Ok(std::time::SystemTime::now())
    }

    pub fn create_dir(&self, path: impl AsRef<Path>) -> io::Result<()> {
        fs::create_dir(path)
    }

    pub fn create_dir_all(&self, path: impl AsRef<Path>) -> io::Result<()> {
        fs::create_dir_all(path)
    }

    pub fn make_dir(&self, builder: &DirBuilder, path: impl AsRef<Path>) -> io::Result<()> {
        builder.create(path)
    }

    pub fn write(&self, path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> io::Result<()> {
        fs::write(path, contents)
    }

    pub fn read_text(&self, path: impl AsRef<Path>) -> io::Result<String> {
        fs::read_to_string(path)
    }

    pub fn read_dir(&self, path: impl AsRef<Path>) -> io::Result<ReadDir> {
        fs::read_dir(path)
    }

    pub fn metadata(&self, path: impl AsRef<Path>) -> io::Result<Metadata> {
        fs::metadata(path)
    }

    pub fn symlink_metadata(&self, path: impl AsRef<Path>) -> io::Result<Metadata> {
        fs::symlink_metadata(path)
    }

    pub fn exists(&self, path: impl AsRef<Path>) -> bool {
        path.as_ref().exists()
    }

    pub fn open_with(&self, options: &OpenOptions, path: impl AsRef<Path>) -> io::Result<File> {
        options.open(path)
    }

    pub fn remove_file(&self, path: impl AsRef<Path>) -> io::Result<()> {
        fs::remove_file(path)
    }

    pub fn remove_dir(&self, path: impl AsRef<Path>) -> io::Result<()> {
        fs::remove_dir(path)
    }

    pub fn remove_dir_all(&self, path: impl AsRef<Path>) -> io::Result<()> {
        fs::remove_dir_all(path)
    }

    pub fn rename(&self, from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<()> {
        fs::rename(from, to)
    }

    #[cfg(unix)]
    pub fn symlink(&self, original: impl AsRef<Path>, link: impl AsRef<Path>) -> io::Result<()> {
        std::os::unix::fs::symlink(original, link)
    }

    pub fn temp_dir(&self) -> io::Result<PathBuf> {
        Ok(std::env::temp_dir())
    }

    pub fn pid(&self) -> io::Result<u32> {
        Ok(std::process::id())
    }
}

/// System host constructors.
pub mod host {
    use super::Host;

    #[must_use]
    pub const fn system() -> Host {
        Host
    }
}

/// Host used by unit and integration tests.
#[must_use]
pub const fn test_host() -> Host {
    Host
}

/// Lightweight unique temporary directory for fixture tests.
pub mod temp_dir {
    use std::fs;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    #[derive(Debug)]
    pub struct TempDir(PathBuf);

    impl TempDir {
        pub fn new(prefix: &str) -> io::Result<Self> {
            let base = std::env::temp_dir();
            loop {
                let id = NEXT.fetch_add(1, Ordering::Relaxed);
                let path = base.join(format!(
                    "ruvek-fixture-{prefix}-{}-{id}",
                    std::process::id()
                ));
                match fs::create_dir(&path) {
                    Ok(()) => return Ok(Self(path)),
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(err) => return Err(err),
                }
            }
        }

        #[must_use]
        pub fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}
