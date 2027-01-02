// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::error::Error;
use std::fmt;

use crate::cache::completion::{
    TargetId as CompletionTargetId, TargetKind as CompletionTargetKind,
};

/// Supported Cargo target kind prefixes in binary identifiers.
const TARGET_KINDS: [&str; 4] = ["bin", "example", "bench", "test"];

/// Why a package, target, or test identifier was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentityError {
    InvalidPackage(String),
    InvalidTarget(String),
    InvalidTestName(String),
    MalformedBinaryId(String),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPackage(name) => write!(f, "{name:?} is not a valid package name"),
            Self::InvalidTarget(name) => write!(f, "{name:?} is not a valid target name"),
            Self::InvalidTestName(name) => write!(f, "{name:?} is not a valid test name"),
            Self::MalformedBinaryId(raw) => write!(f, "{raw:?} is not a valid target identifier"),
        }
    }
}

impl Error for IdentityError {}

/// Cargo target kind within a package, with doctests modeled explicitly.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum TargetKind {
    Lib,
    Bin(String),
    Integration(String),
    Example(String),
    Bench(String),
    Doctest,
}

impl TargetKind {
    /// Returns `true` when this target represents Rust documentation tests.
    #[must_use]
    pub const fn is_doctest(&self) -> bool {
        matches!(self, Self::Doctest)
    }

    fn validate(&self) -> Result<(), IdentityError> {
        match self {
            Self::Lib | Self::Doctest => Ok(()),
            Self::Bin(name) | Self::Integration(name) | Self::Example(name) | Self::Bench(name) => {
                if valid_identifier(name) {
                    Ok(())
                } else {
                    Err(IdentityError::InvalidTarget(name.clone()))
                }
            }
        }
    }
}

impl fmt::Display for TargetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lib => f.write_str("lib"),
            Self::Bin(name) => write!(f, "bin/{name}"),
            Self::Integration(name) => write!(f, "test/{name}"),
            Self::Example(name) => write!(f, "example/{name}"),
            Self::Bench(name) => write!(f, "bench/{name}"),
            Self::Doctest => f.write_str("doctest"),
        }
    }
}

/// Qualified target identity keyed by package and target kind.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TargetId {
    package: String,
    kind: TargetKind,
}

impl TargetId {
    /// Builds a validated target identity.
    pub fn new(package: impl Into<String>, kind: TargetKind) -> Result<Self, IdentityError> {
        let package = package.into();
        if !valid_package_name(&package) {
            return Err(IdentityError::InvalidPackage(package));
        }
        kind.validate()?;
        Ok(Self { package, kind })
    }

    /// Convenience constructor for a package's library unit-test target.
    pub fn lib(package: impl Into<String>) -> Result<Self, IdentityError> {
        Self::new(package, TargetKind::Lib)
    }

    /// Convenience constructor for a package's doctest target.
    pub fn doctest(package: impl Into<String>) -> Result<Self, IdentityError> {
        Self::new(package, TargetKind::Doctest)
    }

    /// Convenience constructor for a package's integration-test target.
    pub fn integration(
        package: impl Into<String>,
        target: impl Into<String>,
    ) -> Result<Self, IdentityError> {
        Self::new(package, TargetKind::Integration(target.into()))
    }

    /// Convenience constructor for a package's binary target.
    pub fn bin(
        package: impl Into<String>,
        target: impl Into<String>,
    ) -> Result<Self, IdentityError> {
        Self::new(package, TargetKind::Bin(target.into()))
    }

    /// Parses a runner binary identifier such as `pkg`, `pkg::it`, `pkg::bin/app`,
    /// `pkg::test/it`, `pkg::example/demo`, `pkg::bench/speed`, or `pkg::doctest`.
    pub fn parse_binary_id(raw: &str) -> Result<Self, IdentityError> {
        let mut parts = raw.split("::");
        let package = parts
            .next()
            .filter(|name| valid_package_name(name))
            .ok_or_else(|| IdentityError::MalformedBinaryId(raw.to_owned()))?;
        let target = parts.next();
        if parts.next().is_some() {
            return Err(IdentityError::MalformedBinaryId(raw.to_owned()));
        }
        let kind = match target {
            None | Some("lib") => TargetKind::Lib,
            Some("doctest") => TargetKind::Doctest,
            Some(spec) => match spec.split_once('/') {
                Some((prefix, name))
                    if TARGET_KINDS.contains(&prefix) && valid_identifier(name) =>
                {
                    match prefix {
                        "bin" => TargetKind::Bin(name.to_owned()),
                        "example" => TargetKind::Example(name.to_owned()),
                        "bench" => TargetKind::Bench(name.to_owned()),
                        "test" => TargetKind::Integration(name.to_owned()),
                        _ => unreachable!("prefix checked against TARGET_KINDS"),
                    }
                }
                Some(_) => return Err(IdentityError::MalformedBinaryId(raw.to_owned())),
                None if valid_identifier(spec) => TargetKind::Integration(spec.to_owned()),
                None => return Err(IdentityError::MalformedBinaryId(raw.to_owned())),
            },
        };
        Ok(Self {
            package: package.to_owned(),
            kind,
        })
    }

    /// Package owning this target.
    #[must_use]
    pub fn package(&self) -> &str {
        &self.package
    }

    /// Target kind within the package.
    #[must_use]
    pub fn kind(&self) -> &TargetKind {
        &self.kind
    }

    /// Returns `true` when this target runs doctests.
    #[must_use]
    pub const fn is_doctest(&self) -> bool {
        self.kind.is_doctest()
    }

    /// Canonical, injective suite name used as the `<testsuite name="...">` qualifier
    /// when aligning with JUnit shard reconciliation.
    #[must_use]
    pub fn suite_name(&self) -> String {
        self.to_string()
    }

    /// Returns `true` when `binary_label` emitted by `cargo-nextest` matches this target.
    #[must_use]
    pub fn matches_nextest_binary(&self, binary_label: &str) -> bool {
        match &self.kind {
            TargetKind::Lib => binary_label == self.package,
            TargetKind::Bin(name) => binary_label == format!("{}::bin/{name}", self.package),
            TargetKind::Integration(name) => {
                binary_label == format!("{}::{name}", self.package)
                    || binary_label == format!("{}::test/{name}", self.package)
            }
            TargetKind::Example(name) => {
                binary_label == format!("{}::example/{name}", self.package)
            }
            TargetKind::Bench(name) => binary_label == format!("{}::bench/{name}", self.package),
            TargetKind::Doctest => false,
        }
    }

    /// Converts this target identity into the completion-proof [`CompletionTargetId`].
    #[must_use]
    pub fn to_completion_target(&self) -> CompletionTargetId {
        match &self.kind {
            TargetKind::Lib => {
                CompletionTargetId::new(&self.package, CompletionTargetKind::Lib, &self.package)
            }
            TargetKind::Bin(name) => {
                CompletionTargetId::new(&self.package, CompletionTargetKind::Bin, name)
            }
            TargetKind::Integration(name) => {
                CompletionTargetId::new(&self.package, CompletionTargetKind::IntegrationTest, name)
            }
            TargetKind::Example(name) => {
                CompletionTargetId::new(&self.package, CompletionTargetKind::Example, name)
            }
            TargetKind::Bench(name) => {
                CompletionTargetId::new(&self.package, CompletionTargetKind::Bench, name)
            }
            TargetKind::Doctest => {
                CompletionTargetId::new(&self.package, CompletionTargetKind::Doctest, &self.package)
            }
        }
    }
}

impl fmt::Display for TargetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}::{}", self.package, self.kind)
    }
}

/// Qualified test identity keyed by package, target, and test name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TestId {
    target: TargetId,
    name: String,
}

impl TestId {
    /// Builds a validated qualified test identity.
    pub fn new(target: TargetId, name: impl Into<String>) -> Result<Self, IdentityError> {
        let name = name.into();
        if name.trim().is_empty() || name.chars().any(char::is_control) {
            return Err(IdentityError::InvalidTestName(name));
        }
        Ok(Self { target, name })
    }

    /// Package owning this test.
    #[must_use]
    pub fn package(&self) -> &str {
        self.target.package()
    }

    /// Target owning this test.
    #[must_use]
    pub fn target(&self) -> &TargetId {
        &self.target
    }

    /// Test name within the target.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns `true` when this test is a doctest.
    #[must_use]
    pub const fn is_doctest(&self) -> bool {
        self.target.is_doctest()
    }

    /// Formats this test identity in the exact `"{suite}::{case}"` format used by
    /// JUnit shard reconciliation (`QualifiedCaseId`), optionally including a `classname`.
    #[must_use]
    pub fn junit_qualified_id(&self, classname: Option<&str>) -> String {
        match classname.filter(|value| !value.trim().is_empty()) {
            Some(classname) => format!("{}::{classname}::{}", self.target.suite_name(), self.name),
            None => format!("{}::{}", self.target.suite_name(), self.name),
        }
    }
}

impl fmt::Display for TestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}::{}", self.target, self.name)
    }
}

/// Validates a Cargo package name (non-empty, not starting with `-`, ASCII alphanumeric/`-`/`_`).
pub(crate) fn valid_package_name(name: &str) -> bool {
    !name.is_empty() && !name.starts_with('-') && valid_identifier(name)
}

/// Validates a Cargo target identifier component.
pub(crate) fn valid_identifier(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
}

/// Extracts the clean relative source path from a rustdoc doctest name such as
/// `src/lib.rs - add (line 3)`. Returns `None` for non-doctest or unsafe paths.
#[must_use]
pub fn parse_doctest_path(name: &str) -> Option<&str> {
    let (path, item) = name.split_once(" - ")?;
    let is_doctest = item.ends_with(')') && item.contains(" (line ");
    let relative = !path.starts_with('/')
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..");
    (is_doctest && relative).then_some(path)
}
