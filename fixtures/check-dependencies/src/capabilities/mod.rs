//! Static Rust dependency capability detection.

mod paths;
mod syntax;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use syn::{Attribute, Item};

pub type SyntaxSpan = proc_macro2::Span;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LineColumn {
    pub line: usize,
    pub column: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Location {
    pub path: PathBuf,
    pub line: usize,
    pub column: usize,
}

impl Location {
    pub fn new(path: impl Into<PathBuf>, line: usize, column: usize) -> Self {
        Self {
            path: path.into(),
            line,
            column,
        }
    }

    pub fn from_position(path: &Path, pos: LineColumn) -> Self {
        Self {
            path: path.to_path_buf(),
            line: pos.line,
            column: pos.column,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Capability {
    BuildScript,
    Environment,
    Ffi,
    Filesystem,
    Network,
    ProcMacro,
    Process,
    Unsafe,
}

impl Capability {
    pub const ALL: [Self; 8] = [
        Self::BuildScript,
        Self::Environment,
        Self::Ffi,
        Self::Filesystem,
        Self::Network,
        Self::ProcMacro,
        Self::Process,
        Self::Unsafe,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::BuildScript => "build-script",
            Self::Environment => "environment",
            Self::Ffi => "ffi",
            Self::Filesystem => "filesystem",
            Self::Network => "network",
            Self::ProcMacro => "proc-macro",
            Self::Process => "process",
            Self::Unsafe => "unsafe",
        }
    }
}

pub type Evidence = BTreeMap<Capability, Location>;

#[derive(Clone, Debug)]
pub struct TargetSource {
    pub path: PathBuf,
    pub kind: String,
}

#[derive(Clone, Debug)]
pub struct SourceScanResult {
    pub evidence: Evidence,
    pub files_parsed: usize,
}

/// Scans all non-test/bench/example targets of a package rooted at `package_root`.
pub fn scan_package_sources(
    package_root: &Path,
    targets: &[TargetSource],
    aliases: &BTreeMap<String, String>,
) -> io::Result<SourceScanResult> {
    let canonical_root = fs::canonicalize(package_root)?;
    let mut evidence = Evidence::new();
    let mut seen = BTreeSet::new();
    let mut files_parsed = 0usize;

    for target in targets {
        let rel_path = target
            .path
            .strip_prefix(package_root)
            .or_else(|_| target.path.strip_prefix(&canonical_root))
            .map(Path::to_path_buf)
            .unwrap_or_else(|_| target.path.clone());

        let target_cap = match target.kind.as_str() {
            "custom-build" => Some(Capability::BuildScript),
            "proc-macro" => Some(Capability::ProcMacro),
            _ => None,
        };
        if let Some(cap) = target_cap {
            evidence
                .entry(cap)
                .or_insert_with(|| Location::new(&rel_path, 1, 1));
        }

        let canonical_file = fs::canonicalize(&target.path)?;
        if !canonical_file.starts_with(&canonical_root) {
            return Err(io::Error::other(format!(
                "source path `{}` escapes package root",
                rel_path.display()
            )));
        }
        if !seen.insert(canonical_file.clone()) {
            continue;
        }
        let text = fs::read_to_string(&canonical_file)?;
        let file = syn::parse_file(&text).map_err(|error| {
            let pos = error.span().start();
            io::Error::other(format!(
                "cannot parse `{}:{}:{}`: {error}",
                rel_path.display(),
                pos.line,
                pos.column + 1
            ))
        })?;
        files_parsed += 1;
        if is_test_only(&file.attrs) {
            continue;
        }
        let mut walker = syntax::Syntax::new(&rel_path, aliases, &mut evidence);
        walker.file(&file);
    }

    Ok(SourceScanResult {
        evidence,
        files_parsed,
    })
}

pub(super) fn is_test_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if attr.path().is_ident("test") {
            return true;
        }
        if attr.path().is_ident("cfg") {
            let mut has_test = false;
            let _ = attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("test") {
                    has_test = true;
                }
                Ok(())
            });
            return has_test;
        }
        false
    })
}

pub(super) fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::ForeignMod(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::TraitAlias(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        _ => &[],
    }
}
