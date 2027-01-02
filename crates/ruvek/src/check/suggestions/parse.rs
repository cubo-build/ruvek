// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Parsing Cargo JSON diagnostic streams for single `MachineApplicable` suggestions
//! and verifying validation runs.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::ops::Range;
use std::path::{Component, Path, PathBuf};

use super::apply::{
    apply_replacements, authorize_source_path, is_excluded_config_path,
    validate_and_sort_replacements,
};
use super::sha256;
use super::{
    ByteReplacement, CompilationProfile, RejectedSuggestion, SourceIdentity, SourceSnapshot,
    SuggestionCandidate, SuggestionCatalog, SuggestionError, SuggestionId, SuggestionOrigin,
    SuggestionTarget,
};
use crate::check::tools::json::{Json, json_lines};
use crate::check::tools::{ToolOutput, normalize_path_with_roots};

#[derive(Debug)]
struct RawSuggestionGroup {
    message: String,
    spans: Vec<RawSuggestionSpan>,
}

#[derive(Debug)]
struct RawSuggestionSpan {
    file_name: String,
    byte_start: usize,
    byte_end: usize,
    line_start: usize,
    line_end: usize,
    column_start: usize,
    column_end: usize,
    expected_lines: Vec<String>,
    replacement: String,
    applicability: String,
}

/// Root-relative identity of a local `path+file://` Cargo package within the active
/// workspace or disposable validation copy.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct LocalPackageOrigin {
    rel_dir: PathBuf,
    name: Option<String>,
    version: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct VerifiedRecordOrigin {
    package_origin: Option<LocalPackageOrigin>,
    manifest_rel_path: Option<PathBuf>,
    src_rel_path: Option<PathBuf>,
    has_positive_origin: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct TargetKey {
    package_origin: Option<LocalPackageOrigin>,
    manifest_rel_path: Option<PathBuf>,
    src_rel_path: Option<PathBuf>,
    name: String,
    kinds: Vec<String>,
}

#[derive(Clone, Debug, Default)]
struct ObservedArtifact {
    features: Option<BTreeSet<String>>,
    profiles: BTreeSet<CompilationProfile>,
}

/// Snapshot all authorized regular `.rs` files under `root` BEFORE invoking Cargo so
/// diagnostic byte ranges and source identity are bound to the exact pre-Cargo bytes.
pub(super) fn snapshot_authorized_sources(root: &Path) -> Result<SourceSnapshot, SuggestionError> {
    let canonical_root = fs::canonicalize(root).map_err(|error| SuggestionError::Io {
        path: Some(root.to_path_buf()),
        message: format!("could not resolve workspace root for snapshot: {error}"),
    })?;
    let mut files = BTreeMap::new();
    collect_rust_sources(&canonical_root, &canonical_root, &mut files)?;
    Ok(SourceSnapshot { files })
}

/// Snapshot a single authorized regular `.rs` file under `root`.
pub(super) fn snapshot_authorized_file(
    root: &Path,
    rel_path: &Path,
) -> Result<SourceSnapshot, SuggestionError> {
    let (normalized, abs_path) = authorize_source_path(root, &rel_path.to_string_lossy())?;
    let raw_bytes = fs::read(&abs_path).map_err(|error| SuggestionError::Io {
        path: Some(normalized.clone()),
        message: format!("could not read authorized source file for snapshot: {error}"),
    })?;
    let text = String::from_utf8(raw_bytes).map_err(|_| SuggestionError::Io {
        path: Some(normalized.clone()),
        message: "authorized source file is not valid UTF-8".to_owned(),
    })?;
    let digest = sha256::digest(text.as_bytes());
    let mut files = BTreeMap::new();
    files.insert(normalized, (text, digest));
    Ok(SourceSnapshot { files })
}

fn collect_rust_sources(
    root: &Path,
    dir: &Path,
    snapshot: &mut BTreeMap<PathBuf, (String, [u8; 32])>,
) -> Result<(), SuggestionError> {
    let entries = fs::read_dir(dir).map_err(|error| SuggestionError::Io {
        path: Some(dir.to_path_buf()),
        message: format!("could not read directory for pre-Cargo snapshot: {error}"),
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| SuggestionError::Io {
            path: Some(dir.to_path_buf()),
            message: format!("could not read directory entry for snapshot: {error}"),
        })?;
        let name = entry.file_name();
        if name == ".git" || name == "target" {
            continue;
        }
        let file_type = entry.file_type().map_err(|error| SuggestionError::Io {
            path: Some(entry.path()),
            message: format!("could not inspect entry type for snapshot: {error}"),
        })?;
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if file_type.is_dir() {
            collect_rust_sources(root, &path, snapshot)?;
        } else if file_type.is_file() {
            let Ok(rel) = path.strip_prefix(root) else {
                continue;
            };
            if is_excluded_config_path(rel) {
                continue;
            }
            let raw_bytes = fs::read(&path).map_err(|error| SuggestionError::Io {
                path: Some(rel.to_path_buf()),
                message: format!("could not read source file for snapshot: {error}"),
            })?;
            if let Ok(text) = String::from_utf8(raw_bytes) {
                let digest = sha256::digest(text.as_bytes());
                snapshot.insert(rel.to_path_buf(), (text, digest));
            }
        }
    }
    Ok(())
}

/// Parse a Cargo `--message-format=json` stream into a [`SuggestionCatalog`].
///
/// Byte ranges and `SourceIdentity` are ALWAYS bound to `pre_cargo_snapshot`, and any
/// file whose live bytes differ from `pre_cargo_snapshot` (even outside the span and with
/// identical byte length) is refused with [`SuggestionError::SourceChanged`].
pub(super) fn parse_suggestion_stream(
    root: &Path,
    json_stream: &str,
    pre_cargo_snapshot: &SourceSnapshot,
    require_build_finished: bool,
    captured_origin: Option<SuggestionOrigin>,
    capture_cargo_args: Option<&[String]>,
) -> Result<SuggestionCatalog, SuggestionError> {
    let mut records = Vec::new();
    for record_result in json_lines(json_stream.lines()) {
        records.push(record_result.map_err(SuggestionError::MalformedDiagnostic)?);
    }

    let canonical_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());

    // Pass 1: collect compiler-artifact metadata (features + compilation profile) only for
    // local workspace artifacts proven to originate inside `root`.
    let mut artifacts: BTreeMap<TargetKey, ObservedArtifact> = BTreeMap::new();
    let mut saw_build_finished = false;
    for record in &records {
        match record.get("reason").and_then(Json::text) {
            Some("build-finished") => saw_build_finished = true,
            Some("compiler-artifact") => {
                if let Some((key, feats, profile)) =
                    extract_local_artifact_info(record, root, &canonical_root)
                {
                    let entry = artifacts.entry(key).or_default();
                    if let Some(feats) = feats {
                        entry.features = Some(feats);
                    }
                    if let Some(profile) = profile {
                        entry.profiles.insert(profile);
                    }
                }
            }
            _ => {}
        }
    }

    if require_build_finished && !saw_build_finished {
        return Err(SuggestionError::ValidationInterrupted {
            reason: "capture command exited before emitting Cargo `build-finished`".to_owned(),
        });
    }

    // Pass 2: parse compiler-message suggestions bound to pre-Cargo snapshot and target context.
    let mut candidates_by_id: BTreeMap<SuggestionId, SuggestionCandidate> = BTreeMap::new();
    let mut rejected = Vec::new();

    for record in &records {
        if record.get("reason").and_then(Json::text) != Some("compiler-message") {
            continue;
        }
        let Some(message) = record.get("message") else {
            return Err(SuggestionError::MalformedDiagnostic(
                "compiler-message record is missing `message`".to_owned(),
            ));
        };

        let groups = extract_suggestion_groups(message)?;
        if groups.is_empty() {
            continue;
        }

        let rule = match message.at(&["code", "code"]).and_then(Json::text) {
            Some(code) if !code.is_empty() => code.to_owned(),
            _ => {
                rejected.push(RejectedSuggestion {
                    rule: None,
                    path: first_group_path(&groups),
                    reason: SuggestionError::MalformedDiagnostic(
                        "suggestion-bearing diagnostic is missing `code.code`".to_owned(),
                    ),
                });
                continue;
            }
        };

        let diagnostic_message = message
            .get("message")
            .and_then(Json::text)
            .unwrap_or_default()
            .to_owned();

        let record_origin = match verify_record_origin_within_root(record, root, &canonical_root) {
            Ok(origin) => origin,
            Err(reason) => {
                let path = first_group_path(&groups).unwrap_or_else(|| PathBuf::from("<external>"));
                rejected.push(RejectedSuggestion {
                    rule: Some(rule),
                    path: Some(path.clone()),
                    reason: SuggestionError::UnauthorizedSource { path, reason },
                });
                continue;
            }
        };

        let target = extract_target(record, &record_origin, &artifacts);

        if groups.len() > 1 {
            rejected.push(RejectedSuggestion {
                rule: Some(rule.clone()),
                path: first_group_path(&groups),
                reason: SuggestionError::AmbiguousSuggestion {
                    rule,
                    reason: format!(
                        "diagnostic offers {} alternative suggestion groups",
                        groups.len()
                    ),
                },
            });
            continue;
        }

        let group = groups.into_iter().next().expect("checked non-empty");
        match build_candidate(
            root,
            &rule,
            &diagnostic_message,
            target,
            group,
            pre_cargo_snapshot,
            captured_origin,
            capture_cargo_args,
        ) {
            Ok(candidate) => {
                candidates_by_id
                    .entry(candidate.id.clone())
                    .or_insert(candidate);
            }
            Err(reason) => {
                let path = match &reason {
                    SuggestionError::UnsupportedConfigRepair { path }
                    | SuggestionError::UnauthorizedSource { path, .. }
                    | SuggestionError::ConflictingRanges { path, .. }
                    | SuggestionError::SourceChanged { path, .. } => Some(path.clone()),
                    _ => None,
                };
                rejected.push(RejectedSuggestion {
                    rule: Some(rule),
                    path,
                    reason,
                });
            }
        }
    }

    Ok(SuggestionCatalog {
        candidates: candidates_by_id.into_values().collect(),
        rejected,
    })
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_url_path(raw: &str) -> Result<String, String> {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            let Some(&hi_b) = bytes.get(idx + 1) else {
                return Err(format!("malformed percent-encoding in `{raw}`"));
            };
            let Some(&lo_b) = bytes.get(idx + 2) else {
                return Err(format!("malformed percent-encoding in `{raw}`"));
            };
            let (Some(hi), Some(lo)) = (hex_nibble(hi_b), hex_nibble(lo_b)) else {
                return Err(format!("invalid hex escape in `{raw}`"));
            };
            let value = (hi << 4) | lo;
            if value == 0 {
                return Err("NUL byte in package URL path".to_owned());
            }
            decoded.push(value);
            idx += 3;
        } else {
            decoded.push(bytes[idx]);
            idx += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| format!("non-UTF-8 package URL path `{raw}`"))
}

fn normalize_contained_rel_path(
    raw_path: &str,
    root: &Path,
    canonical_root: &Path,
) -> Result<PathBuf, String> {
    let raw = Path::new(raw_path);
    if !raw.is_absolute() && !raw.has_root() {
        return Err(format!(
            "artifact origin path `{raw_path}` must be an absolute path inside `{}`",
            root.display()
        ));
    }
    let rel = normalize_path_with_roots(raw_path, &[canonical_root], root);
    if rel.is_absolute()
        || rel.has_root()
        || rel.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(format!(
            "artifact origin `{raw_path}` lies outside `{}`",
            root.display()
        ));
    }
    if rel != Path::new(".") {
        let joined = canonical_root.join(&rel);
        if let Ok(lstat) = fs::symlink_metadata(&joined) {
            if lstat.file_type().is_symlink() {
                return Err(format!(
                    "artifact origin `{raw_path}` traverses a symbolic link"
                ));
            }
            if let Ok(canonical_item) = fs::canonicalize(&joined)
                && !canonical_item.starts_with(canonical_root)
            {
                return Err(format!(
                    "artifact origin `{raw_path}` resolves outside `{}`",
                    root.display()
                ));
            }
        }
    }
    Ok(rel)
}

/// Parse and verify a Cargo `package_id` against `(root, canonical_root)`, refusing
/// external registries, git dependencies, and `path+file://` packages outside `root`.
fn parse_local_package_origin(
    package_id: &str,
    root: &Path,
    canonical_root: &Path,
) -> Result<LocalPackageOrigin, String> {
    let (raw_url_tail, name, version) = if let Some(rest) = package_id.strip_prefix("path+file://")
    {
        let (url_path, fragment) = match rest.rsplit_once('#') {
            Some((left, right)) => (left, Some(right)),
            None => (rest, None),
        };
        let (pkg_name, pkg_ver) = match fragment {
            Some(frag) if !frag.is_empty() => {
                if let Some((n, v)) = frag.split_once('@') {
                    (
                        (!n.is_empty()).then(|| n.to_owned()),
                        (!v.is_empty()).then(|| v.to_owned()),
                    )
                } else {
                    (None, Some(frag.to_owned()))
                }
            }
            _ => (None, None),
        };
        (url_path, pkg_name, pkg_ver)
    } else if let Some((prefix, rest)) = package_id.split_once(" (path+file://")
        && let Some(url_path) = rest.strip_suffix(')')
    {
        let mut parts = prefix.split_whitespace();
        let pkg_name = parts.next().filter(|s| !s.is_empty()).map(str::to_owned);
        let pkg_ver = parts.next().filter(|s| !s.is_empty()).map(str::to_owned);
        (url_path, pkg_name, pkg_ver)
    } else {
        return Err(format!(
            "package `{package_id}` is not a local `path+file://` workspace package"
        ));
    };

    let without_host = raw_url_tail
        .strip_prefix("localhost")
        .filter(|tail| tail.starts_with('/'))
        .unwrap_or(raw_url_tail);
    let decoded = percent_decode_url_path(without_host)?;

    #[cfg(windows)]
    let os_path = {
        let bytes = decoded.as_bytes();
        if bytes.len() >= 3
            && bytes[0] == b'/'
            && bytes[1].is_ascii_alphabetic()
            && bytes[2] == b':'
            && (bytes.len() == 3 || bytes[3] == b'/')
        {
            decoded[1..].to_owned()
        } else {
            decoded
        }
    };
    #[cfg(not(windows))]
    let os_path = decoded;

    let rel_dir = normalize_contained_rel_path(&os_path, root, canonical_root)?;
    let inferred_name = name.or_else(|| {
        Path::new(&os_path)
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    });

    Ok(LocalPackageOrigin {
        rel_dir,
        name: inferred_name,
        version,
    })
}

fn verify_record_origin_within_root(
    record: &Json,
    root: &Path,
    canonical_root: &Path,
) -> Result<VerifiedRecordOrigin, String> {
    let mut has_positive_origin = false;
    let package_origin = match record.get("package_id").and_then(Json::text) {
        Some(pkg_id) if !pkg_id.is_empty() => {
            has_positive_origin = true;
            Some(parse_local_package_origin(pkg_id, root, canonical_root)?)
        }
        _ => None,
    };

    let manifest_rel_path = match record.get("manifest_path").and_then(Json::text) {
        Some(raw_manifest) if !raw_manifest.is_empty() => {
            has_positive_origin = true;
            let rel_manifest = normalize_contained_rel_path(raw_manifest, root, canonical_root)?;
            if rel_manifest.file_name().and_then(|s| s.to_str()) != Some("Cargo.toml") {
                return Err(format!(
                    "`manifest_path` `{raw_manifest}` is not a `Cargo.toml` file"
                ));
            }
            let manifest_dir = match rel_manifest.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
                _ => PathBuf::from("."),
            };
            if let Some(ref pkg) = package_origin
                && pkg.rel_dir != manifest_dir
            {
                return Err(format!(
                    "`manifest_path` directory `{}` disagrees with `package_id` directory `{}`",
                    manifest_dir.display(),
                    pkg.rel_dir.display()
                ));
            }
            Some(rel_manifest)
        }
        _ => None,
    };

    let src_rel_path = match record.at(&["target", "src_path"]).and_then(Json::text) {
        Some(raw_src) if !raw_src.is_empty() => {
            has_positive_origin = true;
            let rel_src = normalize_contained_rel_path(raw_src, root, canonical_root)?;
            if rel_src == Path::new(".") {
                return Err(format!(
                    "`target.src_path` `{raw_src}` must name a source file inside `{}`",
                    root.display()
                ));
            }
            Some(rel_src)
        }
        _ => None,
    };

    Ok(VerifiedRecordOrigin {
        package_origin,
        manifest_rel_path,
        src_rel_path,
        has_positive_origin,
    })
}

fn extract_target_key(record: &Json, origin: &VerifiedRecordOrigin) -> Option<TargetKey> {
    let target = record.get("target")?;
    let name = target
        .get("name")
        .and_then(Json::text)
        .filter(|value| !value.is_empty())?
        .to_owned();
    let kinds: Vec<String> = target
        .get("kind")
        .map(Json::items)
        .unwrap_or_default()
        .iter()
        .filter_map(Json::text)
        .map(str::to_owned)
        .collect();
    if kinds.is_empty() {
        return None;
    }
    Some(TargetKey {
        package_origin: origin.package_origin.clone(),
        manifest_rel_path: origin.manifest_rel_path.clone(),
        src_rel_path: origin.src_rel_path.clone(),
        name,
        kinds,
    })
}

fn extract_profile(record: &Json) -> Option<CompilationProfile> {
    let profile = record.get("profile")?;
    let test = match profile.get("test") {
        Some(Json::Bool(flag)) => *flag,
        _ => return None,
    };
    let debug_assertions = match profile.get("debug_assertions") {
        Some(Json::Bool(flag)) => Some(*flag),
        _ => None,
    };
    let opt_level = profile
        .get("opt_level")
        .and_then(Json::text)
        .map(str::to_owned);
    Some(CompilationProfile {
        test,
        debug_assertions,
        opt_level,
    })
}

fn extract_local_artifact_info(
    record: &Json,
    root: &Path,
    canonical_root: &Path,
) -> Option<(
    TargetKey,
    Option<BTreeSet<String>>,
    Option<CompilationProfile>,
)> {
    let origin = verify_record_origin_within_root(record, root, canonical_root).ok()?;
    if !origin.has_positive_origin {
        return None;
    }
    let key = extract_target_key(record, &origin)?;
    let features = record.get("features").map(|val| {
        val.items()
            .iter()
            .filter_map(Json::text)
            .map(str::to_owned)
            .collect::<BTreeSet<_>>()
    });
    let profile = extract_profile(record);
    Some((key, features, profile))
}

fn find_observed_artifact<'a>(
    key: &TargetKey,
    artifacts: &'a BTreeMap<TargetKey, ObservedArtifact>,
) -> Option<&'a ObservedArtifact> {
    if let Some(exact) = artifacts.get(key) {
        return Some(exact);
    }
    artifacts
        .iter()
        .find(|(cand_key, _)| {
            cand_key.name == key.name
                && cand_key.kinds == key.kinds
                && match (&key.package_origin, &cand_key.package_origin) {
                    (Some(a), Some(b)) => a == b,
                    (None, _) => true,
                    (Some(_), None) => false,
                }
                && match (&key.manifest_rel_path, &cand_key.manifest_rel_path) {
                    (Some(a), Some(b)) => a == b,
                    (None, _) | (_, None) => true,
                }
                && match (&key.src_rel_path, &cand_key.src_rel_path) {
                    (Some(a), Some(b)) => a == b,
                    (None, _) => true,
                    (Some(_), None) => false,
                }
        })
        .map(|(_, obs)| obs)
}

fn extract_target(
    record: &Json,
    origin: &VerifiedRecordOrigin,
    artifacts: &BTreeMap<TargetKey, ObservedArtifact>,
) -> Option<SuggestionTarget> {
    let key = extract_target_key(record, origin)?;
    let observed = find_observed_artifact(&key, artifacts);
    Some(SuggestionTarget {
        package_origin: key.package_origin,
        manifest_rel_path: key.manifest_rel_path,
        src_rel_path: key.src_rel_path,
        name: key.name,
        kinds: key.kinds,
        features: observed.and_then(|item| item.features.clone()),
        profiles: observed
            .map(|item| item.profiles.clone())
            .unwrap_or_default(),
    })
}

fn first_group_path(groups: &[RawSuggestionGroup]) -> Option<PathBuf> {
    groups
        .first()
        .and_then(|group| group.spans.first())
        .map(|span| PathBuf::from(&span.file_name))
}

fn extract_suggestion_groups(message: &Json) -> Result<Vec<RawSuggestionGroup>, SuggestionError> {
    let mut groups = Vec::new();

    if let Some(spans) = message.get("spans") {
        let direct = parse_suggestion_spans(spans)?;
        if !direct.is_empty() {
            let text = message
                .get("message")
                .and_then(Json::text)
                .unwrap_or_default()
                .to_owned();
            groups.push(RawSuggestionGroup {
                message: text,
                spans: direct,
            });
        }
    }

    if let Some(children) = message.get("children") {
        for child in children.items() {
            if let Some(spans) = child.get("spans") {
                let child_spans = parse_suggestion_spans(spans)?;
                if !child_spans.is_empty() {
                    let text = child
                        .get("message")
                        .and_then(Json::text)
                        .unwrap_or_default()
                        .to_owned();
                    groups.push(RawSuggestionGroup {
                        message: text,
                        spans: child_spans,
                    });
                }
            }
        }
    }

    Ok(groups)
}

fn parse_suggestion_spans(spans: &Json) -> Result<Vec<RawSuggestionSpan>, SuggestionError> {
    let mut out = Vec::new();
    for span in spans.items() {
        let Some(replacement_val) = span.get("suggested_replacement") else {
            continue;
        };
        if matches!(replacement_val, Json::Null) {
            continue;
        }
        let Some(replacement) = replacement_val.text() else {
            return Err(SuggestionError::MalformedDiagnostic(
                "`suggested_replacement` must be a JSON string or null".to_owned(),
            ));
        };
        let Some(file_name) = span
            .get("file_name")
            .and_then(Json::text)
            .filter(|name| !name.is_empty())
        else {
            return Err(SuggestionError::MalformedDiagnostic(
                "suggestion span is missing `file_name`".to_owned(),
            ));
        };
        let Some(byte_start) = span.get("byte_start").and_then(Json::usize_number) else {
            return Err(SuggestionError::MalformedDiagnostic(
                "suggestion span is missing integer `byte_start`".to_owned(),
            ));
        };
        let Some(byte_end) = span.get("byte_end").and_then(Json::usize_number) else {
            return Err(SuggestionError::MalformedDiagnostic(
                "suggestion span is missing integer `byte_end`".to_owned(),
            ));
        };
        let Some(line_start) = span
            .get("line_start")
            .and_then(Json::usize_number)
            .filter(|line| *line > 0)
        else {
            return Err(SuggestionError::MalformedDiagnostic(
                "suggestion span is missing positive `line_start`".to_owned(),
            ));
        };
        let Some(line_end) = span
            .get("line_end")
            .and_then(Json::usize_number)
            .filter(|line| *line > 0)
        else {
            return Err(SuggestionError::MalformedDiagnostic(
                "suggestion span is missing positive `line_end`".to_owned(),
            ));
        };
        let Some(column_start) = span
            .get("column_start")
            .and_then(Json::usize_number)
            .filter(|col| *col > 0)
        else {
            return Err(SuggestionError::MalformedDiagnostic(
                "suggestion span is missing positive `column_start`".to_owned(),
            ));
        };
        let Some(column_end) = span
            .get("column_end")
            .and_then(Json::usize_number)
            .filter(|col| *col > 0)
        else {
            return Err(SuggestionError::MalformedDiagnostic(
                "suggestion span is missing positive `column_end`".to_owned(),
            ));
        };
        let Some(applicability) = span
            .get("suggestion_applicability")
            .and_then(Json::text)
            .filter(|value| !value.is_empty())
        else {
            return Err(SuggestionError::MalformedDiagnostic(
                "suggestion span is missing `suggestion_applicability`".to_owned(),
            ));
        };

        let expected_lines: Vec<String> = span
            .get("text")
            .map(Json::items)
            .unwrap_or_default()
            .iter()
            .filter_map(|entry| entry.get("text").and_then(Json::text).map(str::to_owned))
            .collect();

        out.push(RawSuggestionSpan {
            file_name: file_name.to_owned(),
            byte_start,
            byte_end,
            line_start,
            line_end,
            column_start,
            column_end,
            expected_lines,
            replacement: replacement.to_owned(),
            applicability: applicability.to_owned(),
        });
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn build_candidate(
    root: &Path,
    rule: &str,
    diagnostic_message: &str,
    target: Option<SuggestionTarget>,
    group: RawSuggestionGroup,
    pre_cargo_snapshot: &SourceSnapshot,
    captured_origin: Option<SuggestionOrigin>,
    capture_cargo_args: Option<&[String]>,
) -> Result<SuggestionCandidate, SuggestionError> {
    for span in &group.spans {
        if span.applicability != "MachineApplicable" {
            return Err(SuggestionError::NotMachineApplicable {
                rule: rule.to_owned(),
                applicability: span.applicability.clone(),
            });
        }
    }

    let mut authorized_paths: BTreeSet<(PathBuf, PathBuf)> = BTreeSet::new();
    for span in &group.spans {
        let pair = authorize_source_path(root, &span.file_name)?;
        authorized_paths.insert(pair);
    }

    if authorized_paths.len() != 1 {
        return Err(SuggestionError::AmbiguousSuggestion {
            rule: rule.to_owned(),
            reason: format!(
                "suggestion spans {} files; only single-file edits are permitted",
                authorized_paths.len()
            ),
        });
    }

    let (rel_path, abs_path) = authorized_paths.into_iter().next().expect("checked len 1");
    let Some((snap_text, snap_hash)) = pre_cargo_snapshot.files.get(&rel_path) else {
        return Err(SuggestionError::SourceChanged {
            path: rel_path,
            expected_sha256: "absent-in-original-snapshot".to_owned(),
            actual_sha256: "untracked-live-source".to_owned(),
        });
    };

    // Always verify live disk bytes match the pre-Cargo original snapshot, catching edits
    // anywhere in the file (even outside the span with identical byte length).
    let live_bytes = fs::read(&abs_path).map_err(|error| SuggestionError::Io {
        path: Some(rel_path.clone()),
        message: format!("could not re-read authorized source: {error}"),
    })?;
    let live_hash = sha256::digest(&live_bytes);
    if live_hash != *snap_hash {
        return Err(SuggestionError::SourceChanged {
            path: rel_path,
            expected_sha256: sha256::to_hex(snap_hash),
            actual_sha256: sha256::to_hex(&live_hash),
        });
    }

    let source_text = snap_text.as_str();
    let source_hash = *snap_hash;

    let raw_replacements: Vec<ByteReplacement> = group
        .spans
        .iter()
        .map(|span| ByteReplacement {
            byte_start: span.byte_start,
            byte_end: span.byte_end,
            replacement: span.replacement.clone(),
        })
        .collect();

    let replacements = validate_and_sort_replacements(source_text, raw_replacements, &rel_path)?;

    // Cross-check byte_start/byte_end line+column geometry AND span.text against the bound
    // source snapshot so stale JSON after an earlier-line edit is always rejected.
    verify_span_geometry_matches_snapshot(source_text, &group.spans, &rel_path, &source_hash)?;

    let proposed_bytes = apply_replacements(source_text, &replacements, &rel_path)?;
    let proposed_sha256 = sha256::digest(&proposed_bytes);
    let origin = if rule.starts_with("clippy::") {
        SuggestionOrigin::Clippy
    } else {
        captured_origin.unwrap_or(SuggestionOrigin::Rustc)
    };
    let source = SourceIdentity {
        path: rel_path,
        sha256: source_hash,
        byte_len: source_text.len(),
    };
    let id = compute_suggestion_id(rule, origin, &source, &replacements);

    Ok(SuggestionCandidate {
        id,
        origin,
        rule: rule.to_owned(),
        target,
        capture_cargo_args: capture_cargo_args.map(<[String]>::to_vec),
        diagnostic_message: diagnostic_message.to_owned(),
        suggestion_message: group.message,
        source,
        replacements,
        proposed_sha256,
    })
}

fn verify_span_geometry_matches_snapshot(
    source_text: &str,
    spans: &[RawSuggestionSpan],
    rel_path: &Path,
    source_hash: &[u8; 32],
) -> Result<(), SuggestionError> {
    let lines: Vec<&str> = source_text.lines().collect();
    for span in spans {
        let (actual_start_line, actual_start_col) =
            line_column_at_byte(source_text, span.byte_start);
        let (actual_end_line, actual_end_col) = line_column_at_byte(source_text, span.byte_end);
        if actual_start_line != span.line_start
            || actual_start_col != span.column_start
            || actual_end_line != span.line_end
            || actual_end_col != span.column_end
        {
            return Err(SuggestionError::SourceChanged {
                path: rel_path.to_path_buf(),
                expected_sha256: format!(
                    "span-{}:{}-{}:{}",
                    span.line_start, span.column_start, span.line_end, span.column_end
                ),
                actual_sha256: format!(
                    "actual-{actual_start_line}:{actual_start_col}-{actual_end_line}:{actual_end_col} ({})",
                    sha256::to_hex(source_hash)
                ),
            });
        }
        for (offset, expected) in span.expected_lines.iter().enumerate() {
            let line_idx = span.line_start - 1 + offset;
            let actual = lines
                .get(line_idx)
                .copied()
                .map(|l| l.trim_end_matches('\r'));
            if actual != Some(expected.trim_end_matches('\r')) {
                return Err(SuggestionError::SourceChanged {
                    path: rel_path.to_path_buf(),
                    expected_sha256: "diagnostic-span-text".to_owned(),
                    actual_sha256: sha256::to_hex(source_hash),
                });
            }
        }
    }
    Ok(())
}

fn line_column_at_byte(text: &str, byte_offset: usize) -> (usize, usize) {
    let clamped = byte_offset.min(text.len());
    let prefix = &text[..clamped];
    let line = prefix.as_bytes().iter().filter(|&&b| b == b'\n').count() + 1;
    let line_start = prefix.rfind('\n').map_or(0, |pos| pos + 1);
    let col = text[line_start..clamped].chars().count() + 1;
    (line, col)
}

fn compute_suggestion_id(
    rule: &str,
    origin: SuggestionOrigin,
    source: &SourceIdentity,
    replacements: &[ByteReplacement],
) -> SuggestionId {
    let mut payload = String::new();
    payload.push_str(origin.cargo_subcommand());
    payload.push('\0');
    payload.push_str(rule);
    payload.push('\0');
    payload.push_str(&source.path.to_string_lossy().replace('\\', "/"));
    payload.push('\0');
    payload.push_str(&sha256::to_hex(&source.sha256));
    for item in replacements {
        payload.push('\0');
        payload.push_str(&item.byte_start.to_string());
        payload.push(':');
        payload.push_str(&item.byte_end.to_string());
        payload.push('=');
        payload.push_str(&item.replacement);
    }
    let hex = sha256::to_hex(&sha256::digest(payload.as_bytes()));
    SuggestionId(format!("sugg-{}", &hex[..16]))
}

/// Verify that a staged validation command completed cleanly without compiler errors,
/// compiled the originating target (including package, features, `cfg(test)`, `dev`/`release`
/// `opt_level`, and `cfg(debug_assertions)`) when known, and removed the originating diagnostic
/// in the edited region.
pub(super) fn verify_validation_output(
    stage_root: &Path,
    candidate: &SuggestionCandidate,
    proposed_source: &str,
    output: &ToolOutput,
) -> Result<(), SuggestionError> {
    if output.status.is_none() {
        return Err(SuggestionError::ValidationInterrupted {
            reason: "validation process was terminated by a signal".to_owned(),
        });
    }

    let Some(expected) = &candidate.target else {
        return Err(SuggestionError::ValidationFailed {
            reason: "refusing staged validation because originating Cargo target is undetermined"
                .to_owned(),
        });
    };
    let Some(expected_src_rel) = &expected.src_rel_path else {
        return Err(SuggestionError::ValidationFailed {
            reason: format!(
                "refusing staged validation for target `{}` ({}) because originating `target.src_path` is undetermined",
                expected.name,
                expected.kinds.join("+")
            ),
        });
    };

    let edited_lines = edited_line_range(candidate, proposed_source);
    let canonical_stage = fs::canonicalize(stage_root).unwrap_or_else(|_| stage_root.to_path_buf());
    let mut finished = None;
    let mut matched_target_base = false;
    let mut matched_profiles: BTreeSet<CompilationProfile> = BTreeSet::new();

    for record_result in json_lines(output.stdout.lines()) {
        let record = record_result.map_err(|reason| SuggestionError::ValidationInterrupted {
            reason: format!("malformed JSON from validation command: {reason}"),
        })?;
        match record.get("reason").and_then(Json::text) {
            Some("build-finished") => {
                finished = record.get("success").and_then(|value| match value {
                    Json::Bool(success) => Some(*success),
                    _ => None,
                });
            }
            Some("compiler-artifact") => {
                let Some((actual_key, actual_feats, actual_profile)) =
                    extract_local_artifact_info(&record, stage_root, &canonical_stage)
                else {
                    continue;
                };
                let pkg_matches = match (&expected.package_origin, &actual_key.package_origin) {
                    (Some(exp), Some(act)) => exp == act,
                    (None, _) => true,
                    (Some(_), None) => false,
                };
                let manifest_matches =
                    match (&expected.manifest_rel_path, &actual_key.manifest_rel_path) {
                        (Some(exp), Some(act)) => exp == act,
                        (None, _) | (_, None) => true,
                    };
                let src_path_matches = actual_key.src_rel_path.as_ref() == Some(expected_src_rel);
                let target_matches = pkg_matches
                    && manifest_matches
                    && src_path_matches
                    && actual_key.name == expected.name
                    && actual_key.kinds == expected.kinds;
                let features_match = match (&expected.features, &actual_feats) {
                    (Some(exp), Some(act)) => exp == act,
                    (None, _) => true,
                    (Some(_), None) => false,
                };
                if target_matches && features_match {
                    matched_target_base = true;
                    if let Some(profile) = actual_profile {
                        matched_profiles.insert(profile);
                    }
                }
            }
            Some("compiler-message") => {
                let Some(message) = record.get("message") else {
                    continue;
                };
                let level = message
                    .get("level")
                    .and_then(Json::text)
                    .unwrap_or_default();
                if matches!(level, "error" | "error: internal compiler error" | "fatal") {
                    let detail = message
                        .get("message")
                        .and_then(Json::text)
                        .unwrap_or("compiler error during staged validation");
                    return Err(SuggestionError::ValidationFailed {
                        reason: format!("staged validation emitted compiler error: {detail}"),
                    });
                }

                let code = message.at(&["code", "code"]).and_then(Json::text);
                if matches!(code, Some("unknown_lints" | "renamed_and_removed_lints")) {
                    let text = message
                        .get("message")
                        .and_then(Json::text)
                        .unwrap_or_default();
                    if text.contains(&candidate.rule) {
                        return Err(SuggestionError::ValidationFailed {
                            reason: format!(
                                "originating rule `{}` was unrecognized during staged validation",
                                candidate.rule
                            ),
                        });
                    }
                }

                if code == Some(candidate.rule.as_str())
                    && diagnostic_hits_edited_region(
                        message,
                        &candidate.source.path,
                        &edited_lines,
                        &canonical_stage,
                        stage_root,
                    )
                {
                    return Err(SuggestionError::ValidationFailed {
                        reason: format!(
                            "originating rule `{}` still fired on `{}` after staged edit",
                            candidate.rule,
                            candidate.source.path.display()
                        ),
                    });
                }
            }
            _ => {}
        }
    }

    match finished {
        None => Err(SuggestionError::ValidationInterrupted {
            reason: "validation command exited before emitting Cargo `build-finished`".to_owned(),
        }),
        Some(false) => Err(SuggestionError::ValidationFailed {
            reason: if output.stderr.trim().is_empty() {
                "staged Cargo validation reported `build-finished` with `success: false`".to_owned()
            } else {
                format!("staged Cargo validation failed: {}", output.stderr.trim())
            },
        }),
        Some(true) if !output.succeeded() => Err(SuggestionError::ValidationInterrupted {
            reason: format!(
                "validation command exited with non-zero status {:?}",
                output.status
            ),
        }),
        Some(true) => {
            let profiles_ok = expected
                .profiles
                .iter()
                .all(|req| matched_profiles.iter().any(|act| req.matches(act)));
            if !matched_target_base || !profiles_ok {
                return Err(SuggestionError::ValidationFailed {
                    reason: format!(
                        "staged validation did not compile originating target `{}` ({}, `{}`) from staged copy with matching package origin, target.src_path, features, cfg(test), and compilation profile",
                        expected.name,
                        expected.kinds.join("+"),
                        expected_src_rel.display()
                    ),
                });
            }
            Ok(())
        }
    }
}

fn edited_line_range(candidate: &SuggestionCandidate, proposed_source: &str) -> Range<usize> {
    let mut delta: isize = 0;
    let mut min_line = usize::MAX;
    let mut max_line = 0usize;

    for item in &candidate.replacements {
        let start = (item.byte_start as isize + delta).max(0) as usize;
        let end = start + item.replacement.len();
        let line_start = line_number_at_byte(proposed_source, start);
        let line_end = line_number_at_byte(proposed_source, end);
        min_line = min_line.min(line_start);
        max_line = max_line.max(line_end);
        delta += item.replacement.len() as isize - (item.byte_end - item.byte_start) as isize;
    }

    if min_line == usize::MAX {
        1..2
    } else {
        min_line..(max_line + 1)
    }
}

fn line_number_at_byte(text: &str, byte_offset: usize) -> usize {
    let clamped = byte_offset.min(text.len());
    text.as_bytes()[..clamped]
        .iter()
        .filter(|&&byte| byte == b'\n')
        .count()
        + 1
}

fn diagnostic_hits_edited_region(
    message: &Json,
    expected_rel: &Path,
    edited_lines: &Range<usize>,
    canonical_stage: &Path,
    stage_root: &Path,
) -> bool {
    let spans = message.get("spans").map(Json::items).unwrap_or_default();
    for span in spans {
        let Some(file_name) = span.get("file_name").and_then(Json::text) else {
            continue;
        };
        let normalized = normalize_path_with_roots(file_name, &[canonical_stage], stage_root);
        if normalized != expected_rel {
            continue;
        }
        let line_start = span
            .get("line_start")
            .and_then(Json::usize_number)
            .unwrap_or(1);
        let line_end = span
            .get("line_end")
            .and_then(Json::usize_number)
            .unwrap_or(line_start);
        if line_start < edited_lines.end && line_end >= edited_lines.start {
            return true;
        }
    }
    false
}
