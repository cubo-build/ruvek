//! Privacy-preserving path normalization and value redaction.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Component, Path};

use crate::build::cargo::Features;

/// Normalizes a path relative to `workspace`, or redacts external paths with a
/// deterministic fingerprint so equality can be explained without exposing
/// absolute user paths.
pub(super) fn path_label(path: &Path, workspace: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(workspace) {
        return format_workspace_relative(rel);
    }
    if let Some(rel) = strip_normalized_prefix(path, workspace) {
        return rel;
    }
    let tag = path_fingerprint(path);
    format!("<external-path#{tag}>")
}

/// Returns `true` when two paths refer to the same location after normalizing
/// Windows verbatim prefixes (`\\?\` and `\\?\UNC\`).
pub(super) fn same_path(left: &Path, right: &Path) -> bool {
    if left == right {
        return true;
    }
    match (left.to_str(), right.to_str()) {
        (Some(a), Some(b)) => canonical_path_key(a) == canonical_path_key(b),
        _ => false,
    }
}

/// Returns a redacted label for a Cargo build profile. Built-in Cargo profile
/// names are kept; custom profile names are redacted to a deterministic digest.
pub(super) fn profile_label(profile: &str) -> String {
    match profile {
        "dev" | "release" | "test" | "bench" => profile.to_owned(),
        _ => format!("<custom-profile#{}>", fingerprint_bytes(profile.as_bytes())),
    }
}

/// Returns a redacted summary for feature selection without exposing private
/// feature names.
pub(super) fn features_label(features: &Features) -> String {
    if features.requested.is_empty() {
        return format!(
            "default={}, all={}, requested=0",
            features.default, features.all
        );
    }
    let mut hash = FNV_OFFSET;
    for name in &features.requested {
        hash = fnv1a_update(hash, name.as_bytes());
        hash = fnv1a_update(hash, &[0x1f]);
    }
    format!(
        "default={}, all={}, requested={} (digest #{hash:016x})",
        features.default,
        features.all,
        features.requested.len()
    )
}

/// Returns a redacted label for a target triple or custom target spec path.
pub(super) fn target_triple_label(triple: &str, workspace: &Path) -> String {
    if is_safe_triple(triple) {
        return triple.to_owned();
    }
    let path = Path::new(triple);
    if path.is_absolute()
        || looks_like_windows_absolute(triple)
        || triple.contains(['/', '\\'])
        || triple.ends_with(".json")
    {
        let resolved = if path.is_absolute() || looks_like_windows_absolute(triple) {
            path.to_path_buf()
        } else {
            workspace.join(path)
        };
        return path_label(&resolved, workspace);
    }
    format!("<redacted-target#{}>", fingerprint_bytes(triple.as_bytes()))
}

/// Formats a list of redacted target triples for mismatch reporting.
pub(super) fn targets_label(targets: &[String]) -> String {
    if targets.is_empty() {
        "host-default".to_owned()
    } else {
        targets.join(", ")
    }
}

/// Returns a redacted summary for a sequence of flags without exposing raw
/// values or embedded absolute paths.
pub(super) fn flag_summary(kind: &str, flags: &[String]) -> String {
    if flags.is_empty() {
        return format!("none ({kind})");
    }
    let mut hash = FNV_OFFSET;
    for flag in flags {
        hash = fnv1a_update(hash, flag.as_bytes());
        hash = fnv1a_update(hash, &[0x1f]);
    }
    let noun = if flags.len() == 1 { "flag" } else { "flags" };
    format!("{} {noun} ({kind}, digest #{hash:016x})", flags.len())
}

/// Returns a redacted summary for per-target rustflags without exposing raw
/// values, target specs, or embedded paths.
pub(super) fn target_rustflags_summary(flags: &BTreeMap<String, Vec<String>>) -> String {
    if flags.is_empty() {
        return "none (target-rustflags)".to_owned();
    }
    let mut hash = FNV_OFFSET;
    for (target, entries) in flags {
        hash = fnv1a_update(hash, target.as_bytes());
        hash = fnv1a_update(hash, &[0x1e]);
        for flag in entries {
            hash = fnv1a_update(hash, flag.as_bytes());
            hash = fnv1a_update(hash, &[0x1f]);
        }
    }
    let noun = if flags.len() == 1 {
        "target"
    } else {
        "targets"
    };
    format!(
        "{} {noun} (target-rustflags, digest #{hash:016x})",
        flags.len()
    )
}

/// Returns a redacted summary for wrapper configuration without exposing raw
/// absolute paths.
pub(super) fn wrapper_label(
    rustc_wrapper: Option<&str>,
    workspace_wrapper: Option<&str>,
) -> String {
    match (rustc_wrapper, workspace_wrapper) {
        (None, None) => "none".to_owned(),
        (Some(wrapper), None) => format!("rustc-wrapper={wrapper}"),
        (None, Some(wrapper)) => format!("rustc-workspace-wrapper={wrapper}"),
        (Some(first), Some(second)) => {
            format!("rustc-wrapper={first}, rustc-workspace-wrapper={second}")
        }
    }
}

/// Normalizes occurrences of `workspace` (native or Windows verbatim form)
/// inside a flag value to `<workspace>` only when they fall on path-component
/// boundaries, leaving sibling external paths (such as `-L/tmp/a-sdk` under
/// workspace `/tmp/a`) untouched.
pub(super) fn normalize_flag_value(value: &str, workspace: &Path) -> String {
    let Some(ws) = workspace.to_str() else {
        return value.to_owned();
    };
    if ws.is_empty() {
        return value.to_owned();
    }

    let mut prefixes: Vec<(String, bool)> = Vec::new();
    let is_win_raw = looks_like_windows_absolute(ws) || ws.starts_with(r"\\?\");
    push_workspace_prefix(&mut prefixes, ws, is_win_raw);

    let stripped = strip_windows_verbatim(ws);
    if stripped.as_ref() != ws {
        push_workspace_prefix(&mut prefixes, stripped.as_ref(), true);
    }
    if looks_like_windows_absolute(stripped.as_ref()) {
        let slashed = stripped.replace('\\', "/");
        push_workspace_prefix(&mut prefixes, &slashed, true);
    }
    prefixes.sort_by_key(|entry| std::cmp::Reverse(entry.0.len()));

    let mut out = value.to_owned();
    for (prefix, is_win) in &prefixes {
        out = replace_workspace_at_boundaries(&out, prefix, *is_win);
    }
    out
}

fn push_workspace_prefix(prefixes: &mut Vec<(String, bool)>, raw: &str, is_win: bool) {
    let mut trimmed = raw;
    while trimmed.len() > 1 && (trimmed.ends_with('/') || (is_win && trimmed.ends_with('\\'))) {
        if is_win && is_windows_drive_prefix(trimmed) && trimmed.len() <= 3 {
            break;
        }
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    if trimmed.is_empty() || trimmed == "/" {
        return;
    }
    let add_unique = |list: &mut Vec<(String, bool)>, candidate: String| {
        if !list.iter().any(|(existing, _)| existing == &candidate) {
            list.push((candidate, is_win));
        }
    };
    add_unique(prefixes, trimmed.to_owned());
    if is_win && is_windows_drive_prefix(trimmed) {
        let mut flipped = trimmed.as_bytes().to_vec();
        flipped[0] = if flipped[0].is_ascii_uppercase() {
            flipped[0].to_ascii_lowercase()
        } else {
            flipped[0].to_ascii_uppercase()
        };
        if let Ok(alt) = String::from_utf8(flipped) {
            add_unique(prefixes, alt);
        }
    }
}

fn replace_workspace_at_boundaries(input: &str, prefix: &str, is_win: bool) -> String {
    if prefix.is_empty() || input.len() < prefix.len() {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut copied_up_to = 0;
    let mut search_from = 0;

    while let Some(rel_idx) = input[search_from..].find(prefix) {
        let start = search_from + rel_idx;
        let end = start + prefix.len();
        if has_valid_left_boundary(input, start) && has_valid_right_boundary(input, end, is_win) {
            out.push_str(&input[copied_up_to..start]);
            out.push_str("<workspace>");
            copied_up_to = end;
            search_from = end;
        } else {
            let step = input[start..].chars().next().map_or(1, char::len_utf8);
            search_from = start + step;
        }
    }

    if copied_up_to == 0 {
        return input.to_owned();
    }
    out.push_str(&input[copied_up_to..]);
    out
}

fn has_valid_left_boundary(input: &str, start: usize) -> bool {
    if start == 0 {
        return true;
    }
    let before = &input[..start];
    let Some(prev) = before.chars().next_back() else {
        return true;
    };
    if prev == ':' {
        // Do not split a Windows drive prefix such as `C:/tmp/a` at `:`.
        let without_colon = &before[..before.len() - 1];
        if let Some(drive) = without_colon.chars().next_back()
            && drive.is_ascii_alphabetic()
        {
            let pre_drive = &without_colon[..without_colon.len() - 1];
            if pre_drive.is_empty()
                || pre_drive
                    .chars()
                    .next_back()
                    .is_some_and(|ch| !ch.is_ascii_alphanumeric())
            {
                return false;
            }
        }
        return true;
    }
    if is_flag_delimiter(prev) {
        return true;
    }
    if prev.is_ascii_alphabetic() && before.len() >= 2 {
        let dash_idx = before.len() - 2;
        if before.as_bytes()[dash_idx] == b'-' {
            if dash_idx == 0 {
                return true;
            }
            if let Some(pre_dash) = before[..dash_idx].chars().next_back()
                && is_flag_delimiter(pre_dash)
            {
                return true;
            }
        }
    }
    false
}

fn has_valid_right_boundary(input: &str, end: usize, is_win: bool) -> bool {
    let Some(next) = input[end..].chars().next() else {
        return true;
    };
    next == '/' || (is_win && next == '\\') || next == ':' || is_flag_delimiter(next)
}

fn is_flag_delimiter(ch: char) -> bool {
    matches!(ch, '=' | ',' | ';' | ' ' | '\t' | '"' | '\'')
}

/// Redacts a raw wrapper value or resolved executable path.
pub(super) fn wrapper_value_label(
    raw: &OsStr,
    resolved: Option<&Path>,
    workspace: &Path,
) -> String {
    if let Some(path) = resolved {
        if let Ok(rel) = path.strip_prefix(workspace) {
            return format_workspace_relative(rel);
        }
        if let Some(rel) = strip_normalized_prefix(path, workspace) {
            return rel;
        }
        let tag = path_fingerprint(path);
        return format!("<wrapper#{tag}>");
    }
    let tag = fingerprint_bytes(raw.as_encoded_bytes());
    format!("<wrapper#{tag}>")
}

fn path_fingerprint(path: &Path) -> String {
    if let Some(text) = path.to_str() {
        let normalized = canonical_path_key(text);
        return fingerprint_bytes(normalized.as_bytes());
    }
    fingerprint_bytes(path.as_os_str().as_encoded_bytes())
}

fn strip_normalized_prefix(path: &Path, workspace: &Path) -> Option<String> {
    let path_str = path.to_str()?;
    let ws_str = workspace.to_str()?;
    let norm_path = canonical_path_key(path_str);
    let norm_ws = canonical_path_key(ws_str);

    if norm_path == norm_ws {
        return Some("<workspace>".to_owned());
    }
    let rest = norm_path.strip_prefix(&norm_ws)?;
    let rest = rest.strip_prefix('/')?;
    if rest.is_empty() {
        Some("<workspace>".to_owned())
    } else {
        Some(format!("<workspace>/{rest}"))
    }
}

fn strip_windows_verbatim(raw: &str) -> Cow<'_, str> {
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        if rest
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"UNC\"))
        {
            return Cow::Owned(format!(r"\\{}", &rest[4..]));
        }
        if is_windows_drive_prefix(rest) {
            return Cow::Borrowed(rest);
        }
    }
    Cow::Borrowed(raw)
}

fn canonical_path_key(raw: &str) -> String {
    let stripped = strip_windows_verbatim(raw);
    if looks_like_windows_absolute(stripped.as_ref()) {
        let mut normalized = stripped.replace('\\', "/");
        if is_windows_drive_prefix(&normalized) {
            let mut bytes = normalized.into_bytes();
            bytes[0] = bytes[0].to_ascii_uppercase();
            normalized = String::from_utf8(bytes).expect("ASCII drive letter");
        }
        while normalized.len() > 3 && normalized.ends_with('/') {
            normalized.pop();
        }
        return normalized;
    }
    let mut normalized = stripped.into_owned();
    while normalized.len() > 1 && normalized.ends_with('/') {
        normalized.pop();
    }
    normalized
}

fn looks_like_windows_absolute(raw: &str) -> bool {
    is_windows_drive_prefix(raw) || raw.starts_with(r"\\")
}

fn is_windows_drive_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn format_workspace_relative(rel: &Path) -> String {
    let mut out = String::from("<workspace>");
    for component in rel.components() {
        if let Component::Normal(segment) = component {
            out.push('/');
            out.push_str(&segment.to_string_lossy());
        }
    }
    out
}

fn is_safe_triple(triple: &str) -> bool {
    !triple.is_empty()
        && triple
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

pub(super) fn fingerprint_bytes(bytes: &[u8]) -> String {
    format!("{:016x}", fnv1a_update(FNV_OFFSET, bytes))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use crate::build::cargo::Features;

    use super::{
        features_label, flag_summary, normalize_flag_value, path_label, profile_label, same_path,
        target_triple_label,
    };

    #[test]
    fn workspace_paths_normalize_and_external_paths_redact() {
        let ws = Path::new("/Users/alice/worktrees/wt-a");
        assert_eq!(path_label(ws, ws), "<workspace>");
        assert_eq!(path_label(&ws.join("target"), ws), "<workspace>/target");
        let external = path_label(Path::new("/Users/alice/shared-target"), ws);
        assert!(external.starts_with("<external-path#"));
        assert!(!external.contains("alice"));
        assert!(!external.contains("shared-target"));
    }

    #[test]
    fn windows_native_and_extended_paths_normalize_distinguish_and_redact() {
        let ws_native = Path::new(r"C:\Users\alice\worktrees\wt-a");
        let ws_verbatim = Path::new(r"\\?\C:\Users\alice\worktrees\wt-a");
        let target_verbatim = Path::new(r"\\?\C:\Users\alice\worktrees\wt-a\target");
        let ext_a_native = Path::new(r"C:\Users\alice\cache-a");
        let ext_a_verbatim = Path::new(r"\\?\C:\Users\alice\cache-a");
        let ext_b_verbatim = Path::new(r"\\?\C:\Users\alice\cache-b");
        let unc_native = Path::new(r"\\fileserver\builds\cache-a");
        let unc_verbatim = Path::new(r"\\?\UNC\fileserver\builds\cache-a");

        assert!(same_path(ws_native, ws_verbatim));
        assert!(!same_path(ext_a_verbatim, ext_b_verbatim));
        assert_eq!(path_label(ws_verbatim, ws_native), "<workspace>");
        assert_eq!(path_label(ws_native, ws_verbatim), "<workspace>");
        assert_eq!(path_label(target_verbatim, ws_native), "<workspace>/target");

        let label_a_native = path_label(ext_a_native, ws_native);
        let label_a_verbatim = path_label(ext_a_verbatim, ws_native);
        let label_b = path_label(ext_b_verbatim, ws_native);
        assert_eq!(label_a_native, label_a_verbatim);
        assert_ne!(label_a_verbatim, label_b);
        assert!(!label_a_native.contains("alice"));
        assert!(!label_a_native.contains("cache-a"));

        let label_unc_native = path_label(unc_native, ws_native);
        let label_unc_verbatim = path_label(unc_verbatim, ws_native);
        assert_eq!(label_unc_native, label_unc_verbatim);
        assert!(!label_unc_verbatim.contains("fileserver"));
    }

    #[test]
    fn custom_target_spec_paths_are_redacted() {
        let ws = Path::new("/Users/alice/wt-a");
        assert_eq!(
            target_triple_label("x86_64-unknown-linux-gnu", ws),
            "x86_64-unknown-linux-gnu"
        );
        let custom = target_triple_label("/Users/alice/specs/custom.json", ws);
        assert!(custom.starts_with("<external-path#"));
        assert!(!custom.contains("alice"));
        let win_custom = target_triple_label(r"\\?\C:\Users\alice\specs\custom.json", ws);
        assert!(win_custom.starts_with("<external-path#"));
        assert!(!win_custom.contains("alice"));
    }

    #[test]
    fn private_profile_and_features_are_redacted() {
        assert_eq!(profile_label("dev"), "dev");
        assert_eq!(profile_label("release"), "release");
        let custom_profile = profile_label("internal-customer-profile");
        assert!(custom_profile.starts_with("<custom-profile#"));
        assert!(!custom_profile.contains("internal-customer-profile"));
        assert_ne!(custom_profile, profile_label("other-private-profile"));

        let features = Features {
            requested: vec!["secret-feature-a".into(), "secret-feature-b".into()],
            all: false,
            default: true,
        };
        let label = features_label(&features);
        assert!(label.contains("requested=2"));
        assert!(!label.contains("secret-feature-a"));
        assert!(!label.contains("secret-feature-b"));
    }

    #[test]
    fn flag_summaries_never_emit_raw_values() {
        let summary = flag_summary("rustflags", &["-L/Users/alice/secret".into()]);
        assert!(summary.contains("1 flag"));
        assert!(!summary.contains("alice"));
        assert!(!summary.contains("secret"));
    }

    #[test]
    fn workspace_prefix_inside_flag_is_normalized() {
        let ws = Path::new("/Users/alice/wt-a");
        assert_eq!(
            normalize_flag_value("--remap-path-prefix=/Users/alice/wt-a=/src", ws),
            "--remap-path-prefix=<workspace>=/src"
        );
        let win_ws = Path::new(r"\\?\C:\Users\alice\wt-a");
        assert_eq!(
            normalize_flag_value(r"--remap-path-prefix=C:\Users\alice\wt-a=/src", win_ws),
            "--remap-path-prefix=<workspace>=/src"
        );
    }

    #[test]
    fn external_sibling_paths_respect_component_boundaries_and_redact_in_summaries() {
        let ws_a = Path::new("/tmp/a");
        let ws_b = Path::new("/tmp/b");

        // Distinct sibling SDK paths outside `/tmp/a` and `/tmp/b` must not collapse.
        let ext_a = normalize_flag_value("-L/tmp/a-sdk", ws_a);
        let ext_b = normalize_flag_value("-L/tmp/b-sdk", ws_b);
        assert_eq!(ext_a, "-L/tmp/a-sdk");
        assert_eq!(ext_b, "-L/tmp/b-sdk");
        assert_ne!(ext_a, ext_b);

        // Parent paths ending with `/tmp/a` or `/tmp/b` under `/var` must not collapse either.
        assert_ne!(
            normalize_flag_value("-L/var/tmp/a", ws_a),
            normalize_flag_value("-L/var/tmp/b", ws_b)
        );

        // Inverse control 1: identical external SDK across both worktrees compares equal.
        assert_eq!(
            normalize_flag_value("-L/tmp/a-sdk", ws_a),
            normalize_flag_value("-L/tmp/a-sdk", ws_b)
        );

        // Inverse control 2: child component inside each worktree normalizes to `<workspace>/sdk`.
        assert_eq!(
            normalize_flag_value("-L/tmp/a/sdk", ws_a),
            "-L<workspace>/sdk"
        );
        assert_eq!(
            normalize_flag_value("-L/tmp/a/sdk", ws_a),
            normalize_flag_value("-L/tmp/b/sdk", ws_b)
        );

        // Compound flag with sibling external prefix followed by real workspace path.
        assert_eq!(
            normalize_flag_value("--remap-path-prefix=/tmp/a-sdk=/tmp/a", ws_a),
            "--remap-path-prefix=/tmp/a-sdk=<workspace>"
        );

        // Windows verbatim/native sibling paths respect component boundaries too.
        let win_a = Path::new(r"\\?\C:\tmp\a");
        let win_b = Path::new(r"\\?\C:\tmp\b");
        assert_ne!(
            normalize_flag_value(r"-LC:\tmp\a-sdk", win_a),
            normalize_flag_value(r"-LC:\tmp\b-sdk", win_b)
        );
        assert_eq!(
            normalize_flag_value(r"-LC:\tmp\a\sdk", win_a),
            normalize_flag_value(r"-LC:\tmp\b\sdk", win_b)
        );

        // Summaries never leak the private external paths.
        let summary_a = flag_summary("rustflags", &[ext_a]);
        let summary_b = flag_summary("rustflags", &[ext_b]);
        assert_ne!(summary_a, summary_b);
        assert!(!summary_a.contains("a-sdk"));
        assert!(!summary_a.contains("/tmp"));
        assert!(!summary_b.contains("b-sdk"));
        assert!(!summary_b.contains("/tmp"));
    }
}
