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
    if path
        .to_str()
        .is_some_and(|raw| looks_like_windows_absolute(raw) || is_windows_verbatim(raw))
        && let Some(rel) = strip_normalized_prefix(path, workspace)
    {
        return rel;
    }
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

/// Returns a redacted fingerprint label for a `--config` CLI argument so
/// inline overrides and private paths are never echoed in error details.
pub(super) fn cli_config_label(arg: &OsStr) -> String {
    format!("<cli-config#{}>", fingerprint_bytes(arg.as_encoded_bytes()))
}

/// Normalizes occurrences of `workspace` (native or Windows verbatim form,
/// across drive-letter case and `/` or `\` separators) inside a flag value to
/// `<workspace>` only when they fall on path-component boundaries, leaving
/// sibling external paths (such as `-L/tmp/a-sdk` under workspace `/tmp/a`)
/// untouched.
pub(super) fn normalize_flag_value(value: &str, workspace: &Path) -> String {
    let Some(ws) = workspace.to_str().filter(|s| !s.is_empty()) else {
        return value.to_owned();
    };

    if let Some(win_ws) = parse_windows_workspace(ws) {
        return replace_windows_workspace_at_boundaries(value, &win_ws);
    }

    let mut trimmed = ws;
    while trimmed.len() > 1 && trimmed.ends_with('/') {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    if trimmed.is_empty() || trimmed == "/" {
        return value.to_owned();
    }
    replace_unix_workspace_at_boundaries(value, trimmed)
}

enum WindowsRoot<'a> {
    Drive(u8),
    Unc { server: &'a str, share: &'a str },
}

struct WindowsWorkspace<'a> {
    root: WindowsRoot<'a>,
    segments: Vec<&'a str>,
}

fn parse_windows_workspace(ws: &str) -> Option<WindowsWorkspace<'_>> {
    let (is_verbatim, after_verbatim) =
        if let Some(rest) = ws.strip_prefix(r"\\?\").or_else(|| ws.strip_prefix("//?/")) {
            (true, rest)
        } else {
            (false, ws)
        };

    if is_verbatim
        && after_verbatim.len() >= 4
        && after_verbatim
            .get(..3)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("UNC"))
        && is_win_sep(after_verbatim.as_bytes()[3])
    {
        return parse_unc_workspace(&after_verbatim[4..]);
    }

    if is_windows_drive_prefix(after_verbatim) {
        let tail = &after_verbatim[2..];
        if !tail.is_empty() && !is_win_sep(tail.as_bytes()[0]) {
            return None;
        }
        let segments: Vec<&str> = tail
            .split(['\\', '/'])
            .filter(|seg| !seg.is_empty())
            .collect();
        if segments.is_empty() {
            return None;
        }
        return Some(WindowsWorkspace {
            root: WindowsRoot::Drive(after_verbatim.as_bytes()[0].to_ascii_uppercase()),
            segments,
        });
    }

    if !is_verbatim && ws.starts_with(r"\\") {
        return parse_unc_workspace(&ws[2..]);
    }

    None
}

fn parse_unc_workspace(raw: &str) -> Option<WindowsWorkspace<'_>> {
    let mut iter = raw.split(['\\', '/']).filter(|seg| !seg.is_empty());
    let server = iter.next()?;
    let share = iter.next()?;
    let segments = iter.collect();
    Some(WindowsWorkspace {
        root: WindowsRoot::Unc { server, share },
        segments,
    })
}

fn replace_windows_workspace_at_boundaries(input: &str, ws: &WindowsWorkspace<'_>) -> String {
    let mut out = String::with_capacity(input.len());
    let mut copied_up_to = 0;
    let mut cursor = 0;

    while cursor < input.len() {
        if has_valid_left_boundary(input, cursor)
            && let Some(end) = match_windows_workspace_at(input, cursor, ws)
            && has_valid_right_boundary(input, cursor, end, true)
        {
            out.push_str(&input[copied_up_to..cursor]);
            out.push_str("<workspace>");
            let tail_end = consume_windows_relative_tail(input, cursor, end, &mut out);
            copied_up_to = tail_end;
            cursor = tail_end;
            continue;
        }
        let step = input[cursor..].chars().next().map_or(1, char::len_utf8);
        cursor += step;
    }

    if copied_up_to == 0 {
        return input.to_owned();
    }
    out.push_str(&input[copied_up_to..]);
    out
}

fn match_windows_workspace_at(
    input: &str,
    start: usize,
    ws: &WindowsWorkspace<'_>,
) -> Option<usize> {
    let s = &input[start..];
    let bytes = s.as_bytes();
    let mut pos = match &ws.root {
        WindowsRoot::Drive(drive_upper) => {
            if bytes.len() >= 6
                && is_win_sep(bytes[0])
                && is_win_sep(bytes[1])
                && bytes[2] == b'?'
                && is_win_sep(bytes[3])
                && bytes[4].to_ascii_uppercase() == *drive_upper
                && bytes[5] == b':'
            {
                6
            } else if bytes.len() >= 2
                && bytes[0].to_ascii_uppercase() == *drive_upper
                && bytes[1] == b':'
            {
                2
            } else {
                return None;
            }
        }
        WindowsRoot::Unc { server, share } => {
            let unc_start = if bytes.len() >= 8
                && is_win_sep(bytes[0])
                && is_win_sep(bytes[1])
                && bytes[2] == b'?'
                && is_win_sep(bytes[3])
                && s.get(4..7)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("UNC"))
                && is_win_sep(bytes[7])
            {
                8
            } else if bytes.len() >= 2
                && ((bytes[0] == b'\\' && bytes[1] == b'\\')
                    || (bytes[0] == b'/' && bytes[1] == b'/'))
                && bytes.get(2) != Some(&b'?')
            {
                2
            } else {
                return None;
            };
            let after_server = match_ascii_case_or_exact(s, unc_start, server)?;
            let after_sep = consume_win_separators(bytes, after_server)?;
            match_ascii_case_or_exact(s, after_sep, share)?
        }
    };

    for seg in &ws.segments {
        pos = consume_win_separators(bytes, pos)?;
        pos = match_exact_segment(s, pos, seg)?;
    }

    Some(start + pos)
}

fn consume_win_separators(bytes: &[u8], mut pos: usize) -> Option<usize> {
    if !bytes.get(pos).copied().is_some_and(is_win_sep) {
        return None;
    }
    while bytes.get(pos).copied().is_some_and(is_win_sep) {
        pos += 1;
    }
    Some(pos)
}

fn match_exact_segment(s: &str, pos: usize, expected: &str) -> Option<usize> {
    let end = pos + expected.len();
    (s.get(pos..end) == Some(expected)).then_some(end)
}

fn match_ascii_case_or_exact(s: &str, pos: usize, expected: &str) -> Option<usize> {
    let end = pos + expected.len();
    let got = s.get(pos..end)?;
    (got == expected || got.eq_ignore_ascii_case(expected)).then_some(end)
}

fn consume_windows_relative_tail(input: &str, start: usize, end: usize, out: &mut String) -> usize {
    if !input.as_bytes().get(end).copied().is_some_and(is_win_sep) {
        return end;
    }
    let stop_at_eq = is_remap_path_prefix_flag(&input[..start]);
    let mut prev_was_sep = false;
    let mut consumed = 0;
    for (rel_idx, ch) in input[end..].char_indices() {
        if stop_at_eq && ch == '=' {
            return end + rel_idx;
        }
        if ch == '\\' || ch == '/' {
            if !prev_was_sep {
                out.push('/');
                prev_was_sep = true;
            }
        } else {
            out.push(ch);
            prev_was_sep = false;
        }
        consumed = rel_idx + ch.len_utf8();
    }
    end + consumed
}

fn is_win_sep(byte: u8) -> bool {
    matches!(byte, b'\\' | b'/')
}

fn replace_unix_workspace_at_boundaries(input: &str, prefix: &str) -> String {
    if prefix.is_empty() || input.len() < prefix.len() {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut copied_up_to = 0;
    let mut search_from = 0;

    while let Some(rel_idx) = input[search_from..].find(prefix) {
        let start = search_from + rel_idx;
        let end = start + prefix.len();
        if has_valid_left_boundary(input, start)
            && has_valid_right_boundary(input, start, end, false)
        {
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
    if prev == '=' {
        return true;
    }
    if prev == ',' && is_driver_comma_flag(input) {
        return true;
    }
    if prev.is_ascii_alphabetic() && before.len() >= 2 {
        let dash_idx = before.len() - 2;
        if before.as_bytes()[dash_idx] == b'-' {
            if dash_idx == 0 {
                return true;
            }
            if let Some(pre_dash) = before[..dash_idx].chars().next_back()
                && (pre_dash == '=' || (pre_dash == ',' && is_driver_comma_flag(input)))
            {
                return true;
            }
        }
    }
    false
}

fn has_valid_right_boundary(input: &str, start: usize, end: usize, is_win: bool) -> bool {
    let Some(next) = input[end..].chars().next() else {
        return true;
    };
    next == '/'
        || (is_win && next == '\\')
        || (next == '=' && is_remap_path_prefix_flag(&input[..start]))
}

fn is_remap_path_prefix_flag(before: &str) -> bool {
    before.contains("remap-path-prefix")
}

fn is_driver_comma_flag(input: &str) -> bool {
    input.starts_with("-Wl,")
        || input.starts_with("-Wa,")
        || input.starts_with("-Wp,")
        || input.contains("=-Wl,")
        || input.contains("=-Wa,")
        || input.contains("=-Wp,")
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
    if let Some(rest) = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix("//?/"))
    {
        if rest.get(..4).is_some_and(|prefix| {
            prefix.eq_ignore_ascii_case(r"UNC\") || prefix.eq_ignore_ascii_case("UNC/")
        }) {
            return Cow::Owned(format!(r"\\{}", &rest[4..]));
        }
        if is_windows_drive_prefix(rest) {
            return Cow::Borrowed(rest);
        }
    }
    Cow::Borrowed(raw)
}

fn is_windows_verbatim(raw: &str) -> bool {
    raw.starts_with(r"\\?\") || raw.starts_with("//?/")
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

        // Distinct sibling SDK paths outside `/tmp/a` and `/tmp/b` must not collapse,
        // including comma-containing directory names `-L/tmp/a,sdk` and `-L/tmp/b,sdk`.
        let ext_a = normalize_flag_value("-L/tmp/a-sdk", ws_a);
        let ext_b = normalize_flag_value("-L/tmp/b-sdk", ws_b);
        assert_eq!(ext_a, "-L/tmp/a-sdk");
        assert_eq!(ext_b, "-L/tmp/b-sdk");
        assert_ne!(ext_a, ext_b);

        let comma_a = normalize_flag_value("-L/tmp/a,sdk", ws_a);
        let comma_b = normalize_flag_value("-L/tmp/b,sdk", ws_b);
        assert_eq!(comma_a, "-L/tmp/a,sdk");
        assert_eq!(comma_b, "-L/tmp/b,sdk");
        assert_ne!(comma_a, comma_b);
        assert_eq!(
            normalize_flag_value("-L/tmp/a,sdk", ws_a),
            normalize_flag_value("-L/tmp/a,sdk", ws_b)
        );
        assert_eq!(
            normalize_flag_value("-L/tmp/a/sdk,v1", ws_a),
            "-L<workspace>/sdk,v1"
        );
        assert_eq!(
            normalize_flag_value("-L/tmp/a/sdk,v1", ws_a),
            normalize_flag_value("-L/tmp/b/sdk,v1", ws_b)
        );
        assert_ne!(
            normalize_flag_value("-L/var,/tmp/a", ws_a),
            normalize_flag_value("-L/var,/tmp/b", ws_b)
        );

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

        // Windows verbatim/native/drive-case/separator combinations:
        // `cargo metadata` yields non-verbatim `C:\tmp\a` while `canonicalize()`
        // yields `\\?\C:\tmp\a`, and flags may mix `\\?\`, drive case, `/` and `\`.
        let win_native_a = Path::new(r"C:\tmp\a");
        let win_verbatim_b = Path::new(r"\\?\c:\tmp\b");

        // Internal worktree paths normalize identically across drive case, `\\?\`, and `/` vs `\`.
        assert_eq!(
            normalize_flag_value(r"-L\\?\C:\tmp\a/sdk\lib", win_native_a),
            "-L<workspace>/sdk/lib"
        );
        assert_eq!(
            normalize_flag_value(r"-L\\?\c:\tmp\a\sdk\lib", win_native_a),
            "-L<workspace>/sdk/lib"
        );
        assert_eq!(
            normalize_flag_value("-Lc:/tmp/b/sdk/lib", win_verbatim_b),
            "-L<workspace>/sdk/lib"
        );
        assert_eq!(
            normalize_flag_value(r"-LC:\tmp/b\sdk/lib", win_verbatim_b),
            "-L<workspace>/sdk/lib"
        );
        assert_eq!(
            normalize_flag_value(
                r"--remap-path-prefix=\\?\C:\tmp\a\src=C:\virtual",
                win_native_a
            ),
            r"--remap-path-prefix=<workspace>/src=C:\virtual"
        );
        assert_eq!(
            normalize_flag_value(
                r"--remap-path-prefix=c:/tmp/b/src=C:\virtual",
                win_verbatim_b
            ),
            r"--remap-path-prefix=<workspace>/src=C:\virtual"
        );

        // UNC native vs `\\?\UNC\` internal worktree paths normalize identically too.
        let unc_native_a = Path::new(r"\\fileserver\builds\a");
        let unc_verbatim_b = Path::new(r"\\?\UNC\fileserver\builds\b");
        assert_eq!(
            normalize_flag_value(r"-L\\?\UNC\FILESERVER\builds\a/sdk\lib", unc_native_a),
            "-L<workspace>/sdk/lib"
        );
        assert_eq!(
            normalize_flag_value(r"-L\\fileserver\builds\b\sdk/lib", unc_verbatim_b),
            "-L<workspace>/sdk/lib"
        );

        // Inverse control A: different internal subpaths (`v1` vs `v2`) remain distinct.
        assert_ne!(
            normalize_flag_value(r"-L\\?\C:\tmp\a/sdk\v1", win_native_a),
            normalize_flag_value("-Lc:/tmp/b/sdk/v2", win_verbatim_b)
        );

        // Inverse control B: sibling external paths `a-sdk` and `b-sdk` never collapse
        // across any combination of `\\?\`, drive case, or `/` vs `\`.
        for flag_a in [
            r"-L\\?\C:\tmp\a-sdk",
            r"-LC:\tmp\a-sdk",
            "-Lc:/tmp/a-sdk",
            r"-L\\?\C:\tmp\a-sdk\lib",
        ] {
            assert_eq!(normalize_flag_value(flag_a, win_native_a), flag_a);
        }
        for flag_b in [
            r"-L\\?\C:\tmp\b-sdk",
            r"-LC:\tmp\b-sdk",
            "-Lc:/tmp/b-sdk",
            r"-L\\?\C:\tmp\b-sdk\lib",
        ] {
            assert_eq!(normalize_flag_value(flag_b, win_verbatim_b), flag_b);
        }
        assert_ne!(
            normalize_flag_value(r"-L\\?\C:\tmp\a-sdk", win_native_a),
            normalize_flag_value(r"-L\\?\C:\tmp\b-sdk", win_verbatim_b)
        );
        assert_ne!(
            normalize_flag_value(r"-L\\?\C:\tmp\a,sdk", win_native_a),
            normalize_flag_value("-Lc:/tmp/b,sdk", win_verbatim_b)
        );
        assert_eq!(
            normalize_flag_value(r"-L\\?\C:\tmp\a\sdk,v1\lib", win_native_a),
            normalize_flag_value("-Lc:/tmp/b/sdk,v1/lib", win_verbatim_b)
        );
        assert_ne!(
            normalize_flag_value(r"-L\\?\UNC\fileserver\builds\a-sdk", unc_native_a),
            normalize_flag_value(r"-L\\fileserver\builds\b-sdk", unc_verbatim_b)
        );

        // Summaries and CLI config labels never leak private values.
        let cli_label = super::cli_config_label(std::ffi::OsStr::new(
            "build.rustflags=[\"-L/tmp/a,sdk-secret\"]",
        ));
        assert!(cli_label.starts_with("<cli-config#"));
        assert!(!cli_label.contains("a,sdk"));
        assert!(!cli_label.contains("rustflags"));
        let summary_a = flag_summary("rustflags", &[ext_a]);
        let summary_b = flag_summary("rustflags", &[ext_b]);
        assert_ne!(summary_a, summary_b);
        assert!(!summary_a.contains("a-sdk"));
        assert!(!summary_a.contains("/tmp"));
        assert!(!summary_b.contains("b-sdk"));
        assert!(!summary_b.contains("/tmp"));
    }
}
