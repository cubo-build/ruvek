//! Privacy-preserving path normalization and value redaction.

use std::ffi::OsStr;
use std::path::{Component, Path};

/// Normalizes a path relative to `workspace`, or redacts external paths with a
/// deterministic fingerprint so equality can be explained without exposing
/// absolute user paths.
pub(super) fn path_label(path: &Path, workspace: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(workspace) {
        return format_workspace_relative(rel);
    }
    let tag = fingerprint_bytes(path.as_os_str().as_encoded_bytes());
    format!("<external-path#{tag}>")
}

/// Returns a redacted label for a target triple or custom target spec path.
pub(super) fn target_triple_label(triple: &str, workspace: &Path) -> String {
    if is_safe_triple(triple) {
        return triple.to_owned();
    }
    let path = Path::new(triple);
    if path.is_absolute() || triple.contains(['/', '\\']) || triple.ends_with(".json") {
        let resolved = if path.is_absolute() {
            path.to_path_buf()
        } else {
            workspace.join(path)
        };
        return path_label(&resolved, workspace);
    }
    format!("<redacted-target#{}>", fingerprint_bytes(triple.as_bytes()))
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

/// Normalizes any occurrence of `workspace` inside a flag value to
/// `<workspace>` so worktree-local paths inside flags compare equal.
pub(super) fn normalize_flag_value(value: &str, workspace: &Path) -> String {
    let Some(ws) = workspace.to_str() else {
        return value.to_owned();
    };
    if ws.is_empty() {
        return value.to_owned();
    }
    value.replace(ws, "<workspace>")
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
        let tag = fingerprint_bytes(path.as_os_str().as_encoded_bytes());
        return format!("<wrapper#{tag}>");
    }
    let tag = fingerprint_bytes(raw.as_encoded_bytes());
    format!("<wrapper#{tag}>")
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

    use super::{flag_summary, normalize_flag_value, path_label, target_triple_label};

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
    fn custom_target_spec_paths_are_redacted() {
        let ws = Path::new("/Users/alice/wt-a");
        assert_eq!(
            target_triple_label("x86_64-unknown-linux-gnu", ws),
            "x86_64-unknown-linux-gnu"
        );
        let custom = target_triple_label("/Users/alice/specs/custom.json", ws);
        assert!(custom.starts_with("<external-path#"));
        assert!(!custom.contains("alice"));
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
    }
}
