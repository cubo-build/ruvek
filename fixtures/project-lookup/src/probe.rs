// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Read-only availability probe for a compatible `rust-analyzer` binary on official stable Rust.
//!
//! Never installs toolchains or components, never falls back to nightly toolchains, and does not
//! launch or exercise a live `rust-analyzer` LSP session even when a binary is present.

use std::path::PathBuf;
use std::process::Command;

const MAX_SANITIZED_LEN: usize = 160;

/// Availability status of a compatible `rust-analyzer` binary on the official stable toolchain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RustAnalyzerAvailability {
    /// Compatible binary found inside the official `stable` toolchain (not exercised by this fixture).
    Available { binary: PathBuf, version: String },
    /// Unavailable on the official `stable` toolchain; recorded explicitly without installing.
    Unsupported { reason: String },
}

impl RustAnalyzerAvailability {
    /// Renders a single-line summary with host filesystem paths and control characters redacted.
    #[must_use]
    pub fn sanitized_summary(&self) -> String {
        match self {
            Self::Available { version, .. } => format!(
                "available (version={}; session_exercised=false)",
                sanitize_probe_text(version)
            ),
            Self::Unsupported { reason } => {
                format!("unsupported (reason={})", sanitize_probe_text(reason))
            }
        }
    }
}

/// Probes whether `rust-analyzer` is already available in the official `stable` Rust toolchain.
#[must_use]
pub fn probe_stable_rust_analyzer() -> RustAnalyzerAvailability {
    let which_output = Command::new("rustup")
        .args(["which", "--toolchain", "stable", "rust-analyzer"])
        .output();

    let binary = match which_output {
        Ok(output) if output.status.success() => {
            let raw = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            if raw.is_empty() {
                return RustAnalyzerAvailability::Unsupported {
                    reason: "rustup returned an empty path for stable rust-analyzer".to_owned(),
                };
            }
            PathBuf::from(raw)
        }
        Ok(output) => {
            let stderr = sanitize_probe_text(&String::from_utf8_lossy(&output.stderr));
            let detail = if stderr.is_empty() {
                format!("rustup exited with {}", output.status)
            } else {
                stderr
            };
            return RustAnalyzerAvailability::Unsupported {
                reason: format!(
                    "rust-analyzer is not installed in the official stable toolchain ({detail}); installation is prohibited by issue #79 scope"
                ),
            };
        }
        Err(err) => {
            return RustAnalyzerAvailability::Unsupported {
                reason: format!(
                    "unable to invoke rustup to probe stable rust-analyzer: {}",
                    sanitize_probe_text(&err.to_string())
                ),
            };
        }
    };

    match Command::new(&binary).arg("--version").output() {
        Ok(output) if output.status.success() => {
            let version = sanitize_probe_text(&String::from_utf8_lossy(&output.stdout));
            RustAnalyzerAvailability::Available { binary, version }
        }
        Ok(output) => {
            let stderr = sanitize_probe_text(&String::from_utf8_lossy(&output.stderr));
            let detail = if stderr.is_empty() {
                format!("exited with {}", output.status)
            } else {
                format!("exited with {}: {stderr}", output.status)
            };
            RustAnalyzerAvailability::Unsupported {
                reason: format!("stable rust-analyzer binary failed --version ({detail})"),
            }
        }
        Err(err) => RustAnalyzerAvailability::Unsupported {
            reason: format!(
                "failed to execute stable rust-analyzer binary: {}",
                sanitize_probe_text(&err.to_string())
            ),
        },
    }
}

/// Redacts host filesystem paths, collapses control characters/whitespace, and bounds output length.
#[must_use]
pub fn sanitize_probe_text(raw: &str) -> String {
    let mut sanitized_tokens = Vec::new();
    for token in raw.split_whitespace() {
        let cleaned: String = token.chars().filter(|ch| !ch.is_control()).collect();
        if cleaned.is_empty() {
            continue;
        }
        if looks_like_host_path(&cleaned) {
            sanitized_tokens.push("<redacted-path>".to_owned());
        } else {
            sanitized_tokens.push(cleaned);
        }
    }
    let joined = sanitized_tokens.join(" ");
    if joined.chars().count() <= MAX_SANITIZED_LEN {
        return joined;
    }
    let truncated: String = joined.chars().take(MAX_SANITIZED_LEN).collect();
    format!("{truncated}...")
}

fn looks_like_host_path(token: &str) -> bool {
    let trimmed = token.trim_matches(|ch: char| matches!(ch, '\'' | '"' | '(' | ')' | ',' | ';'));
    if trimmed.starts_with('/')
        || trimmed.starts_with("~/")
        || trimmed.starts_with("\\\\")
        || trimmed.contains(":\\")
        || trimmed.contains(":/")
    {
        return true;
    }
    let bytes = trimmed.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_host_paths_and_control_characters() {
        let raw = "error: '/Users/alice/.rustup/toolchains/stable/bin/rust-analyzer'\nnot found at C:\\Users\\alice\\bin";
        let sanitized = sanitize_probe_text(raw);
        assert!(!sanitized.contains("alice"));
        assert!(!sanitized.contains('\n'));
        assert!(sanitized.contains("<redacted-path>"));
    }

    #[test]
    fn available_summary_omits_binary_path_and_marks_unexercised() {
        let status = RustAnalyzerAvailability::Available {
            binary: PathBuf::from("/Users/alice/.rustup/toolchains/stable/bin/rust-analyzer"),
            version: "rust-analyzer 1.100.1".to_owned(),
        };
        let summary = status.sanitized_summary();
        assert!(!summary.contains("alice"));
        assert!(summary.contains("session_exercised=false"));
    }
}
