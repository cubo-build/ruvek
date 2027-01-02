// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Read-only availability probe for a compatible `rust-analyzer` binary on official stable Rust.
//!
//! Never installs toolchains or components, never falls back to nightly toolchains, never echoes
//! host paths or raw `stderr`, and does not launch or exercise a live `rust-analyzer` LSP session
//! even when a binary is present.

use std::path::PathBuf;
use std::process::Command;

/// Fixed canonical reason why `rust-analyzer` is unsupported on the official `stable` toolchain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnsupportedReason {
    /// `rustup` binary could not be invoked on this host.
    RustupUnavailable,
    /// `rust-analyzer` is not installed in the official `stable` toolchain.
    NotInstalledInStableToolchain,
    /// `rustup which` succeeded but returned an empty path.
    EmptyBinaryPath,
    /// The resolved `rust-analyzer` binary could not be executed.
    BinaryExecutionFailed,
    /// The resolved `rust-analyzer` binary exited with a non-zero status on `--version`.
    VersionCheckFailed,
}

impl UnsupportedReason {
    /// Stable, path-free canonical code (never echoes host paths or `stderr`).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::RustupUnavailable => "rustup_unavailable",
            Self::NotInstalledInStableToolchain => "not_installed_in_stable_toolchain",
            Self::EmptyBinaryPath => "empty_binary_path",
            Self::BinaryExecutionFailed => "binary_execution_failed",
            Self::VersionCheckFailed => "version_check_failed",
        }
    }
}

/// Availability status of a compatible `rust-analyzer` binary on the official stable toolchain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustAnalyzerAvailability {
    /// Compatible binary found inside the official `stable` toolchain (not exercised by this fixture).
    Available,
    /// Unavailable on the official `stable` toolchain; recorded with a fixed canonical code.
    Unsupported(UnsupportedReason),
}

impl RustAnalyzerAvailability {
    /// Renders a fixed canonical summary that never echoes host paths, `stdout`, or `stderr`.
    #[must_use]
    pub const fn sanitized_summary(self) -> &'static str {
        match self {
            Self::Available => "available (session_exercised=false)",
            Self::Unsupported(UnsupportedReason::RustupUnavailable) => {
                "unsupported (code=rustup_unavailable)"
            }
            Self::Unsupported(UnsupportedReason::NotInstalledInStableToolchain) => {
                "unsupported (code=not_installed_in_stable_toolchain)"
            }
            Self::Unsupported(UnsupportedReason::EmptyBinaryPath) => {
                "unsupported (code=empty_binary_path)"
            }
            Self::Unsupported(UnsupportedReason::BinaryExecutionFailed) => {
                "unsupported (code=binary_execution_failed)"
            }
            Self::Unsupported(UnsupportedReason::VersionCheckFailed) => {
                "unsupported (code=version_check_failed)"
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

    let binary = match classify_which_result(which_output.as_ref().ok().map(|output| {
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout),
        )
    })) {
        Ok(path) => path,
        Err(reason) => return RustAnalyzerAvailability::Unsupported(reason),
    };

    let version_ok = Command::new(&binary)
        .arg("--version")
        .output()
        .ok()
        .map(|output| output.status.success());
    classify_version_result(version_ok)
}

fn classify_which_result<S: AsRef<str>>(
    outcome: Option<(bool, S)>,
) -> Result<PathBuf, UnsupportedReason> {
    match outcome {
        None => Err(UnsupportedReason::RustupUnavailable),
        Some((false, _)) => Err(UnsupportedReason::NotInstalledInStableToolchain),
        Some((true, stdout)) => {
            let trimmed = stdout.as_ref().trim();
            if trimmed.is_empty() {
                Err(UnsupportedReason::EmptyBinaryPath)
            } else {
                Ok(PathBuf::from(trimmed))
            }
        }
    }
}

fn classify_version_result(outcome: Option<bool>) -> RustAnalyzerAvailability {
    match outcome {
        None => RustAnalyzerAvailability::Unsupported(UnsupportedReason::BinaryExecutionFailed),
        Some(false) => RustAnalyzerAvailability::Unsupported(UnsupportedReason::VersionCheckFailed),
        Some(true) => RustAnalyzerAvailability::Available,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_summaries_never_echo_paths_or_stderr() {
        let all_states = [
            RustAnalyzerAvailability::Available,
            RustAnalyzerAvailability::Unsupported(UnsupportedReason::RustupUnavailable),
            RustAnalyzerAvailability::Unsupported(UnsupportedReason::NotInstalledInStableToolchain),
            RustAnalyzerAvailability::Unsupported(UnsupportedReason::EmptyBinaryPath),
            RustAnalyzerAvailability::Unsupported(UnsupportedReason::BinaryExecutionFailed),
            RustAnalyzerAvailability::Unsupported(UnsupportedReason::VersionCheckFailed),
        ];
        for state in all_states {
            let summary = state.sanitized_summary();
            assert!(!summary.is_empty());
            assert!(!summary.contains('/'));
            assert!(!summary.contains('\\'));
            assert!(!summary.contains('\n'));
        }
        assert_eq!(
            RustAnalyzerAvailability::Available.sanitized_summary(),
            "available (session_exercised=false)"
        );
    }

    #[test]
    fn classifies_which_and_version_without_leaking_host_paths_with_spaces() {
        assert_eq!(
            classify_which_result::<&str>(None),
            Err(UnsupportedReason::RustupUnavailable)
        );
        assert_eq!(
            classify_which_result(Some((
                false,
                "path=/Users/alice/My Projects/bin/rust-analyzer"
            ))),
            Err(UnsupportedReason::NotInstalledInStableToolchain)
        );
        assert_eq!(
            classify_which_result(Some((true, "   \n"))),
            Err(UnsupportedReason::EmptyBinaryPath)
        );
        assert_eq!(
            classify_which_result(Some((true, "/Users/alice/My Projects/bin/rust-analyzer\n"))),
            Ok(PathBuf::from("/Users/alice/My Projects/bin/rust-analyzer"))
        );

        assert_eq!(
            classify_version_result(None),
            RustAnalyzerAvailability::Unsupported(UnsupportedReason::BinaryExecutionFailed)
        );
        assert_eq!(
            classify_version_result(Some(false)),
            RustAnalyzerAvailability::Unsupported(UnsupportedReason::VersionCheckFailed)
        );
        assert_eq!(
            classify_version_result(Some(true)),
            RustAnalyzerAvailability::Available
        );
    }
}
