// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Read-only availability probe for a compatible `rust-analyzer` binary on official stable Rust.
//!
//! Never installs toolchains or components and never falls back to nightly toolchains.

use std::path::PathBuf;
use std::process::Command;

/// Availability status of a compatible `rust-analyzer` binary on the official stable toolchain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RustAnalyzerAvailability {
    /// Compatible binary found inside the official `stable` toolchain.
    Available { binary: PathBuf, version: String },
    /// Unavailable on the official `stable` toolchain; recorded explicitly without installing.
    Unsupported { reason: String },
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
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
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
                reason: format!("unable to invoke rustup to probe stable rust-analyzer: {err}"),
            };
        }
    };

    match Command::new(&binary).arg("--version").output() {
        Ok(output) if output.status.success() => {
            let version = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            RustAnalyzerAvailability::Available { binary, version }
        }
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            RustAnalyzerAvailability::Unsupported {
                reason: format!(
                    "stable rust-analyzer binary at '{}' failed --version ({}): {stderr}",
                    binary.display(),
                    output.status
                ),
            }
        }
        Err(err) => RustAnalyzerAvailability::Unsupported {
            reason: format!(
                "failed to execute stable rust-analyzer binary at '{}': {err}",
                binary.display()
            ),
        },
    }
}
