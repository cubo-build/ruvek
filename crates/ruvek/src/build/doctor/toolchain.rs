//! Bounded toolchain and host probe using the plan's official `rustc` launcher.
//!
//! Never executes project `RUSTC_WRAPPER` or `RUSTC_WORKSPACE_WRAPPER`.

use std::process::Command;

use crate::build::cargo::Plan;

use super::inspect::env_var;
use super::probe::{self, Limits, Outcome};
use super::{Options, UnknownReason};

const SAFE_ENV_KEYS: [&str; 10] = [
    "PATH",
    "HOME",
    "USERPROFILE",
    "RUSTUP_HOME",
    "CARGO_HOME",
    "SYSTEMROOT",
    "COMSPEC",
    "TMP",
    "TEMP",
    "TMPDIR",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ToolchainInfo {
    pub(super) channel: String,
    pub(super) release: String,
    pub(super) commit_hash: String,
    pub(super) host: String,
}

impl ToolchainInfo {
    pub(super) fn summary(&self) -> String {
        if self.commit_hash.is_empty() {
            format!("{} {}", self.channel, self.release)
        } else {
            let short = self
                .commit_hash
                .get(..9)
                .unwrap_or(self.commit_hash.as_str());
            format!("{} {} ({short})", self.channel, self.release)
        }
    }
}

pub(super) fn probe_toolchain(
    plan: &Plan,
    options: &Options,
) -> Result<ToolchainInfo, (UnknownReason, String)> {
    let rustc = plan
        .launcher()
        .with_file_name(if cfg!(windows) { "rustc.exe" } else { "rustc" });
    if !rustc.is_file() {
        return Err((
            UnknownReason::ProbeFailed,
            "rustc launcher was not found alongside the Cargo proxy".into(),
        ));
    }
    let mut command = Command::new(&rustc);
    command
        .arg(format!("+{}", plan.toolchain()))
        .arg("-vV")
        .env_clear();
    for key in SAFE_ENV_KEYS {
        if let Some(value) = env_var(plan.environment(), key) {
            command.env(key, value);
        }
    }
    run_rustc_probe(command, plan.toolchain(), options)
}

pub(super) fn run_rustc_probe(
    command: Command,
    channel: &str,
    options: &Options,
) -> Result<ToolchainInfo, (UnknownReason, String)> {
    let limits = Limits::stdout(options.probe_timeout(), options.max_probe_bytes());
    match probe::run(command, limits) {
        Outcome::Exited {
            code: Some(0),
            stdout,
            ..
        } => {
            let text = String::from_utf8_lossy(&stdout);
            parse_rustc_vv(&text, channel).ok_or_else(|| {
                (
                    UnknownReason::UnparseableOutput,
                    "rustc -vV output was missing release or host fields".into(),
                )
            })
        }
        Outcome::Exited { code, .. } => Err((
            UnknownReason::ProbeFailed,
            match code {
                Some(code) => format!("rustc -vV exited with status {code}"),
                None => "rustc -vV terminated by signal".into(),
            },
        )),
        Outcome::TimedOut => Err((
            UnknownReason::TimedOut,
            format!(
                "toolchain probe timed out after {} ms",
                options.probe_timeout().as_millis()
            ),
        )),
        Outcome::Failed => Err((
            UnknownReason::ProbeFailed,
            "toolchain probe failed to start or exceeded output cap".into(),
        )),
    }
}

pub(super) fn parse_rustc_vv(output: &str, channel: &str) -> Option<ToolchainInfo> {
    let mut release = None;
    let mut commit_hash = String::new();
    let mut host = None;

    for line in output.lines() {
        if let Some(val) = line.strip_prefix("release:") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                release = Some(trimmed.to_owned());
            }
        } else if let Some(val) = line.strip_prefix("commit-hash:") {
            commit_hash = val.trim().to_owned();
        } else if let Some(val) = line.strip_prefix("host:") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                host = Some(trimmed.to_owned());
            }
        }
    }

    Some(ToolchainInfo {
        channel: channel.to_owned(),
        release: release?,
        commit_hash,
        host: host?,
    })
}

#[cfg(test)]
mod tests {
    use super::parse_rustc_vv;

    #[test]
    fn parses_standard_rustc_vv_output() {
        let sample = "\
rustc 1.100.1 (20ddd0171 2026-11-25)
binary: rustc
commit-hash: 20ddd0171abcdef0123456789
commit-date: 2026-11-25
host: aarch64-apple-darwin
release: 1.100.1
LLVM version: 20.1.0
";
        let info = parse_rustc_vv(sample, "stable").unwrap();
        assert_eq!(info.channel, "stable");
        assert_eq!(info.release, "1.100.1");
        assert_eq!(info.commit_hash, "20ddd0171abcdef0123456789");
        assert_eq!(info.host, "aarch64-apple-darwin");
        assert_eq!(info.summary(), "stable 1.100.1 (20ddd0171)");
    }

    #[test]
    fn rejects_incomplete_rustc_vv_output() {
        assert!(parse_rustc_vv("rustc 1.100.1\n", "stable").is_none());
    }
}
