// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Subprocess boundary for executing stable Cargo quality tools.

use std::io;
use std::path::Path;
use std::process::{Command, Stdio};

/// Captured outcome of one subprocess invocation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ToolOutput {
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl ToolOutput {
    /// Whether the subprocess exited with status code 0.
    #[must_use]
    pub const fn succeeded(&self) -> bool {
        matches!(self.status, Some(0))
    }
}

/// Execution boundary used by tool checks so subprocesses can be tested deterministically.
pub trait CommandRunner {
    /// Run `program` with `args` in working directory `dir`.
    ///
    /// # Errors
    /// Returns an I/O error if the process could not be spawned or waited on.
    fn run(&self, dir: &Path, program: &str, args: &[&str]) -> io::Result<ToolOutput>;
}

/// Standard OS process runner backed by `std::process::Command`.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsCommandRunner;

impl CommandRunner for OsCommandRunner {
    fn run(&self, dir: &Path, program: &str, args: &[&str]) -> io::Result<ToolOutput> {
        let output = Command::new(program)
            .args(args)
            .current_dir(dir)
            .stdin(Stdio::null())
            .output()?;
        Ok(ToolOutput {
            status: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

pub(crate) fn cargo_subcommand_missing(probe: &ToolOutput, subcommand: &str) -> bool {
    let stderr = &probe.stderr;
    stderr.contains(&format!("no such command: `{subcommand}`"))
        || stderr.contains(&format!("no such subcommand: `{subcommand}`"))
        || stderr.contains(&format!(
            "'cargo-{subcommand}' is not installed for the toolchain"
        ))
        || stderr.contains(&format!("component '{subcommand}' for target"))
}

pub(crate) fn probe_cargo_subcommand_output(
    root: &Path,
    subcommand: &str,
    runner: &dyn CommandRunner,
) -> Result<Option<ToolOutput>, String> {
    match runner.run(root, "cargo", &[subcommand, "--version"]) {
        Ok(output) if output.succeeded() => Ok(Some(output)),
        Ok(output) if cargo_subcommand_missing(&output, subcommand) => Ok(None),
        Ok(output) => {
            let detail = first_non_empty_line(&output.stderr).unwrap_or("unknown probe error");
            Err(format!("`cargo {subcommand} --version` failed: {detail}"))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!(
            "`cargo {subcommand} --version` could not run: {error}"
        )),
    }
}

pub(crate) fn probe_cargo_subcommand(
    root: &Path,
    subcommand: &str,
    runner: &dyn CommandRunner,
) -> Result<bool, String> {
    probe_cargo_subcommand_output(root, subcommand, runner).map(|output| output.is_some())
}

pub(crate) fn first_non_empty_line(text: &str) -> Option<&str> {
    text.lines().map(str::trim).find(|line| !line.is_empty())
}

#[cfg(test)]
pub(crate) mod fake {
    use std::cell::RefCell;
    use std::io;
    use std::path::Path;

    use super::{CommandRunner, ToolOutput};

    #[derive(Debug, Default)]
    pub(crate) struct FakeCommandRunner {
        responses: Vec<(String, Result<ToolOutput, io::ErrorKind>)>,
        pub(crate) calls: RefCell<Vec<String>>,
    }

    impl FakeCommandRunner {
        pub(crate) fn new() -> Self {
            Self::default()
        }

        pub(crate) fn output(
            mut self,
            command: &str,
            status: Option<i32>,
            stdout: &str,
            stderr: &str,
        ) -> Self {
            let output = ToolOutput {
                status,
                stdout: stdout.to_owned(),
                stderr: stderr.to_owned(),
            };
            self.responses.push((command.to_owned(), Ok(output)));
            self
        }

        pub(crate) fn respond(self, command: &str, status: i32, stdout: &str) -> Self {
            self.output(command, Some(status), stdout, "")
        }

        pub(crate) fn respond_err(self, command: &str, status: i32, stderr: &str) -> Self {
            self.output(command, Some(status), "", stderr)
        }

        pub(crate) fn signaled(self, command: &str, stdout: &str) -> Self {
            self.output(command, None, stdout, "")
        }

        pub(crate) fn fail(mut self, command: &str, kind: io::ErrorKind) -> Self {
            self.responses.push((command.to_owned(), Err(kind)));
            self
        }

        pub(crate) fn missing(self, command: &str) -> Self {
            self.fail(command, io::ErrorKind::NotFound)
        }
    }

    impl CommandRunner for FakeCommandRunner {
        fn run(&self, _: &Path, program: &str, args: &[&str]) -> io::Result<ToolOutput> {
            let command = std::iter::once(program)
                .chain(args.iter().copied())
                .collect::<Vec<_>>()
                .join(" ");
            self.calls.borrow_mut().push(command.clone());
            // Match the longest registered prefix so specific target invocations
            // take precedence over generic prefixes.
            let response = self
                .responses
                .iter()
                .filter(|(prefix, _)| {
                    command == *prefix
                        || command
                            .strip_prefix(prefix.as_str())
                            .is_some_and(|rest| rest.starts_with(' '))
                })
                .max_by_key(|(prefix, _)| prefix.len());
            match response {
                Some((_, Ok(output))) => Ok(output.clone()),
                Some((_, Err(kind))) => Err(io::Error::new(*kind, command)),
                None => Err(io::Error::new(io::ErrorKind::NotFound, command)),
            }
        }
    }
}
