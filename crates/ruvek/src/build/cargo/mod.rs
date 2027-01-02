//! Resolve and execute checkout-local builds through Cargo's stable commands.
//!
//! The caller supplies the Cargo subcommand and its argument boundaries. The
//! planner uses Cargo's workspace target by default and preserves explicit
//! directory selection. Planning can run Cargo discovery commands.
//! Cargo's regular config-file hierarchy selects the applicable on-disk
//! target. If that target and any command-line or environment target
//! declarations disagree, planning returns [`Error::ConflictingTarget`].
//! Flatten Cargo config includes before passing the project to the planner.

mod config;
mod directories;
mod json;
mod options;
mod toml;
#[cfg(windows)]
mod windows;

#[cfg(test)]
mod tests;

use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use crate::build::process::{
    CancellationToken, ProcessOutcome, ProcessPolicy, TerminalRecord, Transition, run_supervised,
};
use config::{Environment, Settings, executable};
use directories::{Workspace, check_target_overrides, locate_manifest, locate_manifest_supervised};
use options::CargoOptions;

const ACTIVE: &str = "RUVEK_CARGO_ACTIVE";
const DEFAULT_MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const TOOLCHAIN: &str = "stable";

/// A build operation supported by the planner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mode {
    Check,
    Test,
    Build,
}

impl Mode {
    fn command(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::Test => "test",
            Self::Build => "build",
        }
    }

    fn default_profile(self) -> &'static str {
        match self {
            Self::Test => "test",
            Self::Check | Self::Build => "dev",
        }
    }
}

/// Input shared by library callers and command-line adapters.
pub struct Request {
    directory: PathBuf,
    mode: Mode,
    args: Vec<OsString>,
}

impl Request {
    /// Starts a request from the specified working directory.
    pub fn new(directory: impl Into<PathBuf>, mode: Mode) -> Self {
        Self {
            directory: directory.into(),
            mode,
            args: Vec::new(),
        }
    }

    /// Appends arguments after the subcommand, including any `--` separator.
    pub fn args(mut self, args: impl IntoIterator<Item = impl Into<OsString>>) -> Self {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    /// Resolves the request using the current process environment.
    pub fn plan(self) -> Result<Plan, Error> {
        self.resolve(env::vars_os().collect(), env::home_dir())
    }

    pub(crate) fn plan_supervised(
        self,
        policy: &ProcessPolicy,
        cancel: &CancellationToken,
    ) -> Result<Plan, SupervisedPlanError> {
        self.resolve_supervised(env::vars_os().collect(), env::home_dir(), policy, cancel)
    }

    pub(super) fn resolve(
        self,
        environment: Environment,
        system_home: Option<PathBuf>,
    ) -> Result<Plan, Error> {
        self.resolve_with(environment, system_home, None)
            .map_err(|error| match error {
                SupervisedPlanError::Cargo(err) => err,
                SupervisedPlanError::DiscoveryFailed {
                    command,
                    status,
                    stderr,
                    ..
                } => Error::Discovery {
                    command,
                    status,
                    stderr,
                },
                SupervisedPlanError::Supervision(outcome) => Error::Supervision(outcome),
            })
    }

    fn resolve_supervised(
        self,
        environment: Environment,
        system_home: Option<PathBuf>,
        policy: &ProcessPolicy,
        cancel: &CancellationToken,
    ) -> Result<Plan, SupervisedPlanError> {
        self.resolve_with(environment, system_home, Some((policy, cancel)))
    }

    fn resolve_with(
        self,
        environment: Environment,
        system_home: Option<PathBuf>,
        supervision: Option<(&ProcessPolicy, &CancellationToken)>,
    ) -> Result<Plan, SupervisedPlanError> {
        let directory = self.directory.canonicalize().map_err(Error::from)?;
        let mode = self.mode;
        let options = CargoOptions::new(&self.args).inspect()?;
        let config = Settings::read(
            &directory,
            &environment,
            system_home.as_deref(),
            &options.config,
        )?;
        let targets = config.target_overrides(&directory, &environment, &options.targets)?;
        check_target_overrides(&targets)?;
        if options.targets.len() > 1 {
            return Err(Error::InvalidArgument("pass --target-dir only once".into()).into());
        }

        let rustup = executable(OsStr::new("rustup"), &directory, &directory, &environment)
            .ok_or_else(|| {
                Error::Configuration("put rustup on PATH to select stable Cargo".into())
            })?;
        let launcher = rustup.with_file_name(if cfg!(windows) { "cargo.exe" } else { "cargo" });
        if !launcher.is_file() {
            return Err(
                Error::Configuration("install the Cargo proxy alongside rustup".into()).into(),
            );
        }
        config.check_wrappers(&directory, &environment, &launcher)?;

        let command = || cargo_command(&launcher, &directory, &environment);
        let manifest = match options.manifest {
            Some(path) => directory.join(path).canonicalize().map_err(Error::from)?,
            None => match supervision {
                Some((policy, cancel)) => locate_manifest_supervised(command(), policy, cancel)?,
                None => locate_manifest(command())?,
            },
        };
        let workspace = match supervision {
            Some((policy, cancel)) => {
                Workspace::discover_supervised(command(), &options.metadata_args, policy, cancel)?
            }
            None => Workspace::discover(command(), &options.metadata_args)?,
        };
        let selected_target = options.targets.last().map(|&path| path.to_os_string());
        let target_directory = selected_target
            .as_deref()
            .map_or(workspace.target_dir, |path| {
                directories::path_identity(&directory.join(path))
            });
        let target_identity = directories::path_identity(&target_directory);
        let profile = if options.release {
            OsStr::new("release")
        } else {
            options
                .profile
                .or_else(|| config.profile(&environment))
                .unwrap_or_else(|| OsStr::new(mode.default_profile()))
        }
        .to_str()
        .ok_or_else(|| Error::InvalidArgument("Cargo profile names must be UTF-8".into()))?
        .to_owned();
        let features = Features {
            requested: options
                .features
                .iter()
                .map(|&feature| feature.to_owned())
                .collect(),
            all: options.all_features,
            default: !options.no_default_features,
        };
        let config_args = options
            .config
            .iter()
            .map(|&arg| arg.to_os_string())
            .collect();
        let mut arguments = vec![OsString::from(mode.command())];
        if options.manifest.is_none() {
            arguments.extend([
                OsString::from("--manifest-path"),
                manifest.as_os_str().into(),
            ]);
        }
        if options.targets.is_empty() {
            arguments.extend([
                OsString::from("--target-dir"),
                target_directory.as_os_str().into(),
            ]);
        }
        arguments.extend(self.args);
        Ok(Plan {
            directory,
            launcher,
            mode,
            manifest,
            workspace: workspace.root,
            target_directory,
            target_identity,
            selected_target,
            profile,
            features,
            arguments,
            config,
            config_args,
            environment,
            system_home,
        })
    }
}

/// Feature selection passed to Cargo for the selected packages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Features {
    /// Explicit feature names in argument order.
    pub requested: Vec<String>,
    /// Whether all features were requested.
    pub all: bool,
    /// Whether default features remain enabled.
    pub default: bool,
}

/// A resolved invocation. Environment values remain private to the child process.
pub struct Plan {
    directory: PathBuf,
    launcher: PathBuf,
    mode: Mode,
    manifest: PathBuf,
    workspace: PathBuf,
    target_directory: PathBuf,
    target_identity: PathBuf,
    selected_target: Option<OsString>,
    profile: String,
    features: Features,
    arguments: Vec<OsString>,
    config: Settings,
    config_args: Vec<OsString>,
    environment: Environment,
    system_home: Option<PathBuf>,
}

impl Plan {
    /// Directory from which Cargo will run.
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Selected Cargo operation.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Selected package or virtual workspace manifest.
    pub fn manifest(&self) -> &Path {
        &self.manifest
    }

    /// Cargo's workspace root for this checkout.
    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    /// The official Rust toolchain channel used by the launcher.
    pub fn toolchain(&self) -> &'static str {
        TOOLCHAIN
    }

    /// Selected Cargo profile name.
    pub fn profile(&self) -> &str {
        &self.profile
    }

    /// Feature selection passed to Cargo.
    pub fn features(&self) -> &Features {
        &self.features
    }

    /// Absolute directory selected for Cargo artifacts.
    pub fn target_directory(&self) -> &Path {
        &self.target_directory
    }

    /// Cargo subcommand and arguments, after the rustup toolchain selector.
    pub fn arguments(&self) -> &[OsString] {
        &self.arguments
    }

    pub(super) fn launcher(&self) -> &Path {
        &self.launcher
    }

    pub(super) fn environment(&self) -> &[(OsString, OsString)] {
        &self.environment
    }

    pub(super) fn system_home(&self) -> Option<&Path> {
        self.system_home.as_deref()
    }

    pub(super) fn config_args(&self) -> &[OsString] {
        &self.config_args
    }

    pub(super) fn target_identity(&self) -> &Path {
        &self.target_identity
    }

    /// Executes Cargo under default supervision and captures its complete process result.
    pub fn execute(&self) -> Result<Outcome, Error> {
        let policy = ProcessPolicy::new().with_max_output_bytes(DEFAULT_MAX_OUTPUT_BYTES);
        self.execute_supervised(&policy, &CancellationToken::new())
    }

    /// Executes Cargo under an explicit supervision policy and cancellation token.
    ///
    /// Returns [`Error::Supervision`] when the run is cancelled, hits a deadline or output
    /// limit, or finishes without complete descendant cleanup proof.
    pub fn execute_supervised(
        &self,
        policy: &ProcessPolicy,
        cancel: &CancellationToken,
    ) -> Result<Outcome, Error> {
        // Recheck the relevant settings and target identity before launching Cargo.
        if self.directory.canonicalize()? != self.directory {
            return Err(Error::Configuration(
                "Cargo working directory changed; resolve a new plan".into(),
            ));
        }
        let config_args: Vec<_> = self.config_args.iter().map(OsString::as_os_str).collect();
        let config = Settings::read(
            &self.directory,
            &self.environment,
            self.system_home.as_deref(),
            &config_args,
        )?;
        config.check_wrappers(&self.directory, &self.environment, &self.launcher)?;
        let target_flags: Vec<_> = self
            .selected_target
            .iter()
            .map(OsString::as_os_str)
            .collect();
        let targets = config.target_overrides(&self.directory, &self.environment, &target_flags)?;
        check_target_overrides(&targets)?;
        if config != self.config {
            return Err(Error::Configuration(
                "Cargo configuration changed; resolve a new plan".into(),
            ));
        }
        let current_target = match &self.selected_target {
            Some(path) => directories::path_identity(&self.directory.join(path)),
            None => directories::path_identity(&self.target_directory),
        };
        if !directories::same_target(&self.target_identity, &current_target) {
            return Err(Error::Configuration(
                "Cargo target directory changed; resolve a new plan".into(),
            ));
        }
        let mut command = cargo_command(&self.launcher, &self.directory, &self.environment);
        command.args(&self.arguments);
        let supervised = run_supervised(command, policy, cancel)?;
        match supervised.into_complete_exit() {
            Ok(complete) => Ok(Outcome {
                status: complete.status,
                stdout: complete.stdout,
                stderr: complete.stderr,
                terminal: complete.terminal,
                transitions: complete.transitions,
            }),
            Err(incomplete) => Err(Error::Supervision(incomplete)),
        }
    }
}

/// The completed Cargo process with verified supervisor terminal proof.
#[derive(Debug)]
pub struct Outcome {
    /// Exit status from Cargo.
    pub status: ExitStatus,
    /// Bytes written to stdout.
    pub stdout: Vec<u8>,
    /// Bytes written to stderr.
    pub stderr: Vec<u8>,
    terminal: TerminalRecord,
    transitions: Vec<Transition>,
}

impl Outcome {
    /// Compact terminal proof record produced by the process supervisor.
    pub fn terminal_record(&self) -> TerminalRecord {
        self.terminal
    }

    /// Ordered lifecycle transitions recorded by the process supervisor.
    pub fn transitions(&self) -> &[Transition] {
        &self.transitions
    }
}

/// A request, discovery, launch, or supervision failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    InvalidArgument(String),
    ConflictingTarget(String),
    WrapperRecursion(String),
    Configuration(String),
    Discovery {
        command: &'static str,
        status: ExitStatus,
        stderr: Vec<u8>,
    },
    InvalidMetadata,
    Supervision(Box<ProcessOutcome>),
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(message)
            | Self::ConflictingTarget(message)
            | Self::Configuration(message) => formatter.write_str(message),
            Self::WrapperRecursion(message) => write!(
                formatter,
                "{message}; remove the recursive compiler wrapper from Cargo config or the environment"
            ),
            Self::Discovery {
                command,
                status,
                stderr,
            } => write!(
                formatter,
                "cargo {command} failed ({status}): {}",
                String::from_utf8_lossy(stderr).trim()
            ),
            Self::InvalidMetadata => formatter.write_str("Cargo returned invalid project metadata"),
            Self::Supervision(outcome) => write!(
                formatter,
                "supervised Cargo process did not complete cleanly (reason={:?}, stdout_truncated={}, stderr_truncated={}, stdout_eof={}, stderr_eof={}, descendants={:?}, proof={:?})",
                outcome.reason(),
                outcome.stdout().truncated(),
                outcome.stderr().truncated(),
                outcome.stdout().eof_reached(),
                outcome.stderr().eof_reached(),
                outcome.descendant_state(),
                outcome.proof()
            ),
            Self::Io(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

fn cargo_command(launcher: &Path, cwd: &Path, environment: &Environment) -> Command {
    let mut command = Command::new(launcher);
    command
        .current_dir(cwd)
        .env_clear()
        .envs(environment.iter().map(|(key, value)| (key, value)))
        .env(ACTIVE, "1")
        .arg(format!("+{TOOLCHAIN}"))
        .stdin(Stdio::null());
    command
}

pub(crate) enum SupervisedPlanError {
    Cargo(Error),
    DiscoveryFailed {
        command: &'static str,
        status: ExitStatus,
        stderr: Vec<u8>,
        terminal: TerminalRecord,
    },
    Supervision(Box<ProcessOutcome>),
}

impl From<Error> for SupervisedPlanError {
    fn from(error: Error) -> Self {
        Self::Cargo(error)
    }
}

fn probe(mut command: Command, name: &'static str) -> Result<Vec<u8>, Error> {
    let output = command.output()?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(Error::Discovery {
            command: name,
            status: output.status,
            stderr: output.stderr,
        })
    }
}

fn probe_supervised(
    command: Command,
    name: &'static str,
    policy: &ProcessPolicy,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, SupervisedPlanError> {
    let supervised = run_supervised(command, policy, cancel).map_err(Error::from)?;
    match supervised.into_complete_exit() {
        Ok(complete) if complete.status.success() => Ok(complete.stdout),
        Ok(complete) => Err(SupervisedPlanError::DiscoveryFailed {
            command: name,
            status: complete.status,
            stderr: complete.stderr,
            terminal: complete.terminal,
        }),
        Err(incomplete) => Err(SupervisedPlanError::Supervision(incomplete)),
    }
}
