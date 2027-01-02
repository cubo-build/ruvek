// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Supervised execution inside an allocated resource lease and deterministic JSON reporting.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use crate::build::process::{
    CancellationToken, DescendantState, ProcessOutcome, ProcessPolicy, TerminationReason,
    run_supervised,
};

use super::pool::{LeaseSnapshot, ResourcePool};
use super::types::{
    AllocationRequest, ErrorKind, ExecutionProof, Generation, IsolationNotice, LeaseId,
    LeaseRecovery, OwnerId, ResourceError,
};

/// Environment variable set to the lease's private disposable scratch directory.
pub const ENV_SCRATCH_DIR: &str = "RUVEK_SANDBOX_SCRATCH_DIR";
/// Environment variable set to the lease's private disposable target directory.
pub const ENV_TARGET_DIR: &str = "RUVEK_SANDBOX_TARGET_DIR";
/// Environment variable set to the lease's owner identifier.
pub const ENV_OWNER: &str = "RUVEK_SANDBOX_OWNER";
/// Environment variable set to the lease's monotonic generation.
pub const ENV_GENERATION: &str = "RUVEK_SANDBOX_GENERATION";
/// Environment variable set to the comma-separated bound loopback ports.
pub const ENV_PORTS: &str = "RUVEK_SANDBOX_PORTS";
/// Environment variable prefix for individual bound loopback ports (`RUVEK_SANDBOX_PORT_0`, ...).
pub const ENV_PORT_PREFIX: &str = "RUVEK_SANDBOX_PORT_";
/// Environment variable prefix for inherited bound listener file descriptors on Unix
/// (`RUVEK_SANDBOX_PORT_FD_0`, ...).
pub const ENV_PORT_FD_PREFIX: &str = "RUVEK_SANDBOX_PORT_FD_";
/// Environment variable recording the non-hermetic local isolation notice.
pub const ENV_ISOLATION: &str = "RUVEK_SANDBOX_ISOLATION";

/// Current JSON report schema version for `ruvek sandbox run --json`.
pub const SANDBOX_REPORT_SCHEMA_VERSION: u32 = 1;

/// High-level outcome of a sandboxed resource run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RunStatus {
    /// Resources allocated, command exited 0, descendants accounted for, resources released.
    Passed,
    /// Resources allocated, command ran and exited non-zero, descendants accounted for, resources released.
    CommandFailed,
    /// Run was cancelled or stopped by a supervision limit, descendants accounted for, resources released.
    Interrupted,
    /// Resource allocation, validation, or pre-spawn executable check failed before any child started.
    AllocationFailed,
    /// Command ended or failed after spawn without complete descendant cleanup proof.
    CleanupIncomplete,
}

impl RunStatus {
    /// Stable snake_case identifier used in JSON reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::CommandFailed => "command_failed",
            Self::Interrupted => "interrupted",
            Self::AllocationFailed => "allocation_failed",
            Self::CleanupIncomplete => "cleanup_incomplete",
        }
    }

    /// Canonical CLI exit code (`0` passed, `1` command failure, `2` allocation/interrupt/cleanup error).
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Passed => 0,
            Self::CommandFailed => 1,
            Self::Interrupted | Self::AllocationFailed | Self::CleanupIncomplete => 2,
        }
    }
}

/// Configuration for executing one command inside an owned resource lease.
#[derive(Clone, Debug)]
pub struct RunConfig {
    root: PathBuf,
    owner: String,
    port_count: usize,
    program: OsString,
    args: Vec<OsString>,
    policy: ProcessPolicy,
}

impl RunConfig {
    /// Creates a new run configuration targeting `root` with `owner` and `program`.
    #[must_use]
    pub fn new(
        root: impl Into<PathBuf>,
        owner: impl Into<String>,
        program: impl Into<OsString>,
    ) -> Self {
        Self {
            root: root.into(),
            owner: owner.into(),
            port_count: 0,
            program: program.into(),
            args: Vec::new(),
            policy: ProcessPolicy::new(),
        }
    }

    /// Sets the number of bound loopback ports reserved for the run.
    #[must_use]
    pub const fn with_ports(mut self, port_count: usize) -> Self {
        self.port_count = port_count;
        self
    }

    /// Appends command-line arguments passed to the supervised program.
    #[must_use]
    pub fn with_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    /// Overrides the process supervision policy.
    #[must_use]
    pub const fn with_policy(mut self, policy: ProcessPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Synthetic root directory for the resource pool.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Requested owner name.
    #[must_use]
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Number of requested loopback ports.
    #[must_use]
    pub const fn port_count(&self) -> usize {
        self.port_count
    }

    /// Program to execute under supervision.
    #[must_use]
    pub fn program(&self) -> &OsString {
        &self.program
    }

    /// Arguments forwarded to the program.
    #[must_use]
    pub fn args(&self) -> &[OsString] {
        &self.args
    }

    /// Process supervision policy.
    #[must_use]
    pub const fn policy(&self) -> &ProcessPolicy {
        &self.policy
    }
}

/// Complete report shared between the Rust SDK and `ruvek sandbox run --json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunReport {
    status: RunStatus,
    owner: String,
    lease_id: Option<LeaseId>,
    generation: Option<Generation>,
    isolation: IsolationNotice,
    scratch_dir: Option<PathBuf>,
    target_dir: Option<PathBuf>,
    ports: Vec<u16>,
    child_exit_code: Option<i32>,
    descendant_state: Option<DescendantState>,
    termination_reason: Option<TerminationReason>,
    released: bool,
    recovery: Option<LeaseRecovery>,
    error_kind: Option<ErrorKind>,
    error_message: Option<String>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl RunReport {
    fn from_resource_error(owner: String, error: ResourceError) -> Self {
        let kind = error.kind();
        let message = error.to_string();
        Self {
            status: RunStatus::AllocationFailed,
            owner,
            lease_id: None,
            generation: None,
            isolation: IsolationNotice::NonHermeticLocalResources,
            scratch_dir: None,
            target_dir: None,
            ports: Vec::new(),
            child_exit_code: None,
            descendant_state: None,
            termination_reason: None,
            released: false,
            recovery: None,
            error_kind: Some(kind),
            error_message: Some(message),
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
    }

    /// High-level run status.
    #[must_use]
    pub const fn status(&self) -> RunStatus {
        self.status
    }

    /// Canonical CLI exit code for this report.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        self.status.exit_code()
    }

    /// Owner name associated with the run.
    #[must_use]
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Allocated lease ID, if allocation succeeded.
    #[must_use]
    pub const fn lease_id(&self) -> Option<LeaseId> {
        self.lease_id
    }

    /// Lease generation, if allocation succeeded.
    #[must_use]
    pub const fn generation(&self) -> Option<Generation> {
        self.generation
    }

    /// Non-hermetic local isolation notice.
    #[must_use]
    pub const fn isolation(&self) -> IsolationNotice {
        self.isolation
    }

    /// Allocated private scratch directory path, if allocation succeeded.
    #[must_use]
    pub fn scratch_dir(&self) -> Option<&Path> {
        self.scratch_dir.as_deref()
    }

    /// Allocated private target directory path, if allocation succeeded.
    #[must_use]
    pub fn target_dir(&self) -> Option<&Path> {
        self.target_dir.as_deref()
    }

    /// Bound loopback ports reserved for the run.
    #[must_use]
    pub fn ports(&self) -> &[u16] {
        &self.ports
    }

    /// Child process exit code, when the process ran and exited normally.
    #[must_use]
    pub const fn child_exit_code(&self) -> Option<i32> {
        self.child_exit_code
    }

    /// Observed descendant state after supervision completed.
    #[must_use]
    pub const fn descendant_state(&self) -> Option<DescendantState> {
        self.descendant_state
    }

    /// Primary supervision termination reason, when the process ran.
    #[must_use]
    pub const fn termination_reason(&self) -> Option<TerminationReason> {
        self.termination_reason
    }

    /// Whether the allocated lease was released after descendants stopped.
    #[must_use]
    pub const fn released(&self) -> bool {
        self.released
    }

    /// Recovery handle when a lease was retained due to incomplete cleanup or post-spawn error.
    ///
    /// For [`execute_run`], this handle keeps the owning [`ResourcePool`] alive so bound
    /// loopback sockets and `lease.lock` remain held until proven collection.
    #[must_use]
    pub fn recovery(&self) -> Option<&LeaseRecovery> {
        self.recovery.as_ref()
    }

    /// Machine-readable resource error kind, when an allocation/ownership/cleanup error occurred.
    #[must_use]
    pub const fn error_kind(&self) -> Option<ErrorKind> {
        self.error_kind
    }

    /// Human-readable resource error message, if any.
    #[must_use]
    pub fn error_message(&self) -> Option<&str> {
        self.error_message.as_deref()
    }

    /// Bounded stdout captured from the supervised process.
    #[must_use]
    pub fn stdout(&self) -> &[u8] {
        &self.stdout
    }

    /// Bounded stderr captured from the supervised process.
    #[must_use]
    pub fn stderr(&self) -> &[u8] {
        &self.stderr
    }

    /// Renders a deterministic, versioned JSON representation using only `std`.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::from("{");
        let _ = write!(
            out,
            "\"schema_version\":{},\"status\":\"{}\",\"exit_code\":{},\"owner\":\"{}\"",
            SANDBOX_REPORT_SCHEMA_VERSION,
            self.status.as_str(),
            self.exit_code(),
            escape_json(&self.owner),
        );
        match self.lease_id {
            Some(id) => {
                let _ = write!(out, ",\"lease_id\":{}", id.get());
            }
            None => out.push_str(",\"lease_id\":null"),
        }
        match self.generation {
            Some(gen_val) => {
                let _ = write!(out, ",\"generation\":{}", gen_val.get());
            }
            None => out.push_str(",\"generation\":null"),
        }
        let _ = write!(out, ",\"isolation\":\"{}\"", self.isolation.as_str());
        write_opt_path(&mut out, "scratch_dir", self.scratch_dir.as_deref());
        write_opt_path(&mut out, "target_dir", self.target_dir.as_deref());
        out.push_str(",\"ports\":[");
        for (idx, port) in self.ports.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(out, "{port}");
        }
        out.push(']');
        match self.child_exit_code {
            Some(code) => {
                let _ = write!(out, ",\"child_exit_code\":{code}");
            }
            None => out.push_str(",\"child_exit_code\":null"),
        }
        match self.descendant_state {
            Some(state) => {
                let _ = write!(
                    out,
                    ",\"descendant_state\":\"{}\"",
                    descendant_state_str(state)
                );
            }
            None => out.push_str(",\"descendant_state\":null"),
        }
        match self.termination_reason {
            Some(reason) => {
                let _ = write!(
                    out,
                    ",\"termination_reason\":\"{}\"",
                    termination_reason_str(reason)
                );
            }
            None => out.push_str(",\"termination_reason\":null"),
        }
        let _ = write!(out, ",\"released\":{}", self.released);
        match self.error_kind {
            Some(kind) => {
                let _ = write!(out, ",\"error_kind\":\"{}\"", kind.as_str());
            }
            None => out.push_str(",\"error_kind\":null"),
        }
        match &self.error_message {
            Some(msg) => {
                let _ = write!(out, ",\"error_message\":\"{}\"", escape_json(msg));
            }
            None => out.push_str(",\"error_message\":null"),
        }
        out.push('}');
        out
    }
}

/// Applies a lease's private directories, ports, owner, and generation to `command`.
pub fn apply_lease_env(command: &mut Command, lease: &LeaseSnapshot) {
    command
        .env(ENV_SCRATCH_DIR, lease.scratch_dir())
        .env(ENV_TARGET_DIR, lease.target_dir())
        .env("CARGO_TARGET_DIR", lease.target_dir())
        .env(ENV_OWNER, lease.owner().as_str())
        .env(ENV_GENERATION, lease.generation().get().to_string())
        .env(ENV_ISOLATION, lease.isolation().as_str());

    #[cfg(unix)]
    {
        command.env("TMPDIR", lease.scratch_dir());
    }
    #[cfg(windows)]
    {
        command
            .env("TEMP", lease.scratch_dir())
            .env("TMP", lease.scratch_dir());
    }

    let joined = lease
        .ports()
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",");
    command.env(ENV_PORTS, joined);
    for (idx, port) in lease.ports().iter().enumerate() {
        command.env(format!("{ENV_PORT_PREFIX}{idx}"), port.to_string());
    }
}

/// Executes a command inside an existing pool under an active lease, restricting
/// listener FD inheritance strictly to this child via `pre_exec` on Unix, separating
/// proven pre-spawn executable errors from post-spawn failures, and releasing the lease
/// only after supervised descendants stop cleanly.
pub fn run_in_pool(
    pool: &ResourcePool,
    request: AllocationRequest,
    command: Command,
    policy: &ProcessPolicy,
    cancel: &CancellationToken,
) -> RunReport {
    run_in_pool_with(pool, None, request, command, policy, cancel, run_supervised)
}

pub(crate) fn run_in_pool_with<F>(
    pool: &ResourcePool,
    retained_pool: Option<Arc<ResourcePool>>,
    request: AllocationRequest,
    command: Command,
    policy: &ProcessPolicy,
    cancel: &CancellationToken,
    runner: F,
) -> RunReport
where
    F: FnOnce(Command, &ProcessPolicy, &CancellationToken) -> io::Result<ProcessOutcome>,
{
    let owner_str = request.owner().as_str().to_owned();

    // Pre-spawn check: verify the program exists (explicit path or PATH lookup) and has
    // execute permission before allocating resources or spawning any child.
    if let Err(error) = verify_program_pre_spawn(command.get_program()) {
        return RunReport::from_resource_error(owner_str, error);
    }

    let lease = match pool.allocate(request) {
        Ok(lease) => lease,
        Err(error) => return RunReport::from_resource_error(owner_str, error),
    };

    let (outcome, proof) =
        match pool.supervise_lease_with(lease.token(), command, policy, cancel, runner) {
            Ok(pair) => pair,
            Err(error) => {
                // Post-spawn or unproved failure: retain the lease, bound sockets, and
                // `lease.lock` in `pool` (and keep `retained_pool` alive in `LeaseRecovery`).
                return RunReport {
                    status: RunStatus::CleanupIncomplete,
                    owner: owner_str,
                    lease_id: Some(lease.lease_id()),
                    generation: Some(lease.generation()),
                    isolation: lease.isolation(),
                    scratch_dir: Some(lease.scratch_dir().to_path_buf()),
                    target_dir: Some(lease.target_dir().to_path_buf()),
                    ports: lease.ports().to_vec(),
                    child_exit_code: None,
                    descendant_state: Some(DescendantState::Unknown),
                    termination_reason: None,
                    released: false,
                    recovery: Some(LeaseRecovery::new(
                        lease.token().clone(),
                        lease.run_dir().to_path_buf(),
                        retained_pool,
                    )),
                    error_kind: Some(error.kind()),
                    error_message: Some(error.to_string()),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                };
            }
        };

    finalize_run(pool, retained_pool, &lease, outcome, proof)
}

#[cfg(unix)]
pub(crate) fn configure_child_only_port_inheritance(
    pool: &ResourcePool,
    lease: &LeaseSnapshot,
    command: &mut Command,
) -> Result<(), ResourceError> {
    use std::os::unix::process::CommandExt as _;

    let fds = pool.held_port_fds(lease.token())?;
    if fds.is_empty() {
        return Ok(());
    }
    for &(idx, fd) in &fds {
        command.env(format!("{ENV_PORT_FD_PREFIX}{idx}"), fd.to_string());
    }
    let raw_fds: Vec<i32> = fds.into_iter().map(|(_, fd)| fd).collect();
    // SAFETY: `pre_exec` runs strictly in the forked child before `exec`.
    // In the parent process, all listener descriptors remain `FD_CLOEXEC`, so
    // concurrent child spawns on other threads never inherit this lease's sockets.
    // Only async-signal-safe `fcntl(fd, F_SETFD, 0)` is called in the child.
    unsafe {
        command.pre_exec(move || {
            const F_SETFD: i32 = 2;
            unsafe extern "C" {
                fn fcntl(fd: i32, cmd: i32, ...) -> i32;
            }
            for &fd in &raw_fds {
                if fcntl(fd, F_SETFD, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    Ok(())
}

/// Opens a [`ResourcePool`] at `config.root()`, allocates a private lease, runs the
/// configured command under process supervision, and releases resources after descendants stop.
///
/// If the run ends in [`RunStatus::CleanupIncomplete`], the returned [`RunReport::recovery`]
/// retains the owning [`ResourcePool`] so bound loopback sockets and `lease.lock` remain held.
#[must_use]
pub fn execute_run(config: &RunConfig, cancel: &CancellationToken) -> RunReport {
    let owner_str = config.owner().to_owned();
    let owner = match OwnerId::new(owner_str.clone()) {
        Ok(owner) => owner,
        Err(error) => return RunReport::from_resource_error(owner_str, error),
    };
    let pool = match ResourcePool::open(config.root()) {
        Ok(pool) => Arc::new(pool),
        Err(error) => return RunReport::from_resource_error(owner_str, error),
    };
    let mut command = Command::new(config.program());
    command.args(config.args());
    let request = AllocationRequest::new(owner).with_ports(config.port_count());
    run_in_pool_with(
        &pool,
        Some(Arc::clone(&pool)),
        request,
        command,
        config.policy(),
        cancel,
        run_supervised,
    )
}

fn finalize_run(
    pool: &ResourcePool,
    retained_pool: Option<Arc<ResourcePool>>,
    lease: &LeaseSnapshot,
    outcome: ProcessOutcome,
    proof: ExecutionProof,
) -> RunReport {
    let release_result = pool.release_with_proof(&proof);
    let (released, release_err) = match release_result {
        Ok(_) => (true, None),
        Err(error) => (false, Some(error)),
    };

    let status = if release_err.is_some() || !proof.is_complete() {
        RunStatus::CleanupIncomplete
    } else if outcome.reason() != TerminationReason::Exited {
        RunStatus::Interrupted
    } else if outcome.exit_code() == Some(0) {
        RunStatus::Passed
    } else {
        RunStatus::CommandFailed
    };

    let (error_kind, error_message) = match release_err {
        Some(err) => (Some(err.kind()), Some(err.to_string())),
        None => (None, None),
    };
    let recovery = (!released).then(|| {
        LeaseRecovery::new(
            lease.token().clone(),
            lease.run_dir().to_path_buf(),
            retained_pool,
        )
    });

    RunReport {
        status,
        owner: lease.owner().as_str().to_owned(),
        lease_id: Some(lease.lease_id()),
        generation: Some(lease.generation()),
        isolation: lease.isolation(),
        scratch_dir: Some(lease.scratch_dir().to_path_buf()),
        target_dir: Some(lease.target_dir().to_path_buf()),
        ports: lease.ports().to_vec(),
        child_exit_code: outcome.exit_code(),
        descendant_state: Some(outcome.descendant_state()),
        termination_reason: Some(outcome.reason()),
        released,
        recovery,
        error_kind,
        error_message,
        stdout: outcome.stdout().bytes().to_vec(),
        stderr: outcome.stderr().bytes().to_vec(),
    }
}

/// Validates before allocation/spawn that `program` resolves to an existing executable
/// (via explicit path or `PATH`), distinguishing proven absence of spawn from post-spawn
/// supervision errors.
fn verify_program_pre_spawn(program: &OsStr) -> Result<(), ResourceError> {
    if program.is_empty() {
        return Err(ResourceError::SpawnFailed {
            reason: "program name is empty".to_owned(),
        });
    }
    let path = Path::new(program);
    if path.components().count() > 1 {
        return check_executable_file(path);
    }

    let Some(path_var) = env::var_os("PATH") else {
        return Err(ResourceError::SpawnFailed {
            reason: format!("program `{}` not found (PATH is unset)", path.display()),
        });
    };

    let mut saw_non_executable = None;
    for dir in env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(program);
        if candidate.is_file() {
            match check_executable_file(&candidate) {
                Ok(()) => return Ok(()),
                Err(err) => saw_non_executable = Some(err),
            }
        }
        #[cfg(windows)]
        if path.extension().is_none() {
            let pathext =
                env::var_os("PATHEXT").unwrap_or_else(|| OsString::from(".EXE;.CMD;.BAT;.COM"));
            for ext in pathext.to_string_lossy().split(';') {
                if ext.is_empty() {
                    continue;
                }
                let mut with_ext = OsString::from(program);
                with_ext.push(ext);
                let ext_candidate = dir.join(with_ext);
                if ext_candidate.is_file() {
                    return Ok(());
                }
            }
        }
    }

    if let Some(err) = saw_non_executable {
        return Err(err);
    }
    Err(ResourceError::SpawnFailed {
        reason: format!("program `{}` not found in PATH", path.display()),
    })
}

fn check_executable_file(path: &Path) -> Result<(), ResourceError> {
    let meta = fs::metadata(path).map_err(|error| ResourceError::SpawnFailed {
        reason: format!("program `{}` is unavailable: {error}", path.display()),
    })?;
    if !meta.is_file() {
        return Err(ResourceError::SpawnFailed {
            reason: format!("program `{}` is not a regular file", path.display()),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if meta.permissions().mode() & 0o111 == 0 {
            return Err(ResourceError::SpawnFailed {
                reason: format!(
                    "program `{}` is not executable (permission denied)",
                    path.display()
                ),
            });
        }
    }
    Ok(())
}

const fn descendant_state_str(state: DescendantState) -> &'static str {
    match state {
        DescendantState::AccountedFor => "accounted_for",
        DescendantState::Surviving { .. } => "surviving",
        DescendantState::Unknown => "unknown",
    }
}

const fn termination_reason_str(reason: TerminationReason) -> &'static str {
    match reason {
        TerminationReason::Exited => "exited",
        TerminationReason::TotalDeadline => "total_deadline",
        TerminationReason::IdleDeadline => "idle_deadline",
        TerminationReason::OutputLimitExceeded => "output_limit_exceeded",
        TerminationReason::Cancelled => "cancelled",
    }
}

fn write_opt_path(out: &mut String, field: &str, path: Option<&Path>) {
    match path {
        Some(path) => {
            let _ = write!(
                out,
                ",\"{field}\":\"{}\"",
                escape_json(&path.to_string_lossy())
            );
        }
        None => {
            let _ = write!(out, ",\"{field}\":null");
        }
    }
}

fn escape_json(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(escaped, "\\u{:04x}", c as u32);
            }
            c => escaped.push(c),
        }
    }
    escaped
}
