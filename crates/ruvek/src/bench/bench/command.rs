// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Command-backed benchmark workload shared by library consumers and the `ruvek bench` CLI.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use super::model::{
    BenchError, InterruptHandle, Phase, ValidationMismatch, ValidationOutcome, Variant,
};
use super::runner::Workload;

const POLL_INTERVAL: Duration = Duration::from_millis(10);
const REAP_GRACE_TIMEOUT: Duration = Duration::from_secs(2);

/// Executable program and literal arguments for a setup, workload, or teardown step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandSpec {
    program: PathBuf,
    args: Vec<OsString>,
}

impl CommandSpec {
    /// Creates a command specification for `program` with no arguments.
    #[must_use]
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
        }
    }

    /// Appends literal arguments passed verbatim without shell interpretation.
    #[must_use]
    pub fn with_args<I>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = OsString>,
    {
        self.args.extend(args);
        self
    }

    /// Executable path or name.
    #[must_use]
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Verbatim arguments passed to the executable.
    #[must_use]
    pub fn args(&self) -> &[OsString] {
        &self.args
    }
}

/// Process-backed [`Workload`] executing consumer-supplied commands for control, candidate,
/// optional setup, and optional teardown, validating stdout output lines for equivalence.
#[derive(Clone, Debug)]
pub struct CommandWorkload {
    control: CommandSpec,
    candidate: CommandSpec,
    setup: Option<CommandSpec>,
    teardown: Option<CommandSpec>,
    working_dir: Option<PathBuf>,
    interrupt: Option<InterruptHandle>,
    command_timeout: Option<Duration>,
}

impl CommandWorkload {
    /// Creates a workload comparing `control` against `candidate`.
    #[must_use]
    pub const fn new(control: CommandSpec, candidate: CommandSpec) -> Self {
        Self {
            control,
            candidate,
            setup: None,
            teardown: None,
            working_dir: None,
            interrupt: None,
            command_timeout: None,
        }
    }

    /// Configures an optional setup command executed once per variant before warmup.
    #[must_use]
    pub fn with_setup(mut self, setup: CommandSpec) -> Self {
        self.setup = Some(setup);
        self
    }

    /// Configures an optional teardown command executed for every initialized variant.
    #[must_use]
    pub fn with_teardown(mut self, teardown: CommandSpec) -> Self {
        self.teardown = Some(teardown);
        self
    }

    /// Configures an explicit working directory for spawned commands.
    #[must_use]
    pub fn with_working_dir(mut self, working_dir: impl Into<PathBuf>) -> Self {
        self.working_dir = Some(working_dir.into());
        self
    }

    /// Attaches a cooperative interruption handle so blocked child processes are terminated
    /// and reaped promptly when interruption is requested.
    #[must_use]
    pub fn with_interrupt(mut self, interrupt: InterruptHandle) -> Self {
        self.interrupt = Some(interrupt);
        self
    }

    /// Configures a per-invocation deadline after which a blocked child process is killed
    /// and reaped.
    #[must_use]
    pub const fn with_command_timeout(mut self, timeout: Duration) -> Self {
        self.command_timeout = Some(timeout);
        self
    }

    fn execute(
        &self,
        spec: &CommandSpec,
        variant: Variant,
        phase: Phase,
    ) -> Result<Vec<String>, BenchError> {
        let mut command = Command::new(&spec.program);
        command
            .args(&spec.args)
            .env("RUVEK_BENCH_VARIANT", variant.as_str())
            .env("RUVEK_BENCH_PHASE", phase.as_str())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(dir) = &self.working_dir {
            command.current_dir(dir);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let mut child = command.spawn().map_err(|error| {
            phase_error(
                phase,
                format!("failed to spawn `{}`: {error}", spec.program.display()),
            )
        })?;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let stdout_thread = thread::spawn(move || read_pipe(stdout_pipe));
        let stderr_thread = thread::spawn(move || read_pipe(stderr_pipe));

        let started = Instant::now();
        let cancel_on_interrupt = !matches!(phase, Phase::Teardown);

        let status: ExitStatus = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {}
                Err(error) => {
                    terminate_and_reap(&mut child);
                    let _ = stdout_thread.join();
                    let _ = stderr_thread.join();
                    return Err(phase_error(
                        phase,
                        format!(
                            "failed while waiting for `{}`: {error}",
                            spec.program.display()
                        ),
                    ));
                }
            }

            if cancel_on_interrupt
                && self
                    .interrupt
                    .as_ref()
                    .is_some_and(InterruptHandle::is_interrupted)
            {
                let reaped = terminate_and_reap(&mut child);
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                return Err(phase_error(
                    phase,
                    if reaped {
                        format!(
                            "`{}` cancelled on interruption and reaped",
                            spec.program.display()
                        )
                    } else {
                        format!(
                            "`{}` cancelled on interruption (reap timed out)",
                            spec.program.display()
                        )
                    },
                ));
            }

            if let Some(limit) = self.command_timeout
                && started.elapsed() >= limit
            {
                let reaped = terminate_and_reap(&mut child);
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                return Err(phase_error(
                    phase,
                    if reaped {
                        format!(
                            "`{}` timed out after {} ms and was reaped",
                            spec.program.display(),
                            limit.as_millis()
                        )
                    } else {
                        format!(
                            "`{}` timed out after {} ms (reap timed out)",
                            spec.program.display(),
                            limit.as_millis()
                        )
                    },
                ));
            }

            thread::sleep(POLL_INTERVAL);
        };

        let stdout_bytes = stdout_thread.join().unwrap_or_default();
        let stderr_bytes = stderr_thread.join().unwrap_or_default();

        if !status.success() {
            let stderr = String::from_utf8_lossy(&stderr_bytes);
            let detail = stderr.trim();
            let msg = if detail.is_empty() {
                format!("`{}` exited with {status}", spec.program.display())
            } else {
                format!(
                    "`{}` exited with {status}: {detail}",
                    spec.program.display()
                )
            };
            return Err(phase_error(phase, msg));
        }

        let stdout = String::from_utf8(stdout_bytes).map_err(|error| {
            BenchError::Execution(format!(
                "`{}` emitted non-UTF-8 stdout: {error}",
                spec.program.display()
            ))
        })?;
        Ok(stdout.lines().map(ToOwned::to_owned).collect())
    }
}

fn phase_error(phase: Phase, message: String) -> BenchError {
    match phase {
        Phase::Setup => BenchError::Setup(message),
        Phase::Teardown => BenchError::Teardown(message),
        Phase::Warmup | Phase::Measure => BenchError::Execution(message),
    }
}

fn read_pipe<R: Read>(pipe: Option<R>) -> Vec<u8> {
    let mut buf = Vec::new();
    if let Some(mut reader) = pipe {
        let _ = reader.read_to_end(&mut buf);
    }
    buf
}

fn terminate_and_reap(child: &mut Child) -> bool {
    #[cfg(unix)]
    {
        use std::ffi::c_int;

        const SIGKILL: c_int = 9;

        unsafe extern "C" {
            fn kill(pid: c_int, sig: c_int) -> c_int;
        }

        if let Ok(pid) = c_int::try_from(child.id())
            && pid > 0
        {
            // SAFETY: `child` was spawned with `process_group(0)`, so `-pid` targets only
            // this child's dedicated process group (the child and its descendants).
            unsafe {
                let _ = kill(-pid, SIGKILL);
            }
        }
    }
    let _ = child.kill();
    let deadline = Instant::now() + REAP_GRACE_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) if Instant::now() < deadline => thread::sleep(POLL_INTERVAL),
            Ok(None) | Err(_) => return false,
        }
    }
}

impl Workload for CommandWorkload {
    type State = Variant;
    type Output = Vec<String>;

    fn setup(&mut self, variant: Variant) -> Result<Self::State, BenchError> {
        if let Some(setup) = &self.setup {
            self.execute(setup, variant, Phase::Setup)?;
        }
        Ok(variant)
    }

    fn run(
        &mut self,
        variant: Variant,
        phase: Phase,
        _state: &mut Self::State,
    ) -> Result<Self::Output, BenchError> {
        let spec = match variant {
            Variant::Control => &self.control,
            Variant::Candidate => &self.candidate,
        };
        self.execute(spec, variant, phase)
    }

    fn validate(&self, control: &Self::Output, candidate: &Self::Output) -> ValidationOutcome {
        validate_line_outputs(control, candidate)
    }

    fn teardown(&mut self, variant: Variant, _state: Self::State) -> Result<(), BenchError> {
        if let Some(teardown) = &self.teardown {
            self.execute(teardown, variant, Phase::Teardown)?;
        }
        Ok(())
    }
}

/// Validates line-oriented query or command outputs, reporting any missing expected outputs
/// or unexpected candidate outputs before timing is interpreted.
#[must_use]
pub fn validate_line_outputs(control: &[String], candidate: &[String]) -> ValidationOutcome {
    if control == candidate {
        return ValidationOutcome::Equivalent;
    }

    let mut control_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for line in control {
        *control_counts.entry(line.as_str()).or_insert(0) += 1;
    }
    let mut candidate_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for line in candidate {
        *candidate_counts.entry(line.as_str()).or_insert(0) += 1;
    }

    let mut missing = Vec::new();
    for (line, &expected) in &control_counts {
        let actual = candidate_counts.get(line).copied().unwrap_or(0);
        if actual < expected {
            for _ in 0..(expected - actual) {
                missing.push((*line).to_owned());
            }
        }
    }

    let mut unexpected = Vec::new();
    for (line, &actual) in &candidate_counts {
        let expected = control_counts.get(line).copied().unwrap_or(0);
        if actual > expected {
            for _ in 0..(actual - expected) {
                unexpected.push((*line).to_owned());
            }
        }
    }

    let reason = if !missing.is_empty() && !unexpected.is_empty() {
        format!(
            "candidate output mismatch: {} missing expected output(s), {} unexpected output(s)",
            missing.len(),
            unexpected.len()
        )
    } else if !missing.is_empty() {
        format!("candidate dropped {} expected output(s)", missing.len())
    } else if !unexpected.is_empty() {
        format!(
            "candidate produced {} unexpected output(s)",
            unexpected.len()
        )
    } else {
        "candidate output order diverged from control".to_owned()
    };

    ValidationOutcome::Invalid(
        ValidationMismatch::new(reason)
            .with_missing_outputs(missing)
            .with_unexpected_outputs(unexpected),
    )
}
