// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Command-backed benchmark workload shared by library consumers and the `ruvek bench` CLI.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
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

    /// Attaches a cooperative interruption handle so blocked child processes and their
    /// descendants are terminated and reaped promptly when interruption is requested.
    #[must_use]
    pub fn with_interrupt(mut self, interrupt: InterruptHandle) -> Self {
        self.interrupt = Some(interrupt);
        self
    }

    /// Configures a per-invocation deadline after which a blocked child process tree is killed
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
        let tree = ProcessTree::attach(&child).map_err(|error| {
            let _ = child.kill();
            let _ = child.wait();
            phase_error(
                phase,
                format!(
                    "failed to attach process-tree supervisor for `{}`: {error}",
                    spec.program.display()
                ),
            )
        })?;

        let Some(stdout_pipe) = child.stdout.take() else {
            tree.terminate_and_reap(&mut child);
            return Err(phase_error(
                phase,
                format!("`{}` missing piped stdout handle", spec.program.display()),
            ));
        };
        let Some(stderr_pipe) = child.stderr.take() else {
            tree.terminate_and_reap(&mut child);
            return Err(phase_error(
                phase,
                format!("`{}` missing piped stderr handle", spec.program.display()),
            ));
        };

        let stdout_done = Arc::new(AtomicBool::new(false));
        let stderr_done = Arc::new(AtomicBool::new(false));
        let stdout_thread = spawn_pipe_reader(stdout_pipe, Arc::clone(&stdout_done));
        let stderr_thread = spawn_pipe_reader(stderr_pipe, Arc::clone(&stderr_done));

        let started = Instant::now();
        let cancel_on_interrupt = !matches!(phase, Phase::Teardown);
        let mut child_status: Option<ExitStatus> = None;

        // Supervise BOTH the child process and its stdout/stderr pipes until leader exit AND
        // both pipes reach EOF (so a descendant holding pipes open after leader exit still
        // respects interruption and command_timeout).
        let status: ExitStatus = loop {
            if child_status.is_none() {
                match child.try_wait() {
                    Ok(Some(status)) => child_status = Some(status),
                    Ok(None) => {}
                    Err(error) => {
                        let _ = terminate_tree_and_drain(
                            &tree,
                            &mut child,
                            child_status.is_some(),
                            &stdout_done,
                            &stderr_done,
                            stdout_thread,
                            stderr_thread,
                        );
                        return Err(phase_error(
                            phase,
                            format!(
                                "failed while waiting for `{}`: {error}",
                                spec.program.display()
                            ),
                        ));
                    }
                }
            }

            let pipes_done =
                stdout_done.load(Ordering::Acquire) && stderr_done.load(Ordering::Acquire);
            if let Some(status) = child_status
                && pipes_done
            {
                break status;
            }

            if cancel_on_interrupt
                && self
                    .interrupt
                    .as_ref()
                    .is_some_and(InterruptHandle::is_interrupted)
            {
                let reaped = terminate_tree_and_drain(
                    &tree,
                    &mut child,
                    child_status.is_some(),
                    &stdout_done,
                    &stderr_done,
                    stdout_thread,
                    stderr_thread,
                );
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
                let reaped = terminate_tree_and_drain(
                    &tree,
                    &mut child,
                    child_status.is_some(),
                    &stdout_done,
                    &stderr_done,
                    stdout_thread,
                    stderr_thread,
                );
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

        let stdout_bytes = collect_pipe_result(stdout_thread, "stdout", spec, phase)?;
        let stderr_bytes = collect_pipe_result(stderr_thread, "stderr", spec, phase)?;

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

pub(super) fn read_pipe_checked<R: Read>(mut reader: R) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf)?;
    Ok(buf)
}

fn spawn_pipe_reader<R: Read + Send + 'static>(
    reader: R,
    done: Arc<AtomicBool>,
) -> JoinHandle<io::Result<Vec<u8>>> {
    thread::spawn(move || {
        struct DoneGuard(Arc<AtomicBool>);
        impl Drop for DoneGuard {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let _done = DoneGuard(done);
        read_pipe_checked(reader)
    })
}

fn collect_pipe_result(
    handle: JoinHandle<io::Result<Vec<u8>>>,
    stream: &str,
    spec: &CommandSpec,
    phase: Phase,
) -> Result<Vec<u8>, BenchError> {
    match handle.join() {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(error)) => Err(phase_error(
            phase,
            format!(
                "failed to read {stream} from `{}`: {error}",
                spec.program.display()
            ),
        )),
        Err(_) => Err(phase_error(
            phase,
            format!("{stream} reader panicked for `{}`", spec.program.display()),
        )),
    }
}

fn terminate_tree_and_drain(
    tree: &ProcessTree,
    child: &mut Child,
    leader_already_reaped: bool,
    stdout_done: &AtomicBool,
    stderr_done: &AtomicBool,
    stdout_thread: JoinHandle<io::Result<Vec<u8>>>,
    stderr_thread: JoinHandle<io::Result<Vec<u8>>>,
) -> bool {
    let reaped = if leader_already_reaped {
        tree.terminate_descendants()
    } else {
        tree.terminate_and_reap(child)
    };
    let deadline = Instant::now() + REAP_GRACE_TIMEOUT;
    while !(stdout_done.load(Ordering::Acquire) && stderr_done.load(Ordering::Acquire)) {
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(POLL_INTERVAL);
    }
    let _ = stdout_thread.join();
    let _ = stderr_thread.join();
    reaped
}

#[cfg(unix)]
struct ProcessTree {
    pgid: Option<std::ffi::c_int>,
}

#[cfg(unix)]
impl ProcessTree {
    fn attach(child: &Child) -> io::Result<Self> {
        let pgid = std::ffi::c_int::try_from(child.id())
            .ok()
            .filter(|&pid| pid > 0);
        Ok(Self { pgid })
    }

    fn kill_group(&self) {
        use std::ffi::c_int;

        const SIGKILL: c_int = 9;

        unsafe extern "C" {
            fn kill(pid: c_int, sig: c_int) -> c_int;
        }

        if let Some(pgid) = self.pgid {
            // SAFETY: `child` was spawned with `process_group(0)`, so `-pgid` targets only
            // this child's dedicated process group (the leader and all its descendants).
            unsafe {
                let _ = kill(-pgid, SIGKILL);
            }
        }
    }

    fn group_alive(&self) -> bool {
        use std::ffi::c_int;

        const EPERM: i32 = 1;

        unsafe extern "C" {
            fn kill(pid: c_int, sig: c_int) -> c_int;
        }

        let Some(pgid) = self.pgid else {
            return false;
        };
        // SAFETY: signal 0 checks existence of the dedicated process group without delivering a signal.
        let rc = unsafe { kill(-pgid, 0) };
        rc == 0 || io::Error::last_os_error().raw_os_error() == Some(EPERM)
    }

    fn terminate_descendants(&self) -> bool {
        self.kill_group();
        let deadline = Instant::now() + REAP_GRACE_TIMEOUT;
        while self.group_alive() {
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(POLL_INTERVAL);
        }
        true
    }

    fn terminate_and_reap(&self, child: &mut Child) -> bool {
        self.kill_group();
        let _ = child.kill();
        let deadline = Instant::now() + REAP_GRACE_TIMEOUT;
        let mut leader_reaped = false;
        loop {
            if !leader_reaped {
                match child.try_wait() {
                    Ok(Some(_)) => leader_reaped = true,
                    Ok(None) => {}
                    Err(_) => return false,
                }
            }
            if leader_reaped && !self.group_alive() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(POLL_INTERVAL);
        }
    }
}

#[cfg(windows)]
struct ProcessTree {
    job: *mut std::ffi::c_void,
}

#[cfg(windows)]
impl ProcessTree {
    fn attach(child: &Child) -> io::Result<Self> {
        use std::ffi::c_void;
        use std::mem;
        use std::os::windows::io::AsRawHandle as _;
        use std::ptr;

        type Handle = *mut c_void;
        type Bool = i32;

        const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: u32 = 9;
        const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct IoCounters {
            read_operation_count: u64,
            write_operation_count: u64,
            other_operation_count: u64,
            read_transfer_count: u64,
            write_transfer_count: u64,
            other_transfer_count: u64,
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct JobObjectBasicLimitInformation {
            per_process_user_time_limit: i64,
            per_job_user_time_limit: i64,
            limit_flags: u32,
            minimum_working_set_size: usize,
            maximum_working_set_size: usize,
            active_process_limit: u32,
            affinity: usize,
            priority_class: u32,
            scheduling_class: u32,
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct JobObjectExtendedLimitInformation {
            basic_limit_information: JobObjectBasicLimitInformation,
            io_info: IoCounters,
            process_memory_limit: usize,
            job_memory_limit: usize,
            peak_process_memory_used: usize,
            peak_job_memory_used: usize,
        }

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CreateJobObjectW(security_attributes: *mut c_void, name: *const u16) -> Handle;
            fn SetInformationJobObject(
                job: Handle,
                info_class: u32,
                info: *const c_void,
                info_length: u32,
            ) -> Bool;
            fn AssignProcessToJobObject(job: Handle, process: Handle) -> Bool;
        }

        // SAFETY: Creating an anonymous Job Object with null security attributes and name.
        let handle = unsafe { CreateJobObjectW(ptr::null_mut(), ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let tree = Self { job: handle };

        // SAFETY: All-zero representation is valid for JOBOBJECT_EXTENDED_LIMIT_INFORMATION.
        let mut limits: JobObjectExtendedLimitInformation = unsafe { mem::zeroed() };
        limits.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let len = u32::try_from(mem::size_of::<JobObjectExtendedLimitInformation>())
            .map_err(|_| io::Error::other("job limit struct size overflow"))?;
        // SAFETY: `tree.job` is a valid Job Object handle and `limits` matches the info class.
        let ok = unsafe {
            SetInformationJobObject(
                tree.job,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                (&raw const limits).cast::<c_void>(),
                len,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Both `tree.job` and `child.as_raw_handle()` are valid live OS handles.
        let assigned = unsafe { AssignProcessToJobObject(tree.job, child.as_raw_handle()) };
        if assigned == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(tree)
    }

    fn terminate_descendants(&self) -> bool {
        use std::ffi::c_void;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn TerminateJobObject(job: *mut c_void, exit_code: u32) -> i32;
        }

        // SAFETY: `self.job` is a valid Job Object handle owned by `Self`.
        unsafe { TerminateJobObject(self.job, 1) != 0 }
    }

    fn terminate_and_reap(&self, child: &mut Child) -> bool {
        let _ = self.terminate_descendants();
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
}

#[cfg(windows)]
impl Drop for ProcessTree {
    fn drop(&mut self) {
        use std::ffi::c_void;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CloseHandle(handle: *mut c_void) -> i32;
        }

        if !self.job.is_null() {
            // SAFETY: `self.job` is a valid Job Object handle owned exclusively by `Self`.
            unsafe {
                let _ = CloseHandle(self.job);
            }
            self.job = std::ptr::null_mut();
        }
    }
}

#[cfg(not(any(unix, windows)))]
struct ProcessTree;

#[cfg(not(any(unix, windows)))]
impl ProcessTree {
    fn attach(_child: &Child) -> io::Result<Self> {
        Ok(Self)
    }

    fn terminate_descendants(&self) -> bool {
        true
    }

    fn terminate_and_reap(&self, child: &mut Child) -> bool {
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
