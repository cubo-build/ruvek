// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Windows Job Object supervision and descendant tree termination.

use std::ffi::c_void;
use std::io;
use std::mem::{self, MaybeUninit};
use std::os::windows::io::AsRawHandle as _;
use std::os::windows::process::CommandExt as _;
use std::process::{Child, Command, ExitStatus};
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use super::{
    CleanupReport, ContainmentMode, DescendantState, IncompleteReason, ProcessPolicy, SpawnError,
    TerminationProof,
};

type Handle = *mut c_void;
type Bool = i32;

const CREATE_SUSPENDED: u32 = 0x0000_0004;
const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;
const THREAD_SUSPEND_RESUME: u32 = 0x0002;
const INVALID_HANDLE_VALUE: Handle = ptr::without_provenance_mut(usize::MAX);
const JOB_OBJECT_BASIC_PROCESS_ID_LIST: u32 = 3;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: u32 = 9;
const JOB_OBJECT_LIMIT_BREAKAWAY_OK: u32 = 0x0000_0800;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
const REAP_POLL_INTERVAL: Duration = Duration::from_millis(10);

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

#[repr(C)]
struct JobObjectBasicProcessIdList {
    number_of_assigned_processes: u32,
    number_of_process_ids_in_list: u32,
    process_id_list: [usize; 1],
}

#[repr(C)]
struct ThreadEntry32 {
    dw_size: u32,
    cnt_usage: u32,
    th32_thread_id: u32,
    th32_owner_process_id: u32,
    tp_base_pri: i32,
    tp_delta_pri: i32,
    dw_flags: u32,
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
    fn TerminateJobObject(job: Handle, exit_code: u32) -> Bool;
    fn QueryInformationJobObject(
        job: Handle,
        info_class: u32,
        info: *mut c_void,
        info_length: u32,
        return_length: *mut u32,
    ) -> Bool;
    fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> Handle;
    fn Thread32First(snapshot: Handle, entry: *mut ThreadEntry32) -> Bool;
    fn Thread32Next(snapshot: Handle, entry: *mut ThreadEntry32) -> Bool;
    fn OpenThread(desired_access: u32, inherit_handle: Bool, thread_id: u32) -> Handle;
    fn ResumeThread(thread: Handle) -> u32;
    fn CloseHandle(handle: Handle) -> Bool;
}

struct JobHandle(Handle);

impl JobHandle {
    fn create(allow_breakaway: bool) -> io::Result<Self> {
        // SAFETY: Creating an anonymous Job Object with null security attributes and name.
        let handle = unsafe { CreateJobObjectW(ptr::null_mut(), ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = Self(handle);

        let mut limits: JobObjectExtendedLimitInformation =
            // SAFETY: All-zero representation is valid for JOBOBJECT_EXTENDED_LIMIT_INFORMATION.
            unsafe { mem::zeroed() };
        let mut flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if allow_breakaway {
            flags |= JOB_OBJECT_LIMIT_BREAKAWAY_OK;
        }
        limits.basic_limit_information.limit_flags = flags;

        let len = u32::try_from(mem::size_of::<JobObjectExtendedLimitInformation>())
            .map_err(|_| io::Error::other("job limit struct size overflow"))?;
        // SAFETY: `job.0` is a valid Job Object handle and `limits` matches the info class.
        let ok = unsafe {
            SetInformationJobObject(
                job.0,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                (&raw const limits).cast::<c_void>(),
                len,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    fn assign(&self, child: &Child) -> io::Result<()> {
        let process: Handle = child.as_raw_handle();
        // SAFETY: Both `self.0` (Job Object) and `process` (live Child handle) are valid handles.
        let ok = unsafe { AssignProcessToJobObject(self.0, process) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn terminate(&self) -> io::Result<()> {
        // SAFETY: `self.0` is a valid Job Object handle.
        let ok = unsafe { TerminateJobObject(self.0, 1) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn assigned_process_count(&self) -> io::Result<usize> {
        let mut list = MaybeUninit::<JobObjectBasicProcessIdList>::zeroed();
        let len = u32::try_from(mem::size_of::<JobObjectBasicProcessIdList>())
            .map_err(|_| io::Error::other("job process list size overflow"))?;
        let mut returned: u32 = 0;
        // SAFETY: `self.0` is a valid Job Object handle and `list` is sized for the query struct.
        let ok = unsafe {
            QueryInformationJobObject(
                self.0,
                JOB_OBJECT_BASIC_PROCESS_ID_LIST,
                list.as_mut_ptr().cast::<c_void>(),
                len,
                &raw mut returned,
            )
        };
        if ok == 0 {
            let error = io::Error::last_os_error();
            // ERROR_MORE_DATA (234) still populates `number_of_assigned_processes`.
            if error.raw_os_error() != Some(234) {
                return Err(error);
            }
        }
        // SAFETY: `list` was zero-initialized and populated by `QueryInformationJobObject`.
        let list = unsafe { list.assume_init() };
        Ok(list.number_of_assigned_processes as usize)
    }
}

impl Drop for JobHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is owned exclusively by `JobHandle` and closed once on drop.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

enum Containment {
    Job(JobHandle),
    Unsupported,
    SetupFailed,
}

pub(super) struct WindowsSupervisor {
    child: Child,
    containment: Containment,
}

impl WindowsSupervisor {
    pub(super) fn spawn(mut command: Command, policy: ProcessPolicy) -> Result<Self, SpawnError> {
        let isolate = policy.containment() == ContainmentMode::Isolated;
        let job = if isolate {
            JobHandle::create(policy.allow_breakaway()).ok()
        } else {
            None
        };
        let suspended = isolate && job.is_some();
        if suspended {
            command.creation_flags(CREATE_SUSPENDED);
        }
        let mut child = command.spawn().map_err(SpawnError::NotSpawned)?;
        let containment = match (policy.containment(), job) {
            (ContainmentMode::Uncontained, _) => Containment::Unsupported,
            (ContainmentMode::Isolated, Some(job)) => match job.assign(&child) {
                Ok(()) => Containment::Job(job),
                Err(_) => Containment::SetupFailed,
            },
            (ContainmentMode::Isolated, None) => Containment::SetupFailed,
        };
        if suspended && let Err(error) = resume_process_threads(child.id()) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(SpawnError::AfterSpawn(error));
        }
        Ok(Self { child, containment })
    }

    pub(super) fn is_contained(&self) -> bool {
        matches!(self.containment, Containment::Job(_))
    }

    pub(super) fn child_mut(&mut self) -> &mut Child {
        &mut self.child
    }

    pub(super) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }

    pub(super) fn verify_after_exit(
        &mut self,
        status: Option<ExitStatus>,
        grace_period: Duration,
        reap_grace: Duration,
    ) -> CleanupReport {
        match &self.containment {
            Containment::Unsupported => CleanupReport {
                status,
                descendants: DescendantState::Unknown,
                proof: TerminationProof::Incomplete {
                    reason: IncompleteReason::UnsupportedContainment,
                },
                tracked_tree: None,
            },
            Containment::SetupFailed => CleanupReport {
                status,
                descendants: DescendantState::Unknown,
                proof: TerminationProof::Incomplete {
                    reason: IncompleteReason::ContainmentSetupFailed,
                },
                tracked_tree: None,
            },
            Containment::Job(job) => match job.assigned_process_count() {
                Ok(0) => CleanupReport {
                    status,
                    descendants: DescendantState::AccountedFor,
                    proof: TerminationProof::Complete,
                    tracked_tree: None,
                },
                Ok(_) => {
                    let grace_deadline = Deadline::after(grace_period);
                    if wait_job_empty_until(job, grace_deadline) == Some(true) {
                        return CleanupReport {
                            status,
                            descendants: DescendantState::AccountedFor,
                            proof: TerminationProof::Complete,
                            tracked_tree: None,
                        };
                    }
                    let reap_deadline = Deadline::after(reap_grace);
                    let _ = job.terminate();
                    verify_job_empty_until(job, status, reap_deadline)
                }
                Err(_) => CleanupReport {
                    status,
                    descendants: DescendantState::Unknown,
                    proof: TerminationProof::Incomplete {
                        reason: IncompleteReason::InspectionFailed,
                    },
                    tracked_tree: None,
                },
            },
        }
    }

    pub(super) fn terminate_and_reap(
        &mut self,
        grace_period: Duration,
        reap_grace: Duration,
    ) -> CleanupReport {
        let grace_deadline = Deadline::after(grace_period);
        match &self.containment {
            Containment::Unsupported => {
                let mut status = wait_child_until_deadline(&mut self.child, grace_deadline);
                if status.is_none() {
                    let reap_deadline = Deadline::after(reap_grace);
                    let _ = self.child.kill();
                    status = wait_child_until_deadline(&mut self.child, reap_deadline);
                }
                CleanupReport {
                    status,
                    descendants: DescendantState::Unknown,
                    proof: TerminationProof::Incomplete {
                        reason: IncompleteReason::UnsupportedContainment,
                    },
                    tracked_tree: None,
                }
            }
            Containment::SetupFailed => {
                let mut status = wait_child_until_deadline(&mut self.child, grace_deadline);
                if status.is_none() {
                    let reap_deadline = Deadline::after(reap_grace);
                    let _ = self.child.kill();
                    status = wait_child_until_deadline(&mut self.child, reap_deadline);
                }
                CleanupReport {
                    status,
                    descendants: DescendantState::Unknown,
                    proof: TerminationProof::Incomplete {
                        reason: IncompleteReason::ContainmentSetupFailed,
                    },
                    tracked_tree: None,
                }
            }
            Containment::Job(job) => {
                // Respect the full grace window across both the direct child and any
                // assigned job descendants before escalating to `TerminateJobObject`.
                let (mut status, job_empty) =
                    wait_child_and_job_until(&mut self.child, job, grace_deadline);
                if status.is_some() && job_empty == Some(true) {
                    return CleanupReport {
                        status,
                        descendants: DescendantState::AccountedFor,
                        proof: TerminationProof::Complete,
                        tracked_tree: None,
                    };
                }

                // Share one monotonic `reap_grace` ceiling across direct-child reaping
                // and job-emptiness verification.
                let reap_deadline = Deadline::after(reap_grace);
                let _ = job.terminate();
                if status.is_none() {
                    status = wait_child_until_deadline(&mut self.child, reap_deadline);
                }
                if status.is_none() {
                    return CleanupReport {
                        status: None,
                        descendants: match job.assigned_process_count() {
                            Ok(0) => DescendantState::AccountedFor,
                            Ok(count) => DescendantState::Surviving { count },
                            Err(_) => DescendantState::Unknown,
                        },
                        proof: TerminationProof::Incomplete {
                            reason: IncompleteReason::ReapFailed,
                        },
                        tracked_tree: None,
                    };
                }
                verify_job_empty_until(job, status, reap_deadline)
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Deadline {
    started: Instant,
    budget: Duration,
}

impl Deadline {
    fn after(budget: Duration) -> Self {
        Self {
            started: Instant::now(),
            budget,
        }
    }

    fn remaining(self) -> Duration {
        self.budget.saturating_sub(self.started.elapsed())
    }
}

fn wait_child_and_job_until(
    child: &mut Child,
    job: &JobHandle,
    deadline: Deadline,
) -> (Option<ExitStatus>, Option<bool>) {
    let mut status = None;
    loop {
        if status.is_none()
            && let Ok(Some(exited)) = child.try_wait()
        {
            status = Some(exited);
        }
        let job_empty = match job.assigned_process_count() {
            Ok(0) => Some(true),
            Ok(_) => Some(false),
            Err(_) => None,
        };
        if status.is_some() && job_empty != Some(false) {
            return (status, job_empty);
        }
        let remaining = deadline.remaining();
        if remaining.is_zero() {
            if status.is_none() {
                status = child.try_wait().ok().flatten();
            }
            let final_empty = match job.assigned_process_count() {
                Ok(0) => Some(true),
                Ok(_) => Some(false),
                Err(_) => None,
            };
            return (status, final_empty);
        }
        thread::sleep(REAP_POLL_INTERVAL.min(remaining));
    }
}

fn wait_job_empty_until(job: &JobHandle, deadline: Deadline) -> Option<bool> {
    loop {
        match job.assigned_process_count() {
            Ok(0) => return Some(true),
            Ok(_) => {
                let remaining = deadline.remaining();
                if remaining.is_zero() {
                    return match job.assigned_process_count() {
                        Ok(0) => Some(true),
                        Ok(_) => Some(false),
                        Err(_) => None,
                    };
                }
                thread::sleep(REAP_POLL_INTERVAL.min(remaining));
            }
            Err(_) => return None,
        }
    }
}

fn verify_job_empty_until(
    job: &JobHandle,
    status: Option<ExitStatus>,
    deadline: Deadline,
) -> CleanupReport {
    loop {
        match job.assigned_process_count() {
            Ok(0) => {
                return CleanupReport {
                    status,
                    descendants: DescendantState::AccountedFor,
                    proof: TerminationProof::Complete,
                    tracked_tree: None,
                };
            }
            Ok(count) => {
                let remaining = deadline.remaining();
                if remaining.is_zero() {
                    return CleanupReport {
                        status,
                        descendants: DescendantState::Surviving { count },
                        proof: TerminationProof::Incomplete {
                            reason: IncompleteReason::DescendantsRemaining,
                        },
                        tracked_tree: None,
                    };
                }
                thread::sleep(REAP_POLL_INTERVAL.min(remaining));
            }
            Err(_) => {
                return CleanupReport {
                    status,
                    descendants: DescendantState::Unknown,
                    proof: TerminationProof::Incomplete {
                        reason: IncompleteReason::InspectionFailed,
                    },
                    tracked_tree: None,
                };
            }
        }
    }
}

fn wait_child_until_deadline(child: &mut Child, deadline: Deadline) -> Option<ExitStatus> {
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        let remaining = deadline.remaining();
        if remaining.is_zero() {
            return child.try_wait().ok().flatten();
        }
        thread::sleep(REAP_POLL_INTERVAL.min(remaining));
    }
}

struct SnapshotHandle(Handle);

impl Drop for SnapshotHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` is owned exclusively by `SnapshotHandle` and closed once on drop.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

fn resume_process_threads(pid: u32) -> io::Result<()> {
    // SAFETY: `CreateToolhelp32Snapshot` with `TH32CS_SNAPTHREAD` enumerates system threads.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    let snapshot = SnapshotHandle(raw);

    let entry_size = u32::try_from(mem::size_of::<ThreadEntry32>())
        .map_err(|_| io::Error::other("thread entry struct size overflow"))?;
    let mut entry = ThreadEntry32 {
        dw_size: entry_size,
        cnt_usage: 0,
        th32_thread_id: 0,
        th32_owner_process_id: 0,
        tp_base_pri: 0,
        tp_delta_pri: 0,
        dw_flags: 0,
    };

    let mut resumed = 0_usize;
    // SAFETY: `snapshot.0` is a valid snapshot handle and `entry.dw_size` is initialized.
    let mut has_entry = unsafe { Thread32First(snapshot.0, &raw mut entry) } != 0;
    while has_entry {
        if entry.th32_owner_process_id == pid {
            // SAFETY: Opening a thread owned by the freshly spawned suspended child to resume it.
            let thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32_thread_id) };
            if !thread.is_null() {
                // SAFETY: `thread` is a valid handle opened with `THREAD_SUSPEND_RESUME`.
                let prev = unsafe { ResumeThread(thread) };
                // SAFETY: `thread` is closed immediately after resuming.
                unsafe {
                    CloseHandle(thread);
                }
                if prev != u32::MAX {
                    resumed += 1;
                }
            }
        }
        entry.dw_size = entry_size;
        // SAFETY: `snapshot.0` is valid and `entry.dw_size` is reset before `Thread32Next`.
        has_entry = unsafe { Thread32Next(snapshot.0, &raw mut entry) } != 0;
    }

    if resumed == 0 {
        return Err(io::Error::other(
            "could not resume suspended child thread after job assignment",
        ));
    }
    Ok(())
}
