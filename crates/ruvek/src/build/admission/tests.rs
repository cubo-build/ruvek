// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `ruvek::build::admission`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use super::{
    AdmissionGate, AdmissionGranularity, AdmissionRequest, Budget, Error, ReleaseProofInput,
    can_release_after_supervision,
};
use crate::build::process::{
    CancellationToken, DescendantState, IncompleteReason, ProcessPolicy, TerminationProof,
};

const MIB: u64 = 1024 * 1024;

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempState {
    path: PathBuf,
}

impl TempState {
    fn new(label: &str) -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!(
            "ruvek-admission-unit-{label}-{}-{id}",
            process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempState {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn synthetic_exited_process_helper() {}

fn spawn_exited_child_pid() -> u32 {
    let exe = env::current_exe().expect("unit test binary path");
    for _ in 0..4 {
        let mut child = Command::new(&exe)
            .args([
                "--exact",
                "build::admission::tests::synthetic_exited_process_helper",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn synthetic child process");
        let pid = child.id();
        let status = child.wait().expect("reap synthetic child process");
        assert!(
            status.success(),
            "synthetic child process must exit cleanly"
        );
        if super::ownership::check_owner(pid) == super::ownership::OwnerStatus::Dead {
            return pid;
        }
    }
    panic!("could not observe confirmed-dead PID from reaped synthetic child");
}

#[test]
fn rejects_zero_budget_and_request_parameters() {
    assert!(matches!(
        Budget::new(0, 64 * MIB, 1),
        Err(Error::InvalidBudget { .. })
    ));
    assert!(matches!(
        Budget::new(2, 0, 1),
        Err(Error::InvalidBudget { .. })
    ));
    assert!(matches!(
        AdmissionRequest::new(0, 16 * MIB),
        Err(Error::InvalidRequest { .. })
    ));
    assert!(matches!(
        AdmissionRequest::new(1, 0),
        Err(Error::InvalidRequest { .. })
    ));
}

#[test]
fn rejects_parent_traversal_and_symlinked_state_dir() {
    let budget = Budget::new(2, 64 * MIB, 1).unwrap();
    let traversal = PathBuf::from("relative/../escape");
    assert!(matches!(
        AdmissionGate::open(traversal, budget),
        Err(Error::UnsafePath { .. })
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let tmp = TempState::new("symlink");
        let real = tmp.path().join("real");
        let link = tmp.path().join("link");
        fs::create_dir_all(&real).unwrap();
        symlink(&real, &link).unwrap();
        assert!(matches!(
            AdmissionGate::open(&link, budget),
            Err(Error::UnsafePath { .. })
        ));
    }
}

#[test]
fn enforces_single_shared_budget_per_state_dir() {
    let tmp = TempState::new("single-budget");
    let state_dir = tmp.path().join("state");
    let budget_a = Budget::new(2, 64 * MIB, 1).unwrap();
    let budget_b = Budget::new(4, 64 * MIB, 1).unwrap();

    let _gate_a = AdmissionGate::open(&state_dir, budget_a).unwrap();
    let _gate_a_again = AdmissionGate::open(&state_dir, budget_a).unwrap();
    assert!(matches!(
        AdmissionGate::open(&state_dir, budget_b),
        Err(Error::BudgetMismatch {
            expected_cpu: 2,
            actual_cpu: 4,
            ..
        })
    ));
}

#[test]
fn checked_addition_blocks_overflow_at_max_budget() {
    let tmp = TempState::new("max-budget");
    let budget = Budget::new(u32::MAX, u64::MAX, 0).unwrap();
    let gate = AdmissionGate::open(tmp.path().join("state"), budget).unwrap();

    let full = AdmissionRequest::new(u32::MAX, u64::MAX).unwrap();
    let holder = gate.try_acquire(full).unwrap().expect("full max fits");

    let one_more = AdmissionRequest::new(1, 1).unwrap();
    assert!(
        gate.try_acquire(one_more).unwrap().is_none(),
        "overflowing u32::MAX / u64::MAX must never admit"
    );

    holder.release().unwrap();
}

#[test]
fn request_above_cpu_or_memory_capacity_fails_explicitly() {
    let tmp = TempState::new("over-capacity");
    let budget = Budget::new(2, 64 * MIB, 2).unwrap();
    let gate = AdmissionGate::open(tmp.path().join("state"), budget).unwrap();
    let cancel = CancellationToken::new();

    let too_much_cpu = AdmissionRequest::new(3, 16 * MIB).unwrap();
    assert!(matches!(
        gate.acquire(too_much_cpu, &cancel),
        Err(Error::ExceedsCapacity {
            requested_cpu: 3,
            max_cpu: 2,
            ..
        })
    ));

    let too_much_mem = AdmissionRequest::new(1, 65 * MIB).unwrap();
    assert!(matches!(
        gate.acquire(too_much_mem, &cancel),
        Err(Error::ExceedsCapacity {
            requested_memory,
            max_memory,
            ..
        }) if requested_memory == 65 * MIB && max_memory == 64 * MIB
    ));

    let snap = gate.snapshot().unwrap();
    assert_eq!(snap.active_holders(), 0);
    assert_eq!(snap.queued_waiters(), 0);
    assert_eq!(snap.granularity(), AdmissionGranularity::CommandInvocation);
}

#[test]
fn unlocked_holder_with_live_owner_pid_is_not_reclaimed() {
    let tmp = TempState::new("live-owner-fail-closed");
    let state_dir = tmp.path().join("state");
    let budget = Budget::new(2, 64 * MIB, 0).unwrap();
    let gate = AdmissionGate::open(&state_dir, budget).unwrap();

    // Synthesize an unlocked holder file whose recorded PID is our own live process.
    let holders = gate.store.root().join("holders");
    let meta = holders.join("00000000000000000001.meta");
    let lock = holders.join("00000000000000000001.lock");
    fs::write(
        &meta,
        format!(
            "version=1\nid=1\npid={}\npgid=0\ntree_isolated=0\ncpu=2\nmemory={}\nlaunch_state=idle\nchild_pid=0\nchild_pgid=0\n",
            process::id(),
            64 * MIB
        ),
    )
    .unwrap();
    fs::write(&lock, b"").unwrap();

    let report = gate.reclaim_stale().unwrap();
    assert_eq!(report.reclaimed_holders(), 0);
    assert_eq!(report.unresolved_holders(), 1);
    assert!(meta.exists(), "live owner holder metadata must remain");

    // Because ownership is unresolved, the gate fails closed and refuses new admission.
    let req = AdmissionRequest::new(1, 16 * MIB).unwrap();
    assert!(gate.try_acquire(req).unwrap().is_none());

    let snap = gate.snapshot().unwrap();
    assert_eq!(snap.active_holders(), 1);
    assert_eq!(snap.reserved_cpu(), 2);
    assert_eq!(snap.reserved_memory(), 64 * MIB);
    assert_eq!(snap.unresolved_holders(), 1);
}

#[test]
fn missing_lock_file_never_reclaims_holder() {
    let tmp = TempState::new("missing-lock");
    let state_dir = tmp.path().join("state");
    let budget = Budget::new(2, 64 * MIB, 0).unwrap();
    let gate = AdmissionGate::open(&state_dir, budget).unwrap();
    let dead_pid = spawn_exited_child_pid();

    let meta = gate.store.root().join("holders/00000000000000000002.meta");
    fs::write(
        &meta,
        format!(
            "version=1\nid=2\npid={dead_pid}\npgid=0\ntree_isolated=0\ncpu=2\nmemory={}\nlaunch_state=idle\nchild_pid=0\nchild_pgid=0\n",
            64 * MIB
        ),
    )
    .unwrap();

    let report = gate.reclaim_stale().unwrap();
    assert_eq!(report.reclaimed_holders(), 0);
    assert_eq!(report.unresolved_holders(), 1);
    assert!(meta.exists(), "missing lock file must fail closed");
    assert!(
        gate.try_acquire(AdmissionRequest::new(1, 16 * MIB).unwrap())
            .unwrap()
            .is_none()
    );
}

#[test]
fn spawning_holder_with_dead_owner_never_reclaims() {
    let tmp = TempState::new("spawning-fail-closed");
    let state_dir = tmp.path().join("state");
    let budget = Budget::new(2, 64 * MIB, 0).unwrap();
    let gate = AdmissionGate::open(&state_dir, budget).unwrap();
    let dead_pid = spawn_exited_child_pid();

    let holders = gate.store.root().join("holders");
    let meta = holders.join("00000000000000000003.meta");
    let lock = holders.join("00000000000000000003.lock");
    fs::write(
        &meta,
        format!(
            "version=1\nid=3\npid={dead_pid}\npgid=0\ntree_isolated=0\ncpu=2\nmemory={}\nlaunch_state=spawning\nchild_pid=0\nchild_pgid=0\n",
            64 * MIB
        ),
    )
    .unwrap();
    fs::write(&lock, b"").unwrap();

    let report = gate.reclaim_stale().unwrap();
    assert_eq!(report.reclaimed_holders(), 0);
    assert_eq!(report.unresolved_holders(), 1);
    assert!(
        meta.exists(),
        "pending spawning holder cannot prove absence of spawn"
    );
}

#[test]
fn next_id_recovers_after_interrupted_write_and_cleans_temps() {
    let tmp = TempState::new("next-id-recovery");
    let state_dir = tmp.path().join("state");
    let budget = Budget::new(4, 128 * MIB, 1).unwrap();
    let gate = AdmissionGate::open(&state_dir, budget).unwrap();
    let dead_pid = spawn_exited_child_pid();

    let stale_tmp = gate.store.root().join(format!(".next_id.{dead_pid}.1.tmp"));
    fs::write(
        &stale_tmp,
        super::store::format_sequence_record(dead_pid, 1, 42),
    )
    .unwrap();
    fs::write(gate.store.root().join("next_id"), b"").unwrap();
    let holders = gate.store.root().join("holders");
    fs::write(
        holders.join("00000000000000000042.meta"),
        format!(
            "version=1\nid=42\npid={}\npgid=0\ntree_isolated=0\ncpu=1\nmemory={}\nlaunch_state=idle\nchild_pid=0\nchild_pgid=0\n",
            process::id(),
            16 * MIB
        ),
    )
    .unwrap();
    fs::write(holders.join("00000000000000000042.lock"), b"").unwrap();

    let req = AdmissionRequest::new(1, 16 * MIB).unwrap();
    let res = gate.try_acquire(req).unwrap().expect("should allocate 43");
    assert_eq!(res.id(), 43);
    assert!(
        !stale_tmp.exists(),
        "proven stale next_id temp file should be cleaned"
    );
    let persisted = fs::read_to_string(gate.store.root().join("next_id")).unwrap();
    assert!(
        persisted.starts_with("format=ruvek-admission-sequence-v1\n"),
        "persisted next_id must record canonical sequence header"
    );
    assert!(
        persisted.ends_with("\nnext_id=43\n"),
        "persisted next_id must advance to 43: {persisted}"
    );
    res.release().unwrap();
}

#[test]
fn spawn_failure_proving_no_spawn_releases_reservation() {
    let tmp = TempState::new("spawn-failed");
    let budget = Budget::new(2, 64 * MIB, 0).unwrap();
    let gate = AdmissionGate::open(tmp.path().join("state"), budget).unwrap();

    let missing_bin = tmp.path().join("definitely-missing-ruvek-binary");
    let cmd = Command::new(missing_bin);
    let policy = ProcessPolicy::new().with_total_deadline(Duration::from_secs(5));
    let cancel = CancellationToken::new();
    let req = AdmissionRequest::new(2, 64 * MIB).unwrap();

    assert!(matches!(
        gate.run_supervised(req, cmd, &policy, &cancel),
        Err(Error::Io { .. })
    ));

    let snap = gate.snapshot().unwrap();
    assert_eq!(
        snap.active_holders(),
        0,
        "proven absence of spawn must release the reservation"
    );
}

#[test]
fn corrupt_holder_metadata_fails_closed() {
    let tmp = TempState::new("corrupt-meta");
    let state_dir = tmp.path().join("state");
    let budget = Budget::new(2, 64 * MIB, 1).unwrap();
    let gate = AdmissionGate::open(&state_dir, budget).unwrap();

    let meta = gate.store.root().join("holders/00000000000000000009.meta");
    fs::write(&meta, "version=99\nbogus=true\n").unwrap();

    assert!(matches!(gate.snapshot(), Err(Error::CorruptState { .. })));
}

#[test]
fn surviving_grandchild_and_partial_proc_read_fail_closed() {
    use super::ownership::{
        OwnerStatus, ProcTableSnapshot, TreeIdentity, UnixProcEntry, evaluate_unix_tree_snapshot,
    };

    let identity = TreeIdentity {
        pid: 100,
        pgid: 50,
        tree_isolated: false,
        child_pid: 200,
        child_pgid: 200,
    };

    // Both supervisor (pid=100) and direct child (child_pid=200) are absent,
    // but a grandchild (pid=300, ppid=1, pgid=200) is still alive in child_pgid=200.
    let grandchild_snapshot = ProcTableSnapshot {
        entries: vec![UnixProcEntry {
            pid: 300,
            ppid: 1,
            pgid: 200,
            is_zombie: false,
        }],
        complete: true,
    };
    assert_eq!(
        evaluate_unix_tree_snapshot(
            identity,
            OwnerStatus::Dead,
            OwnerStatus::Alive,
            &grandchild_snapshot,
        ),
        OwnerStatus::Alive
    );

    // Partial `/proc` or `ps` read with empty entries must NEVER prove the group dead.
    let partial_snapshot = ProcTableSnapshot {
        entries: Vec::new(),
        complete: false,
    };
    assert_eq!(
        evaluate_unix_tree_snapshot(
            identity,
            OwnerStatus::Dead,
            OwnerStatus::Dead,
            &partial_snapshot,
        ),
        OwnerStatus::Uncertain
    );

    // `kill(-child_pgid, 0)` reporting Alive without any zombie accounted for fails closed.
    let empty_complete = ProcTableSnapshot {
        entries: Vec::new(),
        complete: true,
    };
    assert_eq!(
        evaluate_unix_tree_snapshot(
            identity,
            OwnerStatus::Dead,
            OwnerStatus::Alive,
            &empty_complete,
        ),
        OwnerStatus::Alive
    );

    // Complete table with Dead probes and no matching entries proves the tree dead.
    assert_eq!(
        evaluate_unix_tree_snapshot(
            identity,
            OwnerStatus::Dead,
            OwnerStatus::Dead,
            &empty_complete,
        ),
        OwnerStatus::Dead
    );
}

#[test]
fn foreign_and_live_next_id_temp_files_are_preserved() {
    let tmp = TempState::new("foreign-temps");
    let state_dir = tmp.path().join("state");
    let budget = Budget::new(2, 64 * MIB, 1).unwrap();
    let gate = AdmissionGate::open(&state_dir, budget).unwrap();
    let dead_pid = spawn_exited_child_pid();
    let live_pid = process::id();
    let root = gate.store.root();

    let preserved_cases: Vec<(&str, PathBuf, String)> = vec![
        (
            "foreign temp name",
            root.join(".next_id.foreign.tmp"),
            "keep-me\n".to_owned(),
        ),
        (
            "live-PID temp file with canonical record",
            root.join(format!(".next_id.{live_pid}.99.tmp")),
            super::store::format_sequence_record(live_pid, 99, 5),
        ),
        (
            "non-sequence foreign content",
            root.join(format!(".next_id.{dead_pid}.2.tmp")),
            "not-a-sequence\n".to_owned(),
        ),
        (
            "bare numeric content without provenance header",
            root.join(format!(".next_id.{dead_pid}.3.tmp")),
            "12\n".to_owned(),
        ),
        (
            "non-canonical leading-zero PID in filename",
            root.join(format!(".next_id.0{dead_pid}.4.tmp")),
            super::store::format_sequence_record(dead_pid, 4, 12),
        ),
        (
            "non-canonical plus-signed PID in filename",
            root.join(format!(".next_id.+{dead_pid}.5.tmp")),
            super::store::format_sequence_record(dead_pid, 5, 12),
        ),
        (
            "non-canonical leading-zero nonce in filename",
            root.join(format!(".next_id.{dead_pid}.06.tmp")),
            super::store::format_sequence_record(dead_pid, 6, 12),
        ),
        (
            "non-canonical zero nonce in filename",
            root.join(format!(".next_id.{dead_pid}.0.tmp")),
            format!("format=ruvek-admission-sequence-v1\npid={dead_pid}\nnonce=0\nnext_id=12\n"),
        ),
        (
            "non-canonical leading-zero sequence value in payload",
            root.join(format!(".next_id.{dead_pid}.7.tmp")),
            format!("format=ruvek-admission-sequence-v1\npid={dead_pid}\nnonce=7\nnext_id=0012\n"),
        ),
        (
            "non-canonical plus-signed sequence value in payload",
            root.join(format!(".next_id.{dead_pid}.8.tmp")),
            format!("format=ruvek-admission-sequence-v1\npid={dead_pid}\nnonce=8\nnext_id=+12\n"),
        ),
        (
            "mismatched provenance PID inside payload",
            root.join(format!(".next_id.{dead_pid}.9.tmp")),
            super::store::format_sequence_record(dead_pid.saturating_add(1), 9, 12),
        ),
        (
            "mismatched provenance nonce inside payload",
            root.join(format!(".next_id.{dead_pid}.10.tmp")),
            super::store::format_sequence_record(dead_pid, 999, 12),
        ),
    ];

    for (_, path, content) in &preserved_cases {
        fs::write(path, content).unwrap();
    }

    let proven_stale = root.join(format!(".next_id.{dead_pid}.1.tmp"));
    fs::write(
        &proven_stale,
        super::store::format_sequence_record(dead_pid, 1, 12),
    )
    .unwrap();

    let req = AdmissionRequest::new(1, 16 * MIB).unwrap();
    let res = gate.try_acquire(req).unwrap().expect("admit");
    res.release().unwrap();

    for (label, path, expected) in &preserved_cases {
        assert!(path.exists(), "{label} must not be removed");
        assert_eq!(
            &fs::read_to_string(path).unwrap(),
            expected,
            "{label} contents must remain untouched"
        );
    }
    assert!(
        !proven_stale.exists(),
        "proven dead-PID canonical sequence temp file should be cleaned"
    );
}

#[test]
fn failed_spawning_write_before_spawn_releases_idle_reservation() {
    let tmp = TempState::new("spawning-write-fail");
    let state_dir = tmp.path().join("state");
    let budget = Budget::new(2, 64 * MIB, 0).unwrap();
    let gate = AdmissionGate::open(&state_dir, budget).unwrap();

    let req = AdmissionRequest::new(2, 64 * MIB).unwrap();
    let mut res = gate.try_acquire(req).unwrap().expect("acquire idle");
    let meta_path = gate
        .store
        .root()
        .join(format!("holders/{:020}.meta", res.id()));
    assert!(
        fs::read_to_string(&meta_path)
            .unwrap()
            .contains("launch_state=idle\n")
    );

    gate.store.inject_next_launch_state_write_failure();
    assert!(matches!(
        res.begin_supervised_launch(),
        Err(Error::Io { .. })
    ));
    assert!(
        fs::read_to_string(&meta_path)
            .unwrap()
            .contains("launch_state=idle\n"),
        "failed atomic Spawning write must leave valid Idle metadata intact until Drop releases it"
    );

    drop(res);
    let snap = gate.snapshot().unwrap();
    assert_eq!(snap.active_holders(), 0);
    assert_eq!(snap.unresolved_holders(), 0);

    gate.store.inject_next_launch_state_write_failure();
    let cmd = Command::new(env::current_exe().expect("unit test binary"));
    let policy = ProcessPolicy::new().with_total_deadline(Duration::from_secs(5));
    let cancel = CancellationToken::new();
    assert!(matches!(
        gate.run_supervised(req, cmd, &policy, &cancel),
        Err(Error::Io { .. })
    ));
    let after = gate.snapshot().unwrap();
    assert_eq!(after.active_holders(), 0);
    assert_eq!(after.reserved_cpu(), 0);
    assert_eq!(after.reserved_memory(), 0);
    assert_eq!(after.unresolved_holders(), 0);

    let control = gate
        .try_acquire(req)
        .unwrap()
        .expect("pool must admit after pre-spawn write failure");
    control.release().unwrap();
}

#[test]
fn breakaway_policy_is_rejected_before_spawn_and_unproven_collection_retains() {
    let tmp = TempState::new("breakaway-rejected");
    let state_dir = tmp.path().join("state");
    let budget = Budget::new(2, 64 * MIB, 0).unwrap();
    let gate = AdmissionGate::open(&state_dir, budget).unwrap();

    let req = AdmissionRequest::new(2, 64 * MIB).unwrap();
    let cmd = Command::new(env::current_exe().expect("unit test binary"));
    let breakaway_policy = ProcessPolicy::new()
        .with_total_deadline(Duration::from_secs(5))
        .with_allow_breakaway(true);
    let cancel = CancellationToken::new();

    assert!(matches!(
        gate.run_supervised(req, cmd, &breakaway_policy, &cancel),
        Err(Error::InvalidPolicy { .. })
    ));
    assert!(
        !gate.store.root().join("next_id").exists(),
        "rejected policy must fail before allocating any reservation"
    );
    let snap = gate.snapshot().unwrap();
    assert_eq!(snap.active_holders(), 0);
    assert_eq!(snap.unresolved_holders(), 0);

    assert!(
        !can_release_after_supervision(ReleaseProofInput {
            spawned: true,
            tree_contained: false,
            stdout_eof: true,
            stderr_eof: true,
            proof: TerminationProof::Complete,
            descendant_state: DescendantState::AccountedFor,
        }),
        "uncontained or breakaway-enabled spawn must retain even if Complete/AccountedFor"
    );
    assert!(
        !can_release_after_supervision(ReleaseProofInput {
            spawned: true,
            tree_contained: true,
            stdout_eof: false,
            stderr_eof: true,
            proof: TerminationProof::Complete,
            descendant_state: DescendantState::AccountedFor,
        }),
        "undrained stdout must retain even if Complete/AccountedFor"
    );
    assert!(
        !can_release_after_supervision(ReleaseProofInput {
            spawned: true,
            tree_contained: true,
            stdout_eof: true,
            stderr_eof: false,
            proof: TerminationProof::Complete,
            descendant_state: DescendantState::AccountedFor,
        }),
        "undrained stderr must retain even if Complete/AccountedFor"
    );
    assert!(
        !can_release_after_supervision(ReleaseProofInput {
            spawned: true,
            tree_contained: true,
            stdout_eof: true,
            stderr_eof: true,
            proof: TerminationProof::Incomplete {
                reason: IncompleteReason::DescendantsRemaining,
            },
            descendant_state: DescendantState::AccountedFor,
        }),
        "incomplete proof must retain"
    );
    assert!(can_release_after_supervision(ReleaseProofInput {
        spawned: true,
        tree_contained: true,
        stdout_eof: true,
        stderr_eof: true,
        proof: TerminationProof::Complete,
        descendant_state: DescendantState::AccountedFor,
    }));
    assert!(can_release_after_supervision(ReleaseProofInput {
        spawned: false,
        tree_contained: false,
        stdout_eof: true,
        stderr_eof: true,
        proof: TerminationProof::Complete,
        descendant_state: DescendantState::AccountedFor,
    }));

    let control = gate
        .try_acquire(req)
        .unwrap()
        .expect("control reservation succeeds after rejected policy");
    control.release().unwrap();
}

#[test]
fn pre_cancelled_token_returns_cancelled_without_reserving() {
    let tmp = TempState::new("pre-cancel");
    let budget = Budget::new(2, 64 * MIB, 1)
        .unwrap()
        .with_poll_interval(Duration::from_millis(5));
    let gate = AdmissionGate::open(tmp.path().join("state"), budget).unwrap();
    let cancel = CancellationToken::new();
    cancel.cancel();

    let req = AdmissionRequest::new(1, 16 * MIB).unwrap();
    assert!(matches!(
        gate.acquire(req, &cancel),
        Err(Error::Cancelled { .. })
    ));

    let snap = gate.snapshot().unwrap();
    assert_eq!(snap.active_holders(), 0);
    assert_eq!(snap.queued_waiters(), 0);
}
