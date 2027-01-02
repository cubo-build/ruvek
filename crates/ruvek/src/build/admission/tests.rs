// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `ruvek::build::admission`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use super::{AdmissionGate, AdmissionGranularity, AdmissionRequest, Budget, Error};
use crate::build::process::{CancellationToken, ProcessPolicy};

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

    let meta = gate.store.root().join("holders/00000000000000000002.meta");
    fs::write(
        &meta,
        format!(
            "version=1\nid=2\npid=999999\npgid=0\ntree_isolated=0\ncpu=2\nmemory={}\nlaunch_state=idle\nchild_pid=0\nchild_pgid=0\n",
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

    let holders = gate.store.root().join("holders");
    let meta = holders.join("00000000000000000003.meta");
    let lock = holders.join("00000000000000000003.lock");
    fs::write(
        &meta,
        format!(
            "version=1\nid=3\npid=999999\npgid=0\ntree_isolated=0\ncpu=2\nmemory={}\nlaunch_state=spawning\nchild_pid=0\nchild_pgid=0\n",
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

    // Simulate an interrupted sequence update: empty next_id + stale temp file + existing holder 42.
    let stale_tmp = gate.store.root().join(".next_id.999.1.tmp");
    fs::write(&stale_tmp, b"42\n").unwrap();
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
        "stale next_id temp file should be cleaned"
    );
    assert_eq!(
        fs::read_to_string(gate.store.root().join("next_id"))
            .unwrap()
            .trim(),
        "43"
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

    let foreign_name = gate.store.root().join(".next_id.foreign.tmp");
    let live_pid_tmp = gate
        .store
        .root()
        .join(format!(".next_id.{}.99.tmp", process::id()));
    let foreign_content = gate.store.root().join(".next_id.999999.7.tmp");
    let proven_stale = gate.store.root().join(".next_id.999999.1.tmp");

    fs::write(&foreign_name, b"keep-me\n").unwrap();
    fs::write(&live_pid_tmp, b"5\n").unwrap();
    fs::write(&foreign_content, b"not-a-sequence\n").unwrap();
    fs::write(&proven_stale, b"12\n").unwrap();

    let req = AdmissionRequest::new(1, 16 * MIB).unwrap();
    let res = gate.try_acquire(req).unwrap().expect("admit");
    res.release().unwrap();

    assert!(
        foreign_name.exists(),
        "foreign temp name must not be removed"
    );
    assert!(
        live_pid_tmp.exists(),
        "live-PID temp file must not be removed"
    );
    assert!(
        foreign_content.exists(),
        "non-sequence foreign temp file must not be removed"
    );
    assert!(
        !proven_stale.exists(),
        "proven dead-PID sequence temp file should be cleaned"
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

    // Corrupt the meta file before `begin_supervised_launch` so persisting `Spawning` fails
    // before any child process is spawned.
    fs::write(&meta_path, "corrupt\n").unwrap();
    assert!(res.begin_supervised_launch().is_err());

    // Dropping the reservation must still release the Idle entry (no child was ever spawned).
    drop(res);
    let snap = gate.snapshot().unwrap();
    assert_eq!(snap.active_holders(), 0);
    assert_eq!(snap.unresolved_holders(), 0);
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
