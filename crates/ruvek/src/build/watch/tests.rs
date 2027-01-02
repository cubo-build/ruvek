// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `ruvek::build::watch` fingerprinting, bounded queue, and coalescing.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::coalesce::{Coalescer, PendingGeneration, SettledScan, WatchEventSender};
use super::fingerprint::{FingerprintPolicy, WorkspaceSnapshot};
use super::{
    BuildExecution, RestartTrigger, SendOutcome, WatchError, WatchEvent, WatchPolicy, WatchRunner,
    WatchSession, WorkspaceFingerprint,
};
use crate::build::process::{CancellationToken, ProcessOutcome, ProcessPolicy};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "ruvek-watch-unit-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create temp workspace");
        Self { root }
    }

    fn write(&self, rel: &str, content: &str) {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(path, content).expect("write fixture file");
    }

    fn remove(&self, rel: &str) {
        let _ = fs::remove_file(self.root.join(rel));
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct NoopRunner;

impl WatchRunner for NoopRunner {
    fn build(
        &mut self,
        _generation: u64,
        _fingerprint: WorkspaceFingerprint,
        _policy: &ProcessPolicy,
        _cancel: &CancellationToken,
    ) -> Result<BuildExecution, WatchError> {
        Err(WatchError::InvalidPolicy("noop".into()))
    }

    fn run(
        &mut self,
        _generation: u64,
        _fingerprint: WorkspaceFingerprint,
        _policy: &ProcessPolicy,
        _cancel: &CancellationToken,
    ) -> Result<Option<ProcessOutcome>, WatchError> {
        Ok(None)
    }
}

#[test]
fn fingerprint_is_deterministic_and_excludes_git_and_target() {
    let ws = TempWorkspace::new("fp-det");
    ws.write("Cargo.toml", "[package]\nname = \"demo\"\n");
    ws.write("src/lib.rs", "pub fn version() -> u32 { 1 }\n");
    ws.write(".git/HEAD", "ref: refs/heads/main\n");
    ws.write("target/debug/out", "artifact-1\n");

    let policy = FingerprintPolicy::new();
    let snap1 = WorkspaceSnapshot::scan(&ws.root, &policy).expect("initial scan");
    assert_eq!(snap1.file_count(), 2);
    assert!(snap1.contains(std::path::Path::new("Cargo.toml")));
    assert!(snap1.contains(std::path::Path::new("src/lib.rs")));

    // Editing excluded directories must not change the workspace fingerprint.
    ws.write(".git/HEAD", "ref: refs/heads/other\n");
    ws.write("target/debug/out", "artifact-2\n");
    let snap2 = WorkspaceSnapshot::scan(&ws.root, &policy).expect("rescan after excluded edit");
    assert_eq!(snap1.fingerprint(), snap2.fingerprint());

    // Editing an in-scope source file must change the fingerprint.
    ws.write("src/lib.rs", "pub fn version() -> u32 { 2 }\n");
    let snap3 = WorkspaceSnapshot::scan(&ws.root, &policy).expect("rescan after source edit");
    assert_ne!(snap1.fingerprint(), snap3.fingerprint());

    // Reverting to the exact original content restores the exact fingerprint.
    ws.write("src/lib.rs", "pub fn version() -> u32 { 1 }\n");
    let snap4 = WorkspaceSnapshot::scan(&ws.root, &policy).expect("rescan after revert");
    assert_eq!(snap1.fingerprint(), snap4.fingerprint());
    assert_eq!(snap4.fingerprint().to_hex().len(), 64);
}

#[test]
fn fingerprint_enforces_file_count_and_size_bounds() {
    let ws = TempWorkspace::new("fp-bounds");
    ws.write("a.rs", "fn a() {}");
    ws.write("b.rs", "fn b() {}");

    let count_policy = FingerprintPolicy::new().with_max_files(1);
    let err = WorkspaceSnapshot::scan(&ws.root, &count_policy)
        .expect_err("file count above max_files must fail closed");
    assert!(matches!(err, WatchError::FingerprintLimit(_)));

    let size_policy = FingerprintPolicy::new().with_max_file_bytes(4);
    let err = WorkspaceSnapshot::scan(&ws.root, &size_policy)
        .expect_err("file size above max_file_bytes must fail closed");
    assert!(matches!(err, WatchError::FingerprintLimit(_)));
}

#[test]
fn fingerprint_refresh_paths_matches_full_scan() {
    let ws = TempWorkspace::new("fp-refresh");
    ws.write("src/lib.rs", "pub fn a() -> u32 { 1 }\n");
    let policy = FingerprintPolicy::new();
    let base = WorkspaceSnapshot::scan(&ws.root, &policy).expect("base scan");

    ws.write("src/lib.rs", "pub fn a() -> u32 { 2 }\n");
    ws.write("src/extra.rs", "pub fn b() -> u32 { 3 }\n");
    let refreshed = base
        .refresh_paths(
            &ws.root,
            &[PathBuf::from("src/lib.rs"), PathBuf::from("src/extra.rs")],
            &policy,
        )
        .expect("incremental refresh");
    let full = WorkspaceSnapshot::scan(&ws.root, &policy).expect("full scan");
    assert_eq!(refreshed.fingerprint(), full.fingerprint());
    assert_eq!(refreshed.file_count(), 2);

    ws.remove("src/extra.rs");
    let after_delete = refreshed
        .refresh_paths(&ws.root, &[PathBuf::from("src/extra.rs")], &policy)
        .expect("refresh after delete");
    let full_after_delete = WorkspaceSnapshot::scan(&ws.root, &policy).expect("full after delete");
    assert_eq!(after_delete.fingerprint(), full_after_delete.fingerprint());
    assert_eq!(after_delete.file_count(), 1);
}

#[test]
fn event_sender_folds_queue_overflow_into_rescan_flag() {
    let (sender, channel) = WatchEventSender::new(2);
    assert_eq!(sender.notify_changed("a.rs"), SendOutcome::Accepted);
    assert_eq!(sender.notify_changed("b.rs"), SendOutcome::Accepted);
    assert_eq!(sender.notify_changed("c.rs"), SendOutcome::Overflowed);
    assert_eq!(sender.notify_changed("d.rs"), SendOutcome::Overflowed);

    let drained = channel.drain_or_wait(Some(Instant::now()));
    assert!(drained.overflow);
    assert!(drained.paths.is_empty());
    assert_eq!(drained.dropped_while_overflow, 2);

    channel.close();
    assert_eq!(
        sender.send(WatchEvent::Changed(PathBuf::from("e.rs"))),
        SendOutcome::Closed
    );
}

#[test]
fn coalescer_debounces_burst_and_caps_pending_to_one() {
    let ws = TempWorkspace::new("coalesce");
    ws.write("src/lib.rs", "v1");
    let fp1 = WorkspaceSnapshot::scan(&ws.root, &FingerprintPolicy::new())
        .expect("fp1")
        .fingerprint();
    ws.write("src/lib.rs", "v2");
    let fp2 = WorkspaceSnapshot::scan(&ws.root, &FingerprintPolicy::new())
        .expect("fp2")
        .fingerprint();
    ws.write("src/lib.rs", "v3");
    let fp3 = WorkspaceSnapshot::scan(&ws.root, &FingerprintPolicy::new())
        .expect("fp3")
        .fingerprint();

    let (sender, channel) = WatchEventSender::new(16);
    let mut coalescer = Coalescer::new(Duration::from_millis(50), 16);
    let t0 = Instant::now();

    sender.notify_changed("src/lib.rs");
    sender.notify_changed("src/lib.rs");
    sender.notify_changed("src/extra.rs");
    let inbox1 = channel.drain_or_wait(Some(t0));
    coalescer.record_inbox(&inbox1, t0);
    assert_eq!(coalescer.coalesced_events(), 2);
    assert!(
        coalescer
            .take_settled(t0 + Duration::from_millis(20))
            .is_none()
    );

    let settled = coalescer
        .take_settled(t0 + Duration::from_millis(60))
        .expect("debounce settled");
    assert!(matches!(settled, SettledScan::Incremental(paths) if paths.len() == 2));

    // Keeping at most one pending generation: pushing 3 supersedes 2.
    coalescer.set_pending(PendingGeneration {
        fingerprint: fp1,
        trigger: RestartTrigger::SourceChange,
    });
    coalescer.set_pending(PendingGeneration {
        fingerprint: fp2,
        trigger: RestartTrigger::SourceChange,
    });
    coalescer.set_pending(PendingGeneration {
        fingerprint: fp3,
        trigger: RestartTrigger::SourceChange,
    });
    assert_eq!(coalescer.max_pending_observed(), 1);
    assert_eq!(coalescer.superseded_pending(), 2);
    let latest = coalescer.take_pending().expect("latest pending");
    assert_eq!(latest.fingerprint, fp3);
    assert!(coalescer.take_pending().is_none());
}

#[test]
fn coalescer_overflow_forces_full_rescan() {
    let (sender, channel) = WatchEventSender::new(8);
    let mut coalescer = Coalescer::new(Duration::from_millis(10), 8);
    let t0 = Instant::now();

    sender.notify_changed("src/a.rs");
    sender.notify_overflow();
    let inbox = channel.drain_or_wait(Some(t0));
    coalescer.record_inbox(&inbox, t0);

    let settled = coalescer
        .take_settled(t0 + Duration::from_millis(20))
        .expect("overflow settled");
    assert_eq!(settled, SettledScan::FullRescan);
}

#[test]
fn coalescer_caps_dirty_paths_and_folds_to_full_rescan() {
    let (sender, channel) = WatchEventSender::new(8);
    let mut coalescer = Coalescer::new(Duration::from_millis(50), 2);
    let t0 = Instant::now();

    sender.notify_changed("src/a.rs");
    sender.notify_changed("src/b.rs");
    let inbox1 = channel.drain_or_wait(Some(t0));
    coalescer.record_inbox(&inbox1, t0);

    // Third distinct path within the sliding debounce window exceeds max_dirty_paths (2)
    // and must fold into a full workspace rescan.
    sender.notify_changed("src/c.rs");
    let t1 = t0 + Duration::from_millis(10);
    let inbox2 = channel.drain_or_wait(Some(t1));
    coalescer.record_inbox(&inbox2, t1);

    let settled = coalescer
        .take_settled(t1 + Duration::from_millis(60))
        .expect("debounce settled");
    assert_eq!(settled, SettledScan::FullRescan);
}

#[test]
fn fingerprint_refresh_paths_aligns_parent_dir_and_symlink_ancestor_with_scan() {
    let ws = TempWorkspace::new("fp-norm");
    ws.write("Cargo.toml", "[package]\nname = \"demo\"\n");
    ws.write("src/lib.rs", "pub fn v() -> u32 { 1 }\n");
    let policy = FingerprintPolicy::new();
    let base = WorkspaceSnapshot::scan(&ws.root, &policy).expect("base scan");

    // Path containing `..` must fall back to canonical scan rather than inserting a non-canonical key.
    ws.write("Cargo.toml", "[package]\nname = \"demo2\"\n");
    let refreshed_dotdot = base
        .refresh_paths(&ws.root, &[PathBuf::from("src/../Cargo.toml")], &policy)
        .expect("refresh with ..");
    let full = WorkspaceSnapshot::scan(&ws.root, &policy).expect("full scan");
    assert_eq!(refreshed_dotdot.fingerprint(), full.fingerprint());
    assert_eq!(refreshed_dotdot.file_count(), full.file_count());

    #[cfg(unix)]
    {
        let external = TempWorkspace::new("fp-ext");
        external.write("secret.rs", "pub fn ext() {}\n");
        std::os::unix::fs::symlink(&external.root, ws.root.join("linked_dir"))
            .expect("create symlink dir");
        let refreshed_symlink = full
            .refresh_paths(&ws.root, &[PathBuf::from("linked_dir/secret.rs")], &policy)
            .expect("refresh under symlink ancestor");
        let full_after_symlink = WorkspaceSnapshot::scan(&ws.root, &policy).expect("full scan");
        assert_eq!(
            refreshed_symlink.fingerprint(),
            full_after_symlink.fingerprint()
        );
        assert_eq!(
            refreshed_symlink.file_count(),
            full_after_symlink.file_count()
        );

        // Replacing a real directory with a symlink must drop all previously tracked children.
        ws.write("sub/child.rs", "pub fn c() {}\n");
        let with_sub = WorkspaceSnapshot::scan(&ws.root, &policy).expect("scan with sub");
        assert!(with_sub.contains(std::path::Path::new("sub/child.rs")));
        fs::remove_dir_all(ws.root.join("sub")).expect("remove real dir");
        std::os::unix::fs::symlink(&external.root, ws.root.join("sub"))
            .expect("replace dir with symlink");
        let refreshed_replaced = with_sub
            .refresh_paths(&ws.root, &[PathBuf::from("sub")], &policy)
            .expect("refresh replaced dir");
        let full_after_replace = WorkspaceSnapshot::scan(&ws.root, &policy).expect("full scan");
        assert!(!refreshed_replaced.contains(std::path::Path::new("sub/child.rs")));
        assert_eq!(
            refreshed_replaced.fingerprint(),
            full_after_replace.fingerprint()
        );
        assert_eq!(
            refreshed_replaced.file_count(),
            full_after_replace.file_count()
        );
    }
}

#[test]
fn fingerprint_refresh_paths_handles_rename_at_max_files_and_dir_to_file_replacement() {
    let ws = TempWorkspace::new("fp-rename-max1");
    ws.write("z.rs", "pub fn v() -> u32 { 1 }\n");
    let policy = FingerprintPolicy::new().with_max_files(1);
    let base = WorkspaceSnapshot::scan(&ws.root, &policy).expect("base scan");
    assert_eq!(base.file_count(), 1);

    // Rename z.rs -> a.rs: sorted path order visits a.rs (new) before z.rs (deleted).
    ws.remove("z.rs");
    ws.write("a.rs", "pub fn v() -> u32 { 2 }\n");
    let renamed = base
        .refresh_paths(
            &ws.root,
            &[PathBuf::from("a.rs"), PathBuf::from("z.rs")],
            &policy,
        )
        .expect("rename z.rs -> a.rs with max_files=1 must not falsely fail");
    let full_renamed = WorkspaceSnapshot::scan(&ws.root, &policy).expect("full scan");
    assert_eq!(renamed.fingerprint(), full_renamed.fingerprint());
    assert_eq!(renamed.file_count(), 1);
    assert!(renamed.contains(std::path::Path::new("a.rs")));
    assert!(!renamed.contains(std::path::Path::new("z.rs")));

    // Real overflow (two files on disk with max_files=1) must still fail closed.
    ws.write("b.rs", "pub fn extra() {}\n");
    let err = renamed
        .refresh_paths(&ws.root, &[PathBuf::from("b.rs")], &policy)
        .expect_err("two files on disk with max_files=1 must fail closed");
    assert!(matches!(err, WatchError::FingerprintLimit(_)));

    // Replacing a directory with a regular file must drop obsolete children and match scan
    // whether notified for the parent alone or for both parent and child in either order.
    let dir_ws = TempWorkspace::new("fp-dir-to-file");
    dir_ws.write("keep.rs", "pub fn keep() {}\n");
    dir_ws.write("sub/child.rs", "pub fn c() {}\n");
    let default_policy = FingerprintPolicy::new();
    let with_dir = WorkspaceSnapshot::scan(&dir_ws.root, &default_policy).expect("scan dir");
    assert!(with_dir.contains(std::path::Path::new("sub/child.rs")));
    fs::remove_dir_all(dir_ws.root.join("sub")).expect("remove dir");
    dir_ws.write("sub", "now a regular file\n");
    let full_replaced = WorkspaceSnapshot::scan(&dir_ws.root, &default_policy).expect("full scan");

    for batch in [
        vec![PathBuf::from("sub")],
        vec![PathBuf::from("sub"), PathBuf::from("sub/child.rs")],
        vec![PathBuf::from("sub/child.rs"), PathBuf::from("sub")],
    ] {
        let replaced = with_dir
            .refresh_paths(&dir_ws.root, &batch, &default_policy)
            .unwrap_or_else(|err| panic!("refresh dir->file batch {batch:?} failed: {err}"));
        assert!(!replaced.contains(std::path::Path::new("sub/child.rs")));
        assert!(replaced.contains(std::path::Path::new("sub")));
        assert!(replaced.contains(std::path::Path::new("keep.rs")));
        assert_eq!(replaced.fingerprint(), full_replaced.fingerprint());
        assert_eq!(replaced.file_count(), full_replaced.file_count());
    }

    // Intermediate ancestor levels turning from directories into regular files must also
    // rescan cleanly in both parent-first and child-first batch orders.
    let nested_ws = TempWorkspace::new("fp-intermediate-dir-to-file");
    nested_ws.write("sub/mid/deep/child.rs", "pub fn deep() {}\n");
    nested_ws.write("sub/mid/sibling.rs", "pub fn sib() {}\n");
    let with_nested =
        WorkspaceSnapshot::scan(&nested_ws.root, &default_policy).expect("scan nested");
    assert!(with_nested.contains(std::path::Path::new("sub/mid/deep/child.rs")));
    fs::remove_dir_all(nested_ws.root.join("sub/mid")).expect("remove intermediate dir");
    nested_ws.write("sub/mid", "intermediate regular file\n");
    let full_nested =
        WorkspaceSnapshot::scan(&nested_ws.root, &default_policy).expect("full scan nested");

    for batch in [
        vec![
            PathBuf::from("sub/mid"),
            PathBuf::from("sub/mid/deep/child.rs"),
        ],
        vec![
            PathBuf::from("sub/mid/deep/child.rs"),
            PathBuf::from("sub/mid"),
        ],
        vec![
            PathBuf::from("sub/mid"),
            PathBuf::from("sub/mid/deep"),
            PathBuf::from("sub/mid/deep/child.rs"),
        ],
        vec![
            PathBuf::from("sub/mid/deep/child.rs"),
            PathBuf::from("sub/mid/deep"),
            PathBuf::from("sub/mid"),
        ],
    ] {
        let replaced_nested = with_nested
            .refresh_paths(&nested_ws.root, &batch, &default_policy)
            .unwrap_or_else(|err| panic!("refresh nested batch {batch:?} failed: {err}"));
        assert!(!replaced_nested.contains(std::path::Path::new("sub/mid/deep/child.rs")));
        assert!(!replaced_nested.contains(std::path::Path::new("sub/mid/sibling.rs")));
        assert!(replaced_nested.contains(std::path::Path::new("sub/mid")));
        assert_eq!(replaced_nested.fingerprint(), full_nested.fingerprint());
        assert_eq!(replaced_nested.file_count(), full_nested.file_count());
    }

    // Independent errors (such as max_file_bytes overflow or permission errors) must not be
    // masked when a directory-to-file batch triggers a rescan.
    let tight_bytes_policy = FingerprintPolicy::new().with_max_file_bytes(8);
    for batch in [
        vec![PathBuf::from("sub"), PathBuf::from("sub/child.rs")],
        vec![PathBuf::from("sub/child.rs"), PathBuf::from("sub")],
    ] {
        let err = with_dir
            .refresh_paths(&dir_ws.root, &batch, &tight_bytes_policy)
            .expect_err("independent max_file_bytes violation must not be masked");
        assert!(matches!(err, WatchError::FingerprintLimit(_)));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let blocked = dir_ws.root.join("keep.rs");
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000))
            .expect("chmod 000 keep.rs");
        let perm_probe = fs::File::open(&blocked);
        if perm_probe.is_err() {
            for batch in [
                vec![PathBuf::from("sub"), PathBuf::from("sub/child.rs")],
                vec![PathBuf::from("sub/child.rs"), PathBuf::from("sub")],
            ] {
                let err = with_dir
                    .refresh_paths(&dir_ws.root, &batch, &default_policy)
                    .expect_err("independent PermissionDenied must not be masked");
                assert!(matches!(err, WatchError::Io(_)));
            }
        }
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o600))
            .expect("restore permissions on keep.rs");
    }
}

#[test]
fn event_channel_shutdown_does_not_busy_spin_on_repeated_drain() {
    let (sender, channel) = WatchEventSender::new(4);
    assert_eq!(sender.shutdown(), SendOutcome::Accepted);
    assert!(channel.is_shutdown());
    assert_eq!(sender.notify_changed("src/lib.rs"), SendOutcome::Closed);
    assert_eq!(sender.notify_overflow(), SendOutcome::Closed);
    assert_eq!(sender.shutdown(), SendOutcome::Closed);

    let first = channel.drain_or_wait(Some(Instant::now() + Duration::from_secs(1)));
    assert!(first.shutdown);

    // Second drain while waiting for active_done must sleep until deadline instead of spinning.
    let start = Instant::now();
    let second = channel.drain_or_wait(Some(start + Duration::from_millis(25)));
    assert!(!second.shutdown);
    assert!(start.elapsed() >= Duration::from_millis(20));
    assert!(channel.is_shutdown());
}

#[test]
fn session_rejects_invalid_root_and_zero_queue_capacity() {
    let ws = TempWorkspace::new("invalid-policy");
    let bad_policy = WatchPolicy::new().with_max_event_queue(0);
    let err = WatchSession::new(&ws.root, bad_policy, NoopRunner)
        .err()
        .expect("zero max_event_queue must fail");
    assert!(matches!(err, WatchError::InvalidPolicy(_)));

    let missing = ws.root.join("does-not-exist");
    let err = WatchSession::new(&missing, WatchPolicy::new(), NoopRunner)
        .err()
        .expect("missing root must fail");
    assert!(matches!(err, WatchError::InvalidRoot(_)));
}
