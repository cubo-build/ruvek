// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Reproducible control, negative, regression, and paired-comparison tests for `cubo-build/ruvek#79`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ruvek_project_lookup_fixture::disk_cache::simulate_interrupted_update;
use ruvek_project_lookup_fixture::probe::{RustAnalyzerAvailability, probe_stable_rust_analyzer};
use ruvek_project_lookup_fixture::protocol::{CacheState, ResolvedLocation};
use ruvek_project_lookup_fixture::runner::{
    InMemorySession, LookupMode, run_disk_query, run_fresh_query,
};
use ruvek_project_lookup_fixture::stats::{evaluate_pairs, run_interleaved_pairs};

const WORKER_BIN: &str = env!("CARGO_BIN_EXE_lookup_worker");
const QUERY_TARGET: &str = "demo_crate::engine::compute_score";
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for attempt in 0..64u64 {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("ruvek-lookup-79-{label}-{pid}-{seq}-{attempt}"));
            if fs::create_dir(&candidate).is_ok() {
                return Self { path: candidate };
            }
        }
        panic!("failed to allocate unique temporary directory for {label}");
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

const CARGO_TOML: &str = r#"[package]
name = "demo-crate"
version = "0.1.0"
edition = "2024"
"#;

const LIB_RS: &str = r#"pub mod alpha;
pub mod engine;
"#;

const ALPHA_RS: &str = r#"pub fn helper_sum(left: u64, right: u64) -> u64 {
    left + right
}
"#;

/// Original snapshot: `compute_score` is declared on line 5 of `src/engine.rs`.
const ENGINE_BEFORE_EDIT: &str = "\
//! Core scoring engine.

use crate::alpha::helper_sum;

pub fn compute_score(value: u64) -> u64 {
    helper_sum(value, 1)
}
";

/// Edited snapshot: `compute_score` shifts to line 9 with an updated signature.
const ENGINE_AFTER_EDIT: &str = "\
//! Core scoring engine.
//!
//! Updated with explicit weight parameter.

use crate::alpha::helper_sum;

pub const DEFAULT_WEIGHT: u64 = 2;

pub fn compute_score(value: u64, weight: u64) -> u64 {
    helper_sum(value, weight)
}
";

/// Branch snapshot with `compute_score` removed.
const ENGINE_REMOVED: &str = "\
//! Core scoring engine without `compute_score`.

use crate::alpha::helper_sum;

pub fn fallback_score(value: u64) -> u64 {
    helper_sum(value, 0)
}
";

fn expected_before_edit() -> ResolvedLocation {
    ResolvedLocation {
        qualified_name: "demo_crate::engine::compute_score".to_owned(),
        path: "src/engine.rs".to_owned(),
        line: 5,
        column: 8,
        signature: "pub fn compute_score(value: u64) -> u64".to_owned(),
    }
}

fn expected_after_edit() -> ResolvedLocation {
    ResolvedLocation {
        qualified_name: "demo_crate::engine::compute_score".to_owned(),
        path: "src/engine.rs".to_owned(),
        line: 9,
        column: 8,
        signature: "pub fn compute_score(value: u64, weight: u64) -> u64".to_owned(),
    }
}

fn write_fixture_workspace(root: &Path, engine_src: &str) {
    fs::create_dir_all(root.join("src")).expect("create src dir");
    fs::write(root.join("Cargo.toml"), CARGO_TOML).expect("write Cargo.toml");
    fs::write(root.join("src/lib.rs"), LIB_RS).expect("write src/lib.rs");
    fs::write(root.join("src/alpha.rs"), ALPHA_RS).expect("write src/alpha.rs");
    fs::write(root.join("src/engine.rs"), engine_src).expect("write src/engine.rs");
}

fn run_isolated_git(repo: &Path, args: &[&str]) {
    let mut cmd = Command::new("git");
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
    ] {
        cmd.env_remove(var);
    }
    let output = cmd
        .current_dir(repo)
        .args(args)
        .output()
        .expect("run isolated git command");
    assert!(
        output.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn control_before_and_after_edit_all_available_modes() {
    let temp = TempDirGuard::new("control-edit");
    let workspace = temp.path().join("workspace");
    let cache_dir = temp.path().join("disk-cache");
    write_fixture_workspace(&workspace, ENGINE_BEFORE_EDIT);

    let worker = Path::new(WORKER_BIN);
    let before = expected_before_edit();
    let after = expected_after_edit();

    let (mut memory, _startup_us) = InMemorySession::start(worker).expect("start memory session");

    // Before edit: all three executable modes must resolve the exact expected location.
    let fresh_before = run_fresh_query(worker, &workspace, QUERY_TARGET).expect("fresh before");
    assert_eq!(fresh_before.response.status, "found");
    assert_eq!(fresh_before.response.cache_state, CacheState::Fresh);
    assert_eq!(fresh_before.response.matches, vec![before.clone()]);

    let disk_cold =
        run_disk_query(worker, &cache_dir, &workspace, QUERY_TARGET).expect("disk cold");
    assert_eq!(disk_cold.response.status, "found");
    assert_eq!(disk_cold.response.cache_state, CacheState::DiskRebuild);
    assert_eq!(disk_cold.response.matches, vec![before.clone()]);

    let disk_warm =
        run_disk_query(worker, &cache_dir, &workspace, QUERY_TARGET).expect("disk warm");
    assert_eq!(disk_warm.response.status, "found");
    assert_eq!(disk_warm.response.cache_state, CacheState::DiskHit);
    assert_eq!(disk_warm.response.matches, vec![before.clone()]);

    let mem_cold = memory.query(&workspace, QUERY_TARGET).expect("memory cold");
    assert_eq!(mem_cold.response.status, "found");
    assert_eq!(mem_cold.response.cache_state, CacheState::MemoryRebuild);
    assert_eq!(mem_cold.response.matches, vec![before.clone()]);

    let mem_warm = memory.query(&workspace, QUERY_TARGET).expect("memory warm");
    assert_eq!(mem_warm.response.status, "found");
    assert_eq!(mem_warm.response.cache_state, CacheState::MemoryHit);
    assert_eq!(mem_warm.response.matches, vec![before]);

    // Edit the declaration: shift line 5 -> line 9 and change signature.
    fs::write(workspace.join("src/engine.rs"), ENGINE_AFTER_EDIT).expect("edit src/engine.rs");

    let fresh_after = run_fresh_query(worker, &workspace, QUERY_TARGET).expect("fresh after");
    assert_eq!(fresh_after.response.status, "found");
    assert_eq!(fresh_after.response.matches, vec![after.clone()]);

    let disk_after =
        run_disk_query(worker, &cache_dir, &workspace, QUERY_TARGET).expect("disk after");
    assert_eq!(disk_after.response.status, "found");
    assert_eq!(disk_after.response.cache_state, CacheState::DiskRebuild);
    assert_eq!(disk_after.response.matches, vec![after.clone()]);

    let mem_after = memory
        .query(&workspace, QUERY_TARGET)
        .expect("memory after");
    assert_eq!(mem_after.response.status, "found");
    assert_eq!(mem_after.response.cache_state, CacheState::MemoryRebuild);
    assert_eq!(mem_after.response.matches, vec![after]);

    // Explicitly record stable rust-analyzer availability without installing anything.
    match probe_stable_rust_analyzer() {
        RustAnalyzerAvailability::Available { version, .. } => {
            assert!(
                !version.is_empty(),
                "stable rust-analyzer returned empty version"
            );
        }
        RustAnalyzerAvailability::Unsupported { reason } => {
            assert!(
                !reason.is_empty(),
                "unsupported mode must record an explicit reason"
            );
        }
    }
}

#[test]
fn negative_branch_switch_removes_declaration_no_stale_answer() {
    let temp = TempDirGuard::new("negative-branch");
    let workspace = temp.path().join("repo");
    let cache_dir = temp.path().join("disk-cache");
    write_fixture_workspace(&workspace, ENGINE_BEFORE_EDIT);

    run_isolated_git(&workspace, &["init", "-b", "with-decl"]);
    run_isolated_git(&workspace, &["config", "user.name", "Fixture Bot"]);
    run_isolated_git(
        &workspace,
        &["config", "user.email", "fixture@example.invalid"],
    );
    run_isolated_git(&workspace, &["add", "."]);
    run_isolated_git(
        &workspace,
        &["commit", "-m", "initial snapshot with compute_score"],
    );

    run_isolated_git(&workspace, &["checkout", "-b", "without-decl"]);
    fs::write(workspace.join("src/engine.rs"), ENGINE_REMOVED).expect("remove declaration");
    run_isolated_git(&workspace, &["add", "src/engine.rs"]);
    run_isolated_git(&workspace, &["commit", "-m", "remove compute_score"]);

    // Start on branch with declaration and warm all caches.
    run_isolated_git(&workspace, &["checkout", "with-decl"]);

    let worker = Path::new(WORKER_BIN);
    let expected = expected_before_edit();
    let (mut memory, _) = InMemorySession::start(worker).expect("start memory session");

    let fresh_present = run_fresh_query(worker, &workspace, QUERY_TARGET).expect("fresh present");
    assert_eq!(fresh_present.response.matches, vec![expected.clone()]);

    let disk_present =
        run_disk_query(worker, &cache_dir, &workspace, QUERY_TARGET).expect("disk present");
    assert_eq!(disk_present.response.matches, vec![expected.clone()]);

    let mem_present = memory
        .query(&workspace, QUERY_TARGET)
        .expect("memory present");
    assert_eq!(mem_present.response.matches, vec![expected.clone()]);

    // Switch branches to remove the declaration: any stale answer excludes that mode.
    run_isolated_git(&workspace, &["checkout", "without-decl"]);

    let fresh_absent = run_fresh_query(worker, &workspace, QUERY_TARGET).expect("fresh absent");
    assert_eq!(fresh_absent.response.status, "not_found");
    assert!(fresh_absent.response.matches.is_empty());

    let disk_absent =
        run_disk_query(worker, &cache_dir, &workspace, QUERY_TARGET).expect("disk absent");
    assert_eq!(disk_absent.response.status, "not_found");
    assert_eq!(disk_absent.response.cache_state, CacheState::DiskRebuild);
    assert!(disk_absent.response.matches.is_empty());

    let mem_absent = memory
        .query(&workspace, QUERY_TARGET)
        .expect("memory absent");
    assert_eq!(mem_absent.response.status, "not_found");
    assert_eq!(mem_absent.response.cache_state, CacheState::MemoryRebuild);
    assert!(mem_absent.response.matches.is_empty());

    // Post-failure recovery control: switch back to `with-decl` and verify clean resolution.
    run_isolated_git(&workspace, &["checkout", "with-decl"]);

    let disk_restored =
        run_disk_query(worker, &cache_dir, &workspace, QUERY_TARGET).expect("disk restored");
    assert_eq!(disk_restored.response.status, "found");
    assert_eq!(disk_restored.response.matches, vec![expected.clone()]);

    let mem_restored = memory
        .query(&workspace, QUERY_TARGET)
        .expect("memory restored");
    assert_eq!(mem_restored.response.status, "found");
    assert_eq!(mem_restored.response.matches, vec![expected]);
}

#[test]
fn regression_interrupted_update_restart_replays_original_snapshot() {
    let temp = TempDirGuard::new("regression-interrupted");
    let workspace = temp.path().join("workspace");
    let cache_dir = temp.path().join("disk-cache");
    write_fixture_workspace(&workspace, ENGINE_BEFORE_EDIT);

    let worker = Path::new(WORKER_BIN);
    let expected = expected_before_edit();

    // 1. Disk-backed mode: warm cache, simulate interrupted update, then replay original snapshot.
    let disk_initial =
        run_disk_query(worker, &cache_dir, &workspace, QUERY_TARGET).expect("disk initial");
    assert_eq!(disk_initial.response.matches, vec![expected.clone()]);

    simulate_interrupted_update(&cache_dir).expect("simulate interrupted disk update");

    let disk_recovered =
        run_disk_query(worker, &cache_dir, &workspace, QUERY_TARGET).expect("disk recovered");
    assert_eq!(disk_recovered.response.status, "found");
    assert_eq!(
        disk_recovered.response.cache_state,
        CacheState::DiskRecovered
    );
    assert_eq!(disk_recovered.response.matches, vec![expected.clone()]);

    // Subsequent query after recovery must hit the cleanly rebuilt cache.
    let disk_post_recovery_hit =
        run_disk_query(worker, &cache_dir, &workspace, QUERY_TARGET).expect("disk post hit");
    assert_eq!(disk_post_recovery_hit.response.status, "found");
    assert_eq!(
        disk_post_recovery_hit.response.cache_state,
        CacheState::DiskHit
    );
    assert_eq!(
        disk_post_recovery_hit.response.matches,
        vec![expected.clone()]
    );

    // 2. In-memory mode: warm session, abruptly kill worker, restart, and replay original snapshot.
    let (mut memory, _) = InMemorySession::start(worker).expect("start memory session");
    let mem_initial = memory
        .query(&workspace, QUERY_TARGET)
        .expect("memory initial");
    assert_eq!(mem_initial.response.matches, vec![expected.clone()]);

    memory.kill_abruptly().expect("kill memory worker");

    let (mut restarted, _) = InMemorySession::start(worker).expect("restart memory session");
    let mem_replayed = restarted
        .query(&workspace, QUERY_TARGET)
        .expect("memory replayed");
    assert_eq!(mem_replayed.response.status, "found");
    assert_eq!(mem_replayed.response.cache_state, CacheState::MemoryRebuild);
    assert_eq!(mem_replayed.response.matches, vec![expected]);
}

#[test]
fn paired_cold_warm_comparison_and_summary() {
    let temp = TempDirGuard::new("paired-summary");
    let workspace = temp.path().join("workspace");
    let cache_dir = temp.path().join("disk-cache");
    write_fixture_workspace(&workspace, ENGINE_BEFORE_EDIT);

    let worker = Path::new(WORKER_BIN);
    let expected = expected_before_edit();

    // Cold samples (explicitly separated from warm samples).
    let fresh_cold = run_fresh_query(worker, &workspace, QUERY_TARGET).expect("fresh cold");
    assert_eq!(fresh_cold.response.matches, vec![expected.clone()]);

    let disk_cold =
        run_disk_query(worker, &cache_dir, &workspace, QUERY_TARGET).expect("disk cold");
    assert_eq!(disk_cold.response.cache_state, CacheState::DiskRebuild);
    assert_eq!(disk_cold.response.matches, vec![expected.clone()]);

    let (mut memory, memory_startup_us) =
        InMemorySession::start(worker).expect("start memory session");
    let memory_cold = memory.query(&workspace, QUERY_TARGET).expect("memory cold");
    assert_eq!(memory_cold.response.cache_state, CacheState::MemoryRebuild);
    assert_eq!(memory_cold.response.matches, vec![expected.clone()]);

    // Warm interleaved paired comparisons (5 pairs alternating control/candidate order).
    let disk_pairs = run_interleaved_pairs(
        5,
        || {
            let m = run_fresh_query(worker, &workspace, QUERY_TARGET)?;
            assert_eq!(m.response.matches, vec![expected.clone()]);
            Ok::<u64, String>(m.wall_us)
        },
        || {
            let m = run_disk_query(worker, &cache_dir, &workspace, QUERY_TARGET)?;
            assert_eq!(m.response.cache_state, CacheState::DiskHit);
            assert_eq!(m.response.matches, vec![expected.clone()]);
            Ok::<u64, String>(m.wall_us)
        },
    )
    .expect("disk paired run");

    let memory_pairs = run_interleaved_pairs(
        5,
        || {
            let m = run_fresh_query(worker, &workspace, QUERY_TARGET)?;
            assert_eq!(m.response.matches, vec![expected.clone()]);
            Ok::<u64, String>(m.wall_us)
        },
        || {
            let m = memory.query(&workspace, QUERY_TARGET)?;
            assert_eq!(m.response.cache_state, CacheState::MemoryHit);
            assert_eq!(m.response.matches, vec![expected.clone()]);
            Ok::<u64, String>(m.wall_us)
        },
    )
    .expect("memory paired run");

    let disk_cmp = evaluate_pairs(&disk_pairs).expect("evaluate disk pairs");
    let memory_cmp = evaluate_pairs(&memory_pairs).expect("evaluate memory pairs");
    let memory_rss_bytes = memory.sample_rss_bytes();
    let memory_idle_cpu_ms = memory.measure_idle_cpu_ms(Duration::from_millis(200));
    let ra_status = probe_stable_rust_analyzer();

    for pair in &disk_pairs {
        let order = if pair.control_first {
            "control-first"
        } else {
            "candidate-first"
        };
        println!(
            "PAIR | candidate={} | pair={} | order={} | control_us={} | candidate_us={}",
            LookupMode::DiskBackedProcess.as_str(),
            pair.pair_index,
            order,
            pair.control_us,
            pair.candidate_us
        );
    }
    for pair in &memory_pairs {
        let order = if pair.control_first {
            "control-first"
        } else {
            "candidate-first"
        };
        println!(
            "PAIR | candidate={} | pair={} | order={} | control_us={} | candidate_us={}",
            LookupMode::InMemoryProcess.as_str(),
            pair.pair_index,
            order,
            pair.control_us,
            pair.candidate_us
        );
    }

    println!(
        "SUMMARY | mode={} (control vs {}) | startup_us={} | cold_first_answer_us={} | warm_median_us={} | warm_iqr_us={}",
        LookupMode::FreshProcess.as_str(),
        LookupMode::DiskBackedProcess.as_str(),
        fresh_cold.startup_us,
        fresh_cold.total_us,
        disk_cmp.control.median_us,
        disk_cmp.control.iqr_us
    );
    println!(
        "SUMMARY | mode={} | startup_us={} | cold_first_answer_us={} | warm_median_us={} | warm_iqr_us={} | baseline_var_us={} | verdict={}",
        LookupMode::DiskBackedProcess.as_str(),
        disk_cold.startup_us,
        disk_cold.total_us,
        disk_cmp.candidate.median_us,
        disk_cmp.candidate.iqr_us,
        disk_cmp.baseline_variation_us,
        disk_cmp.verdict.as_str()
    );
    println!(
        "SUMMARY | mode={} (control vs {}) | startup_us={} | cold_first_answer_us={} | warm_median_us={} | warm_iqr_us={}",
        LookupMode::FreshProcess.as_str(),
        LookupMode::InMemoryProcess.as_str(),
        fresh_cold.startup_us,
        fresh_cold.total_us,
        memory_cmp.control.median_us,
        memory_cmp.control.iqr_us
    );
    println!(
        "SUMMARY | mode={} | startup_us={} | cold_query_us={} | cold_first_answer_us={} | warm_median_us={} | warm_iqr_us={} | baseline_var_us={} | verdict={} | rss_bytes={:?} | idle_cpu_200ms_ms={:?}",
        LookupMode::InMemoryProcess.as_str(),
        memory_startup_us,
        memory_cold.wall_us,
        memory_cold.total_us,
        memory_cmp.candidate.median_us,
        memory_cmp.candidate.iqr_us,
        memory_cmp.baseline_variation_us,
        memory_cmp.verdict.as_str(),
        memory_rss_bytes,
        memory_idle_cpu_ms
    );
    println!(
        "SUMMARY | mode={} | availability={}",
        LookupMode::RustAnalyzer.as_str(),
        ra_status.sanitized_summary()
    );
}
