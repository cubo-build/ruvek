# ADR 0013: Compare Incremental Query Lifetimes on Stable Rust

- **Issue**: `cubo-build/ruvek#79`
- **Status**: **Deferred** (reproducible isolated fixture and measurement harness prepared on Rust Stable `edition = "2024"`; local builds, tests, Clippy, and timing/memory measurements on macOS were intentionally not executed per the 2027-01-02 remote-CI-only validation directive; `.github/workflows/ci.yml` now automatically runs `fmt`, `clippy -D warnings`, and `test` on `fixtures/project-lookup/` across `ubuntu-latest` and `windows-latest`, while raw comparative benchmark collection with `--nocapture` on a dedicated run remains separate; adoption into `crates/ruvek/src/project/lookup` remains deferred until raw paired measurements and large-workspace / `rust-analyzer` evaluations are recorded)
- **Scope**: Reproducible isolated fixture and decision record only; production code under `crates/ruvek/src/`, CLI commands, public API, root `Cargo.toml`, presets, and CI workflows are unchanged.
- **Dependencies**: `cubo-build/ruvek#47` (`crates/ruvek/src/project/symbols`)
- **Proposed integration point**: `crates/ruvek/src/project/lookup` (reusing `crates/ruvek/src/project/symbols` and `crates/ruvek/src/project/manifests`)

## Context

Ranking or symbol-extraction quality alone does not establish the runtime, memory, or operational cost of retaining an index across queries. Before introducing any persistent cache, background worker, or external language-server bridge under `crates/ruvek/src/project/lookup`, issue `cubo-build/ruvek#79` compares four query lifetimes on identical known-answer inputs using official stable Rust:

1. **Fresh process (Control, `fresh-process`)**: spawns a fresh subprocess per query, builds `ruvek::project::symbols::SymbolSnapshot` from scratch, answers the query, and exits.
2. **Disk-backed process (`disk-backed`)**: spawns a subprocess per query backed by a revision-checked, checksummed, atomically written disk cache (`index.cache`). On a warm hit whose content-addressed workspace digest matches, `syn` parsing is skipped; on edits, branch switches, or corrupt/truncated cache state, the cache fails closed and rebuilds atomically.
3. **Local in-memory process (`in-memory`)**: spawns a short-lived local subprocess scoped strictly to the caller session (RAII `Drop` sends `QUIT` and reaps; no persistent service is installed). On each query it verifies the live content-addressed workspace digest and serves directly from memory on a hit or rebuilds in place on change.
4. **Compatible `rust-analyzer` session on official stable Rust (`rust-analyzer-stable`)**: probed read-only via `rustup which --toolchain stable rust-analyzer` without installing components or falling back to nightly toolchains. Even when a compatible binary is present in an official stable toolchain on a runner, this fixture only records sanitized availability (`session_exercised=false`) and does **not** launch or exercise a live `rust-analyzer` LSP session.

## Candidate Architecture (Isolated Fixture Only)

Production code under `crates/ruvek/src/` is untouched. The investigation lives in a standalone crate at [`fixtures/project-lookup/`](../../fixtures/project-lookup/) outside root `[workspace].members`, depending only on `ruvek` (`default-features = false, features = ["check"]`, reusing `ruvek::project::symbols` from `#47`):

- **Source text cache (`src/source_text.rs`)**: mechanically transferred pure-`std` `SourceFile` and `is_rust` module from the W01 slice (`LICENSE-APACHE` and `LICENSE-MIT` preserved alongside, including its `2` built-in unit tests).
- **Revision-bound disk cache (`src/disk_cache.rs`)**: computes a fast content-addressed FNV-1a workspace digest over `Cargo.toml` and `.rs` files (skipping `.git`, `target`, symlinks, and `.lookup*` directories) without invoking `syn`; persists `RUVEK-LOOKUP-CACHE-V1` with a 64-bit checksum via temporary file + `sync_all()` + `fs::rename`; rejects missing, stale, or corrupt caches fail-closed; provides `simulate_interrupted_update` to inject a truncated primary cache and stray `.tmp` file for crash-recovery testing.
- **Line-delimited IPC protocol (`src/protocol.rs`)**: pure-`std` escaped tab-delimited `QUERY` / `OK` / `ERR` wire codec between the harness and `lookup_worker` (with round-trip unit test).
- **Read-only `rust-analyzer` probe (`src/probe.rs`)**: checks `rustup which --toolchain stable rust-analyzer` and `--version` without installing anything; maps every outcome to fixed canonical codes (`RustAnalyzerAvailability` / `UnsupportedReason`) without echoing host paths or `stderr`, and marks `session_exercised=false` even when available.
- **Cold/warm & paired interleaved statistics (`src/stats.rs`)**: pure-`std` paired A/B alternation (`control` vs. `candidate` alternating order across pairs, inspired by capability R11), separating cold and warm samples, computing median and IQR baseline variation, and rejecting gains within baseline variation (`ComparisonVerdict::WithinBaselineVariation`) unless a strict majority of pairs and the median delta both exceed baseline variation (with `3` unit tests).
- **Subprocess harnesses and worker (`src/runner.rs`, `src/bin/lookup_worker.rs`)**: executes `fresh`, `disk`, and `memory` modes identically over `ruvek::project::symbols`, capturing wall-clock startup/query latency, Unix `ps -o rss=` resident memory, and Unix `ps -o cputime=` idle CPU over a `200 ms` idle window (explicitly returning `None` on non-Unix platforms).

## Fixture Inputs and Controls

[`fixtures/project-lookup/tests/lookup_investigation.rs`](../../fixtures/project-lookup/tests/lookup_investigation.rs) defines a deterministic synthetic crate `demo-crate` (`Cargo.toml`, `src/lib.rs`, `src/alpha.rs`, `src/engine.rs`) and evaluates four scenarios on identical inputs:

1. **Control — before and after edit (`control_before_and_after_edit_all_available_modes`)**:
   - Independent expected location before edit: `demo_crate::engine::compute_score` at `src/engine.rs:5:8` with signature `pub fn compute_score(value: u64) -> u64`.
   - Single-factor edit: updates `src/engine.rs` by inserting doc lines and `DEFAULT_WEIGHT` and adding `weight: u64`, shifting the independent expected location to `src/engine.rs:9:8` with signature `pub fn compute_score(value: u64, weight: u64) -> u64`.
   - Verifies exact resolution in `fresh-process`, `disk-backed` (cold rebuild -> warm hit -> post-edit rebuild), and `in-memory` (cold rebuild -> warm hit -> post-edit rebuild), and verifies explicit availability/unsupported reporting for `rust-analyzer-stable`.
2. **Negative case — branch switch removing declaration (`negative_branch_switch_removes_declaration_no_stale_answer`)**:
   - Initializes an isolated temporary `git` repository (clearing `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_COMMON_DIR`, `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_SYSTEM`) with branches `with-decl` and `without-decl` (which replaces `compute_score` with `fallback_score`).
   - Warms all available modes on `with-decl`, switches to `without-decl`, and asserts `status == "not_found"` with `0` matches in every mode (any stale answer fails the test and excludes that mode).
   - Post-failure recovery control: switches back to `with-decl` and asserts clean resolution of `src/engine.rs:5:8`.
3. **Regression — restart after interrupted update (`regression_interrupted_update_restart_replays_original_snapshot`)**:
   - `disk-backed`: warms cache, calls `simulate_interrupted_update` (orphan `.tmp` + truncated/corrupt `index.cache`), replays the original snapshot, asserts `CacheState::DiskRecovered` with exact expected location, and verifies the subsequent query achieves `CacheState::DiskHit`.
   - `in-memory`: warms session, abruptly terminates the worker (`kill_abruptly`), starts a new `InMemorySession`, replays the original snapshot, and asserts `CacheState::MemoryRebuild` with exact expected location.
4. **Paired cold/warm comparison (`paired_cold_warm_comparison_and_summary`)**:
   - Measures `startup_us` (spawn to `PING`/`PONG` readiness) and `cold_first_answer_us` (`startup_us + cold_query_us`, recorded strictly before process exit) using the exact same milestones across `fresh-process`, `disk-backed`, and `in-memory`, emits every raw interleaved pair (`PAIR | ...`) and both paired control baselines (`fresh-process` vs. `disk-backed` and `fresh-process` vs. `in-memory`), captures `in-memory` RSS and `200 ms` idle CPU, and emits a fixed canonical `rust-analyzer-stable` availability code (never echoing host paths or `stderr`, and marking `session_exercised=false` even if available).

## Observed Outcomes, Availability, and Omissions

### Read-Only Host Toolchain Observation (macOS `arm64`, 2027-01-02)

- **Observed toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`, active default `stable-aarch64-apple-darwin`.
- **`rust-analyzer` availability on official stable Rust**: **Unsupported** (`rustup which --toolchain stable rust-analyzer` reported `error: unknown binary 'rust-analyzer' in toolchain 'stable-aarch64-apple-darwin'`; no `rust-analyzer` binary is installed in any rustup toolchain, `/opt/homebrew/bin`, or `/usr/local/bin`). Per issue `#79` scope, no binary or component was installed.

### Execution Status and Raw Measurement Omission

Per the 2027-01-02 remote-CI-only validation directive, **no local Cargo builds, tests, Clippy runs, or latency/RAM/CPU measurements were executed on macOS** (only standalone `rustfmt --edition 2024` formatting was performed locally).

| Mode | Cold Startup | First Correct Answer (Cold) | Warm Median / IQR (5 Paired) | Peak / Sampled RSS | Idle CPU (200 ms) | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `fresh-process` (Control) | Pending remote CI | Pending remote CI | Pending remote CI | Pending remote CI | `0` (no resident process) | **Pending remote CI execution** |
| `disk-backed` | Pending remote CI | Pending remote CI | Pending remote CI | Pending remote CI | `0` (no resident process) | **Pending remote CI execution** |
| `in-memory` | Pending remote CI | Pending remote CI | Pending remote CI | Pending remote CI | Pending remote CI | **Pending remote CI execution** |
| `rust-analyzer-stable` | N/A | N/A | N/A | N/A | N/A | **Unsupported / unexercised** (absent on macOS stable; fixture probes read-only and does not run an LSP session even if available) |

### Explicit Limits, CI Validation vs. Benchmark Collection, and Required Commands

1. **Automated CI validation vs. raw benchmark collection**: `.github/workflows/ci.yml` (`ubuntu-latest`, `windows-latest`) automatically validates every locked standalone fixture under `fixtures/*/Cargo.lock` — including `fixtures/project-lookup/` — with `cargo +stable fmt --all -- --check`, `cargo +stable fetch --locked`, `cargo +stable clippy --all-targets --locked --offline -- -D warnings`, and `cargo +stable test --locked --offline -- --test-threads=1`. That proves cross-platform compilation, lint cleanliness, and control/negative/regression correctness, but standard CI suppresses test stdout (no `--nocapture`) and runs on shared virtualized runners; raw latency, RSS, and idle CPU benchmark tables should be captured separately on a controlled run using:
   ```sh
   cargo +stable test --manifest-path fixtures/project-lookup/Cargo.toml --locked --offline -- --nocapture --test-threads=1
   ```
2. **Platform-specific RAM/CPU sampling**: `ps -o rss=` and `ps -o cputime=` are sampled on Unix targets (`ubuntu-latest`, macOS) and explicitly reported as `None` on Windows (`windows-latest`), and `fresh-process` / `disk-backed` short-lived subprocess peak RSS is not captured via `getrusage` in pure `std` without `libc`.
3. **No large-workspace benchmark**: The synthetic fixture exercises a 3-file crate (`demo-crate`) to verify correctness, invalidation, recovery, and paired cold/warm separation; multi-crate workspace scaling remains unmeasured.
4. **`rust-analyzer-stable` not exercised**: Even on runners where `rust-analyzer` is installed in official `stable`, this fixture only reports sanitized read-only availability (`session_exercised=false`) and does not run a live LSP session; evaluating live `rust-analyzer` query latency requires a dedicated LSP harness in a follow-up once controlled benchmark evidence for the Rust-native modes is collected.
5. **No production integration**: Wiring into `crates/ruvek/src/project/lookup` is intentionally excluded.

## Decision

**Defer adoption.**

The isolated fixture establishes the exact control (`fresh-process`), candidates (`disk-backed`, `in-memory`), read-only `rust-analyzer-stable` availability probe (explicitly **Unsupported** on official stable Rust where absent), edit/branch-switch invalidation controls, interrupted-update crash-recovery regressions, and paired cold/warm baseline-variation statistics required by `cubo-build/ruvek#79`. While `.github/workflows/ci.yml` automatically validates `fixtures/project-lookup/` (`fmt`, `clippy -D warnings`, and `test`) on `ubuntu-latest` and `windows-latest`, local macOS execution was omitted under the remote-CI-only validation directive and raw comparative benchmark collection (`--nocapture` on a controlled run), large-workspace scaling, and live `rust-analyzer` evaluation remain unrecorded. Adoption into `crates/ruvek/src/project/lookup` is therefore **deferred**.
