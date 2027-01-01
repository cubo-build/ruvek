# ADR 0001: Occurrence-Level Baseline Comparison Against a Trusted Git Base

- **Issue**: `cubo-build/ruvek#8`
- **Status**: **Deferred** (insufficient full-matrix execution evidence; standalone fixture crate and local macOS runs are still pending)
- **Scope**: Fixture and decision record only; production code in `crates/ruvek/src/`, product dependencies, and CI workflows are unchanged.
- **Proposed integration point**: `crates/ruvek/src/check/baseline`
- **Report contract compatibility**: Reconciled with `ruvek::check` report schema v1 merged on `main` (`f543a3fb`, PR #90)

## Context

A count-only baseline allows a newly introduced violation to cancel out a fixed violation in the same file, keeping the count flat (`1 -> 1`) while silently admitting a regression. Issue `cubo-build/ruvek#8` evaluates comparing findings against an immutable Git base by occurrence (rule, verified path/module/item mapping, normalized context, and multiplicity) while loading policy from the protected base and preserving existing debt in the report.

## Candidate Architecture (Fixture Only)

Production behavior under `crates/ruvek/src/` is untouched. The candidate is evaluated through two complementary fixture layers:

1. **Workspace integration fixture (`crates/ruvek/tests/baseline_fixture.rs`) — exercised by default CI**:
   - Invokes `ruvek::check::check` directly on materialized immutable `BASE` and `HEAD` Git snapshots using the delivered `CheckReport` schema v1 contract (`SCHEMA_VERSION`, `CheckOutcome`, `CheckReport`, `CheckDiagnostic::excerpt`).
   - Loads `.ruvek-policy.toml` strictly from immutable `BASE`; missing, malformed, or unreadable protected base policy fails closed with `CheckOutcome::Incomplete` (`CoverageGap::InvalidBasePolicy`) instead of defaulting to empty rules.
   - Uses both immutable tree snapshots (`git ls-tree -r -z BASE` and `HEAD` blob OIDs) to detect when a `git diff --find-renames` target has multiple disappeared base-file candidates of identical content, rejecting Git's arbitrary tie-break (`R100` + `D`) as proof of correspondence and reporting `CheckOutcome::Incomplete`.
   - Covers nine integration tests: unambiguous rename control, duplicate-content origin ambiguity regression, flat-count remove+add swap with head policy weakening, multiplicity and moved duplicate into renamed module with weakened head policy, missing base + deletion, missing/invalid/unreadable base policy, partial scan with syntax error, valid policy control vs. head policy change, and moving a violation from `m1::dup` to `m2::dup` with flat count and intact policy (comparing count-only control vs. occurrence candidate on the identical real Git revisions while preserving both revisions and full occurrence records).
2. **Standalone isolated fixture crate (`fixtures/check-baseline/`) — outside `[workspace].members`**:
   - Has its own `[workspace]` table in `fixtures/check-baseline/Cargo.toml` so it builds and tests independently using only Rust Stable (`edition = "2024"`) and the same dependencies as `crates/ruvek` (`proc-macro2`, `syn`).
   - Houses the protected-base ratchet (`src/baseline/`, including `BaseSnapshot::integrity` / `BASE_RATCHET_INTEGRITY` for baseline-file tampering and `FILE_READ_ERROR` non-exemption), syntax-level item/module occurrence matcher (`src/new_since/`), PR #90 report bridge (`src/report_bridge.rs`, separating `AmbiguousPathMapping` from `AmbiguousCandidateOrigins`), and standalone tests (`tests/baseline.rs`, `tests/baseline/evaluation.rs`, `tests/comparison_controls.rs`).

## Control vs. Candidate Comparison on Identical Inputs

Controls and candidate are evaluated on identical repository revisions, varying one factor at a time. Real `ruvek::check` inputs (`crates/ruvek/tests/baseline_fixture.rs`) and standalone shell/synthetic inputs (`fixtures/check-baseline/`) are kept separate below:

| # | Single-factor scenario (input source) | Control: Full Scan (`HEAD` only) | Control: File-Count Baseline | Candidate: Protected-Base Occurrence Comparison | Observed Git Diff / Outcome |
| --- | --- | --- | --- | --- | --- |
| 1 | Unambiguous rename (`src/old_mod.rs -> src/new_mod.rs`, real `ruvek::check`) | Fails on existing debt (`1` violation) | Fails unless entry key is renamed | `passed`, `existing_debt = 1`, `introduced = 0` | `R100 src/old_mod.rs -> src/new_mod.rs`; 1 disappeared origin -> unambiguous |
| 2a | Remove `old_case` + add `new_case` (flat count `1 -> 1`) + head policy edit (real `ruvek::check`) | Reports `1` violation (no debt distinction) | **False pass** (`1 == 1`) under count-only | `violation`, `introduced = 1`, `fixed_count = 1`, `weakened_policy_rules = ["test-conditional-assertion"]` | `M .ruvek-policy.toml`, `M src/lib.rs` |
| 2b | Move violation from `m1::dup` to `m2::dup` in same file, flat count `1 -> 1`, policy intact (real `ruvek::check`) | Reports `1` violation (no debt distinction) | **False pass** (`evaluate_count_only_control == Passed`) on identical real inputs | `violation`, `introduced_records = [m2::dup]`, `unmatched_base_records = [m1::dup]`, both revisions preserved | Enclosing module scope separates `m1::dup` from `m2::dup` without policy changes |
| 3a | Multiplicity (real `ruvek::check`, workspace test): `2 -> 3` identical `fn dup()` across distinct modules (`m1`, `m2` -> `m1`, `m2`, `m3`) | Reports `3` violations | Detects `+1` count only | `violation`, `existing_debt = 2`, `introduced = 1` | `test-conditional-assertion` reports once per `#[test]` function; enclosing modules distinguish `m1`, `m2`, `m3` |
| 3b | Multiplicity (synthetic fixture, `fixtures/check-baseline`): `2 -> 3` identical lines in one `fn dup()` | Reports `3` synthetic diagnostics | Detects `+1` count only | `violation`, `existing_debt = 2`, `introduced = 1` | Standalone shell fixture (`run_scenarios.sh`) records `M src/lib.rs` (`+1` insertion) |
| 4a | Duplicate moved into renamed module (`legacy -> modern`) + added `m3::dup` + weakened head policy (real `ruvek::check`, workspace test) | Reports `0` if head policy is trusted | Vulnerable if head policy is trusted | `violation`, `existing_debt = 2` preserved, `introduced = 1`, `weakened_policy_rules = ["test-conditional-assertion"]` | Distinct real multi-module input in `crates/ruvek/tests/baseline_fixture.rs` |
| 4b | Single-function duplicate moved into renamed module + weakened head policy (standalone shell fixture `run_scenarios.sh`) | N/A (shell diff only) | N/A (shell diff only) | Modeled separately in `fixtures/check-baseline/tests/comparison_controls.rs` | Shell fixture records `R077 src/legacy.rs -> src/modern.rs`, `M .ruvek-policy.toml` |
| 5a | Duplicate-content origins (`src/a.rs`, `src/b.rs` identical -> `src/merged.rs`, real `ruvek::check`) | Reports `1` violation | Ambiguous | `incomplete` (`AmbiguousCandidateOrigins`) | Git tie-breaks into `R100 src/a.rs -> src/merged.rs` + `D src/b.rs`; two-snapshot blob-OID check rejects it |
| 5b | Explicit duplicate target mapping (`a.rs`, `b.rs` distinct -> `merged.rs`, standalone fixture) | Reports `1` violation | Ambiguous | `incomplete` (`AmbiguousPathMapping`) | Covered separately from `AmbiguousCandidateOrigins` in `fixtures/check-baseline/tests/comparison_controls.rs` |
| 6 | Missing base reference, invalid/missing/unreadable base policy, or partial scan with syntax error (real `ruvek::check`) | Reports head only (or `incomplete` on head parse error) | Cannot validate ratchet | `incomplete` (`MissingBaseRevision`, `InvalidBasePolicy`, or `IncompleteScan`), fails closed | `git rev-parse --verify` exit `!= 0`; broken syntax or bad policy never defaults to empty |
| 7 | Deletion of file with existing debt (`src/obsolete.rs`, real `ruvek::check`) | `passed` (`0` findings) | Marks stale exemption | `passed`, `existing_debt = 0`, `introduced = 0`, `fixed_count = 1` | `D src/obsolete.rs` |

### Distinction Between Policy Editing and Baseline Tampering

- **Head policy editing** (`.ruvek-policy.toml` modified on `HEAD` to drop required rules): tested in both `crates/ruvek/tests/baseline_fixture.rs` and `fixtures/check-baseline/tests/comparison_controls.rs`. Policy is loaded strictly from immutable `BASE`; weakening is surfaced in `weakened_policy_rules` (`Violation`), while a missing, malformed, or unreadable base policy fails closed as `Incomplete`.
- **Baseline file tampering** (hand-editing `.ruvek/baseline/<rule>/<key>.toml` on `HEAD` to add or raise accepted debt counts): tested in `fixtures/check-baseline/tests/baseline.rs` and `fixtures/check-baseline/tests/comparison_controls.rs` via `BaseSnapshot::integrity` (`BASE_RATCHET_INTEGRITY`), which compares the head baseline store against the immutable `BASE` snapshot.

### Observable Cost

- **Full scan control**: `1` `ruvek::check::check` tree scan of `HEAD`; zero Git subprocesses.
- **Candidate**: `2` full `ruvek::check::check` scans (materialized `BASE` + `HEAD`) plus Git metadata calls (`rev-parse`, `ls-tree -r -z` x2, `cat-file` materialization, `diff --find-renames --name-status -z`) and temporary directory I/O proportional to tracked source files.

## Observed Evidence and Omissions

### Platform and Toolchain

- **Local platform**: macOS 26.6.2 (`arm64`), `git version 2.54.0 (Apple Git-157)`, `rustc 1.100.1 (20ddd0171 2026-11-25)`, `rustfmt 1.11.0-stable (20ddd01716 2026-11-25)`.

### Executed Evidence

- **Standalone fixture crate on macOS (`fixtures/check-baseline/Cargo.toml`)** — executed offline with `CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`, exclusive temporary `CARGO_TARGET_DIR`, and `nice -n 10`:
  - `cargo +stable test --manifest-path fixtures/check-baseline/Cargo.toml --offline` — **passed** (`81 passed; 0 failed`: 35 unit tests, 30 `tests/baseline.rs` including `baseline/evaluation.rs`, 9 `tests/comparison_controls.rs`, and 7 doctests).
  - `cargo +stable clippy --manifest-path fixtures/check-baseline/Cargo.toml --all-targets --offline -- -D warnings` — **passed** (`0 warnings`).
- **Hosted CI on Draft PR #93 (`5c9fb69`)**: `CI/verify (ubuntu-latest)` and `CI/verify (windows-latest)` passed for the workspace checks (`fmt`, `clippy --workspace --all-targets -D warnings`, `test --workspace`, `doc --workspace`) covering the previous 8 integration tests in `crates/ruvek/tests/baseline_fixture.rs`. Hosted CI does **not** compile or test `fixtures/check-baseline/`.
- **Local lightweight checks (current revision)**:
  - `sh fixtures/check-baseline/git-diff/run_scenarios.sh` — **passed** (raw output in [`fixtures/check-baseline/git-diff/observed-outcomes.md`](../../fixtures/check-baseline/git-diff/observed-outcomes.md)).
  - `rustfmt --edition 2024 --check crates/ruvek/tests/baseline_fixture.rs $(find fixtures/check-baseline -name '*.rs' | sort)` — **passed**.
  - `git diff --check` — **passed**.

### Remaining Omissions (Not Yet Executed)

1. Hosted CI re-run on the updated revision (9 integration tests in `crates/ruvek/tests/baseline_fixture.rs`, adding `moving_violation_from_m1_to_m2_with_flat_count_and_intact_policy_blocks` and preserving full records/revisions).
2. Local macOS validation of the root workspace (`cargo +stable test --workspace --locked --offline` and `clippy`).
3. End-to-end cost and latency measurement on larger multi-crate repositories.

## Decision

**Defer adoption.**

Adoption into `crates/ruvek/src/check/baseline` remains **deferred** until hosted CI validates the 9-test workspace revision, local macOS workspace validation runs, and end-to-end cost/latency on multi-crate repositories is measured.
