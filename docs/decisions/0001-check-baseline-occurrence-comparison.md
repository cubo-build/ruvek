# ADR 0001: Occurrence-Level Baseline Comparison Against a Trusted Git Base

- **Issue**: `cubo-build/ruvek#8`
- **Status**: **Deferred** (insufficient local execution evidence; Rust build/test execution is delegated to hosted CI on the draft PR)
- **Scope**: Fixture and decision record only; production code in `crates/ruvek/src/` and CI workflows are unchanged.
- **Proposed integration point**: `crates/ruvek/src/check/baseline`
- **Report contract compatibility**: Reconciled with `ruvek::check` report schema v1 merged on `main` (`f543a3fb`, PR #90)

## Context

A count-only baseline allows a newly introduced violation to cancel out a fixed violation in the same file, keeping the count flat (`1 -> 1`) while silently admitting a regression. Issue `cubo-build/ruvek#8` evaluates comparing findings against an immutable Git base by occurrence (rule, verified path/module/item mapping, normalized context, and multiplicity) while loading policy from the protected base and preserving existing debt in the report.

## Candidate Architecture (Fixture Only)

Production behavior under `crates/ruvek/src/` is untouched. The candidate is evaluated through two complementary fixture layers:

1. **CI-exercised integration fixture (`crates/ruvek/tests/baseline_fixture.rs`)**:
   - Invokes `ruvek::check::check` directly on materialized immutable `BASE` and `HEAD` Git snapshots using the delivered `CheckReport` schema v1 contract (`SCHEMA_VERSION`, `CheckOutcome`, `CheckReport`, `CheckDiagnostic::excerpt`).
   - Uses both immutable tree snapshots (`git ls-tree -r -z BASE` and `HEAD` blob OIDs) to detect when a `git diff --find-renames` target has multiple disappeared base-file candidates of identical content, rejecting Git's arbitrary tie-break (`R100` + `D`) as proof of correspondence and reporting `CheckOutcome::Incomplete`.
   - Covers unambiguous rename control, duplicate-content origin ambiguity regression, flat-count remove+add swap with head policy weakening, multiplicity with moved duplicate and weakened head policy, missing base, and deletion.
2. **Isolated occurrence-matcher fixture crate (`fixtures/check-baseline/`)**:
   - Staged outside `[workspace].members` using only Rust Stable (`edition = "2024"`) and existing workspace dependencies (`proc-macro2`, `syn`).
   - Houses the protected-base ratchet (`src/baseline/`), syntax-level item/module occurrence matcher (`src/new_since/`), PR #90 report bridge (`src/report_bridge.rs`, including two-snapshot `detect_ambiguous_candidate_origins`), and control tests (`tests/comparison_controls.rs`).

## Control vs. Candidate Comparison

All seven scenarios are encoded in [`fixtures/check-baseline/git-diff/run_scenarios.sh`](../../fixtures/check-baseline/git-diff/run_scenarios.sh) (executed against real Git) and [`fixtures/check-baseline/tests/comparison_controls.rs`](../../fixtures/check-baseline/tests/comparison_controls.rs) (Rust tests pending execution).

| # | Scenario (single-factor variation) | Control: Full Scan (`HEAD` only) | Control: File-Count Baseline | Candidate: Protected-Base Occurrence Comparison | Real `git diff --find-renames` Observation |
| --- | --- | --- | --- | --- | --- |
| 1 | Verified rename of unchanged code (`src/old_mod.rs -> src/new_mod.rs`) | Fails on existing debt (1 violation) | Fails unless entry key is renamed | **Expected**: `passed`, `existing_debt = 1`, `introduced = 0` | Observed `R100 src/old_mod.rs -> src/new_mod.rs` |
| 2 | Remove 1 finding (`old_case`) + add 1 different finding (`new_case`), flat count `1 -> 1`, plus head-only policy/baseline edit | Reports 1 violation (cannot distinguish debt vs. new) | **False pass** (`1 == 1`) if count-only; vulnerable if head baseline trusted | **Expected**: `violation`, `introduced = 1`, `fixed_count = 1`, plus `BASE_RATCHET_INTEGRITY` / weakened-policy violation | Observed `M .ruvek-policy.toml` and `M src/lib.rs` (4 lines changed) |
| 3 | Multiplicity: duplicate identical lines (`2 -> 3` in `fn dup`) | Reports 3 violations | Detects `+1` count, loses per-occurrence identity | **Expected**: `violation`, `existing_debt = 2`, `introduced = 1` | Observed `M src/lib.rs` (`+1` insertion) |
| 4 | Duplicate moved into renamed module (`legacy -> modern`) + added occurrence + weakened head policy | Reports 0 if head policy is trusted (silent erasure!) | Vulnerable if head policy is trusted | **Expected**: `violation`, `existing_debt = 2` preserved, `introduced = 1`, `weakened_policy_rules = ["test-conditional-assertion"]` | Observed `R077 src/legacy.rs -> src/modern.rs`, `M .ruvek-policy.toml` |
| 5 | Ambiguous mapping: two identical base files (`a.rs`, `b.rs`) collapsed into `merged.rs` | Reports 1 violation | Ambiguous | **Expected**: `incomplete` coverage (`AmbiguousPathMapping` / ambiguous origin check) | **Risk observed**: Git silently tie-breaks into `R100 src/a.rs -> src/merged.rs` + `D src/b.rs` |
| 6 | Missing or unresolved base reference | Reports head findings only | Cannot validate ratchet | **Expected**: `incomplete` coverage (`MissingBaseRevision`), fails closed | Observed `git rev-parse --verify` exit != 0 |
| 7 | Deletion of file with existing debt (`src/obsolete.rs`) | `passed` (0 findings) | Marks stale exemption | **Expected**: `passed`, `existing_debt = 0`, `introduced = 0`, `fixed_count = 1` | Observed `D src/obsolete.rs` |

## Observed Evidence, Cost, and Omissions

### Platform and Toolchain

- **Platform**: macOS 26.6.2 (`arm64`)
- **Git**: `git version 2.54.0 (Apple Git-157)`
- **Rustfmt**: `rustfmt 1.11.0-stable (20ddd01716 2026-11-25)`
- **Rust compiler / Cargo**: **not invoked** (local build freeze during concurrent workload)

### Executed Checks

- Real Git diff fixture: `sh fixtures/check-baseline/git-diff/run_scenarios.sh` — **passed** (raw output recorded in [`fixtures/check-baseline/git-diff/observed-outcomes.md`](../../fixtures/check-baseline/git-diff/observed-outcomes.md)).
- Formatting check: `rustfmt --edition 2024 --check` on all fixture `.rs` files.
- Whitespace and diff hygiene: `git diff --check`.

### Skipped Local Coverage (Omissions)

Because local `cargo`/`rustc` builds were skipped during a concurrent workload window, the following checks were **not executed locally** and are explicitly **not** claimed as passing until CI or local post-freeze runs complete:

1. `cargo +stable test --workspace --locked --offline` (exercises `crates/ruvek/tests/baseline_fixture.rs` on hosted CI `ubuntu-latest` and `windows-latest`)
2. `cargo +stable clippy --workspace --all-targets --locked --offline -- -D warnings`
3. `cargo +stable test --manifest-path fixtures/check-baseline/Cargo.toml`
4. Local macOS validation (`cargo +stable test --workspace --locked --offline` and `clippy`)

### Two-Snapshot Ambiguity Mitigation (Scenario 5)

In Scenario 5, `git diff --find-renames BASE HEAD` silently tie-broke two byte-identical deleted files (`src/a.rs`, `src/b.rs`) into `R100 src/a.rs -> src/merged.rs` plus `D src/b.rs`. Both `crates/ruvek/tests/baseline_fixture.rs` (via `git ls-tree` blob OIDs across `BASE` and `HEAD`) and `fixtures/check-baseline/src/report_bridge.rs` (`detect_ambiguous_candidate_origins`) now inspect both immutable snapshots, reject Git's arbitrary rename when multiple disappeared base files share identical content, and force `CheckOutcome::Incomplete`, while preserving unambiguous renames (Scenario 1 control).

## Decision

**Defer adoption.**

Per the verification criteria of `cubo-build/ruvek#8` ("Recommend adoption only if the stated benefit is reproduced without losing a control. Reject on mismatch and defer on insufficient evidence"), adoption into `crates/ruvek/src/check/baseline` remains **deferred** until:

1. Hosted CI (`ubuntu-latest` and `windows-latest`) and local macOS validation pass `cargo +stable test` and `cargo +stable clippy --all-targets -- -D warnings` for `crates/ruvek/tests/baseline_fixture.rs` and `fixtures/check-baseline/Cargo.toml`.
2. Any remaining edge cases in cross-module item moves vs. file-level blob ambiguity are confirmed with passing test results on all three platforms.
