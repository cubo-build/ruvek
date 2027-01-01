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
   - Covers eight integration tests: unambiguous rename control, duplicate-content origin ambiguity regression, flat-count remove+add swap with head policy weakening, multiplicity and moved duplicate into renamed module with weakened head policy, missing base + deletion, missing/invalid/unreadable base policy, partial scan with syntax error, and valid policy control vs. head policy change.
2. **Standalone isolated fixture crate (`fixtures/check-baseline/`) — outside `[workspace].members`**:
   - Has its own `[workspace]` table in `fixtures/check-baseline/Cargo.toml` so it builds and tests independently using only Rust Stable (`edition = "2024"`) and the same dependencies as `crates/ruvek` (`proc-macro2`, `syn`).
   - Houses the protected-base ratchet (`src/baseline/`, including `BaseSnapshot::integrity` / `BASE_RATCHET_INTEGRITY` for baseline-file tampering), syntax-level item/module occurrence matcher (`src/new_since/`), PR #90 report bridge (`src/report_bridge.rs`, separating `AmbiguousPathMapping` from `AmbiguousCandidateOrigins`), and standalone tests (`tests/baseline.rs`, `tests/comparison_controls.rs`).

## Control vs. Candidate Comparison on Identical Inputs

Controls and candidate are evaluated on identical repository revisions, varying one factor at a time:

| # | Single-factor scenario | Control: Full Scan (`HEAD` only) | Control: File-Count Baseline | Candidate: Protected-Base Occurrence Comparison | Real `git diff --find-renames` / Observed Outcome |
| --- | --- | --- | --- | --- | --- |
| 1 | Unambiguous rename (`src/old_mod.rs -> src/new_mod.rs`) | Fails on existing debt (`1` violation) | Fails unless entry key is renamed | `passed`, `existing_debt = 1`, `introduced = 0` | `R100 src/old_mod.rs -> src/new_mod.rs`; 1 disappeared origin -> unambiguous |
| 2 | Remove `old_case` + add `new_case` (flat count `1 -> 1`) + head policy edit | Reports `1` violation (no debt distinction) | **False pass** (`1 == 1`) under count-only | `violation`, `introduced = 1`, `fixed_count = 1`, `weakened_policy_rules = ["test-conditional-assertion"]` | `M .ruvek-policy.toml`, `M src/lib.rs` (4 lines changed) |
| 3a | Multiplicity (real `ruvek::check`): `2 -> 3` identical `fn dup()` across distinct modules (`m1`, `m2` -> `m1`, `m2`, `m3`) | Reports `3` violations | Detects `+1` count only | `violation`, `existing_debt = 2`, `introduced = 1` | `test-conditional-assertion` reports once per `#[test]` function; distinct modules produce identical excerpt `"fn dup() {"` |
| 3b | Multiplicity (synthetic fixture): `2 -> 3` identical lines in one `fn dup()` (`fixtures/check-baseline`) | Reports `3` synthetic diagnostics | Detects `+1` count only | `violation`, `existing_debt = 2`, `introduced = 1` | `M src/lib.rs` (`+1` insertion); synthetic diagnostics exercise multiset matching inside one item |
| 4 | Duplicate moved into renamed module (`legacy -> modern`) + added occurrence + weakened head policy | Reports `0` if head policy is trusted | Vulnerable if head policy is trusted | `violation`, `existing_debt = 2` preserved, `introduced = 1`, `weakened_policy_rules = ["test-conditional-assertion"]` | `R077 src/legacy.rs -> src/modern.rs`, `M .ruvek-policy.toml` |
| 5a | Duplicate-content origins (`src/a.rs`, `src/b.rs` identical -> `src/merged.rs`) | Reports `1` violation | Ambiguous | `incomplete` (`AmbiguousCandidateOrigins`) | Git silently tie-breaks into `R100 src/a.rs -> src/merged.rs` + `D src/b.rs`; two-snapshot blob-OID check rejects it |
| 5b | Explicit duplicate target mapping (`a.rs`, `b.rs` distinct -> `merged.rs`) | Reports `1` violation | Ambiguous | `incomplete` (`AmbiguousPathMapping`) | Covered separately from `AmbiguousCandidateOrigins` in `fixtures/check-baseline/tests/comparison_controls.rs` |
| 6 | Missing base reference, invalid/missing/unreadable base policy, or partial scan with syntax error | Reports head only (or `incomplete` on head parse error) | Cannot validate ratchet | `incomplete` (`MissingBaseRevision`, `InvalidBasePolicy`, or `IncompleteScan`), fails closed | `git rev-parse --verify` exit `!= 0`; broken syntax or bad policy never defaults to empty |
| 7 | Deletion of file with existing debt (`src/obsolete.rs`) | `passed` (`0` findings) | Marks stale exemption | `passed`, `existing_debt = 0`, `introduced = 0`, `fixed_count = 1` | `D src/obsolete.rs` |

### Distinction Between Policy Editing and Baseline Tampering

- **Head policy editing** (`.ruvek-policy.toml` modified on `HEAD` to drop required rules): tested in both `crates/ruvek/tests/baseline_fixture.rs` and `fixtures/check-baseline/tests/comparison_controls.rs`. Policy is loaded strictly from immutable `BASE`; weakening is surfaced in `weakened_policy_rules` (`Violation`), while a missing, malformed, or unreadable base policy fails closed as `Incomplete`.
- **Baseline file tampering** (hand-editing `.ruvek/baseline/<rule>/<key>.toml` on `HEAD` to add or raise accepted debt counts): tested in `fixtures/check-baseline/tests/baseline.rs` and `fixtures/check-baseline/tests/comparison_controls.rs` via `BaseSnapshot::integrity` (`BASE_RATCHET_INTEGRITY`), which compares the head baseline store against the immutable `BASE` snapshot.

### Observable Cost

- **Full scan control**: `1` `ruvek::check::check` tree scan of `HEAD`; zero Git subprocesses.
- **Candidate**: `2` full `ruvek::check::check` scans (materialized `BASE` + `HEAD`) plus Git metadata calls (`rev-parse`, `ls-tree -r -z` x2, `cat-file` materialization, `diff --find-renames --name-status -z`) and temporary directory I/O proportional to tracked source files.

## Observed Evidence and Omissions

### Platform and Toolchain

- **Local platform**: macOS 26.6.2 (`arm64`), `git version 2.54.0 (Apple Git-157)`, `rustfmt 1.11.0-stable (20ddd01716 2026-11-25)`.
- **Local `cargo`/`rustc`**: **not invoked** (skipped during a reserved local build window).

### Executed Evidence

- **Hosted CI on Draft PR #93 (`69e98be`)**: `CI/verify (ubuntu-latest)` and `CI/verify (windows-latest)` passed, proving **only** the workspace checks (`fmt`, `clippy --workspace --all-targets -D warnings`, `test --workspace`, `doc --workspace`) including the initial 5 integration tests in `crates/ruvek/tests/baseline_fixture.rs`. Hosted CI does **not** compile or test `fixtures/check-baseline/`.
- **Local lightweight checks (current revision)**:
  - `sh fixtures/check-baseline/git-diff/run_scenarios.sh` — passed (raw output in [`fixtures/check-baseline/git-diff/observed-outcomes.md`](../../fixtures/check-baseline/git-diff/observed-outcomes.md)).
  - `rustfmt --edition 2024 --check crates/ruvek/tests/baseline_fixture.rs $(find fixtures/check-baseline -name '*.rs' | sort)` — passed.
  - `git diff --check` — passed.

### Remaining Omissions (Not Yet Executed)

1. Hosted CI re-run on the updated revision (8 integration tests in `crates/ruvek/tests/baseline_fixture.rs`, adding invalid/missing/unreadable base policy, partial scan, and policy control regressions).
2. Standalone fixture crate verification (not part of default workspace CI):
   ```sh
   cargo +stable test --manifest-path fixtures/check-baseline/Cargo.toml
   cargo +stable clippy --manifest-path fixtures/check-baseline/Cargo.toml --all-targets -- -D warnings
   ```
3. Local macOS validation of both workspace tests and standalone fixture crate after the local build window closes.

## Decision

**Defer adoption.**

Adoption into `crates/ruvek/src/check/baseline` remains **deferred** because:

1. Default CI only validates the workspace integration fixture (`crates/ruvek/tests/baseline_fixture.rs`); the standalone `fixtures/check-baseline` crate (containing the full syntax-level item matcher and ratchet store) has not yet been compiled or executed with `cargo +stable test` and `clippy`.
2. Local macOS validation has not yet been run.
3. End-to-end cost and latency on larger multi-crate repositories have not been measured.
