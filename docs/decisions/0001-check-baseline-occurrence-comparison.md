# ADR 0001: Occurrence-Level Baseline Comparison Against a Trusted Git Base

- **Issue**: `cubo-build/ruvek#8`
- **Status**: **Deferred** (insufficient execution evidence; Rust fixture build and test execution are pending)
- **Scope**: Fixture and decision record only; production code in `crates/ruvek/src/` is unchanged.
- **Proposed integration point**: `crates/ruvek/src/check/baseline`
- **Report contract compatibility**: Versioned `CheckReport` schema v1 (aligned with PR #90 `f6d825c05783ba278f5846fdf95f690e7f08abde`)

## Context

A count-only baseline allows a newly introduced violation to cancel out a fixed violation in the same file, keeping the count flat (`1 -> 1`) while silently admitting a regression. Issue `cubo-build/ruvek#8` evaluates comparing findings against an immutable Git base by occurrence (rule, verified path/module/item mapping, normalized context, and multiplicity) while loading policy from the protected base and preserving existing debt in the report.

## Candidate Architecture (Isolated Fixture)

The candidate is staged strictly in an isolated fixture crate at [`fixtures/check-baseline/`](../../fixtures/check-baseline/README.md) using only Rust Stable (`edition = "2024"`) and the existing workspace dependencies (`proc-macro2` with `span-locations`, `syn` with `full`, `parsing`, `visit`):

- **Protected-base ratchet (`fixtures/check-baseline/src/baseline/`)**: immutable `GitBaseLoader` / `BaseSnapshot` reading `.ruvek/baseline/` directly from `BASE` via `git ls-tree` and `git show`/`git cat-file`, with monotonic ratchet updates and `BASE_RATCHET_INTEGRITY` detection for head-only baseline tampering.
- **Occurrence matcher (`fixtures/check-baseline/src/new_since/`)**: materializes the merge-base tree into an isolated scratch directory via `git cat-file`, resolves Rust module and enclosing item identities with `syn`, applies Git rename mappings (`--find-renames`), normalizes numeric tokens in messages, and matches occurrences as multisets (preserving multiplicity) before checking unambiguous item moves.
- **PR #90 Report Bridge (`fixtures/check-baseline/src/report_bridge.rs`)**: aligns with `CheckReport` schema v1 (`schema_version = 1`, `outcome` in `passed | violation | incomplete`, `complete`, `coverage`, `diagnostics` with `id`, `rule`, `status`, `message`, `action`, `error_category`, `location`, `excerpt`). Enforces `ProtectedBasePolicy` loaded from `BASE`, preserves `existing_debt`, isolates `introduced` occurrences, tracks `fixed_count`, and forces `outcome = incomplete` on missing base, incomplete base/head scans, or ambiguous path mappings.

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

### Skipped Coverage (Omissions)

The following checks were **not executed** and are explicitly **not** claimed as passing:

1. `cargo +stable test --manifest-path fixtures/check-baseline/Cargo.toml`
2. `cargo +stable clippy --manifest-path fixtures/check-baseline/Cargo.toml --all-targets -- -D warnings`
3. `cargo +stable test --workspace --locked --offline`
4. End-to-end execution of `ruvek check --format json` (from PR #90) piped into `report_bridge::evaluate_against_base` on real Git fixture revisions.

### Identified Risk From Real Git Evidence

In Scenario 5, `git diff --find-renames BASE HEAD` silently resolved two byte-identical deleted files (`src/a.rs`, `src/b.rs`) into a single `R100` (`src/a.rs -> src/merged.rs`) plus `D src/b.rs`. Before adoption into `crates/ruvek/src/check/baseline`, the Git rename layer must detect duplicate-blob/ambiguous-origin rename ties from `git ls-tree` / blob OIDs rather than trusting `git diff --find-renames` alone to surface ambiguity.

## Decision

**Defer adoption.**

Per the verification criteria of `cubo-build/ruvek#8` ("Recommend adoption only if the stated benefit is reproduced without losing a control. Reject on mismatch and defer on insufficient evidence"), adoption into `crates/ruvek/src/check/baseline` is **not recommended yet** because:

1. The Rust fixture crate and its control/regression tests have not yet been compiled or executed with `cargo +stable test` and `cargo +stable clippy`.
2. Scenario 5 demonstrated that raw `git diff --find-renames` silently tie-breaks identical base files; ambiguous-origin detection at the Git blob/tree layer needs to be added and verified before promotion.
3. End-to-end integration against PR #90's `CheckReport` producer on `origin/main` (once merged) has not yet been executed.

## Conditions to Revisit and Promote

1. Run `cargo +stable test` and `cargo +stable clippy --all-targets -- -D warnings` on `fixtures/check-baseline/Cargo.toml` on Linux, Windows, and macOS and record raw outcomes.
2. Add blob-OID ambiguity detection for deleted+renamed base files so Scenario 5 triggers `CoverageGap::AmbiguousPathMapping` directly from real Git trees.
3. Wire `crates/ruvek/src/check/baseline` directly to PR #90's `CheckReport` once PR #90 lands on `main`, preserving `CheckOutcome::Incomplete` precedence over violations.
