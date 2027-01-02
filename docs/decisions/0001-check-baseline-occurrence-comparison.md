# ADR 0001: Occurrence-Level Baseline Comparison Against a Trusted Git Base

- **Issue**: `cubo-build/ruvek#8`
- **Status**: **Deferred** (production wiring into `crates/ruvek/src/check`, hosted CI verification of the 11-test syntactic-identity revision, full root-workspace macOS execution, and multi-crate cost/latency benchmarks remain open)
- **Scope**: Fixture and decision record only; production code in `crates/ruvek/src/`, product dependencies, and CI workflows are unchanged.
- **Proposed integration point**: `crates/ruvek/src/check/baseline`
- **Report contract compatibility**: Reconciled with `ruvek::check` report schema v1 merged on `main` (`f543a3fb`, PR #90)

## Context

A count-only baseline allows a newly introduced violation to cancel out a fixed violation in the same file, keeping the count flat (`1 -> 1`) while silently admitting a regression. Issue `cubo-build/ruvek#8` evaluates comparing findings against an immutable Git base by occurrence (rule, verified path/module/item mapping, normalized context, and multiplicity) while loading policy from the protected base and preserving existing debt in the report.

## Candidate Architecture (Fixture Only)

Production behavior under `crates/ruvek/src/` is untouched. The candidate is evaluated through two complementary fixture layers:

1. **Workspace integration fixture (`crates/ruvek/tests/baseline_fixture.rs`) — exercised by default CI**:
   - Invokes `ruvek::check::check` directly on materialized immutable `BASE` and `HEAD` Git snapshots using the delivered `CheckReport` schema v1 contract (`SCHEMA_VERSION`, `CheckOutcome`, `CheckReport`, `Location::byte_range`, `CheckDiagnostic::excerpt`).
   - Resolves enclosing inline module paths (`enclosing_modules`) and function item identities (`enclosing_items`) syntactically through `syn::parse_file` and `proc_macro2` byte spans (handling private `mod`, `pub mod`, `pub(crate) mod`, `pub(super) mod`, `pub(in ...)` restricted visibilities, attributes, raw identifiers, BOM/shebang offsets, and nested inline modules). Whenever syntactic identity cannot be uniquely proven (unreadable or unparseable source, missing byte range, unnamed `const _:` containers, duplicate-named conditional sibling modules or functions, or block/macro-nested items), it records `CoverageGap::UnresolvedOccurrenceContext`, refuses to match unresolved occurrences as existing debt, and fails closed with `CheckOutcome::Incomplete`.
   - Loads `.ruvek-policy.toml` strictly from immutable `BASE`; missing, malformed, or unreadable protected base policy fails closed with `CheckOutcome::Incomplete` (`CoverageGap::InvalidBasePolicy`) instead of defaulting to empty rules.
   - Uses both immutable tree snapshots (`git ls-tree -r -z BASE` and `HEAD` blob OIDs) to detect when a `git diff --find-renames` target has multiple disappeared base-file candidates of identical content, rejecting Git's arbitrary tie-break (`R100` + `D`) as proof of correspondence and reporting `CheckOutcome::Incomplete`.
   - Executes both controls (`evaluate_head_full_scan_control` and path-keyed `evaluate_count_only_control_details`) alongside `evaluate_git_revisions` on the identical `GitFixture` revisions across 11 integration tests: unambiguous rename control, duplicate-content origin ambiguity, flat-count remove+add swap with head policy weakening, same-path `2 -> 3` multiplicity control+candidate, renamed-module `2 -> 3` multiplicity with weakened head policy, missing base + deletion, missing/invalid/unreadable base policy, partial scan with syntax error, valid policy control vs. head policy weakening, `m1::dup -> m2::dup` flat-count move with intact policy, and restricted-visibility (`pub(crate)`, `pub(super)`, `pub(in ...)`) + nested-module moves + uncertain-context `Incomplete` regression.
2. **Standalone isolated fixture crate (`fixtures/check-baseline/`) — outside `[workspace].members`**:
   - Has its own `[workspace]` table in `fixtures/check-baseline/Cargo.toml` so it builds and tests independently using only Rust Stable (`edition = "2024"`) and the same dependencies as `crates/ruvek` (`proc-macro2`, `syn`).
   - Houses the protected-base ratchet (`src/baseline/`, including `BaseSnapshot::integrity` / `BASE_RATCHET_INTEGRITY` and `FILE_READ_ERROR` non-exemption), syntax-level item/module occurrence matcher (`src/new_since/`), PR #90 report bridge (`src/report_bridge.rs`, separating `AmbiguousPathMapping` from `AmbiguousCandidateOrigins`), and standalone tests (`tests/baseline.rs`, `tests/baseline/evaluation.rs`, `tests/comparison_controls.rs`).

## Control vs. Candidate Comparison on Identical Inputs

For every real `ruvek::check` row below (`1`, `2a`, `2b`, `2c`, `3a`, `4a`, `5a`, `6`, `7`), `evaluate_head_full_scan_control`, `evaluate_count_only_control_details` (file-path count baseline under protected base policy, without rename mapping), and `evaluate_git_revisions` (candidate) are **executed on the exact same `GitFixture` revisions** in `crates/ruvek/tests/baseline_fixture.rs`. Standalone `fixtures/check-baseline/` rows (`3b`, `4b`, `5b`) execute only the standalone candidate or shell diff harness; non-executed control expectations there are explicitly labeled `[inferred, not executed]`:

| # | Scenario and input source | Executed Control: Full Scan (`HEAD` only) | Executed Control: Path-Count Baseline | Executed Candidate: Protected-Base Occurrence Comparison | Observed Git Diff / Notes |
| --- | --- | --- | --- | --- | --- |
| 1 | Unambiguous rename (`src/old_mod.rs -> src/new_mod.rs`, real `ruvek::check`) | `violation` (`1` finding on `HEAD`) | `violation` (`src/old_mod.rs: 1 -> 0`, `src/new_mod.rs: 0 -> 1`; unmapped path) | `passed`, `existing_debt = 1`, `introduced = 0` | `R100 src/old_mod.rs -> src/new_mod.rs`; 1 disappeared origin -> unambiguous |
| 2a | Remove `old_case` + add `new_case` (flat count `1 -> 1`) + head policy edit (real `ruvek::check`) | `violation` (`1` finding; `ruvek::check` ignores `.ruvek-policy.toml`, no debt distinction) | **False `passed`** (`src/lib.rs: 1 -> 1` under base policy) | `violation`, `existing_debt = 0`, `introduced = 1`, `fixed_count = 1`, `weakened_policy_rules = ["test-conditional-assertion"]` | `M .ruvek-policy.toml`, `M src/lib.rs` |
| 2b | Move violation `m1::dup -> m2::dup` in `src/lib.rs`, flat count `1 -> 1`, policy intact (real `ruvek::check`) | `violation` (`1` finding, no debt distinction) | **False `passed`** (`src/lib.rs: 1 -> 1`) | `violation`, `introduced_records = [m2::dup]`, `unmatched_base_records = [m1::dup]`, both revisions preserved | AST `ItemMod` + `ItemFn` spans separate `m1::dup` from `m2::dup` |
| 2c | Restricted visibility (`pub(crate) mod m1 -> m2`), nested modules (`left::nested -> right::nested` with `pub(super)` / `pub(in ...)`), and uncertain contexts (`const _:`, duplicate `#[cfg] mod`) (real `ruvek::check`) | `violation` (`1` finding, no debt distinction) | **False `passed`** (`src/lib.rs: 1 -> 1`) | `passed` on unchanged control (`existing_debt = 1`); `violation` on `pub(crate)` and nested moves; **`incomplete`** (`UnresolvedOccurrenceContext`) on `const _:` and duplicate `#[cfg] mod` | Eliminates textual prefix heuristic; uncertain AST identity never approves as `passed` |
| 3a | Same-path multiplicity (`src/lib.rs`, policy intact): `2 -> 3` `fn dup()` across `m1, m2 -> m1, m2, m3` (real `ruvek::check`) | `violation` (`3` findings on `HEAD`) | `violation` (`src/lib.rs: 2 -> 3`, `+1` count; does not isolate `m3::dup`) | `violation`, `existing_debt = 2`, `introduced = 1` (`m3::dup`), `fixed_count = 0` | Executed on identical commits in `same_path_multiplicity_two_to_three_executes_controls_and_preserves_existing_debt` |
| 3b | Synthetic multiplicity (`fixtures/check-baseline`): `2 -> 3` identical lines in one `fn dup()` | Not executed (`[inferred, not executed]`: `3` synthetic diagnostics) | Not executed (`[inferred, not executed]`: `+1` count on `src/lib.rs`) | `violation`, `existing_debt = 2`, `introduced = 1` (`evaluate_against_base`) | Standalone shell harness (`run_scenarios.sh`) records `M src/lib.rs` (`+1` line) |
| 4a | Renamed module (`src/legacy.rs -> src/modern.rs`) + added `m3::dup` (`2 -> 3`) + weakened head policy (`required_rules = []`) (real `ruvek::check`) | **`violation` (`3` findings)** — real `ruvek::check` on `HEAD` ignores `.ruvek-policy.toml` (`[inferred]`: trusting `HEAD` policy would filter to `0`) | **`violation` (`src/modern.rs: 0 -> 3`, `src/legacy.rs: 2 -> 0`)** under base policy (`[inferred]`: trusting `HEAD` policy would check `0` rules) | `violation`, `existing_debt = 2` preserved across rename, `introduced = 1` (`m3::dup`), `weakened_policy_rules = ["test-conditional-assertion"]` | Executed on identical commits in `multiplicity_and_moved_duplicate_with_weakened_policy_preserve_debt_and_block` |
| 4b | Single-function duplicate moved into renamed module + weakened in-memory head rules (`fixtures/check-baseline`) | Not executed (shell diff / synthetic `ReportSnapshot` only) | Not executed (shell diff / synthetic `ReportSnapshot` only) | `violation`, `existing_debt = 2`, `introduced = 1`, `weakened_policy_rules = ["test-conditional-assertion"]` | Shell harness records `R077 src/legacy.rs -> src/modern.rs`, `M .ruvek-policy.toml` |
| 5a | Duplicate-content origins (`src/a.rs`, `src/b.rs` identical -> `src/merged.rs`, real `ruvek::check`) | `violation` (`1` finding on `HEAD`) | `violation` (`src/merged.rs: 0 -> 1`, `src/a.rs: 1 -> 0`, `src/b.rs: 1 -> 0`) | `incomplete` (`AmbiguousCandidateOrigins`) | Git tie-breaks into `R100 src/a.rs -> src/merged.rs` + `D src/b.rs`; two-snapshot blob-OID check rejects it |
| 5b | Explicit duplicate target mapping (`a.rs`, `b.rs` distinct -> `merged.rs`, `fixtures/check-baseline`) | Not executed (synthetic `ReportSnapshot` with `1` diagnostic) | Not executed (`[inferred, not executed]`: unmapped `src/merged.rs`) | `incomplete` (`AmbiguousPathMapping`) | Covered separately from `AmbiguousCandidateOrigins` in `fixtures/check-baseline/tests/comparison_controls.rs` |
| 6 | Missing base ref, missing/invalid/unreadable base policy, or `HEAD` syntax error (real `ruvek::check`) | `violation` (`1` finding) when `HEAD` parses; `incomplete` (`0` violations) on `HEAD` syntax error | `incomplete` | `incomplete` (`MissingBaseRevision`, `InvalidBasePolicy`, or `IncompleteScan`), fails closed | `git rev-parse --verify` exit `!= 0`; broken syntax or bad base policy never defaults to empty |
| 7 | Deletion of file with existing debt (`src/obsolete.rs`, real `ruvek::check`) | `passed` (`0` findings on `HEAD`) | `passed` (`src/obsolete.rs: 1 -> 0`) | `passed`, `existing_debt = 0`, `introduced = 0`, `fixed_count = 1` | `D src/obsolete.rs` |

### Distinction Between Policy Editing, In-Memory Ratchet Tampering, and Malformed Baseline Files

- **Head policy editing**:
  - *File-backed `.ruvek-policy.toml`*: tested on real Git snapshots in `crates/ruvek/tests/baseline_fixture.rs`. Policy is loaded strictly from immutable `BASE`; dropping required rules on `HEAD` surfaces `weakened_policy_rules` (`Violation`), while a missing, malformed, or unreadable base `.ruvek-policy.toml` fails closed as `Incomplete` (`InvalidBasePolicy`).
  - *In-memory policy rule sets*: tested in `fixtures/check-baseline/tests/comparison_controls.rs` via `ProtectedBasePolicy::weakened_rules` against `head_policy_rules`.
- **In-memory baseline ratchet tampering (`BaseSnapshot::integrity` / `BASE_RATCHET_INTEGRITY`)**: tested in `fixtures/check-baseline/tests/comparison_controls.rs` (and doctested in `fixtures/check-baseline/src/baseline/base.rs`) using `InMemoryBaselineStore` compared against an immutable `BaseSnapshot` to block counts raised (`1 -> 2`) or unauthorized entries added since `BASE`.
- **Malformed or non-UTF-8 baseline entry files on disk (`FsBaselineStore`)**: tested separately in `fixtures/check-baseline/tests/baseline.rs:409-435` (`the_filesystem_store_fails_closed_on_a_hand_edited_entry`), which verifies that `FsBaselineStore` fails closed on syntactically invalid entry TOML (`count = lots` -> `BaselineError::Malformed`) and non-UTF-8 bytes (`[0xff, 0xfe]` -> `BaselineError::Io`) on disk rather than exercising `BaseSnapshot::integrity`.

### Observable Cost

- **Full scan control**: `1` `ruvek::check::check` tree scan of `HEAD`; zero Git subprocesses.
- **Candidate**: `2` full `ruvek::check::check` scans (materialized `BASE` + `HEAD`), `syn::parse_file` AST resolution per distinct source file with findings, Git metadata calls (`rev-parse`, `ls-tree -r -z` x2, `cat-file` materialization, `diff --find-renames --name-status -z`), and temporary directory I/O proportional to tracked source files.

## Observed Evidence and Omissions

### Platform and Toolchain

- **Local platform**: macOS 26.6.2 (`arm64`), `git version 2.54.0 (Apple Git-157)`, `rustc 1.100.1 (20ddd0171 2026-11-25)`, `rustfmt 1.11.0-stable (20ddd01716 2026-11-25)`.

### Executed Evidence

- **Standalone isolated fixture crate on macOS (`fixtures/check-baseline/Cargo.toml`)** — executed offline (`CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`, exclusive temporary `CARGO_TARGET_DIR`, `nice -n 10`; untouched in this revision):
  - `cargo +stable test --manifest-path fixtures/check-baseline/Cargo.toml --offline` — **passed** (`81 passed; 0 failed`: 35 unit tests, 30 `tests/baseline.rs` including `baseline/evaluation.rs`, 9 `tests/comparison_controls.rs`, and 7 doctests).
  - `cargo +stable clippy --manifest-path fixtures/check-baseline/Cargo.toml --all-targets --offline -- -D warnings` — **passed** (`0 warnings`).
- **Hosted CI on Draft PR #93 (`435d755fa04f487f5cb7df1de92bf85d258fbc29`, run `53217972225`)**:
  - `CI/verify (ubuntu-latest)` and `CI/verify (windows-latest)` both **passed** (`fmt --all -- --check`, `clippy --workspace --all-targets --locked --offline -- -D warnings`, `test --workspace --locked --offline` covering the 9 integration tests in `crates/ruvek/tests/baseline_fixture.rs` on each OS, and `doc --workspace --no-deps --locked --offline`). Hosted CI does **not** compile or test `fixtures/check-baseline/`.
- **Local lightweight verification on macOS (current 11-test revision; local `cargo`/`rustc` runs intentionally skipped during active Home measurement reservation on the Mac)**:
  - `sh fixtures/check-baseline/git-diff/run_scenarios.sh` — **passed** (raw output in [`fixtures/check-baseline/git-diff/observed-outcomes.md`](../../fixtures/check-baseline/git-diff/observed-outcomes.md)).
  - `rustfmt --edition 2024 --check crates/ruvek/tests/baseline_fixture.rs $(find fixtures/check-baseline -name '*.rs' | sort)` — **passed**.
  - `git diff --check` — **passed**.

### Remaining Omissions

1. Hosted CI execution (`ubuntu-latest` and `windows-latest`) on the newly pushed 11-test revision of `crates/ruvek/tests/baseline_fixture.rs` (adding `same_path_multiplicity_two_to_three_executes_controls_and_preserves_existing_debt` and `restricted_visibility_and_nested_modules_block_moved_dup_and_uncertain_context_is_incomplete`) — runs automatically on push to Draft PR #93.
2. Local macOS root-workspace `cargo test`/`clippy` execution (deferred while the Mac is reserved for Home measurement) and end-to-end cost/latency measurements on multi-crate repositories.
3. Production integration under `crates/ruvek/src/check/baseline` (intentionally excluded from this fixture-only PR).

## Decision

**Defer adoption.**

Production adoption into `crates/ruvek/src/check/baseline` remains **deferred** pending hosted CI confirmation of the 11-test syntactic-identity revision, full workspace and multi-crate cost/latency evaluation, and a dedicated production implementation PR.
