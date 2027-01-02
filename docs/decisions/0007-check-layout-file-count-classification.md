# ADR 0007: Directory File-Count Limits with Explicit Colocated Classification

- **Issue**: `cubo-build/ruvek#64`
- **Status**: **Deferred** (paired control vs. candidate correctness verified across `7/7` local synthetic fixture tests on macOS `arm64` with Rust Stable `1.100.1`; adoption into `crates/ruvek/src/check/layout` is deferred until cross-platform permission/symlink semantics, large-workspace traversal and glob-matching cost, automatic production-module graph discovery, and Linux/Windows CI execution are verified)
- **Scope**: Reproducible fixture and decision record only; production code under `crates/ruvek/src/`, CLI commands, root workspace dependencies, presets, defaults, and CI workflows are unchanged. No file-count limit is applied to the product.
- **Proposed integration point**: `crates/ruvek/src/check/layout`

## Context

A flat per-directory file-count threshold penalizes projects that keep unit tests, stories/examples, or generated bindings next to production modules. Conversely, naive directory skipping (such as blindly pruning `tests/`, `examples/`, or `generated/` subtrees) can silently hide real production modules placed under nested exclusions, and naive first-match glob exclusions can silently mask overlapping patterns or ignore unreadable directories.

Issue `cubo-build/ruvek#64` evaluates whether explicit per-file classification (`Production`, `LocalTest`, `Example`, `Generated`) with fail-closed handling for overlapping patterns, nested production sources, and unreadable folders is reproducible on a fixed synthetic tree using a fixture-only threshold (`max_files = 3`).

## Candidate Architecture (Isolated Fixture Only)

Production code under `crates/ruvek/src/` is untouched. The candidate is evaluated in a standalone pure-`std` workspace crate at [`fixtures/check-layout/`](../../fixtures/check-layout/) outside the root `[workspace].members` list, using Rust Stable (`edition = "2024"`) and zero external dependencies:

- **Fixture-only threshold and classification rules (`src/config.rs`, `src/path_glob.rs`)**: Defines a fixture-only `FixtureLimit` (`max_files = 3`), supported source extensions (`.rs`, `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`), explicit glob pattern groups (`test_patterns`, `example_patterns`, `generated_patterns`), and explicit `production_sources` overrides evaluated via a pure-`std` recursive glob matcher (`**`, `*`, `?`, character classes).
- **Deterministic fail-closed tree walker (`src/walker.rs`)**: Walks repository-relative directories in sorted order. When `record_gaps = true`, any `fs::read_dir` or entry I/O failure records `CoverageGap::UnreadableDirectory` / `CoverageGap::UnreadableEntry` rather than silently treating the unreadable folder as empty.
- **Paired Control vs. Candidate evaluators (`src/evaluator.rs`)**:
  - **Control (`RawCountEvaluator`)**: Counts raw source files per directory without explicit test/example/generated classification. Optionally applies legacy naive directory skipping (`naive_skip_dirs`) and ignores unreadable directories (fail-open baseline).
  - **Candidate (`ClassifiedEvaluator`)**: Traverses the full tree without naive directory pruning, evaluates every pattern group on every source file without short-circuiting, records per-directory `raw_source_count`, `raw_source_paths`, `counted_production_count`, `counted_production_paths`, and `excluded_paths`, surfaces overlapping exclusion categories as `AmbiguousClassification` (retaining ambiguous files in `counted_production_paths` and returning `ScanOutcome::Incomplete`), prevents any exclusion pattern from hiding a declared `production_sources` file (`NestedProductionConflict` + counted in `counted_production_paths`), and returns `ScanOutcome::Incomplete` on any `CoverageGap`.

## Fixture Inputs (Single-Factor Isolation)

All scenarios in [`fixtures/check-layout/tests/layout_investigation.rs`](../../fixtures/check-layout/tests/layout_investigation.rs) synthesize isolated temporary directory trees on disk from a shared base tree (`src/lib.rs`, `src/alpha.rs`, `src/beta.rs`, plus non-source assets `src/README.md` and `src/schema.json`) with fixture-only threshold `max_files = 3`. Both `RawCountEvaluator` (control) and `ClassifiedEvaluator` (candidate) execute on the exact same directory tree in every pair, varying one factor at a time:

1. **Base clean tree (`base-clean`)**: 3 production `.rs` files + 2 non-source assets (`src/README.md`, `src/schema.json`).
2. **Colocated tests (`colocated-tests`)**: Base tree + `src/alpha_test.rs`, `src/beta_tests.rs`.
3. **Colocated examples (`colocated-examples`)**: Base tree + `src/alpha_example.rs`, `src/widget.stories.tsx`.
4. **Generated files (`generated-files`)**: Base tree + `src/wire.gen.rs`, `src/proto.pb.rs`.
5. **Production module over limit (`prod-over-limit`)**: Base tree + 1 colocated test (`src/alpha_test.rs`), 1 example (`src/alpha_example.rs`), 1 generated file (`src/wire.gen.rs`), and 1 additional production module (`src/gamma.rs`, taking production count from `3 -> 4 > 3`).
6. **Nested production source under exclusion (`nested-prod-under-excl`)**: Base tree + 4 declared production modules placed under a nested test exclusion (`src/tests/nested/prod_{a,b,c,d}.rs`) and 1 declared production module under a nested generated exclusion (`src/generated/manual/runtime.rs`), with `naive_skip_dirs = ["tests", "generated"]` enabled on the control.
7. **Overlapping patterns (`overlapping-patterns`)**: Base tree + `src/tests/wire.gen.rs` (matches both `**/tests/**` and `**/*.gen.rs`) and `src/examples/demo_test.rs` (matches both `**/examples/**` and `**/*_test.rs`).
8. **Unreadable folder + post-failure control (`unreadable-folder` -> `post-failure-control`)**: Base tree + `src/restricted/secret_mod.rs` with `chmod 000` on `src/restricted`, followed by restoring `chmod 755` and re-running both evaluators on the same tree.

## Paired Control vs. Candidate Observed Outcomes

Executed locally on macOS `26.6.2` (`arm64`) with `rustc 1.100.1` (`cargo +stable test --manifest-path fixtures/check-layout/Cargo.toml --offline -- --nocapture`):

| # | Scenario (single factor varied) | Control: `RawCountEvaluator` | Candidate: `ClassifiedEvaluator` | Observed Behavior |
| --- | --- | --- | --- | --- |
| 1 | `base-clean` (3 prod + 2 non-source) | `WithinLimit` (`src`: 3/3) | `WithinLimit` (`src`: raw 3, prod 3) | Both ignore non-source assets and agree on exact paths `["src/alpha.rs", "src/beta.rs", "src/lib.rs"]` |
| 2 | `colocated-tests` (+2 test files) | **False `LimitExceeded`** (`src`: 5 > 3) | **`WithinLimit`** (`src`: raw 5, prod 3, `LocalTest`: 2) | Adding colocated tests leaves candidate production count and paths unchanged |
| 3 | `colocated-examples` (+2 example/story files) | **False `LimitExceeded`** (`src`: 5 > 3) | **`WithinLimit`** (`src`: raw 5, prod 3, `Example`: 2) | Adding colocated examples leaves candidate production count and paths unchanged |
| 4 | `generated-files` (+2 generated files) | **False `LimitExceeded`** (`src`: 5 > 3) | **`WithinLimit`** (`src`: raw 5, prod 3, `Generated`: 2) | Adding generated files leaves candidate production count and paths unchanged |
| 5 | `prod-over-limit` (+1 prod `src/gamma.rs` alongside test/example/gen) | `LimitExceeded` (`src`: 7 > 3, mixes non-prod paths) | **`LimitExceeded`** (`src`: raw 7, prod 4 > 3) | Candidate identifies directory `src` and exact 4 production paths `["src/alpha.rs", "src/beta.rs", "src/gamma.rs", "src/lib.rs"]` |
| 6 | `nested-prod-under-excl` (prod modules under `src/tests/nested/` and `src/generated/manual/`) | **False `WithinLimit`** (silently hides both directories) | **`LimitExceeded`** (`src/tests/nested`: 4 > 3, `src/generated/manual`: 1, 5 `NestedProductionConflict`s) | Exclusion cannot hide nested production sources; candidate reports directory, counted paths, and all 5 conflicts |
| 7 | `overlapping-patterns` (`src/tests/wire.gen.rs`, `src/examples/demo_test.rs`) | `WithinLimit` (`0` ambiguities) | **`Incomplete`** (`2` `AmbiguousClassification`s, paths retained in production count) | Candidate surfaces exact overlapping categories and patterns fail-closed instead of silently picking first match |
| 8a | `unreadable-folder` (`chmod 000` on `src/restricted`) | **False `WithinLimit`** (`0` gaps — fails open) | **`Incomplete`** (`1` `UnreadableDirectory` gap: `src/restricted`, `PermissionDenied`) | Candidate fails closed with explicit incomplete-evidence gap |
| 8b | `post-failure-control` (`chmod 755` restored on `src/restricted`) | `WithinLimit` (`src/restricted`: 1) | **`WithinLimit`** (`0` gaps, `src/restricted`: `["src/restricted/secret_mod.rs"]`) | Clean recovery after failure with no stale or poisoned state |

## Observed Cost and Timing Breakdown (Measured Only)

Raw non-overlapping phase timings captured from `observed_comparison_summary` (`7 passed; 0 failed`, `0.03s` test binary runtime):

| Case | Evaluator | Outcome | Violations | Ambig | Nested | Gaps | Dirs | Files | Evals | `Walk_us` | `Classify_us` | `Agg_us` | `Total_us` |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `base-clean` | `control:raw-count` | `WithinLimit` | 0 | 0 | 0 | 0 | 2 | 5 | 0 | 78 | 1 | 1 | 82 |
| `base-clean` | `candidate:classified` | `WithinLimit` | 0 | 0 | 0 | 0 | 2 | 5 | 36 | 417 | 233 | 0 | 650 |
| `colocated-tests` | `control:raw-count` | `LimitExceeded` | 1 | 0 | 0 | 0 | 2 | 7 | 0 | 126 | 2 | 3 | 133 |
| `colocated-tests` | `candidate:classified` | `WithinLimit` | 0 | 0 | 0 | 0 | 2 | 7 | 60 | 153 | 245 | 0 | 399 |
| `colocated-examples` | `control:raw-count` | `LimitExceeded` | 1 | 0 | 0 | 0 | 2 | 7 | 0 | 83 | 2 | 12 | 99 |
| `colocated-examples` | `candidate:classified` | `WithinLimit` | 0 | 0 | 0 | 0 | 2 | 7 | 60 | 65 | 244 | 0 | 309 |
| `generated-files` | `control:raw-count` | `LimitExceeded` | 1 | 0 | 0 | 0 | 2 | 7 | 0 | 73 | 2 | 4 | 80 |
| `generated-files` | `candidate:classified` | `WithinLimit` | 0 | 0 | 0 | 0 | 2 | 7 | 60 | 69 | 274 | 0 | 345 |
| `prod-over-limit` | `control:raw-count` | `LimitExceeded` | 1 | 0 | 0 | 0 | 2 | 9 | 0 | 100 | 3 | 5 | 108 |
| `prod-over-limit` | `candidate:classified` | `LimitExceeded` | 1 | 0 | 0 | 0 | 2 | 9 | 84 | 68 | 353 | 8 | 430 |
| `nested-prod-under-excl` | `control:raw-count` | `WithinLimit` | 0 | 0 | 0 | 0 | 2 | 5 | 0 | 110 | 5 | 23 | 139 |
| `nested-prod-under-excl` | `candidate:classified` | `LimitExceeded` | 1 | 0 | 5 | 0 | 6 | 10 | 112 | 231 | 633 | 3 | 868 |
| `overlapping-patterns` | `control:raw-count` | `WithinLimit` | 0 | 0 | 0 | 0 | 4 | 7 | 0 | 127 | 3 | 3 | 135 |
| `overlapping-patterns` | `candidate:classified` | `Incomplete` | 0 | 2 | 0 | 0 | 4 | 7 | 60 | 116 | 231 | 0 | 349 |
| `unreadable-folder` | `control:raw-count` | `WithinLimit` | 0 | 0 | 0 | 0 | 3 | 5 | 0 | 79 | 1 | 1 | 82 |
| `unreadable-folder` | `candidate:classified` | `Incomplete` | 0 | 0 | 0 | 1 | 3 | 5 | 36 | 71 | 112 | 0 | 184 |
| `post-failure-control` | `control:raw-count` | `WithinLimit` | 0 | 0 | 0 | 0 | 3 | 6 | 0 | 79 | 2 | 2 | 83 |
| `post-failure-control` | `candidate:classified` | `WithinLimit` | 0 | 0 | 0 | 0 | 3 | 6 | 48 | 77 | 172 | 0 | 250 |

### Measured Cost Observations

- **Classification overhead scales with `files * patterns` without short-circuiting**: On these 5–10 file synthetic fixtures, `Classify_us` for `ClassifiedEvaluator` ranged from `112 µs` to `633 µs` (`36–112` recursive glob evaluations), compared to `1–5 µs` for `RawCountEvaluator` (`0` glob evaluations).
- **Walking nested excluded directories increases traversal cost**: In `nested-prod-under-excl`, `ClassifiedEvaluator` visited `6` directories and `10` files (`Walk_us = 231 µs`) because it does not blindly prune `tests/` or `generated/`, whereas the naive control visited `2` directories and `5` files (`Walk_us = 110 µs`) and missed all 5 nested production sources.
- **No large-workspace benchmark was run**: Cost on real repositories with thousands of files and deep `target/` / `node_modules/` trees has not been measured yet.

## Verification Environment and Omissions

- **Platform**: macOS `26.6.2` (`Build 25G83`, `arm64`)
- **Toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`, `rustfmt 1.11.0-stable (20ddd01716 2026-11-25)`, `clippy 0.1.100 (20ddd01716 2026-11-25)`
- **Commands executed** (all passed under `CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0`, isolated disposable `CARGO_TARGET_DIR`, `--offline`, low priority):
  - `rustfmt --edition 2024 --check $(find fixtures/check-layout -name '*.rs' | sort)` — **passed** (`0` diffs)
  - `cargo +stable test --manifest-path fixtures/check-layout/Cargo.toml --offline -- --nocapture` — **passed** (`7 passed; 0 failed`)
  - `cargo +stable clippy --manifest-path fixtures/check-layout/Cargo.toml --all-targets --offline -- -D warnings` — **passed** (`0` warnings)

### Explicit Limits and Skipped Coverage

1. **Cross-platform execution**: Verified locally on macOS `arm64` only; Linux and Windows CI execution is not covered because `fixtures/check-layout/` is intentionally outside root `[workspace].members`.
2. **Non-Unix unreadable folder semantics**: The unreadable directory test (`chmod 000`) is gated with `#[cfg(unix)]`; Windows ACL-denied directory handling and root/superuser bypass behavior on Linux containers are not tested.
3. **Production-source discovery mechanism**: The fixture identifies nested production sources via explicit `production_sources` globs. Automatic discovery from Rust `mod` / `#[path]` / `include!` graphs or Cargo target manifests is not implemented or tested here.
4. **Symlinks and directory cycles**: `walker.rs` inspects `file_type().is_dir()` and `file_type().is_file()` without following symlinks; symlinked source files, broken symlinks, and symlink loops are not yet tested.
5. **Large-workspace performance and build-artifact pruning**: Cost on real repositories with large `target/` or `node_modules/` directories is unmeasured; a production design must distinguish VCS-ignored build caches from source exclusions without reintroducing blind hiding of tracked production files.
6. **Production integration**: Wiring into `crates/ruvek/src/check/layout`, CLI configuration, and `ruvek::check` report schema v1 is intentionally excluded from this investigation PR.

## Decision

**Defer adoption.**

The paired fixture reproduces the stated benefits of explicit classification without losing any control: colocated tests, examples, and generated files leave the production count unchanged; adding a production module over the fixture limit identifies the exact directory and counted production paths; nested production sources under exclusions cannot be hidden; and overlapping patterns and unreadable folders surface fail-closed as incomplete evidence with clean post-failure recovery. However, adoption into `crates/ruvek/src/check/layout` is **deferred** until automatic production-source discovery (rather than manual glob lists), large-workspace traversal/glob cost, symlink handling, and Linux/Windows permission coverage are verified.
