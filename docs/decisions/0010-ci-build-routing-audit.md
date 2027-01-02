# ADR 0010: Audit Build Routing in Workflow Steps

- **Issue**: `cubo-build/ruvek#68`
- **Status**: **Deferred** (`14` paired Control vs. Candidate scenarios, Candidate-only regression/fail-closed controls, and `6` transferred W13 unit tests — `19/19` local synthetic fixture test functions — verified on macOS `arm64` with Rust Stable `1.100.1`; adoption into `crates/ruvek/src/ci/routing` is deferred until real-process invocation capture format and attribution from `#43`/`#23`, composite-action/reusable-workflow delegation, PowerShell/Windows step coverage, and Linux/Windows CI execution are verified)
- **Scope**: Reproducible isolated fixture and decision record only; production code under `crates/ruvek/src/`, CLI commands, public API, root workspace dependencies, defaults, and hosted CI workflows are unchanged.
- **Proposed integration point**: `crates/ruvek/src/ci/routing` (reusing existing bounded YAML and shell boundaries in `crates/ruvek/src/ci/workflows/`)

## Context

In local and CI workflows, test, lint, documentation, or packaging steps can invoke `cargo` directly instead of going through the configured build wrapper/route. A naive surface check that only inspects literal top-level `run:` lines misses indirect or dynamic build paths:

- `strategy.matrix` `include`/`exclude` overrides substituting raw `cargo` commands into specific cells;
- project wrapper scripts (`./scripts/build-wrapper.sh`) that silently drift from delegating to the configured route;
- nested local scripts (`bash -e scripts/verify.sh` -> `./scripts/inner-test.sh`);
- `noexec` syntax checks (`bash -n`, `set -n`) that can trigger false positives on naive matchers;
- dynamic matrices (`fromJson(...)`) and opaque/dynamic commands (`cargo xtask`, `$CUSTOM_BUILD`, missing scripts, opaque wrappers) that cannot prove full coverage without conclusive captured invocation evidence;
- runtime/observed deviations where a step declared as routed (or unrelated) still spawns an unrouted build-capable `cargo` process.

Issue `cubo-build/ruvek#68` requires comparing a control strategy and a candidate strategy on identical deterministic local fixtures — varying one factor at a time, never executing workflow or script commands from fixture data — before deciding whether to integrate `ci/routing` into `crates/ruvek/src/`.

## Candidate Architecture (Isolated Fixture Only)

Production code under `crates/ruvek/src/` is untouched. The investigation lives in a standalone pure-`std` crate at [`fixtures/ci-routing/`](../../fixtures/ci-routing/) outside root `[workspace].members`, using Rust Stable (`edition = "2024"`) with zero external dependencies (`ruvek` with `default-features = false, features = ["ci"]` is used solely as a `dev-dependency` to cross-check that the baseline workflow fixture parses cleanly under `ruvek::ci::workflows::WorkflowChecker`):

- **Shell tokenization and invocation parsing (`src/shell_words.rs`, `src/ci/shell_invocation.rs`, `src/ci/cargo_command.rs`)**: pure-`std` POSIX shell word splitter, `bash`/`sh` option/operand parser (handling `-c`, `-n`, `-o noexec`, `set -n`, subshell boundaries, and quoted paths), and Cargo command classifier (`6` built-in unit tests preserved and executed).
- **Domain model (`src/model.rs`)**: `RoutingPolicy` (configured route prefixes, declared `WrapperKind::{DeclaredScript, OpaqueWrapper}` entries, `ScopedExemption` bound to exact `workflow + job + step + allowed_subcommands + reason`, and Cargo aliases), synthetic `InvocationRecord`s (with optional synthetic `declared_command` attribution), `StepVerdict::{Routed, Exempt, Deviation, Unknown, Unrelated}`, and deterministic `AuditCost` counters.
- **Bounded workflow parser (`src/workflow.rs`)**: pure-`std` parser with explicit `Limits` (`max_file_bytes`, `max_jobs`, `max_steps_per_job`, `max_matrix_cells`), failing closed on tab indentation, malformed lines, or matrix explosion; expands static `strategy.matrix` combinations + `exclude`/`include` overrides and classifies dynamic matrix expressions as `MatrixSpec::Dynamic`.
- **Audit strategies (`src/audit.rs`)**:
  - **Control (`Strategy::ControlSurface`)**: scans only top-level `run:` lines for literal route prefixes or direct build-capable `cargo` subcommands; does not expand matrix overrides, follow wrappers or nested scripts, handle `noexec` scoping, gate dynamic matrices/unknown commands, or reconcile synthetic invocation records.
  - **Candidate (`Strategy::CandidateReconciled`)**: within the synthetic fixture model, expands static matrices, follows declared wrappers and nested local scripts using active-call-stack cycle tracking plus depth and path-traversal guards (preserving repeated sequential or diamond calls to the same script while failing closed as unreconcilable `Unknown` on active-stack recursive cycles or exceeded depth, and never executing any command), respects `noexec` subshell boundaries, scans `run:` blocks command-by-command even when unresolved GitHub Actions `${{ ... }}` expressions remain (keeping any unresolved `${{ ... }}` template unreconcilable `Unknown` while still inspecting sibling commands for static deviations and opaque occurrences), classifies opaque/dynamic shell commands and dynamic matrices as `Unknown`, and reconciles against synthetic `InvocationRecord`s. Recording an opaque command itself (such as `cargo xtask package` with `via_route: false`) or an unrelated command preserves `Unknown`; when a step contains multiple commands (such as `ruvek build` followed by `cargo xtask package`) or multiple unknown occurrences (including identical ones across inline lines or repeated script calls), reconciliation consumes distinct conclusive captures 1-to-1 and requires explicit synthetic `declared_command` attribution; and for dynamic matrices, Candidate scans each step's `run:` script within every concrete `matrix_cell` present in the synthetic input and checks opaque occurrences individually per cell (this only substitutes flat comma-separated `key=value` cell coordinates and does not discover runtime cells absent from the synthetic capture).

## Fixture Inputs and Controls

[`fixtures/ci-routing/tests/routing_investigation.rs`](../../fixtures/ci-routing/tests/routing_investigation.rs) separates **14 paired Control vs. Candidate scenarios** (each evaluated on identical `AuditInput` bundles by both `ControlSurface` and `CandidateReconciled`) from **Candidate-only regression and fail-closed controls** (and `6` transferred W13 unit tests in `src/ci/shell_invocation.rs`). No command or script from fixture data is ever executed.

### Paired Control vs. Candidate Scenarios (`14` Scenarios on Identical Inputs)

1. **`baseline-routed+exempt`**: `build/compile` (`ruvek build --workspace --locked`), `build/fmt` (`cargo fmt --all -- --check`, non-build), and `docs/build-docs` (`cargo doc --workspace --no-deps --locked` with scoped exemption for `docs/build-docs/doc`), paired with matching synthetic invocation records. Also cross-checked with `ruvek::ci::workflows::WorkflowChecker::new(Policy::empty())`.
2. **`unrouted-test-step`**: `test/run-tests` invoking `cargo test --workspace --locked` outside the configured route, identified by exact job (`test`) and step (`run-tests`).
3. **`matrix-override-dev`**: `package` job with two targets where `matrix.include` sets `build_cmd: ruvek build --release --locked` on `x86_64-unknown-linux-gnu` and overrides `aarch64-apple-darwin` to raw `cargo build --release --locked`.
4. **`wrapper-routed` and `wrapper-drift`** (fixed capture, varying only wrapper body): both hold the captured invocation constant (`ruvek build --workspace --locked`, `via_route: true`) and vary only `./scripts/build-wrapper.sh` from `ruvek build --workspace --locked` to `cargo test --workspace --locked`.
5. **`opaque-wrapper-no-ev` and `opaque-wrapper-routed`**: `./tools/custom-wrapper --check` evaluated without evidence and then varying only the addition of conclusive routed invocation evidence.
6. **`nested-script+noexec`**: `verify/syntax-check` runs `bash -n scripts/inner-test.sh` and `(set -n; cargo test --workspace --locked)` (must not be flagged); `verify/run-nested` runs `bash -e scripts/verify.sh` -> `./scripts/inner-test.sh` -> `cargo test --locked`.
7. **`dynamic-matrix-no-ev`, `dynamic-matrix-routed`, `dynamic-matrix-dev`**: `strategy.matrix: ${{ fromJson(needs.plan.outputs.matrix) }}` evaluated with no evidence, with routed evidence, and with unrouted evidence.
8. **`unknown-cmds-no-ev` and `unknown-cmds-partial`**: `cargo xtask package`, `$CUSTOM_BUILD test --locked`, and `./scripts/missing.sh` evaluated with no evidence and then varying only the addition of routed evidence for `xtask-step`.
9. **`observed-mismatch`**: statically routed `build/compile` step whose synthetic captured invocation ran unrouted `cargo build` (`via_route: false`).

### Candidate-Only Regression and Fail-Closed Controls (Not Paired Against Control)

1. **Dynamic matrix per-cell isolation, cross-step completeness, and per-cell opaque occurrences** (`factor_dynamic_matrix_requires_evidence`):
   - Mixed cell control: `crate=core` routed alongside `crate=cli` running opaque `cargo xtask package` (`via_route: false`) and an orphan invocation lacking `matrix_cell` -> `crate=core` reconciles while `crate=cli` and the cell-less record stay `Unknown`.
   - Cross-step completeness control: dynamic matrix job with Step A (`build`) and Step B (`test`) where Step A only has routed evidence in `crate=core` and Step B only has routed evidence in `crate=cli` -> both missing `(crate=cli, build)` and `(crate=core, test)` pairs stay `Unknown` (`routed = 2, unknowns = 2, full_coverage = false`), reconciling to `routed = 4, unknowns = 0, full_coverage = true` only when all four `(cell, step)` pairs have conclusive evidence.
   - Per-cell opaque occurrences, unresolved matrix axes, and inverse controls (`factor_dynamic_matrix_requires_evidence`, `regression_unresolved_expression_blocks_unattributed_and_scans_siblings`): dynamic matrix step running `ruvek build --package ${{ matrix.crate }}` followed by two `cargo xtask verify` calls in `crate=core` stays `Unknown` with only an unattributed `ruvek build` capture or only one bound `cargo xtask verify` capture, and reconciles to `Routed` only when two distinct bound captures cover both occurrences; when evaluated in a cell (`os=linux`, in either dynamic or static matrix evaluation) where `matrix.crate` cannot be resolved, Candidate scans all three commands in the block, rejects unattributed captures, keeps the step `Unknown` even if captures are attached while `${{ matrix.crate }}` remains unresolved, still catches sibling static `Deviation` commands in the same block, and reconciles only once a cell provides `crate=core,os=linux` together with distinct bound captures for both `cargo xtask verify` calls.
2. **Active-stack script reuse and cycle rejection** (`regression_active_stack_preserves_sequential_script_calls_and_rejects_cycles`):
   - Sequential and diamond local-script calls (`./scripts/xtask-helper.sh` invoked twice sequentially, and `stage-a.sh` + `stage-b.sh` both invoking `shared.sh`): active-stack tracking follows every non-cyclic invocation (`scripts_followed = 2` and `4`), keeping the step `Unknown` when only one bound `cargo xtask package` capture is supplied and reconciling only when distinct bound captures cover every call.
   - Recursive script cycles (`cycle-a.sh -> cycle-b.sh -> ./scripts/../scripts/cycle-a.sh` and `self-loop.sh -> self-loop.sh`): active-stack cycle detection terminates without infinite recursion and fails closed as unreconcilable `Unknown` (even when a routed `ruvek build` capture is present), while still flagging a sibling `cargo test --locked` after a rejected cycle edge as `Deviation`.
3. **Opaque self-record, mixed routed+opaque, and 1-to-1 per-command binding** (`factor_unknown_commands_require_evidence`):
   - Recording `cargo xtask package` itself (`via_route: false`) preserves `Unknown` rather than converting to `Unrelated` or `Routed`.
   - Multi-unknown step (`cargo xtask package` + `$CUSTOM_BUILD test --locked`): repeating the `cargo xtask package` routed capture twice leaves `$CUSTOM_BUILD test --locked` uncovered (`unknowns = 1, full_coverage = false`); binding conclusive routed evidence to `$CUSTOM_BUILD test --locked` as well reconciles both (`routed = 1, unknowns = 0, full_coverage = true`).
   - Mixed routed + opaque step (`ruvek build --workspace --locked` followed by `cargo xtask package`) + inverse control: an unattributed capture from `ruvek build` preserves `Unknown`; adding a conclusive capture bound to `cargo xtask package` reconciles to `Routed`.
   - Two identical opaque occurrences (`cargo xtask package` twice) + inverse control: one bound capture leaves the second occurrence `Unknown`; adding a second distinct bound capture reconciles both.
4. **Exemption scope & unmatched ghost invocation** (`factor_exemption_scope_and_observed_mismatch`): scoped exemption for `doc` does not permit `cargo test --doc` in the same step; unmatched invocation for undeclared `(ghost-job, ghost-step)` prevents claiming `full_coverage`.
5. **Post-failure recovery** (`post_failure_recovery_control`): failing workflow (`cargo ci-test --locked` via Cargo alias + opaque `cargo xtask package`) fails (`deviations = 1, unknowns = 1, full_coverage = false`), and remediating both steps to `ruvek build ...` with matching routed records re-verifies clean pass (`deviations = 0, unknowns = 0, full_coverage = true`).
6. **Bounded parser fail-closed limits** (`bounded_parser_fails_closed_on_limits_and_malformed_yaml`): tab indentation and matrix expansion exceeding `max_matrix_cells` produce `parse_errors` and `full_coverage = false`.

## Observed Outcomes and Cost (`14` Paired Scenarios)

Executed locally on macOS `26.6.2` (`Build 25G83`, `arm64`) with `rustc 1.100.1`, `CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`, debug test profile (`unoptimized + debuginfo`), `--test-threads=1`, under normal memory pressure (`kern.memorystatus_vm_pressure_level = 1`) and shared host load (`load1 = 5.29 / 12` logical CPUs, no dedicated benchmark reservation window).

> **Measurement qualification**: `Elapsed_us` values are raw wall-clock microseconds from an unoptimized debug test build on a shared host and are reported for transparency only, not as production throughput claims. Deterministic work counters (`Cells`, `Scripts`, `Cmds`, `Reconciled`) and classification verdicts (`Routed`, `Exempt`, `Dev`, `Unk`, `Unrel`, `FullCov`) are exact and reproducible.

| Scenario | Strategy | `Routed` | `Exempt` | `Dev` | `Unk` | `Unrel` | `FullCov` | `Cells` | `Scripts` | `Cmds` | `Reconciled` | `Elapsed_us` |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| `baseline-routed+exempt` | `control-surface` | 1 | 1 | 0 | 0 | 1 | `true` | 0 | 0 | 3 | 0 | 32 |
| `baseline-routed+exempt` | `candidate-reconciled` | 1 | 1 | 0 | 0 | 1 | `true` | 0 | 0 | 3 | 2 | 39 |
| `unrouted-test-step` | `control-surface` | 1 | 0 | 1 | 0 | 0 | `false` | 0 | 0 | 2 | 0 | 21 |
| `unrouted-test-step` | `candidate-reconciled` | 1 | 0 | 1 | 0 | 0 | `false` | 0 | 0 | 2 | 2 | 26 |
| `matrix-override-dev` | `control-surface` | 0 | 0 | 0 | 0 | 1 | `true` | 0 | 0 | 1 | 0 | 28 |
| `matrix-override-dev` | `candidate-reconciled` | 1 | 0 | 1 | 0 | 0 | `false` | 2 | 0 | 2 | 2 | 41 |
| `wrapper-routed` | `control-surface` | 0 | 0 | 0 | 0 | 1 | `true` | 0 | 0 | 1 | 0 | 9 |
| `wrapper-routed` | `candidate-reconciled` | 1 | 0 | 0 | 0 | 0 | `true` | 0 | 1 | 3 | 1 | 20 |
| `wrapper-drift` | `control-surface` | 0 | 0 | 0 | 0 | 1 | `true` | 0 | 0 | 1 | 0 | 9 |
| `wrapper-drift` | `candidate-reconciled` | 0 | 0 | 1 | 0 | 0 | `false` | 0 | 1 | 3 | 1 | 19 |
| `opaque-wrapper-no-ev` | `control-surface` | 0 | 0 | 0 | 0 | 1 | `true` | 0 | 0 | 1 | 0 | 9 |
| `opaque-wrapper-no-ev` | `candidate-reconciled` | 0 | 0 | 0 | 1 | 0 | `false` | 0 | 0 | 1 | 0 | 11 |
| `opaque-wrapper-routed` | `control-surface` | 0 | 0 | 0 | 0 | 1 | `true` | 0 | 0 | 1 | 0 | 9 |
| `opaque-wrapper-routed` | `candidate-reconciled` | 1 | 0 | 0 | 0 | 0 | `true` | 0 | 0 | 1 | 1 | 12 |
| `nested-script+noexec` | `control-surface` | 0 | 0 | 1 | 0 | 1 | `false` | 0 | 0 | 4 | 0 | 20 |
| `nested-script+noexec` | `candidate-reconciled` | 0 | 0 | 1 | 0 | 1 | `false` | 0 | 2 | 5 | 1 | 35 |
| `dynamic-matrix-no-ev` | `control-surface` | 1 | 0 | 0 | 0 | 0 | `true` | 0 | 0 | 1 | 0 | 14 |
| `dynamic-matrix-no-ev` | `candidate-reconciled` | 0 | 0 | 0 | 1 | 0 | `false` | 0 | 0 | 0 | 0 | 13 |
| `dynamic-matrix-routed` | `control-surface` | 1 | 0 | 0 | 0 | 0 | `true` | 0 | 0 | 1 | 0 | 13 |
| `dynamic-matrix-routed` | `candidate-reconciled` | 1 | 0 | 0 | 0 | 0 | `true` | 0 | 0 | 1 | 1 | 20 |
| `dynamic-matrix-dev` | `control-surface` | 1 | 0 | 0 | 0 | 0 | `true` | 0 | 0 | 1 | 0 | 13 |
| `dynamic-matrix-dev` | `candidate-reconciled` | 0 | 0 | 1 | 0 | 0 | `false` | 0 | 0 | 1 | 1 | 19 |
| `unknown-cmds-no-ev` | `control-surface` | 0 | 0 | 0 | 0 | 3 | `true` | 0 | 0 | 3 | 0 | 20 |
| `unknown-cmds-no-ev` | `candidate-reconciled` | 0 | 0 | 0 | 3 | 0 | `false` | 0 | 0 | 3 | 0 | 30 |
| `unknown-cmds-partial` | `control-surface` | 0 | 0 | 0 | 0 | 3 | `true` | 0 | 0 | 3 | 0 | 20 |
| `unknown-cmds-partial` | `candidate-reconciled` | 1 | 0 | 0 | 2 | 0 | `false` | 0 | 0 | 3 | 1 | 28 |
| `observed-mismatch` | `control-surface` | 1 | 0 | 0 | 0 | 0 | `true` | 0 | 0 | 1 | 0 | 9 |
| `observed-mismatch` | `candidate-reconciled` | 0 | 0 | 1 | 0 | 0 | `false` | 0 | 0 | 1 | 1 | 12 |

## Analysis of Trade-offs and Control Omissions

1. **Control false-green omissions (`8` of `14` paired scenarios)**:
   - `matrix-override-dev`: Control misses the `aarch64-apple-darwin` override (`FullCov = true`, `Dev = 0`); Candidate expands both cells and catches the exact unrouted cell (`Dev = 1`).
   - `wrapper-drift`: Control treats `./scripts/build-wrapper.sh` as `Unrelated` (`FullCov = true`); Candidate follows the declared wrapper and flags the drifted `cargo test` (`Dev = 1`) even while the captured invocation remains fixed.
   - `opaque-wrapper-no-ev`: Control treats `./tools/custom-wrapper --check` as `Unrelated` (`FullCov = true`); Candidate fails closed (`Unk = 1`, `FullCov = false`) until conclusive routed invocation evidence is provided (`opaque-wrapper-routed`).
   - `dynamic-matrix-no-ev` and `dynamic-matrix-dev`: Control reports `Routed` / `FullCov = true` without verifying concrete matrix entries; Candidate fails closed (`Unk = 1`, `FullCov = false`) without evidence and catches the unrouted cell (`Dev = 1`) when evidence is supplied.
   - `unknown-cmds-no-ev` and `unknown-cmds-partial`: Control silently marks `cargo xtask`, `$CUSTOM_BUILD`, and missing `./scripts/missing.sh` as `Unrelated` (`FullCov = true`); Candidate refuses full coverage (`Unk = 3`, then `Unk = 2` after partial evidence).
   - `observed-mismatch`: Control trusts the static `ruvek build` prefix (`FullCov = true`); Candidate reconciles against captured invocations and catches the unrouted `cargo build` (`Dev = 1`).
2. **Control false positive + missed real deviation (`nested-script+noexec`)**:
   - Both strategies reported `Dev = 1`, **but on different steps**: Control falsely flagged `syntax-check` because it ignored `(set -n; ...)` `noexec` scoping, while completely missing the real unrouted `cargo test --locked` inside `run-nested` (`scripts/verify.sh -> scripts/inner-test.sh`). Candidate kept `syntax-check` as `Unrelated` and pinpointed `run-nested` with the full script chain.
3. **Incremental cost (`14` paired scenarios)**:
   - Across all `14` paired scenarios, Candidate inspected at most `2` expanded matrix cells, `2` nested scripts, `5` commands, and `2` reconciled invocations per scenario (`11–41 µs` raw debug wall time vs. `9–32 µs` for Control), with zero external dependencies and zero command execution.

## Verification Environment and Explicit Gaps

- **Platform**: macOS `26.6.2` (`Build 25G83`, `arm64`)
- **Toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`, `rustfmt 1.11.0-stable (20ddd01716 2026-11-25)`, `clippy 0.1.100 (20ddd01716 2026-11-25)`
- **Commands executed** (under `CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0`, exclusive disposable `CARGO_TARGET_DIR`, `--locked --offline`):
  - `rustfmt +stable --edition 2024 --check $(find fixtures/ci-routing -name '*.rs' | sort)` — **passed** (`0` diffs)
  - `cargo +stable test --manifest-path fixtures/ci-routing/Cargo.toml --locked --offline -- --nocapture --test-threads=1` — **passed** (`6` unit + `13` integration = `19 passed; 0 failed`)
  - `cargo +stable test --manifest-path fixtures/ci-routing/Cargo.toml --all-features --locked --offline -- --test-threads=1` — **passed** (`19 passed; 0 failed`)
  - `cargo +stable clippy --manifest-path fixtures/ci-routing/Cargo.toml --all-targets --all-features --locked --offline -- -D warnings` — **passed** (`0` warnings)

### Explicit Limits and Skipped Coverage

1. **Synthetic invocation records, flat cell coordinates, and unresolved `${{ ... }}` templates**: Captured invocations and `declared_command` bindings in this fixture are synthetic structs, dynamic cell substitution parses flat comma-separated `key=value` cell coordinates only (not arbitrary nested JSON matrix objects), and any `${{ ... }}` expression that remains unresolved after matrix substitution fails closed as unreconcilable `Unknown`; live runner process capture, step-ID/command attribution, and detection of uncaptured dynamic matrix cells depend on `#43` and `#23` and have not been exercised against live CI runners.
2. **Subset of GitHub Actions syntax**: The standalone fixture parser covers `jobs`, `strategy.matrix` (`include`/`exclude` and dynamic expressions), `defaults.run.shell`, `if`, `steps`, and block scalars. Reusable workflow calls (`jobs.<id>.uses`), local composite actions (`steps[*].uses: ./.github/actions/...`), YAML anchors/aliases, and `env:` variable interpolation inside `run:` scripts are not yet wired here (a production integration should reuse `crates/ruvek/src/ci/workflows/yaml` and `reach.rs`).
3. **POSIX shell focus**: Non-POSIX shells (`pwsh`, `cmd`, custom shells) fail closed as `Unknown` (and multi-statement or unresolved-template non-POSIX scripts remain unreconcilable `Unknown` because Windows/PowerShell statement splitting is not implemented in this fixture).
4. **Cross-platform execution**: Verified locally on macOS `arm64` only; Linux and Windows path semantics are not exercised because `fixtures/ci-routing/` is intentionally outside root `[workspace].members`.
5. **No production code changes**: Wiring `ci/routing` into `crates/ruvek/src/` and defining the public CLI/API surface are intentionally excluded from this investigation.

## Decision

**Defer adoption.**

Within the isolated synthetic fixture (`14` paired Control vs. Candidate scenarios and the Candidate-only regression/fail-closed controls), `CandidateReconciled` detects the tested static/observed routing deviations without losing a control, avoids false positives on `noexec` syntax checks, preserves repeated sequential and diamond local-script calls while failing closed on active-stack recursive script cycles, scans multi-command `run:` blocks per command while keeping unresolved `${{ ... }}` expressions `Unknown`, enforces 1-to-1 per-command attribution on synthetic captures, and checks opaque occurrences per observed dynamic matrix cell. Because live process capture, real command attribution, arbitrary JSON matrix evaluation, and uncaptured dynamic-cell detection remain unverified until `#43`/`#23` and `crates/ruvek/src/ci/workflows` integration plus cross-platform (Linux/Windows) CI coverage are established, adoption into `crates/ruvek/src/ci/routing` is deferred.
