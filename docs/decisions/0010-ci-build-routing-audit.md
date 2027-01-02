# ADR 0010: Audit Build Routing in Workflow Steps

- **Issue**: `cubo-build/ruvek#68`
- **Status**: **Deferred** (paired control vs. candidate verified across `17/17` local synthetic fixture tests on macOS `arm64` with Rust Stable `1.100.1`; adoption into `crates/ruvek/src/ci/routing` is deferred until real-process invocation capture format from `#43`/`#23`, composite-action/reusable-workflow delegation, PowerShell/Windows step coverage, and Linux/Windows CI execution are verified)
- **Scope**: Reproducible isolated fixture and decision record only; production code under `crates/ruvek/src/`, CLI commands, public API, root workspace dependencies, defaults, and hosted CI workflows are unchanged.
- **Proposed integration point**: `crates/ruvek/src/ci/routing` (reusing existing bounded YAML and shell boundaries in `crates/ruvek/src/ci/workflows/`)

## Context

In local and CI workflows, test, lint, documentation, or packaging steps can invoke `cargo` directly instead of going through the configured build wrapper/route. A naive surface check that only inspects literal top-level `run:` lines misses indirect or dynamic build paths:

- `strategy.matrix` `include`/`exclude` overrides substituting raw `cargo` commands into specific cells;
- project wrapper scripts (`./scripts/build-wrapper.sh`) that silently drift from delegating to the configured route;
- nested local scripts (`bash -e scripts/verify.sh` -> `./scripts/inner-test.sh`);
- `noexec` syntax checks (`bash -n`, `set -n`) that can trigger false positives on naive matchers;
- dynamic matrices (`fromJson(...)`) and opaque/dynamic commands (`cargo xtask`, `$CUSTOM_BUILD`, missing scripts, opaque wrappers) that cannot prove full coverage without conclusive captured invocation evidence per command and per matrix cell;
- runtime/observed deviations where a step declared as routed (or unrelated) still spawns an unrouted build-capable `cargo` process.

Issue `cubo-build/ruvek#68` requires comparing a control strategy and a candidate strategy on identical deterministic local fixtures — varying one factor at a time, never executing workflow or script commands from fixture data — before deciding whether to integrate `ci/routing` into `crates/ruvek/src/`.

## Candidate Architecture (Isolated Fixture Only)

Production code under `crates/ruvek/src/` is untouched. The investigation lives in a standalone pure-`std` crate at [`fixtures/ci-routing/`](../../fixtures/ci-routing/) outside root `[workspace].members`, using Rust Stable (`edition = "2024"`) with zero external dependencies (`ruvek` with `default-features = false, features = ["ci"]` is used solely as a `dev-dependency` to cross-check that the baseline workflow fixture parses cleanly under `ruvek::ci::workflows::WorkflowChecker`):

- **Shell tokenization and invocation parsing (`src/shell_words.rs`, `src/ci/shell_invocation.rs`, `src/ci/cargo_command.rs`)**: pure-`std` POSIX shell word splitter, `bash`/`sh` option/operand parser (handling `-c`, `-n`, `-o noexec`, `set -n`, subshell boundaries, and quoted paths), and Cargo command classifier (`6` built-in unit tests preserved and executed).
- **Domain model (`src/model.rs`)**: `RoutingPolicy` (configured route prefixes, declared `WrapperKind::{DeclaredScript, OpaqueWrapper}` entries, `ScopedExemption` bound to exact `workflow + job + step + allowed_subcommands + reason`, and Cargo aliases), synthetic `InvocationRecord`s, `StepVerdict::{Routed, Exempt, Deviation, Unknown, Unrelated}`, and deterministic `AuditCost` counters.
- **Bounded workflow parser (`src/workflow.rs`)**: pure-`std` parser with explicit `Limits` (`max_file_bytes`, `max_jobs`, `max_steps_per_job`, `max_matrix_cells`), failing closed on tab indentation, malformed lines, or matrix explosion; expands static `strategy.matrix` combinations + `exclude`/`include` overrides and classifies dynamic matrix expressions as `MatrixSpec::Dynamic`.
- **Paired audit strategies (`src/audit.rs`)**:
  - **Control (`Strategy::ControlSurface`)**: scans only top-level `run:` lines for literal route prefixes or direct build-capable `cargo` subcommands; does not expand matrix overrides, follow wrappers or nested scripts, handle `noexec` scoping, gate dynamic matrices/unknown commands, or reconcile synthetic invocation records.
  - **Candidate (`Strategy::CandidateReconciled`)**: expands static matrices, follows declared wrappers and nested local scripts with cycle/depth/path-traversal guards (never executing any command), respects `noexec` subshell boundaries, classifies opaque/dynamic commands and dynamic matrices as `Unknown`, and reconciles every step against synthetic captured `InvocationRecord`s per command and per dynamic matrix cell. Recording an opaque command itself (such as `cargo xtask package` with `via_route: false`) or an unrelated command does not establish conclusive coverage and preserves `Unknown`; a step with multiple unknown commands requires conclusive routed or exempt evidence for every unknown command, and dynamic matrices group and evaluate captured invocations independently per `matrix_cell`.

## Fixture Inputs and Single-Factor Controls

All scenarios in [`fixtures/ci-routing/tests/routing_investigation.rs`](../../fixtures/ci-routing/tests/routing_investigation.rs) supply identical `AuditInput` bundles to both `ControlSurface` and `CandidateReconciled` and never execute any command or script from fixture data:

1. **Control (`baseline-routed+exempt`)**: `build/compile` (`ruvek build --workspace --locked`), `build/fmt` (`cargo fmt --all -- --check`, non-build), and `docs/build-docs` (`cargo doc --workspace --no-deps --locked` with scoped exemption for `docs/build-docs/doc`), paired with matching synthetic invocation records. Also cross-checked with `ruvek::ci::workflows::WorkflowChecker::new(Policy::empty())`.
2. **Negative case (`unrouted-test-step`)**: `test/run-tests` invoking `cargo test --workspace --locked` outside the configured route. Identified by exact job (`test`) and step (`run-tests`).
3. **Factor — static matrix override (`matrix-override-dev`)**: `package` job with two targets where `matrix.include` sets `build_cmd: ruvek build --release --locked` on `x86_64-unknown-linux-gnu` and overrides `aarch64-apple-darwin` to raw `cargo build --release --locked`.
4. **Factor — project wrapper (`wrapper-routed`, `wrapper-drift`, `opaque-wrapper-no-ev`, `opaque-wrapper-routed`)**:
   - **Declared script wrapper (fixed capture, varying only wrapper body)**: both `wrapper-routed` and `wrapper-drift` keep the captured invocation fixed (`ruvek build --workspace --locked`, `via_route: true`) and vary only `./scripts/build-wrapper.sh` from `ruvek build --workspace --locked` to `cargo test --workspace --locked`.
   - **Opaque wrapper (`tools/custom-wrapper`) compared against Control**: evaluated without evidence (`opaque-wrapper-no-ev`) and varying only the addition of conclusive routed invocation evidence (`opaque-wrapper-routed`).
5. **Factor — nested script & `noexec` control (`nested-script+noexec`)**: `verify/syntax-check` runs `bash -n scripts/inner-test.sh` and `(set -n; cargo test --workspace --locked)` (must not be flagged); `verify/run-nested` runs `bash -e scripts/verify.sh` -> `./scripts/inner-test.sh` -> `cargo test --locked`.
6. **Factor — dynamic matrix (`dynamic-matrix-no-ev`, `dynamic-matrix-routed`, `dynamic-matrix-dev`, plus per-cell mixed control)**: `strategy.matrix: ${{ fromJson(needs.plan.outputs.matrix) }}` evaluated with no evidence, with routed evidence, with unrouted evidence, and with mixed per-cell records (`crate=core` routed alongside `crate=cli` running opaque `cargo xtask package` and an orphan invocation lacking `matrix_cell`, verifying `crate=core` reconciles while `crate=cli` and the cell-less record stay `Unknown`).
7. **Factor — unknown commands without conclusive evidence (`unknown-cmds-no-ev`, `unknown-cmds-partial`, plus opaque self-record and multi-unknown controls)**: `cargo xtask package`, `$CUSTOM_BUILD test --locked`, and `./scripts/missing.sh` evaluated with no evidence, partial routed evidence, an observed `cargo xtask package` (`via_route: false`) self-record (preserving `Unknown`), and a single step containing two unknown commands (preserving `Unknown` with 1 routed record and reconciling only when both have conclusive evidence).
8. **Factor — exemption scope & observed mismatch (`observed-mismatch` + scope/unmatched controls)**:
   - Scoped exemption for `doc` does not permit `cargo test --doc` in the same step.
   - Statically routed step whose synthetic captured invocation ran unrouted `cargo build` (`via_route: false`) is flagged as `Deviation`.
   - Unmatched invocation targeting an undeclared `(ghost-job, ghost-step)` prevents claiming `full_coverage`.
9. **Post-failure recovery control (`post_failure_recovery_control`)**: starts from a failing workflow (`cargo ci-test --locked` via Cargo alias + opaque `cargo xtask package`), verifies failure (`deviations = 1, unknowns = 1, full_coverage = false`), remediates both steps to `ruvek build ...` with matching routed invocation records, and re-runs to confirm clean pass (`deviations = 0, unknowns = 0, full_coverage = true`).
10. **Bounded parser fail-closed control (`bounded_parser_fails_closed_on_limits_and_malformed_yaml`)**: tab indentation and matrix expansion exceeding `max_matrix_cells` produce `parse_errors` and `full_coverage = false`.

## Observed Outcomes and Cost

Executed locally on macOS `26.6.2` (`Build 25G83`, `arm64`) with `rustc 1.100.1`, `CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`, debug test profile (`unoptimized + debuginfo`), `--test-threads=1`, under normal memory pressure (`kern.memorystatus_vm_pressure_level = 1`) and shared host load (`load1 = 7.63 / 12` logical CPUs, no dedicated benchmark reservation window).

> **Measurement qualification**: `Elapsed_us` values are raw wall-clock microseconds from an unoptimized debug test build on a shared host and are reported for transparency only, not as production throughput claims. Deterministic work counters (`Cells`, `Scripts`, `Cmds`, `Reconciled`) and classification verdicts (`Routed`, `Exempt`, `Dev`, `Unk`, `Unrel`, `FullCov`) are exact and reproducible.

| Scenario | Strategy | `Routed` | `Exempt` | `Dev` | `Unk` | `Unrel` | `FullCov` | `Cells` | `Scripts` | `Cmds` | `Reconciled` | `Elapsed_us` |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| `baseline-routed+exempt` | `control-surface` | 1 | 1 | 0 | 0 | 1 | `true` | 0 | 0 | 3 | 0 | 86 |
| `baseline-routed+exempt` | `candidate-reconciled` | 1 | 1 | 0 | 0 | 1 | `true` | 0 | 0 | 3 | 2 | 92 |
| `unrouted-test-step` | `control-surface` | 1 | 0 | 1 | 0 | 0 | `false` | 0 | 0 | 2 | 0 | 55 |
| `unrouted-test-step` | `candidate-reconciled` | 1 | 0 | 1 | 0 | 0 | `false` | 0 | 0 | 2 | 2 | 65 |
| `matrix-override-dev` | `control-surface` | 0 | 0 | 0 | 0 | 1 | `true` | 0 | 0 | 1 | 0 | 77 |
| `matrix-override-dev` | `candidate-reconciled` | 1 | 0 | 1 | 0 | 0 | `false` | 2 | 0 | 2 | 2 | 107 |
| `wrapper-routed` | `control-surface` | 0 | 0 | 0 | 0 | 1 | `true` | 0 | 0 | 1 | 0 | 31 |
| `wrapper-routed` | `candidate-reconciled` | 1 | 0 | 0 | 0 | 0 | `true` | 0 | 1 | 3 | 1 | 43 |
| `wrapper-drift` | `control-surface` | 0 | 0 | 0 | 0 | 1 | `true` | 0 | 0 | 1 | 0 | 25 |
| `wrapper-drift` | `candidate-reconciled` | 0 | 0 | 1 | 0 | 0 | `false` | 0 | 1 | 3 | 1 | 41 |
| `opaque-wrapper-no-ev` | `control-surface` | 0 | 0 | 0 | 0 | 1 | `true` | 0 | 0 | 1 | 0 | 25 |
| `opaque-wrapper-no-ev` | `candidate-reconciled` | 0 | 0 | 0 | 1 | 0 | `false` | 0 | 0 | 1 | 0 | 29 |
| `opaque-wrapper-routed` | `control-surface` | 0 | 0 | 0 | 0 | 1 | `true` | 0 | 0 | 1 | 0 | 26 |
| `opaque-wrapper-routed` | `candidate-reconciled` | 1 | 0 | 0 | 0 | 0 | `true` | 0 | 0 | 1 | 1 | 31 |
| `nested-script+noexec` | `control-surface` | 0 | 0 | 1 | 0 | 1 | `false` | 0 | 0 | 4 | 0 | 58 |
| `nested-script+noexec` | `candidate-reconciled` | 0 | 0 | 1 | 0 | 1 | `false` | 0 | 2 | 5 | 1 | 88 |
| `dynamic-matrix-no-ev` | `control-surface` | 1 | 0 | 0 | 0 | 0 | `true` | 0 | 0 | 1 | 0 | 38 |
| `dynamic-matrix-no-ev` | `candidate-reconciled` | 0 | 0 | 0 | 1 | 0 | `false` | 0 | 0 | 0 | 0 | 32 |
| `dynamic-matrix-routed` | `control-surface` | 1 | 0 | 0 | 0 | 0 | `true` | 0 | 0 | 1 | 0 | 37 |
| `dynamic-matrix-routed` | `candidate-reconciled` | 1 | 0 | 0 | 0 | 0 | `true` | 0 | 0 | 0 | 1 | 36 |
| `dynamic-matrix-dev` | `control-surface` | 1 | 0 | 0 | 0 | 0 | `true` | 0 | 0 | 1 | 0 | 37 |
| `dynamic-matrix-dev` | `candidate-reconciled` | 0 | 0 | 1 | 0 | 0 | `false` | 0 | 0 | 0 | 1 | 39 |
| `unknown-cmds-no-ev` | `control-surface` | 0 | 0 | 0 | 0 | 3 | `true` | 0 | 0 | 3 | 0 | 55 |
| `unknown-cmds-no-ev` | `candidate-reconciled` | 0 | 0 | 0 | 3 | 0 | `false` | 0 | 0 | 3 | 0 | 74 |
| `unknown-cmds-partial` | `control-surface` | 0 | 0 | 0 | 0 | 3 | `true` | 0 | 0 | 3 | 0 | 56 |
| `unknown-cmds-partial` | `candidate-reconciled` | 1 | 0 | 0 | 2 | 0 | `false` | 0 | 0 | 3 | 1 | 71 |
| `observed-mismatch` | `control-surface` | 1 | 0 | 0 | 0 | 0 | `true` | 0 | 0 | 1 | 0 | 26 |
| `observed-mismatch` | `candidate-reconciled` | 0 | 0 | 1 | 0 | 0 | `false` | 0 | 0 | 1 | 1 | 31 |

## Analysis of Trade-offs and Control Omissions

1. **Control false-green omissions (`8` of `14` measured scenarios)**:
   - `matrix-override-dev`: Control misses the `aarch64-apple-darwin` override (`FullCov = true`, `Dev = 0`); Candidate expands both cells and catches the exact unrouted cell (`Dev = 1`).
   - `wrapper-drift`: Control treats `./scripts/build-wrapper.sh` as `Unrelated` (`FullCov = true`); Candidate follows the declared wrapper and flags the drifted `cargo test` (`Dev = 1`) even while the captured invocation remains fixed.
   - `opaque-wrapper-no-ev`: Control treats `./tools/custom-wrapper --check` as `Unrelated` (`FullCov = true`); Candidate fails closed (`Unk = 1`, `FullCov = false`) until conclusive routed invocation evidence is provided (`opaque-wrapper-routed`).
   - `dynamic-matrix-no-ev` and `dynamic-matrix-dev`: Control reports `Routed` / `FullCov = true` without verifying concrete matrix entries; Candidate fails closed (`Unk = 1`, `FullCov = false`) without evidence and catches the unrouted cell (`Dev = 1`) when evidence is supplied.
   - `unknown-cmds-no-ev` and `unknown-cmds-partial`: Control silently marks `cargo xtask`, `$CUSTOM_BUILD`, and missing `./scripts/missing.sh` as `Unrelated` (`FullCov = true`); Candidate refuses full coverage (`Unk = 3`, then `Unk = 2` after partial evidence).
   - `observed-mismatch`: Control trusts the static `ruvek build` prefix (`FullCov = true`); Candidate reconciles against captured invocations and catches the unrouted `cargo build` (`Dev = 1`).
2. **Control false positive + missed real deviation (`nested-script+noexec`)**:
   - Both strategies reported `Dev = 1`, **but on different steps**: Control falsely flagged `syntax-check` because it ignored `(set -n; ...)` `noexec` scoping, while completely missing the real unrouted `cargo test --locked` inside `run-nested` (`scripts/verify.sh -> scripts/inner-test.sh`). Candidate kept `syntax-check` as `Unrelated` and pinpointed `run-nested` with the full script chain.
3. **Incremental cost**:
   - Across all `14` measured scenarios, Candidate inspected at most `2` expanded matrix cells, `2` nested scripts, `5` commands, and `2` reconciled invocations per scenario (`29–107 µs` raw debug wall time vs. `25–86 µs` for Control), with zero external dependencies and zero command execution.

## Verification Environment and Explicit Gaps

- **Platform**: macOS `26.6.2` (`Build 25G83`, `arm64`)
- **Toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`, `rustfmt 1.11.0-stable (20ddd01716 2026-11-25)`, `clippy 0.1.100 (20ddd01716 2026-11-25)`
- **Commands executed** (under `CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0`, exclusive disposable `CARGO_TARGET_DIR`, `--locked --offline`):
  - `rustfmt +stable --edition 2024 --check $(find fixtures/ci-routing -name '*.rs' | sort)` — **passed** (`0` diffs)
  - `cargo +stable test --manifest-path fixtures/ci-routing/Cargo.toml --locked --offline -- --nocapture --test-threads=1` — **passed** (`6` unit + `11` integration = `17 passed; 0 failed`)
  - `cargo +stable test --manifest-path fixtures/ci-routing/Cargo.toml --all-features --locked --offline -- --test-threads=1` — **passed** (`17 passed; 0 failed`)
  - `cargo +stable clippy --manifest-path fixtures/ci-routing/Cargo.toml --all-targets --all-features --locked --offline -- -D warnings` — **passed** (`0` warnings)

### Explicit Limits and Skipped Coverage

1. **Synthetic invocation records only**: Captured invocations in this fixture are synthetic structs; real process-capture collection and correlation with runner step IDs depend on `#43` and `#23` and have not been exercised against live CI runners.
2. **Subset of GitHub Actions syntax**: The standalone fixture parser covers `jobs`, `strategy.matrix` (`include`/`exclude` and dynamic expressions), `defaults.run.shell`, `if`, `steps`, and block scalars. Reusable workflow calls (`jobs.<id>.uses`), local composite actions (`steps[*].uses: ./.github/actions/...`), YAML anchors/aliases, and `env:` variable interpolation inside `run:` scripts are not yet wired here (a production integration should reuse `crates/ruvek/src/ci/workflows/yaml` and `reach.rs`).
3. **POSIX shell focus**: Non-POSIX shells (`pwsh`, `cmd`, custom shells) fail closed as `Unknown` unless captured invocation evidence is provided; Windows command-line parsing is not implemented in this fixture.
4. **Cross-platform execution**: Verified locally on macOS `arm64` only; Linux and Windows path semantics are not exercised because `fixtures/ci-routing/` is intentionally outside root `[workspace].members`.
5. **No production code changes**: Wiring `ci/routing` into `crates/ruvek/src/` and defining the public CLI/API surface are intentionally excluded from this investigation.

## Decision

**Defer adoption.**

The `CandidateReconciled` design reproduces every stated benefit on identical synthetic inputs without losing any control: it reconciles routed builds and scoped exemptions, catches direct, matrix-override, wrapper-drift, nested-script, and observed-mismatch deviations by exact job/matrix-cell/step, avoids false positives on `noexec` syntax checks, and preserves `Unknown` whenever opaque invocations, multi-unknown steps, or dynamic matrix cells lack conclusive per-command/per-cell evidence. Adoption into `crates/ruvek/src/ci/routing` is deferred until the captured invocation schema from `#43`/`#23` is settled, integration with the existing `crates/ruvek/src/ci/workflows` YAML/reachability parser is evaluated, and cross-platform (Linux/Windows) CI coverage is established.
