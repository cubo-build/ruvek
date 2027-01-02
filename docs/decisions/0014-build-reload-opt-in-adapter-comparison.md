# ADR 0014: Compare Opt-In Development Reload with Ordinary Cargo Restart

- **Issue**: `cubo-build/ruvek#80`
- **Status**: **Deferred (Raw Observed Table Pending `--nocapture` Capture)** — isolated fixture verified on remote hosted CI run `53299827295` (`verify (ubuntu-latest)` job `165062931402` and `verify (windows-latest)` job `165062931143`) at commit `4b536f2914168607bd7bd2279b95c6e16ec5df3d` with `cargo +stable fmt --all -- --check`, `cargo +stable clippy --all-targets --locked --offline -- -D warnings`, and `11` tests passing per platform under `Verify isolated fixtures`. Local macOS builds, tests, Clippy, and measurements were intentionally omitted under the remote-CI-only validation policy (`2027-01-02`), and the raw comparison table from `observed_comparison_summary` remains unrecorded because the hosted CI step runs without `--nocapture`. Adoption into `crates/ruvek/src/build/reload` remains deferred and the final acceptance criterion of `#80` remains open until raw observed outcomes are captured and recorded.
- **Scope**: Reproducible isolated fixture and decision record only; production code under `crates/ruvek/src/`, CLI commands, public API, root `[workspace].members`, root `Cargo.lock`, defaults, and hosted CI workflows are unchanged.
- **Proposed integration point**: `crates/ruvek/src/build/reload` (reusing existing supervised process and watch boundaries in `crates/ruvek/src/build/process/` and `crates/ruvek/src/build/watch/` from `#24` and `#36`).
- **Explicit exclusions**: Binary patching, `dlopen`/symbol-table ABI guarantees, and protocol-specific behavior.

## Context

In interactive development loops, ordinary supervised Cargo rebuilds and process restarts (`crates/ruvek/src/build/watch/`) can dominate short edits because every source change pays both compilation cost and process stop/reap/startup downtime, interrupting or delaying in-flight requests.

Issue `cubo-build/ruvek#80` asks whether a consumer-supplied, opt-in reload adapter can safely preserve a running process on compatible edits while:

1. Completing in-flight requests under one coherent generation while updating the expected reply for subsequent requests;
2. Falling back to ordinary supervised restart with an explicit reason on incompatible edits and never serving stale results as current;
3. Reproducing ordinary supervised Cargo restart identically when the adapter is removed;
4. Rejecting process retention whenever requests are lost, outputs mix generations, or stale results are served as current.

Before introducing any `build/reload` surface under `crates/ruvek/src/`, the control (ordinary supervised Cargo restart) and candidate (consumer-supplied opt-in reload adapter) must be evaluated side-by-side on identical synthetic inputs with one factor varied at a time.

## Candidate Architecture (Isolated Fixture Only)

Production code under `crates/ruvek/src/` is untouched. The investigation lives in a standalone pure-`std` crate at [`fixtures/build-reload/`](../../fixtures/build-reload/) outside root `[workspace].members`, using Rust Stable (`edition = "2024"`) with zero third-party dependencies (`ruvek` with `default-features = false, features = ["build"]` is declared only as a `dev-dependency` to cross-check boundary compatibility with `ruvek::build::watch::WatchSession` and `ruvek::build::process::run_supervised`):

- **Domain model (`src/model.rs`)**: opaque pure-`std` types and `#[non_exhaustive]` enums representing:
  - `StrategyKind::{ControlCargoRestart, CandidateOptInAdapter}`
  - `EditKind::{Compatible, Incompatible { reason }}` and `IncompatibilityReason::{SignatureChange, StateLayoutChange, StartupContractChange, AdapterRejected(String)}`
  - `EditSpec` (edit ID, edit timestamp, target generation, expected reply tag, compatibility kind, compile/restart/adapter-apply synthetic costs)
  - `SyntheticRequest` (request ID, issue timestamp, service duration)
  - `RequestOutcome::{Completed, Lost, Inconsistent, StaleServedAsCurrent}`
  - `AdapterDecision::{NoAdapterConfigured, RetainedProcess, FallbackToRestart, RejectedRetention}` with explicit `FallbackReason` and `RetentionRejection`
  - `RunMetrics` (initial/final process identity, restart count, edit timestamp, first correct response timestamp, edit-to-first-correct delta, retained decisions, per-request outcomes, coherent/lost/inconsistent/stale counters, transition cost, and `retention_accepted` gate)
- **Consumer-supplied opt-in adapter boundary (`src/adapter.rs`)**: protocol-neutral `ReloadAdapter` trait (`name`, `plan`, `apply`) without binary patching or ABI assumptions, paired with controlled synthetic adapters:
  - `CoherentOptInAdapter`: reloads `Compatible` edits using `CoherenceBehavior::SnapshotPerRequest` (pinning in-flight requests to their starting generation) and returns `AdapterPlan::MustRestart(reason)` for `Incompatible` edits.
  - `FailingApplyAdapter` and `TimeoutApplyAdapter`: fail-closed fallback controls during `apply`.
  - `DroppingAdapter`, `MidFlightMutatingAdapter`, and `StaleServingAdapter`: faulty-adapter regression controls exercising `DropInFlightOnSwap`, `MutateInPlaceWithoutPinning`, and `ServeStaleAfterIncompatible`.
- **Paired execution engine (`src/engine.rs`)**: deterministic single-threaded discrete-event harness running `run_control_cargo_restart` and `run_candidate_with_adapter` on identical `ScenarioInput` values.
  - When `adapter` is `None` (adapter removed), Candidate executes the exact same ordinary restart path and records `FallbackReason::AdapterRemoved`.
  - First correct response timestamps (`first_correct_response_ms`) are selected by the minimum completion timestamp (`completed_at_ms`) across coherent target-generation responses rather than input stream order.
  - When an adapter attempts in-process reload, a fail-closed post-apply retention guard inspects the edit compatibility and observed stream and **rejects process retention** (`retention_accepted = false`, `AdapterDecision::RejectedRetention`, forced process restart `pid 1 -> 2`) on any incompatible edit (regardless of whether post-apply traffic is present), lost request (`lost_requests > 0`), mixed-generation output (`inconsistent_outputs > 0`), or stale-as-current reply (`stale_served_as_current > 0`).
- **Facade and table formatter (`src/lib.rs`)**: `PairedComparison::run` and `format_metrics_row` producing reproducible 13-column raw Markdown rows (including `Cost_ms`).

## Fixture Inputs and Controls

[`fixtures/build-reload/tests/reload_investigation.rs`](../../fixtures/build-reload/tests/reload_investigation.rs) defines **11 paired Control vs. Candidate scenarios** on identical `ScenarioInput` streams plus **1 `ruvek::build::watch::WatchSession` boundary compatibility test**.

### Shared Synthetic Timing Parameters

- Initial state: `generation = 1`, `reply_tag = "gen-1-reply"`, `initial_process_id = 1`.
- Edit (`EditSpec`): `edit_id = 1`, `edit_timestamp_ms = 100`, `target_generation = 2`, `expected_reply_tag = "gen-2-reply"`, `compile_cost_ms = 200` (`build_done_ms = 300`), `restart_cost_ms = 150` (`restart_ready_ms = 450`), `adapter_apply_cost_ms = 20` (`apply_ready_ms = 120`).
- `base_stream` (5 requests):
  1. `req #1`: `issued_at_ms = 0`, `service_duration_ms = 40` (completes before edit).
  2. `req #2`: `issued_at_ms = 80`, `service_duration_ms = 320` (in-flight across edit at `t = 100` and through ordinary stop/reap at `t = 300`).
  3. `req #3`: `issued_at_ms = 140`, `service_duration_ms = 20` (issued after fast adapter apply at `t = 120`, while ordinary Cargo compile is still running).
  4. `req #4`: `issued_at_ms = 340`, `service_duration_ms = 20` (issued during ordinary restart downtime `300..450`).
  5. `req #5`: `issued_at_ms = 500`, `service_duration_ms = 20` (issued after ordinary restart is ready).
- `burst_stream` (6 overlapping requests): `(1, 10, 30)`, `(2, 70, 120)`, `(3, 95, 180)`, `(4, 125, 25)`, `(5, 210, 25)`, `(6, 500, 25)`.

### Single-Factor Paired Scenarios (`11` Scenarios)

1. **`compatible-edit-in-flight-coherent`** *(Control acceptance criterion)*: `EditKind::Compatible` on `base_stream` with `CoherentOptInAdapter`. Verifies process preservation (`pid 1 -> 1`), in-flight `req #2` completing coherently under generation 1 (`start_gen = 1, finish_gen = 1`), `req #3` reflecting generation 2 at `t = 160` (`delta = 60 ms` vs. Control `420 ms`), and zero lost/inconsistent/stale outcomes.
2. **`compatible-edit-burst-stream`**: `EditKind::Compatible` on `burst_stream` with `CoherentOptInAdapter`. Verifies multiple overlapping in-flight requests (`#2`, `#3`) complete under generation 1 while post-apply requests (`#4`, `#5`, `#6`) serve generation 2 on the same process.
3. **`incompatible-signature-edit`** *(Negative case)*: varies only `EditKind` to `Incompatible { reason: SignatureChange }`. Candidate must fall back to ordinary restart (`pid 1 -> 2`) with `FallbackReason::IncompatibleEdit(SignatureChange)` and zero stale replies.
4. **`incompatible-state-layout-edit`** *(Negative case)*: varies only `EditKind` to `Incompatible { reason: StateLayoutChange }`.
5. **`incompatible-startup-contract-edit`** *(Negative case)*: varies only `EditKind` to `Incompatible { reason: StartupContractChange }`.
6. **`adapter-apply-failure-fallback`** *(Fail-closed control)*: `FailingApplyAdapter` returns `Failed("route-table-lock-failed")` during `apply`; verifies fallback to ordinary restart (`pid 1 -> 2`) with `FallbackReason::AdapterApplyFailed`.
7. **`adapter-apply-timeout-fallback`** *(Fail-closed control)*: `TimeoutApplyAdapter` returns `TimedOut`; verifies fallback to ordinary restart (`pid 1 -> 2`) with `FallbackReason::AdapterTimedOut`.
8. **`adapter-removed-regression`** *(Regression criterion)*: removes the adapter (`None`) on `compatible-edit-in-flight-coherent`; verifies exact reproduction of Control process IDs, restart count, timestamps, outcomes, and transition cost with `FallbackReason::AdapterRemoved`.
9. **`faulty-adapter-drops-in-flight`** *(Regression criterion)*: `DroppingAdapter` drops in-flight `req #2`; verifies retention guard rejects process retention (`retention_accepted = false`, `RejectedRetention(LostInFlightRequest { lost_count: 1 })`) and forces restart (`pid 1 -> 2`).
10. **`faulty-adapter-mid-flight-mutation`** *(Regression criterion)*: `MidFlightMutatingAdapter` mutates generation mid-flight (`start_gen = 1, finish_gen = 2`); verifies retention guard rejects process retention (`retention_accepted = false`, `RejectedRetention(InconsistentGenerationOutput { inconsistent_count: 1 })`) and forces restart (`pid 1 -> 2`).
11. **`faulty-adapter-stale-on-incompatible`** *(Negative + Regression criterion)*: `StaleServingAdapter` claims an incompatible `SignatureChange` edit can reload in-process while serving generation 1 as current; verifies retention guard detects `stale_served_as_current = 3`, rejects process retention (`RejectedRetention(StaleResultServedAsCurrent { stale_count: 3 })`), and forces restart (`pid 1 -> 2`).

### Boundary Cross-Check (`ruvek::build::watch`)

- **`watch_session_boundary_reproduces_ordinary_restart`**: drives `ruvek::build::watch::WatchSession` over a temporary directory with a self-invoking no-op `WatchRunner` using `ruvek::build::process::run_supervised`, verifying two supervised generations (`gen 1 -> gen 2`), `previous_reaped_before_start() == true`, `previous_reap_proof() == Some(TerminationProof::Complete)`, and `all_children_reaped() == true`.

## Observed Outcomes and Cost

> **Remote CI Verification (`53299827295` — Passed on Ubuntu and Windows); Raw Table Pending `--nocapture`.**
>
> Hosted `.github/workflows/ci.yml` (`Verify isolated fixtures`) verified `fixtures/build-reload/Cargo.toml` on commit `4b536f2914168607bd7bd2279b95c6e16ec5df3d` in workflow run `53299827295` (https://github.com/cubo-build/ruvek/actions/runs/53299827295):
> - `verify (ubuntu-latest)` (Job `165062931402`): **passed** (`cargo +stable fmt --all -- --check`, `cargo +stable clippy --all-targets --locked --offline -- -D warnings`, and `cargo +stable test --locked --offline -- --test-threads=1` — `11` tests passed, `0` failed).
> - `verify (windows-latest)` (Job `165062931143`): **passed** (`cargo +stable fmt --all -- --check`, `cargo +stable clippy --all-targets --locked --offline -- -D warnings`, and `cargo +stable test --locked --offline -- --test-threads=1` — `11` tests passed, `0` failed).
>
> Per the `2027-01-02` remote-CI-only validation policy, no `cargo` builds, tests, Clippy runs, or local measurements were executed on macOS (only standalone `rustfmt +stable --edition 2024 --check` was run locally, `0` diffs). Because the hosted `Verify isolated fixtures` step does not pass `--nocapture`, the stdout table from `observed_comparison_summary` was not captured in the CI log; the raw observed-outcomes table therefore remains intentionally unpopulated and the final acceptance criterion of `#80` remains open until `--nocapture` output is recorded from a remote run.

### Remote CI Command to Capture Raw Observed Outcomes Table

```sh
# Hosted CI already executes fmt, clippy -D warnings, and cargo test on fixtures/build-reload/Cargo.toml.
# To capture the raw 13-column Markdown table from observed_comparison_summary without local Mac execution:
cargo +stable test --manifest-path fixtures/build-reload/Cargo.toml --locked --offline --test reload_investigation observed_comparison_summary -- --nocapture --test-threads=1
```

## Analysis of Trade-offs, Costs, and Omissions

1. **Structural trade-off**: A consumer-supplied opt-in adapter can avoid process stop/reap/startup downtime only when the consumer owns a protocol-neutral generation boundary (such as per-request generation snapshots) and classifies incompatible edits accurately. Any failure to classify an incompatible edit, drain/pin in-flight work, or detect stale output invalidates process retention and must fail closed to ordinary supervised restart.
2. **Expected cost model**: In the synthetic model, compatible edits pay `adapter_apply_cost_ms` (`20 ms`) with zero restarts and zero lost requests, whereas incompatible edits, removed adapters, and apply failures pay `compile_cost_ms + restart_cost_ms` (`350 ms`). Faulty adapters that fail the post-apply retention guard incur both `adapter_apply_cost_ms` and recovery restart cost (`370 ms`) before restoring a clean process.
3. **Explicit omissions and skipped coverage**:
   - **Raw stdout table & macOS coverage omitted**: Hosted CI run `53299827295` verified `fmt`, `clippy -D warnings`, and all `11` fixture tests on `ubuntu-latest` and `windows-latest`, but ran without `--nocapture` so the raw `observed_comparison_summary` Markdown table is not yet recorded here (leaving the final acceptance criterion of `#80` open). Local macOS execution was intentionally skipped under the remote-CI-only validation policy.
   - **Synthetic discrete-event model**: Timestamps (`compile_cost_ms`, `restart_cost_ms`, `adapter_apply_cost_ms`) and request streams are deterministic synthetic inputs rather than live OS sockets, real Cargo incremental rebuild timings, or multi-crate workspace builds.
   - **Single-edit scope**: Multi-edit burst coalescing during an active reload apply, concurrent adapter cancellation, and real IPC transport between `build::watch` and a live consumer process are not yet exercised.
   - **No production integration**: Wiring `crates/ruvek/src/build/reload` into `WatchSession` or CLI flags is intentionally excluded.

## Decision

**Defer adoption.**

The isolated fixture at [`fixtures/build-reload/`](../../fixtures/build-reload/) establishes a reproducible, pure-`std`, protocol-neutral harness covering the control, negative, regression, and `build::watch` boundary criteria without binary patching or ABI guarantees, and passed `fmt`, `clippy -D warnings`, and `11` tests on both `ubuntu-latest` and `windows-latest` in CI run `53299827295`. However, because the raw `--nocapture` comparison table has not yet been captured and recorded (leaving the final acceptance criterion of `#80` open), macOS execution was omitted by policy, and live process/Cargo latency measurements remain outside this synthetic fixture, adoption into `crates/ruvek/src/build/reload` remains **deferred**.
