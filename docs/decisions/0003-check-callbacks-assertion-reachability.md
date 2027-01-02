# ADR 0003: Assertion Reachability Across Deferred Rust Execution

- **Issue**: `cubo-build/ruvek#62`
- **Status**: **Deferred pending hosted CI** (legacy syntax-only baseline **rejected** on control mismatches; separated execution/failure-observation candidate reproduced all 17 local macOS fixture scenarios without losing a control; production wiring into `crates/ruvek/src/check/callbacks` remains deferred to a follow-up PR after Linux/Windows CI verification)
- **Scope**: Reproducible fixture and decision record only; production code in `crates/ruvek/src/`, presets, CLI, dependencies, and CI workflows are unchanged.
- **Proposed integration point**: `crates/ruvek/src/check/callbacks`

## Context

The initial `test-conditional-assertion` rule in `crates/ruvek/src/check/conditional_assertion.rs` (`cubo-build/ruvek#3`) tracks direct assertions across top-level `if` and `if let` branches, intentionally excluding loops, `match` expressions, callbacks, and deferred execution.

Extending assertion reachability into closures, spawned threads, or iterator adapters introduces two independent failure modes:

1. **Non-execution**: a closure may never run (unused binding, unconsumed lazy iterator adapter such as `.map(...)`, `.for_each(...)` over an empty iterator, or an uncalled inner closure defined inside an executed worker thread).
2. **Unobserved failure**: a closure may run and panic on a worker thread, yet the test still passes because the `JoinHandle::join()` `Result` is discarded (`let _ = handle.join();` or `let _result = handle.join();`) or the handle is never joined.

Issue `cubo-build/ruvek#62` compares production `ruvek::check::check`, a legacy syntax-only callback heuristic, a fail-closed candidate analyzer, and an instrumented runtime trace oracle on identical inputs.

## Evaluators Compared

All evaluators live strictly in test scope under `crates/ruvek/tests/callbacks_fixture.rs` and `crates/ruvek/tests/callbacks_fixture/`:

1. **Production Control (`ruvek::check::check`)**: runs the unchanged production library against a temporary directory containing each fixture source (`17/17` scenarios).
2. **Legacy Syntax-Only Baseline (`crates/ruvek/tests/callbacks_fixture/executed.rs`)**: inspects only surface AST patterns (`spawn(...).join()`, `.for_each(...)`, `block_on(...)`, `LOCAL_KEY.with(...)`, and immediately invoked `(|| ...)()`) and checks whether any assertion macro appears inside the callback body (`17/17` scenarios).
3. **Candidate Analyzer (`crates/ruvek/tests/callbacks_fixture/candidate.rs`)**: pure-`syn` fail-closed analyzer that evaluates callback bodies recursively and separates `ExecutionStatus` (`ProvenExecuted`, `ProvenNotExecuted`, `Unresolved`) from `FailureObservation` (`ProvenPropagated`, `ProvenSwallowed`, `NotApplicable`, `Unresolved`), returning `ReachabilityVerdict::Satisfied` only when both `ProvenExecuted` and `ProvenPropagated` hold (`17/17` scenarios).
4. **Instrumented Runtime Trace Oracle (`crates/ruvek/tests/callbacks_fixture/traces.rs`)**: executes `16/17` scenarios in-process with atomic counters (`callback_invocations`, `assertion_evaluations`, `assertion_panicked`) and `std::panic::catch_unwind` at the test boundary (`failure_observed_by_test`), varying one factor at a time (`predicate = true` vs. `false`, plus runtime slice non-empty vs. empty and dynamic-dispatch invoked vs. skipped — `38` total verified runs; `09-unjoined-thread` is explicitly `Untraced` because a detached thread races with test exit).

## Unified Scenario Matrix (17 Identical Inputs)

Every row below was executed across all three static evaluators in `unified_matrix_evaluates_all_inputs_across_all_evaluators` and repeated twice for determinism in `all_evaluators_are_deterministic_and_cost_bounded_across_full_matrix`.

| ID | Fixture Input | Production `ruvek::check` | Legacy Syntax-Only Baseline | Candidate (`Execution` / `Failure` -> `Verdict`) | Instrumented Runtime Trace (`inv`, `eval`, `panicked`, `observed`) |
| --- | --- | --- | --- | --- | --- |
| `01` | Inline `std::thread::spawn(\|\| assert_eq!(..)).join().unwrap()` | `Passed` (`0`) | `true` | `ProvenExecuted` / `ProvenPropagated` -> **`Satisfied`** | `true`: `(1,1,false,false)`; `false`: `(1,1,true,true)` |
| `02` | Split `let h = spawn(..); h.join().unwrap();` | `Passed` (`0`) | **`false` (miss)** | `ProvenExecuted` / `ProvenPropagated` -> **`Satisfied`** | `true`: `(1,1,false,false)`; `false`: `(1,1,true,true)` |
| `03` | `std::thread::scope(\|s\| { s.spawn(..); })` | `Passed` (`0`) | **`false` (miss)** | `ProvenExecuted` / `ProvenPropagated` -> **`Satisfied`** | `true`: `(1,1,false,false)`; `false`: `(1,1,true,true)` |
| `04` | Inline `let _ = std::thread::spawn(..).join();` | `Passed` (`0`) | **`true` (false accept)** | `ProvenExecuted` / `ProvenSwallowed` -> **`Unsatisfied(SwallowedJoinFailure)`** | `true`: `(1,1,false,false)`; `false`: `(1,1,true,false)` |
| `05` | Split `let h = spawn(..); let _ = h.join();` | `Passed` (`0`) | `false` | `ProvenExecuted` / `ProvenSwallowed` -> **`Unsatisfied(SwallowedJoinFailure)`** | `true`: `(1,1,false,false)`; `false`: `(1,1,true,false)` |
| `06` | `thread::scope(\|s\| { let h = s.spawn(..); let _ = h.join(); })` | `Passed` (`0`) | `false` | `ProvenExecuted` / `ProvenSwallowed` -> **`Unsatisfied(SwallowedJoinFailure)`** | `true`: `(1,1,false,false)`; `false`: `(1,1,true,false)` |
| `07` | `thread::scope(\|s\| { let h = s.spawn(..); let _result = h.join(); })` | `Passed` (`0`) | `false` | `ProvenExecuted` / `ProvenSwallowed` -> **`Unsatisfied(SwallowedJoinFailure)`** | `true`: `(1,1,false,false)`; `false`: `(1,1,true,false)` |
| `08` | `spawn(\|\| { let _unused = \|\| assert_eq!(..); }).join().unwrap()` | `Passed` (`0`) | **`true` (false accept)** | `ProvenNotExecuted` / `NotApplicable` -> **`Unsatisfied(UncalledClosure)`** | `true`: `(1,0,false,false)`; `false`: `(1,0,false,false)` |
| `09` | Unjoined `let h = spawn(..); let _ = h;` | `Passed` (`0`) | `false` | `Unresolved(ComplexHandleFlow)` / `ProvenSwallowed` -> **`Unsatisfied(UnjoinedThread)`** | `Untraced` (detached thread races with test exit; failure never joined) |
| `10` | Non-empty `[1, 2].iter().for_each(\|x\| assert!(..))` | `Passed` (`0`) | `true` | `ProvenExecuted` / `ProvenPropagated` -> **`Satisfied`** | `true`: `(2,2,false,false)`; `false`: `(1,1,true,true)` |
| `11` | Empty `[].iter().for_each(\|x\| assert!(..))` | `Passed` (`0`) | **`true` (false accept)** | `ProvenNotExecuted` / `NotApplicable` -> **`Unsatisfied(EmptyIterator)`** | `true`: `(0,0,false,false)`; `false`: `(0,0,false,false)` |
| `12` | Runtime-length `values.iter().for_each(\|x\| assert!(..))` | `Passed` (`0`) | **`true` (false accept)** | `Unresolved(RuntimeLengthIterator)` -> **`Unresolved`** | non-empty: `true=(2,2,false,false)`, `false=(1,1,true,true)`; empty: `true/false=(0,0,false,false)` |
| `13` | Unconsumed lazy `[1, 2].iter().map(\|x\| { assert!(..); *x })` | `Passed` (`0`) | `false` | `ProvenNotExecuted` / `NotApplicable` -> **`Unsatisfied(UnconsumedLazyIterator)`** | `true`: `(0,0,false,false)`; `false`: `(0,0,false,false)` |
| `14` | Uncalled `let check = \|\| { assert_eq!(..); };` | `Passed` (`0`) | `false` | `ProvenNotExecuted` / `NotApplicable` -> **`Unsatisfied(UncalledClosure)`** | `true`: `(0,0,false,false)`; `false`: `(0,0,false,false)` |
| `15` | Called `let check = \|\| { assert_eq!(..); }; check();` | `Passed` (`0`) | **`false` (miss)** | `ProvenExecuted` / `ProvenPropagated` -> **`Satisfied`** | `true`: `(1,1,false,false)`; `false`: `(1,1,true,true)` |
| `16` | Dynamic dispatch `let cb: &dyn Fn() = &\|\| ..; invoke(cb);` | `Passed` (`0`) | `false` | `Unresolved(DynamicDispatch)` -> **`Unresolved`** | invoked: `true=(1,1,false,false)`, `false=(1,1,true,true)`; skipped: `true/false=(0,0,false,false)` |
| `17` | Dynamic dispatch `let cb: Box<dyn FnOnce()> = Box::new(\|\| ..);` | `Passed` (`0`) | `false` | `Unresolved(DynamicDispatch)` -> **`Unresolved`** | invoked: `true=(1,1,false,false)`, `false=(1,1,true,true)`; skipped: `true/false=(0,0,false,false)` |

### Proven Observations

1. **Execution and failure observation are distinct properties.** Rows `04`, `05`, `06`, and `07` prove at runtime that `assertion_evaluations == 1` and `assertion_panicked == true` while `failure_observed_by_test == false`.
2. **Legacy syntax-only `executed_callback` fails controls.** Across the 17 inputs it reports `6` recognized cases, `4` of which are false accepts (`04`, `08`, `11`, `12`), while missing `3` valid controls (`02`, `03`, `15`).
3. **Recursive body analysis and named-binding tracking prevent false `Satisfied` verdicts.** Row `08` proves a joined worker thread can execute (`inv=1`) without running a nested uncalled closure (`eval=0`), and row `07` proves `let _result = handle.join();` inside `std::thread::scope` suppresses scope auto-join and swallows the worker panic (`observed=false`).
4. **Post-failure control repetition passed.** Repeating controls `01`, `02`, and `03` immediately after `07` and `08` in `regression_nested_uncalled_closure_in_spawn_and_named_ignored_join_in_scope` reproduced identical `Satisfied` and `TRACE_ONE_PROPAGATED_FAIL` outcomes.

## Observed Cost, Platform, Toolchain, and Omissions

### Platform and Toolchain

- **Local platform**: macOS `Darwin 25.6.0` (`arm64`, 12 logical CPUs)
- **Toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`

### Executed Verification Commands

All local Cargo commands ran offline with `CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`, low priority (`nice -n 15`), and an exclusive disposable target directory:

1. `rustfmt --edition 2024 --check crates/ruvek/tests/callbacks_fixture.rs crates/ruvek/tests/callbacks_fixture/candidate.rs crates/ruvek/tests/callbacks_fixture/traces.rs crates/ruvek/tests/callbacks_fixture/executed.rs` — **passed**.
2. `cargo +stable test -p ruvek --test callbacks_fixture --locked --offline -- --nocapture` — **passed** (`3 passed; 0 failed`; covers `17/17` scenarios across all three static evaluators and `38` verified trace runs).
3. `cargo +stable test -p ruvek --test callbacks_fixture --no-default-features --locked --offline` — **passed** (`0 passed; 0 failed`, confirming clean `feature = "check"` gating).
4. `cargo +stable clippy -p ruvek --test callbacks_fixture --all-features --locked --offline -- -D warnings` — **passed** (`0 warnings`).
5. `cargo +stable clippy -p ruvek --test callbacks_fixture --no-default-features --locked --offline -- -D warnings` — **passed** (`0 warnings`).

### Observed Cost (`COST_SUMMARY` across all 17 inputs, unoptimized debug test build)

- **Production `ruvek::check::check`** (17 single-file temp directories + scan): `5,492 µs` (pass 1 == pass 2)
- **Legacy syntax-only baseline** (`17` inputs, `6` recognized): `863 µs` (pass 1 == pass 2)
- **Candidate analyzer** (`17` inputs, `5` satisfied): `873 µs` (pass 1 == pass 2)
- **Instrumented runtime trace oracle** (`38` verified runs across `16` scenarios): `556 µs`

### Omissions and Limitations

1. **Hosted CI platforms**: Linux (`ubuntu-latest`) and Windows (`windows-latest`) CI execution is pending on the draft PR.
2. **Untraced scenario**: `09-unjoined-thread` is intentionally excluded from runtime tracing because a detached OS thread races with test exit.
3. **Unexercised syntax**: patterns outside the 17-row matrix—including `Result`-returning `?` propagation on `.join()?`, range/repeat/filtered iterators, async executors (`block_on`, `tokio::spawn`), cross-function `JoinHandle` transfer, handles stored in collections/structs, and macro-generated test harnesses—were not exercised in this matrix and remain unverified.
4. **Production integration**: `crates/ruvek/src/check/callbacks` is intentionally not implemented in this PR.

## Decision

1. **Reject** adopting the legacy syntax-only `executed_callback` heuristic: it loses controls on `04`, `08`, `11`, and `12`.
2. **Defer** production wiring into `crates/ruvek/src/check/callbacks` until hosted Linux/Windows CI verifies this fixture and a dedicated production PR is reviewed. Within the 17 local macOS scenarios tested here, the narrow fail-closed candidate separating `ExecutionStatus` from `FailureObservation` reproduced every control without false accepts while leaving dynamic dispatch (`16`, `17`) and runtime-length iterators (`12`) explicitly `Unresolved`.
