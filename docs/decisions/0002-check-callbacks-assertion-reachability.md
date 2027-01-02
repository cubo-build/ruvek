# ADR 0002: Assertion Reachability Across Deferred Rust Execution

- **Issue**: `cubo-build/ruvek#62`
- **Status**: **Conditional narrow adoption recommended** (reject naive syntax-only callback heuristic; adopt separated execution/failure-observation contract only in a dedicated follow-up production PR after hosted Linux/Windows CI verification)
- **Scope**: Reproducible fixture and decision record only; production code in `crates/ruvek/src/`, presets, CLI, dependencies, and CI workflows are unchanged.
- **Proposed integration point**: `crates/ruvek/src/check/callbacks`

## Context

The initial `test-conditional-assertion` rule in `crates/ruvek/src/check/conditional_assertion.rs` (`cubo-build/ruvek#3`) tracks direct assertions across top-level `if` and `if let` branches, intentionally excluding loops, `match` expressions, callbacks, and deferred execution.

Extending that rule to assertions placed inside closures, spawned threads, or iterator adapters introduces two independent failure modes:

1. **Non-execution**: a closure may never be called (unused binding, unconsumed lazy iterator adapter such as `.map(...)`, or `.for_each(...)` over an empty iterator).
2. **Unobserved failure**: a closure may execute and panic on a worker thread, yet the test still passes because the `JoinHandle::join()` `Result` is discarded (`let _ = handle.join();`) or the handle is never joined.

Issue `cubo-build/ruvek#62` evaluates whether a syntax-level callback detector can safely extend assertion reachability without losing controls, by comparing a syntax-only baseline against a fail-closed candidate analyzer and instrumented runtime execution traces on identical inputs.

## Evaluators Compared

All evaluators live strictly under test scope in `crates/ruvek/tests/callbacks_fixture.rs` and `crates/ruvek/tests/callbacks_fixture/`:

1. **Production Control (`ruvek::check::check`)**: runs the unchanged production library against each single-file fixture. Because callbacks are currently out of scope, `ruvek::check::check` reports `CheckOutcome::Passed` (`0` diagnostics) on every deferred-execution fixture.
2. **Legacy Syntax-Only Baseline (`crates/ruvek/tests/callbacks_fixture/executed.rs`)**: checks only surface AST shapes (`spawn(...).join()`, `.for_each(...)`, `block_on(...)`, `LOCAL_KEY.with(...)`, and immediately invoked `(|| ...)()`). It does not track local bindings across statements, does not check iterator emptiness, and does not verify whether `.join()` propagates panics.
3. **Candidate Analyzer (`crates/ruvek/tests/callbacks_fixture/candidate.rs`)**: pure-`syn` fail-closed analyzer that separates `ExecutionStatus` (`ProvenExecuted`, `ProvenNotExecuted`, `Unresolved`) from `FailureObservation` (`ProvenPropagated`, `ProvenSwallowed`, `NotApplicable`, `Unresolved`), returning `ReachabilityVerdict::Satisfied` **only** when both `ProvenExecuted` and `ProvenPropagated` hold.
4. **Instrumented Runtime Trace Oracle (`crates/ruvek/tests/callbacks_fixture/traces.rs`)**: executes each pattern in-process with atomic counters (`callback_invocations`, `assertion_evaluations`, `assertion_panicked`) and `std::panic::catch_unwind` at the test boundary (`failure_observed_by_test`), varying the assertion predicate (`true` vs. `false`) one factor at a time.

## Control vs. Candidate Comparison by Scenario

All 14 static inputs were evaluated by the legacy syntax-only baseline and the candidate analyzer; 12 runtime patterns (including passing and failing predicates, plus called vs. uncalled dynamic dispatch) were executed by the instrumented trace oracle.

| # | Fixture Input | Production `ruvek::check` | Legacy Syntax-Only Baseline | Candidate (`Execution` / `Failure` -> `Verdict`) | Instrumented Trace (`predicate = false`) |
| --- | --- | --- | --- | --- | --- |
| 1 | Inline `std::thread::spawn(\|\| assert_eq!(..)).join().unwrap()` | `Passed` (`0`) | Recognized (`true`) | `ProvenExecuted` / `ProvenPropagated` -> **`Satisfied`** | `inv=1, eval=1, panicked=true, observed=true` |
| 2 | Split `let h = spawn(..); h.join().unwrap();` | `Passed` (`0`) | **Missed (`false`)** | `ProvenExecuted` / `ProvenPropagated` -> **`Satisfied`** | `inv=1, eval=1, panicked=true, observed=true` |
| 3 | `std::thread::scope(\|s\| { s.spawn(..); })` (auto-join) | `Passed` (`0`) | **Missed (`false`)** | `ProvenExecuted` / `ProvenPropagated` -> **`Satisfied`** | `inv=1, eval=1, panicked=true, observed=true` |
| 4 | Inline `let _ = std::thread::spawn(..).join();` | `Passed` (`0`) | **False accept (`true`)** | `ProvenExecuted` / `ProvenSwallowed` -> **`Unsatisfied(SwallowedJoinFailure)`** | `inv=1, eval=1, panicked=true, observed=false` |
| 5 | Split `let h = spawn(..); let _ = h.join();` (Regression) | `Passed` (`0`) | Missed (`false`) | `ProvenExecuted` / `ProvenSwallowed` -> **`Unsatisfied(SwallowedJoinFailure)`** | `inv=1, eval=1, panicked=true, observed=false` |
| 6 | `std::thread::scope(\|s\| { let h = s.spawn(..); let _ = h.join(); })` | `Passed` (`0`) | Missed (`false`) | `ProvenExecuted` / `ProvenSwallowed` -> **`Unsatisfied(SwallowedJoinFailure)`** | `inv=1, eval=1, panicked=true, observed=false` |
| 7 | Unjoined `let h = spawn(..); let _ = h;` | `Passed` (`0`) | Missed (`false`) | `Unresolved(ComplexHandleFlow)` / `ProvenSwallowed` -> **`Unsatisfied(UnjoinedThread)`** | Not traced (detached thread race; failure never joined) |
| 8 | Non-empty `[1, 2].iter().for_each(\|x\| assert!(..))` | `Passed` (`0`) | Recognized (`true`) | `ProvenExecuted` / `ProvenPropagated` -> **`Satisfied`** | `inv=1, eval=1, panicked=true, observed=true` |
| 9 | Empty `[].iter().for_each(\|x\| assert!(..))` | `Passed` (`0`) | **False accept (`true`)** | `ProvenNotExecuted` / `NotApplicable` -> **`Unsatisfied(EmptyIterator)`** | `inv=0, eval=0, panicked=false, observed=false` |
| 10 | Runtime-length `values.iter().for_each(\|x\| assert!(..))` | `Passed` (`0`) | **False accept (`true`)** | `Unresolved(RuntimeLengthIterator)` -> **`Unresolved`** | Equivalent to `#8` or `#9` depending on runtime length |
| 11 | Unconsumed lazy `[1, 2].iter().map(\|x\| { assert!(..); *x })` | `Passed` (`0`) | Rejected (`false`) | `ProvenNotExecuted` / `NotApplicable` -> **`Unsatisfied(UnconsumedLazyIterator)`** | `inv=0, eval=0, panicked=false, observed=false` |
| 12 | Uncalled `let check = \|\| { assert_eq!(..); };` | `Passed` (`0`) | Rejected (`false`) | `ProvenNotExecuted` / `NotApplicable` -> **`Unsatisfied(UncalledClosure)`** | `inv=0, eval=0, panicked=false, observed=false` |
| 13 | Called `let check = \|\| { assert_eq!(..); }; check();` | `Passed` (`0`) | Missed (`false`) | `ProvenExecuted` / `ProvenPropagated` -> **`Satisfied`** | `inv=1, eval=1, panicked=true, observed=true` |
| 14a | Dynamic dispatch `let cb: &dyn Fn() = &\|\| ..; invoke(cb);` | `Passed` (`0`) | Rejected (`false`) | `Unresolved(DynamicDispatch)` -> **`Unresolved`** | `invoke=true`: `eval=1, observed=true`; `invoke=false`: `eval=0, observed=false` |
| 14b | Dynamic dispatch `let cb: Box<dyn FnOnce()> = Box::new(\|\| ..);` | `Passed` (`0`) | Rejected (`false`) | `Unresolved(DynamicDispatch)` -> **`Unresolved`** | Same dynamic-dispatch ambiguity as `#14a` |

### Key Findings

1. **Executing an assertion is strictly weaker than observing its failure.** Scenarios `#4`, `#5`, and `#6` prove at runtime that `assertion_evaluations == 1` and `assertion_panicked == true` while `failure_observed_by_test == false`. Any rule that stops at "the callback ran" admits silent false passes.
2. **Naive syntax-only `executed_callback` loses controls.** It falsely accepts empty iterators (`#9`), unverified runtime-length iterators (`#10`), and inline swallowed `.join()` calls (`#4`), while missing valid split joins (`#2`) and `std::thread::scope` (`#3`).
3. **Scoped threads have a subtle boundary.** `std::thread::scope` automatically joins and propagates panics for unjoined scoped threads (`#3`), **unless** the test explicitly calls `.join()` and ignores the returned `Result` (`#6`), which catches and swallows the panic inside the scope.
4. **Post-failure control repetition passed.** Repeating positive controls (`#1`, `#2`, `#8`, `#13`) immediately after failing-panic and negative scenarios produced identical outcomes, confirming zero leaked state across runs.

## Observed Cost, Platform, Toolchain, and Omissions

### Platform and Toolchain

- **Local platform**: macOS `Darwin 25.6.0` (`arm64`, 12 logical CPUs)
- **Toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`

### Executed Verification Commands

All local Cargo commands ran offline with `CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`, low priority (`nice -n 15`), and an isolated disposable target directory:

1. `rustfmt --edition 2024 --check crates/ruvek/tests/callbacks_fixture.rs crates/ruvek/tests/callbacks_fixture/candidate.rs crates/ruvek/tests/callbacks_fixture/traces.rs crates/ruvek/tests/callbacks_fixture/executed.rs` — **passed**.
2. `cargo +stable test -p ruvek --test callbacks_fixture --locked --offline -- --nocapture` — **passed** (`5 passed; 0 failed`).
3. `cargo +stable test -p ruvek --test callbacks_fixture --no-default-features --locked --offline` — **passed** (`0 passed; 0 failed`, confirming clean feature gating).
4. `cargo +stable clippy -p ruvek --test callbacks_fixture --all-features --locked --offline -- -D warnings` — **passed** (`0 warnings`).
5. `cargo +stable clippy -p ruvek --test callbacks_fixture --no-default-features --locked --offline -- -D warnings` — **passed** (`0 warnings`).

### Observed Cost (`COST_SUMMARY` from `static_analysis_cost_stays_bounded_and_deterministic`)

- **14 static fixtures (unoptimized debug test build)**:
  - Legacy syntax-only baseline (`syn::parse_file` + AST visit): `2,259 µs` total (`~161 µs` / fixture)
  - Candidate analyzer (`syn::parse_file` + separated execution/failure analysis): `6,030 µs` total (`~431 µs` / fixture)
  - Instrumented runtime trace oracle (8 passing scenarios including 3 real OS thread spawns): `181 µs` total (excluding failing-panic unwind overhead)
- Both static passes produced deterministic, identical verdicts across consecutive runs.

### Limitations and Skipped Coverage

1. **Hosted CI platforms**: Linux (`ubuntu-latest`) and Windows (`windows-latest`) verification has not yet run locally and will be observed on the draft PR's CI run.
2. **Intentionally unresolved syntax**: without type/MIR resolution, the following patterns cannot be proven safe from syntax alone and must remain `Unresolved`:
   - Dynamic dispatch (`&dyn Fn()`, `Box<dyn FnOnce()>`, trait objects)
   - Runtime-length iterators (`slice.iter().for_each(...)`, `vec.into_iter().for_each(...)`) and filtering/truncating adapters (`.filter(...)`, `.take(n)` for non-zero `n`)
   - Cross-function `JoinHandle` transfer, handles stored in collections/structs, or conditional joins
   - Async executors (`block_on`, `tokio::spawn`) and custom macro-generated test harnesses
3. **Production integration**: `crates/ruvek/src/check/callbacks` is intentionally not created in this investigation PR.

## Decision

1. **Reject** adopting the legacy syntax-only `executed_callback` heuristic as-is: it fails negative and regression controls on empty iterators (`#9`), runtime-length iterators (`#10`), and swallowed `.join()` results (`#4`).
2. **Recommend conditional narrow adoption** for a follow-up production PR under `crates/ruvek/src/check/callbacks` **only** using the separated `(ExecutionStatus, FailureObservation)` fail-closed design demonstrated in `crates/ruvek/tests/callbacks_fixture/candidate.rs`:
   - Recognize assertions only when both execution and panic propagation are syntactically proven (inline/split `.join().unwrap()`/`.expect()`/`?`, `std::thread::scope` without swallowed `.join()`, direct/immediate closure calls, and syntactically non-empty literal/range `.for_each`).
   - Reject uncalled closures, unconsumed lazy iterators, empty iterators, unjoined threads, and swallowed join results.
   - Leave dynamic dispatch, runtime-length/filtered iterators, and cross-function handle flow explicitly `Unresolved`.
   - Gate production wiring on hosted Linux/Windows CI verification of this fixture.
