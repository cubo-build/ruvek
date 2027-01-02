# ADR 0004: Syntax Checks for Lock Guards Across Suspension

- **Issue**: `cubo-build/ruvek#12`
- **Status**: **Deferred** (local macOS `arm64` 18-scenario paired matrix, independent runtime `Poll::Pending` ownership oracle for cases `07`–`12`, post-failure control repetition, and offline `clippy-driver` oracle with strict exit-code/severity coherence all passed; production wiring into `crates/ruvek/src/check/patterns` remains deferred pending hosted Linux/Windows verification and a dedicated production PR)
- **Scope**: Isolated reproducible fixture (`fixtures/check-patterns/`) and decision record only; production code in `crates/ruvek/src/`, CLI commands, root workspace dependencies, presets, and CI workflows are unchanged. Lock-justification policy (`cubo-build/ruvek#63`) is explicitly out of scope.
- **Proposed integration point**: `crates/ruvek/src/check/patterns`

## Context

Simple lexical or name-based matching cannot separate a tuple struct constructor (`struct Lock(i32); let guard = Lock(1);`) or a guard dropped before `.await` from an actual blocking lock guard held across a suspension point. At the same time, Rust Stable Clippy already provides `clippy::await_holding_lock`, so Ruvek must not duplicate detection that Clippy already covers, while also not silently converting unresolved external lock types or wrapped-guard gaps into clean passes.

Issue `cubo-build/ruvek#12` evaluates four static/compiler evaluators plus an independent runtime ownership oracle on an identical 18-scenario paired corpus under `fixtures/check-patterns/`, varying one factor at a time and comparing exact `clippy::await_holding_lock` diagnostics and severities on Rust Stable `1.100.1` (`clippy 0.1.100`).

## Evaluators Compared

All evaluators live in the standalone `[workspace]` crate `fixtures/check-patterns/` (outside root `[workspace].members`):

1. **Token Matcher (`src/token_matcher.rs`)**: lexical token/name matching over `proc_macro2::TokenStream` checking whether `async`, `.await`, and lock-like tokens (`Mutex`, `RwLock`, `MutexGuard`, `Lock`, `lock`, `read`, `write`) co-occur.
2. **Legacy Binding Evaluator (`src/legacy/`)**: parsed `syn` AST binding-lifetime baseline tracking `let` bindings, `drop`, block scope exit, and `if`/`match` branches without `use`-alias resolution, `Option<Guard>` tracking, or unknown-identity preservation.
3. **Fail-Closed Syntax Candidate (`src/candidate.rs`)**: parsed `syn` AST evaluator resolving `use` aliases (`src/uses.rs`) before smart-pointer unwrapping (`std::sync::Arc` / `alloc::sync::Arc` / `std::rc::Rc` / `Box`) and local struct declarations, tracking direct and `Option`-wrapped guard lifetimes independently of identifier spelling, handling shadowing, scope exit, explicit `drop`, and `Option::take`, and classifying unresolved external lock types as `Inconclusive` (never silently `Clean`, even when an external lock is renamed to `Arc`).
4. **Clippy Stable Oracle (`src/clippy_oracle.rs`)**: invokes Rust Stable `clippy-driver` offline on each compiled scenario (with a synthetic local `external_sync` rlib for external renamed lock cases) under both `-W clippy::await_holding_lock` and `-D clippy::await_holding_lock`. Enforces strict cross-mode coherence via `classify_modes`: returns `Clean` only when both `-W` and `-D` exit normally with `Some(0)` and zero target diagnostics or unrelated errors; returns `Detected` only when `-W` exits `Some(0)` with `"warning"` and `-D` exits `Some(1)` with `"error"` on `clippy::await_holding_lock`; signals (`None`), ICEs (`Some(101)`), unexpected exit codes, or unrelated errors always fail closed (`Err`), even if the target message appeared. Unrelated warnings from both `-W` and `-D` are preserved (deduplicated).
5. **Independent Runtime Ownership Oracle (`src/runtime_oracle.rs`)**: polls real pinned futures for scenarios `07`–`12` against a fresh `std::sync::Mutex::new(0_i32)` to `Poll::Pending`, probes `mutex.try_lock()` while suspended, and probes `mutex.try_lock()` again after dropping the future—proving actual guard lifetime independently of every static analyzer and identifier spelling.

## Measured Paired Matrix (18 Identical Inputs)

Executed via `cargo +stable test --manifest-path fixtures/check-patterns/Cargo.toml --locked --offline -- --nocapture --test-threads=1` (`observed_comparison_summary`, with two determinism passes per static evaluator and live offline `clippy-driver` compilation per scenario):

| ID | Pair | `TokenMatcher` | `LegacyBinding` | `Candidate` | Clippy `await_holding_lock` (`-W` / `-D`) | Unrelated Lints | `Tok_us` | `Leg_us` | `Cand_us` | `Clippy_us` |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: | ---: | ---: |
| `01-direct-guard-held` | `A-direct` | `Detected` | `Detected` | `Detected` | `warning(rc=0) / error(rc=1)` | `none` | 53 | 135 | 77 | 50,239 |
| `02-direct-guard-renamed-ident` | `A-direct` | `Detected` | `Detected` | `Detected` | `warning(rc=0) / error(rc=1)` | `none` | 50 | 115 | 80 | 49,162 |
| `03-direct-guard-dropped` | `A-direct` | `Detected` | `Clean` | `Clean` | `warning(rc=0) / error(rc=1)` | `none` | 55 | 126 | 88 | 43,617 |
| `04-direct-guard-scope-exit` | `A-direct` | `Detected` | `Clean` | `Clean` | `none(rc=0) / none(rc=0)` | `none` | 49 | 107 | 83 | 45,619 |
| `05-tuple-constructor-lock` | `B-tuple` | `Detected` | `Clean` | `Clean` | `none(rc=0) / none(rc=0)` | `none` | 44 | 100 | 59 | 42,414 |
| `06-tuple-constructor-mutex` | `B-tuple` | `Detected` | `Clean` | `Clean` | `none(rc=0) / none(rc=0)` | `none` | 45 | 100 | 59 | 45,962 |
| `07-option-some-held` | `C-option` | `Detected` | `Clean` | `Detected` | `none(rc=0) / none(rc=0)` | `none` | 53 | 120 | 84 | 46,694 |
| `08-option-ok-held` | `C-option` | `Detected` | `Clean` | `Detected` | `none(rc=0) / none(rc=0)` | `none` | 52 | 115 | 81 | 44,999 |
| `09-option-removed-and-dropped` | `C-option` | `Detected` | `Clean` | `Clean` | `none(rc=0) / none(rc=0)` | `none` | 71 | 160 | 118 | 47,265 |
| `10-option-empty` | `C-option` | `Detected` | `Clean` | `Clean` | `none(rc=0) / none(rc=0)` | `none` | 51 | 113 | 67 | 46,099 |
| `11-shadowing-outer-live` | `D-shadow` | `Detected` | `Detected` | `Detected` | `warning(rc=0) / error(rc=1)` | `none` | 65 | 140 | 103 | 47,390 |
| `12-shadowing-outer-dropped` | `D-shadow` | `Detected` | `Clean` | `Clean` | `none(rc=0) / none(rc=0)` | `none` | 62 | 139 | 101 | 44,623 |
| `13-renamed-std-mutex-held` | `E-rename-std` | `Detected` | `Clean` | `Detected` | `warning(rc=0) / error(rc=1)` | `none` | 56 | 122 | 87 | 45,807 |
| `14-renamed-std-mutex-dropped` | `E-rename-std` | `Detected` | `Clean` | `Clean` | `warning(rc=0) / error(rc=1)` | `none` | 63 | 131 | 93 | 44,975 |
| `15-renamed-external-acquire` | `F-rename-ext` | `Clean` | `Clean` | `Inconclusive` | `none(rc=0) / none(rc=0)` | `none` | 50 | 111 | 80 | 48,147 |
| `16-renamed-external-lock` | `F-rename-ext` | `Detected` | `Detected` | `Inconclusive` | `none(rc=0) / none(rc=0)` | `none` | 527 | 116 | 80 | 46,197 |
| `17-renamed-external-dropped` | `F-rename-ext` | `Detected` | `Clean` | `Clean` | `none(rc=0) / none(rc=0)` | `none` | 51 | 112 | 77 | 44,883 |
| `18-renamed-external-lock-as-arc` | `F-rename-ext` | `Detected` | `Detected` | `Inconclusive` | `none(rc=0) / none(rc=0)` | `none` | 53 | 113 | 84 | 46,203 |

### Independent Runtime `Poll::Pending` Ownership Proof (`07`–`12`)

Verified by `runtime_oracle_proves_actual_guard_ownership_during_pending_for_cases_07_to_12`:

| ID | `try_lock()` at `Poll::Pending` | `try_lock()` after `drop(future)` | Actual Ownership Proven |
| --- | --- | --- | --- |
| `07-option-some-held` | `Err(WouldBlock)` | `Ok(_)` | Held across suspension |
| `08-option-ok-held` | `Err(WouldBlock)` | `Ok(_)` | Held across suspension |
| `09-option-removed-and-dropped` | `Ok(_)` | `Ok(_)` | Released before suspension |
| `10-option-empty` | `Ok(_)` | `Ok(_)` | Not held at suspension |
| `11-shadowing-outer-live` | `Err(WouldBlock)` | `Ok(_)` | Held across suspension |
| `12-shadowing-outer-dropped` | `Ok(_)` | `Ok(_)` | Released before suspension |

### Totals Across All 18 Inputs (Unoptimized Debug Test Build)

- `TokenMatcher`: `1,450 µs`
- `LegacyBindingEvaluator`: `2,175 µs`
- `CandidateEvaluator`: `1,501 µs`
- `ClippyStableOracle` (both `-W` and `-D` invocations per scenario): `830,295 µs`

### Proven Observations

1. **Token matching loses every control and silently misses renamed external locks.** `TokenMatcher` false-positives on all `9/9` clean controls (`03`, `04`, `05`, `06`, `09`, `10`, `12`, `14`, `17`), confusing tuple constructors (`Lock(1)`, `Mutex(1)`), dropped guards, and empty `Option<MutexGuard>` with live guards, while silently returning `Clean` on `15-renamed-external-acquire`.
2. **Legacy AST binding tracking fixes tuple constructors and drops, but misses `Option` wrappers and renamed imports.** `LegacyBindingEvaluator` stays `Clean` on all `9/9` controls, yet misses `07-option-some-held`, `08-option-ok-held`, and `13-renamed-std-mutex-held`, silently passes `15-renamed-external-acquire`, and claims `Detected` on unverified `16-renamed-external-lock` and `18-renamed-external-lock-as-arc`.
3. **Stable Clippy (`clippy::await_holding_lock`) covers direct `std::sync::MutexGuard` across renames and shadowing, but exhibits three concrete boundaries:**
   - **Covered (do not duplicate)**: detects `01-direct-guard-held`, `02-direct-guard-renamed-ident`, `11-shadowing-outer-live`, and `13-renamed-std-mutex-held` as `warning(rc=0)` under `-W` and `error(rc=1)` under `-D` with `unrelated_lints = none`.
   - **Reproduced `Option<MutexGuard>` false negative (independently proven live at `Poll::Pending`)**: `07-option-some-held` and `08-option-ok-held` remain completely silent (`none(rc=0)`) in both `-W` and `-D` modes even though `mutex.try_lock()` returns `WouldBlock` while suspended, whereas `09-option-removed-and-dropped` and `10-option-empty` stay `Clean` and unlock `try_lock()`.
   - **Observed same-block explicit `drop(guard)` false positive**: `03-direct-guard-dropped` and `14-renamed-std-mutex-dropped` release the guard via `drop(...)` before `.await`, yet `clippy 0.1.100` still emits `clippy::await_holding_lock` (`warning(rc=0) / error(rc=1)`), whereas block scope exit (`04-direct-guard-scope-exit`) and drop-before-shadow (`12-shadowing-outer-dropped`) stay `Clean`.
   - **Silent pass on unknown external locks**: `15-renamed-external-acquire`, `16-renamed-external-lock`, and `18-renamed-external-lock-as-arc` stay `none(rc=0)` because `external_sync` is outside Clippy's built-in lock list.
4. **Fail-closed syntax candidate preserves every control and unknown identity independently of spelling or alias name.** `CandidateEvaluator` detects all `6/6` identifiable live guards (`01`, `02`, `07`, `08`, `11`, `13`) plus genuine `std::sync::Arc<std::sync::Mutex<i32>>`, keeps all `9/9` controls `Clean` (`03`, `04`, `05`, `06`, `09`, `10`, `12`, `14`, `17`), preserves all three renamed external locks (`15`, `16` as `Vault`, and `18` as `Arc`) as `Inconclusive`, and passed `post_failure_control_repetition_has_no_state_leakage` with zero state leakage.
5. **Clippy oracle fails closed on unrelated errors, signals, and non-`1` exits.** `regression_clippy_oracle_rejects_unrelated_errors_never_clean` verified both a type error and function-level `#[deny(unused_variables)]` (asserting the exact `unused_variables` diagnostic, not a syntax error) return `Err(...)` and never `Ok(Clean)`. Unit tests in `clippy_oracle::tests` verified that `-D` exit `None` (signal), `Some(101)` (ICE), `Some(2)`, and `Some(0)` fail closed even when the target error appeared, and that `-D` unrelated warnings are preserved.

## Platform, Toolchain, Verification, and Omissions

### Platform and Toolchain

- **Local platform**: macOS `26.6.2` (`Build 25G83`, `arm64`, 12 logical CPUs)
- **Toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `clippy 0.1.100 (20ddd01716 2026-11-25)`

### Completed Local Checks

All local Cargo commands ran offline under `cargo-0.lock` with `CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`, low priority (`nice -n 15`), and an exclusive disposable target directory (cleaned after verification):

1. `rustfmt --edition 2024 --check $(find fixtures/check-patterns -name '*.rs' | sort)` — **passed**.
2. `cargo +stable test --manifest-path fixtures/check-patterns/Cargo.toml --locked --offline -- --nocapture --test-threads=1` — **passed** (`2` unit + `8` integration = `10 passed; 0 failed`, `2.40s`).
3. `cargo +stable clippy --manifest-path fixtures/check-patterns/Cargo.toml --all-targets --locked --offline -- -D warnings` — **passed** (`0 warnings`, `0.26s`).
4. `git diff --check origin/main...HEAD` and `git merge-tree --write-tree HEAD origin/main` (against `origin/main` `0d9e16a` after PR #97) — **passed**.

### Omissions and Limitations

1. **Product CI vs. standalone fixture**: Hosted Linux/Windows CI (`cubo-build/ruvek` workflow) validates only the root product workspace (`crates/ruvek/`). Because `fixtures/check-patterns/` is intentionally outside root `[workspace].members`, hosted product CI does not build or run this standalone fixture crate; all fixture tests and `clippy-driver` proofs are local macOS `arm64` results only.
2. **Root workspace Cargo suite**: Not re-run locally because no files under `crates/ruvek/`, root `Cargo.toml`, or root `Cargo.lock` were modified.
3. **Unexercised Rust constructs**: guards stored inside arbitrary structs, tuples, enums other than `Option`, collections (`Vec`), cross-function guard transfers, `parking_lot`/`tokio::sync` locks, async closures, and macro-generated acquisitions are outside this 18-scenario matrix.

## Decision

1. **Reject** `TokenMatcher` and `LegacyBindingEvaluator`: `TokenMatcher` loses all `9/9` controls and silently passes `15-renamed-external-acquire`; `LegacyBindingEvaluator` misses `Option`-wrapped guards (`07`, `08`) and renamed std imports (`13`), and silently passes `15-renamed-external-acquire`.
2. **Do not duplicate `clippy::await_holding_lock` for direct `std::sync` guards**: Stable Clippy already detects direct `std::sync::MutexGuard` across identifier renames, shadowing, and `use` aliases.
3. **Defer** production integration into `crates/ruvek/src/check/patterns` until Linux/Windows verification and a dedicated production PR scope the syntax checker strictly to the non-overlapping boundary demonstrated here: `Option`-wrapped guards (`07`–`10`) and fail-closed `Inconclusive` reporting for unresolved external lock types (`15`–`16`, `18`), without conflating lock-justification policy (`#63`).
