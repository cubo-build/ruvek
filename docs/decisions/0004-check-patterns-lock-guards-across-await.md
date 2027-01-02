# ADR 0004: Syntax Checks for Lock Guards Across Suspension

- **Issue**: `cubo-build/ruvek#12`
- **Status**: **Deferred** (local macOS `arm64` 17-scenario paired matrix, post-failure control repetition, and offline `clippy-driver` oracle all passed; production wiring into `crates/ruvek/src/check/patterns` remains deferred pending hosted Linux/Windows verification and a dedicated production PR)
- **Scope**: Isolated reproducible fixture (`fixtures/check-patterns/`) and decision record only; production code in `crates/ruvek/src/`, CLI commands, root workspace dependencies, presets, and CI workflows are unchanged. Lock-justification policy (`cubo-build/ruvek#63`) is explicitly out of scope.
- **Proposed integration point**: `crates/ruvek/src/check/patterns`

## Context

Simple lexical or name-based matching cannot separate a tuple struct constructor (`struct Lock(i32); let guard = Lock(1);`) or a guard dropped before `.await` from an actual blocking lock guard held across a suspension point. At the same time, Rust Stable Clippy already provides `clippy::await_holding_lock`, so Ruvek must not duplicate detection that Clippy already covers, while also not silently converting unresolved external lock types or wrapped-guard gaps into clean passes.

Issue `cubo-build/ruvek#12` evaluates four approaches on an identical 17-scenario paired corpus under `fixtures/check-patterns/`, varying one factor at a time and comparing exact `clippy::await_holding_lock` diagnostics and severities on Rust Stable `1.100.1` (`clippy 0.1.100`).

## Evaluators Compared

All evaluators live in the standalone `[workspace]` crate `fixtures/check-patterns/` (outside root `[workspace].members`):

1. **Token Matcher (`src/token_matcher.rs`)**: lexical token/name matching over `proc_macro2::TokenStream` checking whether `async`, `.await`, and lock-like tokens (`Mutex`, `RwLock`, `MutexGuard`, `Lock`, `lock`, `read`, `write`) co-occur.
2. **Legacy Binding Evaluator (`src/legacy/`)**: parsed `syn` AST binding-lifetime baseline tracking `let` bindings, `drop`, block scope exit, and `if`/`match` branches without `use`-alias resolution, `Option<Guard>` tracking, or unknown-identity preservation.
3. **Fail-Closed Syntax Candidate (`src/candidate.rs`)**: parsed `syn` AST evaluator resolving `use` aliases (`src/uses.rs`) and local struct declarations, tracking direct and `Option`-wrapped guard lifetimes independently of identifier spelling, handling shadowing, scope exit, explicit `drop`, and `Option::take`, and classifying unresolved external lock types as `Inconclusive` (never silently `Clean`).
4. **Clippy Stable Oracle (`src/clippy_oracle.rs`)**: invokes Rust Stable `clippy-driver` offline on each compiled scenario (with a synthetic local `external_sync` rlib for external renamed lock cases) under both `-W clippy::await_holding_lock` and `-D clippy::await_holding_lock`, recording the exact diagnostic code, severity, exit code, and any unrelated lints separately.

## Measured Paired Matrix (17 Identical Inputs)

Executed via `cargo +stable test --manifest-path fixtures/check-patterns/Cargo.toml --locked --offline -- --nocapture --test-threads=1` (`observed_comparison_summary`, with two determinism passes per static evaluator and live offline `clippy-driver` compilation per scenario):

| ID | Pair | `TokenMatcher` | `LegacyBinding` | `Candidate` | Clippy `await_holding_lock` (`-W` / `-D`) | Unrelated Lints | `Tok_us` | `Leg_us` | `Cand_us` | `Clippy_us` |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: | ---: | ---: |
| `01-direct-guard-held` | `A-direct` | `Detected` | `Detected` | `Detected` | `warning(rc=0) / error(rc=1)` | `none` | 59 | 116 | 70 | 42,248 |
| `02-direct-guard-renamed-ident` | `A-direct` | `Detected` | `Detected` | `Detected` | `warning(rc=0) / error(rc=1)` | `none` | 56 | 95 | 67 | 41,747 |
| `03-direct-guard-dropped` | `A-direct` | `Detected` | `Clean` | `Clean` | `warning(rc=0) / error(rc=1)` | `none` | 64 | 118 | 78 | 41,614 |
| `04-direct-guard-scope-exit` | `A-direct` | `Detected` | `Clean` | `Clean` | `none(rc=0) / none(rc=0)` | `none` | 57 | 113 | 78 | 42,360 |
| `05-tuple-constructor-lock` | `B-tuple` | `Detected` | `Clean` | `Clean` | `none(rc=0) / none(rc=0)` | `none` | 49 | 104 | 60 | 41,202 |
| `06-tuple-constructor-mutex` | `B-tuple` | `Detected` | `Clean` | `Clean` | `none(rc=0) / none(rc=0)` | `none` | 47 | 99 | 59 | 40,624 |
| `07-option-some-held` | `C-option` | `Detected` | `Clean` | `Detected` | `none(rc=0) / none(rc=0)` | `none` | 62 | 113 | 75 | 42,226 |
| `08-option-ok-held` | `C-option` | `Detected` | `Clean` | `Detected` | `none(rc=0) / none(rc=0)` | `none` | 55 | 98 | 68 | 41,537 |
| `09-option-removed-and-dropped` | `C-option` | `Detected` | `Clean` | `Clean` | `none(rc=0) / none(rc=0)` | `none` | 72 | 158 | 106 | 43,347 |
| `10-option-empty` | `C-option` | `Detected` | `Clean` | `Clean` | `none(rc=0) / none(rc=0)` | `none` | 48 | 104 | 65 | 41,757 |
| `11-shadowing-outer-live` | `D-shadow` | `Detected` | `Detected` | `Detected` | `warning(rc=0) / error(rc=1)` | `none` | 67 | 124 | 88 | 41,910 |
| `12-shadowing-outer-dropped` | `D-shadow` | `Detected` | `Clean` | `Clean` | `none(rc=0) / none(rc=0)` | `none` | 67 | 117 | 85 | 42,336 |
| `13-renamed-std-mutex-held` | `E-rename-std` | `Detected` | `Clean` | `Detected` | `warning(rc=0) / error(rc=1)` | `none` | 60 | 102 | 73 | 41,636 |
| `14-renamed-std-mutex-dropped` | `E-rename-std` | `Detected` | `Clean` | `Clean` | `warning(rc=0) / error(rc=1)` | `none` | 63 | 123 | 111 | 41,839 |
| `15-renamed-external-acquire` | `F-rename-ext` | `Clean` | `Clean` | `Inconclusive` | `none(rc=0) / none(rc=0)` | `none` | 56 | 103 | 69 | 41,202 |
| `16-renamed-external-lock` | `F-rename-ext` | `Detected` | `Detected` | `Inconclusive` | `none(rc=0) / none(rc=0)` | `none` | 58 | 96 | 67 | 41,473 |
| `17-renamed-external-dropped` | `F-rename-ext` | `Detected` | `Clean` | `Clean` | `none(rc=0) / none(rc=0)` | `none` | 64 | 104 | 74 | 41,712 |

### Totals Across All 17 Inputs (Unoptimized Debug Test Build)

- `TokenMatcher`: `1,004 µs`
- `LegacyBindingEvaluator`: `1,887 µs`
- `CandidateEvaluator`: `1,293 µs`
- `ClippyStableOracle` (both `-W` and `-D` invocations per scenario): `710,770 µs`

### Proven Observations

1. **Token matching loses every control and silently misses renamed external locks.** `TokenMatcher` false-positives on all `9/9` clean controls (`03`, `04`, `05`, `06`, `09`, `10`, `12`, `14`, `17`), confusing tuple constructors (`Lock(1)`, `Mutex(1)`), dropped guards, and empty `Option<MutexGuard>` with live guards, while silently returning `Clean` on `15-renamed-external-acquire`.
2. **Legacy AST binding tracking fixes tuple constructors and drops, but misses `Option` wrappers and renamed imports.** `LegacyBindingEvaluator` stays `Clean` on all `9/9` controls, yet misses `07-option-some-held`, `08-option-ok-held`, and `13-renamed-std-mutex-held`, silently passes `15-renamed-external-acquire`, and claims `Detected` on unverified `16-renamed-external-lock`.
3. **Stable Clippy (`clippy::await_holding_lock`) covers direct `std::sync::MutexGuard` across renames and shadowing, but exhibits three concrete boundaries:**
   - **Covered (do not duplicate)**: detects `01-direct-guard-held`, `02-direct-guard-renamed-ident`, `11-shadowing-outer-live`, and `13-renamed-std-mutex-held` as `warning(rc=0)` under `-W` and `error(rc=1)` under `-D` with `unrelated_lints = none`.
   - **Reproduced `Option<MutexGuard>` false negative**: `07-option-some-held` and `08-option-ok-held` remain completely silent (`none(rc=0)`) in both `-W` and `-D` modes, while `09-option-removed-and-dropped` and `10-option-empty` stay `Clean`.
   - **Observed same-block explicit `drop(guard)` false positive**: `03-direct-guard-dropped` and `14-renamed-std-mutex-dropped` release the guard via `drop(...)` before `.await`, yet `clippy 0.1.100` still emits `clippy::await_holding_lock` (`warning(rc=0) / error(rc=1)`), whereas block scope exit (`04-direct-guard-scope-exit`) and drop-before-shadow (`12-shadowing-outer-dropped`) stay `Clean`.
   - **Silent pass on unknown external locks**: `15-renamed-external-acquire` and `16-renamed-external-lock` stay `none(rc=0)` because `external_sync` is outside Clippy's built-in lock list.
4. **Fail-closed syntax candidate preserves every control and unknown identity independently of spelling.** `CandidateEvaluator` detects all `6/6` identifiable live guards (`01`, `02`, `07`, `08`, `11`, `13`), keeps all `9/9` controls `Clean` (`03`, `04`, `05`, `06`, `09`, `10`, `12`, `14`, `17`), preserves both renamed external locks (`15`, `16`) as `Inconclusive`, and passed `post_failure_control_repetition_has_no_state_leakage` with zero state leakage.

## Platform, Toolchain, Verification, and Omissions

### Platform and Toolchain

- **Local platform**: macOS `26.6.2` (`Build 25G83`, `arm64`, 12 logical CPUs)
- **Toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `clippy 0.1.100 (20ddd01716 2026-11-25)`

### Completed Local Checks

All local Cargo commands ran offline under `cargo-0.lock` with `CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`, low priority (`nice -n 15`), and an exclusive disposable target directory (cleaned after verification):

1. `rustfmt --edition 2024 --check $(find fixtures/check-patterns -name '*.rs' | sort)` — **passed**.
2. `cargo +stable test --manifest-path fixtures/check-patterns/Cargo.toml --locked --offline -- --nocapture --test-threads=1` — **passed** (`6 passed; 0 failed`, `2.10s`).
3. `cargo +stable clippy --manifest-path fixtures/check-patterns/Cargo.toml --all-targets --locked --offline -- -D warnings` — **passed** (`0 warnings`, `0.79s`).
4. `git diff --check origin/main...HEAD` and `git merge-tree --write-tree HEAD origin/main` (against `origin/main` `34a38f91` after PR #106) — **passed**.

### Omissions and Limitations

1. **Hosted Linux/Windows CI coverage**: `fixtures/check-patterns/` is intentionally outside root `[workspace].members`, so hosted Linux/Windows CI does not automatically build or run this standalone fixture crate.
2. **Root workspace Cargo suite**: Not re-run locally because no files under `crates/ruvek/`, root `Cargo.toml`, or root `Cargo.lock` were modified.
3. **Unexercised Rust constructs**: guards stored inside arbitrary structs, tuples, enums other than `Option`, collections (`Vec`), cross-function guard transfers, `parking_lot`/`tokio::sync` locks, async closures, and macro-generated acquisitions are outside this 17-scenario matrix.

## Decision

1. **Reject** `TokenMatcher` and `LegacyBindingEvaluator`: `TokenMatcher` loses all `9/9` controls and silently passes `15-renamed-external-acquire`; `LegacyBindingEvaluator` misses `Option`-wrapped guards (`07`, `08`) and renamed std imports (`13`), and silently passes `15-renamed-external-acquire`.
2. **Do not duplicate `clippy::await_holding_lock` for direct `std::sync` guards**: Stable Clippy already detects direct `std::sync::MutexGuard` across identifier renames, shadowing, and `use` aliases.
3. **Defer** production integration into `crates/ruvek/src/check/patterns` until Linux/Windows verification and a dedicated production PR scope the syntax checker strictly to the non-overlapping boundary demonstrated here: `Option`-wrapped guards (`07`–`10`) and fail-closed `Inconclusive` reporting for unresolved external lock types (`15`–`16`), without conflating lock-justification policy (`#63`).
