# ADR 0004: Syntax Checks for Lock Guards Across Suspension

- **Issue**: `cubo-build/ruvek#12`
- **Status**: **Deferred** (local Cargo/Clippy execution was paused under host disk, memory-pressure, and CPU-load guardrails, and hosted Linux/Windows CI execution is pending; production wiring into `crates/ruvek/src/check/patterns` remains deferred until the full 17-scenario matrix is executed and verified)
- **Scope**: Isolated reproducible fixture (`fixtures/check-patterns/`) and decision record only; production code in `crates/ruvek/src/`, CLI commands, root workspace dependencies, presets, and CI workflows are unchanged. Lock-justification policy (`cubo-build/ruvek#63`) is explicitly out of scope.
- **Proposed integration point**: `crates/ruvek/src/check/patterns`

## Context

Simple lexical or name-based matching cannot separate a tuple struct constructor (`struct Lock(i32); let guard = Lock(1);`) or a guard dropped before `.await` from an actual blocking lock guard held across a suspension point. At the same time, Rust Stable Clippy already provides `clippy::await_holding_lock`, so Ruvek must not duplicate detection that Clippy already covers, while also not silently converting unresolved external lock types or wrapped-guard gaps into clean passes.

An earlier offline Rust Stable `1.100.1` (`clippy 0.1.100`) probe on macOS `arm64` established two baseline facts:

1. A direct `std::sync::MutexGuard` held across `.await` triggers `clippy::await_holding_lock` as `warning` under default settings (`rc = 0`) and `error` under `-D clippy::await_holding_lock` (`rc = 101`).
2. A guard wrapped in `Option<MutexGuard>` held across `.await` was not flagged by `clippy::await_holding_lock` (`rc = 0` in both default and `-D` modes), while a guard dropped before `.await` remained clean.

Issue `cubo-build/ruvek#12` evaluates four approaches on an identical 17-scenario paired corpus under `fixtures/check-patterns/`.

## Evaluators Compared

All evaluators live in the standalone `[workspace]` crate `fixtures/check-patterns/` (outside root `[workspace].members`):

1. **Token Matcher (`src/token_matcher.rs`)**: lexical token/name matching over `proc_macro2::TokenStream` checking whether `async`, `.await`, and lock-like tokens (`Mutex`, `RwLock`, `MutexGuard`, `Lock`, `lock`, `read`, `write`) co-occur.
2. **Legacy Binding Evaluator (`src/legacy/`)**: parsed `syn` AST binding-lifetime baseline tracking `let` bindings, `drop`, block scope exit, and `if`/`match` branches without `use`-alias resolution, `Option<Guard>` tracking, or unknown-identity preservation.
3. **Fail-Closed Syntax Candidate (`src/candidate.rs`)**: parsed `syn` AST evaluator resolving `use` aliases (`src/uses.rs`) and local struct declarations, tracking direct and `Option`-wrapped guard lifetimes independently of identifier spelling, handling shadowing, scope exit, explicit `drop`, and `Option::take`, and classifying unresolved external lock types as `Inconclusive` (never silently `Clean`).
4. **Clippy Stable Oracle (`src/clippy_oracle.rs`)**: invokes Rust Stable `clippy-driver` offline on each compiled scenario (with a synthetic local `external_sync` rlib for external renamed lock cases) under both `-W clippy::await_holding_lock` and `-D clippy::await_holding_lock`, recording the exact diagnostic code, severity, exit code, and any unrelated lints separately.

## Paired Single-Factor Fixture Corpus (17 Identical Inputs)

Defined in `fixtures/check-patterns/src/corpus.rs` and exercised by `fixtures/check-patterns/tests/patterns_investigation.rs` (including post-failure control repetition and determinism checks). Because local Cargo/Clippy runs were deferred under host resource guardrails, the table below lists the **asserted design contract** to be populated with measured raw outcomes and timings on the first execution pass:

| ID | Pair | Single Factor Varied | Asserted `TokenMatcher` | Asserted `LegacyBinding` | Asserted `Candidate` | Asserted Clippy `await_holding_lock` | Local Execution Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `01-direct-guard-held` | `A-direct` | Direct `std::sync::MutexGuard` held across `.await` (`guard`) | `Detected` | `Detected` | `Detected` | `warning` (`-W`) / `error` (`-D`) | Pending run |
| `02-direct-guard-renamed-ident` | `A-direct` | Binding renamed `guard` -> `slot_val` (spelling independence) | `Detected` | `Detected` | `Detected` | `warning` (`-W`) / `error` (`-D`) | Pending run |
| `03-direct-guard-dropped` | `A-direct` | Explicit `drop(guard)` before `.await` (control) | `Detected` (false positive) | `Clean` | `Clean` | `Clean` (`rc=0`) | Pending run |
| `04-direct-guard-scope-exit` | `A-direct` | Block `{ ... }` scope exit before `.await` (control) | `Detected` (false positive) | `Clean` | `Clean` | `Clean` (`rc=0`) | Pending run |
| `05-tuple-constructor-lock` | `B-tuple` | Local tuple struct `Lock(1)` bound to `guard` (control) | `Detected` (false positive) | `Clean` | `Clean` | `Clean` (`rc=0`) | Pending run |
| `06-tuple-constructor-mutex` | `B-tuple` | Local tuple struct `Mutex(1)` bound to `guard` (control) | `Detected` (false positive) | `Clean` | `Clean` | `Clean` (`rc=0`) | Pending run |
| `07-option-some-held` | `C-option` | `Some(m.lock().unwrap())` held across `.await` (`holder`) | `Detected` | `Clean` (miss) | `Detected` | `Clean` (known Clippy gap) | Pending run |
| `08-option-ok-held` | `C-option` | `m.lock().ok()` held across `.await` (`holder`) | `Detected` | `Clean` (miss) | `Detected` | `Clean` (known Clippy gap) | Pending run |
| `09-option-removed-and-dropped` | `C-option` | `holder.take()` + `drop(taken)` before `.await` (control) | `Detected` (false positive) | `Clean` | `Clean` | `Clean` (`rc=0`) | Pending run |
| `10-option-empty` | `C-option` | Empty `Option<MutexGuard<'_, i32>> = None` (control) | `Detected` (false positive) | `Clean` | `Clean` | `Clean` (`rc=0`) | Pending run |
| `11-shadowing-outer-live` | `D-shadow` | Outer guard shadowed by `String`, inner dropped; outer still live | `Detected` | `Detected` | `Detected` | `warning` (`-W`) / `error` (`-D`) | Pending run |
| `12-shadowing-outer-dropped` | `D-shadow` | Outer guard dropped before shadowing with `String` (control) | `Detected` (false positive) | `Clean` | `Clean` | `Clean` (`rc=0`) | Pending run |
| `13-renamed-std-mutex-held` | `E-rename-std` | `use std::sync::Mutex as Gate; Gate::lock(m)` held across `.await` | `Detected` | `Clean` (miss) | `Detected` | `warning` (`-W`) / `error` (`-D`) | Pending run |
| `14-renamed-std-mutex-dropped` | `E-rename-std` | `use std::sync::Mutex as Gate; Gate::lock(m)` dropped (control) | `Detected` (false positive) | `Clean` | `Clean` | `Clean` (`rc=0`) | Pending run |
| `15-renamed-external-acquire` | `F-rename-ext` | `use external_sync::Gate as Vault; v.acquire()` held across `.await` | `Clean` (silent pass) | `Clean` (silent pass) | `Inconclusive` | `Clean` (unknown external type) | Pending run |
| `16-renamed-external-lock` | `F-rename-ext` | `use external_sync::CustomMutex as Vault; v.lock()` held across `.await` | `Detected` | `Detected` (unverified type) | `Inconclusive` | `Clean` (unknown external type) | Pending run |
| `17-renamed-external-dropped` | `F-rename-ext` | `use external_sync::CustomMutex as Vault; v.lock()` dropped (control) | `Detected` (false positive) | `Clean` | `Clean` | `Clean` (`rc=0`) | Pending run |

## Platform, Toolchain, Verification, and Omissions

### Platform and Toolchain

- **Local platform**: macOS `26.6.2` (`Build 25G83`, `arm64`, 12 logical CPUs)
- **Toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `clippy 0.1.100 (20ddd01716 2026-11-25)`

### Completed Local Checks

1. `rustfmt --edition 2024 --check $(find fixtures/check-patterns -name '*.rs' | sort)` — **passed**.
2. `git diff --check origin/main...HEAD` and `git merge-tree --write-tree HEAD origin/main` — **passed**.

### Deferred Local Checks and Omissions

1. **Local Cargo test and Clippy runs deferred**: Local `cargo +stable test --manifest-path fixtures/check-patterns/Cargo.toml --locked --offline` and `cargo +stable clippy --manifest-path fixtures/check-patterns/Cargo.toml --all-targets --locked --offline -- -D warnings` were **not executed** because host resource guardrails paused local Cargo builds (`6.49 GiB` free disk < `8 GiB` minimum, `kern.memorystatus_vm_pressure_level = 2` != `1`, 1-minute load `15.63` >= `12` logical CPUs). Consequently, raw measured microsecond timings (`Tok_us`, `Leg_us`, `Cand_us`, `Clippy_us`) and live `clippy-driver` JSON output across all 17 scenarios are **omitted** from this revision and must be collected before any adoption decision.
2. **Hosted CI coverage**: `fixtures/check-patterns/` is intentionally outside root `[workspace].members`, so root workspace CI on Linux/Windows does not execute this standalone fixture crate automatically.
3. **Unexercised Rust constructs**: guards stored inside structs, tuples, enums other than `Option`, collections (`Vec`), cross-function guard transfers, `parking_lot`/`tokio::sync` locks, async closures, and macro-generated acquisitions are outside this 17-scenario matrix.

## Decision

**Defer** adoption and production integration into `crates/ruvek/src/check/patterns`:

1. **Insufficient executed evidence**: Because local Cargo/Clippy execution was paused under host capacity guardrails, observed raw outcomes and timing costs for the 17-scenario matrix have not yet been measured on this revision.
2. **No duplicate rule for direct `std::sync` guards**: Once executed, if `clippy::await_holding_lock` covers direct `std::sync::MutexGuard` across identifier renames, shadowing, and `use` aliases, Ruvek should not duplicate direct-guard detection and should evaluate syntax analysis strictly for the non-overlapping boundary (`Option`-wrapped guards and fail-closed `Inconclusive` reporting for unresolved external lock types).
