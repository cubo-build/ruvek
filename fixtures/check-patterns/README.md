# Check Patterns Investigation Fixture

Isolated evaluation fixture for issue `cubo-build/ruvek#12` ("Evaluate syntax checks for lock guards across suspension").

This directory is intentionally kept outside `crates/ruvek/src/` and outside the root `[workspace].members` list so production behavior, CLI commands, workspace dependencies, presets, and CI workflows remain unchanged while the syntax boundary and stable Clippy overlap are evaluated.

Lock-justification policy (`cubo-build/ruvek#63`) is explicitly out of scope for this fixture.

## Evaluators Compared on Identical Inputs

1. **`TokenMatcher` (`src/token_matcher.rs`)**: lexical token/name matching over `proc_macro2::TokenStream` without AST scope or lifetime tracking.
2. **`LegacyBindingEvaluator` (`src/legacy/`)**: parsed `syn` AST binding-lifetime baseline tracking `let` bindings, `drop`, scope exit, and branches without import resolution, `Option<Guard>` tracking, or unknown-identity preservation.
3. **`CandidateEvaluator` (`src/candidate.rs`)**: fail-closed parsed `syn` AST evaluator resolving `use` aliases (`src/uses.rs`), local tuple struct definitions, direct and `Option`-wrapped guard lifetimes independent of identifier spelling, shadowing, explicit `drop` / `Option::take`, and preserving unresolved external lock types as `Inconclusive`.
4. **`ClippyStableOracle` (`src/clippy_oracle.rs`)**: invokes Rust Stable `clippy-driver` offline on each compiled fixture scenario (with a synthetic local `external_sync` rlib for renamed external lock scenarios) and records the exact `clippy::await_holding_lock` diagnostic, its severity under default (`-W`) and deny (`-D`) modes, and any unrelated lints.

## Contents

- `src/lib.rs`: shared verdict and evaluation outcome types.
- `src/uses.rs`: `syn::UseTree` leaf expander.
- `src/legacy/`: legacy binding-lifetime baseline (`guards.rs` + minimal AST body walker).
- `src/token_matcher.rs`: token/name matching baseline.
- `src/candidate.rs`: fail-closed syntax binding-lifetime candidate.
- `src/clippy_oracle.rs`: offline Rust Stable `clippy-driver` harness for `clippy::await_holding_lock` with strict `-W`/`-D` coherence and unrelated-error rejection.
- `src/runtime_oracle.rs`: independent runtime `Poll::Pending` + post-drop `try_lock()` ownership oracle for scenarios `07`–`12`.
- `src/corpus.rs`: 18 paired single-factor Rust scenarios (direct guard, renamed identifier, explicit drop, scope exit, tuple constructors, `Option::Some`, `Result::ok`, `Option::take` + drop, empty `Option`, shadowing, renamed `std::sync::Mutex`, and renamed external locks including `Vault` and `Arc` aliases).
- `tests/patterns_investigation.rs`: reproducible control, negative, regression, post-failure repetition, and full paired-matrix tests.
- `LICENSE-APACHE` and `LICENSE-MIT`: preserved dual-license notices for transferred modules.

## Running

Standalone Rust fixture verification (offline, Rust Stable):

```sh
cargo +stable test --manifest-path fixtures/check-patterns/Cargo.toml --locked --offline
cargo +stable clippy --manifest-path fixtures/check-patterns/Cargo.toml --all-targets --locked --offline -- -D warnings
```

To print the raw observed comparison table and timing metrics:

```sh
cargo +stable test --manifest-path fixtures/check-patterns/Cargo.toml --locked --offline --test patterns_investigation observed_comparison_summary -- --nocapture
```
