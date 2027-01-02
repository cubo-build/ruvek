# ADR 0005: Stable Public Rust Surface Manifest Comparison

- **Issue**: `cubo-build/ruvek#15`
- **Status**: **Deferred** (paired control vs. candidate evaluation against an offline downstream consumer compiler oracle passed `9/9` local fixture tests on macOS `arm64` with Rust Stable `1.100.1`; adoption into `crates/ruvek/src/check/api` is deferred until cross-platform Linux/Windows CI execution, multi-file workspace/re-export target resolution, trait-impl/blanket-impl coverage, and larger-crate cost profiling are verified)
- **Scope**: Reproducible fixture and decision record only; production code under `crates/ruvek/src/`, CLI commands, root workspace dependencies, presets, and CI workflows are unchanged.
- **Proposed integration point**: `crates/ruvek/src/check/api`

## Context

A removed public export can hide behind an unchanged public item count when another public item or re-export is added in the same revision. Similarly, leaking a forbidden external dependency type in a public signature or changing a method receiver from `&self` to `self` leaves item counts unchanged.

Issue `cubo-build/ruvek#15` evaluates building a bounded syntactic manifest of supported public declarations, re-exports, inherent public methods, and exposed external dependency types by canonical path for an explicit feature set using Rust Stable source analysis (`syn`), and comparing its predictions against an offline downstream consumer compiled with `cargo +stable check --offline` before and after each revision. Full semantic version inference is explicitly excluded: a matching syntactic manifest must never be used to infer semantic compatibility.

## Evaluators Compared (Isolated Fixture Only)

Production code under `crates/ruvek/src/` is untouched. The investigation lives in a standalone workspace crate at [`fixtures/check-surface/`](../../fixtures/check-surface/) outside the root `[workspace].members` list, using only Rust Stable (`edition = "2024"`) and the same locked crates already used by `ruvek` (`proc-macro2 1.0.113`, `syn 3.0.14`, `unicode-ident 1.0.27`):

1. **Control (`CountOnlySurface`)**: Walks `src/` and counts total public declarations without tracking paths, re-export targets, feature gates, method receivers, or exposed external dependency types.
2. **Candidate (`StableSurfaceManifest`)**: Walks `src/lib.rs` and reachable `pub mod` modules under an explicit feature set (`cfg.rs` evaluating `feature`, `all`, `any`, `not`, and `test`), records public declarations, named/renamed `pub use` re-exports, and inherent `impl` public methods by canonical path with source `Location` and normalized syntax signatures (excluding function bodies and private struct fields), detects forbidden external dependency types in public signatures (`leaks.rs`), separates **persistent exposures** (`persistent_leaked_types`, matched by `(item_path, external_crate, type_path)` independent of line shifts) from **newly added or removed exposures** (`added_leaked_types`, `removed_leaked_types`) so internal-only edits do not falsely flip `SurfaceVerdict::Unchanged` to `Changed`, fails closed with `SurfaceVerdict::Incomplete` on module-level macros (`GeneratedMacroItem`), glob re-exports (`GlobReexport`), duplicate export paths (`AmbiguousExport`), unsupported `#[cfg(...)]` predicates (`UnsupportedCfg`), or unreadable/unparseable files, and attaches `SemanticCompatibility::NotInferred` to every diff.
3. **Downstream Consumer Compiler Oracle (`oracle.rs`)**: For every before/after pair, synthesizes an isolated temporary Cargo workspace (`target-lib`, optional local `ext-dep`, and `consumer` depending on `target-lib` with `default-features = false` and the explicit feature set) and executes `cargo +stable check --offline` (`CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`) on both revisions. Breaking scenarios require `OracleOutcome::matches_expected_break(...)` — verifying that `rustc` failed compiling `consumer` (`could not compile \`consumer\``) with the exact expected `E####` error code and diagnostic message (including `E0277` + `cannot be sent between threads safely` + `Send`), ensuring a generic Cargo failure is never counted as a breaking consumer change.

## Fixture Inputs (Single-Factor Isolation)

All 14 paired scenarios in [`fixtures/check-surface/tests/surface_investigation.rs`](../../fixtures/check-surface/tests/surface_investigation.rs) run Control, Candidate, and Oracle on identical inputs, varying one factor at a time:

1. **`01-internal-only` (Control)**: Edits `compute` body (`x + 1` -> `private_step(x)`) and adds private helper `fn private_step`.
2. **`01b-internal-persistent-leak` (Control — Persistent Exposure Separation)**: Both `before` and `after` expose `ext_dep::ExternalToken` on `pub fn token()`; `after` adds `fn private_seed()` above `token()` (shifting line numbers) and edits `token`'s body without introducing any new leak. Verifies `persistent_leaked_types == 1`, `added_leaked_types == 0`, and `SurfaceVerdict::Unchanged`.
3. **`02-removed-reexport` (Negative)**: Removes `pub use inner::Alpha;` and adds `pub use inner::Beta;` (public item count remains `2 -> 2`). Consumer requires `E0425` (`cannot find type \`Alpha\``).
4. **`03-leaked-ext-type` (Negative)**: Changes `pub fn token() -> u32` to `pub fn token() -> ext_dep::ExternalToken` (count remains `1 -> 1`). Consumer requires `E0308` (`mismatched types`, `ExternalToken`).
5. **`04-leaked-ext-additive` (Negative — Policy Leak)**: Adds `pub fn expose_ext() -> ext_dep::ExternalToken` while keeping `pub fn stable_api() -> u32` intact. Consumer calls `stable_api()`.
6. **`05-generated-macro` (Regression)**: Module-level `export_api!(Alpha);` changes to `export_api!(Beta);` via `macro_rules!`. Consumer requires `E0425` (`cannot find type \`Alpha\``).
7. **`06-glob-reexport` (Regression)**: `pub use inner::*;` where `inner::Alpha` is replaced by `inner::Beta`. Consumer requires `E0425` (`cannot find type \`Alpha\``).
8. **`07a-feature-alpha` & `07b-feature-beta` (Regression — Independent Feature Sets)**: Identical crate defining `#[cfg(feature = "alpha")] pub fn alpha_api()` and `#[cfg(feature = "beta")] pub fn beta_api()`, with `beta_api` removed in `after`; evaluated independently under `["alpha"]` (compiles) and `["beta"]` (requires `E0425` `cannot find function \`beta_api\``).
9. **`08a-receiver-copy-direct` (Receiver `&self` -> `self`, `Copy`, direct call)**: `#[derive(Copy, Clone)] pub struct Widget(u32)` changes `pub fn read(&self) -> u32` to `pub fn read(self) -> u32`; consumer calls `w.read() + w.read()` (compiles).
10. **`08b-receiver-noncopy-direct` (Receiver `&self` -> `self`, non-`Copy`, direct call)**: `pub struct Buffer(String)` changes `pub fn len(&self) -> usize` to `pub fn len(self) -> usize`; consumer calls `b.len() + b.len()` (requires `E0382` `use of moved value`).
11. **`08c-receiver-fn-pointer` (Receiver `&self` -> `self`, `Copy`, function pointer coercion)**: Same `Widget` revision pair as `08a`; consumer coerces `let f: fn(&Widget) -> u32 = Widget::read; f(&w)` (requires `E0308` `mismatched types`, `found fn item \`fn(Widget)`).
12. **`09-semantic-send-loss` (Semantic Compatibility Non-Inference)**: Changes private field `pub struct Handle { _inner: u32 }` to `pub struct Handle { _inner: std::rc::Rc<u32> }`, keeping public syntax identical while removing `Send`. Consumer asserts `Handle: Send` and requires `E0277` (`cannot be sent between threads safely`, `Send`).
13. **`10-post-failure-control` (Post-Failure Control Repeat)**: Repeats `01-internal-only` immediately after all negative, incomplete, and semantic-miss scenarios.

Additionally, `generic_cargo_failure_is_not_treated_as_consumer_break` verifies that a generic Cargo failure (e.g. manifest parse error without `could not compile \`consumer\`` or matching `E####` code) returns `false` from `OracleOutcome::matches_expected_break`.

## Raw Observed Outcomes and Timing Breakdown

Captured from `cargo +stable test --manifest-path fixtures/check-surface/Cargo.toml --locked --offline -- --nocapture` (`1` unit test + `8` integration tests passed, `0` failed, `5.66s` integration test runtime):

| ID | Description | Control (`cnt b->a`) | Candidate (`rem/add/chg/new_leak/pers_leak/gap`) | Oracle (`before -> after`) | `Ctrl_us` | `Cand_us` | `Oracle_b_us` | `Oracle_a_us` |
| --- | --- | --- | --- | --- | ---: | ---: | ---: | ---: |
| `01-internal-only` | Internal-only body edit + private helper added | `Unchanged` (`2->2`) | `Unchanged` (`0/0/0/0/0/0`) | `Compiles` -> `Compiles` | 806 | 538 | 439,742 | 452,692 |
| `01b-internal-persistent-leak` | Internal-only edit shifting lines with pre-existing `ext_dep` exposure | `Unchanged` (`1->1`) | `Unchanged` (`0/0/0/0/1/0`) | `Compiles` -> `Compiles` | 364 | 299 | 472,999 | 431,320 |
| `02-removed-reexport` | Remove `pub use inner::Alpha`, add `pub use inner::Beta` | `Unchanged` (`2->2`) | `Changed` (`1/1/0/0/0/0`) | `Compiles` -> `Fails` (`E0425: cannot find type Alpha`) | 233 | 141 | 211,308 | 240,375 |
| `03-leaked-ext-type` | Return `u32` -> `ext_dep::ExternalToken` | `Unchanged` (`1->1`) | `Changed` (`0/0/1/1/0/0`) | `Compiles` -> `Fails` (`E0308: mismatched types`) | 167 | 98 | 157,806 | 168,373 |
| `04-leaked-ext-additive` | Add `pub fn` exposing `ext_dep::ExternalToken` | `Changed` (`1->2`) | `Changed` (`0/1/0/1/0/0`) | `Compiles` -> `Compiles` | 180 | 113 | 159,111 | 169,851 |
| `05-generated-macro` | Macro-generated export `Alpha` -> `Beta` | `Unchanged` (`0->0`) | `Incomplete` (`0/0/0/0/0/2`) | `Compiles` -> `Fails` (`E0425: cannot find type Alpha`) | 161 | 89 | 221,101 | 144,796 |
| `06-glob-reexport` | Glob `pub use inner::*` hides removed item | `Unchanged` (`1->1`) | `Incomplete` (`0/0/0/0/0/1`) | `Compiles` -> `Fails` (`E0425: cannot find type Alpha`) | 141 | 76 | 135,082 | 152,939 |
| `07a-feature-alpha` | Remove `beta_api`, feature set `[alpha]` | `Changed` (`2->1`) | `Unchanged` (`0/0/0/0/0/0`) | `Compiles` -> `Compiles` | 203 | 122 | 159,810 | 140,061 |
| `07b-feature-beta` | Remove `beta_api`, feature set `[beta]` | `Changed` (`2->1`) | `Changed` (`1/0/0/0/0/0`) | `Compiles` -> `Fails` (`E0425: cannot find function beta_api`) | 203 | 117 | 136,330 | 142,403 |
| `08a-receiver-copy-direct` | Receiver `&self` -> `self` on `Copy`, direct call | `Unchanged` (`1->1`) | `Changed` (`0/0/1/0/0/0`) | `Compiles` -> `Compiles` | 283 | 203 | 146,496 | 143,137 |
| `08b-receiver-noncopy-direct` | Receiver `&self` -> `self` on non-`Copy`, direct call | `Unchanged` (`1->1`) | `Changed` (`0/0/1/0/0/0`) | `Compiles` -> `Fails` (`E0382: use of moved value: b`) | 294 | 216 | 141,163 | 144,393 |
| `08c-receiver-fn-pointer` | Receiver `&self` -> `self` on `Copy`, `fn(&Widget)` ptr | `Unchanged` (`1->1`) | `Changed` (`0/0/1/0/0/0`) | `Compiles` -> `Fails` (`E0308: mismatched types`) | 283 | 202 | 140,226 | 146,160 |
| `09-semantic-send-loss` | Private field `u32` -> `Rc<u32>` drops `Send` | `Unchanged` (`1->1`) | `Unchanged` (`0/0/0/0/0/0`) | `Compiles` -> `Fails` (`E0277: Rc<u32> cannot be sent`) | 244 | 157 | 137,523 | 140,783 |
| `10-post-failure-control` | Repeat internal-only control post-failure | `Unchanged` (`2->2`) | `Unchanged` (`0/0/0/0/0/0`) | `Compiles` -> `Compiles` | 341 | 269 | 137,451 | 138,497 |

### Separate False Positives and Misses Tally (vs. Downstream Consumer Oracle)

| Evaluator | False Positives (`Changed` while consumer compiles) | Misses (`Unchanged` while consumer fails) | Incomplete (`CoverageGap` fail-closed) |
| --- | --- | --- | --- |
| **Control (`CountOnlySurface`)** | **`2`** (`04-leaked-ext-additive`, `07a-feature-alpha`) | **`7`** (`02-removed-reexport`, `03-leaked-ext-type`, `05-generated-macro`, `06-glob-reexport`, `08b-receiver-noncopy-direct`, `08c-receiver-fn-pointer`, `09-semantic-send-loss`) | `0` |
| **Candidate (`StableSurfaceManifest`)** | **`2`** (`04-leaked-ext-additive` [intentional new policy leak], `08a-receiver-copy-direct` [receiver syntax changed while `Copy` direct call still compiles]) | **`1`** (`09-semantic-send-loss`: private field `Rc<u32>` drops auto-trait `Send` with identical public syntax) | **`2`** (`05-generated-macro`, `06-glob-reexport`) |

### Key Findings

1. **Syntactic path-and-feature manifests eliminate count-masking and feature-leak errors**: Compared to `CountOnlySurface` (`7` misses, `2` false positives), `StableSurfaceManifest` caught `02-removed-reexport`, `03-leaked-ext-type`, `07b-feature-beta`, `08b-receiver-noncopy-direct`, and `08c-receiver-fn-pointer` with located deltas, avoided the `07a-feature-alpha` feature-gate false positive, kept `01b-internal-persistent-leak` `Unchanged` by separating persistent exposures from new leaks, and failed closed (`Incomplete`) on `05-generated-macro` and `06-glob-reexport`.
2. **Receiver changes (`&self` -> `self`) split by caller pattern**: On `Copy` type `Widget`, direct calls (`08a`) still compiled (making the syntactic `Changed` verdict a false positive relative to that specific direct-call consumer), whereas non-`Copy` direct calls (`08b`) failed with `E0382` and function-pointer coercion `Widget::read` (`08c`) failed with `E0308` (`found fn item \`fn(Widget)`).
3. **A matching manifest NEVER proves semantic compatibility**: Scenario `09-semantic-send-loss` produced an identical syntactic manifest (`Unchanged`, `0` deltas) while breaking downstream compilation with `E0277` (`cannot be sent between threads safely`, `Send`). Any future integration must keep `SemanticCompatibility::NotInferred` explicit and treat matching manifests strictly as syntactic surface parity.
4. **Measured cost**: On these 1-file synthetic crates, `StableSurfaceManifest` ran in `76–538 µs` (comparable to or faster than `CountOnlySurface` at `141–806 µs`, and ~1,000x faster than invoking `cargo +stable check --offline` at `135–473 ms` per revision). Multi-crate workspace scaling was not measured.

## Verification Environment, Product CI vs. Local Proofs, and Omissions

- **Product CI (GitHub Actions)**: Runs on `ubuntu-latest` and `windows-latest` against the root workspace (`crates/ruvek`) only, confirming production code, CLI, workspace dependencies, and docs remain untouched and green. It does **not** execute `fixtures/check-surface/` because the investigation fixture is intentionally excluded from root `[workspace].members`.
- **Local Fixture Proofs**:
  - **Platform**: macOS `26.6.2` (`Build 25G83`, `arm64`, 12 logical CPUs)
  - **Toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`, `rustfmt 1.11.0-stable (20ddd01716 2026-11-25)`, `clippy 0.1.100 (20ddd01716 2026-11-25)`
  - **Commands executed** (offline, `CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`, low priority `nice -n 15`, isolated disposable `CARGO_TARGET_DIR`):
    - `rustfmt --edition 2024 --check fixtures/check-surface/src/*.rs fixtures/check-surface/tests/*.rs` — **passed** (`0` diffs)
    - `cargo +stable test --manifest-path fixtures/check-surface/Cargo.toml --locked --offline -- --nocapture` — **passed** (`1` unit test + `8` integration tests, `0` failed; all breaking scenarios matched exact `rustc` consumer diagnostics)
    - `cargo +stable clippy --manifest-path fixtures/check-surface/Cargo.toml --all-targets --locked --offline -- -D warnings` — **passed** (`0` warnings)

### Explicit Limits and Skipped Coverage

1. **Cross-platform fixture execution**: Verified locally on macOS `arm64` only; Linux (`ubuntu-latest`) and Windows (`windows-latest`) CI runs cover product workspace verification only and do not execute `fixtures/check-surface/`.
2. **Semantic changes invisible to syntax**: Auto-trait removal (`Send`/`Sync`/`Unpin`, demonstrated in `09-semantic-send-loss`), blanket trait impl changes, sealed trait changes, type-alias expansion across crates, and macro-expanded exports remain outside syntactic scope.
3. **Trait implementations and re-exported module graphs**: The fixture indexes inherent `impl` methods on public types in the defining module and records `pub use` re-exports by target path, but does not yet resolve cross-file transitive `pub use` graphs, `impl Trait for Type` blocks, or `#[path = "..."]` module attributes.
4. **No large-workspace benchmark**: Cost was measured only on minimal single-file synthetic crates (`76–538 µs`); realistic multi-crate workspace timings and memory profiles remain unmeasured.
5. **Production integration**: Wiring into `crates/ruvek/src/check/api` and report schema integration are intentionally excluded from this investigation PR.

## Decision

**Defer adoption.**

The isolated fixture reproduces the stated benefits of path-and-feature-scoped syntactic surface manifests without losing the internal-only controls (including internal-only edits in crates with persistent external exposures): it detects removed re-exports behind unchanged item counts, locates newly introduced external dependency type leaks separately from persistent exposures, fails closed (`Incomplete`) on macro-generated and glob re-exports, evaluates two feature sets independently, verifies exact consumer `rustc` diagnostics (rejecting generic Cargo failures), and surfaces borrowed-to-owned receiver changes affecting both non-`Copy` direct calls and function-pointer coercions while explicitly reporting false positives (`2`) and semantic misses (`1`) separately. Adoption into `crates/ruvek/src/check/api` is **deferred** pending cross-platform Linux/Windows fixture verification, transitive re-export and trait-impl coverage design, and multi-crate workspace cost measurements.
