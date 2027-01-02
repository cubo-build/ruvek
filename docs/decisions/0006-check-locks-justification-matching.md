# ADR 0006: Lock Justification Matching Across Rust Aliases

- **Issue**: `cubo-build/ruvek#63`
- **Status**: **Deferred pending hosted CI and production integration review** (lexical identifier-matching baseline **rejected** on control losses and false confident violations; fail-closed parsed type-position + qualified-import candidate reproduced all 20 local macOS fixture scenarios without losing a control; production wiring into `crates/ruvek/src/check/locks` remains deferred to a follow-up PR)
- **Scope**: Reproducible fixture (`fixtures/check-locks/`) and decision record only; production code in `crates/ruvek/src/`, CLI, workspace dependencies (`Cargo.toml`, `Cargo.lock`), presets, and CI workflows are unchanged. Lock-guard suspension across `.await` (`cubo-build/ruvek#12`) is explicitly out of scope and kept separate.
- **Proposed integration point**: `crates/ruvek/src/check/locks`

## Context

Consumer-defined lock justification policies require an adjacent justification comment (for example, `// INVARIANT: <reason>`) on lock types and constructors, including consumer-configured external lock types. Naive lexical identifier matching breaks down in three ways:

1. **Control losses on homonymous constructors and unrelated types**: a local tuple struct such as `struct Mutex(u8);` or `struct FairMutex(u8);` constructed via `Mutex(0)` / `FairMutex(0)`, an unrelated import (`crate::unrelated::Mutex`), `PhantomData<Mutex<u8>>`, `fn() -> Mutex<u8>`, or a local `Self` struct literal whose field declaration is already justified is mistaken for an unjustified protected lock.
2. **Missed detections across aliases**: renaming a configured external guard via `use external_locks::FairMutex as Guard;` hides both `Guard<u8>` in type positions and `Guard::new(0)` in call positions from short-name matching.
3. **Overconfident violations on unknown resolution**: when an identifier arrives via glob import (`use external_locks::*;`), is unimported in the single-file view, or initializes a field on a cross-crate struct literal (`other_crate::Store { lock: Mutex::new(0) }`), turning unresolved syntax into a confident violation creates false positives.

Issue `cubo-build/ruvek#63` evaluates lexical identifier matching against a fail-closed `syn` AST candidate on identical single-factor inputs.

## Evaluators Compared

Both evaluators live strictly in the standalone investigation crate `fixtures/check-locks/` (outside the root `[workspace].members`):

1. **Control / Baseline — Lexical Identifier Matcher (`fixtures/check-locks/src/identifier_matcher.rs`)**: scans `proc_macro2::TokenStream` identifiers outside `use` statements against the short names of built-in and configured external lock types, checking only whether the token line has an adjacent justification comment.
2. **Candidate — Fail-Closed Parsed Type-Position & Import Analyzer (`fixtures/check-locks/src/candidate.rs`)**: parses Rust with `syn`, expands `use` trees via `src/uses.rs`, resolves scoped imports (including `as` aliases and module aliases), distinguishes type positions (`struct` fields, `static`, `const`, `type`, typed `let`) from value/call positions (`Type::new`, `Type::default`, `Type::from`, `Type::const_new`, `parking_lot::const_mutex`), ignores homonymous local tuple-struct constructors (`Mutex(0)`), enforces exact adjacent line-comment justifications (`src/justification.rs`), inherits local struct field justifications in `Self { ... }` literals, and classifies unresolved paths, glob imports, and cross-crate struct literals as `Inconclusive` instead of confident violations.

## Paired Scenario Matrix (20 Identical Inputs)

All 20 single-factor scenarios in `fixtures/check-locks/src/corpus.rs` were evaluated under the shared policy (`tag = "INVARIANT:"`, built-in `std::sync`/`parking_lot`/`tokio::sync` locks, plus configured `extra_types = ["external_locks::FairMutex", "pool::Semaphore"]`). Each evaluator ran twice per scenario in `observed_comparison_matrix_and_cost_summary` to confirm deterministic output.

| ID | Factor Varied | Identifier Matcher | Candidate Analyzer |
| --- | --- | --- | --- |
| `01-control-justified-lock-field` | Control: justified `std::sync::Mutex` field | `Clean` (`0v/0i`) | `Clean` (`0v/0i`) |
| `02-control-lookalike-tuple-ctor` | Control: homonymous local tuple struct `Mutex(u8)` constructor | **`Violation` (`3v/0i`, false positive)** | **`Clean` (`0v/0i`)** |
| `03-control-external-lookalike-tuple-ctor` | Control: homonymous local tuple struct matching configured external type | **`Violation` (`3v/0i`, false positive)** | **`Clean` (`0v/0i`)** |
| `04-control-unrelated-imported-type` | Control: unrelated `crate::unrelated::Mutex` import | **`Violation` (`1v/0i`, false positive)** | **`Clean` (`0v/0i`)** |
| `05-control-phantom-and-fn-ptr` | Control: `PhantomData<Mutex<u8>>` and `fn() -> Mutex<u8>` | **`Violation` (`2v/0i`, false positive)** | **`Clean` (`0v/0i`)** |
| `06-negative-unjustified-std-field` | Negative: `std::sync::Mutex` field without justification | `Violation` (`1v/0i`) | `Violation` (`1v/0i`) |
| `07-negative-configured-external-field` | Negative: configured `external_locks::FairMutex` field without justification | `Violation` (`1v/0i`) | `Violation` (`1v/0i`) at `3:28` |
| `08-control-configured-external-justified` | Control: configured `external_locks::FairMutex` field with adjacent justification | `Clean` (`0v/0i`) | `Clean` (`0v/0i`) |
| `09-negative-blank-line-gap` | Justification adjacency: blank line breaks justification | `Violation` (`1v/0i`) | `Violation` (`1v/0i`) |
| `10-negative-block-and-trailing-comments` | Justification adjacency: block comment, trailing comment, and string literal rejected | `Violation` (`1v/0i`) | `Violation` (`1v/0i`) |
| `11-negative-empty-tag-comment` | Justification adjacency: empty or punctuation-only tag rejected | `Violation` (`1v/0i`) | `Violation` (`1v/0i`) |
| `12-regression-use-alias-type-pos` | Regression: configured external guard imported under rename alias in type position | **`Clean` (`0v/0i`, miss)** | **`Violation` (`1v/0i`)** |
| `13-regression-use-alias-qualified-call` | Regression: configured external guard constructed via `Guard::new(0)` | **`Clean` (`0v/0i`, miss)** | **`Violation` (`1v/0i`)** |
| `14-regression-module-alias-qualified-call` | Regression: module alias + qualified call `ext::FairMutex::new(0)` | `Violation` (`1v/0i`) | `Violation` (`1v/0i`) |
| `15-control-aliased-qualified-call-justified` | Control: aliased qualified call with exact adjacent justification | `Clean` (`0v/0i`) | `Clean` (`0v/0i`) |
| `16-regression-unknown-glob-import` | Unknown resolution: `use external_locks::*; FairMutex::new(0)` | **`Violation` (`1v/0i`, false confident)** | **`Inconclusive` (`0v/1i`, `GlobImportAmbiguity`)** |
| `17-regression-unknown-unimported-ident` | Unknown resolution: unimported `FairMutex::new(0)` | **`Violation` (`1v/0i`, false confident)** | **`Inconclusive` (`0v/1i`, `UnresolvedPath`)** |
| `18-regression-external-struct-literal` | Unknown resolution: `other_crate::Store { lock: Mutex::new(0) }` | **`Violation` (`1v/0i`, false confident)** | **`Inconclusive` (`0v/1i`, `UnresolvedExternalStructField`)** |
| `19-control-local-struct-literal-justified-field` | Control: local `Self` struct literal inherits field declaration justification | **`Violation` (`1v/0i`, false positive)** | **`Clean` (`0v/0i`)** |
| `20-control-suspension-separation` | Boundary: justified lock held across `.await` remains clean under `#63` | `Clean` (`0v/0i`) | `Clean` (`0v/0i`) |

### Proven Observations

1. **Identifier matching fails controls and misses aliases**: it produced false positives on 5 controls (`02`, `03`, `04`, `05`, `19`), missed renamed aliases in both type and call positions (`12`, `13`), and emitted confident violations on all 3 unresolved scenarios (`16`, `17`, `18`).
2. **Candidate preserves every control while catching configured external guards and aliases**: all 8 clean controls (`01`, `02`, `03`, `04`, `05`, `08`, `15`, `19`) plus suspension-separation (`20`) remained `Clean`; all 8 unjustified positive/negative/regression cases (`06`, `07`, `09`, `10`, `11`, `12`, `13`, `14`) yielded exact located violations; all 3 unknown-resolution cases (`16`, `17`, `18`) stayed `Inconclusive`.
3. **Post-failure control repetition passed**: `post_failure_control_repetition_is_stateless` executed 5 negative/inconclusive inputs and immediately re-ran 6 clean controls with identical `Clean` verdicts and zero state leakage.
4. **Separation from `#12` verified**: holding a justified lock guard across `.await` (`20`) remains `Clean` under `#63`, keeping lock-justification policy orthogonal to `#12` suspension checks.

## Observed Cost, Platform, Toolchain, and Omissions

### Platform and Toolchain

- **Local platform**: macOS `Darwin 25.6.0 arm64` (12 logical CPUs)
- **Toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`

### Executed Verification Commands

All local Cargo commands ran offline with `CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`, low priority (`nice -n 15`), locked under the odd-issue compilation slot, and inside an exclusive disposable target directory (cleaned after validation):

1. `rustfmt --edition 2024 --check fixtures/check-locks/src/lib.rs fixtures/check-locks/src/justification.rs fixtures/check-locks/src/identifier_matcher.rs fixtures/check-locks/src/candidate.rs fixtures/check-locks/src/corpus.rs fixtures/check-locks/src/uses.rs fixtures/check-locks/tests/locks_investigation.rs` — **passed** (`0` diffs).
2. `cargo +stable test --manifest-path fixtures/check-locks/Cargo.toml --locked --offline -- --nocapture` — **passed** (`7 passed; 0 failed`).
3. `cargo +stable clippy --manifest-path fixtures/check-locks/Cargo.toml --all-targets --locked --offline -- -D warnings` — **passed** (`0 warnings`).

### Observed Cost (`COST_SUMMARY` across all 20 scenarios, unoptimized debug build)

- **Lexical Identifier Matcher**: `2,640 µs` across `427` visited tokens (pass 1 == pass 2).
- **Candidate Analyzer**: `2,650 µs` across `71` visited AST items/types/calls (pass 1 == pass 2).

### Omissions and Limitations

1. **Hosted CI platforms**: Linux (`ubuntu-latest`) and Windows (`windows-latest`) CI execution is pending on the draft PR.
2. **Single-file scope**: cross-file `mod foo;` declarations, crate-root `pub use` re-exports across modules, and `Cargo.toml` dependency renaming (`package = "..."`) are not resolved by this single-file AST fixture and must remain `Inconclusive` unless multi-file module-graph resolution is added in a follow-up.
3. **Macro expansion and generic type aliases**: locks generated inside declarative/procedural macros, `#[cfg]`-conditional alternate imports, `RefCell`/`thread_local!` policies, and generic trait-associated constructors (`<T as Default>::default()`) were intentionally left outside this 20-scenario matrix.
4. **Production integration**: `crates/ruvek/src/check/locks` is not implemented in this PR.

## Decision

1. **Reject** lexical identifier matching: it loses homonymous tuple-constructor and unrelated-type controls (`02`–`05`, `19`), misses renamed aliases (`12`, `13`), and turns unknown resolution into confident violations (`16`–`18`).
2. **Defer** production wiring into `crates/ruvek/src/check/locks` until hosted Linux/Windows CI verifies this fixture and a dedicated production PR defines the public config schema and multi-file module resolution boundary. Within the 20 local macOS scenarios tested here, the fail-closed parsed type-position + qualified-import candidate satisfies every acceptance criterion without losing a control.
