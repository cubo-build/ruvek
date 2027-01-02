# ADR 0006: Lock Justification Matching Across Rust Aliases

- **Issue**: `cubo-build/ruvek#63`
- **Status**: **Deferred** (lexical identifier-matching baseline **rejected** on control losses, missed aliases, same-line closure false accepts, and overconfident violations; fail-closed parsed type-position + qualified-import candidate reproduced all 26 local macOS fixture scenarios without losing a control; production wiring into `crates/ruvek/src/check/locks` remains deferred to a follow-up PR pending cross-platform standalone verification and multi-file module-resolution design)
- **Scope**: Reproducible fixture (`fixtures/check-locks/`) and decision record only; production code in `crates/ruvek/src/`, CLI, workspace dependencies (`Cargo.toml`, `Cargo.lock`), presets, and CI workflows are unchanged. Lock-guard suspension across `.await` (`cubo-build/ruvek#12`) is explicitly out of scope and kept separate.
- **Proposed integration point**: `crates/ruvek/src/check/locks`

## Context

Consumer-defined lock justification policies require an adjacent justification comment (for example, `// INVARIANT: <reason>`) on lock types and constructors, including consumer-configured external lock types. Naive lexical identifier matching breaks down in four ways:

1. **Control losses on homonymous constructors and unrelated types**: a local tuple struct such as `struct Mutex(u8);` or `struct FairMutex(u8);` constructed via `Mutex(0)` / `FairMutex(0)`, an unrelated import (`crate::unrelated::Mutex`), `PhantomData<Mutex<u8>>`, `fn() -> Mutex<u8>`, or a local `Self` struct literal whose field declaration is already justified is mistaken for an unjustified protected lock.
2. **Missed detections across aliases**: renaming a configured external guard via `use external_locks::FairMutex as Guard;` hides both `Guard<u8>` in type positions and `Guard::new(0)` in call positions from short-name matching.
3. **Overconfident violations on unknown resolution**: when an identifier arrives via glob import (`use external_locks::*;`), appears inside a child `mod` with `use other::*;` (where parent-module aliases do not propagate), is unimported in the single-file view, or initializes a field on a cross-crate struct literal (`other_crate::Store { lock: Mutex::new(0) }`), turning unresolved syntax into a confident violation creates false positives.
4. **Fail-open parse handling and over-broad justification scope**: returning `Clean` on malformed Rust hides syntax/lex errors, and letting an outer `let` justification cover distant constructors inside a closure or nested block masks unjustified locks.

Issue `cubo-build/ruvek#63` evaluates lexical identifier matching against a fail-closed `syn` AST candidate on identical single-factor inputs.

## Evaluators Compared

Both evaluators live strictly in the standalone investigation crate `fixtures/check-locks/` (outside the root `[workspace].members`):

1. **Control / Baseline — Lexical Identifier Matcher (`fixtures/check-locks/src/identifier_matcher.rs`)**: parses `proc_macro2::TokenStream` (returning `Verdict::ParseError` on lex failure, never `Clean`) and scans identifiers outside `use` statements against the short names of built-in and configured external lock types, checking only whether the token line has an adjacent justification comment.
2. **Candidate — Fail-Closed Parsed Type-Position & Import Analyzer (`fixtures/check-locks/src/candidate.rs`)**: parses Rust with `syn::parse_file` (returning `Verdict::ParseError` on lex or syntax failure, never `Clean`), expands `use` trees via `src/uses.rs`, resolves module-bounded scoped imports (stopping at module boundaries so parent aliases never leak into child `mod` scopes over `use other::*;`, and preserving inner-block `use other::*;` glob ambiguity before falling back to an enclosing module alias), distinguishes type positions (`struct` fields, `static`, `const`, `type`, typed `let`) from value/call positions (`Type::new`, `Type::default`, `Type::from`, `Type::const_new`, `parking_lot::const_mutex`), ignores homonymous local tuple-struct constructors (`Mutex(0)`), enforces exact adjacent line-comment justifications (`src/justification.rs`) scoped to the immediate syntactic site (clearing outer justification state and suppressing the outer binding/closure line when entering closures, async blocks, nested blocks, or nested items so `let make = || Mutex::new(0);` cannot reuse an outer justification on the same line), inherits local struct field justifications in `Self { ... }` literals, and classifies unresolved paths, glob imports, and cross-crate struct literals as `Inconclusive` instead of confident violations.

## Paired Scenario Matrix (26 Identical Inputs)

All 26 single-factor scenarios in `fixtures/check-locks/src/corpus.rs` were evaluated under the shared policy (`tag = "INVARIANT:"`, built-in `std::sync`/`parking_lot`/`tokio::sync` locks, plus configured `extra_types = ["external_locks::FairMutex", "pool::Semaphore"]`). Each evaluator ran twice per scenario in `observed_comparison_matrix_and_cost_summary`, asserting `pass1.verdict == pass2.verdict` and `pass1.visited_units == pass2.visited_units`.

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
| `21-regression-child-mod-glob-vs-parent-alias` | Module boundary: parent `Guard` alias does not propagate over child `use other::*` | `Clean` (`0v/0i`) | **`Inconclusive` (`0v/1i`, `GlobImportAmbiguity`)** |
| `22-regression-closure-distant-ctor-not-justified-by-outer-let` | Justification locality: outer `let` justification does not cover distant constructor inside closure | `Violation` (`1v/0i`) | **`Violation` (`1v/0i`)** |
| `23-regression-lex-parse-error-fail-closed` | Fail-closed parse: unclosed delimiter never yields `Clean` in either analyzer | **`ParseError` (`0v/0i`)** | **`ParseError` (`0v/0i`)** |
| `24-regression-syntax-parse-error-fail-closed` | Fail-closed parse: balanced-token syntax error yields `ParseError` in candidate | `Violation` (`1v/0i`) | **`ParseError` (`0v/0i`)** |
| `25-regression-fn-glob-ambiguity-over-module-alias` | Function-scope glob: `use other::*` inside `fn` preserves ambiguity over module `Guard` alias | `Clean` (`0v/0i`) | **`Inconclusive` (`0v/1i`, `GlobImportAmbiguity`)** |
| `26-regression-single-line-closure-outer-justification` | Justification locality: outer `let` justification on same line does not cover `\|\| Mutex::new(0)` | **`Clean` (`0v/0i`, false accept)** | **`Violation` (`1v/0i`)** |

### Proven Observations

1. **Identifier matching fails controls and misses aliases**: it produced false positives on 5 controls (`02`, `03`, `04`, `05`, `19`), missed renamed aliases in both type and call positions (`12`, `13`), falsely accepted a same-line outer justification for a closure constructor (`26`), and emitted confident violations on unresolved scenarios (`16`, `17`, `18`).
2. **Candidate preserves every control while catching configured external guards, aliases, and locality regressions**: all 8 clean controls (`01`, `02`, `03`, `04`, `05`, `08`, `15`, `19`) plus suspension-separation (`20`) remained `Clean`; all 10 unjustified positive/negative/regression cases (`06`, `07`, `09`, `10`, `11`, `12`, `13`, `14`, `22`, `26`) yielded exact located violations; all 5 unknown-resolution cases (`16`, `17`, `18`, `21`, `25`) stayed `Inconclusive`; both malformed inputs (`23`, `24`) failed closed with `ParseError`.
3. **Pre- and post-failure control repetition passed**: `post_failure_control_repetition_is_stateless` verified 6 clean controls before and immediately after 11 negative/inconclusive/parse-error inputs with identical `Clean` verdicts and zero state leakage.
4. **Separation from `#12` verified**: holding a justified lock guard across `.await` (`20`) remains `Clean` under `#63`, keeping lock-justification policy orthogonal to `#12` suspension checks.

## Observed Cost, Platform, Toolchain, and Omissions

### Platform and Toolchain

- **Local platform**: macOS `Darwin 25.6.0 arm64` (12 logical CPUs)
- **Toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`

### Executed Verification Commands (Local Standalone Fixture Proofs)

All local Cargo commands ran offline with `CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`, low priority (`nice -n 15`), locked under the odd-issue compilation slot, and inside an exclusive disposable target directory (cleaned after validation):

1. `rustfmt --edition 2024 --check fixtures/check-locks/src/lib.rs fixtures/check-locks/src/justification.rs fixtures/check-locks/src/identifier_matcher.rs fixtures/check-locks/src/candidate.rs fixtures/check-locks/src/corpus.rs fixtures/check-locks/src/uses.rs fixtures/check-locks/tests/locks_investigation.rs` — **passed** (`0` diffs).
2. `cargo +stable test --manifest-path fixtures/check-locks/Cargo.toml --locked --offline -- --nocapture` — **passed** (`12 passed; 0 failed`).
3. `cargo +stable clippy --manifest-path fixtures/check-locks/Cargo.toml --all-targets --locked --offline -- -D warnings` — **passed** (`0 warnings`).

### What Is Measured and Compared in Each Pass (`COST_SUMMARY`, 26 scenarios, unoptimized debug build)

In `observed_comparison_matrix_and_cost_summary`, each evaluator runs two consecutive passes (`pass 1` and `pass 2`) over all 26 scenarios:

- **Determinism assertions (compared across passes)**: `pass1.verdict == pass2.verdict` and `pass1.visited_units == pass2.visited_units` for every scenario in both evaluators.
- **Traversal unit definitions (evaluator-specific, not directly comparable as raw counts)**:
  - **Lexical Identifier Matcher**: counts `proc_macro2::TokenTree` elements visited (`573` tokens total across the 26 scenarios; `pass 1 == pass 2`).
  - **Candidate Analyzer**: counts `syn` `Item`, `TypePath`, and `ExprCall` visitor callbacks (`86` AST visits total across the 26 scenarios; `pass 1 == pass 2`).
- **Wall-clock duration (not asserted equal across passes; unoptimized debug build, single-run sums)**:
  - **Lexical Identifier Matcher**: `pass 1 = 1,813 µs`, `pass 2 = 1,799 µs`.
  - **Candidate Analyzer**: `pass 1 = 3,587 µs`, `pass 2 = 2,998 µs`.

### Omissions and Limitations

1. **Product CI vs. standalone fixture proofs**: hosted CI (`ubuntu-latest` / `windows-latest`) validates the root workspace (`crates/ruvek`) and confirms production code is unaffected, but does **not** build or execute the standalone crate `fixtures/check-locks/` (which is intentionally excluded from `[workspace].members`). Standalone fixture tests and clippy have been executed locally on macOS `Darwin 25.6.0 arm64` only; Linux and Windows runs of `fixtures/check-locks/` are not yet executed.
2. **Single-file scope**: cross-file `mod foo;` declarations, crate-root `pub use` re-exports across modules, and `Cargo.toml` dependency renaming (`package = "..."`) are not resolved by this single-file AST fixture and must remain `Inconclusive` unless multi-file module-graph resolution is added in a follow-up.
3. **Macro expansion and additional Rust forms**: locks generated inside declarative/procedural macros, `#[cfg]`-conditional alternate imports, `RefCell`/`thread_local!` policies, and generic trait-associated constructors (`<T as Default>::default()`) were intentionally left outside this 26-scenario matrix.
4. **Production integration**: `crates/ruvek/src/check/locks` is not implemented in this PR.

## Decision

1. **Reject** lexical identifier matching: it loses homonymous tuple-constructor and unrelated-type controls (`02`–`05`, `19`), misses renamed aliases (`12`, `13`), falsely accepts a same-line outer justification on a closure constructor (`26`), and turns unknown resolution into confident violations (`16`–`18`).
2. **Defer** production wiring into `crates/ruvek/src/check/locks`. Within the 26 local macOS scenarios tested here, the fail-closed parsed type-position + qualified-import candidate satisfies every acceptance criterion without losing a control, preserves module and inner-block glob boundaries as well as immediate syntactic justification locality, and fails closed on parse errors; however, production integration remains deferred until a dedicated follow-up PR defines the public config schema, addresses multi-file module resolution, and adds Linux/Windows CI execution.
