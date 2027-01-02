# Check Locks Justification Investigation Fixture

Isolated evaluation fixture for issue `cubo-build/ruvek#63` ("Evaluate lock justification matching across Rust aliases").

This directory is intentionally kept outside `crates/ruvek/src/` and outside the root `[workspace].members` list so production behavior, CLI commands, workspace dependencies, presets, and CI workflows remain unchanged while the candidate design is evaluated. Lock-guard suspension across `.await` (`cubo-build/ruvek#12`) is intentionally excluded and evaluated separately.

## Contents

- `src/lib.rs`: shared `Policy`, `Location`, `LocatedViolation`, `InconclusiveSite`, `Verdict`, and `EvalReport` types.
- `src/justification.rs`: pure-`std` adjacent line-comment scanner enforcing exact tag matching while ignoring comments inside string literals, block comments, trailing comments, and blank-line gaps.
- `src/uses.rs`: `syn::UseTree` leaf expander.
- `src/identifier_matcher.rs`: lexical token-stream baseline matching short lock type identifiers without type-position or import resolution.
- `src/candidate.rs`: fail-closed `syn` AST candidate combining parsed type positions, scoped `use`-alias and qualified-path resolution, configured external lock types, homonymous tuple-constructor disambiguation, and `Inconclusive` classification for unresolved symbols.
- `src/corpus.rs`: 28 paired single-factor Rust scenarios covering controls, negative cases, aliases, qualified calls, configured external types, homonymous tuple constructors, unknown resolution, module and inner-block glob boundaries, single-line and multi-line closure locality, fail-closed parse errors, and separation from `#12` suspension checks.
- `tests/locks_investigation.rs`: reproducible control, negative, regression, post-failure repetition, and full paired-matrix tests.
- `LICENSE-APACHE` and `LICENSE-MIT`: preserved dual-license notices for transferred modules.

## Running

Standalone Rust fixture verification (offline, Rust Stable):

```sh
cargo +stable test --manifest-path fixtures/check-locks/Cargo.toml --locked --offline
cargo +stable clippy --manifest-path fixtures/check-locks/Cargo.toml --all-targets --locked --offline -- -D warnings
```

To print the raw observed comparison table and timing/traversal metrics:

```sh
cargo +stable test --manifest-path fixtures/check-locks/Cargo.toml --locked --offline --test locks_investigation observed_comparison_matrix_and_cost_summary -- --nocapture
```
