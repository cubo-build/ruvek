# Check Layout File-Count Classification Fixture

Isolated evaluation fixture for issue `cubo-build/ruvek#64` ("Evaluate file-count limits with colocated test fixtures").

This directory is intentionally kept outside `crates/ruvek/src/` and outside the root `[workspace].members` list so production behavior, CLI commands, workspace dependencies, presets, and CI workflows remain unchanged while the candidate design is evaluated. No directory file-count limit is applied to the product.

## Contents

- `src/path_glob.rs`: recursive path glob matcher (`**`, `*`, `?`, character classes) using pure `std`.
- `src/config.rs`: fixture-only threshold (`FixtureLimit`) and explicit classification rules (`ClassificationConfig`) for local tests, examples, generated files, and protected production sources.
- `src/walker.rs`: deterministic directory tree walker with fail-closed unreadable directory capture (`CoverageGap::UnreadableDirectory`).
- `src/evaluator.rs`: paired Control (`RawCountEvaluator`, plus naive directory-exclusion comparison) and Candidate (`ClassifiedEvaluator`) evaluators reporting per-directory counts, counted paths, excluded paths, ambiguous overlapping classifications, nested production-under-exclusion conflicts, and phase timings.
- `tests/layout_investigation.rs`: reproducible single-factor control, negative, regression, and post-failure control tests over temporary local directory trees.
- `LICENSE-APACHE` and `LICENSE-MIT`: preserved dual-license notices for transferred modules.

## Running

Standalone Rust fixture verification (pure `std`, offline, Rust Stable):

```sh
cargo +stable test --manifest-path fixtures/check-layout/Cargo.toml --offline
cargo +stable clippy --manifest-path fixtures/check-layout/Cargo.toml --all-targets --offline -- -D warnings
```

To print the raw observed comparison table and phase timing metrics:

```sh
cargo +stable test --manifest-path fixtures/check-layout/Cargo.toml --offline --test layout_investigation observed_comparison_summary -- --nocapture
```
