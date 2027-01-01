# Check Baseline Comparison Fixture

Isolated evaluation fixture for issue `cubo-build/ruvek#8` ("Compare findings against a trusted Git base by occurrence").

This directory is intentionally kept outside `crates/ruvek/src/` and outside the workspace `[workspace].members` list so production behavior and workspace build targets remain unchanged while the candidate design is evaluated.

## Contents

- `src/baseline/` and `src/new_since/`: occurrence comparison and protected-base ratchet modules adapted to a minimal Rust Stable boundary (`std`, `proc-macro2`, `syn`).
- `src/report_bridge.rs`: compatibility bridge mapping versioned check report schema v1 records (`schema_version = 1`, `outcome`, `complete`, `coverage`, `diagnostics`, `location`, `excerpt`) onto protected-base policy evaluation and occurrence matching.
- `tests/baseline.rs` and `tests/baseline/evaluation.rs`: baseline store, format, and ratchet integrity tests.
- `tests/comparison_controls.rs`: reproducible control, negative, and regression tests covering verified renames, remove+add flat-count swaps, multiplicity, head-only policy weakening with moved duplicates, ambiguous mappings, missing bases, and deletions.
- `git-diff/run_scenarios.sh` and `git-diff/observed-outcomes.md`: reproducible minimal Git diff harness executing real `git diff --find-renames BASE HEAD` across all seven scenarios.
- `LICENSE-APACHE` and `LICENSE-MIT`: preserved dual-license notices for the ported fixture modules.

## Running

Lightweight Git diff verification (no Rust build required):

```sh
sh fixtures/check-baseline/git-diff/run_scenarios.sh
```

Rust fixture verification (standalone workspace, when local builds are permitted):

```sh
cargo +stable test --manifest-path fixtures/check-baseline/Cargo.toml
cargo +stable clippy --manifest-path fixtures/check-baseline/Cargo.toml --all-targets -- -D warnings
```
