# Check Unused Dependency Evidence Investigation Fixture

Isolated evaluation fixture for issue `cubo-build/ruvek#65` ("Evaluate unused dependency evidence across Cargo features").

This directory is intentionally kept outside `crates/ruvek/src/` and outside the root `[workspace].members` list so production behavior, CLI commands, workspace dependencies, and defaults remain unchanged while the candidate design is evaluated.

## Contents

- `src/json.rs`: strict pure-`std` RFC 8259 JSON parser for `cargo metadata --format-version=1` and `cargo-machete --json`.
- `src/lockfile.rs`: pure-`std` `Cargo.lock` parser binding `(name, version, source) -> Option<checksum>` and detecting missing/malformed lockfiles.
- `src/identity.rs`: resolved package identity (`name`, `version`, `source`, `checksum`, `dep_kind`, `manifest_key`, `target_cfg`) and fail-closed `UnusedVerdict`.
- `src/metadata.rs`: offline `cargo metadata` resolver (non-mutating on missing/malformed lockfiles, applying ADR 0002 lessons without depending on ADR 0002 adoption).
- `src/machete.rs`: stable unused-dependency tool runner (`cargo-machete` default and `--with-metadata` modes, offline, JSON output).
- `src/oracle.rs`: independent feature-by-target offline build evaluator that removes one direct dependency at a time only in exclusive copies of the workspace while verifying the original workspace remains byte-for-byte unchanged.
- `src/synthetic.rs`: deterministic offline synthetic Cargo workspace with renamed, optional (example-only and lib feature-only), dev, build, genuinely unused, duplicate major versions, and unavailable-target dependencies.
- `tests/unused_investigation.rs`: reproducible control, negative, regression, post-failure control, and paired comparison tests.

## Running

Standalone Rust fixture verification (offline, Rust Stable):

```sh
cargo +stable test --manifest-path fixtures/check-unused/Cargo.toml --offline
cargo +stable clippy --manifest-path fixtures/check-unused/Cargo.toml --all-targets --offline -- -D warnings
```

To print the raw observed comparison table and timing/cost metrics:

```sh
cargo +stable test --manifest-path fixtures/check-unused/Cargo.toml --offline --test unused_investigation paired_comparison_cargo_machete_vs_feature_target_builds -- --nocapture
```
