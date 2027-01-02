# CI Package Inventory Completeness Investigation Fixture

Isolated offline evaluation fixture for issue `cubo-build/ruvek#69` ("Evaluate local package inventory completeness").

This directory is intentionally kept outside `crates/ruvek/src/` and outside the root `[workspace].members` list so production behavior, CLI commands, workspace dependencies, presets, and CI workflows remain unchanged while the candidate design is evaluated.

## Contents

- `src/json.rs`: strict pure-`std` RFC 8259 JSON parser and deterministic serializer.
- `src/lockfile.rs`: pure-`std` `Cargo.lock` parser extracting `(name, version, source)` checksums with fail-closed missing and malformed lockfile detection.
- `src/metadata.rs`: non-mutating offline `cargo metadata --format-version=1 --offline --locked --filter-platform <target>` resolver capturing resolved package identities, `normal`/`build`/`dev` dependency edges, enabled features, licenses, and notice files.
- `src/inventory.rs`: component inventory, license/notice inventory, provenance classification (`UnsignedLocal`, `VerifiedExternalReceipt`, `MissingOrInvalid`), and disposable-copy mutation helpers.
- `src/evaluator.rs`: paired control (`NameOnlyControl`) and candidate (`PackageInventoryCandidate`) evaluators with separate phase timings and deterministic counters.
- `src/synthetic.rs`: deterministic offline vendored synthetic Cargo workspace generator with target-specific, feature-gated, transitive, build-time, and development-only dependencies.
- `tests/package_investigation.rs`: reproducible single-factor control, negative, and regression tests.

## Running

Standalone Rust fixture verification (offline, Rust Stable, zero external dependencies):

```sh
cargo +stable test --manifest-path fixtures/ci-package/Cargo.toml --locked --offline
cargo +stable clippy --manifest-path fixtures/ci-package/Cargo.toml --all-targets --locked --offline -- -D warnings
```

To print the raw paired comparison table and phase-timing breakdown:

```sh
cargo +stable test --manifest-path fixtures/ci-package/Cargo.toml --locked --offline --test package_investigation observed_paired_comparison_summary -- --nocapture
```
