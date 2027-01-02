# Check Public Rust Surface Manifest Investigation Fixture

Isolated evaluation fixture for issue `cubo-build/ruvek#15` ("Compare stable public Rust surface manifests").

This directory is intentionally kept outside `crates/ruvek/src/` and outside the root `[workspace].members` list so production behavior, CLI commands, workspace dependencies, presets, and CI workflows remain unchanged while the candidate design is evaluated.

## Contents

- `src/uses.rs`: `syn::UseTree` leaf expander for public re-export and import analysis.
- `src/surface.rs`: public declaration classifier (`Export`) and item walker.
- `src/cfg.rs`: explicit feature-set `#[cfg(...)]` evaluator (`feature`, `all`, `any`, `not`, `test`) with fail-closed `Unsupported` reporting.
- `src/leaks.rs`: public signature external dependency type leak detector with source locations.
- `src/manifest.rs`: side-by-side control (`CountOnlySurface`) and candidate (`StableSurfaceManifest`) builders and diff evaluators, including located deltas, coverage gaps for generated/ambiguous exports, method receiver signatures, and explicit `SemanticCompatibility::NotInferred` guard.
- `src/oracle.rs`: offline downstream consumer compiler oracle invoking `cargo +stable check --offline` against before/after crate revisions under explicit feature sets.
- `tests/surface_investigation.rs`: paired single-factor control, negative, regression, receiver-change (direct call and function-pointer coercion), semantic-miss, and post-failure control tests.
- `LICENSE-APACHE` and `LICENSE-MIT`: preserved dual-license notices for transferred modules.

## Running

Standalone Rust fixture verification (offline, Rust Stable):

```sh
cargo +stable test --manifest-path fixtures/check-surface/Cargo.toml --locked --offline
cargo +stable clippy --manifest-path fixtures/check-surface/Cargo.toml --all-targets --locked --offline -- -D warnings
```

To print the raw observed comparison table, phase timings, and separate false-positive/miss tallies:

```sh
cargo +stable test --manifest-path fixtures/check-surface/Cargo.toml --locked --offline --test surface_investigation observed_comparison_summary -- --nocapture
```
