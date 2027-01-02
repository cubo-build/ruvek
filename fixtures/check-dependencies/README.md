# Check Dependency Capabilities Investigation Fixture

Isolated evaluation fixture for issue `cubo-build/ruvek#14` ("Audit dependency capabilities by resolved package identity").

This directory is intentionally kept outside `crates/ruvek/src/` and outside the root `[workspace].members` list so production behavior, CLI commands, workspace dependencies, and defaults remain unchanged while the candidate design is evaluated.

## Contents

- `src/capabilities/`: static Rust capability scanner (`Environment`, `Ffi`, `Filesystem`, `Network`, `Process`, `Unsafe`, `BuildScript`, `ProcMacro`) using `syn` AST traversal and `use`-alias resolution.
- `src/uses.rs`: `syn::UseTree` leaf expander.
- `src/json.rs`: strict pure-`std` RFC 8259 JSON parser for `cargo metadata --format-version=1` output.
- `src/lockfile.rs`: pure-`std` `Cargo.lock` reader extracting `(name, version, source)` checksums and missing/malformed lockfile diagnostics.
- `src/metadata.rs`: offline `cargo metadata` runner resolving workspace members, `normal`/`build`/`dev` dependency edges, enabled features, and lockfile checksum bindings.
- `src/identity.rs`: resolved package identity (`name`, `version`, `source`, `checksum`, `enabled_features`) and policy-bound cache key with fail-closed cache eligibility.
- `src/scanner.rs`: side-by-side control (`NameOnlyScanner`) and candidate (`IdentityScanner`) evaluators with cold-vs-warm cache metrics and dependency-path reporting.
- `tests/dependency_investigation.rs`: reproducible control, negative, and regression tests over local synthetic Cargo packages.
- `LICENSE-APACHE` and `LICENSE-MIT`: preserved dual-license notices for transferred modules.

## Running

Standalone Rust fixture verification (offline, Rust Stable):

```sh
cargo +stable test --manifest-path fixtures/check-dependencies/Cargo.toml --offline
cargo +stable clippy --manifest-path fixtures/check-dependencies/Cargo.toml --all-targets --offline -- -D warnings
```

To print the raw observed comparison table and timing/parse metrics:

```sh
cargo +stable test --manifest-path fixtures/check-dependencies/Cargo.toml --offline --test dependency_investigation observed_comparison_summary -- --nocapture
```
