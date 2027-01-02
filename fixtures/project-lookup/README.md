# Project Lookup Lifetime Investigation Fixture

Isolated evaluation fixture for issue `cubo-build/ruvek#79` ("Compare incremental query lifetimes on stable Rust").

This directory is intentionally kept outside `crates/ruvek/src/` and outside the root `[workspace].members` list so production behavior, CLI commands, public API, workspace dependencies, presets, and CI workflows remain unchanged while incremental query lifetimes are evaluated on identical known-answer inputs.

No persistent service is installed and no external tools are installed. `rust-analyzer` is probed read-only inside the official stable Rust toolchain and explicitly recorded as `Unsupported` when absent.

## Contents

- `src/source_text.rs`: mechanically transferred pure-`std` module from the W01 source-text slice (`LICENSE-APACHE` and `LICENSE-MIT` preserved alongside, including its 2 built-in unit tests).
- `src/disk_cache.rs`: deterministic, revision-bound workspace fingerprinter and atomic, checksummed disk index cache with fail-closed validation and crash-recovery helpers.
- `src/protocol.rs`: pure-`std` line-delimited IPC protocol between the harness and the `lookup_worker` subprocess.
- `src/probe.rs`: read-only official stable `rust-analyzer` availability probe (never installs or falls back to nightly).
- `src/stats.rs`: pure-`std` cold/warm sample separator and paired interleaved comparison rejecting gains within baseline variation.
- `src/runner.rs`: harnesses for `FreshProcess` (control), `DiskBackedProcess`, `InMemoryProcess` (RAII-scoped child process), and `RustAnalyzer` (explicit availability probe).
- `src/bin/lookup_worker.rs`: short-lived subprocess executing symbol lookup over `ruvek::project::symbols` in `fresh`, `disk`, or `memory` mode.
- `tests/lookup_investigation.rs`: control (before/after edit), negative (branch switch removing declaration), regression (interrupted update / restart replaying original snapshot), and paired cold/warm comparison tests.

## Running (Remote CI / Standalone Stable Rust)

```sh
cargo +stable test --manifest-path fixtures/project-lookup/Cargo.toml --locked --offline -- --nocapture --test-threads=1
cargo +stable clippy --manifest-path fixtures/project-lookup/Cargo.toml --all-targets --locked --offline -- -D warnings
```
