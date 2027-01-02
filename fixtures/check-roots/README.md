# Check Overlapping Source Roots Investigation Fixture

Isolated evaluation fixture for issue `cubo-build/ruvek#98` ("Measure repeated traversal of overlapping source roots").

This directory is intentionally kept outside `crates/ruvek/src/` and outside the root `[workspace].members` list so production behavior, CLI commands, workspace dependencies, and defaults remain unchanged while the baseline and candidate accounting strategies are measured and compared.

## Contents

- `src/glob.rs`, `src/glob/class.rs`, `src/source_text.rs`: mechanically transferred pure-`std` modules from the W01 source slice (`LICENSE-APACHE` and `LICENSE-MIT` preserved alongside).
- `src/ignore.rs`: `.gitignore` layer loader and matcher built on `crate::glob::Glob`.
- `src/alloc_tracker.rs`: thread-safe counting allocator wrapper around `std::alloc::System` for recording allocation counts, allocated bytes, and peak live byte deltas.
- `src/report.rs`: schema-v1 compatible check report model and text/JSON renderer for exact output comparison across strategies, input orders, and `ruvek::check::check_roots`.
- `src/accounting.rs`: side-by-side per-root activity accounting strategies:
  - `Strategy::Baseline`: current `sources.rs` behavior (`reachable_has_activity` per requested root before deduplicating empty diagnostics).
  - `Strategy::CanonicalOnce`: evaluates `reachable_has_activity` at most once per canonical root via the existing `root_labels` map.
  - `Strategy::SubtreeMemo`: evaluates each canonical root once using a scan-local, iterative, cycle-safe Tarjan SCC memoization over retained `child_dirs` edges.
- `src/discovery.rs`: instrumented root discovery and single-pass `syn::parse_file` harness separating physical discovery, per-root accounting, and file scanning with injectable `FsOps`.
- `tests/roots_investigation.rs`: deterministic wide/deep tree benchmarks, repetition/alias scaling, overlapping/disjoint/nested-git/exclusion/failure/cycle controls, and text/JSON equality checks against `ruvek::check::check_roots`.

## Running

Standalone Rust fixture verification (offline, Rust Stable):

```sh
cargo +stable test --manifest-path fixtures/check-roots/Cargo.toml --offline -- --test-threads=1
cargo +stable clippy --manifest-path fixtures/check-roots/Cargo.toml --all-targets --offline -- -D warnings
```

To print the raw observed paired comparison tables:

```sh
cargo +stable test --manifest-path fixtures/check-roots/Cargo.toml --offline --test roots_investigation observed_comparison_summary -- --nocapture --test-threads=1
```
