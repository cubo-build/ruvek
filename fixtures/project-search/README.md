# Project Search Investigation Fixture (`cubo-build/ruvek#49`)

Isolated offline fixture comparing exact source search (control) with a local
full-text ranked lookup baseline (candidate) on identical synthetic Rust
snapshots, cross-checked against Ruvek's revision-aware symbol index
(`ruvek::project::symbols`, `cubo-build/ruvek#47`).

Production code under `crates/ruvek/src/`, CLI commands, public API, root
workspace dependencies, presets, and CI workflows are untouched.

## What This Fixture Measures

- **First relevant rank** (1-indexed position of the expected declaration, or missed)
  on frozen exact-name and intent queries.
- **Latency** (microseconds) using balanced alternating paired execution
  (control-first on odd pairs, candidate-first on even pairs).
- **Peak memory** (`peak_live_bytes`, `alloc_bytes`, `alloc_count`) via a
  `std::alloc::System` tracking allocator (`--test-threads=1`).
- **Disk footprint** (persisted index bytes on disk vs. `0` for stateless exact scan).
- **Update cost** (latency, heap peak, and disk size after source edit or symbol removal).
- **Staleness & regression controls**:
  - Removed symbols counted as stale-hit errors when an unchecked index serves them.
  - Revision-checked index withholds stale hits until updated.
  - Post-edit updates reflect shifted declaration lines.
  - Cold-start reload reproduces warm results and measures reload cost.
  - Faster lossy ranking variants that drop required exact matches are rejected.

## Running Locally

```sh
cargo +stable test --manifest-path fixtures/project-search/Cargo.toml -- --nocapture --test-threads=1
```
