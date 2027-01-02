# ADR 0012: Local Ranked Lookup vs. Exact Source Search Evaluation

- **Issue**: `cubo-build/ruvek#49`
- **Status**: **Deferred** (isolated offline fixture and decision record prepared on macOS `26.6.2` `arm64` with `rustc 1.100.1`; local `cargo test` and `cargo clippy` execution is **deferred** pending host resource headroom under the active Cargo pause, and production adoption into `crates/ruvek/src/project/search` remains deferred pending verified local execution, real-workspace scale measurements, and Linux/Windows CI evidence)
- **Scope**: Reproducible isolated offline fixture and decision record only; production code under `crates/ruvek/src/`, CLI commands, public API, root workspace dependencies, presets, and CI workflows are unchanged.
- **Dependencies**: `cubo-build/ruvek#47` (`ruvek::project::symbols`)
- **Proposed integration point**: `crates/ruvek/src/project/search`

## Context

A richer local search index (tokenization, postings, BM25/TF-IDF ranking, and on-disk persistence) introduces build latency, memory footprint, disk usage, update cost, and staleness failure modes that stateless exact source search does not pay. Before committing to any production implementation under `crates/ruvek/src/project/search`, issue `cubo-build/ruvek#49` defines an isolated comparison between exact source search (control) and a local full-text ranking baseline (candidate) on identical snapshots, using Ruvek's revision-aware symbol index (`ruvek::project::symbols`, `cubo-build/ruvek#47`) as an independent ground-truth reference.

## Candidate Architecture (Isolated Fixture Only)

Production code under `crates/ruvek/src/` is untouched. The comparison lives in a standalone workspace crate at [`fixtures/project-search/`](../../fixtures/project-search/) outside the root `[workspace].members` list (`edition = "2024"`, `publish = false`, zero external runtime dependencies in `[dependencies]`, and `ruvek` with `features = ["check"]` in `[dev-dependencies]` solely for oracle cross-checking against `ruvek::project::symbols`):

- **Shared source text carrier (`src/source_text.rs`)**: Pure-`std` `SourceFile` wrapper holding relative path, full source text, and per-file typed cache (`index<T>`), with 2 inline unit tests (`exposes_path_and_text`, `a_nested_index_can_seed_the_cache`).
- **Control — Stateless Exact Source Search (`src/exact.rs`)**: Discovers `.rs` files in deterministic relative-path order via `SourceFile`, matches exact identifier boundaries, ranks declaration lines (`fn`, `struct`, `enum`, `trait`, `type`, `const`, `static`, `mod`) ahead of call sites, uses `0` persisted disk bytes, and pays `0` index-update cost because it reads live files directly.
- **Candidate — Local Full-Text Ranked Index (`src/ranked.rs`)**: Builds a local BM25-style inverted index over Rust declarations and doc comments (`RankingVariant::FullLocalBm25`), persists a deterministic TSV index to a disposable index directory (`disk_bytes`), supports cold-start reload from disk (`open_cold`), incremental workspace refresh (`update_from_workspace`), and two explicit freshness modes:
  - `StalenessMode::Unchecked`: serves persisted/in-memory postings without re-checking disk state, reproducing stale-hit errors after symbol removal or edits.
  - `StalenessMode::RevisionChecked`: recomputes the workspace content fingerprint and returns `RankedLookup::StaleIndex` instead of serving stale hits.
  - `RankingVariant::LossyExactDrop`: a controlled faster/smaller ablation that drops long exact snake_case identifiers and truncates postings, exercising the mandatory rejection rule for faster methods that lose required exact matches.
- **Balanced Alternating Paired Timing (`src/paired.rs`)**: Runs `DEFAULT_PAIRS = 5` alternating pairs (`ControlFirst` on odd pairs, `CandidateFirst` on even pairs) with overflow-safe percentage budget checks (`exceeds`), counter-set parity validation (`verify_counter_sets`), and observed paired counter verification (`verify_observed_pair_counters`, rejecting incomplete zero-count runs, parity mismatches, and non-zero stale rejections), plus 3 inline unit tests (`pairs_alternate_and_report_a_regression`, `exceeds_is_inclusive_at_exact_budget`, `counter_set_mismatch_and_incomplete_samples_fail_closed`).
- **Heap Peak Allocator (`src/alloc_tracker.rs`)**: `TrackingAllocator` wrapping `std::alloc::System` to record `alloc_count`, `alloc_bytes`, and `peak_live_bytes` under `--test-threads=1`.
- **Decision Gate (`src/eval.rs`)**: Computes 1-indexed `first_relevant_rank`, counts stale hits for removed symbols and outdated declaration lines as errors, and enforces:
  1. `AdoptionDecision::RejectLostExactMatches` if any required exact match is lost (regardless of speed).
  2. `AdoptionDecision::RejectStaleHits` if any stale hit error occurs.
  3. `AdoptionDecision::DeferInsufficientEvidence` when controls pass on the synthetic sample without real-workspace scale proof.

## Fixture Inputs (Frozen Queries and Single-Factor Scenarios)

The synthetic crate `synth_nav` (`src/corpus.rs`) contains 5 Rust source files (`src/lib.rs`, `src/manifest.rs`, `src/revision.rs`, `src/external.rs`, `src/search_ops.rs`) and 12 frozen queries with independently expected locations cross-checked against `ruvek::project::symbols::index`:

| Query ID | Kind | Query Text | Expected Symbol | Expected Location |
| --- | --- | --- | --- | --- |
| `Q01-exact-manifest` | `exact` | `parse_manifest_members` | `synth_nav::manifest::parse_manifest_members` | `src/manifest.rs:10` |
| `Q02-exact-revision` | `exact` | `verify_revision_freshness` | `synth_nav::revision::verify_revision_freshness` | `src/revision.rs:10` |
| `Q03-exact-digest` | `exact` | `compute_snapshot_digest` | `synth_nav::revision::compute_snapshot_digest` | `src/revision.rs:25` |
| `Q04-exact-external` | `exact` | `reject_ambiguous_location` | `synth_nav::external::reject_ambiguous_location` | `src/external.rs:11` |
| `Q05-exact-normalize` | `exact` | `normalize_module_path` | `synth_nav::manifest::normalize_module_path` | `src/manifest.rs:25` |
| `Q06-exact-cfg-filter` | `exact` | `filter_active_symbols` | `synth_nav::search_ops::filter_active_symbols` | `src/search_ops.rs:10` |
| `Q07-intent-members` | `intent` | `workspace package members cargo toml` | `synth_nav::manifest::parse_manifest_members` | `src/manifest.rs:10` |
| `Q08-intent-stale` | `intent` | `detect stale snapshot fingerprint drift` | `synth_nav::revision::verify_revision_freshness` | `src/revision.rs:10` |
| `Q09-intent-digest` | `intent` | `deterministic content hash snapshot` | `synth_nav::revision::compute_snapshot_digest` | `src/revision.rs:25` |
| `Q10-intent-ambiguous` | `intent` | `ambiguous provider conflict location hint` | `synth_nav::external::reject_ambiguous_location` | `src/external.rs:11` |
| `Q11-intent-relpath` | `intent` | `collapse dot segments relative module` | `synth_nav::manifest::normalize_module_path` | `src/manifest.rs:25` |
| `Q12-intent-inactive-cfg` | `intent` | `exclude inactive conditional compilation items` | `synth_nav::search_ops::filter_active_symbols` | `src/search_ops.rs:10` |

Single-factor scenarios encoded in [`fixtures/project-search/tests/search_investigation.rs`](../../fixtures/project-search/tests/search_investigation.rs):

1. **Oracle parity (`control_frozen_locations_match_issue47_symbol_index`)**: Verifies complete coverage in `ruvek::project::symbols::index` and exact `(path, line)` parity for all 12 frozen queries.
2. **Exact-name control (`control_exact_names_resolve_under_both_methods`)**: Verifies all 6 exact-name queries resolve at rank `1` under both `exact_search` and `FullLocalBm25`.
3. **Intent-query rank comparison (`single_factor_intent_queries_compare_first_relevant_rank`)**: Compares first relevant rank across all 6 intent queries while holding the snapshot constant.
4. **Negative — symbol removal (`negative_removed_symbol_counts_stale_hits_as_errors_and_recovers_control`)**: Removes `compute_snapshot_digest`, verifies issue #47 `query_fresh` returns `LookupStatus::Stale`, confirms stateless exact search produces `0` stale hits, counts the unchecked ranked index hit as `stale_hit_errors = 1` (`RejectStaleHits`), verifies `RevisionChecked` withholds stale hits until updated, and restores clean control.
5. **Regression — post-edit update (`regression_post_edit_update_cost_and_fresh_locations`)**: Shifts `verify_revision_freshness` from line `10` to line `13` and `compute_snapshot_digest` from line `25` to line `28`, confirms all 12 frozen queries against the fresh issue #47 symbol index, counts stale line-`10` and line-`25` hits as errors, cold-reopens the pre-edit persisted index and verifies `RevisionChecked` refuses stale hits (`StaleIndex`) before update, measures update latency/memory/disk, repeats all 12 controls (exact + intent) after update, and restores clean control across all 12 queries.
6. **Regression — cold start (`regression_cold_start_reproduces_identical_results_and_measures_cost`)**: Drops the in-memory index, reloads from disk (`open_cold`), verifies identical query summaries, and measures cold-start heap/latency cost.
7. **Regression — lossy exact-match rejection (`regression_rejects_faster_method_that_loses_required_exact_matches`)**: Exercises `RankingVariant::LossyExactDrop` and asserts `AdoptionDecision::RejectLostExactMatches`.
8. **Raw paired summary (`observed_paired_comparison_summary`)**: Verifies observed results and counters on both sides of every pair without discarding `StaleIndex` or accepting incomplete samples, resets to a clean baseline before each single-factor update (`UPDATE_EDIT` and `UPDATE_REMOVE`), and emits raw build, cold-open, edit-update, removal-update, per-query rank, heap peak, disk byte, and 5-pair alternating latency tables.

## Verification Environment, Observed Checks, and Omissions

- **Platform**: macOS `26.6.2` (`Build 25G83`, `arm64`, `12` logical CPUs)
- **Toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`, `rustfmt 1.11.0-stable (20ddd01716 2026-11-25)`, `clippy 0.1.100 (20ddd01716 2026-11-25)`
- **Commands executed**:
  - `rustfmt +stable --edition 2024 --check $(find fixtures/project-search/src fixtures/project-search/tests -name '*.rs' | sort)` — **passed** (`0` formatting diffs).
  - `cargo +stable test --manifest-path fixtures/project-search/Cargo.toml --offline -- --nocapture --test-threads=1` — **deferred** (not executed locally).
  - `cargo +stable clippy --manifest-path fixtures/project-search/Cargo.toml --all-targets --offline -- -D warnings` — **deferred** (not executed locally).

### Observed Host Headroom Prechecks (Reason for Deferred Local Cargo Validation)

All prechecks under the local Cargo lock failed the mandatory resource gate (`>= 8 GiB` free on `/System/Volumes/Data`, `kern.memorystatus_vm_pressure_level == 1`, `load1 < 12` logical CPUs, no active measurement window) while the host Cargo pause was active:

| Precheck | Round | Free Disk (`/System/Volumes/Data`) | Memory Pressure | 1-min Load (`NCPU=12`) | Window Lock | Action |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| 1 | Initial | `7,572,892 KiB` (`~7.22 GiB`) | `2` | `20.87` | absent | Cargo deferred |
| 2 | Initial | `8,452,488 KiB` (`~8.06 GiB`) | `2` | `12.83` | absent | Cargo deferred |
| 3 | Initial | `7,569,600 KiB` (`~7.22 GiB`) | `2` | `17.05` | absent | Cargo deferred |
| 4 | Initial | `4,196,264 KiB` (`~4.00 GiB`) | `1` | `12.20` | absent | Cargo deferred |
| 5 | Round 1 | `17,678,604 KiB` (`~16.86 GiB`) | `2` | `18.02` | absent | Cargo deferred |
| 6 | Round 1 | `15,324,304 KiB` (`~14.61 GiB`) | `2` | `19.53` | absent | Cargo deferred |
| 7 | Round 1 | `11,951,096 KiB` (`~11.40 GiB`) | `2` | `18.92` | absent | Cargo deferred |

Because no Cargo build was started, raw runtime metrics (per-query latency, heap peak bytes, persisted disk bytes, and update/cold-start timings) are intentionally omitted rather than estimated.

### Separation Between Root CI and Excluded Fixture Proof

Repository CI runs only against root `[workspace].members` (`crates/ruvek`). Because `fixtures/project-search/` is an isolated standalone `[workspace]` crate outside root `[workspace].members`, green root CI proves only that production code, CLI, public API, and root workspace checks remain unaffected; it does **not** execute `fixtures/project-search/` tests or Clippy. Fixture execution proof depends strictly on the local `cargo +stable test` and `cargo +stable clippy` commands listed above.

### Explicit Limits and Skipped Coverage

1. **Deferred local Cargo execution**: Both `cargo test` (including `observed_paired_comparison_summary`) and `cargo clippy --all-targets -- -D warnings` remain unexecuted locally due to host resource headroom constraints; raw timing, heap peak, disk byte, and update-cost tables must be populated once executed on an uncontended host.
2. **Small synthetic corpus only**: `synth_nav` has 5 source files and 12 frozen queries; it does not measure indexing cost, memory growth, or ranking quality on large multi-crate workspaces.
3. **No cross-platform CI execution**: `fixtures/project-search/` is intentionally excluded from root `[workspace].members`, so Linux and Windows execution is not covered by repository CI.
4. **No incremental single-file delta update**: `RankedIndex::update_from_workspace` re-indexes the synthetic workspace as a whole; per-file incremental posting updates and file-watcher integration are unimplemented.
5. **No production integration**: Wiring into `crates/ruvek/src/project/search`, CLI subcommands, and facade APIs is intentionally excluded from this investigation.

## Decision

**Defer adoption.**

Any local ranked lookup candidate that loses required exact symbol matches or serves stale hits after edits/removals must be rejected regardless of query latency. Even for a revision-checked full-text baseline that preserves exact matches on the synthetic fixture, production adoption into `crates/ruvek/src/project/search` is **deferred** because local Cargo test/measurement execution is pending host headroom and real-workspace scale, incremental update cost, and navigation benefit remain unproven.
