# ADR 0012: Local Ranked Lookup vs. Exact Source Search Evaluation

- **Issue**: `cubo-build/ruvek#49`
- **Status**: **Deferred** (raw local latency, heap, and disk measurements were collected on prior commit `c0e981c2` across `13/13` fixture tests and `clippy --all-targets -- -D warnings` on macOS `26.6.2` `arm64` with `rustc 1.100.1`; hosted GitHub Actions CI (`Verify isolated fixtures`) automatically validates formatting, `clippy --all-targets --locked --offline -- -D warnings`, and all `18/18` fixture tests (`9` unit + `9` integration, including out-of-timer `LossyExactDrop` per-pair `0/30` exact `None` and `30/30` intent `Some(1)` checks plus negative tests) on `ubuntu-latest` and `windows-latest`; adoption into `crates/ruvek/src/project/search` remains deferred)
- **Scope**: Reproducible isolated offline fixture and decision record only; production code under `crates/ruvek/src/`, CLI commands, public API, root workspace dependencies, presets, and hosted CI workflow definitions are unchanged by this PR (`.github/workflows/ci.yml` on `main` automatically discovers and verifies locked standalone fixtures under `fixtures/*/Cargo.lock`).
- **Dependencies**: `cubo-build/ruvek#47` (`ruvek::project::symbols`)
- **Proposed integration point**: `crates/ruvek/src/project/search`

## Context

A richer local search index (tokenization, postings, BM25/TF-IDF ranking, and on-disk persistence) introduces build latency, memory footprint, disk usage, update cost, and staleness failure modes that stateless exact source search does not pay. Before committing to any production implementation under `crates/ruvek/src/project/search`, issue `cubo-build/ruvek#49` evaluates exact source search (control) against a local full-text ranking baseline (candidate) on identical snapshots, using Ruvek's revision-aware symbol index (`ruvek::project::symbols`, `cubo-build/ruvek#47`) as an independent ground-truth reference.

## Candidate Architecture (Isolated Fixture Only)

Production code under `crates/ruvek/src/` is untouched. The comparison lives in a standalone workspace crate at [`fixtures/project-search/`](../../fixtures/project-search/) outside the root `[workspace].members` list (`edition = "2024"`, `license = "Apache-2.0"`, `publish = false`, zero external runtime dependencies in `[dependencies]`, and `ruvek` with `features = ["check"]` in `[dev-dependencies]` solely for oracle cross-checking against `ruvek::project::symbols`):

- **Shared source text carrier (`src/source_text.rs`)**: Pure-`std` `SourceFile` wrapper holding relative path, full source text, and per-file typed cache (`index<T>`), with 2 inline unit tests (`exposes_path_and_text`, `a_nested_index_can_seed_the_cache`), preserving upstream `LICENSE-APACHE` and `LICENSE-MIT` notices verbatim.
- **Control — Stateless Exact Source Search (`src/exact.rs`)**: Discovers `.rs` files in deterministic relative-path order via `SourceFile`, matches exact identifier boundaries, ranks declaration lines (`fn`, `struct`, `enum`, `trait`, `type`, `const`, `static`, `mod`) ahead of call sites, uses `0` persisted disk bytes, and pays `0` index-update cost because it reads live files directly.
- **Candidate — Local Full-Text Ranked Index (`src/ranked.rs`)**: Builds a local BM25-style inverted index over Rust declarations and doc comments (`RankingVariant::FullLocalBm25`), persists a deterministic TSV index to a disposable index directory (`disk_bytes`), supports cold-start reload from disk (`open_cold`), workspace refresh (`update_from_workspace`), and two explicit freshness modes:
  - `StalenessMode::Unchecked`: serves persisted/in-memory postings without re-checking disk state, reproducing stale-hit errors after symbol removal or edits.
  - `StalenessMode::RevisionChecked`: recomputes the workspace content fingerprint and returns `RankedLookup::StaleIndex` instead of serving stale hits.
  - `RankingVariant::LossyExactDrop`: a controlled faster/smaller ablation that drops long exact snake_case identifiers and truncates postings, exercising the mandatory rejection rule for faster methods that lose required exact matches.
- **Balanced Alternating Paired Timing (`src/paired.rs`)**: Runs `DEFAULT_PAIRS = 5` alternating pairs (`ControlFirst` on odd pairs, `CandidateFirst` on even pairs) with overflow-safe percentage budget checks (`exceeds`), counter-set parity validation (`verify_counter_sets`), and exact observed counter verification (`verify_observed_pair_counters`, rejecting incomplete runs, equal shortfalls such as `29/30`, unexpected control intent matches, and non-zero stale rejections), plus 3 inline unit tests.
- **Heap Peak Allocator (`src/alloc_tracker.rs`)**: `TrackingAllocator` wrapping `std::alloc::System` to record `alloc_count`, `alloc_bytes`, and `peak_live_bytes` under `--test-threads=1`.
- **Decision Gate (`src/eval.rs`)**: Computes 1-indexed `first_relevant_rank`, counts stale hits for removed symbols and outdated declaration lines as errors, validates out-of-timer `LossyExactDrop` paired batches (`validate_lossy_pair_runs`, plus 4 inline unit tests), and enforces:
  1. `AdoptionDecision::RejectLostExactMatches` if any required exact match is lost (regardless of speed).
  2. `AdoptionDecision::RejectStaleHits` if any stale hit error occurs.
  3. `AdoptionDecision::DeferInsufficientEvidence` when controls pass on the synthetic sample without real-workspace scale proof.

## Fixture Inputs (Frozen Queries and Single-Factor Scenarios)

The synthetic crate `synth_nav` (`src/corpus.rs`) contains 5 Rust source files (`src/lib.rs`, `src/manifest.rs`, `src/revision.rs`, `src/external.rs`, `src/search_ops.rs`, `12` indexed declarations) and 12 frozen queries with independently expected locations cross-checked against `ruvek::project::symbols::index`:

| Query ID | Kind | Query Text | Expected Symbol | Expected Location | Exact Rank | `FullLocalBm25` Rank | `LossyExactDrop` Rank |
| --- | --- | --- | --- | --- | ---: | ---: | ---: |
| `Q01-exact-manifest` | `exact` | `parse_manifest_members` | `synth_nav::manifest::parse_manifest_members` | `src/manifest.rs:10` | `1` | `1` | missed |
| `Q02-exact-revision` | `exact` | `verify_revision_freshness` | `synth_nav::revision::verify_revision_freshness` | `src/revision.rs:10` | `1` | `1` | missed |
| `Q03-exact-digest` | `exact` | `compute_snapshot_digest` | `synth_nav::revision::compute_snapshot_digest` | `src/revision.rs:25` | `1` | `1` | missed |
| `Q04-exact-external` | `exact` | `reject_ambiguous_location` | `synth_nav::external::reject_ambiguous_location` | `src/external.rs:11` | `1` | `1` | missed |
| `Q05-exact-normalize` | `exact` | `normalize_module_path` | `synth_nav::manifest::normalize_module_path` | `src/manifest.rs:25` | `1` | `1` | missed |
| `Q06-exact-cfg-filter` | `exact` | `filter_active_symbols` | `synth_nav::search_ops::filter_active_symbols` | `src/search_ops.rs:10` | `1` | `1` | missed |
| `Q07-intent-members` | `intent` | `workspace package members cargo toml` | `synth_nav::manifest::parse_manifest_members` | `src/manifest.rs:10` | missed | `1` | `1` |
| `Q08-intent-stale` | `intent` | `detect stale snapshot fingerprint drift` | `synth_nav::revision::verify_revision_freshness` | `src/revision.rs:10` | missed | `1` | `1` |
| `Q09-intent-digest` | `intent` | `deterministic content hash snapshot` | `synth_nav::revision::compute_snapshot_digest` | `src/revision.rs:25` | missed | `1` | `1` |
| `Q10-intent-ambiguous` | `intent` | `ambiguous provider conflict location hint` | `synth_nav::external::reject_ambiguous_location` | `src/external.rs:11` | missed | `1` | `1` |
| `Q11-intent-relpath` | `intent` | `collapse dot segments relative module` | `synth_nav::manifest::normalize_module_path` | `src/manifest.rs:25` | missed | `1` | `1` |
| `Q12-intent-inactive-cfg` | `intent` | `exclude inactive conditional compilation items` | `synth_nav::search_ops::filter_active_symbols` | `src/search_ops.rs:10` | missed | `1` | `1` |

Single-factor scenarios verified in [`fixtures/project-search/tests/search_investigation.rs`](../../fixtures/project-search/tests/search_investigation.rs):

1. **Oracle parity (`control_frozen_locations_match_issue47_symbol_index`)**: Confirmed complete coverage in `ruvek::project::symbols::index` and exact `(path, line)` parity for all 12 frozen queries.
2. **Exact-name control (`control_exact_names_resolve_under_both_methods`)**: Confirmed `6/6` exact-name queries resolve at rank `1` under both `exact_search` and `FullLocalBm25`.
3. **Intent-query rank comparison (`single_factor_intent_queries_compare_first_relevant_rank`)**: Confirmed `exact_search` resolves `6/6` exact and `0/6` intent queries, while `FullLocalBm25` resolves `6/6` exact and `6/6` intent queries at rank `1`.
4. **Negative — symbol removal (`negative_removed_symbol_counts_stale_hits_as_errors_and_recovers_control`)**: Removed `compute_snapshot_digest`, confirmed issue #47 `query_fresh` returns `LookupStatus::Stale` and fresh oracle returns `NotFound`, confirmed stateless exact search produces `0` stale hits, counted the unchecked ranked index hit as `stale_hit_errors = 1` (`RejectStaleHits`), confirmed `RevisionChecked` withholds stale hits (`StaleIndex`) until updated, and restored clean control (`rank 1` at `src/revision.rs:25`).
5. **Regression — post-edit update (`regression_post_edit_update_cost_and_fresh_locations`)**: Shifted `verify_revision_freshness` (`10 -> 13`) and `compute_snapshot_digest` (`25 -> 28`), confirmed all 12 frozen queries against the fresh #47 symbol index, counted stale line-`10` and line-`25` hits as errors, cold-reopened (`open_cold`) the pre-edit persisted index and confirmed `RevisionChecked` refuses stale hits (`StaleIndex`) before update, repeated all 12 controls (exact + intent) after update at rank `1`, and restored all 12 clean baseline controls after `restore_clean()`.
6. **Regression — cold start (`regression_cold_start_reproduces_identical_results_and_measures_cost`)**: Dropped the in-memory index, reloaded from disk (`open_cold`), confirmed identical query summaries (`6/6` exact, `6/6` intent), and measured cold-start heap/latency cost.
7. **Regression — lossy exact-match rejection (`regression_rejects_faster_method_that_loses_required_exact_matches` + `validate_lossy_pair_runs` + `negative_lossy_pair_validation_rejects_partial_lower_rank_and_missed_intent`)**: Raw timing collection on `c0e981c2` confirmed `RankingVariant::LossyExactDrop` runs faster in memory (`68 µs` vs. `85 µs` median), recorded `0/6` exact hits (`6/6` intent hits) in the single-pass `lossy_summary` (`AdoptionDecision::RejectLostExactMatches`), and asserted fewer rank-`1` exact hits than control across the 5 timed pairs without checking per-pair candidate intents; `validate_lossy_pair_runs` (added in `fcafe837`) enforces out-of-timer per-pair validation of `0/30` exact hits (every exact query `None`) and `30/30` intent hits (every intent query `Some(1)`), with negative unit and integration tests rejecting partial exact hits, lower ranks (`Some(2)` on exact or intent), and missed intents (`29/30`), validated automatically by remote CI on `ubuntu-latest` and `windows-latest`.

## Raw Local Measurements (Measured Only)

Executed locally on prior commit `c0e981c2` on macOS `26.6.2` (`Build 25G83`, `arm64`, `12` logical CPUs) with `rustc 1.100.1` (`unoptimized + debuginfo` test build, `CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`, `--offline`, `--test-threads=1`, under `load1 = 4.71 / 12`, `kern.memorystatus_vm_pressure_level = 1`, `12,589,140 KiB` free disk):

### Index Lifecycle Cost (Build, Cold Reload, Single-Factor Updates)

| Operation | Docs | Latency (`µs`) | Persisted Disk (`bytes`) | Peak Live Heap (`bytes`) | Total Allocated (`bytes`) | Allocations | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `ExactSearch` (control, stateless) | — | `0` | `0` | `0` | `0` | `0` | No index build, disk state, or update step |
| `BUILD_FULL` (`FullLocalBm25`) | `12` | `1,140` | `2,707` | `40,327` | `100,482` | `1,317` | Clean baseline build + TSV persist |
| `BUILD_LOSSY` (`LossyExactDrop`) | `12` | `1,131` | `2,470` | `39,895` | `99,618` | `1,301` | Smaller/faster lossy index (rejected) |
| `COLD_OPEN_FULL` (`open_cold`) | `12` | `410` | `2,707` | `37,333` | `55,125` | `755` | Cold reload from persisted TSV |
| `UPDATE_EDIT` (from clean baseline) | `12` | `731` | `2,839` | `47,531` | `115,160` | `1,427` | `verify_revision_freshness` `10->13`, `digest` `25->28` |
| `UPDATE_REMOVE` (from clean baseline) | `11` | `597` | `2,476` | `37,912` | `93,330` | `1,220` | `stale_before_update = 1`; `verify_revision_freshness` stays at line `10` |

### Paired Alternating Query Latency & Heap Peak (12 Frozen Queries per Run, 5 Alternating Pairs)

Raw latency and heap figures in the table below come from the local measurement run on commit `c0e981c2`, where all 5 alternating `FullLocalBm25` pairs were validated strictly outside the timer (`60/60` queries executed per side, `30/30` exact hits at rank `1` on both sides, `0/30` control intent hits vs. `30/30` candidate intent hits at rank `1`, `0` stale rejections), while the 5 `LossyExactDrop` pairs on `c0e981c2` verified `60/60` queries per side and control `30/30` exact / `0/30` intent alongside `0/6` candidate exact hits in the separate single-pass summary, asserting only fewer candidate rank-`1` exact hits than control (`< 30`) without per-pair candidate intent assertions. Subsequent commits (`fcafe837` onward) enforce strict out-of-timer per-pair validation for `LossyExactDrop` via `validate_lossy_pair_runs` (`0/30` candidate exact `None` and `30/30` candidate intent `Some(1)`), executed automatically in remote CI (`Verify isolated fixtures` on `ubuntu-latest` and `windows-latest`) without re-collecting the raw macOS latency table:

| Paired Comparison (12 Queries) | Control Median (`µs`) | Candidate Median (`µs`) | Over Budget (`>5%`) | Raw Pairs `(pair, control_us, candidate_us)` | Control Peak Heap (`bytes`) | Candidate Peak Heap (`bytes`) | Verdict |
| --- | ---: | ---: | ---: | --- | ---: | ---: | --- |
| Exact disk-scan vs. `FullLocalBm25` (`RevisionChecked`) | `1,807` | `1,587` | `0/5` | `(1, 1946, 1742), (2, 1957, 1753), (3, 1807, 1587), (4, 1659, 1578), (5, 1634, 1408)` | `5,488` | `5,488` | `DeferInsufficientEvidence` |
| Exact in-memory vs. `FullLocalBm25` (warm in-memory) | `494` | `85` | `0/5` | `(1, 494, 85), (2, 493, 84), (3, 491, 86), (4, 495, 83), (5, 496, 91)` | `920` | `1,674` | `DeferInsufficientEvidence` |
| Exact in-memory vs. `LossyExactDrop` (warm in-memory) | `485` | `68` | `0/5` | `(1, 518, 81), (2, 485, 75), (3, 494, 68), (4, 479, 65), (5, 466, 66)` | `920` | `1,342` | **`RejectLostExactMatches`** (`0/6` exact hits in `c0e981c2` raw-measurement summary; `0/30` exact `None` and `30/30` intent `Some(1)` across 5 pairs validated automatically in remote CI) |

### Key Measured Observations

1. **Warm in-memory ranking is faster per 12-query batch (`85 µs` vs. `494 µs`)**, and resolves `6/6` intent queries at rank `1` where exact search finds `0/6`, while preserving `6/6` exact matches at rank `1`.
2. **Revision-checked disk verification erases most of the query-time speedup (`1,587 µs` vs. `1,807 µs`)** because re-scanning files to verify freshness dominates cost (`5,488` bytes peak heap on both sides), yet skipping freshness checks (`StalenessMode::Unchecked`) immediately causes stale-hit errors (`stale_before_update = 1`) on symbol removal and outdated line numbers after edits.
3. **Lifecycle overhead is non-zero**: `FullLocalBm25` pays `1,140 µs` / `40,327` bytes peak heap / `2,707` disk bytes to build, `410 µs` / `37,333` bytes to cold-open, and `597–731 µs` to refresh after edits or removals, whereas stateless exact search pays `0` build, disk, or update cost.
4. **Faster lossy ranking is rejected**: `LossyExactDrop` is faster (`68 µs` vs. `85 µs` warm, `2,470` vs. `2,707` disk bytes) but drops `6/6` exact symbol queries and is explicitly rejected (`RejectLostExactMatches`).

## Verification Environment, Commands, and Omissions

- **Raw measurement host (point-in-time table collection on `c0e981c2`)**: macOS `26.6.2` (`Build 25G83`, `arm64`, `12` logical CPUs), `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`, `rustfmt 1.11.0-stable (20ddd01716 2026-11-25)`, `clippy 0.1.100 (20ddd01716 2026-11-25)`
- **Local commands executed on prior commit `c0e981c2`** (prior to the 2027-01-02 remote-CI-only policy, under `CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0`, isolated disposable `CARGO_TARGET_DIR`, `--offline`, collecting the raw latency/heap/disk tables above):
  - `rustfmt +stable --edition 2024 --check $(find fixtures/project-search/src fixtures/project-search/tests -name '*.rs' | sort)` — **passed** (`0` diffs).
  - `cargo +stable test --manifest-path fixtures/project-search/Cargo.toml --offline -- --nocapture --test-threads=1` — **passed** (`5` unit + `8` integration = `13 passed; 0 failed`).
  - `cargo +stable clippy --manifest-path fixtures/project-search/Cargo.toml --all-targets --offline -- -D warnings` — **passed** (`0` warnings).
- **Local formatting check under 2027-01-02 remote-CI-only policy** (zero local Cargo builds/tests/clippy executed on macOS):
  - `rustfmt +stable --edition 2024 --check $(find fixtures/project-search/src fixtures/project-search/tests -name '*.rs' | sort)` — **passed** (`0` diffs).
- **Automated remote CI validation (`.github/workflows/ci.yml` -> `Verify isolated fixtures` on `ubuntu-latest` and `windows-latest`, `CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 RUSTDOCFLAGS="-D warnings"`)**:
  - `cargo +stable fmt --manifest-path fixtures/project-search/Cargo.toml --all -- --check` — **validated automatically** (`0` diffs).
  - `cargo +stable fetch --manifest-path fixtures/project-search/Cargo.toml --locked` — **validated automatically**.
  - `cargo +stable clippy --manifest-path fixtures/project-search/Cargo.toml --all-targets --locked --offline -- -D warnings` — **validated automatically** (`0` warnings).
  - `cargo +stable test --manifest-path fixtures/project-search/Cargo.toml --locked --offline -- --test-threads=1` — **validated automatically** (`9` unit + `9` integration = `18 passed; 0 failed`).

### Automated Remote CI Validation vs. Raw Measurement Collection

Root workspace steps in `.github/workflows/ci.yml` (`--workspace`) still target root `[workspace].members` (`crates/ruvek`), confirming production code, CLI, public API, and optional features remain unaffected. In addition, `.github/workflows/ci.yml` now includes a dedicated `Verify isolated fixtures` step on `ubuntu-latest` and `windows-latest` that automatically discovers `fixtures/*/Cargo.lock` and executes `cargo fmt --check`, `cargo clippy --all-targets --locked --offline -- -D warnings`, and `cargo test --locked --offline -- --test-threads=1` against `fixtures/project-search/Cargo.toml`. Consequently, all `18/18` functional, staleness, and `LossyExactDrop` per-pair assertions (`0/30` exact `None`, `30/30` intent `Some(1)`, plus negative tests) are enforced automatically in hosted CI across Linux and Windows, whereas the raw microsecond latency, heap allocation, and persisted disk byte figures in `Raw Local Measurements` remain point-in-time observations captured with `--nocapture` on macOS `arm64` at commit `c0e981c2`.

### Explicit Limits and Skipped Coverage

1. **Small synthetic corpus only**: `synth_nav` has 5 source files (`12` declarations) and 12 frozen queries in an unoptimized debug test build; it does not measure indexing cost, memory scaling, or ranking quality on large real-world workspaces.
2. **Single-host raw timing/heap tables (macOS `arm64` only)**: Although remote CI (`Verify isolated fixtures`) automatically validates fixture formatting, Clippy (`-D warnings`), and all `18/18` functional/regression tests on `ubuntu-latest` and `windows-latest`, the raw latency and heap figures in the measurement tables above were collected on a single macOS `arm64` host at commit `c0e981c2` rather than benchmarked across Linux and Windows runners.
3. **No incremental per-file delta update**: `RankedIndex::update_from_workspace` re-indexes the synthetic workspace as a whole; per-file incremental posting updates and file-watcher integration are unimplemented.
4. **No release-profile or dedicated benchmark window**: Timings were collected in a debug test binary on a shared host (`load1 = 4.71 / 12`) without a dedicated benchmark reservation window.
5. **No production integration**: Wiring into `crates/ruvek/src/project/search`, CLI subcommands, and facade APIs is intentionally excluded from this investigation.

## Decision

**Defer adoption.**

The isolated fixture confirms that a local BM25-style ranked index can answer multi-term intent queries at rank `1` while preserving `6/6` exact symbol matches, and demonstrates why any faster lossy variant that drops required exact matches (`LossyExactDrop`, `68 µs` vs. `85 µs`) or serves unchecked stale hits after edits/removals must be rejected. However, revision-checked freshness verification removes most query-time speedup on small inputs (`1,587 µs` vs. `1,807 µs`) while adding build, disk, cold-open, and update overhead. Production adoption into `crates/ruvek/src/project/search` is therefore **deferred** until real-workspace scale measurements, per-file incremental update design, and production integration benchmarks across target platforms justify the added complexity.
