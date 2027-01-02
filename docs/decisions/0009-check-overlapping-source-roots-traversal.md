# ADR 0009: Repeated Traversal of Overlapping Source Roots

- **Issue**: `cubo-build/ruvek#98`
- **Status**: **Deferred** (paired baseline vs. two candidates verified across `10/10` local synthetic fixture tests on macOS `arm64` with Rust Stable `1.100.1`; adoption into `crates/ruvek/src/check/sources.rs` is deferred until release-profile measurements on an uncontended host, real-workspace overlapping-root distributions, single-root gating for memoization, and Linux/Windows CI execution are verified)
- **Scope**: Reproducible isolated fixture and decision record only; production code under `crates/ruvek/src/`, CLI commands, public API, root workspace dependencies, defaults, and CI workflows are unchanged.
- **Proposed integration point**: `crates/ruvek/src/check/sources.rs`

## Context

`crates/ruvek/src/check/sources.rs` (introduced in PR `#92`, inspected at `051c78d7` and `origin/main` `34a38f91` / `0d9e16a`) deduplicates physical directory walks (`visited_dirs`) and discovered Rust files (`files`) across requested roots, so repeated roots and path aliases do not trigger repeated physical reads or parses. However, per-root empty-input accounting iterates over every requested valid root (`for valid_root in &valid_roots`) and invokes `reachable_has_activity(&valid_root.canonical, &dir_nodes)` before checking `reported_empty.insert(...)`. With `R` repetitions/aliases and `D` retained empty directories, this traversal performs `O(R × D)` node/edge visits (`O(R × D × log D)` tree operations over `BTreeMap`/`BTreeSet`), and with `K` distinct overlapping nested roots it performs `O(K × D)` visits.

Issue `cubo-build/ruvek#98` requires measuring the baseline and two candidates on identical deterministic synthetic trees before changing production code:
1. **Candidate 1 (`CanonicalOnce`)**: evaluate `reachable_has_activity` once per canonical root using the existing `root_labels` map.
2. **Candidate 2 (`SubtreeMemo`)**: evaluate once per canonical root using a scan-local, cycle-safe subtree activity cache over retained `child_dirs` edges.

## Candidate Architecture (Isolated Fixture Only)

Production code under `crates/ruvek/src/` is untouched. The investigation lives in a standalone crate at [`fixtures/check-roots/`](../../fixtures/check-roots/) outside the root `[workspace].members` list, using Rust Stable (`edition = "2024"`), `proc-macro2 1.0.113` (`span-locations`), and `syn 3.0.15` (with `ruvek` as a `dev-dependency` solely to verify byte-for-byte text and JSON report equality against `ruvek::check::check_roots` on real-filesystem cases):

- **Physical discovery & single-pass scan (`src/discovery.rs`)**: mirrors `crates/ruvek/src/check/sources.rs` with injectable `FsOps`, recording physical directory visits (`PhysDirs`), retained `dir_nodes`, file reads (`Reads`), `syn::parse_file` calls (`Parses`), source-span/excerpt capture on parse errors, and separate phase durations (`Disc_us`, `Acct_us`, `Scan_us`, `Total_us`).
- **Allocation tracking (`src/alloc_tracker.rs`)**: wraps `std::alloc::System` in a counting `GlobalAlloc` to capture allocation counts (`Allocs`) and peak live byte deltas (`PeakB`) synchronously around the per-root accounting phase (`evaluate_empty_roots`).
- **Per-root accounting strategies (`src/accounting.rs`)**:
  - `Baseline`: evaluates `reachable_has_activity` per requested root before deduplicating empty diagnostics via `reported_empty: BTreeSet`.
  - `CanonicalOnce`: iterates `root_labels` (`BTreeMap<PathBuf, PathBuf>`) so each canonical root is evaluated once, removing `reported_empty`.
  - `SubtreeMemo`: iterates `root_labels` with a scan-local iterative Tarjan SCC memoizer (`memo: BTreeMap<&Path, bool>`), visiting each retained node and edge at most once across all roots while remaining exact on arbitrary directed cycles.
- **Report parity (`src/report.rs`)**: renders schema-v1 text and JSON reports — including `line`, `column`, `byte_start`, `byte_end`, and clipped line `excerpt` on source diagnostics — and asserts byte-for-byte equality across all three strategies, both input orders (`fwd` and child-first `rev`), and `ruvek::check::check_roots` on every real-filesystem scenario.

## Fixture Inputs and Controls

All filesystem scenarios (items 1–7) in [`fixtures/check-roots/tests/roots_investigation.rs`](../../fixtures/check-roots/tests/roots_investigation.rs) synthesize deterministic directory trees offline and run all three strategies in both forward (`Baseline -> CanonicalOnce -> SubtreeMemo`) and genuinely distinct child-first permuted (`SubtreeMemo -> CanonicalOnce -> Baseline` with deepest child canonical roots ordered first) orders; item 8 (the synthetic cycle-safety control) evaluates an in-memory `DirNode` graph directly via `evaluate_empty_roots` in a single input order and compares sorted empty-root vectors:

1. **Common single-root case**: wide empty (`D=64, R=1`) and wide sparse-Rust (`D=64, R=1`), verified byte-for-byte against `ruvek::check::check_roots`.
2. **Varying tree size (`D`) with fixed repetitions (`R=32` with `.` and `../name` aliases)**: wide empty trees (`D = 16, 64, 256`) and deep empty chains (`D = 16, 64, 128`), all verified against `ruvek::check::check_roots`.
3. **Varying repetitions (`R = 1, 8, 32, 128` with aliases) with fixed tree size (`D=64`)**: wide empty and wide sparse-Rust (`2` clean `.rs` files), all verified against `ruvek::check::check_roots`.
4. **Overlapping distinct nested roots**: full deep empty chains (`D=16, K=17` and `D=64, K=65`) and a sparse-Rust deep chain (`D=64, K=65` only; `D=16` is empty-only), requested simultaneously and verified against `ruvek::check::check_roots`.
5. **Disjoint + partially overlapping roots**: `alpha` (with `alpha/nested/lib.rs`), `alpha/nested`, `beta`, and `beta/.` tested in parent-first and child-first (`alpha/nested` first) orders; every distinct root (`alpha`, `alpha/nested`, `beta`) is also scanned individually and compared against both the multi-root decision and `ruvek::check::check_roots`. Also measured as `disjoint-mixed(D=32,R=3)` in the paired comparison table.
6. **Parent excluding a nested `.git` repository**: parent `.gitignore` excludes `/sub/`, while `sub/.git` and `sub/lib.rs` exist and `[parent, sub, parent/.]` is compared against child-first `[sub, parent/., parent]`; parent remains `Empty` and `sub/lib.rs` is scanned once in both orders, matching `ruvek::check::check_roots`, and both `parent` alone and `sub` alone are verified individually against `ruvek::check::check_roots`.
7. **Negative controls and post-failure recovery**:
   - **Injected listing failure (`DenyReadDir`)**: `PermissionDenied` on `read_dir` for `locked_child` alongside parent and alias in parent-first and child-first orders (`injected-listing-failure(R=3)` in the comparison table): preserves `Discovery` diagnostic without masking as `Empty`, identical text and JSON across strategies and orders.
   - **Unreadable regular `.rs` file (`DenyReadSource`)**: `PermissionDenied` reading `pkg/secret.rs` alongside clean `pkg/ok.rs` and empty sibling `empty_pkg`: preserves `Read` diagnostic (`read_errors = 1`, `examined = 1`) and `Empty` only for `empty_pkg`, identical text and JSON across strategies and orders.
   - **Non-regular `.rs` entry (`SpecialFileFs`)**: injected `EntryKind::Other` on `fifo/x.rs` alongside an empty sibling root: preserves `Read` for `fifo/x.rs` and `Empty` for the sibling root.
   - **Unparseable source + post-failure recovery**: `src/lib.rs` with invalid Rust syntax (`Parse` diagnostic with line/column/byte_range/excerpt verified byte-for-byte against `ruvek::check::check_roots`), followed by repairing the file and re-scanning (`Passed`, `0` diagnostics, matching `ruvek::check::check_roots`).
8. **Cycle-safe traversal control**: synthetic `DirNode` graph containing an active cycle (`a -> b -> a, b -> c(active)`), an inactive cycle (`x -> y -> x`), an inactive diamond (`d -> {e, f} -> g`), and a self-loop (`s -> s`); verifies `SubtreeMemo` terminates, visits every node once (`10/10`), and matches `Baseline` and `CanonicalOnce` by comparing sorted empty-root vectors in a single input order (without rendering text/JSON reports).

## Observed Measurements (Counters, Accounting Heap Allocations, and Raw Timings)

Executed locally on macOS `26.6.2` (`Build 25G83`, `arm64`) with `rustc 1.100.1`, `CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`, debug test profile (`unoptimized + debuginfo`), `--test-threads=1`, under normal memory pressure (`kern.memorystatus_vm_pressure_level = 1`) and host load `load1 = 4.28 / 12` logical CPUs (no dedicated benchmark reservation window).

> **Measurement qualifications**:
> - **Timings**: Wall-clock `*_us` columns are raw observations from an unoptimized test build on a shared host under active load (`load1 = 4.28`). They are recorded for transparency only and are **not** interpreted as production speedup claims.
> - **Determinism**: Counters are deterministic for a fixed `dir_nodes` graph. On real filesystems, `fs::read_dir` entry order is OS/filesystem-dependent; therefore, on sparse active trees where `Baseline` and `CanonicalOnce` short-circuit on the first active directory (`single-wide-sparse`, `wide-rep-sparse`, `disjoint-mixed`), `AcctDirs` can vary across filesystems/runs depending on `read_dir` order, whereas empty trees and `SubtreeMemo` traverse the complete retained graph regardless of `read_dir` order.
> - **Memory scope**: `Allocs` and `PeakB` are captured by `TrackingAllocator` synchronously around `evaluate_empty_roots` only (heap allocation delta of the per-root accounting phase, excluding `dir_nodes`/`files` built during physical discovery and not process RSS).

### Forward Order (`fwd`)

| Case | Strategy | `PhysDirs` | `AcctDirs` | `Edges` | `MemoHits` | `Reads` | `Parses` | `Allocs` | `PeakB` | `Disc_us` | `Acct_us` | `Scan_us` | `Total_us` |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `single-wide-empty(D=64,R=1)` | `baseline` | 65 | 65 | 64 | 0 | 0 | 0 | 17 | 2,464 | 1,678 | 81 | 0 | 1,764 |
| `single-wide-empty(D=64,R=1)` | `canonical-once` | 65 | 65 | 64 | 0 | 0 | 0 | 16 | 2,464 | 991 | 76 | 0 | 1,069 |
| `single-wide-empty(D=64,R=1)` | `subtree-memo` | 65 | 65 | 64 | 0 | 0 | 0 | 33 | 7,512 | 926 | 369 | 0 | 1,297 |
| `single-wide-sparse(D=64,R=1)` | `baseline` | 65 | 8 | 64 | 0 | 2 | 2 | 7 | 1,216 | 1,172 | 9 | 112 | 1,297 |
| `single-wide-sparse(D=64,R=1)` | `canonical-once` | 65 | 8 | 64 | 0 | 2 | 2 | 7 | 1,216 | 951 | 9 | 58 | 1,020 |
| `single-wide-sparse(D=64,R=1)` | `subtree-memo` | 65 | 65 | 64 | 0 | 2 | 2 | 30 | 7,512 | 926 | 370 | 55 | 1,352 |
| `wide-empty(D=16,R=32)` | `baseline` | 17 | 544 | 512 | 0 | 0 | 0 | 228 | 1,476 | 954 | 477 | 0 | 1,437 |
| `wide-empty(D=16,R=32)` | `canonical-once` | 17 | 17 | 16 | 0 | 0 | 0 | 10 | 928 | 898 | 15 | 0 | 918 |
| `wide-empty(D=16,R=32)` | `subtree-memo` | 17 | 17 | 16 | 0 | 0 | 0 | 15 | 2,952 | 913 | 71 | 0 | 1,001 |
| `wide-empty(D=64,R=32)` | `baseline` | 65 | 2,080 | 2,048 | 0 | 0 | 0 | 420 | 3,012 | 1,826 | 2,274 | 0 | 4,104 |
| `wide-empty(D=64,R=32)` | `canonical-once` | 65 | 65 | 64 | 0 | 0 | 0 | 16 | 2,464 | 1,546 | 72 | 0 | 1,624 |
| `wide-empty(D=64,R=32)` | `subtree-memo` | 65 | 65 | 64 | 0 | 0 | 0 | 33 | 7,512 | 1,583 | 363 | 0 | 1,951 |
| `wide-empty(D=256,R=32)` | `baseline` | 257 | 8,224 | 8,192 | 0 | 0 | 0 | 1,444 | 12,230 | 5,153 | 11,619 | 0 | 16,777 |
| `wide-empty(D=256,R=32)` | `canonical-once` | 257 | 257 | 256 | 0 | 0 | 0 | 48 | 11,680 | 4,435 | 377 | 0 | 4,816 |
| `wide-empty(D=256,R=32)` | `subtree-memo` | 257 | 257 | 256 | 0 | 0 | 0 | 119 | 30,408 | 4,529 | 1,883 | 0 | 6,418 |
| `deep-empty(D=16,R=32)` | `baseline` | 17 | 544 | 512 | 0 | 0 | 0 | 132 | 1,236 | 1,059 | 660 | 0 | 1,725 |
| `deep-empty(D=16,R=32)` | `canonical-once` | 17 | 17 | 16 | 0 | 0 | 0 | 7 | 688 | 966 | 21 | 0 | 992 |
| `deep-empty(D=16,R=32)` | `subtree-memo` | 17 | 17 | 16 | 0 | 0 | 0 | 23 | 4,296 | 970 | 116 | 0 | 1,090 |
| `deep-empty(D=64,R=32)` | `baseline` | 65 | 2,080 | 2,048 | 0 | 0 | 0 | 356 | 2,582 | 2,649 | 5,368 | 0 | 8,024 |
| `deep-empty(D=64,R=32)` | `canonical-once` | 65 | 65 | 64 | 0 | 0 | 0 | 14 | 2,032 | 2,493 | 169 | 0 | 2,667 |
| `deep-empty(D=64,R=32)` | `subtree-memo` | 65 | 65 | 64 | 0 | 0 | 0 | 55 | 14,304 | 2,412 | 930 | 0 | 3,347 |
| `deep-empty(D=128,R=32)` | `baseline` | 129 | 4,128 | 4,096 | 0 | 0 | 0 | 708 | 4,888 | 7,507 | 17,114 | 0 | 24,633 |
| `deep-empty(D=128,R=32)` | `canonical-once` | 129 | 129 | 128 | 0 | 0 | 0 | 25 | 4,336 | 6,958 | 566 | 0 | 7,536 |
| `deep-empty(D=128,R=32)` | `subtree-memo` | 129 | 129 | 128 | 0 | 0 | 0 | 101 | 29,584 | 6,093 | 2,908 | 0 | 9,009 |
| `wide-rep-empty(D=64,R=1)` | `baseline` | 65 | 65 | 64 | 0 | 0 | 0 | 17 | 2,464 | 1,813 | 83 | 0 | 1,900 |
| `wide-rep-empty(D=64,R=1)` | `canonical-once` | 65 | 65 | 64 | 0 | 0 | 0 | 16 | 2,464 | 1,007 | 76 | 0 | 1,085 |
| `wide-rep-empty(D=64,R=1)` | `subtree-memo` | 65 | 65 | 64 | 0 | 0 | 0 | 33 | 7,512 | 941 | 364 | 0 | 1,306 |
| `wide-rep-empty(D=64,R=8)` | `baseline` | 65 | 520 | 512 | 0 | 0 | 0 | 108 | 3,012 | 1,671 | 608 | 0 | 2,282 |
| `wide-rep-empty(D=64,R=8)` | `canonical-once` | 65 | 65 | 64 | 0 | 0 | 0 | 16 | 2,464 | 1,070 | 76 | 0 | 1,148 |
| `wide-rep-empty(D=64,R=8)` | `subtree-memo` | 65 | 65 | 64 | 0 | 0 | 0 | 33 | 7,512 | 1,068 | 375 | 0 | 1,445 |
| `wide-rep-empty(D=64,R=32)` | `baseline` | 65 | 2,080 | 2,048 | 0 | 0 | 0 | 420 | 3,014 | 2,201 | 2,384 | 0 | 4,594 |
| `wide-rep-empty(D=64,R=32)` | `canonical-once` | 65 | 65 | 64 | 0 | 0 | 0 | 16 | 2,464 | 1,745 | 77 | 0 | 1,828 |
| `wide-rep-empty(D=64,R=32)` | `subtree-memo` | 65 | 65 | 64 | 0 | 0 | 0 | 33 | 7,512 | 1,645 | 367 | 0 | 2,017 |
| `wide-rep-empty(D=64,R=128)` | `baseline` | 65 | 8,320 | 8,192 | 0 | 0 | 0 | 1,668 | 3,016 | 4,531 | 9,556 | 0 | 14,110 |
| `wide-rep-empty(D=64,R=128)` | `canonical-once` | 65 | 65 | 64 | 0 | 0 | 0 | 16 | 2,464 | 4,511 | 113 | 0 | 4,650 |
| `wide-rep-empty(D=64,R=128)` | `subtree-memo` | 65 | 65 | 64 | 0 | 0 | 0 | 33 | 7,512 | 4,337 | 405 | 0 | 4,761 |
| `wide-rep-sparse(D=64,R=128)` | `baseline` | 65 | 1,024 | 8,192 | 0 | 2 | 2 | 896 | 1,216 | 4,298 | 1,110 | 115 | 5,539 |
| `wide-rep-sparse(D=64,R=128)` | `canonical-once` | 65 | 8 | 64 | 0 | 2 | 2 | 7 | 1,216 | 4,630 | 9 | 67 | 4,721 |
| `wide-rep-sparse(D=64,R=128)` | `subtree-memo` | 65 | 65 | 64 | 0 | 2 | 2 | 30 | 7,512 | 3,731 | 370 | 56 | 4,172 |
| `deep-nested-empty(D=16,K=17)` | `baseline` | 17 | 153 | 136 | 0 | 0 | 0 | 87 | 7,070 | 1,351 | 228 | 1 | 1,592 |
| `deep-nested-empty(D=16,K=17)` | `canonical-once` | 17 | 153 | 136 | 0 | 0 | 0 | 84 | 6,398 | 1,188 | 199 | 1 | 1,394 |
| `deep-nested-empty(D=16,K=17)` | `subtree-memo` | 17 | 17 | 16 | 16 | 0 | 0 | 58 | 7,094 | 1,242 | 132 | 1 | 1,383 |
| `deep-nested-empty(D=64,K=65)` | `baseline` | 65 | 2,145 | 2,080 | 0 | 0 | 0 | 566 | 48,590 | 14,801 | 6,425 | 11 | 21,272 |
| `deep-nested-empty(D=64,K=65)` | `canonical-once` | 65 | 2,145 | 2,080 | 0 | 0 | 0 | 556 | 46,574 | 14,086 | 5,675 | 8 | 19,796 |
| `deep-nested-empty(D=64,K=65)` | `subtree-memo` | 65 | 65 | 64 | 64 | 0 | 0 | 188 | 48,670 | 14,868 | 969 | 8 | 15,879 |
| `deep-nested-sparse(D=64,K=65)` | `baseline` | 65 | 2,145 | 2,080 | 0 | 1 | 1 | 420 | 2,032 | 16,655 | 5,891 | 135 | 22,700 |
| `deep-nested-sparse(D=64,K=65)` | `canonical-once` | 65 | 2,145 | 2,080 | 0 | 1 | 1 | 420 | 2,032 | 15,313 | 5,937 | 144 | 21,407 |
| `deep-nested-sparse(D=64,K=65)` | `subtree-memo` | 65 | 65 | 64 | 64 | 1 | 1 | 52 | 14,304 | 14,337 | 958 | 58 | 15,367 |
| `disjoint-mixed(D=32,R=3)` | `baseline` | 34 | 45 | 48 | 0 | 1 | 1 | 23 | 1,492 | 941 | 48 | 42 | 1,035 |
| `disjoint-mixed(D=32,R=3)` | `canonical-once` | 34 | 28 | 32 | 0 | 1 | 1 | 15 | 928 | 591 | 27 | 30 | 651 |
| `disjoint-mixed(D=32,R=3)` | `subtree-memo` | 34 | 34 | 32 | 0 | 1 | 1 | 26 | 3,352 | 715 | 168 | 74 | 963 |
| `excluded-nested-git(R=3)` | `baseline` | 2 | 3 | 0 | 0 | 1 | 1 | 10 | 772 | 152 | 3 | 36 | 193 |
| `excluded-nested-git(R=3)` | `canonical-once` | 2 | 2 | 0 | 0 | 1 | 1 | 7 | 580 | 126 | 1 | 92 | 222 |
| `excluded-nested-git(R=3)` | `subtree-memo` | 2 | 2 | 0 | 0 | 1 | 1 | 14 | 1,516 | 155 | 6 | 35 | 198 |
| `injected-listing-failure(R=3)` | `baseline` | 2 | 3 | 0 | 0 | 1 | 1 | 6 | 208 | 104 | 1 | 25 | 133 |
| `injected-listing-failure(R=3)` | `canonical-once` | 2 | 2 | 0 | 0 | 1 | 1 | 4 | 208 | 85 | 1 | 23 | 110 |
| `injected-listing-failure(R=3)` | `subtree-memo` | 2 | 2 | 1 | 1 | 1 | 1 | 6 | 1,144 | 92 | 5 | 25 | 125 |

### Permuted Child-First Order (`rev`, Child-First Roots + Reversed Evaluator Order)

Counters (`PhysDirs`, `AcctDirs`, `Edges`, `MemoHits`, `Reads`, `Parses`, `Allocs`, `PeakB`) and rendered text/JSON reports were **100% identical** between `fwd` and `rev` across every paired filesystem scenario above (the separate synthetic cycle-safety control is evaluated directly via `evaluate_empty_roots` in a single order by comparing sorted empty-root vectors). Representative raw `rev` timings:

| Case | Strategy | `Disc_us` | `Acct_us` | `Scan_us` | `Total_us` |
| --- | --- | ---: | ---: | ---: | ---: |
| `single-wide-empty(D=64,R=1)` | `baseline` / `canonical-once` / `subtree-memo` | 909 / 920 / 946 | 75 / 74 / 355 | 0 / 0 / 0 | 985 / 996 / 1,302 |
| `single-wide-sparse(D=64,R=1)` | `baseline` / `canonical-once` / `subtree-memo` | 917 / 951 / 918 | 9 / 9 / 361 | 50 / 52 / 56 | 978 / 1,014 / 1,336 |
| `wide-empty(D=256,R=32)` | `baseline` / `canonical-once` / `subtree-memo` | 4,356 / 4,348 / 4,365 | 11,791 / 370 / 1,895 | 0 / 0 / 0 | 16,151 / 4,723 / 6,265 |
| `deep-empty(D=128,R=32)` | `baseline` / `canonical-once` / `subtree-memo` | 6,207 / 6,670 / 6,909 | 17,476 / 585 / 2,932 | 0 / 0 / 0 | 23,694 / 7,263 / 9,846 |
| `wide-rep-empty(D=64,R=128)` | `baseline` / `canonical-once` / `subtree-memo` | 3,990 / 3,754 / 3,833 | 9,599 / 84 / 374 | 0 / 0 / 0 | 13,612 / 3,855 / 4,226 |
| `wide-rep-sparse(D=64,R=128)` | `baseline` / `canonical-once` / `subtree-memo` | 4,663 / 3,938 / 3,979 | 1,114 / 11 / 374 | 98 / 56 / 104 | 5,894 / 4,020 / 4,477 |
| `deep-nested-empty(D=64,K=65)` | `baseline` / `canonical-once` / `subtree-memo` | 14,649 / 14,420 / 14,560 | 5,766 / 5,937 / 995 | 9 / 9 / 8 | 20,460 / 20,399 / 15,596 |
| `deep-nested-sparse(D=64,K=65)` | `baseline` / `canonical-once` / `subtree-memo` | 14,741 / 14,169 / 13,817 | 5,769 / 5,675 / 901 | 113 / 78 / 57 | 20,640 / 19,936 / 14,786 |
| `disjoint-mixed(D=32,R=3)` | `baseline` / `canonical-once` / `subtree-memo` | 581 / 594 / 640 | 47 / 30 / 146 | 30 / 31 / 36 | 659 / 658 / 825 |
| `excluded-nested-git(R=3)` | `baseline` / `canonical-once` / `subtree-memo` | 98 / 100 / 117 | 2 / 1 / 4 | 23 / 24 / 26 | 125 / 127 / 150 |
| `injected-listing-failure(R=3)` | `baseline` / `canonical-once` / `subtree-memo` | 96 / 89 / 91 | 1 / 1 / 5 | 27 / 22 / 25 | 127 / 113 / 122 |

## Analysis of Trade-offs

1. **`CanonicalOnce` strictly dominates `Baseline` on structural work and accounting memory**:
   - On the common single-root case (`R=1`), `CanonicalOnce` matches `Baseline` visit-for-visit (`AcctDirs = 8` on sparse, `65` on empty) and performs one fewer allocation on empty roots by eliminating `reported_empty: BTreeSet`.
   - On repeated roots and aliases (`R=128, D=64`), `CanonicalOnce` reduces `AcctDirs` from `8,320` to `65` (`128×` fewer) on empty trees and from `1,024` to `8` on sparse trees, while reducing peak accounting memory (`2,464 B` vs `3,016 B`). On `disjoint-mixed(D=32,R=3)`, `CanonicalOnce` reduces `AcctDirs` from `45` to `28` and `PeakB` from `1,492 B` to `928 B`.
   - However, when `K` *distinct* overlapping nested roots are requested (`deep-nested-empty(D=64, K=65)`), `CanonicalOnce` still performs quadratic traversal (`AcctDirs = 2,145`, `Edges = 2,080`).
2. **`SubtreeMemo` eliminates quadratic traversal on distinct nested roots, but penalizes the common single-root case**:
   - On `deep-nested-empty(D=64, K=65)` and `deep-nested-sparse(D=64, K=65)`, `SubtreeMemo` cuts `AcctDirs` from `2,145` to `65` (`33×` fewer) and `Edges` from `2,080` to `64` (`32.5×` fewer), with `64` memo hits and `52` vs `420` allocations on sparse nested chains.
   - However, on the common single-root case (`single-wide-sparse(D=64, R=1)`), `SubtreeMemo` visits all `65` nodes instead of short-circuiting at `8` and allocates `7,512 B` peak vs `1,216 B` (`~6.2×`) due to its Tarjan SCC state maps. On `wide-empty(D=256, R=32)`, peak accounting memory is `30,408 B` vs `11,680 B` (`~2.6×`).
   - If subtree memoization is ever adopted, it should be gated on `root_labels.len() > 1` so single-root scans pay zero extra memory or traversal overhead.
3. **Physical reads and parses are already deduplicated**: across every scenario and both orders, `PhysDirs`, `Reads`, and `Parses` were identical across all three strategies.

## Verification Environment and Parity Limits

- **Platform**: macOS `26.6.2` (`Build 25G83`, `arm64`)
- **Toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`, `rustfmt 1.11.0-stable (20ddd01716 2026-11-25)`, `clippy 0.1.100 (20ddd01716 2026-11-25)`
- **Commands executed** (under `CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0`, exclusive disposable `CARGO_TARGET_DIR`, `--offline` / `--locked --offline`):
  - `rustfmt +stable --edition 2024 --check $(find fixtures/check-roots -name '*.rs' | sort)` — **passed** (`0` diffs)
  - `cargo +stable test --manifest-path fixtures/check-roots/Cargo.toml --offline -- --nocapture --test-threads=1` — **passed** (`2` unit + `8` integration = `10 passed; 0 failed`)
  - `cargo +stable clippy --manifest-path fixtures/check-roots/Cargo.toml --all-targets --locked --offline -- -D warnings` — **passed** (`0` warnings)

### Explicit Limits and Open Gaps

1. **Report parity boundary**: `FixtureReport` matches `ruvek::check::check_roots` byte-for-byte in schema-v1 text and JSON for clean scans and discovery, empty, read, and parse diagnostics (including `line`, `column`, `byte_start`, `byte_end`, and clipped `excerpt`). It intentionally omits AST violation rules (`test-conditional-assertion`), `check::profiles`, `check::tools`, and `write_summary`, and injected `FsOps` cases (`DenyReadDir`, `DenyReadSource`, `SpecialFileFs`) compare strategies against each other rather than `ruvek::check::check_roots` because `FsOps` is private inside `crates/ruvek/src/check/sources.rs`.
2. **Contended debug-profile timings**: raw timings were collected under debug (`unoptimized + debuginfo`) on a shared host (`load1 = 4.28`) without an exclusive measurement window; no wall-clock speedup claim is made.
3. **Accounting-only memory metric**: `Allocs` and `PeakB` measure heap allocations during `evaluate_empty_roots` only, not total scan RSS or `dir_nodes` discovery footprint.
4. **Release-profile & real-workspace distribution**: uncontended `--release` measurements and real multi-crate workspace root distributions have not been collected.
5. **Cross-platform execution**: verified locally on macOS `arm64` only; Linux and Windows path/verbatim-prefix behavior is not covered here because `fixtures/check-roots/` is intentionally outside root `[workspace].members`.
6. **No production code changes**: wiring either candidate into `crates/ruvek/src/check/sources.rs` is intentionally excluded from this investigation.

## Decision

**Defer adoption.**

Both candidates preserve exact text and JSON report parity with the baseline (and with `ruvek::check::check_roots` on all real-filesystem scenarios, including parse-error positions and excerpts) across all paired positive, negative, nested-`.git`, exclusion, unreadable-source, and failure-recovery controls in both forward and child-first input orders; on the separate synthetic cycle-safety control, both candidates match the baseline's sorted empty-root vector in a single input order. `CanonicalOnce` removes the `O(R × D)` repetition cost with zero extra memory and identical single-root behavior, while `SubtreeMemo` removes `O(K × D)` overlap cost on distinct nested roots at the expense of extra memory and lost early-exit on single-root sparse trees. Adoption is deferred until release-profile uncontended measurements, single-root gating evaluation, and cross-platform CI verification are completed.
