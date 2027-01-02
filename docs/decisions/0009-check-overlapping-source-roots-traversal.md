# ADR 0009: Repeated Traversal of Overlapping Source Roots

- **Issue**: `cubo-build/ruvek#98`
- **Status**: **Deferred** (paired baseline vs. two candidates verified across `10/10` local synthetic fixture tests on macOS `arm64` with Rust Stable `1.100.1`; adoption into `crates/ruvek/src/check/sources.rs` is deferred until release-profile measurements on an uncontended host, real-workspace overlapping-root distributions, single-root gating for memoization, and Linux/Windows CI execution are verified)
- **Scope**: Reproducible isolated fixture and decision record only; production code under `crates/ruvek/src/`, CLI commands, public API, root workspace dependencies, defaults, and CI workflows are unchanged.
- **Proposed integration point**: `crates/ruvek/src/check/sources.rs`

## Context

`crates/ruvek/src/check/sources.rs` (introduced in PR `#92`, inspected at `051c78d7` and current `origin/main` `34a38f91`) deduplicates physical directory walks (`visited_dirs`) and discovered Rust files (`files`) across requested roots, so repeated roots and path aliases do not trigger repeated physical reads or parses. However, per-root empty-input accounting iterates over every requested valid root (`for valid_root in &valid_roots`) and invokes `reachable_has_activity(&valid_root.canonical, &dir_nodes)` before checking `reported_empty.insert(...)`. With `R` repetitions/aliases and `D` retained empty directories, this traversal performs `O(R × D)` node/edge visits (`O(R × D × log D)` tree operations over `BTreeMap`/`BTreeSet`), and with `K` distinct overlapping nested roots it performs `O(K × D)` visits.

Issue `cubo-build/ruvek#98` requires measuring the baseline and two candidates on identical deterministic synthetic trees before changing production code:
1. **Candidate 1 (`CanonicalOnce`)**: evaluate `reachable_has_activity` once per canonical root using the existing `root_labels` map.
2. **Candidate 2 (`SubtreeMemo`)**: evaluate once per canonical root using a scan-local, cycle-safe subtree activity cache over retained `child_dirs` edges.

## Candidate Architecture (Isolated Fixture Only)

Production code under `crates/ruvek/src/` is untouched. The investigation lives in a standalone crate at [`fixtures/check-roots/`](../../fixtures/check-roots/) outside the root `[workspace].members` list, using Rust Stable (`edition = "2024"`) and `syn 3.0.15` (with `ruvek` as a `dev-dependency` solely to verify byte-for-byte text and JSON report equality against `ruvek::check::check_roots` on real-filesystem cases):

- **Physical discovery & single-pass scan (`src/discovery.rs`)**: mirrors `crates/ruvek/src/check/sources.rs` with injectable `FsOps`, recording physical directory visits (`PhysDirs`), retained `dir_nodes`, file reads (`Reads`), `syn::parse_file` calls (`Parses`), and separate phase durations (`Disc_us`, `Acct_us`, `Scan_us`, `Total_us`).
- **Allocation tracking (`src/alloc_tracker.rs`)**: wraps `std::alloc::System` in a counting `GlobalAlloc` to capture allocation counts (`Allocs`) and peak live byte deltas (`PeakB`) specifically around the per-root accounting phase.
- **Per-root accounting strategies (`src/accounting.rs`)**:
  - `Baseline`: evaluates `reachable_has_activity` per requested root before deduplicating empty diagnostics via `reported_empty: BTreeSet`.
  - `CanonicalOnce`: iterates `root_labels` (`BTreeMap<PathBuf, PathBuf>`) so each canonical root is evaluated once, removing `reported_empty`.
  - `SubtreeMemo`: iterates `root_labels` with a scan-local iterative Tarjan SCC memoizer (`memo: BTreeMap<&Path, bool>`), visiting each retained node and edge at most once across all roots while remaining exact on arbitrary directed cycles.
- **Report parity (`src/report.rs`)**: renders schema-v1 text and JSON reports and checks byte-for-byte equality across all three strategies, both input orders (`fwd` and `rev`), and `ruvek::check::check_roots`.

## Fixture Inputs and Controls

All scenarios in [`fixtures/check-roots/tests/roots_investigation.rs`](../../fixtures/check-roots/tests/roots_investigation.rs) synthesize deterministic directory trees offline and run all three strategies in both forward (`Baseline -> CanonicalOnce -> SubtreeMemo`) and reversed (`SubtreeMemo -> CanonicalOnce -> Baseline` on reversed root lists) orders:

1. **Common single-root case**: wide empty (`D=64, R=1`) and wide sparse-Rust (`D=64, R=1`), verified byte-for-byte against `ruvek::check::check_roots`.
2. **Varying tree size (`D`) with fixed repetitions (`R=32` with `.` and `../name` aliases)**: wide empty trees (`D = 16, 64, 256`) and deep empty chains (`D = 16, 64, 128`).
3. **Varying repetitions (`R = 1, 8, 32, 128` with aliases) with fixed tree size (`D=64`)**: wide empty and wide sparse-Rust (`2` clean `.rs` files).
4. **Overlapping distinct nested roots**: full deep chains (`D=16, K=17` and `D=64, K=65`) requested simultaneously, both empty and sparse-Rust.
5. **Disjoint + partially overlapping roots**: compared against scanning each distinct root alone and against `ruvek::check::check_roots`.
6. **Parent excluding a nested `.git` repository**: parent `.gitignore` excludes `/sub/`, while `sub/.git` and `sub/lib.rs` exist and both `parent` and `sub` are requested; parent remains `Empty` and `sub/lib.rs` is scanned once in both orders, matching `ruvek::check::check_roots`.
7. **Negative controls and post-failure recovery**:
   - Injected `PermissionDenied` on `read_dir` for a locked child alongside parent and alias: preserves `Discovery` diagnostic without masking as `Empty`, identical text and JSON across strategies and orders.
   - Injected non-regular `.rs` file (`EntryKind::Other`) alongside an empty sibling root: preserves `Read` diagnostic for the special entry and `Empty` for the sibling root.
   - Unparseable `.rs` file (`Parse` diagnostic) followed by repairing the source and re-scanning (`Passed`, `0` diagnostics, matching `ruvek::check::check_roots`).
8. **Cycle-safe traversal control**: synthetic `DirNode` graph containing an active cycle (`a -> b -> a, b -> c(active)`), an inactive cycle (`x -> y -> x`), an inactive diamond (`d -> {e, f} -> g`), and a self-loop (`s -> s`); verifies `SubtreeMemo` terminates, visits every node once (`10/10`), and matches `Baseline` exactly.

## Observed Measurements (Deterministic Counters, Allocations, and Raw Timings)

Executed locally on macOS `26.6.2` (`Build 25G83`, `arm64`) with `rustc 1.100.1`, `CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`, debug test profile (`unoptimized + debuginfo`), `--test-threads=1`, under normal memory pressure (`kern.memorystatus_vm_pressure_level = 1`) and host load `load1 = 3.64 / 12` logical CPUs (no dedicated benchmark reservation window).

> **Timing caution**: Wall-clock `*_us` columns below are raw observations from an unoptimized test build on a shared host under active load (`load1 = 3.64`). They are recorded for transparency only and are **not** interpreted as production speedup claims. Structural counters (`PhysDirs`, `AcctDirs`, `Edges`, `MemoHits`, `Reads`, `Parses`, `Allocs`, `PeakB`) are deterministic.

### Forward Order (`fwd`)

| Case | Strategy | `PhysDirs` | `AcctDirs` | `Edges` | `MemoHits` | `Reads` | `Parses` | `Allocs` | `PeakB` | `Disc_us` | `Acct_us` | `Scan_us` | `Total_us` |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `single-wide-empty(D=64,R=1)` | `baseline` | 65 | 65 | 64 | 0 | 0 | 0 | 17 | 2,464 | 1,810 | 75 | 0 | 1,889 |
| `single-wide-empty(D=64,R=1)` | `canonical-once` | 65 | 65 | 64 | 0 | 0 | 0 | 16 | 2,464 | 1,283 | 67 | 0 | 1,351 |
| `single-wide-empty(D=64,R=1)` | `subtree-memo` | 65 | 65 | 64 | 0 | 0 | 0 | 33 | 7,512 | 921 | 356 | 0 | 1,279 |
| `single-wide-sparse(D=64,R=1)` | `baseline` | 65 | 8 | 64 | 0 | 2 | 2 | 7 | 1,216 | 1,109 | 8 | 101 | 1,221 |
| `single-wide-sparse(D=64,R=1)` | `canonical-once` | 65 | 8 | 64 | 0 | 2 | 2 | 7 | 1,216 | 905 | 9 | 56 | 972 |
| `single-wide-sparse(D=64,R=1)` | `subtree-memo` | 65 | 65 | 64 | 0 | 2 | 2 | 30 | 7,512 | 933 | 364 | 49 | 1,349 |
| `wide-empty(D=16,R=32)` | `baseline` | 17 | 544 | 512 | 0 | 0 | 0 | 228 | 1,476 | 935 | 480 | 0 | 1,419 |
| `wide-empty(D=16,R=32)` | `canonical-once` | 17 | 17 | 16 | 0 | 0 | 0 | 10 | 928 | 902 | 15 | 0 | 921 |
| `wide-empty(D=16,R=32)` | `subtree-memo` | 17 | 17 | 16 | 0 | 0 | 0 | 15 | 2,952 | 869 | 73 | 0 | 946 |
| `wide-empty(D=64,R=32)` | `baseline` | 65 | 2,080 | 2,048 | 0 | 0 | 0 | 420 | 3,012 | 1,724 | 2,245 | 0 | 3,974 |
| `wide-empty(D=64,R=32)` | `canonical-once` | 65 | 65 | 64 | 0 | 0 | 0 | 16 | 2,464 | 1,529 | 71 | 0 | 1,605 |
| `wide-empty(D=64,R=32)` | `subtree-memo` | 65 | 65 | 64 | 0 | 0 | 0 | 33 | 7,512 | 1,575 | 330 | 0 | 1,910 |
| `wide-empty(D=256,R=32)` | `baseline` | 257 | 8,224 | 8,192 | 0 | 0 | 0 | 1,444 | 12,230 | 4,874 | 11,107 | 0 | 15,986 |
| `wide-empty(D=256,R=32)` | `canonical-once` | 257 | 257 | 256 | 0 | 0 | 0 | 48 | 11,680 | 4,293 | 359 | 0 | 4,656 |
| `wide-empty(D=256,R=32)` | `subtree-memo` | 257 | 257 | 256 | 0 | 0 | 0 | 119 | 30,408 | 4,274 | 1,823 | 0 | 6,101 |
| `deep-empty(D=16,R=32)` | `baseline` | 17 | 544 | 512 | 0 | 0 | 0 | 132 | 1,236 | 1,014 | 635 | 0 | 1,654 |
| `deep-empty(D=16,R=32)` | `canonical-once` | 17 | 17 | 16 | 0 | 0 | 0 | 7 | 688 | 952 | 20 | 0 | 977 |
| `deep-empty(D=16,R=32)` | `subtree-memo` | 17 | 17 | 16 | 0 | 0 | 0 | 23 | 4,296 | 935 | 109 | 0 | 1,049 |
| `deep-empty(D=64,R=32)` | `baseline` | 65 | 2,080 | 2,048 | 0 | 0 | 0 | 356 | 2,580 | 2,538 | 4,995 | 0 | 7,537 |
| `deep-empty(D=64,R=32)` | `canonical-once` | 65 | 65 | 64 | 0 | 0 | 0 | 14 | 2,032 | 2,317 | 156 | 0 | 2,477 |
| `deep-empty(D=64,R=32)` | `subtree-memo` | 65 | 65 | 64 | 0 | 0 | 0 | 55 | 14,304 | 2,376 | 859 | 0 | 3,240 |
| `deep-empty(D=128,R=32)` | `baseline` | 129 | 4,128 | 4,096 | 0 | 0 | 0 | 708 | 4,888 | 6,008 | 17,192 | 0 | 23,205 |
| `deep-empty(D=128,R=32)` | `canonical-once` | 129 | 129 | 128 | 0 | 0 | 0 | 25 | 4,336 | 5,629 | 533 | 0 | 6,166 |
| `deep-empty(D=128,R=32)` | `subtree-memo` | 129 | 129 | 128 | 0 | 0 | 0 | 101 | 29,584 | 5,637 | 2,953 | 0 | 8,594 |
| `wide-rep-empty(D=64,R=1)` | `baseline` | 65 | 65 | 64 | 0 | 0 | 0 | 17 | 2,464 | 1,340 | 87 | 0 | 1,428 |
| `wide-rep-empty(D=64,R=1)` | `canonical-once` | 65 | 65 | 64 | 0 | 0 | 0 | 16 | 2,464 | 945 | 64 | 0 | 1,010 |
| `wide-rep-empty(D=64,R=1)` | `subtree-memo` | 65 | 65 | 64 | 0 | 0 | 0 | 33 | 7,512 | 851 | 335 | 0 | 1,187 |
| `wide-rep-empty(D=64,R=8)` | `baseline` | 65 | 520 | 512 | 0 | 0 | 0 | 108 | 3,012 | 1,218 | 546 | 0 | 1,766 |
| `wide-rep-empty(D=64,R=8)` | `canonical-once` | 65 | 65 | 64 | 0 | 0 | 0 | 16 | 2,464 | 1,023 | 70 | 0 | 1,095 |
| `wide-rep-empty(D=64,R=8)` | `subtree-memo` | 65 | 65 | 64 | 0 | 0 | 0 | 33 | 7,512 | 1,046 | 330 | 0 | 1,378 |
| `wide-rep-empty(D=64,R=32)` | `baseline` | 65 | 2,080 | 2,048 | 0 | 0 | 0 | 420 | 3,014 | 1,709 | 2,167 | 0 | 3,880 |
| `wide-rep-empty(D=64,R=32)` | `canonical-once` | 65 | 65 | 64 | 0 | 0 | 0 | 16 | 2,464 | 1,535 | 70 | 0 | 1,610 |
| `wide-rep-empty(D=64,R=32)` | `subtree-memo` | 65 | 65 | 64 | 0 | 0 | 0 | 33 | 7,512 | 1,580 | 339 | 0 | 1,923 |
| `wide-rep-empty(D=64,R=128)` | `baseline` | 65 | 8,320 | 8,192 | 0 | 0 | 0 | 1,668 | 3,016 | 3,701 | 8,700 | 0 | 12,415 |
| `wide-rep-empty(D=64,R=128)` | `canonical-once` | 65 | 65 | 64 | 0 | 0 | 0 | 16 | 2,464 | 3,486 | 70 | 0 | 3,572 |
| `wide-rep-empty(D=64,R=128)` | `subtree-memo` | 65 | 65 | 64 | 0 | 0 | 0 | 33 | 7,512 | 3,529 | 333 | 0 | 3,876 |
| `wide-rep-sparse(D=64,R=128)` | `baseline` | 65 | 1,024 | 8,192 | 0 | 2 | 2 | 896 | 1,216 | 3,630 | 1,058 | 58 | 4,765 |
| `wide-rep-sparse(D=64,R=128)` | `canonical-once` | 65 | 8 | 64 | 0 | 2 | 2 | 7 | 1,216 | 3,444 | 9 | 51 | 3,518 |
| `wide-rep-sparse(D=64,R=128)` | `subtree-memo` | 65 | 65 | 64 | 0 | 2 | 2 | 30 | 7,512 | 3,472 | 339 | 52 | 3,877 |
| `deep-nested-empty(D=16,K=17)` | `baseline` | 17 | 153 | 136 | 0 | 0 | 0 | 87 | 7,070 | 1,188 | 213 | 1 | 1,410 |
| `deep-nested-empty(D=16,K=17)` | `canonical-once` | 17 | 153 | 136 | 0 | 0 | 0 | 84 | 6,398 | 1,145 | 175 | 1 | 1,327 |
| `deep-nested-empty(D=16,K=17)` | `subtree-memo` | 17 | 17 | 16 | 16 | 0 | 0 | 58 | 7,094 | 1,113 | 123 | 1 | 1,244 |
| `deep-nested-empty(D=64,K=65)` | `baseline` | 65 | 2,145 | 2,080 | 0 | 0 | 0 | 566 | 48,590 | 13,491 | 5,835 | 7 | 19,356 |
| `deep-nested-empty(D=64,K=65)` | `canonical-once` | 65 | 2,145 | 2,080 | 0 | 0 | 0 | 556 | 46,574 | 13,183 | 5,679 | 7 | 18,889 |
| `deep-nested-empty(D=64,K=65)` | `subtree-memo` | 65 | 65 | 64 | 64 | 0 | 0 | 188 | 48,670 | 13,250 | 932 | 8 | 14,213 |
| `deep-nested-sparse(D=64,K=65)` | `baseline` | 65 | 2,145 | 2,080 | 0 | 1 | 1 | 420 | 2,032 | 13,536 | 5,663 | 52 | 19,260 |
| `deep-nested-sparse(D=64,K=65)` | `canonical-once` | 65 | 2,145 | 2,080 | 0 | 1 | 1 | 420 | 2,032 | 13,252 | 5,631 | 39 | 18,932 |
| `deep-nested-sparse(D=64,K=65)` | `subtree-memo` | 65 | 65 | 64 | 64 | 1 | 1 | 52 | 14,304 | 14,616 | 911 | 48 | 15,585 |
| `excluded-nested-git(R=3)` | `baseline` | 2 | 3 | 0 | 0 | 1 | 1 | 10 | 772 | 148 | 2 | 27 | 179 |
| `excluded-nested-git(R=3)` | `canonical-once` | 2 | 2 | 0 | 0 | 1 | 1 | 7 | 580 | 105 | 1 | 22 | 130 |
| `excluded-nested-git(R=3)` | `subtree-memo` | 2 | 2 | 0 | 0 | 1 | 1 | 14 | 1,516 | 94 | 4 | 25 | 125 |

### Reversed Order (`rev`, Reversed Roots + Reversed Evaluator Order)

Deterministic counters (`PhysDirs`, `AcctDirs`, `Edges`, `MemoHits`, `Reads`, `Parses`, `Allocs`, `PeakB`) and rendered text/JSON reports were **100% identical** between `fwd` and `rev` across every scenario. Representative raw `rev` timings:

| Case | Strategy | `Disc_us` | `Acct_us` | `Scan_us` | `Total_us` |
| --- | --- | ---: | ---: | ---: | ---: |
| `single-wide-empty(D=64,R=1)` | `baseline` / `canonical-once` / `subtree-memo` | 894 / 930 / 896 | 76 / 76 / 338 | 0 / 0 / 0 | 971 / 1,008 / 1,235 |
| `single-wide-sparse(D=64,R=1)` | `baseline` / `canonical-once` / `subtree-memo` | 900 / 928 / 909 | 9 / 9 / 345 | 51 / 53 / 52 | 962 / 991 / 1,309 |
| `wide-empty(D=256,R=32)` | `baseline` / `canonical-once` / `subtree-memo` | 4,135 / 4,286 / 4,260 | 10,877 / 361 / 1,834 | 0 / 0 / 0 | 15,018 / 4,652 / 6,099 |
| `deep-empty(D=128,R=32)` | `baseline` / `canonical-once` / `subtree-memo` | 5,572 / 5,583 / 5,595 | 16,860 / 534 / 2,928 | 0 / 0 / 0 | 22,436 / 6,121 / 8,527 |
| `wide-rep-empty(D=64,R=128)` | `baseline` / `canonical-once` / `subtree-memo` | 3,485 / 3,577 / 3,486 | 8,762 / 72 / 346 | 0 / 0 / 0 | 12,260 / 3,663 / 3,846 |
| `wide-rep-sparse(D=64,R=128)` | `baseline` / `canonical-once` / `subtree-memo` | 3,472 / 3,440 / 3,456 | 1,038 / 9 / 336 | 54 / 52 / 51 | 4,578 / 3,516 / 3,857 |
| `deep-nested-empty(D=64,K=65)` | `baseline` / `canonical-once` / `subtree-memo` | 12,929 / 13,023 / 12,959 | 5,605 / 5,523 / 980 | 7 / 7 / 10 | 18,561 / 18,577 / 13,979 |
| `deep-nested-sparse(D=64,K=65)` | `baseline` / `canonical-once` / `subtree-memo` | 12,892 / 12,879 / 12,519 | 5,510 / 5,530 / 903 | 40 / 45 / 43 | 18,451 / 18,463 / 13,475 |
| `excluded-nested-git(R=3)` | `baseline` / `canonical-once` / `subtree-memo` | 100 / 106 / 116 | 1 / 1 / 4 | 22 / 26 / 25 | 126 / 134 / 147 |

## Analysis of Trade-offs

1. **`CanonicalOnce` strictly dominates `Baseline` on structural work and memory**:
   - On the common single-root case (`R=1`), `CanonicalOnce` matches `Baseline` visit-for-visit (`AcctDirs = 8` on sparse, `65` on empty) and performs one fewer allocation on empty roots by eliminating `reported_empty: BTreeSet`.
   - On repeated roots and aliases (`R=128, D=64`), `CanonicalOnce` reduces `AcctDirs` from `8,320` to `65` (`128×` fewer) on empty trees and from `1,024` to `8` on sparse trees, while reducing peak accounting memory (`2,464 B` vs `3,016 B`).
   - However, when `K` *distinct* overlapping nested roots are requested (`deep-nested-empty(D=64, K=65)`), `CanonicalOnce` still performs quadratic traversal (`AcctDirs = 2,145`, `Edges = 2,080`).
2. **`SubtreeMemo` eliminates quadratic traversal on distinct nested roots, but penalizes the common single-root case**:
   - On `deep-nested-empty(D=64, K=65)` and `deep-nested-sparse(D=64, K=65)`, `SubtreeMemo` cuts `AcctDirs` from `2,145` to `65` (`33×` fewer) and `Edges` from `2,080` to `64` (`32.5×` fewer), with `64` memo hits and `52` vs `420` allocations on sparse nested chains.
   - However, on the common single-root case (`single-wide-sparse(D=64, R=1)`), `SubtreeMemo` visits all `65` nodes instead of short-circuiting at `8` and allocates `7,512 B` peak vs `1,216 B` (`~6.2×`) due to its Tarjan SCC state maps. On `wide-empty(D=256, R=32)`, peak accounting memory is `30,408 B` vs `11,680 B` (`~2.6×`).
   - If subtree memoization is ever adopted, it should be gated on `root_labels.len() > 1` so single-root scans pay zero extra memory or traversal overhead.
3. **Physical reads and parses are already deduplicated**: across every scenario and both orders, `PhysDirs`, `Reads`, and `Parses` were identical across all three strategies.

## Verification Environment and Omissions

- **Platform**: macOS `26.6.2` (`Build 25G83`, `arm64`)
- **Toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`, `rustfmt 1.11.0-stable (20ddd01716 2026-11-25)`, `clippy 0.1.100 (20ddd01716 2026-11-25)`
- **Commands executed** (under `CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0`, exclusive disposable `CARGO_TARGET_DIR`, `--locked --offline`):
  - `rustfmt +stable --edition 2024 --check $(find fixtures/check-roots -name '*.rs' | sort)` — **passed** (`0` diffs)
  - `cargo +stable test --manifest-path fixtures/check-roots/Cargo.toml --locked --offline -- --nocapture --test-threads=1` — **passed** (`2` unit + `8` integration = `10 passed; 0 failed`)
  - `cargo +stable clippy --manifest-path fixtures/check-roots/Cargo.toml --all-targets --locked --offline -- -D warnings` — **passed** (`0` warnings)

### Explicit Limits and Open Gaps

1. **Contended debug-profile timings**: raw timings were collected under debug (`unoptimized + debuginfo`) on a shared host (`load1 = 3.64`) without an exclusive measurement window; no wall-clock speedup claim is made.
2. **Release-profile & real-workspace distribution**: uncontended `--release` measurements and real multi-crate workspace root distributions (to quantify how often `R > 1` or `K > 1` overlapping roots occur in practice) have not been collected.
3. **Cross-platform execution**: verified locally on macOS `arm64` only; Linux and Windows path/verbatim-prefix behavior is not covered here because `fixtures/check-roots/` is intentionally outside root `[workspace].members`.
4. **No production code changes**: wiring either candidate into `crates/ruvek/src/check/sources.rs` is intentionally excluded from this investigation.

## Decision

**Defer adoption.**

Both candidates preserve exact text and JSON report parity with the baseline and `ruvek::check::check_roots` across all positive, negative, nested-`.git`, exclusion, failure-recovery, and cycle-safety controls in both input orders. `CanonicalOnce` removes the `O(R × D)` repetition cost with zero extra memory and identical single-root behavior, while `SubtreeMemo` removes `O(K × D)` overlap cost on distinct nested roots at the expense of extra memory and lost early-exit on single-root sparse trees. Adoption is deferred until release-profile uncontended measurements, single-root gating evaluation, and cross-platform CI verification are completed.
