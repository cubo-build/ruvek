# ADR 0002: Dependency Capability Auditing by Resolved Package Identity

- **Issue**: `cubo-build/ruvek#14`
- **Status**: **Deferred** (paired control vs. candidate correctness verified across `10/10` local synthetic fixture tests on macOS `arm64` with Rust Stable `1.100.1`; adoption into `crates/ruvek/src/check/dependencies` is deferred until multi-file dependency traversal, persistent cache storage, multi-crate cost measurements, read-only missing-lockfile handling, and Linux/Windows CI execution are verified)
- **Scope**: Reproducible fixture and decision record only; production code under `crates/ruvek/src/`, CLI commands, root workspace dependencies, defaults, and CI workflows are unchanged.
- **Proposed integration point**: `crates/ruvek/src/check/dependencies`

## Context

A dependency capability scanner that caches verdicts solely by crate name can silently reuse a passing verdict from one version of a crate for an incompatible version, a different source, a modified checksum, a different enabled feature set, or a stricter policy. Issue `cubo-build/ruvek#14` evaluates binding dependency capability evidence to resolved Cargo package identity (`name`, `version`, `source`, `checksum`, `enabled_features`) and policy, traversing enabled `normal`, `build`, and `dev` dependency edges, and failing closed when required evidence (such as `Cargo.lock` or a package checksum) is absent or uncertain.

## Candidate Architecture (Isolated Fixture Only)

Production code under `crates/ruvek/src/` is untouched. The candidate is evaluated through a standalone workspace crate at [`fixtures/check-dependencies/`](../../fixtures/check-dependencies/) outside the root `[workspace].members` list, using only Rust Stable (`edition = "2024"`) and the same locked crates already used by `ruvek` (`proc-macro2 1.0.113`, `syn 3.0.14`, `unicode-ident 1.0.27`):

- **Offline Cargo resolution (`src/metadata.rs`, `src/json.rs`, `src/lockfile.rs`)**: Reads `Cargo.lock` directly (`lockfile_micros`) to bind `(name, version, source) -> Option<checksum>`, then invokes `cargo metadata --format-version=1 --offline` (adding `--locked` whenever a valid `Cargo.lock` is present) and parses the JSON graph with a strict pure-`std` RFC 8259 parser (`metadata_micros`), recording `normal`, `build`, and `dev` dependency edges plus per-node `enabled_features`.
- **Static capability analysis (`src/capabilities/`)**: Parses non-test/bench/example crate target root files with `syn::parse_file` (`ast_scan_micros`), resolves `use` and `extern crate` aliases via `syn::UseTree` leaf expansion, and detects `BuildScript`, `Environment`, `Ffi`, `Filesystem`, `Network`, `ProcMacro`, `Process`, and `Unsafe` capabilities. (Static review aid; not a runtime sandbox.)
- **Resolved identity and fail-closed cache eligibility (`src/identity.rs`)**: Constructs a collision-free `CacheKey` from `(name, version, source, checksum, enabled_features, policy_fingerprint)`. Missing `Cargo.lock`, malformed `Cargo.lock`, or an absent checksum returns `CacheEligibility::Bypass(...)`, preventing both cache reads and cache writes and surfacing typed `CoverageGap` entries (`MissingLockfile`, `MalformedLockfile`, `MissingChecksum`).
- **Paired Control vs. Candidate evaluators (`src/scanner.rs`)**:
  - **Control (`NameOnlyScanner`)**: Keys its verdict cache solely by `package.name`, ignoring version, source, checksum, enabled features, policy changes, and lockfile state.
  - **Candidate (`IdentityScanner`)**: Traverses reachable dependencies via deterministic BFS (`traverse_micros`) from sorted workspace members over enabled `normal`, `build`, and (when configured) `dev` edges, recording the concrete dependency path (`--[normal]-->`, `--[build]-->`, `--[dev]-->`), caching only complete, verified scans, and failing closed (`ScanOutcome::Incomplete`) on any coverage gap or unparseable source.

## Fixture Inputs (Single-Factor Isolation)

All scenarios in [`fixtures/check-dependencies/tests/dependency_investigation.rs`](../../fixtures/check-dependencies/tests/dependency_investigation.rs) synthesize temporary local Cargo workspaces completely offline using local Cargo directory sources (`.cargo/config.toml` replacing `crates-io` with `vendor/` and a second named registry `alt-reg` with `alt-vendor/`, each containing real `.cargo-checksum.json` files) and an isolated per-test `CARGO_HOME`. External path dependencies are placed outside the workspace root with their own `[workspace]` table so Cargo does not absorb them into `workspace_members`. Both `NameOnlyScanner` (control) and `IdentityScanner` (candidate) run on identical workspace inputs in every scenario:

1. **Two versions (`shared-dep 1.0.0` vs `2.0.0`) — cold and warm**: Workspace with `app-a -> shared-dep =1.0.0` (clean) and `app-b -> shared-dep =2.0.0` (calls `std::process::Command::new("id")`), scanned cold then warm with unchanged inputs.
2. **Transitive `build` and `dev` edges**: `app --[normal]--> mid-lib (has build.rs) --[build]--> build-helper --[normal]--> forbidden-build-dep` (calls `std::net::TcpStream::connect` and listed in `forbidden_packages`), plus `app --[dev]--> dev-only` (calls `std::process::Command::new`), scanned with `traverse_dev_dependencies = false` then `true`.
3. **Changed checksum + post-failure control**: `leaf =1.0.0` primed clean under checksum `aaaa...`, then updated to call `std::net::TcpStream::connect` under checksum `bbbb...` with regenerated `Cargo.lock`; followed by a clean post-failure control workspace under checksum `cccc...`.
4. **Policy change (single factor)**: Same `leaf =1.0.0` (calls `std::fs::read_to_string`) under Policy A (Filesystem allowed) then Policy B (Filesystem forbidden), with name, version, source, checksum, features, and source code held constant.
5. **Source change between two cache-eligible registries (single factor)**: `leaf =1.0.0` from `crates-io` (`registry+https://github.com/rust-lang/crates.io-index`) vs `alt-reg` (`registry+https://example.invalid/alt-reg-index`), holding name (`leaf`), version (`1.0.0`), checksum (`6666...`), enabled features (`default`), policy, source code, and cache eligibility constant.
6. **Optional features**: `app` with optional feature `extra-net = ["dep:net-addon"]` (`net-addon` calls `std::net::TcpStream::connect`) scanned with default features, then `--features extra-net`, then repeated with default features; plus single-factor feature toggle on `leaf =1.0.0` (`default` vs `default + telemetry`).
7. **Incomplete evidence cases**: Primed cache, then `Cargo.lock` deleted (removed before each evaluator because `cargo metadata --offline` without `--locked` creates a fresh `Cargo.lock` as a side effect); then `Cargo.lock` overwritten with invalid TOML; then valid `Cargo.lock` with an external path dependency (`local-dep`) lacking a lockfile checksum.
8. **Unparseable source + repair control**: Dependency `src/lib.rs` containing invalid Rust syntax (`pub fn broken( { }`), followed by repairing the source and re-scanning.

## Paired Control vs. Candidate Observed Outcomes

Every scenario was executed with both evaluators locally on macOS `26.6.2` (`arm64`) with `rustc 1.100.1` (`cargo +stable test --manifest-path fixtures/check-dependencies/Cargo.toml --locked --offline -- --nocapture`):

| # | Scenario (single factor varied) | Control: `NameOnlyScanner` | Candidate: `IdentityScanner` | Observed Behavior |
| --- | --- | --- | --- | --- |
| 1a | Two versions (`shared-dep` `1.0.0` clean + `2.0.0` `Process`, cold) | **False `Passed`** (`0` findings, `1` hit, `1` miss, `1` parsed) | **`Violation`** (`1` finding on `2.0.0`, `2` distinct identities, `0` hits, `2` misses, `2` parsed) | Control reuses `1.0.0` verdict for `2.0.0`; candidate separates versions and detects `Process` |
| 1b | Two versions (unchanged warm rerun) | **False `Passed`** (`2` hits, `0` parsed) | **`Violation`** (`2` hits, `0` parsed; `findings`, `identities`, `gaps` identical to cold) | Candidate warm cache agrees 100% with cold traversal and skips AST parsing (`0 µs`) |
| 2a | Transitive `build` dependency (`dev` disabled) | **`Violation`** (`2` findings, `3` misses, `4` parsed) | **`Violation`** (`2` findings, `3` misses, `4` parsed) | Both detect `ForbiddenPackage` + `Network` with path `app@0.1.0 --[normal]--> mid-lib@0.1.0 --[build]--> build-helper@0.1.0 --[normal]--> forbidden-build-dep@0.1.0` |
| 2b | Transitive `build` + `dev` enabled (warm cache from 2a) | **`Violation`** (`3` findings, `3` hits, `1` miss, `1` parsed) | **`Violation`** (`3` findings, `0` hits, `4` misses, `5` parsed) | Enabling `traverse_dev_dependencies` changes candidate policy fingerprint (recomputing all 4 crates); both detect `app@0.1.0 --[dev]--> dev-only@0.1.0` |
| 3 | Changed checksum (`aaaa... -> bbbb...`, same name/version) + post-failure control | **False `Passed`** (`1` stale hit, `0` parsed, misses `Network`) | **`Violation`** (`0` hits, `1` miss, `1` parsed); post-failure clean control **`Passed`** | Checksum change forces candidate recomputation without poisoning subsequent clean scans |
| 4 | Policy change (forbid `Filesystem`, single factor) | **False `Passed`** (`1` stale hit, `0` parsed) | **`Violation`** (`0` hits, `1` miss, `1` parsed) | Policy fingerprint in `CacheKey` forces recomputation; name-only verdict cache misses stricter policy |
| 5 | Source change (`crates-io` -> `alt-reg`, single factor, both eligible) | **`Passed`** (`1` stale hit, `0` parsed) | **`Passed`** (`0` hits, `1` miss, `0` bypasses, `1` parsed, `cache_len == 2`) | Distinct source URI invalidates candidate cache even with identical name, version, checksum, features, policy, and code |
| 6a | Optional features (`default` vs `--features extra-net`) | Default `Passed` -> `extra-net` **`Violation`** (`1` hit on `core-lib`, `1` miss on `net-addon`) | Default `Passed` -> `extra-net` **`Violation`** (`1` hit on `core-lib`, `1` miss on `net-addon`, path `app@0.1.0 --[normal]--> net-addon@0.1.0`) | Newly enabled optional dependency is traversed and flagged; unchanged `core-lib` hits cache |
| 6b | Dependency feature toggle (`leaf` `default` -> `default + telemetry`, single factor) | **`Passed`** (`1` stale hit, ignores `enabled_features`) | **`Passed`** (`0` hits, `1` miss, `enabled_features` contains `telemetry`) | Candidate separates cache entries by resolved `enabled_features` |
| 7a | Missing `Cargo.lock` (after primed cache) | **False `Passed`** (`1` stale hit, `0` gaps) | **`Incomplete`** (`MissingLockfile`, `0` hits, `1` bypass, `cache_len` unchanged) | Candidate bypasses cache and fails closed; control silently reuses stale cache |
| 7b | Malformed `Cargo.lock` (after primed cache) | **False `Passed`** (`0` pkgs, `0` gaps — fails open) | **`Incomplete`** (`MalformedLockfile`, `0` hits, `cache_len` unchanged) | Candidate fails closed before running `cargo metadata` |
| 7c | Missing checksum (external path dep `local-dep`, valid `Cargo.lock`) | **False `Passed`** (`0` hits, `1` miss, caches path dep) | **`Incomplete`** (`MissingChecksum`, `0` hits, `1` bypass, `cache_len` unchanged) | Candidate refuses to cache or pass an unchecksummed dependency when `require_checksum = true` |
| 8 | Unparseable dependency source + repair control | Broken **`Incomplete`** -> repaired **`Passed`** | Broken **`Incomplete`** (`UnreadableSource`, `cache_len == 0`) -> repaired **`Passed`** (`cache_len == 1`) | Parse failures fail closed without poisoning cache |

## Observed Cost and Timing Breakdown (Measured Only)

Raw non-overlapping phase timings captured from `observed_comparison_summary` (`10 passed; 0 failed`, `1.62s` total test binary runtime). Resolution (`Lock_us`, `Meta_us`), graph traversal (`Trav_us`), and AST source scanning (`Ast_us`) are measured separately:

| Case | Evaluator | Outcome | Findings | Gaps | Pkgs | Parsed | Hits | Misses | Bypasses | `Lock_us` | `Meta_us` | `Trav_us` | `Ast_us` | `Total_us` |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `two-versions(cold)` | `control` | `Passed` | 0 | 0 | 2 | 1 | 1 | 1 | 0 | 46 | 66,213 | 6 | 88 | 66,381 |
| `two-versions(cold)` | `candidate` | `Violation` | 1 | 0 | 2 | 2 | 0 | 2 | 0 | 39 | 52,671 | 7 | 227 | 53,002 |
| `two-versions(warm)` | `control` | `Passed` | 0 | 0 | 2 | 0 | 2 | 0 | 0 | 36 | 54,930 | 5 | 0 | 54,999 |
| `two-versions(warm)` | `candidate` | `Violation` | 1 | 0 | 2 | 0 | 2 | 0 | 0 | 49 | 57,243 | 7 | 0 | 57,358 |
| `transitive-build` | `control` | `Violation` | 2 | 0 | 3 | 4 | 0 | 3 | 0 | 60 | 44,684 | 9 | 268 | 45,062 |
| `transitive-build` | `candidate` | `Violation` | 2 | 0 | 3 | 4 | 0 | 3 | 0 | 36 | 42,235 | 6 | 272 | 42,586 |
| `transitive-build+dev` | `control` | `Violation` | 3 | 0 | 4 | 1 | 3 | 1 | 0 | 61 | 40,174 | 9 | 135 | 40,409 |
| `transitive-build+dev` | `candidate` | `Violation` | 3 | 0 | 4 | 5 | 0 | 4 | 0 | 40 | 37,148 | 6 | 311 | 37,546 |
| `checksum-change` | `control` | `Passed` | 0 | 0 | 1 | 0 | 1 | 0 | 0 | 44 | 39,795 | 5 | 0 | 39,871 |
| `checksum-change` | `candidate` | `Violation` | 1 | 0 | 1 | 1 | 0 | 1 | 0 | 28 | 38,237 | 5 | 119 | 38,418 |
| `policy-change` | `control` | `Passed` | 0 | 0 | 1 | 0 | 1 | 0 | 0 | 22 | 37,863 | 4 | 0 | 37,905 |
| `policy-change` | `candidate` | `Violation` | 1 | 0 | 1 | 1 | 0 | 1 | 0 | 27 | 38,406 | 4 | 123 | 38,590 |
| `source-change` | `control` | `Passed` | 0 | 0 | 1 | 0 | 1 | 0 | 0 | 43 | 36,825 | 5 | 0 | 36,897 |
| `source-change` | `candidate` | `Passed` | 0 | 0 | 1 | 1 | 0 | 1 | 0 | 33 | 38,437 | 5 | 82 | 38,586 |
| `optional-feature(off)` | `control` | `Passed` | 0 | 0 | 1 | 1 | 0 | 1 | 0 | 50 | 40,498 | 5 | 81 | 40,664 |
| `optional-feature(off)` | `candidate` | `Passed` | 0 | 0 | 1 | 1 | 0 | 1 | 0 | 27 | 37,734 | 5 | 83 | 37,869 |
| `optional-feature(on)` | `control` | `Violation` | 1 | 0 | 2 | 1 | 1 | 1 | 0 | 26 | 37,842 | 5 | 126 | 38,022 |
| `optional-feature(on)` | `candidate` | `Violation` | 1 | 0 | 2 | 1 | 1 | 1 | 0 | 25 | 37,317 | 6 | 122 | 37,498 |
| `missing-lockfile` | `control` | `Passed` | 0 | 0 | 1 | 0 | 1 | 0 | 0 | 3 | 47,048 | 5 | 0 | 47,072 |
| `missing-lockfile` | `candidate` | `Incomplete` | 0 | 1 | 1 | 1 | 0 | 0 | 1 | 3 | 46,403 | 5 | 85 | 46,519 |
| `malformed-lockfile` | `control` | `Passed` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 | 0 | 0 | 0 | 32 |
| `malformed-lockfile` | `candidate` | `Incomplete` | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 10 | 0 | 0 | 0 | 18 |
| `missing-checksum` | `control` | `Passed` | 0 | 0 | 1 | 1 | 0 | 1 | 0 | 40 | 36,809 | 5 | 87 | 36,967 |
| `missing-checksum` | `candidate` | `Incomplete` | 0 | 1 | 1 | 1 | 0 | 0 | 1 | 20 | 34,260 | 5 | 80 | 34,383 |

### Measured Cost Observations

- **Resolution dominates total runtime on these 1–4 crate fixtures**: `Meta_us` (`cargo metadata --format-version=1 --offline` + JSON parsing) ranged from `34,260 µs` to `66,213 µs` across non-malformed runs, while `Lock_us` was `3–61 µs`, `Trav_us` was `4–11 µs`, and `Ast_us` was `80–311 µs` on cold scans and `0 µs` on warm cache hits.
- **No net end-to-end wall-clock speedup was demonstrated on these small fixtures**: Because `Meta_us` variance (`~4–14 ms` run-to-run) exceeds `Ast_us` (`~0.08–0.31 ms`), `two-versions(warm)` (`57,358 µs`) was not faster end-to-end than `two-versions(cold)` (`53,002 µs`), even though `Ast_us` dropped from `227 µs` (`2` files parsed) to `0 µs` (`0` files parsed). Larger multi-crate workspaces were not benchmarked, so no scale speedup is claimed.

## Verification Environment and Omissions

- **Platform**: macOS `26.6.2` (`Build 25G83`, `arm64`)
- **Toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`, `rustfmt 1.11.0-stable (20ddd01716 2026-11-25)`, `clippy 0.1.100 (20ddd01716 2026-11-25)`
- **Commands executed** (all passed under `CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0`, isolated disposable `CARGO_TARGET_DIR`, `--locked --offline`):
  - `rustfmt --edition 2024 --check $(find fixtures/check-dependencies -name '*.rs' | sort)` — **passed**
  - `cargo +stable test --manifest-path fixtures/check-dependencies/Cargo.toml --locked --offline -- --nocapture` — **passed** (`10 passed; 0 failed`)
  - `cargo +stable clippy --manifest-path fixtures/check-dependencies/Cargo.toml --all-targets --locked --offline -- -D warnings` — **passed** (`0 warnings`)

### Explicit Limits and Skipped Coverage

1. **Cross-platform execution**: Verified locally on macOS `arm64` only; Linux and Windows execution is not covered because `fixtures/check-dependencies/` is intentionally outside root `[workspace].members`.
2. **No scale benchmark**: End-to-end wall-clock benefit of identity caching has not been measured on a realistic multi-crate workspace; on 1–4 synthetic crates, `cargo metadata` subprocess overhead dominates and masks the `Ast_us` reduction.
3. **Missing-lockfile workspace mutation**: Running `cargo metadata --offline` without `--locked` writes a new `Cargo.lock` onto disk as a side effect. A production implementation must avoid mutating the workspace when `Cargo.lock` is missing (for example by failing closed before invoking `cargo metadata` or isolating the lockfile path).
4. **Multi-file module traversal inside dependencies**: The isolated fixture scans Cargo target root files (`lib.rs`, `build.rs`, `main.rs`) only; following nested `mod foo;` and `include!` links within multi-file dependency crates is not yet implemented or tested.
5. **Cache persistence and concurrency**: The fixture uses an in-memory `BTreeMap<CacheKey, ...>`; on-disk serialization, cache eviction, and concurrent access locking are not tested.
6. **Static analysis boundary**: Static capability scanning via `syn` is a review aid and does not replace runtime sandboxing.
7. **Production integration**: Wiring into `crates/ruvek/src/check/dependencies` and mapping onto `ruvek::check` report schema v1 is intentionally excluded from this investigation PR.

## Decision

**Defer adoption.**

The paired fixture reproduces the correctness benefits of resolved-identity scanning without losing any control: it eliminates name-only false cache reuse across versions, checksums, sources, enabled features, and policies, traces transitive `build` and `dev` edges, and fails closed (`Incomplete`) with cache bypass on missing/malformed lockfiles, missing checksums, and unparseable sources. However, adoption into `crates/ruvek/src/check/dependencies` is **deferred** because key evidence remains open: no end-to-end wall-clock benefit was observed on small fixtures (and multi-crate scale cost was not measured), `cargo metadata` without `--locked` mutates a missing-lockfile workspace, multi-file dependency module traversal and persistent cache storage are unimplemented, and Linux/Windows CI execution is not yet covered.
