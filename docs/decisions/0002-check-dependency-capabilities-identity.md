# ADR 0002: Dependency Capability Auditing by Resolved Package Identity

- **Issue**: `cubo-build/ruvek#14`
- **Status**: **Adopt** (reproducible evidence satisfies all acceptance criteria on macOS `arm64` with Rust Stable `1.100.1`; production integration into `crates/ruvek/src/check/dependencies`, cross-platform Linux/Windows CI execution, and large-workspace persistent-cache benchmarks remain scoped to a follow-up production PR)
- **Scope**: Reproducible fixture and decision record only; production code under `crates/ruvek/src/`, CLI commands, root workspace dependencies, defaults, and CI workflows are unchanged.
- **Proposed integration point**: `crates/ruvek/src/check/dependencies`

## Context

A dependency capability scanner that caches or keys verdicts solely by crate name can silently reuse a passing verdict from one version of a crate for an incompatible version, a different source, a modified checksum, a different enabled feature set, or a stricter policy. Issue `cubo-build/ruvek#14` evaluates binding dependency capability evidence to resolved Cargo package identity (`name`, `version`, `source`, `checksum`, `enabled_features`) and policy, traversing enabled `normal`, `build`, and `dev` dependency edges, and failing closed when required evidence (such as `Cargo.lock` or a package checksum) is absent or uncertain.

## Candidate Architecture (Isolated Fixture Only)

Production code under `crates/ruvek/src/` is untouched. The candidate is evaluated through a standalone workspace crate at [`fixtures/check-dependencies/`](../../fixtures/check-dependencies/) outside the root `[workspace].members` list, using only Rust Stable (`edition = "2024"`) and the same locked crates already used by `ruvek` (`proc-macro2 1.0.113`, `syn 3.0.14`, `unicode-ident 1.0.27`):

- **Offline Cargo resolution (`src/metadata.rs`, `src/json.rs`, `src/lockfile.rs`)**: Invokes `cargo metadata --format-version=1 --offline` (adding `--locked` whenever a valid `Cargo.lock` is present), parses the JSON graph with a strict pure-`std` RFC 8259 parser, reads `Cargo.lock` directly to bind `(name, version, source) -> Option<checksum>`, and records `normal`, `build`, and `dev` dependency edges plus per-node `enabled_features`.
- **Static capability analysis (`src/capabilities/`)**: Parses non-test/bench/example crate targets with `syn::parse_file`, resolves `use` and `extern crate` aliases via `syn::UseTree` leaf expansion, and detects `BuildScript`, `Environment`, `Ffi`, `Filesystem`, `Network`, `ProcMacro`, `Process`, and `Unsafe` capabilities. (Static review aid; not a runtime sandbox.)
- **Resolved identity and fail-closed cache eligibility (`src/identity.rs`)**: Constructs a collision-free `CacheKey` from `(name, version, source, checksum, enabled_features, policy_fingerprint)`. Missing `Cargo.lock`, malformed `Cargo.lock`, or an absent checksum returns `CacheEligibility::Bypass(...)`, preventing both cache reads and cache writes and surfacing typed `CoverageGap` entries (`MissingLockfile`, `MalformedLockfile`, `MissingChecksum`).
- **Control vs. Candidate evaluators (`src/scanner.rs`)**:
  - **Control (`NameOnlyScanner`)**: Keys its cache solely by `package.name`.
  - **Candidate (`IdentityScanner`)**: Traverses reachable dependencies via deterministic BFS from sorted workspace members over enabled `normal`, `build`, and (when configured) `dev` edges, recording the concrete dependency path (`--[normal]-->`, `--[build]-->`, `--[dev]-->`), caching only complete, verified scans, and failing closed (`ScanOutcome::Incomplete`) on any coverage gap or unparseable source.

## Fixture Inputs

All scenarios in [`fixtures/check-dependencies/tests/dependency_investigation.rs`](../../fixtures/check-dependencies/tests/dependency_investigation.rs) synthesize temporary local Cargo workspaces completely offline using a local Cargo directory source (`.cargo/config.toml` replacing `crates-io` with a workspace-local `vendor/` directory containing real `.cargo-checksum.json` files) and an isolated per-test `CARGO_HOME`. External path dependencies are placed outside the workspace root with their own `[workspace]` table so Cargo does not absorb them into `workspace_members`.

1. **Two versions (`shared-dep 1.0.0` vs `2.0.0`)**: Workspace with `app-a -> shared-dep =1.0.0` (clean) and `app-b -> shared-dep =2.0.0` (calls `std::process::Command::new("id")`), each with a distinct `.cargo-checksum.json` and `Cargo.lock` entry.
2. **Cold vs. warm cache**: Same two-version workspace scanned twice with unchanged inputs and policy.
3. **Transitive build & dev edges**: `app --[normal]--> mid-lib (has build.rs) --[build]--> build-helper --[normal]--> forbidden-build-dep` (calls `std::net::TcpStream::connect` and listed in `forbidden_packages`), plus `app --[dev]--> dev-only` (calls `std::process::Command::new`).
4. **Changed checksum + post-failure control**: `leaf =1.0.0` primed clean under checksum `aaaa...`, then mutated to call `std::net::TcpStream::connect` with checksum `bbbb...` and regenerated `Cargo.lock`; followed by a clean post-failure control workspace under checksum `cccc...`.
5. **Single-factor policy & source variations**: Same `leaf =1.0.0` (calls `std::fs::read_to_string`) under Policy A (Filesystem allowed) vs Policy B (Filesystem forbidden); then switched from registry source (`=1.0.0`) to an external local path source (`local-leaf`, same name and version, no lockfile checksum, calls `std::process::Command`).
6. **Optional features**: `app` with optional feature `extra-net = ["dep:net-addon"]` (`net-addon` calls `std::net::TcpStream::connect`) scanned with default features, then `--features extra-net`, then repeated with default features; plus `leaf =1.0.0` scanned with `default` vs `default + telemetry` features.
7. **Missing lockfile, malformed lockfile, missing checksum**: Primed cache, then `Cargo.lock` deleted; then `Cargo.lock` overwritten with invalid TOML; then valid `Cargo.lock` with an external path dependency lacking a checksum.
8. **Unparseable source**: Dependency `src/lib.rs` containing invalid Rust syntax (`pub fn broken( { }`), followed by repairing the source and re-scanning.

## Control vs. Candidate Observed Outcomes

Every single-factor scenario was executed locally on macOS `26.6.2` (`arm64`) with `rustc 1.100.1` (`cargo +stable test --manifest-path fixtures/check-dependencies/Cargo.toml --locked --offline -- --nocapture`):

| # | Scenario (single factor varied) | Control: `NameOnlyScanner` | Candidate: `IdentityScanner` | Observed Behavior |
| --- | --- | --- | --- | --- |
| 1 | Two versions (`shared-dep` `1.0.0` clean + `2.0.0` `Process`) | **False `Passed`** (`0` findings, `1` cache hit, `1` file parsed) | **`Violation`** (`1` finding on `2.0.0`, `2` distinct identities, `0` hits, `2` misses) | Control reuses `1.0.0` verdict for `2.0.0`; candidate separates versions and catches `Process` |
| 2 | Unchanged warm cache vs. cold traversal | N/A (control already wrong on #1) | Cold `Violation` == Warm `Violation` (`findings`, `identities`, `gaps` identical) | Warm cache skips all AST parsing (`2 -> 0` files parsed, `0 -> 2` hits) with identical verdict |
| 3 | Forbidden transitive build dependency + `dev` edge gating | N/A (edge traversal test) | **`Violation`** (`2` findings: `ForbiddenPackage` + `Network`) | Exact path reported: `app@0.1.0 --[normal]--> mid-lib@0.1.0 --[build]--> build-helper@0.1.0 --[normal]--> forbidden-build-dep@0.1.0`; `dev-only` excluded until `traverse_dev_dependencies = true` (`app@0.1.0 --[dev]--> dev-only@0.1.0`) |
| 4 | Changed checksum (`aaaa... -> bbbb...`, same name/version) + post-failure control | **False `Passed`** (`1` stale cache hit, misses `Network`) | **`Violation`** (`0` hits, `1` miss, `1` parsed); post-failure clean control **`Passed`** | Checksum change forces recomputation without poisoning subsequent clean scans |
| 5a | Policy change (forbid `Filesystem`) | Not executed (policy-only check) | Policy A `Passed` -> Policy B **`Violation`** (`0` hits, `1` miss) | Policy fingerprint in `CacheKey` forces recomputation |
| 5b | Source change (`registry` -> external `path:` same name/version) | Not executed | **`Incomplete`** (`0` hits, `1` bypass, `1` `Process` finding + `MissingChecksum`) | Distinct source URI and absent path checksum bypass cache and fail closed |
| 6 | Optional features (`default` vs `--features extra-net`; `leaf` `default` vs `telemetry`) | Not executed | Default `Passed` (`core-lib` only) -> `extra-net` **`Violation`** (`net-addon` via `app@0.1.0 --[normal]--> net-addon@0.1.0`) -> repeat default `Passed` (`1` hit); `telemetry` forces miss (`enabled_features` differs) | Feature-gated deps and feature sets are isolated in resolved graph and `CacheKey` |
| 7 | Missing `Cargo.lock`, malformed `Cargo.lock`, missing checksum | Not executed | All 3 **`Incomplete`** (`0` cache hits, `cache_len` unchanged) | `MissingLockfile`, `MalformedLockfile`, and `MissingChecksum` bypass cache and never silently pass |
| 8 | Unparseable dependency source + repair control | Not executed | Broken **`Incomplete`** (`UnreadableSource`, `cache_len == 0`) -> repaired **`Passed`** (`cache_len == 1`) | Parse errors fail closed without poisoning cache |

## Observed Cost and Timing Breakdown

Raw metrics captured from `observed_comparison_summary` (`9 passed; 0 failed`, `0.51s` total test binary runtime):

| Case | Scanner | Outcome | Findings | Gaps | Pkgs | Parsed | Hits | Misses | Bypasses | `cargo metadata` (µs) | AST Scan (µs) | Total (µs) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `two-versions` | `control(name-only)` | `Passed` | 0 | 0 | 2 | 1 | 1 | 1 | 0 | 56,175 | 193 | 56,369 |
| `two-versions(cold)` | `candidate(identity)` | `Violation` | 1 | 0 | 2 | 2 | 0 | 2 | 0 | 58,173 | 259 | 58,433 |
| `two-versions(warm)` | `candidate(identity)` | `Violation` | 1 | 0 | 2 | 0 | 2 | 0 | 0 | 45,175 | 15 | 45,191 |
| `transitive-build` | `candidate(identity)` | `Violation` | 2 | 0 | 3 | 4 | 0 | 3 | 0 | 44,673 | 300 | 44,973 |
| `optional-feature(off)` | `candidate(identity)` | `Passed` | 0 | 0 | 1 | 1 | 0 | 1 | 0 | 36,972 | 64 | 37,036 |
| `optional-feature(on)` | `candidate(identity)` | `Violation` | 1 | 0 | 2 | 1 | 1 | 1 | 0 | 43,204 | 148 | 43,352 |
| `missing-lockfile` | `candidate(identity)` | `Incomplete` | 0 | 1 | 1 | 1 | 0 | 0 | 1 | 48,693 | 93 | 48,786 |

### Cost Interpretation

- **AST scan phase**: Warm identity caching cuts the source-parsing phase on the 2-package fixture from `259 µs` (`2` files parsed) to `15 µs` (`0` files parsed), and in `optional-feature(on)` reuses `core-lib` (`1` hit) while scanning only the newly activated `net-addon` (`1` miss).
- **Fixed subprocess floor**: `cargo metadata --format-version=1 --offline` accounts for `~37–58 ms` (`>99%` of total time on tiny synthetic workspaces). The identity cache amortizes AST parsing across large dependency trees (dozens or hundreds of crates with many `.rs` files), not the `cargo metadata` invocation itself.

## Verification Environment and Omissions

- **Platform**: macOS `26.6.2` (`Build 25G83`, `arm64`)
- **Toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`, `rustfmt 1.11.0-stable (20ddd01716 2026-11-25)`, `clippy 0.1.100 (20ddd01716 2026-11-25)`
- **Commands executed** (all passed under `CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0`, isolated disposable `CARGO_TARGET_DIR`, `--locked --offline`):
  - `rustfmt --edition 2024 --check $(find fixtures/check-dependencies -name '*.rs' | sort)` — **passed**
  - `cargo +stable test --manifest-path fixtures/check-dependencies/Cargo.toml --locked --offline -- --nocapture` — **passed** (`9 passed; 0 failed`)
  - `cargo +stable clippy --manifest-path fixtures/check-dependencies/Cargo.toml --all-targets --locked --offline -- -D warnings` — **passed** (`0 warnings`)

### Explicit Limits and Skipped Coverage

1. **Cross-platform execution**: Verified locally on macOS `arm64` only; Linux and Windows execution is not yet covered because `fixtures/check-dependencies/` is intentionally outside root `[workspace].members`.
2. **Multi-file module traversal inside dependencies**: The isolated fixture scans each Cargo target entry file (`lib.rs`, `build.rs`, `main.rs`); following nested `mod foo;` / `include!` source links within multi-file dependency crates must be wired in the production implementation.
3. **Cache persistence and scale**: The fixture uses an in-memory `BTreeMap<CacheKey, ...>` over small synthetic vendored crates. Persistent on-disk cache serialization, eviction/locking, and multi-crate (`>= 50` dependencies) wall-clock benchmarks remain to be validated during production integration.
4. **Static analysis boundary**: Static capability scanning via `syn` is a review aid and does not replace runtime sandboxing (e.g., macro-generated or `cfg`-conditional paths outside parsed targets are not executed).
5. **Production integration**: Wiring into `crates/ruvek/src/check/dependencies` and mapping onto `ruvek::check` report schema v1 is intentionally excluded from this investigation PR.

## Decision

**Adopt** for follow-up production implementation under `crates/ruvek/src/check/dependencies`.

The isolated fixture reproduces every stated benefit without losing any control: identity-keyed caching eliminates cross-version and cross-checksum false reuse observed in the name-only control, preserves exact cold-vs-warm agreement, traces transitive `build` and `dev` dependency paths, isolates optional features and policy changes, and fails closed (`Incomplete`) with cache bypass on missing or malformed lockfiles, missing checksums, and unparseable sources. Production integration should proceed in a dedicated PR that adds multi-file module traversal, persistent cache storage, `ruvek::check` schema v1 integration, and Linux/Windows CI coverage.
