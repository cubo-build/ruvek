# ADR 0008: Unused Dependency Evidence Across Cargo Features and Targets

- **Issue**: `cubo-build/ruvek#65`
- **Status**: **Deferred** (paired control vs. candidate evaluation verified across `6/6` local synthetic fixture tests on macOS `arm64` with Rust Stable `1.100.1`; `cargo-machete 0.10.1 --with-metadata` is **rejected** after losing two controls, while adoption into `crates/ruvek/src/check/unused` is **deferred** pending a fast, compiler-backed stable mechanism with explicit target-coverage tracking and Linux/Windows CI verification)
- **Scope**: Reproducible fixture and decision record only; production code under `crates/ruvek/src/`, CLI commands, root workspace dependencies, defaults, and CI workflows are unchanged.
- **Proposed integration point**: `crates/ruvek/src/check/unused`
- **Related decision**: Builds on the resolved-package-identity lessons from [ADR 0002](0002-check-dependency-capabilities-identity.md) (`name`, `version`, `source`, `checksum`, and fail-closed missing/malformed lockfile handling) without requiring ADR 0002 adoption.

## Context

A dependency absent from default library sources may still be required by an optional feature, an example target, a test target, a build script (`build.rs`), or a non-host platform `cfg(...)` target. Conversely, heuristic unused-dependency scanners can misclassify renamed dependencies, build dependencies, or duplicate major versions of the same crate. Issue `cubo-build/ruvek#65` evaluates a stable unused-dependency tool (`cargo-machete 0.10.1`, in both default and `--with-metadata` modes) against an independent feature-by-target offline build oracle that removes one direct dependency at a time only in exclusive copies of a fixed synthetic workspace.

## Candidate Architecture (Isolated Fixture Only)

Production code under `crates/ruvek/src/` is untouched. The investigation runs in a standalone pure-`std` workspace crate at [`fixtures/check-unused/`](../../fixtures/check-unused/) outside the root `[workspace].members` list, using Rust Stable (`edition = "2024"`) and zero external Cargo dependencies:

- **Offline resolved-identity metadata (`src/lockfile.rs`, `src/metadata.rs`, `src/identity.rs`, `src/json.rs`)**: Reads `Cargo.lock` before invoking Cargo and fails closed (`WorkspaceResolution::Incomplete`) when `Cargo.lock` is missing or malformed without mutating the workspace (applying ADR 0002's non-mutating lockfile lesson). Resolves workspace members, direct dependencies (`normal`, `dev`, `build`), renames, optional feature activations, target `cfg(...)` predicates, and `(name, version, source, checksum)` identities via `cargo metadata --format-version=1 --offline --locked --all-features`.
- **Control / Oracle (`src/oracle.rs`)**: Snapshots the original workspace before and after execution and fails closed if any byte changes. Before any read or write, `resolve_copy_manifest_path` rejects empty, absolute, `..`-escaping, or symlinked manifest paths and confirms canonical containment inside the exclusive copy (and `metadata::relative_manifest_path` rejects any member manifest outside the workspace root without falling back to the original path). Runs an intact baseline build matrix (`--locked --offline`), then removes one direct dependency at a time only in fresh exclusive copies of the workspace (also stripping `dep:<key>` from `[features]` in the copy for optional entries so actual target usage is tested). Runs independent offline `cargo check` invocations across `--lib`, `--bins`, `--tests`, `--examples`, each declared feature, and `--all-features`. Any dependency gated on an unavailable target (`cfg(target_os = "windows")` on macOS `arm64`) fails closed as `IncompleteCoverage` even when all host builds pass.
- **Stable Tool Candidate (`src/machete.rs`)**: Executes `cargo-machete --json --skip-target-dir` (Candidate A: default lexical mode) and `cargo-machete --with-metadata --json --skip-target-dir` (Candidate B: metadata-assisted mode) completely offline (`CARGO_NET_OFFLINE=true`) on the exact same workspace root.

## Fixture Inputs (Fixed Offline Synthetic Workspace)

[`fixtures/check-unused/src/synthetic.rs`](../../fixtures/check-unused/src/synthetic.rs) synthesizes a deterministic offline two-member Cargo workspace (`app` and `worker`) backed by a local directory source (`vendor/`) with `.cargo-checksum.json` files and a generated `Cargo.lock`, containing 11 direct dependencies covering every required category:

| # | Member | Manifest Key | Resolved Identity | Kind | Optional / Feature | Target `cfg` | Actual Usage |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `app` | `core-util` | `core-util@1.0.0` | `normal` | no | — | Used in `app/src/lib.rs` |
| 2 | `app` | `aliased` | `real-codec@1.0.0` | `normal` | no (renamed) | — | Used in `app/src/lib.rs` as `aliased::encode` |
| 3 | `app` | `demo-kit` | `demo-kit@1.0.0` | `normal` | yes (`demo`) | — | Used **only** in `app/examples/demo_cli.rs` (`required-features = ["demo"]`); absent from `src/lib.rs` |
| 4 | `app` | `extra-fmt` | `extra-fmt@1.0.0` | `normal` | yes (`pretty`) | — | Used in `app/src/lib.rs` behind `#[cfg(feature = "pretty")]` |
| 5 | `app` | `idle-crate` | `idle-crate@1.0.0` | `normal` | no | — | **Genuinely unused** across all targets and features |
| 6 | `app` | `proto-v1` | `shared-proto@1.0.0` | `normal` | no (renamed, dup major v1) | — | Used in `app/src/lib.rs` as `proto_v1::v1_tag` |
| 7 | `app` | `proto-v2` | `shared-proto@2.0.0` | `normal` | no (renamed, dup major v2) | — | **Genuinely unused** in `app` |
| 8 | `app` | `win-only` | `win-only@1.0.0` | `normal` | no | `cfg(target_os = "windows")` | Used in `app/src/lib.rs` behind `#[cfg(target_os = "windows")]` (unavailable on macOS `arm64`) |
| 9 | `app` | `test-kit` | `test-kit@1.0.0` | `dev` | no | — | Used **only** in `app/tests/smoke.rs` |
| 10 | `app` | `build-kit` | `build-kit@1.0.0` | `build` | no | — | Used **only** in `app/build.rs` |
| 11 | `worker` | `shared-proto` | `shared-proto@2.0.0` | `normal` | no (dup major v2) | — | Used in `worker/src/lib.rs` |

Additional single-factor regression tests verify:
- missing and malformed `Cargo.lock` fail closed without creating `Cargo.lock` on disk, followed by a restored post-failure control (`regression_missing_and_malformed_lockfile_fail_closed_with_post_failure_control`);
- absolute, parent-escaping (`..`), symlinked, and external-member manifest paths are rejected before any write in a purely synthetic directory without touching external sentinels, followed by a valid relative-path control (`regression_manifest_escape_and_external_member_rejected_before_write`).

## Paired Control vs. Candidate Observed Outcomes

Executed locally on macOS `26.6.2` (`Build 25G83`, `arm64`) with `rustc 1.100.1` and `cargo-machete 0.10.1` (`cargo +stable test --manifest-path fixtures/check-unused/Cargo.toml --locked --offline -- --nocapture`, `6 passed; 0 failed`):

| Member | Key | Resolved Identity | Kind | Opt | Target `cfg` | Control: Feature-by-Target Oracle | Checks | `Oracle_us` | Candidate A: `cargo-machete` (default) | Candidate B: `cargo-machete --with-metadata` |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: | --- | --- |
| `app` | `aliased` | `real-codec@1.0.0` | `normal` | no | — | `Necessary` | 8 | 3,412,795 | `Kept` | `Kept` |
| `app` | `core-util` | `core-util@1.0.0` | `normal` | no | — | `Necessary` | 8 | 3,493,343 | `Kept` | `Kept` |
| `app` | `demo-kit` | `demo-kit@1.0.0` | `normal` | yes | — | `Necessary` (breaks `examples(feature:demo)`; `lib(default)` passes) | 8 | 3,538,562 | `Kept` | `Kept` |
| `app` | `extra-fmt` | `extra-fmt@1.0.0` | `normal` | yes | — | `Necessary` (breaks `lib(feature:pretty)`) | 8 | 3,498,846 | `Kept` | `Kept` |
| `app` | `idle-crate` | `idle-crate@1.0.0` | `normal` | no | — | `Unused` (`8` checks passed; original untouched) | 8 | 3,619,507 | `Flagged` | `Flagged` |
| `app` | `proto-v1` | `shared-proto@1.0.0` | `normal` | no | — | `Necessary` | 8 | 3,453,707 | `Kept` | **False Positive (`Flagged`)** |
| `app` | `proto-v2` | `shared-proto@2.0.0` | `normal` | no | — | `Unused` (`8` checks passed) | 8 | 3,560,410 | `Flagged` | **False Negative (`Kept`)** |
| `app` | `win-only` | `win-only@1.0.0` | `normal` | no | `cfg(target_os = "windows")` | **`IncompleteCoverage`** (`8` host checks passed; refuses deletion) | 8 | 3,503,871 | `Kept` (lexical only) | `Kept` (lexical only) |
| `app` | `test-kit` | `test-kit@1.0.0` | `dev` | no | — | `Necessary` | 8 | 3,481,958 | `Kept` | `Kept` |
| `app` | `build-kit` | `build-kit@1.0.0` | `build` | no | — | `Necessary` | 8 | 342,106 | `Kept` | **False Positive (`Flagged`)** |
| `worker` | `shared-proto` | `shared-proto@2.0.0` | `normal` | no | — | `Necessary` | 1 | 57,869 | `Kept` | `Kept` |

### Key Empirical Findings

1. **`cargo-machete 0.10.1 --with-metadata` lost two controls and misclassified duplicate major versions**:
   - Raw JSON: `{"crates":[{"package_name":"app","manifest_path":".../crates/app/Cargo.toml","unused":["build-kit","idle-crate","proto-v1"],"ignored_used":[]}]}`.
   - **False positive on `build-kit`**: flagged an active `[build-dependencies]` crate used by `crates/app/build.rs`. Removing it breaks compilation.
   - **False positive on `proto-v1` + false negative on `proto-v2`**: with two major versions of `shared-proto` (`1.0.0` as `proto-v1`, used; `2.0.0` as `proto-v2`, unused), `--with-metadata` flagged the used `1.0.0` entry and kept the unused `2.0.0` entry.
2. **`cargo-machete 0.10.1` default (lexical) mode matched host-covered entries on this fixture, but lacks target-coverage and compiler soundness**:
   - Raw JSON: `{"crates":[{"package_name":"app","manifest_path":".../crates/app/Cargo.toml","unused":["idle-crate","proto-v2"],"ignored_used":[]}]}`.
   - It kept `win-only` solely because `win_only::win_handle()` appeared lexically in `src/lib.rs`, not because it modeled unavailable platform targets. As documented by `cargo-machete` itself, default mode is a fast lexical heuristic that does not resolve Cargo's module graph, feature matrices, custom `[lib] name` overrides, or target coverage.
3. **Feature-by-target copy-removal oracle proved every control and fail-closed boundary, but is expensive**:
   - Confirmed `demo-kit` is necessary via `examples(feature:demo)` even though `lib(default)` passes without it.
   - Confirmed `idle-crate` and `proto-v2` are genuinely unused without modifying any file in the original workspace (`before == after` snapshot verified).
   - Confirmed `win-only` passes all `8` host checks on macOS `arm64` when removed, demonstrating why host-only compilation must fail closed as `IncompleteCoverage` rather than justifying deletion.
   - Confirmed missing and malformed `Cargo.lock` fail closed without creating `Cargo.lock` on disk, and restoring `Cargo.lock` passes the post-failure control cleanly.

## Observed Cost Summary (Measured Only)

| Evaluator | Invocations | Wall-Clock Time | Relative Cost | Original Mutated? |
| --- | --- | ---: | ---: | --- |
| Metadata + lockfile resolution (`resolve_workspace`) | `1` lockfile read + `1` `cargo metadata` | `23,549 µs` (`73 µs` lock + `23,476 µs` meta) | `1.38×` machete fast | No |
| Candidate A: `cargo-machete` (default) | `1` process | `17,023 µs` (`17.0 ms`) | `1.0×` baseline | No |
| Candidate B: `cargo-machete --with-metadata` | `1` process | `100,202 µs` (`100.2 ms`) | `5.89×` machete fast | No |
| Control: Feature-by-target copy-removal oracle | `9` baseline + `81` per-dep `cargo check` runs (`90` total) | `35,414,113 µs` (`35.41 s`; baseline `3.39 s`) | `2,080×` machete fast | No (copies only) |

## Verification Environment and Omissions

- **Platform**: macOS `26.6.2` (`Build 25G83`, `arm64`)
- **Toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`, `rustfmt 1.11.0-stable (20ddd01716 2026-11-25)`, `clippy 0.1.100 (20ddd01716 2026-11-25)`
- **External tools checked locally** (none installed during investigation):
  - `cargo-machete 0.10.1` — **present and evaluated**
  - `cargo-udeps` — **not installed** (also requires Rust Nightly, outside Ruvek's Stable-only policy)
  - `cargo-shear` — **not installed**
  - `cargo-unused-features` — **not installed**
- **Commands executed** (all passed under `CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0`, isolated disposable `CARGO_TARGET_DIR`, `--locked --offline`):
  - `rustfmt --edition 2024 --check fixtures/check-unused/src/*.rs fixtures/check-unused/tests/*.rs` — **passed**
  - `cargo +stable test --manifest-path fixtures/check-unused/Cargo.toml --locked --offline -- --nocapture` — **passed** (`6 passed; 0 failed`)
  - `cargo +stable clippy --manifest-path fixtures/check-unused/Cargo.toml --all-targets --locked --offline -- -D warnings` — **passed** (`0 warnings`)

### Explicit Limits and Skipped Coverage

1. **Unavailable cross-platform targets**: `cfg(target_os = "windows")` was intentionally skipped for compilation on macOS `arm64` and classified as `IncompleteCoverage`; Linux and Windows host runs are not covered because `fixtures/check-unused/` is outside root `[workspace].members`.
2. **Other stable tools not evaluated**: `cargo-shear` and `cargo-unused-features` were not installed in the evaluation environment, and no tools were installed or fetched externally.
3. **Additional edge cases not yet modeled**: proc-macro crates whose usage occurs only via attribute/derive macros, `[lib] name = "..."` custom crate names, workspace-inherited `[workspace.dependencies]`, `#[cfg(feature = "...")]` combinations of 2+ features (power-set explosion), and bench targets (`--benches`).
4. **Scale cost**: Even on 2 tiny crates (11 direct dependencies), one-at-a-time copy-removal builds took `35.41 s`; on a realistic 20–50 crate workspace this `O(N × targets × features)` strategy is impractical as a default `ruvek check` step.
5. **Production integration**: Wiring into `crates/ruvek/src/check/unused` is intentionally excluded from this investigation PR.

## Decision

**Reject `cargo-machete --with-metadata`; defer adoption of `crates/ruvek/src/check/unused`.**

- `cargo-machete 0.10.1 --with-metadata` **loses two controls** (false positives on `build-kit` in `build.rs` and on used duplicate-major `proto-v1`, plus a false negative on unused `proto-v2`) and therefore fails the acceptance bar.
- `cargo-machete 0.10.1` default mode is fast (`17.0 ms`) and matched host-covered entries on this small fixture, but is a lexical heuristic with no Cargo target-coverage model, no resolved package identity, and known imprecision on custom library names and macro/cfg-gated references.
- The independent feature-by-target copy-removal oracle reproduces every correctness control and fail-closed boundary (`IncompleteCoverage` on unavailable targets and missing/malformed lockfiles), but its `O(N × targets × features)` wall-clock cost (`35.41 s` for 11 tiny deps) makes it unsuitable for direct adoption in `ruvek check`.
- Adoption into `crates/ruvek/src/check/unused` is **deferred** until a fast, sound, Stable-Rust compiler-backed design (or a hybrid lexical prefilter verified by targeted compiler checks with explicit `IncompleteCoverage` reporting) is evaluated alongside missing tools (`cargo-shear`) and Linux/Windows CI coverage.
