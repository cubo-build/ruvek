# ADR 0011: Local Package Inventory Completeness Evaluation

- **Issue**: `cubo-build/ruvek#69`
- **Status**: **Deferred** (paired control vs. candidate correctness verified across `13/13` local synthetic fixture tests on macOS `arm64` with Rust Stable `1.100.1`; adoption into `crates/ruvek/src/ci/package` is deferred until real-workspace scale measurements, standard SBOM schema adapters such as CycloneDX/SPDX, multi-target build-matrix coverage, cryptographic signature/provenance verification design, and Linux/Windows CI execution are verified)
- **Scope**: Reproducible isolated offline fixture and decision record only; production code under `crates/ruvek/src/`, CLI commands, public API, root workspace dependencies, presets, and CI workflows are unchanged.
- **Dependencies**: `cubo-build/ruvek#14` ([ADR 0002](0002-check-dependency-capabilities-identity.md))
- **Proposed integration point**: `crates/ruvek/src/ci/package`

## Context

Release consumers need to know which dependencies and third-party license notices actually ship in a packaged artifact. Before committing to a production implementation under `crates/ruvek/src/ci/package` or any publication workflow, issue `cubo-build/ruvek#69` evaluates what a purely local, offline package inventory check can prove—and what it cannot prove—by comparing a disposable package manifest and resolved dependency graph (by revision, target triple, and enabled feature set) against generated component and license/notice inventories.

Building on the resolved package identity and fail-closed lockfile/checksum boundaries established in [ADR 0002](0002-check-dependency-capabilities-identity.md) (`cubo-build/ruvek#14`), this investigation explicitly excludes signing infrastructure, cryptographic key management, installation, and publishing.

## Candidate Architecture (Isolated Fixture Only)

Production code under `crates/ruvek/src/` is untouched. The candidate is evaluated through a standalone pure-`std` workspace crate at [`fixtures/ci-package/`](../../fixtures/ci-package/) outside the root `[workspace].members` list, using Rust Stable (`edition = "2024"`, `publish = false`) with zero external crate dependencies:

- **Strict pure-`std` JSON and `Cargo.lock` parsing (`src/json.rs`, `src/lockfile.rs`)**: Parses `Cargo.lock` first (`Lock_us`) to bind `(name, version, source) -> Option<checksum>` and classify `Missing` or `Malformed` lockfiles before invoking Cargo, preventing `cargo metadata` from mutating a missing-lockfile workspace as a side effect.
- **Non-mutating offline graph resolution (`src/metadata.rs`)**: Invokes `cargo metadata --format-version=1 --offline --locked --filter-platform <target>` (`Meta_us`) with the requested feature flags, extracting resolved packages, `normal`/`build`/`dev` edges, `license`/`license_file` metadata, and package-root `LICENSE*`/`NOTICE*`/`COPYING*` files with deterministic FNV-1a content digests.
- **Typed inventories and copy-only mutation (`src/inventory.rs`)**: Represents `ComponentInventory` and `NoticeInventory` bound to `(schema_version, revision, target_triple, features, provenance)`, classifying non-workspace dependencies into `Shipped` (`normal`), `BuildTime` (`build` only), and `DevOnly` (`dev` only). All negative mutations operate strictly on disposable copies via `copy_bundle`, with byte-for-byte `snapshot_dir` verification confirming the original bundle is untouched.
- **Paired Control vs. Candidate evaluators (`src/evaluator.rs`)**:
  - **Control (`evaluate_control`)**: Scans direct dependency sections in `Cargo.toml` by crate name only, ignoring resolved transitive dependencies, versions, checksums, target triples, feature sets, license notices, `dev`-only separation, lockfile completeness, and provenance status.
  - **Candidate (`evaluate_candidate`)**: Verifies `(revision, target_triple, features)` coverage, rejects duplicate component `(name, version, source)` and notice `(name, version, source, notice_filename)` keys (including a duplicate `Shipped` entry following a `DevOnly` entry), matches every shipped and build-time transitive component by `(name, version, source, checksum, license, role)` with concrete dependency paths, verifies required notice presence, `source`/`license` identity (even when bytes and digest match), and content digests, tracks matched components and notices by index so extra/unmatched entries (including an extra `NOTICE` with a different source and license alongside a valid `NOTICE`) are rejected, keeps `DevOnly` components distinctly classified, fails closed (`Incomplete`) on missing/malformed `Cargo.lock` or missing checksums, and classifies unsigned local inventories as `LocalCompleteUnsigned` (`DeferredWithoutProvenance`) rather than distribution-ready.

## Fixture Inputs (Single-Factor Isolation)

All scenarios in [`fixtures/ci-package/tests/package_investigation.rs`](../../fixtures/ci-package/tests/package_investigation.rs) synthesize temporary offline Cargo workspaces using a local vendored directory source (`.cargo/config.toml` replacing `crates-io` with `vendor/`, real `.cargo-checksum.json` files, and an isolated per-test `CARGO_HOME`). The synthetic package `pkg-app 0.1.0` declares:

- **Direct + transitive normal dependencies**: `mid-lib 0.1.0` (`MIT`) -> `leaf-core 0.2.0` (`Apache-2.0`, carrying both `LICENSE-APACHE` and `NOTICE`).
- **Feature-gated optional dependency**: `extra-tls = ["dep:tls-addon"]` -> `tls-addon 0.3.0` (`Apache-2.0 OR MIT`).
- **Target-specific dependencies**: `mac-bridge 0.1.0` (`MIT`, `cfg(target_os = "macos")`) and `linux-bridge 0.1.0` (`Apache-2.0`, `cfg(target_os = "linux")`).
- **Build-time dependency**: `codegen-helper 0.1.0` (`MIT`, `[build-dependencies]`).
- **Development-only dependencies**: `test-harness 0.1.0` (`BSD-3-Clause`, `[dev-dependencies]`) -> transitive `dev-leaf 0.1.0` (`MIT`).
- **Optional external path dependency (incomplete-coverage fixture)**: `local-unchecksummed 0.1.0` outside the workspace root without a lockfile checksum.

Single-factor variations tested:

1. **Control (`clean-darwin-unsigned`)**: Clean inventory generated for `aarch64-apple-darwin` and `default` features; verifies `leaf-core 0.2.0` identity, checksum, license, and `NOTICE` evidence.
2. **Negative — removed transitive component in disposable copy (`remove-transitive-leaf`)**: Removes `leaf-core` only in a disposable copy of `components.json`; confirms original bundle is byte-for-byte unchanged and runs post-failure clean control.
3. **Negative — removed required notice in disposable copy (`remove-required-notice`)**: Removes `leaf-core`'s `NOTICE` record only in a disposable copy of `notices.json`; confirms original bundle is unchanged and runs post-failure clean control.
4. **Negative — revision and checksum drift in disposable copy**: Mutates `revision` and `leaf-core` checksum only in a disposable copy.
5. **Single-factor feature toggle (`feature-mismatch(extra-tls)` vs `feature-match(extra-tls)`)**: Checks the `default`-feature inventory against `--features extra-tls`, then checks a matching `extra-tls` inventory.
6. **Single-factor target triple switch (`target-mismatch(linux)` vs `target-match(linux)`)**: Checks the `aarch64-apple-darwin` inventory against `x86_64-unknown-linux-gnu` via `--filter-platform`, then checks a matching Linux inventory.
7. **Regression — development-only classification and unsigned provenance distinction (`dev-as-shipped`, `clean-darwin-unsigned` vs `clean-darwin-verified`)**: Verifies `test-harness` and `dev-leaf` remain classified as `DevOnly`, rejects misclassifying `test-harness` as `Shipped` in a disposable copy, and confirms `UnsignedLocal` (`LocalCompleteUnsigned` / `DeferredWithoutProvenance`) remains distinct from `VerifiedExternalReceipt` (`CompleteVerified` / `EligiblePendingExternalPolicy`).
8. **Incomplete coverage fail-closed (`missing-lockfile`, `malformed-lockfile`, `unchecksummed-path-dep`) + post-failure recovery**: Removes `Cargo.lock` (asserting the workspace is not mutated), corrupts `Cargo.lock`, restores it to confirm clean recovery, and tests an unchecksummed external path dependency.
9. **Regression — exclusive temp-dir collision preservation**: Pre-creates the exact first candidate path produced by `TempDirGuard::new_in` containing a sentinel file and exercises the real allocator via `TempDirGuard::new_in_with_seed`, confirming it retries onto the `-r1` suffix without deleting or modifying the pre-existing directory.
10. **Regression — notice `source`/`license` identity mismatch with identical bytes**: Alters `leaf-core`'s `NOTICE` record `source` and `license` in a disposable copy while preserving identical `byte_len` and `digest_hex`, confirming both mismatches are detected and followed by a clean post-failure control.
11. **Regression — duplicate component and notice keys**: Appends a duplicate `Shipped` `test-harness` entry after the valid `DevOnly` entry in a disposable copy of `components.json` and a duplicate `leaf-core` `NOTICE` entry in a disposable copy of `notices.json`, confirming both duplicates and `DevOnlyMisclassifiedAsShipped` are rejected without masking, followed by a clean post-failure control.
12. **Regression — extra unmatched notice alongside a valid notice**: Keeps the valid `leaf-core` `NOTICE` intact in a disposable copy and appends an extra `leaf-core` `NOTICE` with a different `source` and `license`, confirming index-based notice tracking rejects the extra entry as `UnexpectedNotice`, followed by a clean post-failure control.

## Paired Control vs. Candidate Observed Outcomes

Executed locally on macOS `26.6.2` (`Build 25G83`, `arm64`) with `rustc 1.100.1` (`cargo +stable test --manifest-path fixtures/ci-package/Cargo.toml --locked --offline -- --nocapture --test-threads=1`, `13 passed; 0 failed`, `1.47s` total test runtime):

| Scenario | Control (`evaluate_control`) | Candidate (`evaluate_candidate`) | Observed Behavior |
| --- | --- | --- | --- |
| Clean Darwin unsigned control | **False `Mismatch`** (`2` false findings: `linux-bridge`, `tls-addon`) | **`LocalCompleteUnsigned`** (`0` findings, `0` gaps, `DeferredWithoutProvenance`) | Control false-positives on target/feature-gated manifest entries; candidate matches all `3` shipped + `1` build + `5` notices and keeps distribution deferred without provenance |
| Clean Darwin verified receipt | **False `Mismatch`** (`2` findings) | **`CompleteVerified`** (`0` findings, `0` gaps, `EligiblePendingExternalPolicy`) | Candidate cleanly separates unsigned local evidence from verified external provenance |
| Remove transitive `leaf-core` (copy) | **Misses omission** (still reports only direct `linux-bridge`, `tls-addon`) | **`Mismatch`** (`1` finding: `MissingComponent` `leaf-core@0.2.0` via `pkg-app@0.1.0 --[normal]--> mid-lib@0.1.0 --[normal]--> leaf-core@0.2.0`) | Candidate locates exact transitive omission and dependency path; original untouched; post-failure clean control passes |
| Remove `leaf-core` `NOTICE` (copy) | **Misses omission** (`0` notices checked) | **`Mismatch`** (`1` finding: `MissingNotice` `leaf-core@0.2.0` `NOTICE`) | Candidate locates exact missing notice; original untouched; post-failure clean control passes |
| Revision & checksum drift (copy) | Ignores revision and checksums | **`Mismatch`** (`RevisionMismatch` + `IdentityMismatch` on `leaf-core` checksum) | Candidate rejects stale revision and altered checksum |
| Dev-only misclassified as shipped | Ignores role classification | **`Mismatch`** (`DevOnlyMisclassifiedAsShipped` on `test-harness@0.1.0`) | Candidate preserves distinct `DevOnly` classification for `test-harness@0.1.0` and `dev-leaf@0.1.0` |
| Feature mismatch (`extra-tls`) | Does not model features | **`Mismatch`** (`FeatureCoverageMismatch`, `MissingComponent` `tls-addon@0.3.0`, plus `2` missing notices); matching `extra-tls` bundle passes | Candidate detects feature-gated omissions accurately |
| Target mismatch (`linux` vs `darwin`) | Does not filter by target | **`Mismatch`** (`TargetCoverageMismatch`, `MissingComponent` `linux-bridge`, `UnexpectedComponent` `mac-bridge`, missing notice); matching Linux bundle passes | Candidate detects platform-specific dependency drift offline via `--filter-platform` |
| Missing `Cargo.lock` | **Ignores lockfile** (no gap) | **`Incomplete`** (`MissingLockfile`, `Meta_us = 0`, `Cargo.lock` not recreated) | Candidate fails closed before running Cargo without mutating the workspace; restoring `Cargo.lock` recovers cleanly |
| Malformed `Cargo.lock` | Ignores lockfile | **`Incomplete`** (`MalformedLockfile`) | Candidate fails closed before running Cargo |
| Unchecksummed external path dep | Ignores checksums | **`Incomplete`** (`MissingChecksum` on `local-unchecksummed@0.1.0`) | Candidate refuses to certify an unchecksummed shipped dependency |

## Observed Cost and Timing Breakdown (Measured Only)

Raw non-overlapping phase timings captured from `observed_paired_comparison_summary` (`unoptimized + debuginfo` test build on a shared macOS host under `load1 = 4.55 / 12` logical CPUs, normal memory pressure `kern.memorystatus_vm_pressure_level = 1`, no dedicated benchmark reservation window):

| Case | Evaluator | Verdict | Distribution | Shipped | Build | DevOnly | Notices | Findings | Gaps | `Lock_us` | `Meta_us` | `Parse_us` | `Cmp_us` | `Total_us` |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `clean-darwin-unsigned` | `control` | `Mismatch` | `BlockedByMismatch` | 6 | 0 | 0 | 0 | 2 | 0 | 0 | 22 | 67 | 3 | 93 |
| `clean-darwin-unsigned` | `candidate` | `LocalCompleteUnsigned` | `DeferredWithoutProvenance` | 3 | 1 | 2 | 5 | 0 | 0 | 54 | 18,385 | 150 | 56 | 18,690 |
| `clean-darwin-verified` | `control` | `Mismatch` | `BlockedByMismatch` | 6 | 0 | 0 | 0 | 2 | 0 | 0 | 22 | 70 | 3 | 95 |
| `clean-darwin-verified` | `candidate` | `CompleteVerified` | `EligiblePendingExternalPolicy` | 3 | 1 | 2 | 5 | 0 | 0 | 62 | 18,459 | 157 | 49 | 18,773 |
| `remove-transitive-leaf` | `control` | `Mismatch` | `BlockedByMismatch` | 6 | 0 | 0 | 0 | 2 | 0 | 0 | 26 | 72 | 3 | 102 |
| `remove-transitive-leaf` | `candidate` | `Mismatch` | `BlockedByMismatch` | 3 | 1 | 2 | 5 | 1 | 0 | 52 | 18,258 | 188 | 43 | 18,584 |
| `remove-required-notice` | `control` | `Mismatch` | `BlockedByMismatch` | 6 | 0 | 0 | 0 | 2 | 0 | 0 | 21 | 111 | 3 | 136 |
| `remove-required-notice` | `candidate` | `Mismatch` | `BlockedByMismatch` | 3 | 1 | 2 | 5 | 1 | 0 | 59 | 18,185 | 144 | 48 | 18,482 |
| `dev-as-shipped` | `control` | `Mismatch` | `BlockedByMismatch` | 6 | 0 | 0 | 0 | 2 | 0 | 0 | 22 | 82 | 3 | 107 |
| `dev-as-shipped` | `candidate` | `Mismatch` | `BlockedByMismatch` | 3 | 1 | 2 | 5 | 1 | 0 | 58 | 18,088 | 200 | 46 | 18,434 |
| `feature-mismatch(extra-tls)` | `control` | `Mismatch` | `BlockedByMismatch` | 6 | 0 | 0 | 0 | 2 | 0 | 0 | 29 | 85 | 3 | 117 |
| `feature-mismatch(extra-tls)` | `candidate` | `Mismatch` | `BlockedByMismatch` | 4 | 1 | 2 | 7 | 5 | 0 | 59 | 18,289 | 159 | 52 | 18,611 |
| `feature-match(extra-tls)` | `control` | `Mismatch` | `BlockedByMismatch` | 6 | 0 | 0 | 0 | 1 | 0 | 0 | 19 | 87 | 3 | 110 |
| `feature-match(extra-tls)` | `candidate` | `LocalCompleteUnsigned` | `DeferredWithoutProvenance` | 4 | 1 | 2 | 7 | 0 | 0 | 58 | 18,206 | 172 | 56 | 18,542 |
| `target-mismatch(linux)` | `control` | `Mismatch` | `BlockedByMismatch` | 6 | 0 | 0 | 0 | 2 | 0 | 0 | 24 | 78 | 3 | 106 |
| `target-mismatch(linux)` | `candidate` | `Mismatch` | `BlockedByMismatch` | 3 | 1 | 2 | 5 | 6 | 0 | 66 | 17,802 | 149 | 48 | 18,110 |
| `target-match(linux)` | `control` | `Mismatch` | `BlockedByMismatch` | 6 | 0 | 0 | 0 | 2 | 0 | 0 | 21 | 87 | 2 | 112 |
| `target-match(linux)` | `candidate` | `LocalCompleteUnsigned` | `DeferredWithoutProvenance` | 3 | 1 | 2 | 5 | 0 | 0 | 52 | 18,920 | 153 | 54 | 19,222 |
| `missing-lockfile` | `control` | `Mismatch` | `BlockedByMismatch` | 6 | 0 | 0 | 0 | 2 | 0 | 0 | 25 | 79 | 3 | 108 |
| `missing-lockfile` | `candidate` | `Incomplete` | `BlockedByIncompleteCoverage` | 0 | 0 | 0 | 0 | 0 | 1 | 4 | 0 | 158 | 0 | 178 |
| `unchecksummed-path-dep` | `control` | `Mismatch` | `BlockedByMismatch` | 7 | 0 | 0 | 0 | 2 | 0 | 0 | 39 | 100 | 5 | 146 |
| `unchecksummed-path-dep` | `candidate` | `Incomplete` | `BlockedByIncompleteCoverage` | 4 | 1 | 2 | 6 | 0 | 1 | 81 | 21,467 | 169 | 62 | 21,846 |

### Measured Cost Observations

- **Subprocess resolution dominates candidate latency**: `Meta_us` (`cargo metadata --format-version=1 --offline --locked --filter-platform <target>` plus JSON parsing and notice file hashing) accounts for `~17.8–21.5 ms` per `(target, feature-set)` evaluation, whereas `Lock_us` is `52–81 µs`, `Parse_us` is `144–200 µs`, and `Cmp_us` is `43–62 µs`.
- **Fail-closed short-circuit avoids Cargo overhead**: On `missing-lockfile`, candidate aborts before invoking `cargo metadata` (`Meta_us = 0`, `Total_us = 178 µs`) and preserves workspace immutability.
- **Cost trade-off vs. control**: The naive `Cargo.toml` control runs in `93–146 µs` (`~160x` faster on this 8-crate fixture), but produces both false positives on target/feature-gated entries and false negatives on transitive omissions, missing notices, dev-only misclassifications, and missing lockfiles/checksums.

## Verification Environment and Omissions

- **Platform**: macOS `26.6.2` (`Build 25G83`, `arm64`)
- **Toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`, `rustfmt 1.11.0-stable (20ddd01716 2026-11-25)`, `clippy 0.1.100 (20ddd01716 2026-11-25)`
- **Commands executed** (under `CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0`, isolated disposable `CARGO_TARGET_DIR`, `--locked --offline`):
  - `rustfmt --edition 2024 --check $(find fixtures/ci-package -name '*.rs' | sort)` — **passed**
  - `cargo +stable test --manifest-path fixtures/ci-package/Cargo.toml --locked --offline -- --nocapture --test-threads=1` — **passed** (`13 passed; 0 failed`)
  - `cargo +stable clippy --manifest-path fixtures/ci-package/Cargo.toml --all-targets --locked --offline -- -D warnings` — **passed** (`0 warnings`)

### Explicit Limits and Skipped Coverage

1. **No cryptographic signing or provenance verification**: Per issue scope, signing infrastructure, key distribution, installation, and publishing are excluded. `ProvenanceStatus::VerifiedExternalReceipt` is modeled strictly as a classification boundary to prove separation from `UnsignedLocal`; real signature verification (e.g., Sigstore/SLSA/OpenSSH/in-toto) is unimplemented and deferred.
2. **Custom fixture JSON schema only**: The fixture uses a minimal self-contained JSON schema (`components.json`, `notices.json`) rather than standard CycloneDX, SPDX, or `cargo-about` / `cargo-auditable` formats.
3. **Graph-level evidence, not binary-level proof**: `cargo metadata --filter-platform` proves which Rust crates Cargo resolves for a `(target, feature-set)` pair, not which symbols/native C libraries are linked into a final release binary or shipped inside an archive.
4. **Cross-platform CI execution**: Verified locally on macOS `arm64` only (though Linux `x86_64-unknown-linux-gnu` target filtering was exercised offline via `--filter-platform`). Native Linux and Windows execution is not covered because `fixtures/ci-package/` is intentionally outside root `[workspace].members`.
5. **No large-workspace scale benchmark**: Timings are from an 8–9 crate synthetic fixture in a debug test build on a shared host; large multi-crate workspaces and multi-target release matrices were not benchmarked.
6. **Production integration excluded**: Wiring into `crates/ruvek/src/ci/package`, CLI subcommands, and `ruvek` report schemas is intentionally excluded from this investigation.

## Decision

**Defer adoption.**

The isolated offline fixture demonstrates what a local package inventory check *can* prove cleanly: by binding resolved `(name, version, source, checksum, license, role)` identities and notice digests to `(revision, target_triple, features)`, the candidate eliminates both the false positives and false negatives of naive manifest-only checking, locates omitted transitive components and required notices in disposable copies without mutating originals, keeps `DevOnly` dependencies distinctly classified, fails closed on missing/malformed lockfiles and unchecksummed dependencies without mutating the workspace, and refuses to certify unsigned local inventories as distribution-ready (`DeferredWithoutProvenance`).

However, adoption into `crates/ruvek/src/ci/package` is **deferred** because distribution decisions require verified cryptographic provenance (excluded here), standard SBOM/notice format interoperability (CycloneDX/SPDX) and native/binary-level verification boundaries are not yet specified, and large-workspace multi-target cost plus Linux/Windows CI execution remain unverified.
