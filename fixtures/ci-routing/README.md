# CI Build Routing Audit Investigation Fixture

Isolated evaluation fixture for issue `cubo-build/ruvek#68` ("Audit build routing in workflow steps").

This directory is intentionally kept outside `crates/ruvek/src/` and outside the root `[workspace].members` list so production behavior, CLI commands, workspace dependencies, defaults, and CI workflows remain unchanged while the control and candidate routing audit strategies are evaluated on identical synthetic inputs.

No workflow or script content from fixture inputs is ever executed; all analysis is static and reconciled strictly against synthetic captured invocation records.

## Contents

- `src/shell_words.rs`, `src/ci/shell_invocation.rs`, `src/ci/cargo_command.rs`: mechanically transferred pure-`std` modules from the W13 workflow analysis slice (`LICENSE-APACHE` and `LICENSE-MIT` preserved alongside).
- `src/model.rs`: pure-`std` domain types for routing policies, project wrappers, scoped exemptions, synthetic captured invocation records, step verdicts, and audit cost counters.
- `src/workflow.rs`: bounded pure-`std` local workflow YAML parser supporting static `strategy.matrix` expansion (`include`/`exclude` overrides) and dynamic matrix detection.
- `src/audit.rs`: side-by-side audit strategies on identical inputs:
  - `Strategy::ControlSurface`: top-level `run:` command matching only (no matrix override expansion, no wrapper/nested-script following, no dynamic-matrix/unknown-command gating, no invocation reconciliation).
  - `Strategy::CandidateReconciled`: bounded static matrix/wrapper/nested-script analysis reconciled against synthetic captured invocation records, failing closed on deviations and unverified unknown commands.
- `tests/routing_investigation.rs`: paired single-factor control/candidate experiments covering routed builds, scoped exemptions, direct deviations, matrix overrides, project wrappers, nested scripts, `noexec` controls, dynamic matrices, unknown commands without evidence, declared-vs-observed mismatches, and post-failure recovery.

## Running

Standalone Rust fixture verification (offline, Rust Stable):

```sh
cargo +stable test --manifest-path fixtures/ci-routing/Cargo.toml --offline -- --test-threads=1
cargo +stable clippy --manifest-path fixtures/ci-routing/Cargo.toml --all-targets --offline -- -D warnings
```

To print the raw observed paired comparison summary table:

```sh
cargo +stable test --manifest-path fixtures/ci-routing/Cargo.toml --offline --test routing_investigation observed_comparison_summary -- --nocapture --test-threads=1
```
