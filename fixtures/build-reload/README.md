# Build Reload Opt-In Adapter Investigation Fixture

Isolated evaluation fixture for issue `cubo-build/ruvek#80` ("Compare opt-in development reload with Cargo restart").

This directory is intentionally kept outside `crates/ruvek/src/` and outside the root `[workspace].members` list so production behavior, CLI commands, workspace dependencies, defaults, and CI workflows remain unchanged while ordinary supervised Cargo restart and a consumer-supplied opt-in reload adapter are compared on identical synthetic request streams.

Binary patching, ABI guarantees, and protocol-specific behavior are explicitly excluded. All comparisons operate on a deterministic, pure-`std` discrete-event harness with synthetic request streams and consumer-supplied reload adapters, plus a boundary cross-check against `ruvek::build::watch::WatchSession`.

## Contents

- `src/model.rs`: pure-`std` opaque domain types for edit specifications (`Compatible` vs. `Incompatible`), synthetic requests, per-request coherence outcomes (`Completed`, `Lost`, `Inconsistent`, `StaleServedAsCurrent`), retained adapter decisions, and run metrics.
- `src/adapter.rs`: protocol-neutral `ReloadAdapter` boundary and controlled synthetic adapters (`CoherentOptInAdapter`, `FailingApplyAdapter`, `TimeoutApplyAdapter`, `DroppingAdapter`, `MidFlightMutatingAdapter`, `StaleServingAdapter`).
- `src/engine.rs`: deterministic paired execution engine comparing `StrategyKind::ControlCargoRestart` against `StrategyKind::CandidateOptInAdapter` on identical `ScenarioInput` streams, tracking edit timestamp, first correct response timestamp, process identity, and adapter decisions, and rejecting process retention on lost requests, inconsistent output, or stale-as-current replies.
- `src/lib.rs`: public fixture facade and Markdown comparison table formatter.
- `tests/reload_investigation.rs`: 11 paired single-factor Control vs. Candidate scenarios (covering compatible in-flight coherence, burst streams, incompatible edits with restart reasons, apply failures/timeouts, adapter removal regression, and faulty-adapter rejection controls) plus a `ruvek::build::watch::WatchSession` boundary compatibility test.

## Running

Standalone Rust fixture verification (offline, Rust Stable):

```sh
rustfmt +stable --edition 2024 --check $(find fixtures/build-reload -name '*.rs' | sort)
cargo +stable test --manifest-path fixtures/build-reload/Cargo.toml --locked --offline -- --test-threads=1
cargo +stable clippy --manifest-path fixtures/build-reload/Cargo.toml --all-targets --locked --offline -- -D warnings
```

To print the raw paired comparison summary table:

```sh
cargo +stable test --manifest-path fixtures/build-reload/Cargo.toml --locked --offline --test reload_investigation observed_comparison_summary -- --nocapture --test-threads=1
```
