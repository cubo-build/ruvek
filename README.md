# Ruvek

<img src="assets/ruvek.svg" alt="Ruvek mark" width="88" height="88">

**An agent-first engineering framework for Rust.**

Ruvek stands for Rust Unified Verification & Execution Kit. It is designed for any Rust project, from applications and libraries to frameworks. The goal is to help agents understand a codebase, change it, and verify the result with evidence that people can review and reproduce.

Suppose an agent changes how a library loads its configuration. Ruvek should help it find the callers and relevant tests, identify which earlier results still apply, and record what it verified for the current revision. If a required check cannot run, the report should identify the missing evidence and explain how to complete verification. The agent and the reviewer should be able to work from that same report.

## Project status

This initial foundation contains the project philosophy, a minimal Cargo workspace, and hosted CI on Linux and Windows. Local macOS validation is described in the [contributing guide](CONTRIBUTING.md#local-macos-validation).

The planned CLI and Rust SDK will expose the same operations. Projects will be able to adopt optional modules incrementally through the `ruvek` facade, including planned benchmarking (`bench`) and sandbox modules.

Read the [philosophy](PHILOSOPHY.md) and [contributing guide](CONTRIBUTING.md). Ruvek is licensed under the [Apache License 2.0](LICENSE).
