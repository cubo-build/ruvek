# Contributing to Ruvek

Every feature, including optional modules, must build and pass its tests with the official Rust stable toolchain. No component requires another compiler. Use Rustfmt and Clippy from the stable toolchain.

Hosted CI runs on Linux and Windows. From the repository root, fetch the locked dependencies before running the checks on a cold Cargo cache.

```sh
cargo +stable fetch --locked
cargo +stable metadata --locked --offline --format-version 1
cargo +stable fmt --all -- --check
cargo +stable clippy --workspace --all-targets --locked --offline -- -D warnings
cargo +stable test --workspace --locked --offline
cargo +stable doc --workspace --no-deps --locked --offline
```

Keep each change focused. Describe what it changes and how you verified it. For bug fixes, provide a small reproduction or regression test when practical. Discuss changes to shared interfaces or verification behavior before doing substantial work. Keep secrets and private data out of submissions.

## Local macOS validation

Validate locally on macOS when a change affects behavior on that platform. Run the checks only from a clean checkout of a revision you have reviewed and trust. Review changes to build scripts, tests, dependencies, and any other code the checks can execute before running them.

Record the following in the pull request:

- The full tested commit SHA (`git rev-parse HEAD`), the macOS version, and the architecture.
- The official stable Rust version (`rustc +stable --version`).
- The exact commands and the result of each check. Identify failures, checks you could not complete, and checks you did not run, with the reason and any coverage limitations.

Report a pass only for checks that completed successfully on the recorded revision. Omit machine identifiers, usernames, local paths, and other private information from the record.
