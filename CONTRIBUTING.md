# Contributing to Ruvek

Use stable Rust with Rustfmt and Clippy. From the repository root, run the same checks used in CI.

```sh
cargo +stable metadata --locked --offline --format-version 1
cargo +stable fmt --all -- --check
cargo +stable clippy --workspace --all-targets --locked --offline -- -D warnings
cargo +stable test --workspace --locked --offline
cargo +stable doc --workspace --no-deps --locked --offline
```

Keep each change focused. Describe what it changes and how you verified it. For bug fixes, provide a small reproduction or regression test when practical. Discuss changes to shared interfaces or verification behavior before doing substantial work. Keep secrets and private data out of submissions.
