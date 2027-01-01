# Ruvek

<img src="assets/ruvek.svg" alt="Ruvek mark" width="88" height="88">

**An agent-first engineering framework for Rust.**

Ruvek stands for Rust Unified Verification & Execution Kit. It is designed for any Rust project, from applications and libraries to frameworks. The goal is to help agents understand a codebase, change it, and verify the result with evidence that people can review and reproduce.

Suppose an agent changes how a library loads its configuration. Ruvek should help it find the callers and relevant tests, identify which earlier results still apply, and record what it verified for the current revision. If a required check cannot run, the report should identify the missing evidence and explain how to complete verification. The agent and the reviewer should be able to work from that same report.

## Project status

Ruvek has a Rust source verifier and hosted CI on Linux and Windows. Local macOS validation is described in the [contributing guide](CONTRIBUTING.md#local-macos-validation).

The planned Rust SDK will expose the same operations as the CLI. Projects will be able to adopt optional modules incrementally through the `ruvek` facade, including planned benchmarking (`bench`) and sandbox modules.

## Check Rust tests

Run `ruvek check [DIRECTORY]` to scan Rust sources recursively. The default is the current directory. The scan excludes `.git`, `target`, `fixtures`, `testdata`, `test-data`, and symbolic links.

The rule reports a syntactic path that can finish without a recognized assertion in supported `if` and `if let` shapes in native `#[test]` functions. It considers one unresolved branch choice and models explicit unit returns and simple `Result` returns. Supported `if let` patterns use `Some`, `Ok`, or `Err` with a wildcard, a plain binding, or a binding constrained to a boolean literal. The rule recognizes simple calls and immutable locals initialized by such calls as possible scrutinees, leaving constructor results outside this case.

The rule skips expected panics and paths that require analysis of unsupported syntax. Its scope excludes match expressions, loops, callbacks, macro expansion, name resolution, and the behavior of called functions. A clean scan covers only this rule and its supported shapes.

| Exit code | Meaning |
| --- | --- |
| `0` | The scan completed without a violation in scope. |
| `1` | The scan completed with a violation. |
| `2` | The scan was incomplete because the input was missing, unreadable, invalid, or empty, or the invocation was invalid. An incomplete scan takes precedence over any violations it also reports. |

## Check PostgreSQL migrations

Run `ruvek check --postgres-migration migrations/001.sql migrations/002.sql` to declare
the exact files to check as PostgreSQL migrations. This invocation selects only
those files. The default `ruvek check [DIRECTORY]` continues to select Rust sources.

The rule reports the position of `CREATE` in a top-level
`CREATE [UNIQUE] INDEX CONCURRENTLY` inside an explicit transaction in the same file.
Exit status is `0` for a completed check with no findings, `1` for a violation,
and `2` for missing or unreadable input or incomplete analysis. Incompleteness
takes priority when another selected file has a violation.

Supply plain SQL after any template or client expansion. The check does not parse
full SQL grammar, follow dynamic SQL, infer transactions added by a migration
runner, estimate locks, or connect to a database.

Read the [philosophy](PHILOSOPHY.md) and [contributing guide](CONTRIBUTING.md). Ruvek is licensed under the [Apache License 2.0](LICENSE).
