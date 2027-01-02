# Ruvek

<img src="assets/ruvek.svg" alt="Ruvek mark" width="88" height="88">

**An agent-first engineering framework for Rust.**

Ruvek stands for Rust Unified Verification & Execution Kit. It is designed for any Rust project, from applications and libraries to frameworks. The goal is to help agents understand a codebase, change it, and verify the result with evidence that people can review and reproduce.

Suppose an agent changes how a library loads its configuration. Ruvek should help it find the callers and relevant tests, identify which earlier results still apply, and record what it verified for the current revision. If a required check cannot run, the report should identify the missing evidence and explain how to complete verification. The agent and the reviewer should be able to work from that same report.

## Project status

Ruvek has a Rust source verifier and hosted CI on Linux and Windows. Local macOS validation is described in the [contributing guide](CONTRIBUTING.md#local-macos-validation).

The Rust SDK exposes optional `ruvek::check` and `ruvek::build` modules. Benchmarking (`bench`) and sandbox modules are planned.

## Plan and run Cargo builds

Run `ruvek cargo check`, `ruvek cargo test`, or `ruvek cargo build` from your checkout. Arguments after the Cargo operation are passed through with their original boundaries. Library consumers can select `default-features = false, features = ["build"]` and use `ruvek::build::cargo::Request` to inspect the plan before executing it.

## Check Rust tests

Run `ruvek check [DIRECTORY]` to scan Rust sources recursively. The default is the current directory. The scan excludes `.git`, `target`, `fixtures`, `testdata`, `test-data`, and symbolic links.

The rule reports a syntactic path that can finish without a recognized assertion in supported `if` and `if let` shapes in native `#[test]` functions. It considers one unresolved branch choice and models explicit unit returns and simple `Result` returns. Supported `if let` patterns use `Some`, `Ok`, or `Err` with a wildcard, a plain binding, or a binding constrained to a boolean literal. The rule recognizes simple calls and immutable locals initialized by such calls as possible scrutinees, leaving constructor results outside this case.

The rule skips expected panics and paths that require analysis of unsupported syntax. Its scope excludes match expressions, loops, callbacks, macro expansion, name resolution, and the behavior of called functions. A clean scan covers only this rule and its supported shapes.

| Exit code | Meaning |
| --- | --- |
| `0` | The scan completed without a violation in scope. |
| `1` | The scan completed with a violation. |
| `2` | The scan was incomplete because the input was missing, unreadable, invalid, or empty, or the invocation was invalid. An incomplete scan takes precedence over any violations it also reports. |

### Check reports

`ruvek check [DIRECTORY] --format text` shows the full report. Use `--format json`
or its shorthand `--json` for the same evidence as a single JSON document on
stdout. The default command prints a terminal summary. A valid invocation that
encounters a scan error still produces a report and exits 2.

A Rust consumer can use `ruvek` with `default-features = false, features = ["check"]`.
Call `ruvek::check::check(root)` with a directory path, then inspect the returned
`CheckReport` or pass a writer to `write_text` or `write_json`. The report owns its
evidence and can be rendered again after the input changes.

The version 1 JSON report contains the following fields.

| Field | Meaning |
| --- | --- |
| `schema_version` | Integer `1`. Readers should check this before interpreting the report. |
| `scope` | `"."` identifies the requested directory as the root of relative locations. |
| `revision` | `"unavailable"` for a filesystem scan without verified revision provenance. |
| `tool` | Effective tool `name` and package `version`. |
| `outcome`, `complete` | `passed`, `violation`, or `incomplete`, plus a boolean indicating whether required analysis finished. |
| `coverage` | Counts of `selected` and `examined` source files, `read_errors`, `parse_errors`, and `discovery_errors`. Selected files include read and parse failures. Discovery errors can make that count partial. |
| `diagnostics` | Ordered entries with a stable `id`, `rule`, `status`, `message`, suggested `action`, `error_category`, `location`, and `excerpt`. |

Error categories are `discovery`, `read`, `parse`, and `empty`. A violation has
`null` as its error category. A location contains a root-relative `path` with
forward slashes and a `position` when available. Path strings replace non-Unicode
units with the Unicode replacement character. Positions use one-based `line` and
Unicode scalar `column`, with a zero-based UTF-8 byte range from `byte_start`
to exclusive `byte_end`. An excerpt contains `text` from the original source line,
its starting `column`, and a `truncated` flag. At most 120 Unicode scalars are kept
per excerpt. Unavailable positions and excerpts are `null`.

Read the [philosophy](PHILOSOPHY.md) and [contributing guide](CONTRIBUTING.md). Ruvek is licensed under the [Apache License 2.0](LICENSE).
