# Ruvek Philosophy

*An agent-first engineering framework for Rust.*

We want to make high-quality Rust software easier to understand, change, and verify. We design for autonomous agents first. A person reviewing a change should be able to read the same evidence, reproduce the result, and understand why it passed or failed.

Consider an agent that changes a pricing function to read an environment variable. Before editing, the agent needs to find the function, its callers, and the relevant tests. After editing, it needs to know which dependency changed, whether previous test results still apply, and what to run next. A reviewer should be able to answer those questions from the same report.

This example guides the design principles below.

## 1. One framework, one CLI

A project should be able to start with faster builds, stricter checks, or targeted tests. Each module declares what it needs. Enabling one should never require adopting the whole framework.

New projects can start with a full set of checks. Established projects can block new violations on the first pull request and reduce existing debt over time. A change must not erase evidence of a regression by quietly relaxing the policy that would have caught it.

## 2. Analyze enough to judge the change

Two changed lines can affect an entire workspace. Use the dependency graph, build configuration, and relevant inputs to determine the scope of analysis. Widen the scope when the impact is uncertain. A project-wide invariant still applies to the whole project, even when the user asks to review a single change.

## 3. Every verdict needs evidence

| Evidence | Outcome |
|---|---|
| All required checks completed and found no violation in scope | Pass for that scope |
| A check established a violation of an active rule | Block and show the evidence |
| A required check could not complete | Report an incomplete run, fail the check, and explain how to recover |
| A heuristic suggests a problem it cannot establish | Do not accuse the code. If verification was required, report it as incomplete |

Rules either block within their defined scope or are disabled. A tool's warning level is an input to analysis. The framework owns the final verdict. Informational measurements such as elapsed time are separate from policy violations.

## 4. Make each operation familiar

Use consistent verbs, options, types, and error conventions across modules. The CLI and the Rust SDK should invoke the same operations. Integrations should never need to parse terminal prose.

Require critical inputs at construction time. Model distinct states with distinct types. Keep implementation details private, redact secrets, and make public contracts easy to verify. Prefer additive changes. When a breaking change is unavoidable, provide a migration path.

When a shared contract changes, update the CLI, Rust SDK, affected modules, evidence contracts, and diagnostics together. Document what changed and how to adopt it in stages. Projects should be able to enable capabilities one at a time and keep reviewing evidence across supported contract versions during a transition.

## 5. Specialized modules depend on general capabilities

The core defines shared concepts such as workspace identity, revision, scope, capabilities, diagnostics, events, and artifacts. A specific linter, CI provider, or application framework belongs outside the core.

Share code when its consumers need the same behavior and guarantees. Keep different policies separate even when they happen to read the same file.

## 6. Own the interface to each dependency

Expose a stable facade for each capability. Keep third-party types, configuration details, and output formats behind adapters. An adapter for a small utility can be a private function. Interchangeable engines need an explicit contract and evidence that they honor it.

For example, an analysis adapter must preserve the distinction between a clean run, a real violation, and a tool that never ran. Replacing an engine is safe only when the replacement preserves the guarantees its callers rely on.

## 7. Give agents context before they edit

An agent should be able to find an existing implementation, inspect a signature, locate callers, discover relevant tests, and understand known effects. Each answer should identify the revision and configuration it describes. An unknown dependency must remain distinguishable from a verified absence of dependencies.

Applications can extend this map with their own concepts. For example, a web application can describe routes, permissions, and schemas while the core stays independent of any particular web framework.

## 8. Reuse work only when the result is trustworthy

Every feature, including optional modules, must work with the official Rust stable toolchain. All components and tests use the standard compiler. Use the least expensive analysis that provides sufficient evidence. Syntax can identify a candidate call. Semantic analysis can resolve the method. Runtime observation can establish what happened on a particular execution path.

Every reused result should have a traceable origin. Check inputs, toolchain, target, configuration, integrity, and trust boundaries. When reuse cannot be justified, recompute. An interrupted test run must never produce a reusable pass.

## 9. Make fixes reviewable

Show the proposed edits before applying them. Verify that the files still match the analyzed revision. Detect conflicting suggestions, respect the authorized scope, and validate the outcome. Before retrying an interrupted operation, establish what already happened.

## 10. Give people and agents the same result

Human-readable output explains what happened, where it happened, and how to reproduce it. Structured output preserves the contract version, execution ID, revision, target, status, evidence, and possible next actions. Progress events and cancellation must refer to the same execution.

## 11. Keep local execution open and complete

Local operation should require neither an account nor a hosted service. Remote caching should support an open protocol, an open client, and self-hosting. A remote outage should fall back to local work where policy permits. If a required guarantee cannot be met, surface that limitation explicitly.

## 12. Measure the complete task

Use the framework on its own development. Compare tools on equivalent work with recorded versions, resources, inputs, and cache state. Check missed defects, false positives, and false passes alongside time, CPU, memory, and disk usage.

For agent workflows, measure time to the first correct diagnosis, time to a verified pass, tokens per task, correction cycles, human interventions, duplicate computation across agents, and the share of eligible tasks completed autonomously. Include unsuccessful attempts. Count a task as finished only when its result has been verified.
