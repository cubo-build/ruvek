# Observed Real Git Diff Outcomes (`cubo-build/ruvek#8`)

Recorded from `sh fixtures/check-baseline/git-diff/run_scenarios.sh`.

## Environment

- Platform: macOS 26.6.2 (arm64)
- Git: `git version 2.54.0 (Apple Git-157)`
- Rust build / test execution: **not executed** (skipped under local build freeze; only lightweight Git and formatting checks were run)

## Raw `git diff --find-renames BASE HEAD` Output

```text
=== 1. Control: verified rename ===
name-status:
M	src/lib.rs
R100	src/old_mod.rs	src/new_mod.rs
diff-stat:
 src/lib.rs                     | 2 +-
 src/{old_mod.rs => new_mod.rs} | 0
 2 files changed, 1 insertion(+), 1 deletion(-)

=== 2. Negative: remove+add flat count + head policy edit ===
name-status:
M	.ruvek-policy.toml
M	src/lib.rs
diff-stat:
 .ruvek-policy.toml | 2 +-
 src/lib.rs         | 4 ++--
 2 files changed, 3 insertions(+), 3 deletions(-)

=== 3. Multiplicity: duplicate identical lines (2 -> 3) ===
name-status:
M	src/lib.rs
diff-stat:
 src/lib.rs | 1 +
 1 file changed, 1 insertion(+)

=== 4. Duplicate moved to renamed module + weakened head policy ===
name-status:
M	.ruvek-policy.toml
M	src/lib.rs
R077	src/legacy.rs	src/modern.rs
diff-stat:
 .ruvek-policy.toml           | 2 +-
 src/lib.rs                   | 2 +-
 src/{legacy.rs => modern.rs} | 1 +
 3 files changed, 3 insertions(+), 2 deletions(-)

=== 5. Ambiguous mapping: two identical base files -> one head file ===
name-status:
D	src/b.rs
M	src/lib.rs
R100	src/a.rs	src/merged.rs
diff-stat:
 src/b.rs                | 5 -----
 src/lib.rs              | 3 +--
 src/{a.rs => merged.rs} | 0
 3 files changed, 1 insertion(+), 7 deletions(-)

=== 6. Missing base: unresolved reference ===
rev-parse status: unresolved (exit != 0) -> must report incomplete coverage

=== 7. Deletion: removing file with existing debt ===
name-status:
M	src/lib.rs
D	src/obsolete.rs
diff-stat:
 src/lib.rs      | 2 +-
 src/obsolete.rs | 5 -----
 2 files changed, 1 insertion(+), 6 deletions(-)
```

## Key Observations

1. **Scenario 1 (`R100`)**: Git verified the exact rename `src/old_mod.rs -> src/new_mod.rs`, enabling occurrence matching without treating moved debt as new.
2. **Scenario 2 (flat count 1 -> 1 + head policy edit)**: A file-level count baseline sees `1 == 1` and would pass; `git diff` shows both `.ruvek-policy.toml` and `src/lib.rs` changed. Loading policy from immutable `BASE` and matching by enclosing item (`old_case` vs `new_case`) is required to block the newly introduced occurrence.
3. **Scenario 3 (multiplicity 2 -> 3)**: Only 1 line is added, yet all three lines are textually identical. Multiset matching by `(rule, logical location, normalized message)` is required so 2 occurrences remain `existing` and only the 3rd is `new`.
4. **Scenario 4 (`R077` + head policy weakening)**: Git detects `R077` on the renamed module even with an added line, while `.ruvek-policy.toml` is modified on `HEAD`. Policy must be loaded from `BASE` so the added occurrence cannot disappear and existing debt is not silently erased.
5. **Scenario 5 (ambiguous rename tie-break)**: Even though `src/a.rs` and `src/b.rs` are byte-identical in `BASE`, `git diff --find-renames` silently tie-breaks into `R100 src/a.rs -> src/merged.rs` plus `D src/b.rs`. Relying solely on `git diff --find-renames` hides this ambiguity; the candidate must independently detect ambiguous origins/targets and report `incomplete` coverage.
6. **Scenario 6 (missing base)**: `git rev-parse --verify --quiet "refs/heads/nonexistent-base^{commit}"` exits non-zero; the comparator must fail closed with `incomplete` coverage rather than assuming an empty base.
7. **Scenario 7 (deletion)**: `D src/obsolete.rs` removes existing debt (`fixed_count = 1`) without masking unrelated additions.
