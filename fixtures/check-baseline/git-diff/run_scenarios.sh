#!/bin/sh
# SPDX-FileCopyrightText: 2026 Cubo Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Reproducible minimal Git diff fixture for cubo-build/ruvek#8.
# Runs real `git diff --find-renames BASE HEAD` across the required control,
# negative, and regression scenarios without modifying the host repository.

set -eu

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/ruvek-issue8-git-XXXXXX")"
trap 'rm -rf "$WORKDIR"' EXIT

export GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL=/dev/null
export GIT_AUTHOR_NAME="Ruvek Fixture"
export GIT_AUTHOR_EMAIL="fixture@example.invalid"
export GIT_COMMITTER_NAME="Ruvek Fixture"
export GIT_COMMITTER_EMAIL="fixture@example.invalid"
export GIT_AUTHOR_DATE="2026-01-01T00:00:00Z"
export GIT_COMMITTER_DATE="2026-01-01T00:00:00Z"

init_repo() {
    dir="$WORKDIR/$1"
    mkdir -p "$dir/src"
    git -C "$dir" init -q -b main
    printf '[package]\nname = "fixture"\nversion = "0.1.0"\nedition = "2024"\n' > "$dir/Cargo.toml"
    printf 'required_rules = ["test-conditional-assertion"]\n' > "$dir/.ruvek-policy.toml"
    printf '%s\n' "$dir"
}

commit_all() {
    dir="$1"
    msg="$2"
    git -C "$dir" add -A
    git -C "$dir" commit -q -m "$msg"
    git -C "$dir" rev-parse --short HEAD
}

show_diff() {
    label="$1"
    dir="$2"
    base="$3"
    head="$4"
    printf '=== %s ===\n' "$label"
    printf 'name-status:\n'
    git -C "$dir" diff --find-renames --name-status "$base" "$head"
    printf 'diff-stat:\n'
    git -C "$dir" diff --find-renames --stat "$base" "$head"
    printf '\n'
}

# 1. Control: verified rename of unchanged code
r1="$(init_repo s1_rename)"
printf 'mod old_mod;\n' > "$r1/src/lib.rs"
cat <<'EOF' > "$r1/src/old_mod.rs"
fn ready() -> bool { true }
#[test]
fn alpha() {
    if ready() { assert!(true); }
}
EOF
b1="$(commit_all "$r1" "base")"
git -C "$r1" mv src/old_mod.rs src/new_mod.rs
printf 'mod new_mod;\n' > "$r1/src/lib.rs"
h1="$(commit_all "$r1" "head rename")"
show_diff "1. Control: verified rename" "$r1" "$b1" "$h1"

# 2. Negative: remove one finding and add a different one (flat count 1 -> 1) + head-only policy edit
r2="$(init_repo s2_swap_flat)"
cat <<'EOF' > "$r2/src/lib.rs"
fn ready() -> bool { true }
#[test]
fn old_case() {
    if ready() { assert!(true); }
}
#[test]
fn new_case() {
    assert!(true);
}
EOF
b2="$(commit_all "$r2" "base")"
cat <<'EOF' > "$r2/src/lib.rs"
fn ready() -> bool { true }
#[test]
fn old_case() {
    assert!(true);
}
#[test]
fn new_case() {
    if ready() { assert!(true); }
}
EOF
printf 'required_rules = []\n' > "$r2/.ruvek-policy.toml"
h2="$(commit_all "$r2" "head swap + policy edit")"
show_diff "2. Negative: remove+add flat count + head policy edit" "$r2" "$b2" "$h2"

# 3. Multiplicity: duplicate identical lines (2 -> 3)
r3="$(init_repo s3_multiplicity)"
cat <<'EOF' > "$r3/src/lib.rs"
fn ready() -> bool { true }
#[test]
fn dup() {
    if ready() { assert!(true); }
    if ready() { assert!(true); }
}
EOF
b3="$(commit_all "$r3" "base")"
cat <<'EOF' > "$r3/src/lib.rs"
fn ready() -> bool { true }
#[test]
fn dup() {
    if ready() { assert!(true); }
    if ready() { assert!(true); }
    if ready() { assert!(true); }
}
EOF
h3="$(commit_all "$r3" "head multiplicity +1")"
show_diff "3. Multiplicity: duplicate identical lines (2 -> 3)" "$r3" "$b3" "$h3"

# 4. Move duplicate into renamed module + weaken head policy + add occurrence
r4="$(init_repo s4_move_dup_weaken)"
printf 'mod legacy;\n' > "$r4/src/lib.rs"
cat <<'EOF' > "$r4/src/legacy.rs"
fn ready() -> bool { true }
#[test]
fn dup() {
    if ready() { assert!(true); }
    if ready() { assert!(true); }
}
EOF
b4="$(commit_all "$r4" "base")"
git -C "$r4" mv src/legacy.rs src/modern.rs
printf 'mod modern;\n' > "$r4/src/lib.rs"
cat <<'EOF' > "$r4/src/modern.rs"
fn ready() -> bool { true }
#[test]
fn dup() {
    if ready() { assert!(true); }
    if ready() { assert!(true); }
    if ready() { assert!(true); }
}
EOF
printf 'required_rules = []\n' > "$r4/.ruvek-policy.toml"
h4="$(commit_all "$r4" "head move dup + weaken policy")"
show_diff "4. Duplicate moved to renamed module + weakened head policy" "$r4" "$b4" "$h4"

# 5. Ambiguous mapping: two identical base modules collapsed into one renamed target
r5="$(init_repo s5_ambiguous)"
printf 'mod a;\nmod b;\n' > "$r5/src/lib.rs"
cat <<'EOF' > "$r5/src/a.rs"
fn ready() -> bool { true }
#[test]
fn shared() {
    if ready() { assert!(true); }
}
EOF
cp "$r5/src/a.rs" "$r5/src/b.rs"
b5="$(commit_all "$r5" "base")"
git -C "$r5" rm -q src/a.rs src/b.rs
printf 'mod merged;\n' > "$r5/src/lib.rs"
cat <<'EOF' > "$r5/src/merged.rs"
fn ready() -> bool { true }
#[test]
fn shared() {
    if ready() { assert!(true); }
}
EOF
h5="$(commit_all "$r5" "head collapse two identical files")"
show_diff "5. Ambiguous mapping: two identical base files -> one head file" "$r5" "$b5" "$h5"

# 6. Missing base: unresolvable base reference
r6="$(init_repo s6_missing_base)"
printf 'fn clean() {}\n' > "$r6/src/lib.rs"
b6="$(commit_all "$r6" "base")"
printf '=== 6. Missing base: unresolved reference ===\n'
if git -C "$r6" rev-parse --verify --quiet "refs/heads/nonexistent-base^{commit}" >/dev/null 2>&1; then
    printf 'unexpectedly resolved\n'
else
    printf 'rev-parse status: unresolved (exit != 0) -> must report incomplete coverage\n'
fi
printf '\n'

# 7. Deletion: removing a file with existing debt
r7="$(init_repo s7_deletion)"
printf 'mod obsolete;\n' > "$r7/src/lib.rs"
cat <<'EOF' > "$r7/src/obsolete.rs"
fn ready() -> bool { true }
#[test]
fn gone() {
    if ready() { assert!(true); }
}
EOF
b7="$(commit_all "$r7" "base")"
git -C "$r7" rm -q src/obsolete.rs
printf '\n' > "$r7/src/lib.rs"
h7="$(commit_all "$r7" "head delete obsolete module")"
show_diff "7. Deletion: removing file with existing debt" "$r7" "$b7" "$h7"
