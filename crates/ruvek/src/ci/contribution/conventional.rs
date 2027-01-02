// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Pure Conventional Commits subject validation.

/// The Conventional Commits types accepted when Conventional Commits enforcement is enabled.
pub const CONVENTIONAL_TYPES: [&str; 11] = [
    "build", "chore", "ci", "docs", "feat", "fix", "perf", "refactor", "revert", "style", "test",
];

/// Returns `true` when `subject` matches `<type>(<scope>)!: <description>` (with optional scope
/// and `!`) using one of [`CONVENTIONAL_TYPES`].
#[must_use]
pub fn is_conventional_subject(subject: &str) -> bool {
    let Some(rest) = CONVENTIONAL_TYPES
        .iter()
        .find_map(|kind| subject.strip_prefix(kind))
    else {
        return false;
    };
    let rest = match rest.strip_prefix('(') {
        Some(scoped) => match scoped.split_once(')') {
            Some((scope, rest)) if !scope.is_empty() && !scope.contains('(') => rest,
            _ => return false,
        },
        None => rest,
    };
    let rest = rest.strip_prefix('!').unwrap_or(rest);
    rest.strip_prefix(": ")
        .and_then(|description| description.chars().next())
        .is_some_and(|first| !first.is_whitespace())
}

#[cfg(test)]
mod tests {
    use super::is_conventional_subject;

    #[test]
    fn subjects_follow_conventional_commits() {
        for subject in ["feat: x", "fix(ci): y", "feat(a: b)!: z", "ci!: w"] {
            assert!(is_conventional_subject(subject), "{subject}");
        }
        for subject in [
            "Feat: x",
            "feat:x",
            "feat: ",
            "feat:  x",
            "feat(): x",
            "feat((a)): x",
            "update contribution rules",
            "",
        ] {
            assert!(!is_conventional_subject(subject), "{subject}");
        }
    }
}
