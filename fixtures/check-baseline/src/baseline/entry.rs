use std::fmt;
use std::path::{Component, Path};

use super::BaselineError;
use crate::Finding;

const SLUG_CHARS: usize = 80;
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Accepted debt: how many findings of one rule one key may keep.
///
/// ```
/// use ruvek_baseline_fixture::baseline::BaselineEntry;
///
/// let entry = BaselineEntry::new("safety-no-panic", "src/app.rs", 2);
/// assert_eq!(entry.file_name(), "safety-no-panic/src+app.rs-c5130dfcfbfe9b3a.toml");
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct BaselineEntry {
    rule: String,
    key: String,
    count: usize,
}

impl BaselineEntry {
    /// Creates an entry that accepts `count` findings of `rule` under `key`.
    pub fn new(rule: impl Into<String>, key: impl Into<String>, count: usize) -> Self {
        Self {
            rule: rule.into(),
            key: key.into(),
            count,
        }
    }

    /// The key a finding is counted under: its path, with `/` between components.
    ///
    /// # Errors
    ///
    /// [`BaselineError::NonUtf8Path`] when the path is not UTF-8: a lossy key could give two
    /// files one budget.
    pub fn key_of(finding: &Finding) -> Result<String, BaselineError> {
        path_key(finding.location().path())
    }

    /// The id of the rule.
    #[must_use]
    pub fn rule(&self) -> &str {
        &self.rule
    }

    /// What the findings are counted under.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// How many findings are accepted.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// The file of the entry below the baseline directory, the same on every platform:
    /// `<rule>/<readable key>-<FNV-1a hash of the key>.toml`, with `+` for `::` in rule ids.
    #[must_use]
    pub fn file_name(&self) -> String {
        let slug: String = self.key.chars().take(SLUG_CHARS).map(slug_char).collect();
        let dir = self.rule.replace("::", "+");
        format!("{dir}/{slug}-{:016x}.toml", fnv1a(&self.key))
    }
}

/// One key whose findings and accepted count differ.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct BaselineDiff {
    rule: String,
    key: String,
    baselined: usize,
    found: usize,
    pub(super) superseded_by: Option<String>,
}

impl BaselineDiff {
    pub(super) fn new(id: &super::ratchet::EntryId, baselined: usize, found: usize) -> Self {
        Self {
            rule: id.rule.clone(),
            key: id.key.clone(),
            baselined,
            found,
            superseded_by: None,
        }
    }

    pub(super) fn superseded(
        id: &super::ratchet::EntryId,
        baselined: usize,
        canonical: String,
    ) -> Self {
        Self {
            superseded_by: Some(canonical),
            ..Self::new(id, baselined, 0)
        }
    }

    /// The id of the rule.
    #[must_use]
    pub fn rule(&self) -> &str {
        &self.rule
    }

    /// What the findings are counted under.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// How many findings the baseline accepts; 0 when it has no entry.
    #[must_use]
    pub const fn baselined(&self) -> usize {
        self.baselined
    }

    /// How many findings there are now.
    #[must_use]
    pub const fn found(&self) -> usize {
        self.found
    }
}

impl fmt::Display for BaselineDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} `{}`: {} -> {}",
            self.rule, self.key, self.baselined, self.found
        )
    }
}

pub(crate) fn valid_rule_id(id: &str) -> bool {
    let allowed =
        |ch: char| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-' || ch == '_';
    !id.is_empty() && id.chars().all(allowed)
}

pub(super) fn valid_baseline_rule(id: &str) -> bool {
    valid_rule_id(id) || id.strip_prefix("clippy::").is_some_and(valid_rule_id)
}

fn path_key(path: &Path) -> Result<String, BaselineError> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::RootDir => parts.push(""),
            Component::Prefix(_) | Component::ParentDir | Component::Normal(_) => parts.push(
                component
                    .as_os_str()
                    .to_str()
                    .ok_or_else(|| BaselineError::NonUtf8Path(path.to_owned()))?,
            ),
        }
    }
    Ok(parts.join("/"))
}

fn slug_char(ch: char) -> char {
    match ch {
        '/' => '+',
        ch if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') => ch,
        _ => '_',
    }
}

fn fnv1a(text: &str) -> u64 {
    text.bytes().fold(FNV_OFFSET, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(FNV_PRIME)
    })
}

#[cfg(test)]
mod tests {
    use super::{BaselineDiff, BaselineEntry, fnv1a, valid_rule_id};
    use crate::{Finding, Location, Preset, RuleMetadata, Severity};

    const RULE: RuleMetadata = RuleMetadata::new(
        "no-panic",
        "Return errors.",
        Severity::Error,
        Preset::Recommended,
    );

    fn name(key: &str) -> String {
        BaselineEntry::new("no-panic", key, 1).file_name()
    }

    #[test]
    fn hashes_with_fnv1a_64() {
        assert_eq!(fnv1a(""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a("a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(fnv1a("foobar"), 0x8594_4171_f739_67e8);
    }

    #[test]
    fn file_names_are_deterministic_and_ignore_the_count() {
        let name = name("src/app.rs");
        assert_eq!(
            name,
            BaselineEntry::new("no-panic", "src/app.rs", 9).file_name()
        );
        assert!(name.starts_with("no-panic/src+app.rs-"));
        assert!(name.strip_suffix(".toml").is_some());
    }

    #[test]
    fn keys_that_share_a_slug_get_different_files() {
        assert_ne!(name("src/a b.rs"), name("src/a_b.rs"));
        assert_ne!(name("src/A.rs"), name("src/a.rs"));
        assert_ne!(name("src/a/b.rs"), name("src/a+b.rs"));
    }

    #[test]
    fn file_names_stay_short_and_plain() {
        let name = name(&"dir with ünïcode/".repeat(40));
        let file = name.strip_prefix("no-panic/").unwrap();
        assert_eq!(file.len(), 80 + 1 + 16 + 5);
        assert!(
            file.chars()
                .all(|ch| ch.is_ascii_alphanumeric() || "+-_.".contains(ch))
        );
    }

    #[test]
    fn a_finding_is_keyed_by_its_normalized_path() {
        let key = |path: &str| {
            BaselineEntry::key_of(&Finding::new(&RULE, Location::new(path, 4, 2), "x")).unwrap()
        };
        assert_eq!(key("src/app.rs"), "src/app.rs");
        assert_eq!(key("./src//app.rs"), "src/app.rs");
        assert_eq!(key("/abs/app.rs"), "/abs/app.rs");
    }

    #[cfg(unix)]
    #[test]
    fn a_path_that_is_not_utf8_has_no_key() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        use std::path::PathBuf;

        use crate::baseline::BaselineError;

        for name in [&b"src/\xff.rs"[..], &b"src/\xfe.rs"[..]] {
            let path = PathBuf::from(OsStr::from_bytes(name));
            let finding = Finding::new(&RULE, Location::new(path.clone(), 1, 1), "x");
            let error = BaselineEntry::key_of(&finding).unwrap_err();
            assert!(matches!(error, BaselineError::NonUtf8Path(rejected) if rejected == path));
        }
    }

    #[test]
    fn rule_ids_are_lowercase_words() {
        assert!(valid_rule_id("no-panic"));
        assert!(valid_rule_id("fn_loc_cap2"));
        for id in ["", "..", "a/b", "No-Panic", "a b", "a.b"] {
            assert!(!valid_rule_id(id), "{id}");
        }
    }

    #[test]
    fn a_diff_renders_both_counts() {
        let id = crate::baseline::ratchet::EntryId {
            rule: "no-panic".to_owned(),
            key: "src/app.rs".to_owned(),
        };
        let diff = BaselineDiff::new(&id, 3, 1);
        assert_eq!((diff.rule(), diff.key()), ("no-panic", "src/app.rs"));
        assert_eq!((diff.baselined(), diff.found()), (3, 1));
        assert_eq!(diff.to_string(), "no-panic `src/app.rs`: 3 -> 1");
    }
}
