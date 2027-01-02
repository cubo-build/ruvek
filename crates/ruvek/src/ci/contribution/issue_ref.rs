const KEYWORDS: [&[u8]; 10] = [
    b"fixes",
    b"fixed",
    b"fix",
    b"closes",
    b"closed",
    b"close",
    b"resolves",
    b"resolved",
    b"resolve",
    b"part of",
];

pub(super) fn visible(body: &str) -> String {
    let mut shown = String::with_capacity(body.len());
    let mut rest = body;
    while let Some((before, comment)) = rest.split_once("<!--") {
        let Some((_, after)) = comment.split_once("-->") else {
            break;
        };
        shown.push_str(before);
        rest = after;
    }
    shown.push_str(rest);
    shown
}

pub(super) fn links(text: &str) -> bool {
    text.to_ascii_lowercase()
        .lines()
        .any(|line| starts(line).any(link_at))
}

pub(super) fn starts(line: &str) -> impl Iterator<Item = &[u8]> {
    let mut previous = None;
    line.char_indices().filter_map(move |(index, current)| {
        let boundary = previous.is_none_or(|before: char| !before.is_alphanumeric());
        previous = Some(current);
        boundary.then(|| line.as_bytes().get(index..)).flatten()
    })
}

pub(super) fn next_char(tail: &[u8]) -> Option<char> {
    std::str::from_utf8(tail).ok()?.chars().next()
}

fn link_at(text: &[u8]) -> bool {
    KEYWORDS.iter().any(|keyword| {
        text.strip_prefix(*keyword)
            .map(|rest| rest.strip_prefix(b":").unwrap_or(rest))
            .and_then(skip_spaces)
            .is_some_and(|rest| issue(repository(rest).unwrap_or(rest)))
    })
}

fn repository(text: &[u8]) -> Option<&[u8]> {
    let part = |text: &[u8]| {
        text.iter()
            .take_while(|&&byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
            .count()
    };
    let owner = part(text);
    let rest = text.get(owner..)?.strip_prefix(b"/")?;
    let name = part(rest);
    (owner > 0 && name > 0).then(|| rest.get(name..)).flatten()
}

fn issue(text: &[u8]) -> bool {
    let Some(number) = text.strip_prefix(b"#") else {
        return false;
    };
    let digits = number
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    let leading = number.first().is_some_and(|&byte| byte != b'0');
    let end = number
        .get(digits..)
        .and_then(next_char)
        .is_none_or(|next| !next.is_alphanumeric() && next != '_');
    digits > 0 && leading && end
}

fn skip_spaces(rest: &[u8]) -> Option<&[u8]> {
    let spaces = rest.iter().take_while(|&&byte| byte == b' ').count();
    (spaces > 0).then(|| rest.get(spaces..)).flatten()
}
#[cfg(test)]
mod tests {
    use super::{links, visible};

    #[test]
    fn finds_closing_keywords_with_word_boundaries() {
        for text in [
            "Fixes #31",
            "closes: #2.",
            "x\nResolved  org/repo#7",
            "(part of #9)",
            "fix #1",
            "\u{e9}t\u{e9}: Fixes #31 \u{e9}",
            "Fixes #31\u{2014}",
        ] {
            assert!(links(text), "{text}");
        }
        for text in [
            "pr\u{e9}fixes #31",
            "Fixes #31\u{e9}",
            "\u{e9}Fixes #31",
            "prefixes #31",
            "Fixes #0",
            "Fixes #3x",
            "Fixes#3",
            "Fixes\n#3",
            "See #4",
        ] {
            assert!(!links(text), "{text}");
        }
    }

    #[test]
    fn hides_closed_html_comments_only() {
        assert_eq!(visible("a<!-- Fixes #1 -->b<!--c"), "ab<!--c");
        assert!(!links(&visible("<!--\nFixes #1\n-->")));
    }
}
