#[cfg(any(feature = "ci", feature = "deps", feature = "docs"))]
pub(crate) fn glob(pattern: &str, path: &str) -> bool {
    let pattern: Vec<&str> = pattern.split('/').collect();
    let path: Vec<&str> = path.split('/').collect();
    pattern.len() == path.len()
        && pattern.iter().zip(&path).all(|(pattern, segment)| {
            let pattern: Vec<char> = pattern.chars().collect();
            let segment: Vec<char> = segment.chars().collect();
            wildcard(&pattern, &segment)
        })
}

#[cfg(feature = "arch")]
pub(crate) fn recursive_glob(pattern: &str, path: &str) -> bool {
    recursive(pattern, &path.split('/').collect::<Vec<_>>())
}

#[cfg(any(feature = "arch", feature = "patterns"))]
pub(crate) fn matches_path(patterns: &[String], path: &std::path::Path) -> bool {
    let Some(parts) = path
        .iter()
        .map(|part| part.to_str())
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    patterns.iter().any(|pattern| recursive(pattern, &parts))
}

#[cfg(any(feature = "arch", feature = "patterns"))]
fn recursive(pattern: &str, path: &[&str]) -> bool {
    let mut matched = vec![true];
    matched.resize(path.len() + 1, false);
    for part in pattern.split('/') {
        if part == "**" {
            spread(&mut matched);
        } else {
            matched = consume(part, path, &matched);
        }
    }
    matched.last().copied().unwrap_or(false)
}

#[cfg(any(feature = "arch", feature = "patterns"))]
fn spread(matched: &mut [bool]) {
    let mut preceding = false;
    for current in matched {
        preceding |= *current;
        *current = preceding;
    }
}

#[cfg(any(feature = "arch", feature = "patterns"))]
fn consume(pattern: &str, path: &[&str], matched: &[bool]) -> Vec<bool> {
    let pattern: Vec<_> = pattern.chars().collect();
    std::iter::once(false)
        .chain(path.iter().zip(matched).map(|(text, previous)| {
            *previous && wildcard(&pattern, &text.chars().collect::<Vec<_>>())
        }))
        .collect()
}

fn wildcard(pattern: &[char], text: &[char]) -> bool {
    let Some((&first, rest)) = pattern.split_first() else {
        return text.is_empty();
    };
    let next = text.split_first();
    match first {
        '*' => wildcard(rest, text) || next.is_some_and(|(_, tail)| wildcard(pattern, tail)),
        '?' => next.is_some_and(|(_, tail)| wildcard(rest, tail)),
        '[' => match class(rest) {
            Some((matches, after)) => {
                next.is_some_and(|(character, tail)| matches(*character) && wildcard(after, tail))
            }
            None => next.is_some_and(|(character, tail)| *character == '[' && wildcard(rest, tail)),
        },
        _ => next.is_some_and(|(character, tail)| *character == first && wildcard(rest, tail)),
    }
}

fn class(pattern: &[char]) -> Option<(impl Fn(char) -> bool, &[char])> {
    let (negate, mut body) = match pattern.split_first() {
        Some(('!' | '^', rest)) => (true, rest),
        _ => (false, pattern),
    };
    let mut ranges = Vec::new();
    loop {
        match body {
            [']', rest @ ..] if !ranges.is_empty() => {
                let matches = move |character: char| {
                    ranges
                        .iter()
                        .any(|(lo, hi)| (*lo..=*hi).contains(&character))
                        != negate
                };
                return Some((matches, rest));
            }
            [lo, '-', hi, rest @ ..] if *hi != ']' => {
                ranges.push((*lo, *hi));
                body = rest;
            }
            [character, rest @ ..] => {
                ranges.push((*character, *character));
                body = rest;
            }
            [] => return None,
        }
    }
}
