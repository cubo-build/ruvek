use std::collections::{BTreeSet, VecDeque};

const MAX_CHAR_DFA_STATES: usize = 2048;
const MAX_PRODUCT_STATES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PrefixMatch {
    NoMatch,
    AllExcluded,
    HasUnexcluded,
}

pub(super) fn is_glob(pattern: &str) -> bool {
    pattern.contains(['*', '?', '['])
}

pub(super) fn glob(pattern: &str, path: &str) -> bool {
    let pattern: Vec<&str> = pattern.split('/').collect();
    let path: Vec<&str> = path.split('/').collect();
    pattern.len() == path.len()
        && pattern.iter().zip(&path).all(|(pattern, segment)| {
            let pattern: Vec<char> = pattern.chars().collect();
            let segment: Vec<char> = segment.chars().collect();
            wildcard(&pattern, &segment)
        })
}

pub(super) fn recursive_glob(pattern: &str, path: &str) -> bool {
    recursive(pattern, &path.split('/').collect::<Vec<_>>())
}

pub(super) fn match_viable_prefix(pattern: &str, prefix: &str, excludes: &[String]) -> PrefixMatch {
    let p_nfa = SegmentNfa::new(pattern);
    let mut p_state = p_nfa.initial_state();
    for seg in prefix.split('/') {
        p_state = p_nfa.step_concrete(&p_state, seg);
    }
    if !p_nfa.can_accept_after_nonempty_tail(&p_state) {
        return PrefixMatch::NoMatch;
    }
    if excludes.is_empty() {
        return PrefixMatch::HasUnexcluded;
    }

    let prefix_slash = format!("{prefix}/");
    let mut lit_excludes: Vec<Vec<&str>> = Vec::new();
    let mut glob_excludes: Vec<(SegmentNfa<'_>, Vec<bool>, Vec<bool>)> = Vec::new();

    for excl in excludes {
        if is_glob(excl) {
            let e_nfa = SegmentNfa::new(excl);
            let mut e_state = e_nfa.initial_state();
            for seg in prefix.split('/') {
                e_state = e_nfa.step_concrete(&e_state, seg);
            }
            if e_nfa.can_accept_after_nonempty_tail(&e_state) {
                let e_sat = e_nfa.satisfiable_parts();
                glob_excludes.push((e_nfa, e_state, e_sat));
            }
        } else if prefix == excl || prefix.starts_with(&format!("{excl}/")) {
            return PrefixMatch::AllExcluded;
        } else if let Some(rem) = excl.strip_prefix(&prefix_slash)
            && !rem.is_empty()
        {
            lit_excludes.push(rem.split('/').collect());
        }
    }

    if lit_excludes.is_empty() && glob_excludes.is_empty() {
        return PrefixMatch::HasUnexcluded;
    }

    let p_sat = p_nfa.satisfiable_parts();
    let initial = ProductState {
        p_state,
        lit_states: vec![Some(0); lit_excludes.len()],
        glob_states: glob_excludes.iter().map(|(_, s, _)| s.clone()).collect(),
    };

    let is_unexcluded_accept = |st: &ProductState| -> bool {
        if !st.p_state[p_nfa.parts.len()] {
            return false;
        }
        let lit_hit = st
            .lit_states
            .iter()
            .enumerate()
            .any(|(i, s)| *s == Some(lit_excludes[i].len()));
        if lit_hit {
            return false;
        }
        let glob_hit = st
            .glob_states
            .iter()
            .enumerate()
            .any(|(i, s)| s[glob_excludes[i].0.parts.len()]);
        !glob_hit
    };

    let mut visited = BTreeSet::new();
    visited.insert(initial.clone());
    let mut queue = VecDeque::new();
    queue.push_back(initial);

    while let Some(cur) = queue.pop_front() {
        for probe in ["__ruvek_probe__", "a"] {
            let next_p = p_nfa.step_concrete(&cur.p_state, probe);
            if !next_p[p_nfa.parts.len()] {
                continue;
            }
            let lit_hit = cur.lit_states.iter().enumerate().any(|(i, state)| {
                let parts = &lit_excludes[i];
                match *state {
                    Some(pos) if pos == parts.len() => true,
                    Some(pos) if parts[pos] == probe => pos + 1 == parts.len(),
                    _ => false,
                }
            });
            if lit_hit {
                continue;
            }
            let glob_hit = cur.glob_states.iter().enumerate().any(|(i, state)| {
                let next_g = glob_excludes[i].0.step_concrete(state, probe);
                next_g[glob_excludes[i].0.parts.len()]
            });
            if !glob_hit {
                return PrefixMatch::HasUnexcluded;
            }
        }

        let mut enabled: Vec<Vec<WildToken>> = Vec::new();
        let mut p_indices: Vec<Option<usize>> = vec![None; p_nfa.parts.len()];
        for (idx, opt) in p_nfa.parsed.iter().enumerate() {
            if cur.p_state[idx]
                && let Some(tokens) = opt
            {
                p_indices[idx] = Some(intern_tokens(&mut enabled, tokens));
            }
        }

        let mut lit_indices: Vec<Option<usize>> = vec![None; lit_excludes.len()];
        for (j, parts) in lit_excludes.iter().enumerate() {
            if let Some(pos) = cur.lit_states[j]
                && pos < parts.len()
            {
                let lit_toks: Vec<WildToken> = parts[pos].chars().map(WildToken::Literal).collect();
                lit_indices[j] = Some(intern_tokens(&mut enabled, &lit_toks));
            }
        }

        let mut glob_indices: Vec<Vec<Option<usize>>> = Vec::with_capacity(glob_excludes.len());
        for (j, (e_nfa, _, _)) in glob_excludes.iter().enumerate() {
            let mut indices = vec![None; e_nfa.parts.len()];
            for (idx, opt) in e_nfa.parsed.iter().enumerate() {
                if cur.glob_states[j][idx]
                    && let Some(tokens) = opt
                {
                    indices[idx] = Some(intern_tokens(&mut enabled, tokens));
                }
            }
            glob_indices.push(indices);
        }

        let Some(masks) = realizable_match_masks(&enabled) else {
            return PrefixMatch::HasUnexcluded;
        };

        for mask in masks {
            let next_p = p_nfa.step_with_mask(&cur.p_state, &p_indices, &mask);
            if !p_nfa.can_reach_accept(&next_p, &p_sat) {
                continue;
            }

            let next_lits: Vec<Option<usize>> = cur
                .lit_states
                .iter()
                .enumerate()
                .map(|(j, state)| {
                    let parts = &lit_excludes[j];
                    match *state {
                        Some(pos) if pos == parts.len() => Some(pos),
                        Some(pos) if lit_indices[j].is_some_and(|k| mask[k]) => Some(pos + 1),
                        _ => None,
                    }
                })
                .collect();

            let next_globs: Vec<Vec<bool>> = cur
                .glob_states
                .iter()
                .enumerate()
                .map(|(j, state)| {
                    let (e_nfa, _, e_sat) = &glob_excludes[j];
                    let mut next_g = e_nfa.step_with_mask(state, &glob_indices[j], &mask);
                    if !e_nfa.can_reach_accept(&next_g, e_sat) {
                        next_g.fill(false);
                    }
                    next_g
                })
                .collect();

            let next_state = ProductState {
                p_state: next_p,
                lit_states: next_lits,
                glob_states: next_globs,
            };

            if is_unexcluded_accept(&next_state) {
                return PrefixMatch::HasUnexcluded;
            }
            if visited.insert(next_state.clone()) {
                if visited.len() > MAX_PRODUCT_STATES {
                    return PrefixMatch::HasUnexcluded;
                }
                queue.push_back(next_state);
            }
        }
    }

    PrefixMatch::AllExcluded
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ProductState {
    p_state: Vec<bool>,
    lit_states: Vec<Option<usize>>,
    glob_states: Vec<Vec<bool>>,
}

struct SegmentNfa<'a> {
    parts: Vec<&'a str>,
    parsed: Vec<Option<Vec<WildToken>>>,
    recursive: bool,
}

impl<'a> SegmentNfa<'a> {
    fn new(pattern: &'a str) -> Self {
        let recursive = pattern.contains("**");
        let parts: Vec<&'a str> = pattern.split('/').collect();
        let parsed = parts
            .iter()
            .map(|&part| {
                if recursive && part == "**" {
                    None
                } else {
                    Some(parse_wildcard_tokens(part))
                }
            })
            .collect();
        Self {
            parts,
            parsed,
            recursive,
        }
    }

    fn initial_state(&self) -> Vec<bool> {
        let mut state = vec![false; self.parts.len() + 1];
        state[0] = true;
        self.close_epsilon(&mut state);
        state
    }

    fn close_epsilon(&self, state: &mut [bool]) {
        if self.recursive {
            for (idx, part) in self.parts.iter().enumerate() {
                if *part == "**" && state[idx] {
                    state[idx + 1] = true;
                }
            }
        }
    }

    fn step_concrete(&self, state: &[bool], segment: &str) -> Vec<bool> {
        let seg_chars: Vec<char> = segment.chars().collect();
        let mut next = vec![false; self.parts.len() + 1];
        for (idx, opt) in self.parsed.iter().enumerate() {
            if !state[idx] {
                continue;
            }
            match opt {
                None => next[idx] = true,
                Some(tokens) => {
                    if tokens_match(tokens, &seg_chars) {
                        next[idx + 1] = true;
                    }
                }
            }
        }
        self.close_epsilon(&mut next);
        next
    }

    fn step_with_mask(
        &self,
        state: &[bool],
        indices: &[Option<usize>],
        mask: &[bool],
    ) -> Vec<bool> {
        let mut next = vec![false; self.parts.len() + 1];
        for (idx, opt) in self.parsed.iter().enumerate() {
            if !state[idx] {
                continue;
            }
            match opt {
                None => next[idx] = true,
                Some(_) => {
                    if indices[idx].is_some_and(|k| mask[k]) {
                        next[idx + 1] = true;
                    }
                }
            }
        }
        self.close_epsilon(&mut next);
        next
    }

    fn satisfiable_parts(&self) -> Vec<bool> {
        self.parsed
            .iter()
            .map(|opt| match opt {
                None => true,
                Some(tokens) => segment_tokens_satisfiable(tokens),
            })
            .collect()
    }

    fn can_accept_after_nonempty_tail(&self, state: &[bool]) -> bool {
        let sat = self.satisfiable_parts();
        let mut reachable = vec![false; self.parts.len() + 1];
        for (idx, opt) in self.parsed.iter().enumerate() {
            if !state[idx] || !sat[idx] {
                continue;
            }
            match opt {
                None => reachable[idx] = true,
                Some(_) => reachable[idx + 1] = true,
            }
        }
        self.close_epsilon(&mut reachable);
        self.can_reach_accept(&reachable, &sat)
    }

    fn can_reach_accept(&self, state: &[bool], sat: &[bool]) -> bool {
        let mut reachable = state.to_vec();
        for idx in 0..self.parts.len() {
            if reachable[idx] && sat[idx] {
                reachable[idx + 1] = true;
            }
        }
        reachable[self.parts.len()]
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum WildToken {
    Star,
    Any,
    Literal(char),
    Class {
        negate: bool,
        ranges: Vec<(char, char)>,
    },
}

fn intern_tokens(list: &mut Vec<Vec<WildToken>>, tokens: &Vec<WildToken>) -> usize {
    if let Some(pos) = list.iter().position(|existing| existing == tokens) {
        pos
    } else {
        let idx = list.len();
        list.push(tokens.clone());
        idx
    }
}

fn parse_wildcard_tokens(segment_pattern: &str) -> Vec<WildToken> {
    let chars: Vec<char> = segment_pattern.chars().collect();
    let mut cur = chars.as_slice();
    let mut out = Vec::new();
    while let Some((&first, rest)) = cur.split_first() {
        match first {
            '*' => {
                if !matches!(out.last(), Some(WildToken::Star)) {
                    out.push(WildToken::Star);
                }
                cur = rest;
            }
            '?' => {
                out.push(WildToken::Any);
                cur = rest;
            }
            '[' => match parse_class_ranges(rest) {
                Some(parsed) => {
                    out.push(WildToken::Class {
                        negate: parsed.negate,
                        ranges: parsed.ranges,
                    });
                    cur = parsed.rest;
                }
                None => {
                    out.push(WildToken::Literal('['));
                    cur = rest;
                }
            },
            ch => {
                out.push(WildToken::Literal(ch));
                cur = rest;
            }
        }
    }
    out
}

struct ParsedClass<'a> {
    negate: bool,
    ranges: Vec<(char, char)>,
    rest: &'a [char],
}

fn parse_class_ranges(pattern: &[char]) -> Option<ParsedClass<'_>> {
    let (negate, mut body) = match pattern.split_first() {
        Some(('!' | '^', rest)) => (true, rest),
        _ => (false, pattern),
    };
    let mut ranges = Vec::new();
    loop {
        match body {
            [']', rest @ ..] if !ranges.is_empty() => {
                return Some(ParsedClass {
                    negate,
                    ranges,
                    rest,
                });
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

fn initial_char_state(tokens: &[WildToken]) -> Vec<bool> {
    let mut state = vec![false; tokens.len() + 1];
    state[0] = true;
    close_char_epsilon(tokens, &mut state);
    state
}

fn close_char_epsilon(tokens: &[WildToken], state: &mut [bool]) {
    for (idx, tok) in tokens.iter().enumerate() {
        if matches!(tok, WildToken::Star) && state[idx] {
            state[idx + 1] = true;
        }
    }
}

fn step_char(tokens: &[WildToken], state: &[bool], ch: char) -> Vec<bool> {
    let mut next = vec![false; tokens.len() + 1];
    for (idx, tok) in tokens.iter().enumerate() {
        if !state[idx] {
            continue;
        }
        match tok {
            WildToken::Star => next[idx] = true,
            WildToken::Any => next[idx + 1] = true,
            WildToken::Literal(expected) => {
                if ch == *expected {
                    next[idx + 1] = true;
                }
            }
            WildToken::Class { negate, ranges } => {
                let in_range = ranges.iter().any(|(lo, hi)| (*lo..=*hi).contains(&ch));
                if in_range != *negate {
                    next[idx + 1] = true;
                }
            }
        }
    }
    close_char_epsilon(tokens, &mut next);
    next
}

fn tokens_match(tokens: &[WildToken], text: &[char]) -> bool {
    let mut state = initial_char_state(tokens);
    for &ch in text {
        state = step_char(tokens, &state, ch);
    }
    state[tokens.len()]
}

fn segment_tokens_satisfiable(tokens: &[WildToken]) -> bool {
    match realizable_match_masks(std::slice::from_ref(&tokens.to_vec())) {
        Some(masks) => masks.iter().any(|mask| mask[0]),
        None => true,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SegValidity {
    Empty,
    Dot,
    DotDot,
    DotG,
    DotGi,
    DotGit,
    OtherValid,
}

impl SegValidity {
    fn step(self, ch: char) -> Self {
        match (self, ch) {
            (Self::Empty, '.') => Self::Dot,
            (Self::Empty, _) => Self::OtherValid,
            (Self::Dot, '.') => Self::DotDot,
            (Self::Dot, 'g') => Self::DotG,
            (Self::Dot, _) => Self::OtherValid,
            (Self::DotG, 'i') => Self::DotGi,
            (Self::DotG, _) => Self::OtherValid,
            (Self::DotGi, 't') => Self::DotGit,
            (Self::DotGi, _) => Self::OtherValid,
            (Self::DotDot | Self::DotGit | Self::OtherValid, _) => Self::OtherValid,
        }
    }

    fn is_valid(self) -> bool {
        matches!(self, Self::DotG | Self::DotGi | Self::OtherValid)
    }
}

fn representative_chars(patterns: &[Vec<WildToken>]) -> Vec<char> {
    let mut points: Vec<u32> = vec![
        0,
        u32::from('/'),
        u32::from('.'),
        u32::from('a'),
        u32::from('g'),
        u32::from('i'),
        u32::from('t'),
        0xD7FF,
        0xE000,
        0x10FFFF,
    ];
    for pat in patterns {
        for tok in pat {
            match tok {
                WildToken::Literal(ch) => points.push(u32::from(*ch)),
                WildToken::Class { ranges, .. } => {
                    for &(lo, hi) in ranges {
                        if lo <= hi {
                            points.push(u32::from(lo));
                            points.push(u32::from(hi));
                        }
                    }
                }
                WildToken::Star | WildToken::Any => {}
            }
        }
    }
    points.sort_unstable();
    points.dedup();

    let mut reps = Vec::new();
    for (idx, &pt) in points.iter().enumerate() {
        if pt != u32::from('/')
            && let Some(ch) = char::from_u32(pt)
        {
            reps.push(ch);
        }
        if let Some(&next_pt) = points.get(idx + 1)
            && pt + 1 < next_pt
            && let Some(mid) = char::from_u32(pt + 1)
            && mid != '/'
        {
            reps.push(mid);
        }
    }
    reps
}

fn realizable_match_masks(patterns: &[Vec<WildToken>]) -> Option<Vec<Vec<bool>>> {
    if patterns.is_empty() {
        return Some(vec![Vec::new()]);
    }
    let reps = representative_chars(patterns);
    let init_states: Vec<Vec<bool>> = patterns.iter().map(|p| initial_char_state(p)).collect();
    let start = (SegValidity::Empty, init_states);

    let mut visited = BTreeSet::new();
    visited.insert(start.clone());
    let mut queue = VecDeque::new();
    queue.push_back(start);
    let mut outcomes = BTreeSet::new();

    while let Some((val, states)) = queue.pop_front() {
        if val.is_valid() {
            let mask: Vec<bool> = states
                .iter()
                .enumerate()
                .map(|(i, s)| s[patterns[i].len()])
                .collect();
            outcomes.insert(mask);
        }
        for &ch in &reps {
            let next_val = val.step(ch);
            let next_states: Vec<Vec<bool>> = patterns
                .iter()
                .enumerate()
                .map(|(i, p)| step_char(p, &states[i], ch))
                .collect();
            let next = (next_val, next_states);
            if visited.insert(next.clone()) {
                if visited.len() > MAX_CHAR_DFA_STATES {
                    return None;
                }
                queue.push_back(next);
            }
        }
    }

    Some(outcomes.into_iter().collect())
}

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

fn spread(matched: &mut [bool]) {
    let mut preceding = false;
    for current in matched {
        preceding |= *current;
        *current = preceding;
    }
}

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

#[cfg(test)]
mod tests {
    use super::{PrefixMatch, match_viable_prefix};

    #[test]
    fn viable_prefix_handles_included_excluded_and_non_matching_cases() {
        assert_eq!(
            match_viable_prefix("crates/*", "crates", &[]),
            PrefixMatch::HasUnexcluded
        );
        assert_eq!(
            match_viable_prefix("crates/*", "docs", &[]),
            PrefixMatch::NoMatch
        );
        assert_eq!(
            match_viable_prefix("crates/*", "crates/beta", &[]),
            PrefixMatch::NoMatch
        );
        assert_eq!(
            match_viable_prefix("crates/*", "crates", &[String::from("crates")]),
            PrefixMatch::AllExcluded
        );
        assert_eq!(
            match_viable_prefix("crates/*", "crates", &[String::from("crates/*")]),
            PrefixMatch::AllExcluded
        );
        assert_eq!(
            match_viable_prefix("crates/*", "crates", &[String::from("crates/**")]),
            PrefixMatch::AllExcluded
        );
        assert_eq!(
            match_viable_prefix("crates/*", "crates", &[String::from("crates/ignored")]),
            PrefixMatch::HasUnexcluded
        );
        assert_eq!(
            match_viable_prefix("crates/*", "crates", &[String::from("*")]),
            PrefixMatch::HasUnexcluded
        );
        assert_eq!(
            match_viable_prefix("crates/**/sub", "crates", &[]),
            PrefixMatch::HasUnexcluded
        );
        assert_eq!(
            match_viable_prefix("crates/[z-a]/*", "crates", &[]),
            PrefixMatch::NoMatch
        );
        assert_eq!(
            match_viable_prefix("crates/[.]git", "crates", &[]),
            PrefixMatch::NoMatch
        );
    }
}
