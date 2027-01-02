use std::collections::{BTreeMap, BTreeSet};

use super::keys::{EXACT_LEVELS, FindingKeys, Key, Move};
use super::modules::ModuleId;

pub(super) struct Sides<'k> {
    pub(super) head: &'k [FindingKeys],
    pub(super) base: &'k [FindingKeys],
}

#[derive(Debug)]
pub(super) struct Matches {
    pub(super) head: Vec<bool>,
    pub(super) base: Vec<bool>,
}

impl Matches {
    pub(super) fn exact(sides: &Sides<'_>) -> Self {
        let mut matches = Self {
            head: vec![false; sides.head.len()],
            base: vec![false; sides.base.len()],
        };
        for level in 0..EXACT_LEVELS {
            matches.exact_level(sides, level);
        }
        matches
    }

    fn exact_level(&mut self, sides: &Sides<'_>, level: usize) {
        let mut pending: BTreeMap<&Key, Vec<usize>> = BTreeMap::new();
        for (index, keys) in sides.base.iter().enumerate().rev() {
            if !self.base.get(index).copied().unwrap_or(true)
                && let Some(key) = keys.exact.get(level)
            {
                pending.entry(key).or_default().push(index);
            }
        }
        for (index, keys) in sides.head.iter().enumerate() {
            let found = keys.exact.get(level).and_then(|key| pending.get_mut(key));
            if !self.head.get(index).copied().unwrap_or(true)
                && let Some(base) = found.and_then(Vec::pop)
            {
                self.pair(index, base);
            }
        }
    }

    fn pair(&mut self, head: usize, base: usize) {
        if let Some(flag) = self.head.get_mut(head) {
            *flag = true;
        }
        if let Some(flag) = self.base.get_mut(base) {
            *flag = true;
        }
    }

    pub(super) fn moves(
        &mut self,
        sides: &Sides<'_>,
        disappeared: &mut dyn FnMut(&Move) -> bool,
        appeared: &mut dyn FnMut(&Move) -> bool,
    ) {
        let sources = candidates(sides.base, &self.base, disappeared);
        let destinations = candidates(sides.head, &self.head, appeared);
        for (key, (origins, mut bases)) in sources {
            let Some((targets, heads)) = destinations.get(key) else {
                continue;
            };
            if origins.len() != 1 || targets.len() != 1 {
                continue;
            }
            bases.reverse();
            for &head in heads {
                let Some(base) = bases.pop() else { break };
                self.pair(head, base);
            }
        }
    }

    pub(super) fn fixed(&self) -> usize {
        self.base.iter().filter(|matched| !**matched).count()
    }
}

type Candidates<'k> = BTreeMap<&'k Key, (BTreeSet<&'k ModuleId>, Vec<usize>)>;

fn candidates<'k>(
    keys: &'k [FindingKeys],
    matched: &[bool],
    eligible: &mut dyn FnMut(&Move) -> bool,
) -> Candidates<'k> {
    let mut candidates: Candidates<'k> = BTreeMap::new();
    for (index, keys) in keys.iter().enumerate() {
        let Some(moved) = &keys.moved else { continue };
        if matched.get(index).copied().unwrap_or(true) || !eligible(moved) {
            continue;
        }
        let entry = candidates.entry(&moved.key).or_default();
        entry.0.insert(&moved.module);
        entry.1.push(index);
    }
    candidates
}
