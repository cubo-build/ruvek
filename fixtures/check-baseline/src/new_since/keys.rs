use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::modules::{ModuleId, SourceTree};
use super::syntax::Located;
use crate::source::is_rust;
use crate::{Finding, FindingScope, RuleAliases};

pub(super) const EXACT_LEVELS: usize = 2;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Key {
    rule: String,
    message: String,
    place: Place,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Place {
    File(PathBuf),
    Module(ModuleId),
    Item(ModuleId, Vec<String>),
    Moved(Vec<String>),
}

#[derive(Clone, Debug)]
pub(super) struct Move {
    pub(super) key: Key,
    pub(super) module: ModuleId,
    pub(super) item: Vec<String>,
}

#[derive(Clone, Debug)]
pub(super) struct FindingKeys {
    pub(super) exact: [Key; EXACT_LEVELS],
    pub(super) moved: Option<Move>,
}

pub(super) struct Renamed<'t, 'r> {
    pub(super) renames: &'r BTreeMap<PathBuf, PathBuf>,
    pub(super) head: &'r mut SourceTree<'t>,
}

pub(super) fn keys(
    finding: &Finding,
    tree: &mut SourceTree<'_>,
    renamed: Option<&mut Renamed<'_, '_>>,
    aliases: &RuleAliases,
) -> FindingKeys {
    let path = finding.location().path();
    let key = |place| Key {
        rule: aliases.canonical(finding.rule_id()).to_owned(),
        message: normalized(finding.message()),
        place,
    };
    let renamed_path = renamed
        .as_ref()
        .and_then(|renamed| renamed.renames.get(path))
        .cloned();
    let located = (is_rust(path) && finding.scope() == FindingScope::Located)
        .then(|| locate(tree, finding))
        .flatten();
    let Some(located) = located else {
        let current = renamed_path.unwrap_or_else(|| path.to_owned());
        return FindingKeys {
            exact: [key(Place::File(current)), key(Place::File(path.to_owned()))],
            moved: None,
        };
    };
    let own = tree.identity(path, &located.modules);
    let current = match (renamed, renamed_path) {
        (Some(renamed), Some(head_path)) => renamed.head.identity(&head_path, &located.modules),
        _ => own.clone(),
    };
    let place = |module: ModuleId| {
        if located.item.is_empty() {
            Place::Module(module)
        } else {
            Place::Item(module, located.item.clone())
        }
    };
    let moved = (!located.item.is_empty()).then(|| Move {
        key: key(Place::Moved(located.item.clone())),
        module: own.clone(),
        item: located.item.clone(),
    });
    FindingKeys {
        exact: [key(place(current)), key(place(own))],
        moved,
    }
}

fn locate(tree: &mut SourceTree<'_>, finding: &Finding) -> Option<Located> {
    let location = finding.location();
    let line = usize::try_from(location.line()).unwrap_or(usize::MAX);
    let column = usize::try_from(location.column()).unwrap_or(usize::MAX);
    tree.locate(location.path(), line, column)
}

pub(super) fn normalized(message: &str) -> String {
    let mut normalized = String::with_capacity(message.len());
    let mut in_number = false;
    for ch in message.chars() {
        if ch.is_ascii_digit() {
            if !in_number {
                normalized.push('#');
            }
            in_number = true;
        } else {
            normalized.push(ch);
            in_number = false;
        }
    }
    normalized
}

pub(super) fn under(path: &Path, excluded: &[PathBuf]) -> bool {
    excluded.iter().any(|prefix| path.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::normalized;

    #[test]
    fn replaces_every_number_with_one_marker() {
        assert_eq!(
            normalized("function has 72 lines, limit 50"),
            "function has # lines, limit #"
        );
        assert_eq!(normalized("74 lines"), normalized("72 lines"));
    }
}
