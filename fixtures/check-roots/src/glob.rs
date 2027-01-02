mod class;

use std::path::Path;

use self::class::Class;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Glob {
    segments: Vec<Segment>,
    anchored: bool,
    directory: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Segment {
    Recursive,
    AnyName,
    Name(Vec<Atom>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Atom {
    Star,
    AnyByte,
    Literal(u8),
    Class(Class),
}

impl Glob {
    pub(super) fn new(pattern: &[u8]) -> Option<Self> {
        let directory = pattern.ends_with(b"/");
        let path = pattern.strip_suffix(b"/").unwrap_or(pattern);
        let anchored = path.contains(&b'/');
        let path = path.strip_prefix(b"/").unwrap_or(path);
        let mut segments = segments(path, anchored)?;
        if matches!(segments.last(), Some(Segment::Recursive)) {
            segments.push(Segment::AnyName);
        }
        Some(Self {
            segments,
            anchored,
            directory,
        })
    }

    pub(super) fn matches(&self, path: &Path, is_dir: bool) -> bool {
        if self.directory && !is_dir {
            return false;
        }
        if self.anchored {
            let names: Vec<_> = path.iter().map(std::ffi::OsStr::as_encoded_bytes).collect();
            matches_sequence(&self.segments, &names, Segment::repeats, Segment::matches)
        } else {
            self.segments.first().is_some_and(|segment| {
                path.file_name()
                    .is_some_and(|name| segment.matches(name.as_encoded_bytes()))
            })
        }
    }
}

impl Segment {
    fn repeats(&self) -> bool {
        matches!(self, Self::Recursive)
    }

    fn matches(&self, name: &[u8]) -> bool {
        match self {
            Self::Recursive => false,
            Self::AnyName => true,
            Self::Name(atoms) => matches_sequence(atoms, name, Atom::repeats, Atom::matches),
        }
    }
}

impl Atom {
    fn repeats(&self) -> bool {
        matches!(self, Self::Star)
    }

    fn matches(&self, byte: u8) -> bool {
        match self {
            Self::Star => false,
            Self::AnyByte => true,
            Self::Literal(literal) => *literal == byte,
            Self::Class(class) => class.matches(byte),
        }
    }
}

fn segments(mut raw: &[u8], anchored: bool) -> Option<Vec<Segment>> {
    let mut segments = Vec::new();
    let mut atoms = Vec::new();
    while let Some((byte, rest)) = raw.split_first() {
        let (atom, remaining) = atom(*byte, rest)?;
        if atom == Atom::Literal(b'/') {
            segments.push(segment(std::mem::take(&mut atoms), anchored)?);
        } else {
            atoms.push(atom);
        }
        raw = remaining;
    }
    segments.push(segment(atoms, anchored)?);
    Some(segments)
}

fn segment(atoms: Vec<Atom>, anchored: bool) -> Option<Segment> {
    if atoms.is_empty() {
        return None;
    }
    let recursive = anchored && atoms.len() >= 2 && atoms.iter().all(Atom::repeats);
    Some(if recursive {
        Segment::Recursive
    } else {
        Segment::Name(atoms)
    })
}

fn atom(byte: u8, rest: &[u8]) -> Option<(Atom, &[u8])> {
    let found = match byte {
        b'*' => (Atom::Star, rest),
        b'?' => (Atom::AnyByte, rest),
        b'[' => {
            let (class, tail) = Class::parse(rest)?;
            (Atom::Class(class), tail)
        }
        b'\\' => {
            let (literal, tail) = rest.split_first()?;
            (Atom::Literal(*literal), tail)
        }
        _ => (Atom::Literal(byte), rest),
    };
    Some(found)
}

fn matches_sequence<P, V: Copy>(
    mut pattern: &[P],
    mut value: &[V],
    repeats: impl Fn(&P) -> bool,
    matches: impl Fn(&P, V) -> bool,
) -> bool {
    let mut retry = None;
    while let Some((unit, tail)) = value.split_first() {
        match pattern.split_first() {
            Some((part, rest)) if repeats(part) => {
                retry = Some((rest, value));
                pattern = rest;
            }
            Some((part, rest)) if matches(part, *unit) => {
                pattern = rest;
                value = tail;
            }
            _ => {
                let Some((rest, remaining)) = retry else {
                    return false;
                };
                let Some((_, remaining)) = remaining.split_first() else {
                    return false;
                };
                retry = Some((rest, remaining));
                pattern = rest;
                value = remaining;
            }
        }
    }
    pattern.iter().all(repeats)
}
