#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::fence::Fence;

#[derive(Debug)]
pub(super) struct Block {
    pub(super) line: usize,
    pub(super) info: String,
    pub(super) body: Vec<String>,
    pub(super) note: bool,
}

impl Block {
    pub(super) fn language(&self) -> &str {
        self.info
            .split([',', ' ', '\t', '{'])
            .next()
            .unwrap_or_default()
    }

    pub(super) fn attributes(&self) -> impl Iterator<Item = &str> {
        let list = self.info.split_whitespace().next().unwrap_or_default();
        list.split(',').skip(1).map(str::trim)
    }

    pub(super) fn lines(&self) -> impl Iterator<Item = (usize, &str)> {
        (self.line + 1..).zip(self.body.iter().map(String::as_str))
    }
}

#[derive(Debug, Default)]
pub(super) struct Doc {
    pub(super) spans: Vec<(usize, String)>,
    pub(super) blocks: Vec<Block>,
    pub(super) table_ids: Vec<(usize, String)>,
    pub(super) words: Vec<(usize, String)>,
}

impl Doc {
    pub(super) fn commands(&self) -> impl Iterator<Item = (usize, &str)> {
        let spans = self.spans.iter().map(|(line, text)| (*line, text.as_str()));
        let blocks = self
            .blocks
            .iter()
            .filter(|block| is_shell(block.language()))
            .flat_map(Block::lines);
        spans.chain(blocks)
    }
}

#[derive(Debug, Default)]
pub(super) struct Docs(pub(super) BTreeMap<PathBuf, Doc>);

impl Docs {
    pub(super) fn add(&mut self, path: &Path, text: &str) {
        self.0.insert(path.to_path_buf(), parse(text));
    }

    pub(super) fn commands(&self) -> impl Iterator<Item = (&Path, usize, &str)> {
        self.0.iter().flat_map(|(path, doc)| {
            doc.commands()
                .map(move |(line, text)| (path.as_path(), line, text))
        })
    }
}

fn is_shell(language: &str) -> bool {
    matches!(
        language,
        "" | "sh" | "bash" | "zsh" | "shell" | "console" | "fish" | "powershell" | "text"
    )
}

#[derive(Default)]
struct Table {
    rules: bool,
    open: bool,
}

pub(super) fn parse(source: &str) -> Doc {
    let mut doc = Doc::default();
    let mut fence: Option<(Fence, Block)> = None;
    let mut table = Table::default();
    let mut previous = "";
    let mut paragraph = Paragraph::default();
    for (line, raw) in (1..).zip(source.lines()) {
        let text = raw.trim_start();
        if let Some((open, mut block)) = fence.take() {
            if open.closes(text) {
                doc.blocks.push(block);
            } else {
                block.body.push(raw.to_owned());
                fence = Some((open, block));
            }
        } else if let Some(open) = Fence::open(line, text) {
            paragraph.flush(&mut doc);
            let info = text.trim_start_matches(['`', '~']).trim().to_owned();
            let note = previous.starts_with("<!--");
            let block = Block {
                line,
                info,
                body: Vec::new(),
                note,
            };
            fence = Some((open, block));
        } else {
            table.scan(line, text, &mut doc);
            paragraph.push(line, text, &mut doc);
        }
        if !text.is_empty() {
            previous = text;
        }
    }
    paragraph.flush(&mut doc);
    doc
}

#[derive(Default)]
struct Paragraph {
    start: usize,
    text: String,
}

impl Paragraph {
    fn push(&mut self, line: usize, text: &str, doc: &mut Doc) {
        let single = text.starts_with(['#', '|']);
        if text.is_empty() || single {
            self.flush(doc);
        }
        if text.is_empty() {
            return;
        }
        if self.text.is_empty() {
            self.start = line;
        } else {
            self.text.push('\n');
        }
        self.text.push_str(text);
        if single {
            self.flush(doc);
        }
    }

    fn flush(&mut self, doc: &mut Doc) {
        let text = std::mem::take(&mut self.text);
        let (spans, prose) = inline(&text);
        let start = self.start;
        doc.spans.extend(
            spans
                .into_iter()
                .map(|(offset, span)| (start + offset, span)),
        );
        for (offset, line) in prose.lines().enumerate() {
            doc.words
                .extend(words(line).map(|word| (start + offset, word.to_owned())));
        }
    }
}

impl Table {
    fn scan(&mut self, line: usize, text: &str, doc: &mut Doc) {
        let Some(row) = text.strip_prefix('|') else {
            *self = Self::default();
            return;
        };
        let first = row.split('|').next().unwrap_or_default().trim();
        if !self.open {
            self.open = true;
            self.rules = matches!(
                first.to_ascii_lowercase().as_str(),
                "rule" | "rule id" | "code" | "error code"
            );
        } else if self.rules {
            let (spans, prose) = inline(first);
            let id = match (spans.as_slice(), prose.trim()) {
                ([(_, span)], "") => Some(span.clone()),
                ([], plain) if !plain.contains(char::is_whitespace) => Some(plain.to_owned()),
                _ => None,
            };
            doc.table_ids.extend(id.map(|id| (line, id)));
        }
    }
}

pub(super) fn inline(text: &str) -> (Vec<(usize, String)>, String) {
    let chars: Vec<char> = text.chars().collect();
    let mut spans = Vec::new();
    let mut prose = String::new();
    let mut line = 0;
    let mut index = 0;
    while let Some(&character) = chars.get(index) {
        let width = backticks(&chars, index);
        if character == '\\' {
            line += usize::from(chars.get(index + 1) == Some(&'\n'));
            prose.extend(chars.get(index..index + 2).into_iter().flatten());
            index += 2;
        } else if width == 0 {
            line += usize::from(character == '\n');
            prose.push(character);
            index += 1;
        } else if let Some(end) = closing(&chars, index + width, width) {
            let body: String = chars
                .get(index + width..end)
                .into_iter()
                .flatten()
                .collect();
            let breaks = body.matches('\n').count();
            spans.extend(strip(&body.replace('\n', " ")).map(|span| (line, span.to_owned())));
            prose.extend(std::iter::repeat_n('\n', breaks));
            prose.push(' ');
            line += breaks;
            index = end + width;
        } else {
            prose.extend(std::iter::repeat_n('`', width));
            index += width;
        }
    }
    (spans, prose)
}

fn backticks(chars: &[char], from: usize) -> usize {
    chars
        .iter()
        .skip(from)
        .take_while(|character| **character == '`')
        .count()
}

fn closing(chars: &[char], mut index: usize, width: usize) -> Option<usize> {
    while index < chars.len() {
        match backticks(chars, index) {
            0 => index += 1,
            run if run == width => return Some(index),
            run => index += run,
        }
    }
    None
}

fn strip(body: &str) -> Option<&str> {
    let inner = body
        .strip_prefix(' ')
        .and_then(|rest| rest.strip_suffix(' '))
        .filter(|inner| !inner.trim().is_empty())
        .unwrap_or(body);
    (!inner.trim().is_empty()).then_some(inner)
}

fn words(prose: &str) -> impl Iterator<Item = &str> {
    prose
        .split_whitespace()
        .filter(|word| !word.contains(['/', '@', '=']) && !word.contains("::"))
        .map(|word| word.trim_matches(|character: char| !character.is_ascii_alphanumeric()))
        .filter(|word| {
            !word.is_empty()
                && word
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric())
        })
}
