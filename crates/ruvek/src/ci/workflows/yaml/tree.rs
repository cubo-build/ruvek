// Bounded YAML block-collection parser with anchor, alias, and merge support.

use super::flow;
use super::lines::{
    BlockScalar, Line, YamlError, enter_collection, is_block_indicator, logical_lines, parse_alias,
    parse_key, scalar, split_key, split_leading_anchor,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    Scalar(String),
    Map(Vec<(String, Node)>),
    Seq(Vec<Node>),
    Alias(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Node {
    pub(crate) line: usize,
    pub(crate) content_line: usize,
    pub(super) anchor: Option<String>,
    pub(crate) value: Value,
}

impl Node {
    pub(crate) fn scalar(line: usize, text: impl Into<String>) -> Self {
        Self {
            line,
            content_line: line,
            anchor: None,
            value: Value::Scalar(text.into()),
        }
    }

    pub(crate) fn get(&self, key: &str) -> Option<&Self> {
        self.entries()
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, node)| node)
    }

    pub(crate) fn entries(&self) -> &[(String, Self)] {
        match &self.value {
            Value::Map(entries) => entries,
            Value::Scalar(_) | Value::Seq(_) | Value::Alias(_) => &[],
        }
    }

    pub(crate) fn as_seq(&self) -> Option<&[Self]> {
        match &self.value {
            Value::Seq(items) => Some(items),
            Value::Scalar(_) | Value::Map(_) | Value::Alias(_) => None,
        }
    }

    pub(crate) fn text(&self) -> Option<&str> {
        match &self.value {
            Value::Scalar(text) => Some(text),
            Value::Map(_) | Value::Seq(_) | Value::Alias(_) => None,
        }
    }
}

pub(super) fn parse(text: &str, max_depth: usize) -> Result<Node, YamlError> {
    let lines = logical_lines(text)?;
    let Some(first) = lines.first() else {
        return Err(YamlError::parse(1, "YAML document is empty"));
    };
    let indent = first.indent;
    let mut parser = Parser {
        lines,
        pos: 0,
        depth: 0,
        max_depth,
    };
    let root = parser.block(indent)?;
    match parser.lines.get(parser.pos) {
        Some(line) => Err(YamlError::parse(line.number, "unexpected indentation")),
        None => Ok(root),
    }
}

struct Parser {
    lines: Vec<Line>,
    pos: usize,
    depth: usize,
    max_depth: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Line> {
        self.lines.get(self.pos)
    }

    fn block(&mut self, indent: usize) -> Result<Node, YamlError> {
        let Some(line) = self.peek() else {
            return Ok(Node::scalar(0, ""));
        };
        if is_item(&line.text) {
            self.sequence(indent)
        } else if split_key(&line.text).is_some() {
            self.mapping(indent)
        } else {
            let (number, text, block) = (line.number, line.text.clone(), line.block.clone());
            self.pos += 1;
            self.inline(&text, number, indent, block)
        }
    }

    fn sequence(&mut self, indent: usize) -> Result<Node, YamlError> {
        let start = self.peek().map_or(0, |line| line.number);
        enter_collection(&mut self.depth, self.max_depth, start)?;
        let mut items = Vec::new();
        while let Some(line) = self.lines.get_mut(self.pos) {
            if line.indent != indent || !is_item(&line.text) {
                break;
            }
            let rest = line
                .text
                .get(1..)
                .unwrap_or_default()
                .trim_start()
                .to_owned();
            if rest.is_empty() {
                let number = line.number;
                self.pos += 1;
                items.push(self.nested(indent, number)?);
            } else {
                let column = indent + line.text.len() - rest.len();
                line.indent = column;
                line.text = rest;
                items.push(self.block(column)?);
            }
        }
        self.depth -= 1;
        Ok(Node {
            line: start,
            content_line: start,
            anchor: None,
            value: Value::Seq(items),
        })
    }

    fn mapping(&mut self, indent: usize) -> Result<Node, YamlError> {
        let start = self.peek().map_or(0, |line| line.number);
        enter_collection(&mut self.depth, self.max_depth, start)?;
        let mut entries: Vec<(String, Node)> = Vec::new();
        while let Some(line) = self.peek() {
            if line.indent != indent || is_item(&line.text) {
                break;
            }
            let (number, block) = (line.number, line.block.clone());
            let Some(entry) = split_key(&line.text) else {
                return Err(YamlError::parse(number, "expected `key: value`"));
            };
            let (key, value) = (parse_key(entry.key, number)?, entry.value.to_owned());
            if key != "<<" {
                check_repeated(&key, number, &entries)?;
            }
            self.pos += 1;
            let mut node = if value.is_empty() {
                self.value_block(indent, number)?
            } else {
                self.inline(&value, number, indent, block)?
            };
            node.line = number;
            entries.push((key, node));
        }
        self.depth -= 1;
        Ok(Node {
            line: start,
            content_line: start,
            anchor: None,
            value: Value::Map(entries),
        })
    }

    fn value_block(&mut self, parent_indent: usize, line: usize) -> Result<Node, YamlError> {
        let Some(next) = self.peek() else {
            return Ok(Node::scalar(line, ""));
        };
        if next.indent > parent_indent || (next.indent == parent_indent && is_item(&next.text)) {
            let next_indent = next.indent;
            self.block(next_indent)
        } else {
            Ok(Node::scalar(line, ""))
        }
    }

    fn nested(&mut self, parent_indent: usize, line: usize) -> Result<Node, YamlError> {
        let Some(next) = self.peek() else {
            return Ok(Node::scalar(line, ""));
        };
        if next.indent > parent_indent {
            let next_indent = next.indent;
            self.block(next_indent)
        } else {
            Ok(Node::scalar(line, ""))
        }
    }

    fn inline(
        &mut self,
        raw: &str,
        line: usize,
        parent_indent: usize,
        block: Option<BlockScalar>,
    ) -> Result<Node, YamlError> {
        let (anchor, rest) = split_leading_anchor(raw);
        let anchor = anchor.map(str::to_owned);
        if rest.is_empty() {
            let mut node = self.value_block(parent_indent, line)?;
            if anchor.is_some() {
                node.anchor = anchor;
            }
            return Ok(node);
        }
        if is_block_indicator(rest) {
            let Some(block_scalar) = block else {
                return Err(YamlError::parse(line, "missing block scalar body"));
            };
            return Ok(Node {
                line,
                content_line: block_scalar.content_line,
                anchor,
                value: Value::Scalar(block_scalar.text),
            });
        }
        if rest.starts_with(['[', '{']) {
            let mut node = flow::parse(rest, line, self.depth, self.max_depth)?;
            if anchor.is_some() {
                node.anchor = anchor;
            }
            return Ok(node);
        }
        if let Some(alias) = parse_alias(rest) {
            return Ok(Node {
                line,
                content_line: line,
                anchor,
                value: Value::Alias(alias.to_owned()),
            });
        }
        Ok(Node {
            line,
            content_line: line,
            anchor,
            value: Value::Scalar(scalar(rest, line)?),
        })
    }
}

fn is_item(text: &str) -> bool {
    text == "-" || text.starts_with("- ") || text.starts_with("-\t")
}

pub(super) fn check_repeated(
    key: &str,
    line: usize,
    entries: &[(String, Node)],
) -> Result<(), YamlError> {
    if entries.iter().any(|(existing, _)| existing == key) {
        Err(YamlError::parse(
            line,
            format!("duplicate mapping key `{key}`"),
        ))
    } else {
        Ok(())
    }
}
