// Bounded YAML flow-collection parser with anchor and alias support.

use super::lines::{YamlError, enter_collection, parse_alias, parse_key, scalar};
use super::tree::{Node, Value, check_repeated};

pub(super) fn parse(
    raw: &str,
    line: usize,
    depth: usize,
    max_depth: usize,
) -> Result<Node, YamlError> {
    let mut parser = FlowParser {
        chars: raw.chars().collect(),
        pos: 0,
        line,
        depth,
        max_depth,
    };
    let node = parser.value()?;
    parser.skip_space();
    if parser.peek().is_some() {
        return Err(parser.error("unexpected trailing text after flow collection"));
    }
    Ok(node)
}

struct FlowParser {
    chars: Vec<char>,
    pos: usize,
    line: usize,
    depth: usize,
    max_depth: usize,
}

impl FlowParser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn skip_space(&mut self) {
        while self.peek().is_some_and(char::is_whitespace) {
            self.pos += 1;
        }
    }

    fn error(&self, message: &str) -> YamlError {
        YamlError::parse(self.line, message)
    }

    fn node(&self, value: Value) -> Node {
        Node {
            line: self.line,
            content_line: self.line,
            anchor: None,
            value,
        }
    }

    fn read_anchor(&mut self) -> Option<String> {
        self.skip_space();
        if self.peek() != Some('&') {
            return None;
        }
        let start = self.pos + 1;
        let mut end = start;
        while let Some(c) = self.chars.get(end).copied() {
            if c.is_whitespace() || matches!(c, ',' | '[' | ']' | '{' | '}') {
                break;
            }
            end += 1;
        }
        if end == start {
            return None;
        }
        let name: String = self.chars[start..end].iter().collect();
        self.pos = end;
        self.skip_space();
        Some(name)
    }

    fn value(&mut self) -> Result<Node, YamlError> {
        let anchor = self.read_anchor();
        let mut node = match self.peek() {
            Some('[') => self.sequence()?,
            Some('{') => self.mapping()?,
            _ => {
                let raw = self.raw_scalar()?;
                self.plain(&raw)?
            }
        };
        if anchor.is_some() {
            node.anchor = anchor;
        }
        Ok(node)
    }

    fn sequence(&mut self) -> Result<Node, YamlError> {
        self.pos += 1;
        enter_collection(&mut self.depth, self.max_depth, self.line)?;
        let mut items = Vec::new();
        loop {
            self.skip_space();
            if self.peek() == Some(']') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(self.node(Value::Seq(items)));
            }
            items.push(self.item()?);
            self.separator(']')?;
        }
    }

    fn mapping(&mut self) -> Result<Node, YamlError> {
        self.pos += 1;
        enter_collection(&mut self.depth, self.max_depth, self.line)?;
        let mut entries: Vec<(String, Node)> = Vec::new();
        loop {
            self.skip_space();
            if self.peek() == Some('}') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(self.node(Value::Map(entries)));
            }
            let key = parse_key(&self.raw_scalar()?, self.line)?;
            if key != "<<" {
                check_repeated(&key, self.line, &entries)?;
            }
            self.skip_space();
            let value = if self.peek() == Some(':') {
                self.pos += 1;
                self.value()?
            } else {
                Node::scalar(self.line, "")
            };
            entries.push((key, value));
            self.separator('}')?;
        }
    }

    fn item(&mut self) -> Result<Node, YamlError> {
        self.skip_space();
        if matches!(self.peek(), Some('[' | '{' | '&')) {
            return self.value();
        }
        let raw = self.raw_scalar()?;
        self.skip_space();
        if self.peek() != Some(':') {
            return self.plain(&raw);
        }
        self.pos += 1;
        let key = parse_key(&raw, self.line)?;
        enter_collection(&mut self.depth, self.max_depth, self.line)?;
        let value = self.value()?;
        self.depth -= 1;
        Ok(self.node(Value::Map(vec![(key, value)])))
    }

    fn plain(&self, raw: &str) -> Result<Node, YamlError> {
        if !raw.starts_with(['"', '\''])
            && let Some(alias) = parse_alias(raw)
        {
            return Ok(self.node(Value::Alias(alias.to_owned())));
        }
        Ok(Node::scalar(self.line, scalar(raw, self.line)?))
    }

    fn separator(&mut self, close: char) -> Result<(), YamlError> {
        self.skip_space();
        match self.peek() {
            Some(',') => {
                self.pos += 1;
                Ok(())
            }
            Some(c) if c == close => Ok(()),
            _ => Err(self.error("a flow collection is not closed")),
        }
    }

    fn raw_scalar(&mut self) -> Result<String, YamlError> {
        self.skip_space();
        if let Some(quote) = self.peek().filter(|c| matches!(c, '"' | '\'')) {
            let start = self.pos;
            self.pos += 1;
            self.skip_quoted(quote)?;
            return Ok(self.collect(start));
        }
        let start = self.pos;
        while let Some(c) = self.peek() {
            if self.at_expression() {
                self.skip_expression();
            } else if matches!(c, ',' | ']' | '}' | '[' | '{') || self.at_colon() {
                break;
            } else {
                self.pos += 1;
            }
        }
        Ok(self.collect(start).trim().to_owned())
    }

    fn skip_quoted(&mut self, quote: char) -> Result<(), YamlError> {
        loop {
            let next = self.chars.get(self.pos + 1).copied();
            match self.peek() {
                None => return Err(self.error("a quoted scalar is not closed")),
                Some('\\') if quote == '"' => self.pos += 2,
                Some(c) if c == quote && quote == '\'' && next == Some('\'') => self.pos += 2,
                Some(c) if c == quote => {
                    self.pos += 1;
                    return Ok(());
                }
                Some(_) => self.pos += 1,
            }
        }
    }

    fn collect(&self, start: usize) -> String {
        self.chars
            .get(start..self.pos)
            .unwrap_or_default()
            .iter()
            .collect()
    }

    fn at_colon(&self) -> bool {
        self.peek() == Some(':')
            && self
                .chars
                .get(self.pos + 1)
                .is_none_or(|c| c.is_whitespace() || matches!(c, ',' | '}' | ']'))
    }

    fn at_expression(&self) -> bool {
        self.chars.get(self.pos..self.pos + 3) == Some(&['$', '{', '{'][..])
    }

    fn skip_expression(&mut self) {
        self.pos += 3;
        while self.pos < self.chars.len() {
            if self.chars.get(self.pos..self.pos + 2) == Some(&['}', '}'][..]) {
                self.pos += 2;
                return;
            }
            self.pos += 1;
        }
    }
}
