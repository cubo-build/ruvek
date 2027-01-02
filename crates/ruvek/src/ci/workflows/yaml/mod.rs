mod flow;
mod lines;
mod tree;

use std::collections::BTreeMap;

use super::Limits;
pub(crate) use lines::YamlError;
pub(crate) use tree::{Node, Value};

pub(crate) fn parse(text: &str, limits: &Limits) -> Result<Node, YamlError> {
    if text.len() > limits.max_file_bytes() {
        return Err(YamlError::FileSizeLimit {
            max_bytes: limits.max_file_bytes(),
        });
    }
    let raw = tree::parse(text, limits.max_depth())?;
    let mut anchors = BTreeMap::new();
    collect_anchors(&raw, &mut anchors);
    let mut resolver = Resolver {
        anchors: &anchors,
        limits,
        active: Vec::new(),
        expansions: 0,
    };
    resolver.resolve(&raw, 0)
}

fn collect_anchors(node: &Node, anchors: &mut BTreeMap<String, Node>) {
    if let Some(name) = &node.anchor {
        anchors.insert(name.clone(), node.clone());
    }
    match &node.value {
        Value::Map(entries) => {
            for (_, child) in entries {
                collect_anchors(child, anchors);
            }
        }
        Value::Seq(items) => {
            for item in items {
                collect_anchors(item, anchors);
            }
        }
        Value::Scalar(_) | Value::Alias(_) => {}
    }
}

struct Resolver<'a> {
    anchors: &'a BTreeMap<String, Node>,
    limits: &'a Limits,
    active: Vec<String>,
    expansions: usize,
}

impl Resolver<'_> {
    fn resolve(&mut self, node: &Node, depth: usize) -> Result<Node, YamlError> {
        if depth > self.limits.max_depth() {
            return Err(YamlError::DepthLimit {
                line: node.line,
                max_depth: self.limits.max_depth(),
            });
        }
        let pushed_anchor = match &node.anchor {
            Some(name) if !self.active.iter().any(|existing| existing == name) => {
                self.active.push(name.clone());
                true
            }
            _ => false,
        };
        let result = self.resolve_inner(node, depth);
        if pushed_anchor {
            self.active.pop();
        }
        result
    }

    fn resolve_inner(&mut self, node: &Node, depth: usize) -> Result<Node, YamlError> {
        match &node.value {
            Value::Scalar(text) => Ok(Node {
                line: node.line,
                content_line: node.content_line,
                anchor: None,
                value: Value::Scalar(text.clone()),
            }),
            Value::Alias(name) => {
                if self.active.iter().any(|existing| existing == name) {
                    return Err(YamlError::RecursiveAlias {
                        line: node.line,
                        name: name.clone(),
                    });
                }
                self.expansions += 1;
                if self.expansions > self.limits.max_aliases() {
                    return Err(YamlError::AliasLimit {
                        line: node.line,
                        max_aliases: self.limits.max_aliases(),
                    });
                }
                if self.active.len() + 1 > self.limits.max_alias_depth() {
                    return Err(YamlError::AliasDepthLimit {
                        line: node.line,
                        max_alias_depth: self.limits.max_alias_depth(),
                    });
                }
                let Some(target) = self.anchors.get(name) else {
                    return Err(YamlError::UnknownAlias {
                        line: node.line,
                        name: name.clone(),
                    });
                };
                self.active.push(name.clone());
                let resolved = self.resolve(target, depth);
                self.active.pop();
                let mut resolved = resolved?;
                // Preserve the alias call-site line for reporting.
                resolved.line = node.line;
                Ok(resolved)
            }
            Value::Seq(items) => {
                let next_depth = depth + 1;
                if next_depth > self.limits.max_depth() {
                    return Err(YamlError::DepthLimit {
                        line: node.line,
                        max_depth: self.limits.max_depth(),
                    });
                }
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(self.resolve(item, next_depth)?);
                }
                Ok(Node {
                    line: node.line,
                    content_line: node.content_line,
                    anchor: None,
                    value: Value::Seq(out),
                })
            }
            Value::Map(entries) => {
                let next_depth = depth + 1;
                if next_depth > self.limits.max_depth() {
                    return Err(YamlError::DepthLimit {
                        line: node.line,
                        max_depth: self.limits.max_depth(),
                    });
                }
                let mut explicit: Vec<(String, Node)> = Vec::new();
                let mut merged: Vec<(String, Node)> = Vec::new();
                for (key, value) in entries {
                    if key == "<<" {
                        let resolved = self.resolve(value, next_depth)?;
                        self.collect_merge(&resolved, &mut merged)?;
                    } else {
                        let resolved = self.resolve(value, next_depth)?;
                        explicit.push((key.clone(), resolved));
                    }
                }
                // Explicit keys win over merged keys; earlier merge sources win over later ones.
                for (key, value) in merged {
                    if !explicit.iter().any(|(existing, _)| existing == &key) {
                        explicit.push((key, value));
                    }
                }
                Ok(Node {
                    line: node.line,
                    content_line: node.content_line,
                    anchor: None,
                    value: Value::Map(explicit),
                })
            }
        }
    }

    fn collect_merge(&self, node: &Node, out: &mut Vec<(String, Node)>) -> Result<(), YamlError> {
        match &node.value {
            Value::Map(entries) => {
                for (key, value) in entries {
                    if !out.iter().any(|(existing, _)| existing == key) {
                        out.push((key.clone(), value.clone()));
                    }
                }
                Ok(())
            }
            Value::Seq(items) => {
                for item in items {
                    match &item.value {
                        Value::Map(entries) => {
                            for (key, value) in entries {
                                if !out.iter().any(|(existing, _)| existing == key) {
                                    out.push((key.clone(), value.clone()));
                                }
                            }
                        }
                        _ => {
                            return Err(YamlError::parse(
                                item.line,
                                "merge key `<<` sequence elements must be mappings",
                            ));
                        }
                    }
                }
                Ok(())
            }
            _ => Err(YamlError::parse(
                node.line,
                "merge key `<<` value must be a mapping or sequence of mappings",
            )),
        }
    }
}
