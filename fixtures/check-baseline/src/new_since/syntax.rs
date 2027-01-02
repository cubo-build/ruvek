use proc_macro2::LineColumn;

use super::item_nodes::item;
use super::nodes::{Node, NodeKind};

#[derive(Debug)]
pub(super) struct ItemTree {
    nodes: Vec<Node>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Located {
    pub(super) modules: Vec<String>,
    pub(super) item: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Declaration {
    pub(super) name: String,
    pub(super) path: Option<String>,
}

impl ItemTree {
    pub(super) fn parse(text: &str) -> Option<Self> {
        let file = syn::parse_file(text).ok()?;
        Some(Self {
            nodes: file.items.iter().filter_map(item).collect(),
        })
    }

    pub(super) fn locate(&self, line: usize, column: usize) -> Located {
        let position = LineColumn {
            line,
            column: column.saturating_sub(1),
        };
        let mut located = Located::default();
        let mut nodes = &self.nodes;
        while let Some(node) = nodes.iter().find(|node| node.contains(position)) {
            match node.kind {
                NodeKind::InlineModule if located.item.is_empty() => {
                    located.modules.push(node.name.clone());
                }
                NodeKind::Item => located.item.push(node.name.clone()),
                NodeKind::InlineModule | NodeKind::Declaration(_) => break,
            }
            nodes = &node.children;
        }
        located
    }

    pub(super) fn declarations(&self, modules: &[String]) -> Option<Vec<Declaration>> {
        let nodes = self.module(modules)?;
        Some(
            nodes
                .iter()
                .filter_map(|node| match &node.kind {
                    NodeKind::Declaration(path) => Some(Declaration {
                        name: node.name.clone(),
                        path: path.clone(),
                    }),
                    NodeKind::Item | NodeKind::InlineModule => None,
                })
                .collect(),
        )
    }

    pub(super) fn inline_modules(&self, modules: &[String]) -> Vec<String> {
        self.module(modules)
            .into_iter()
            .flatten()
            .filter(|node| node.kind == NodeKind::InlineModule)
            .map(|node| node.name.clone())
            .collect()
    }

    pub(super) fn has_item(&self, modules: &[String], item: &[String]) -> bool {
        self.module(modules)
            .is_some_and(|nodes| super::nodes::has_path(nodes, item))
    }

    fn module(&self, modules: &[String]) -> Option<&[Node]> {
        let mut nodes = self.nodes.as_slice();
        for name in modules {
            let module = nodes
                .iter()
                .find(|node| node.kind == NodeKind::InlineModule && node.name == *name)?;
            nodes = &module.children;
        }
        Some(nodes)
    }
}
