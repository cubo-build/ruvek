use proc_macro2::{LineColumn, Span};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum NodeKind {
    Item,
    InlineModule,
    Declaration(Option<String>),
}

#[derive(Debug)]
pub(super) struct Node {
    pub(super) name: String,
    pub(super) kind: NodeKind,
    start: LineColumn,
    end: LineColumn,
    pub(super) children: Vec<Node>,
}

impl Node {
    pub(super) fn item(
        name: &dyn ToString,
        start: LineColumn,
        end: Span,
        children: Vec<Self>,
    ) -> Self {
        Self {
            name: name.to_string(),
            kind: NodeKind::Item,
            start,
            end: end.end(),
            children,
        }
    }

    pub(super) fn inline_module(
        name: &dyn ToString,
        start: LineColumn,
        end: Span,
        children: Vec<Self>,
    ) -> Self {
        Self {
            kind: NodeKind::InlineModule,
            ..Self::item(name, start, end, children)
        }
    }

    pub(super) fn declaration(name: &dyn ToString, path: Option<String>) -> Self {
        let nowhere = LineColumn { line: 0, column: 0 };
        Self {
            name: name.to_string(),
            kind: NodeKind::Declaration(path),
            start: nowhere,
            end: nowhere,
            children: Vec::new(),
        }
    }

    pub(super) fn contains(&self, position: LineColumn) -> bool {
        let key = |at: LineColumn| (at.line, at.column);
        key(self.start) <= key(position) && key(position) < key(self.end)
    }
}

pub(super) fn has_path(nodes: &[Node], path: &[String]) -> bool {
    let Some((first, rest)) = path.split_first() else {
        return true;
    };
    nodes
        .iter()
        .filter(|node| node.kind == NodeKind::Item && node.name == *first)
        .any(|node| has_path(&node.children, rest))
}
