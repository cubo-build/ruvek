// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use syn::UseTree;

pub(super) type Leaf = (Option<String>, Vec<String>);

pub(super) fn leaves_of(tree: &UseTree, prefix: &[String], leaves: &mut Vec<Leaf>) {
    let full = |ident: &syn::Ident| {
        let mut path = prefix.to_vec();
        if ident != "self" || prefix.is_empty() {
            path.push(ident.to_string());
        }
        path
    };
    match tree {
        UseTree::Path(path) => {
            let mut next = prefix.to_vec();
            next.push(path.ident.to_string());
            leaves_of(&path.tree, &next, leaves);
        }
        UseTree::Name(name) => {
            let target = full(&name.ident);
            leaves.push((target.last().cloned(), target));
        }
        UseTree::Rename(rename) => {
            leaves.push((Some(rename.rename.to_string()), full(&rename.ident)));
        }
        UseTree::Glob(_) => leaves.push((None, prefix.to_vec())),
        UseTree::Group(group) => group
            .items
            .iter()
            .for_each(|item| leaves_of(item, prefix, leaves)),
    }
}
