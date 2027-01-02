use std::collections::{BTreeMap, BTreeSet};

use syn::{Item, Path};

use crate::uses::leaves_of;

use super::{Capability, is_test_only, item_attrs};

#[derive(Default)]
pub(super) struct Scope {
    names: BTreeMap<String, Binding>,
}

enum Binding {
    Alias { target: Vec<String>, absolute: bool },
    Local,
}

impl Scope {
    pub(super) fn new<'a>(items: impl IntoIterator<Item = &'a Item>) -> Self {
        let mut scope = Self::default();
        for item in items
            .into_iter()
            .filter(|item| !is_test_only(item_attrs(item)))
        {
            scope.bind(item);
        }
        scope
    }

    fn bind(&mut self, item: &Item) {
        if let Item::Use(item) = item {
            let mut leaves = Vec::new();
            leaves_of(&item.tree, &[], &mut leaves);
            self.names
                .extend(leaves.into_iter().filter_map(|(name, target)| {
                    Some((
                        name?,
                        Binding::Alias {
                            target,
                            absolute: item.leading_colon.is_some(),
                        },
                    ))
                }));
        } else if let Item::ExternCrate(item) = item {
            let name = item.rename.as_ref().map_or(&item.ident, |(_, name)| name);
            let alias = Binding::Alias {
                target: vec![item.ident.to_string()],
                absolute: true,
            };
            self.names.insert(name.to_string(), alias);
        } else if let Some(name) = local(item) {
            self.names.insert(name.to_string(), Binding::Local);
        }
    }
}

fn local(item: &Item) -> Option<&syn::Ident> {
    match item {
        Item::Const(item) => Some(&item.ident),
        Item::Enum(item) => Some(&item.ident),
        Item::Fn(item) => Some(&item.sig.ident),
        Item::Macro(item) => item.ident.as_ref(),
        Item::Mod(item) => Some(&item.ident),
        Item::Static(item) => Some(&item.ident),
        Item::Struct(item) => Some(&item.ident),
        Item::Trait(item) => Some(&item.ident),
        Item::Type(item) => Some(&item.ident),
        Item::Union(item) => Some(&item.ident),
        Item::ExternCrate(_)
        | Item::ForeignMod(_)
        | Item::Impl(_)
        | Item::TraitAlias(_)
        | Item::Use(_)
        | Item::Verbatim(_)
        | _ => None,
    }
}

pub(super) fn capability(
    path: &Path,
    scopes: &[Scope],
    externs: &BTreeMap<String, String>,
) -> Option<Capability> {
    let resolved = resolved(path, scopes, externs)?;
    let parts: Vec<_> = resolved.iter().map(String::as_str).collect();
    classify(&parts)
}

pub(super) fn macro_capability(
    path: &Path,
    scopes: &[Scope],
    externs: &BTreeMap<String, String>,
) -> Option<Capability> {
    let resolved = resolved(path, scopes, externs)?;
    let parts: Vec<_> = resolved.iter().map(String::as_str).collect();
    match parts.as_slice() {
        ["env" | "option_env"] | ["std" | "core", "env" | "option_env"] => {
            Some(Capability::Environment)
        }
        _ => None,
    }
}

pub(super) fn ffi_call(path: &Path, scopes: &[Scope], externs: &BTreeMap<String, String>) -> bool {
    resolved(path, scopes, externs).is_some_and(|parts| {
        parts.len() > 1
            && parts
                .first()
                .is_some_and(|head| matches!(head.as_str(), "libc" | "windows_sys" | "winapi"))
    })
}

fn resolved(
    path: &Path,
    scopes: &[Scope],
    externs: &BTreeMap<String, String>,
) -> Option<Vec<String>> {
    let parts: Vec<_> = path
        .segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect();
    resolve(parts, path.leading_colon.is_some(), scopes, externs)
}

fn resolve(
    mut path: Vec<String>,
    mut absolute: bool,
    scopes: &[Scope],
    externs: &BTreeMap<String, String>,
) -> Option<Vec<String>> {
    let mut resolved = BTreeSet::new();
    loop {
        let head = path.first()?;
        if absolute {
            return external(path, externs);
        }
        let binding = scopes.iter().rev().find_map(|scope| scope.names.get(head));
        match binding {
            Some(Binding::Alias {
                target,
                absolute: qualified,
            }) if resolved.insert(head.clone()) => {
                absolute = *qualified || target.first() == Some(head);
                path.splice(..1, target.iter().cloned());
            }
            Some(_) => return None,
            None => return external(path, externs),
        }
    }
}

fn external(mut path: Vec<String>, externs: &BTreeMap<String, String>) -> Option<Vec<String>> {
    let head = path.first_mut()?;
    if !matches!(
        head.as_str(),
        "std" | "core" | "alloc" | "env" | "option_env"
    ) {
        head.clone_from(externs.get(head)?);
    }
    Some(path)
}

fn classify(path: &[&str]) -> Option<Capability> {
    match path {
        [
            "std",
            "env",
            "var" | "var_os" | "vars" | "vars_os" | "set_var" | "remove_var",
            ..,
        ] => Some(Capability::Environment),
        ["std" | "tokio" | "async_std" | "smol", "fs", _, ..]
        | ["std", "os", "unix" | "windows", "fs", _, ..] => Some(Capability::Filesystem),
        ["std" | "tokio" | "async_std" | "smol", "net", item, ..] => sockets(item),
        ["std" | "tokio", "os", "unix", "net", _, ..]
        | ["socket2", "Socket" | "SockRef", ..]
        | ["reqwest" | "ureq", "get" | "post" | "Client" | "Agent", ..]
        | ["hyper" | "hyper_util", "client" | "server", _, ..]
        | ["mio", "net", _, ..] => Some(Capability::Network),
        [
            "std" | "tokio" | "async_std" | "smol" | "async_process",
            "process",
            item,
            ..,
        ]
        | ["async_process", item, ..] => processes(item),
        ["std", "os", "unix" | "windows", "process", "CommandExt", ..] => Some(Capability::Process),
        ["libloading", "Library", ..] => Some(Capability::Ffi),
        _ => None,
    }
}

fn sockets(item: &str) -> Option<Capability> {
    matches!(
        item,
        "lookup_host"
            | "TcpListener"
            | "TcpSocket"
            | "TcpStream"
            | "UdpSocket"
            | "UnixDatagram"
            | "UnixListener"
            | "UnixStream"
            | "ToSocketAddrs"
    )
    .then_some(Capability::Network)
}

fn processes(item: &str) -> Option<Capability> {
    matches!(
        item,
        "Command" | "Child" | "ChildStdin" | "ChildStdout" | "ChildStderr" | "Stdio"
    )
    .then_some(Capability::Process)
}
