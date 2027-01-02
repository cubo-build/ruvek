use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use super::syntax::{Declaration, ItemTree, Located};
use crate::Host;

const MAX_DEPTH: usize = 32;
const TARGET_DIRS: [(&str, &str); 4] = [
    ("src/bin", "bin"),
    ("tests", "test"),
    ("examples", "example"),
    ("benches", "bench"),
];

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum ModuleId {
    Crate {
        package: PathBuf,
        target: String,
        modules: Vec<String>,
    },
    File {
        path: PathBuf,
        modules: Vec<String>,
    },
}

#[derive(Clone, Debug)]
struct Frame {
    file: PathBuf,
    inline: Vec<String>,
    dir: PathBuf,
    modules: Vec<String>,
}

impl Frame {
    fn root(file: &Path) -> Self {
        Self {
            file: file.to_owned(),
            inline: Vec::new(),
            dir: file.parent().map_or_else(PathBuf::new, Path::to_owned),
            modules: Vec::new(),
        }
    }

    fn inline_child(&self, name: &str) -> Self {
        let mut child = self.clone();
        child.inline.push(name.to_owned());
        child.dir.push(name);
        child.modules.push(name.to_owned());
        child
    }
}

#[derive(Debug)]
pub(super) struct SourceTree<'a> {
    root: &'a Path,
    files: BTreeMap<PathBuf, Option<ItemTree>>,
    host: Host,
}

impl<'a> SourceTree<'a> {
    pub(super) fn new(root: &'a Path, host: Host) -> Self {
        Self {
            root,
            files: BTreeMap::new(),
            host,
        }
    }

    fn tree(&mut self, path: &Path) -> Option<&ItemTree> {
        let root = self.root;
        self.files
            .entry(path.to_owned())
            .or_insert_with(|| ItemTree::parse(&self.host.read_text(root.join(path)).ok()?))
            .as_ref()
    }

    fn exists(&self, path: &Path) -> bool {
        self.host
            .metadata(self.root.join(path))
            .is_ok_and(|metadata| metadata.is_file())
    }

    fn is_rust_file(&self, path: &Path) -> bool {
        path.extension().is_some_and(|extension| extension == "rs") && self.exists(path)
    }

    pub(super) fn locate(&mut self, file: &Path, line: usize, column: usize) -> Option<Located> {
        Some(self.tree(file)?.locate(line, column))
    }

    pub(super) fn identity(&mut self, file: &Path, inline: &[String]) -> ModuleId {
        let Some((package, target, mut modules)) = self.module_of(file) else {
            return ModuleId::File {
                path: file.to_owned(),
                modules: inline.to_vec(),
            };
        };
        modules.extend_from_slice(inline);
        ModuleId::Crate {
            package,
            target,
            modules,
        }
    }

    fn module_of(&mut self, file: &Path) -> Option<(PathBuf, String, Vec<String>)> {
        let package = self.package_of(file)?;
        for (target, root) in self.targets(&package) {
            let found = if root == file {
                Some(Vec::new())
            } else {
                self.search(&Frame::root(&root), file, 0)
            };
            if let Some(modules) = found {
                return Some((package, target, modules));
            }
        }
        None
    }

    fn package_of(&self, file: &Path) -> Option<PathBuf> {
        file.ancestors()
            .skip(1)
            .find(|dir| self.exists(&dir.join("Cargo.toml")))
            .map(Path::to_owned)
    }

    fn targets(&self, package: &Path) -> Vec<(String, PathBuf)> {
        let mut targets = Vec::new();
        for (name, file) in [
            ("lib", "src/lib.rs"),
            ("bin", "src/main.rs"),
            ("build", "build.rs"),
        ] {
            let path = package.join(file);
            if self.exists(&path) {
                targets.push((name.to_owned(), path));
            }
        }
        for (dir, kind) in TARGET_DIRS {
            targets.extend(self.auto_targets(&package.join(dir), kind));
        }
        targets
    }

    fn auto_targets(&self, dir: &Path, kind: &str) -> Vec<(String, PathBuf)> {
        let Ok(entries) = self.host.read_dir(self.root.join(dir)) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .collect();
        names.sort();
        names
            .into_iter()
            .filter_map(|name| {
                let single = dir.join(&name);
                let nested = dir.join(&name).join("main.rs");
                let stem = name.strip_suffix(".rs").unwrap_or(&name).to_owned();
                let file = [single, nested]
                    .into_iter()
                    .find(|path| self.is_rust_file(path))?;
                Some((format!("{kind}:{stem}"), file))
            })
            .collect()
    }

    fn search(&mut self, frame: &Frame, target: &Path, depth: usize) -> Option<Vec<String>> {
        if depth > MAX_DEPTH {
            return None;
        }
        let tree = self.tree(&frame.file)?;
        let declarations = tree.declarations(&frame.inline)?;
        let inline = tree.inline_modules(&frame.inline);
        for declaration in declarations {
            let Some(child) = self.child(frame, &declaration) else {
                continue;
            };
            if child.file == target {
                return Some(child.modules);
            }
            let reachable = declaration.path.is_some() || target.starts_with(&child.dir);
            if let Some(found) = reachable
                .then(|| self.search(&child, target, depth + 1))
                .flatten()
            {
                return Some(found);
            }
        }
        inline.iter().find_map(|name| {
            let child = frame.inline_child(name);
            target
                .starts_with(&child.dir)
                .then(|| self.search(&child, target, depth + 1))
                .flatten()
        })
    }

    fn child(&self, frame: &Frame, declaration: &Declaration) -> Option<Frame> {
        let file = if let Some(path) = &declaration.path {
            let base = if frame.inline.is_empty() {
                frame.file.parent().unwrap_or(Path::new(""))
            } else {
                &frame.dir
            };
            normalize(&base.join(path)).filter(|file| self.exists(file))?
        } else {
            let flat = frame.dir.join(format!("{}.rs", declaration.name));
            let nested = frame.dir.join(&declaration.name).join("mod.rs");
            [flat, nested].into_iter().find(|file| self.exists(file))?
        };
        let mod_rs = declaration.path.is_some() || file.ends_with("mod.rs");
        let parent = file.parent().map_or_else(PathBuf::new, Path::to_owned);
        let dir = if mod_rs {
            parent
        } else {
            parent.join(&declaration.name)
        };
        let mut modules = frame.modules.clone();
        modules.push(declaration.name.clone());
        Some(Frame {
            file,
            inline: Vec::new(),
            dir,
            modules,
        })
    }

    pub(super) fn has_item(&mut self, module: &ModuleId, item: &[String]) -> bool {
        match module {
            ModuleId::File { path, modules } => self
                .tree(path)
                .is_some_and(|tree| tree.has_item(modules, item)),
            ModuleId::Crate {
                package,
                target,
                modules,
            } => self
                .frame_of(package, target, modules)
                .is_some_and(|frame| {
                    self.tree(&frame.file)
                        .is_some_and(|tree| tree.has_item(&frame.inline, item))
                }),
        }
    }

    fn frame_of(&mut self, package: &Path, target: &str, modules: &[String]) -> Option<Frame> {
        let (_, root) = self
            .targets(package)
            .into_iter()
            .find(|(name, _)| name == target)?;
        let mut frame = Frame::root(&root);
        for name in modules {
            let tree = self.tree(&frame.file)?;
            let declared = tree
                .declarations(&frame.inline)?
                .into_iter()
                .find(|declaration| declaration.name == *name);
            frame = match declared {
                Some(declaration) => self.child(&frame, &declaration)?,
                None if tree.inline_modules(&frame.inline).contains(name) => {
                    frame.inline_child(name)
                }
                None => return None,
            };
        }
        Some(frame)
    }
}

fn normalize(path: &Path) -> Option<PathBuf> {
    let mut normal = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => normal.push(part),
            Component::CurDir => {}
            Component::ParentDir => {
                if !normal.pop() {
                    return None;
                }
            }
            Component::Prefix(_) | Component::RootDir => return None,
        }
    }
    Some(normal)
}
