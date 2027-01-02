use std::path::Path;

use crate::Host;

use super::modules::{ModuleId, SourceTree};

/// Identifies a Rust module independently of the source position of an item.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModuleIdentity(ModuleId);

impl ModuleIdentity {
    /// Checks whether both modules belong to the same package and Cargo target.
    #[must_use]
    pub fn same_target(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (
                ModuleId::Crate {
                    package, target, ..
                },
                ModuleId::Crate {
                    package: other_package,
                    target: other_target,
                    ..
                },
            ) => package == other_package && target == other_target,
            (ModuleId::File { .. }, ModuleId::File { .. }) => true,
            _ => false,
        }
    }
}

/// Resolves module identities using the same Cargo layout as the merge-base ratchet.
#[derive(Debug)]
pub struct RustModules<'a>(SourceTree<'a>);

impl<'a> RustModules<'a> {
    /// Starts an index for the files under a workspace root.
    #[must_use]
    pub fn new(root: &'a Path, host: Host) -> Self {
        Self(SourceTree::new(root, host))
    }

    /// Identifies the source file's Cargo module plus its inline module path.
    #[must_use]
    pub fn identify(&mut self, file: &Path, inline: &[String]) -> ModuleIdentity {
        ModuleIdentity(self.0.identity(file, inline))
    }
}
