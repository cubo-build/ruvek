// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fmt;
use std::str::FromStr;

use super::UnknownNameError;

/// A named framework preset; each preset includes the baseline of the presets before it.
///
/// A match outside this crate needs a fallback for future presets.
///
/// ```compile_fail
/// use ruvek::sdk::init::Preset;
///
/// let name = match Preset::default() {
///     Preset::Recommended => "recommended",
///     Preset::Strict => "strict",
///     Preset::Pedantic => "pedantic",
/// };
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Preset {
    /// High-signal defaults suitable for adopting Ruvek incrementally.
    #[default]
    Recommended,
    /// Stricter defaults for teams enforcing broader module coverage.
    Strict,
    /// Enables every supported module by default.
    Pedantic,
}

impl Preset {
    /// Every preset, smallest first.
    pub const ALL: [Self; 3] = [Self::Recommended, Self::Strict, Self::Pedantic];

    /// The lowercase name used on the command line and in configuration.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Recommended => "recommended",
            Self::Strict => "strict",
            Self::Pedantic => "pedantic",
        }
    }

    /// Whether a baseline belonging to `preset` is included in this one.
    ///
    /// ```
    /// use ruvek::sdk::init::Preset;
    ///
    /// assert!(Preset::Strict.includes(Preset::Recommended));
    /// assert!(!Preset::Strict.includes(Preset::Pedantic));
    /// ```
    #[must_use]
    pub fn includes(self, preset: Self) -> bool {
        preset <= self
    }

    /// Whether this framework preset enables `module` before project settings are applied.
    #[must_use]
    pub const fn default_module_enabled(self, module: Module) -> bool {
        match (self, module) {
            (Self::Recommended, Module::Check)
            | (Self::Strict, Module::Check | Module::Bench)
            | (Self::Pedantic, Module::Check | Module::Bench | Module::Sandbox) => true,
            (Self::Recommended, Module::Bench | Module::Sandbox)
            | (Self::Strict, Module::Sandbox) => false,
        }
    }
}

impl fmt::Display for Preset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Preset {
    type Err = UnknownNameError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|preset| preset.as_str() == name)
            .ok_or_else(|| UnknownNameError::new("preset", name))
    }
}

/// Optional framework modules that a project can adopt in `ruvek.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Module {
    /// Source verification module (`ruvek::check`).
    Check,
    /// Benchmarking module.
    Bench,
    /// Isolated execution sandbox module.
    Sandbox,
}

impl Module {
    /// Every supported module in canonical order.
    pub const ALL: [Self; 3] = [Self::Check, Self::Bench, Self::Sandbox];

    /// The lowercase name used on the command line and in configuration.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::Bench => "bench",
            Self::Sandbox => "sandbox",
        }
    }
}

impl fmt::Display for Module {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Module {
    type Err = UnknownNameError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|module| module.as_str() == name)
            .ok_or_else(|| UnknownNameError::new("module", name))
    }
}

#[cfg(test)]
mod tests {
    use super::{Module, Preset};

    #[test]
    fn defaults_to_recommended() {
        assert_eq!(Preset::default(), Preset::Recommended);
    }

    #[test]
    fn each_preset_includes_the_smaller_ones() {
        assert_eq!(
            Preset::ALL,
            [Preset::Recommended, Preset::Strict, Preset::Pedantic]
        );
        for (index, preset) in Preset::ALL.into_iter().enumerate() {
            for (other_index, other) in Preset::ALL.into_iter().enumerate() {
                assert_eq!(
                    preset.includes(other),
                    other_index <= index,
                    "{preset} / {other}"
                );
            }
        }
    }

    #[test]
    fn names_round_trip() {
        assert_eq!(
            Preset::ALL.map(Preset::as_str),
            ["recommended", "strict", "pedantic"]
        );
        for preset in Preset::ALL {
            assert_eq!(preset.to_string().parse(), Ok(preset));
        }
        assert_eq!(
            Module::ALL.map(Module::as_str),
            ["check", "bench", "sandbox"]
        );
        for module in Module::ALL {
            assert_eq!(module.to_string().parse(), Ok(module));
        }
    }

    #[test]
    fn rejects_unknown_names() {
        let error = "lenient".parse::<Preset>().unwrap_err();
        assert_eq!(error.to_string(), "unknown preset `lenient`");
        let module_error = "unknown".parse::<Module>().unwrap_err();
        assert_eq!(module_error.to_string(), "unknown module `unknown`");
    }

    #[test]
    fn preset_module_defaults_are_monotonic() {
        assert!(Preset::Recommended.default_module_enabled(Module::Check));
        assert!(!Preset::Recommended.default_module_enabled(Module::Bench));
        assert!(!Preset::Recommended.default_module_enabled(Module::Sandbox));
        assert!(Preset::Strict.default_module_enabled(Module::Bench));
        assert!(!Preset::Strict.default_module_enabled(Module::Sandbox));
        assert!(Preset::Pedantic.default_module_enabled(Module::Sandbox));
    }
}
