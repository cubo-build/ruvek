pub mod candidate;
pub mod corpus;
pub mod identifier_matcher;
pub mod justification;
pub(crate) mod uses;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub tag: String,
    pub builtin_types: Vec<String>,
    pub extra_types: Vec<String>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            tag: "INVARIANT:".to_owned(),
            builtin_types: vec![
                "std::sync::Mutex".to_owned(),
                "std::sync::RwLock".to_owned(),
                "parking_lot::Mutex".to_owned(),
                "parking_lot::RwLock".to_owned(),
                "tokio::sync::Mutex".to_owned(),
                "tokio::sync::RwLock".to_owned(),
            ],
            extra_types: Vec::new(),
        }
    }
}

impl Policy {
    #[must_use]
    pub fn with_extra_types(mut self, types: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.extra_types = types
            .into_iter()
            .map(|ty| ty.into().trim_start_matches("::").to_owned())
            .collect();
        self
    }

    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tag = tag.into();
        self
    }

    #[must_use]
    pub fn is_protected_path(&self, canonical: &str) -> bool {
        let normalized = canonical.trim_start_matches("::");
        self.builtin_types.iter().any(|ty| ty == normalized)
            || self.extra_types.iter().any(|ty| ty == normalized)
    }

    #[must_use]
    pub fn short_names(&self) -> Vec<&str> {
        self.builtin_types
            .iter()
            .chain(self.extra_types.iter())
            .filter_map(|ty| ty.rsplit("::").next())
            .collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Location {
    pub line: usize,
    pub column: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LocatedViolation {
    pub target: String,
    pub location: Location,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum InconclusiveReason {
    UnresolvedPath,
    GlobImportAmbiguity,
    UnresolvedExternalStructField,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct InconclusiveSite {
    pub symbol: String,
    pub reason: InconclusiveReason,
    pub location: Location,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Clean,
    Violations(Vec<LocatedViolation>),
    Inconclusive(Vec<InconclusiveSite>),
    Mixed {
        violations: Vec<LocatedViolation>,
        inconclusive: Vec<InconclusiveSite>,
    },
    ParseError(String),
}

impl Verdict {
    #[must_use]
    pub fn from_parts(
        mut violations: Vec<LocatedViolation>,
        mut inconclusive: Vec<InconclusiveSite>,
    ) -> Self {
        violations.sort();
        violations.dedup();
        inconclusive.sort();
        inconclusive.dedup();
        match (violations.is_empty(), inconclusive.is_empty()) {
            (true, true) => Self::Clean,
            (false, true) => Self::Violations(violations),
            (true, false) => Self::Inconclusive(inconclusive),
            (false, false) => Self::Mixed {
                violations,
                inconclusive,
            },
        }
    }

    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::Violations(_) => "Violation",
            Self::Inconclusive(_) => "Inconclusive",
            Self::Mixed { .. } => "Mixed",
            Self::ParseError(_) => "ParseError",
        }
    }

    #[must_use]
    pub fn is_parse_error(&self) -> bool {
        matches!(self, Self::ParseError(_))
    }

    #[must_use]
    pub fn violation_count(&self) -> usize {
        match self {
            Self::Clean | Self::Inconclusive(_) | Self::ParseError(_) => 0,
            Self::Violations(v) | Self::Mixed { violations: v, .. } => v.len(),
        }
    }

    #[must_use]
    pub fn inconclusive_count(&self) -> usize {
        match self {
            Self::Clean | Self::Violations(_) | Self::ParseError(_) => 0,
            Self::Inconclusive(i)
            | Self::Mixed {
                inconclusive: i, ..
            } => i.len(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvalReport {
    pub verdict: Verdict,
    pub elapsed_us: u128,
    pub visited_units: usize,
}
