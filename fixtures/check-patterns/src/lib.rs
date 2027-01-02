pub mod candidate;
pub mod clippy_oracle;
pub mod corpus;
pub mod legacy;
pub mod runtime_oracle;
pub mod token_matcher;
pub(crate) mod uses;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Clean,
    Detected {
        await_line: usize,
        binding: String,
        reason: String,
    },
    Inconclusive {
        await_line: usize,
        binding: Option<String>,
        reason: String,
    },
}

impl Verdict {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::Detected { .. } => "Detected",
            Self::Inconclusive { .. } => "Inconclusive",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvalOutcome {
    pub verdict: Verdict,
    pub findings_count: usize,
    pub elapsed_micros: u128,
}
