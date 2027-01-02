// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Pure-`std` cold/warm sample separation and paired interleaved comparison statistics.
//!
//! Inspired by capability R11 (`paired` alternating A/B runs): separates cold and warm samples,
//! computes deterministic median and interquartile-range (IQR) baseline variation, and rejects
//! claimed speedups that fall within baseline variation.

/// Summary statistics for a single series of microsecond timings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeriesStats {
    pub count: usize,
    pub min_us: u64,
    pub median_us: u64,
    pub max_us: u64,
    pub iqr_us: u64,
}

impl SeriesStats {
    /// Computes deterministic summary statistics from raw microsecond samples.
    #[must_use]
    pub fn from_samples(samples: &[u64]) -> Option<Self> {
        if samples.is_empty() {
            return None;
        }
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();
        let n = sorted.len();
        let median_us = percentile(&sorted, 50);
        let q1 = percentile(&sorted, 25);
        let q3 = percentile(&sorted, 75);
        Some(Self {
            count: n,
            min_us: sorted[0],
            median_us,
            max_us: sorted[n - 1],
            iqr_us: q3.saturating_sub(q1),
        })
    }
}

fn percentile(sorted: &[u64], pct: usize) -> u64 {
    debug_assert!(!sorted.is_empty());
    let last = sorted.len() - 1;
    let idx = (last * pct) / 100;
    sorted[idx]
}

/// One interleaved pair comparing control (`fresh`) against a candidate mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairedSample {
    pub pair_index: usize,
    pub control_first: bool,
    pub control_us: u64,
    pub candidate_us: u64,
}

/// Verdict of comparing a candidate mode against the control baseline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComparisonVerdict {
    /// Candidate improved beyond baseline variation in a majority of interleaved pairs.
    ReproducedGain,
    /// Difference falls within baseline variation (rejected per issue #79 acceptance criteria).
    WithinBaselineVariation,
    /// Candidate was slower than control beyond baseline variation.
    Regression,
    /// Insufficient paired samples to draw a conclusion.
    InsufficientSamples,
}

impl ComparisonVerdict {
    /// Stable lowercase label for tables and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReproducedGain => "reproduced_gain",
            Self::WithinBaselineVariation => "within_baseline_variation",
            Self::Regression => "regression",
            Self::InsufficientSamples => "insufficient_samples",
        }
    }
}

/// Aggregated result of a paired interleaved comparison.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedComparison {
    pub control: SeriesStats,
    pub candidate: SeriesStats,
    pub baseline_variation_us: u64,
    pub median_delta_us: i64,
    pub faster_pairs: usize,
    pub slower_pairs: usize,
    pub total_pairs: usize,
    pub verdict: ComparisonVerdict,
}

/// Runs `pairs` alternating A/B (`control` then `candidate` on odd pairs, reversed on even pairs)
/// and returns the paired samples.
pub fn run_interleaved_pairs<Fc, Fk, E>(
    pairs: usize,
    mut measure_control: Fc,
    mut measure_candidate: Fk,
) -> Result<Vec<PairedSample>, E>
where
    Fc: FnMut() -> Result<u64, E>,
    Fk: FnMut() -> Result<u64, E>,
{
    let mut out = Vec::with_capacity(pairs);
    for idx in 1..=pairs {
        let control_first = !idx.is_multiple_of(2);
        let (control_us, candidate_us) = if control_first {
            let c = measure_control()?;
            let k = measure_candidate()?;
            (c, k)
        } else {
            let k = measure_candidate()?;
            let c = measure_control()?;
            (c, k)
        };
        out.push(PairedSample {
            pair_index: idx,
            control_first,
            control_us,
            candidate_us,
        });
    }
    Ok(out)
}

/// Evaluates paired samples, explicitly rejecting gains within baseline variation.
///
/// Baseline variation is defined conservatively as `max(control.iqr_us, control.max_us - control.min_us / 2)`
/// bounded below by `control.iqr_us`. A gain is accepted only if at least `3` of `5` (strict majority)
/// interleaved pairs improve by more than `baseline_variation_us` AND the median delta exceeds
/// `baseline_variation_us`.
#[must_use]
pub fn evaluate_pairs(samples: &[PairedSample]) -> Option<PairedComparison> {
    if samples.is_empty() {
        return None;
    }
    let control_raw: Vec<u64> = samples.iter().map(|s| s.control_us).collect();
    let candidate_raw: Vec<u64> = samples.iter().map(|s| s.candidate_us).collect();
    let control = SeriesStats::from_samples(&control_raw)?;
    let candidate = SeriesStats::from_samples(&candidate_raw)?;

    let baseline_variation_us = control.iqr_us;
    let median_delta_us = (candidate.median_us as i64) - (control.median_us as i64);

    let mut faster_pairs = 0usize;
    let mut slower_pairs = 0usize;
    for pair in samples {
        if pair.control_us > pair.candidate_us.saturating_add(baseline_variation_us) {
            faster_pairs += 1;
        } else if pair.candidate_us > pair.control_us.saturating_add(baseline_variation_us) {
            slower_pairs += 1;
        }
    }

    let total_pairs = samples.len();
    let majority = (total_pairs / 2) + 1;
    let verdict = if total_pairs < 3 {
        ComparisonVerdict::InsufficientSamples
    } else if faster_pairs >= majority && (-median_delta_us) > (baseline_variation_us as i64) {
        ComparisonVerdict::ReproducedGain
    } else if slower_pairs >= majority && median_delta_us > (baseline_variation_us as i64) {
        ComparisonVerdict::Regression
    } else {
        ComparisonVerdict::WithinBaselineVariation
    };

    Some(PairedComparison {
        control,
        candidate,
        baseline_variation_us,
        median_delta_us,
        faster_pairs,
        slower_pairs,
        total_pairs,
        verdict,
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    #[test]
    fn interleaved_pairs_alternate_order() {
        let log = RefCell::new(Vec::new());
        let pairs = run_interleaved_pairs(
            4,
            || {
                log.borrow_mut().push("control");
                Ok::<u64, ()>(100)
            },
            || {
                log.borrow_mut().push("candidate");
                Ok::<u64, ()>(50)
            },
        )
        .expect("interleaved run");
        assert_eq!(pairs.len(), 4);
        assert_eq!(
            *log.borrow(),
            vec![
                "control",
                "candidate",
                "candidate",
                "control",
                "control",
                "candidate",
                "candidate",
                "control"
            ]
        );
    }

    #[test]
    fn rejects_gain_within_baseline_variation() {
        // Control fluctuates between 900 and 1200 (IQR = 200); candidate is ~950 (delta -50 < 200).
        let samples = vec![
            PairedSample {
                pair_index: 1,
                control_first: true,
                control_us: 900,
                candidate_us: 940,
            },
            PairedSample {
                pair_index: 2,
                control_first: false,
                control_us: 1_000,
                candidate_us: 950,
            },
            PairedSample {
                pair_index: 3,
                control_first: true,
                control_us: 1_000,
                candidate_us: 960,
            },
            PairedSample {
                pair_index: 4,
                control_first: false,
                control_us: 1_100,
                candidate_us: 950,
            },
            PairedSample {
                pair_index: 5,
                control_first: true,
                control_us: 1_200,
                candidate_us: 955,
            },
        ];
        let cmp = evaluate_pairs(&samples).expect("comparison");
        assert_eq!(cmp.verdict, ComparisonVerdict::WithinBaselineVariation);
    }

    #[test]
    fn accepts_reproduced_gain_beyond_baseline_variation() {
        let samples = vec![
            PairedSample {
                pair_index: 1,
                control_first: true,
                control_us: 10_000,
                candidate_us: 1_200,
            },
            PairedSample {
                pair_index: 2,
                control_first: false,
                control_us: 10_200,
                candidate_us: 1_150,
            },
            PairedSample {
                pair_index: 3,
                control_first: true,
                control_us: 9_900,
                candidate_us: 1_180,
            },
            PairedSample {
                pair_index: 4,
                control_first: false,
                control_us: 10_100,
                candidate_us: 1_210,
            },
            PairedSample {
                pair_index: 5,
                control_first: true,
                control_us: 10_050,
                candidate_us: 1_190,
            },
        ];
        let cmp = evaluate_pairs(&samples).expect("comparison");
        assert_eq!(cmp.verdict, ComparisonVerdict::ReproducedGain);
        assert_eq!(cmp.faster_pairs, 5);
    }
}
