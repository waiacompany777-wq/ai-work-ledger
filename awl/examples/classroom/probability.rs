//! Offline classroom model of two competing random walks.
//!
//! The analytic result uses a Poisson approximation with an unlimited horizon.
//! The sampled result uses finite walks with a lag limit and a step budget.
//! These two probabilities need not agree, even with many trials.

use anyhow::{Result, ensure};
use serde_json::{Value, json};

const MAX_Z: usize = 1024;
const MAX_TRIALS: usize = 2000;
const MAX_LAG: usize = 1024;
const MAX_STEPS_PER_TRIAL: usize = 32_768;

const DEMO_SEED: u64 = 20_261_020;
const DEMO_TRIALS: usize = 1000;
const DEMO_LAG: usize = 30;

fn validate(q: f64, z: usize) -> Result<()> {
    ensure!(
        q.is_finite() && (0.0..=1.0).contains(&q),
        "q must be finite and between 0 and 1"
    );
    ensure!(z <= MAX_Z, "z must be between 0 and {MAX_Z}");
    Ok(())
}

/// Probability of reaching equal length under the Poisson approximation.
fn probability(q: f64, z: usize) -> Result<f64> {
    validate(q, z)?;

    if z == 0 || q >= 0.5 {
        return Ok(1.0);
    }
    if q == 0.0 {
        return Ok(0.0);
    }

    let ratio = q / (1.0 - q);
    let lambda = z as f64 * ratio;
    let mode = (lambda.floor() as usize).min(z);

    // Scale all Poisson masses by the mass at the mode. Starting at k=0
    // would underflow for large lambda and lose the entire distribution.
    //
    // Conditional on k steps by the second walk, the eventual probability
    // of equality is ratio^(z-k) for k < z and one otherwise. Summing these
    // positive contributions directly also avoids subtracting nearly equal
    // floating-point numbers when the answer is small.
    let mut total = 1.0;
    let mut equal = ratio.powi((z - mode) as i32);

    let mut weight = 1.0;
    for k in (0..mode).rev() {
        weight *= (k + 1) as f64 / lambda;
        total += weight;
        equal += weight * ratio.powi((z - k) as i32);
    }

    weight = 1.0;
    // lambda <= MAX_Z. Beyond twice MAX_Z the omitted Poisson tail
    // is negligible at f64 precision throughout the supported domain.
    for k in (mode + 1)..=(2 * MAX_Z) {
        weight *= lambda / k as f64;
        if weight == 0.0 {
            break;
        }
        total += weight;
        if k >= z {
            equal += weight;
        } else {
            equal += weight * ratio.powi((z - k) as i32);
        }
    }

    let result = equal / total;
    ensure!(result.is_finite(), "non-finite Poisson probability");
    Ok(result.clamp(0.0, 1.0))
}

/// SplitMix64 for reproducible synthetic classroom samples only.
struct ToyRng {
    state: u64,
}

impl ToyRng {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_unit(&mut self) -> f64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.state;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^= value >> 31;

        // Exactly 53 random bits, producing a value in [0, 1).
        (value >> 11) as f64 / 9_007_199_254_740_992.0
    }
}

/// A true draw advances the second walk. A false draw advances the first.
/// Both phases share a single finite budget. Exhaustion counts as failure.
fn reaches_equal(z: usize, lag_limit: usize, draws: impl Iterator<Item = bool>) -> bool {
    let mut draws = draws.take(MAX_STEPS_PER_TRIAL);
    let mut first = 0usize;
    let mut second = 0usize;

    // Both walks advance while the first accumulates its initial z steps.
    // The lag threshold applies only after this initial phase.
    while first < z {
        match draws.next() {
            Some(true) => second += 1,
            Some(false) => first += 1,
            None => return false,
        }
    }

    let mut gap = first.saturating_sub(second);
    while gap > 0 && gap < lag_limit {
        match draws.next() {
            Some(true) => gap -= 1,
            Some(false) => gap += 1,
            None => return false,
        }
    }

    gap == 0
}

fn sampled_probability(
    q: f64,
    z: usize,
    trials: usize,
    seed: u64,
    lag_limit: usize,
) -> Result<f64> {
    validate(q, z)?;
    ensure!(
        (1..=MAX_TRIALS).contains(&trials),
        "trials must be between 1 and {MAX_TRIALS}"
    );
    ensure!(
        (1..=MAX_LAG).contains(&lag_limit),
        "lag limit must be between 1 and {MAX_LAG}"
    );

    // Preserve the reference simulation's endpoint ordering, including
    // its q=0, z=0 result, which differs from the analytic convention.
    if q == 0.0 {
        return Ok(0.0);
    }
    if q == 1.0 || z == 0 {
        return Ok(1.0);
    }

    let mut rng = ToyRng::new(seed);
    let mut successes = 0usize;

    for _ in 0..trials {
        let draws = std::iter::repeat_with(|| rng.next_unit() < q);
        if reaches_equal(z, lag_limit, draws) {
            successes += 1;
        }
    }

    // Trials that exhaust their budget remain in the denominator.
    Ok(successes as f64 / trials as f64)
}

fn row(q: f64, z: usize) -> Result<Value> {
    let probability = probability(q, z)?;
    let sampled = sampled_probability(q, z, DEMO_TRIALS, DEMO_SEED, DEMO_LAG)?;

    Ok(json!({
        "q": q,
        "z": z,
        "probability": probability,
        "sampled": sampled,
    }))
}

pub(super) fn demo() -> anyhow::Result<serde_json::Value> {
    let mut rows = Vec::with_capacity(21);
    for q in [0.1, 0.3] {
        for z in 1..=10 {
            rows.push(row(q, z)?);
        }
    }
    rows.push(row(0.49, 1000)?);
    Ok(Value::Array(rows))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_examples() {
        // Published reference table, section 11, rounded to seven decimals.
        let cases = [
            (0.1, 0, 1.0000000),
            (0.1, 1, 0.2045873),
            (0.1, 2, 0.0509779),
            (0.1, 5, 0.0009137),
            (0.3, 5, 0.1773523),
            (0.3, 10, 0.0416605),
        ];

        for (q, z, expected) in cases {
            let actual = probability(q, z).unwrap();
            assert!(
                (actual - expected).abs() <= 0.5e-7,
                "q={q}, z={z}, actual={actual}, expected={expected}"
            );
        }
    }

    #[test]
    fn analytic_endpoints() {
        for q in [0.0, 0.1, 0.49, 0.5, 0.6, 1.0] {
            assert_eq!(probability(q, 0).unwrap(), 1.0);
        }

        for z in [1, 6, 100, MAX_Z] {
            assert_eq!(probability(0.0, z).unwrap(), 0.0);
            for q in [0.5, 0.6, 1.0] {
                assert_eq!(probability(q, z).unwrap(), 1.0);
            }
        }
    }

    #[test]
    fn sampled_endpoints_follow_reference_order() {
        for z in [0, 1, MAX_Z] {
            assert_eq!(
                sampled_probability(0.0, z, 1, DEMO_SEED, DEMO_LAG).unwrap(),
                0.0
            );
            assert_eq!(
                sampled_probability(1.0, z, 1, DEMO_SEED, DEMO_LAG).unwrap(),
                1.0
            );
        }

        assert_eq!(
            sampled_probability(0.3, 0, 1, DEMO_SEED, DEMO_LAG).unwrap(),
            1.0
        );
    }

    #[test]
    fn invalid_arguments_are_rejected_before_endpoint_shortcuts() {
        for q in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01, 1.01] {
            assert!(probability(q, 0).is_err());
            assert!(sampled_probability(q, 0, 1, 0, 1).is_err());
        }

        for z in [MAX_Z + 1, usize::MAX] {
            assert!(probability(1.0, z).is_err());
            assert!(sampled_probability(0.0, z, 1, 0, 1).is_err());
        }

        for trials in [0, MAX_TRIALS + 1, usize::MAX] {
            assert!(sampled_probability(1.0, 0, trials, 0, 1).is_err());
        }

        for lag in [0, MAX_LAG + 1, usize::MAX] {
            assert!(sampled_probability(0.0, 0, 1, 0, lag).is_err());
        }

        assert!(sampled_probability(1.0, MAX_Z, MAX_TRIALS, u64::MAX, MAX_LAG).is_ok());
    }

    #[test]
    fn large_z_matches_independent_log_mass_calculation() {
        // Evaluate the reference complement formula in log space using
        // a running log-factorial, independently of the mode recurrence.
        let q: f64 = 0.49;
        let z = 1000usize;
        let ratio = q / (1.0 - q);
        let lambda = z as f64 * ratio;
        let mut log_factorial = 0.0;
        let mut sum = 0.0;
        let mut compensation = 0.0;

        for k in 0..=z {
            if k > 0 {
                log_factorial += (k as f64).ln();
            }
            let mass = (-lambda + k as f64 * lambda.ln() - log_factorial).exp();
            let term = mass * (1.0 - ratio.powi((z - k) as i32));
            let adjusted = term - compensation;
            let updated = sum + adjusted;
            compensation = (updated - sum) - adjusted;
            sum = updated;
        }

        let expected = 1.0 - sum;
        let actual = probability(q, z).unwrap();
        assert!(actual > 0.0 && actual < 1.0);
        assert!(
            (actual - expected).abs() < 1e-9,
            "actual={actual}, expected={expected}"
        );
    }

    #[test]
    fn probabilities_are_finite_across_supported_extremes() {
        for q in [
            0.0,
            f64::from_bits(1),
            f64::MIN_POSITIVE,
            1e-12,
            0.1,
            0.3,
            0.49,
            0.5 - f64::EPSILON,
            0.5,
            0.9,
            1.0 - f64::EPSILON,
            1.0,
        ] {
            for z in [0, 1, 10, 100, 1000, MAX_Z] {
                let analytic = probability(q, z).unwrap();
                let sampled = sampled_probability(q, z, 4, DEMO_SEED, DEMO_LAG).unwrap();

                for value in [analytic, sampled] {
                    assert!(
                        value.is_finite() && (0.0..=1.0).contains(&value),
                        "q={q}, z={z}, value={value}"
                    );
                }
            }
        }
    }

    #[test]
    fn small_positive_probabilities_survive_cancellation() {
        let value = probability(0.1, 30).unwrap();
        assert!(value.is_finite());
        assert!(value > 0.0 && value < 1e-12);
    }

    #[test]
    fn seeded_samples_repeat_and_have_expected_limits() {
        let first = sampled_probability(0.3, 3, 1000, 91, 30).unwrap();
        let second = sampled_probability(0.3, 3, 1000, 91, 30).unwrap();

        assert_eq!(first, second);
        assert!(first > 0.0 && first < 1.0);
        assert!(sampled_probability(0.1, 6, 1000, DEMO_SEED, 30).unwrap() < 0.01);
        assert!(sampled_probability(0.6, 6, 1000, DEMO_SEED, 30).unwrap() >= 0.8);
    }

    #[test]
    fn both_walks_advance_during_initial_phase() {
        let draws = [true, false, true, false];
        assert!(reaches_equal(2, 30, draws.iter().copied()));

        // A temporary lag of two during the initial phase must not stop
        // the walk before the first participant has completed three steps.
        let draws = [false, false, true, true, true, false];
        assert!(reaches_equal(3, 2, draws.iter().copied()));
    }

    #[test]
    fn equality_and_lag_threshold_are_inclusive() {
        let equal = [false, false, true, true];
        assert!(reaches_equal(2, 3, equal.iter().copied()));

        let stopped = [false, false, false, true, true, true];
        assert!(!reaches_equal(2, 3, stopped.iter().copied()));

        let initial_limit = [false, false, true, true];
        assert!(!reaches_equal(2, 2, initial_limit.iter().copied()));
    }

    #[test]
    fn initial_phase_cannot_run_forever() {
        let mut consumed = 0usize;
        let draws = std::iter::repeat_with(|| {
            consumed += 1;
            true
        });

        assert!(!reaches_equal(1, 30, draws));
        assert_eq!(consumed, MAX_STEPS_PER_TRIAL);
    }

    #[test]
    fn balanced_walk_cannot_run_forever() {
        // Initial gap two, then oscillation between gaps one and two.
        let initial = [false, false];
        let alternating = [true, false];
        let mut consumed = 0usize;
        let draws = initial
            .iter()
            .copied()
            .chain(alternating.iter().copied().cycle())
            .inspect(|_| consumed += 1);

        assert!(!reaches_equal(2, 3, draws));
        assert_eq!(consumed, MAX_STEPS_PER_TRIAL);
    }

    #[test]
    fn exhaustion_is_failure_even_with_a_small_remaining_gap() {
        let draws = [false, false, true];
        assert!(!reaches_equal(2, 30, draws.iter().copied()));

        let draws = [false, false, true, true];
        assert!(reaches_equal(2, 30, draws.iter().copied()));
    }

    #[test]
    fn demo_has_exact_rows_and_repeatable_samples() {
        let output = demo().unwrap();
        assert_eq!(output, demo().unwrap());

        let rows = output.as_array().unwrap();
        assert_eq!(rows.len(), 21);

        for (index, row) in rows.iter().enumerate() {
            let (q, z) = match index {
                0..=9 => (0.1, index + 1),
                10..=19 => (0.3, index - 9),
                20 => (0.49, 1000),
                _ => unreachable!(),
            };

            assert_eq!(row.as_object().unwrap().len(), 4);
            assert_eq!(row["q"], json!(q));
            assert_eq!(row["z"], json!(z));

            let analytic = row["probability"].as_f64().unwrap();
            let sampled = row["sampled"].as_f64().unwrap();

            assert_eq!(analytic, probability(q, z).unwrap());
            assert!(analytic.is_finite() && (0.0..=1.0).contains(&analytic));
            assert!(sampled.is_finite() && (0.0..=1.0).contains(&sampled));

            let successes = sampled * DEMO_TRIALS as f64;
            assert!((successes - successes.round()).abs() < 1e-9);
        }
    }
}
