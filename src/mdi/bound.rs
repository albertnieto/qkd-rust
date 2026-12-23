//! The key length estimate. The unknown number of successes for each pair of
//! photon numbers is tied to the observed counts of each pair of intensities;
//! the fewest possible single-photon successes come from a linear program,
//! whose answer is re-checked by weak duality in interval arithmetic.

use super::model::{Counts, Params, X, Z};
use super::simplex::maximise;
use crate::decoy::{serfling_phase, DecoyParams};
use crate::error::Error;
use crate::interval::I;
use crate::security::{entropy_upper, whole_bytes};

/// Largest photon number per sender with its own unknown.
pub const CUTOFF: usize = 6;
const PHOTONS: usize = CUTOFF + 1;
/// Failure events that ε_sec is split over (59 counted by the author, rounded
/// up).
const EPS_UNITS: u64 = 128;

/// Security parameters.
#[derive(Clone, Copy, Debug)]
pub struct Security {
    /// Secrecy parameter.
    pub eps_sec: f64,
    /// Correctness parameter.
    pub eps_cor: f64,
    /// Largest accepted phase error bound.
    pub max_phase: f64,
}

impl Default for Security {
    fn default() -> Self {
        Security {
            eps_sec: 1e-10,
            eps_cor: 1e-15,
            max_phase: 0.11,
        }
    }
}

/// The result. `failure` says why there is no key.
#[derive(Clone, Copy, Debug, Default)]
pub struct Estimate {
    /// `None` if a key is possible.
    pub failure: Option<&'static str>,
    /// Lower bound on single-photon-pair successes, key basis.
    pub single_key_basis: f64,
    /// The same in the test basis.
    pub single_test_basis: f64,
    /// Upper bound on wrong bits among the test-basis ones.
    pub single_errors: f64,
    /// Lower bound on single-photon pairs in the key sample.
    pub key_singles: f64,
    /// Upper bound on their phase error rate.
    pub phase_error: f64,
    /// Modelled error correction leak in bits.
    pub leak: usize,
    /// Secret key length in bits.
    pub key_bits: usize,
}

type Grid = [[[[I; PHOTONS]; PHOTONS]; 3]; 3];
type Three = [[u64; 3]; 3];

fn probabilities(d: &DecoyParams) -> [I; 3] {
    let (a, b) = (I::point(d.p[0]), I::point(d.p[1]));
    [a, b, I::point(1.0) - a - b]
}

/// p(a,b | n,m) for intensities a, b and photon numbers n, m.
fn conditional(d: &DecoyParams) -> Grid {
    let p = probabilities(d);
    let zero = I::point(0.0);
    let mut poisson = [[zero; PHOTONS]; 3];
    for (a, row) in poisson.iter_mut().enumerate() {
        let mu = I::point(d.mu[a]);
        let mut term = (-mu).exp();
        for (n, value) in row.iter_mut().enumerate() {
            if n > 0 {
                term = term * mu / I::int(n as u64);
            }
            *value = term.max0();
        }
    }
    let mut c = [[[[zero; PHOTONS]; PHOTONS]; 3]; 3];
    for n in 0..PHOTONS {
        for m in 0..PHOTONS {
            let mut w = [[zero; 3]; 3];
            let mut total = zero;
            for a in 0..3 {
                for b in 0..3 {
                    w[a][b] = poisson[a][n] * poisson[b][m] * p[a] * p[b];
                    total = total + w[a][b];
                }
            }
            for a in 0..3 {
                for b in 0..3 {
                    c[a][b][n][m] = w[a][b] / total;
                }
            }
        }
    }
    c
}

/// Upper bound on the pulse pairs where a sender emits more than `CUTOFF`
/// photons (Bernstein).
fn tail(d: &DecoyParams, sent: u64, log_e: I) -> I {
    let p = probabilities(d);
    let mut one = I::point(0.0);
    for (&mu, &p) in d.mu.iter().zip(&p) {
        let mu = I::point(mu);
        let mut term = (-mu).exp();
        let mut below = term;
        for n in 1..PHOTONS {
            term = term * mu / I::int(n as u64);
            below = below + term;
        }
        one = one + p * (I::point(1.0) - below).max0();
    }
    let mean = I::int(sent) * (one + one);
    let l = log_e;
    mean + l / I::point(3.0) + (l * l / I::point(9.0) + I::point(2.0) * mean * l).sqrt()
}

/// For each intensity pair, an interval around the expected number of events
/// with few photons (Bernstein above, Chernoff below).
fn intervals(counts: &Three, tail: I, l: I) -> ([[I; 3]; 3], [[I; 3]; 3]) {
    let two = I::point(2.0);
    let mut lo = [[I::point(0.0); 3]; 3];
    let mut hi = lo;
    for a in 0..3 {
        for b in 0..3 {
            let x = I::int(counts[a][b]);
            let low = x + two * l / I::point(3.0) - (two * l * x + I::point(4.0) * l * l / I::point(9.0)).sqrt();
            lo[a][b] = (low - tail).max0();
            hi[a][b] = x + l + (l * l + two * x * l).sqrt();
        }
    }
    (lo, hi)
}

/// Lower bound of `l·t` for `t` between `x` and `y`.
fn least(l: f64, x: I, y: I) -> I {
    let (a, b) = (I::point(l) * x, I::point(l) * y);
    I {
        lo: a.lo.min(b.lo),
        hi: a.hi.min(b.hi),
    }
}

/// A certified lower bound on `Σ objective(n,m)·S(n,m)` over all `S >= 0` that
/// fit the intervals. Weak duality: any multipliers `lam` give a valid bound.
fn dual_bound(
    objective: &[[f64; PHOTONS]; PHOTONS],
    c: &Grid,
    lam: &[f64; 9],
    lo: &[[I; 3]; 3],
    hi: &[[I; 3]; 3],
    total: (I, I),
) -> I {
    let mut base = f64::INFINITY;
    for n in 0..PHOTONS {
        for m in 0..PHOTONS {
            let mut sum = I::point(0.0);
            for i in 0..9 {
                sum = sum + I::point(lam[i]) * c[i / 3][i % 3][n][m];
            }
            base = base.min((I::point(objective[n][m]) - sum).lo);
        }
    }
    // A margin so that `base` is surely below every value.
    base -= base.abs() * 1e-12 + 1e-15;
    let mut bound = least(base, total.0, total.1);
    for i in 0..9 {
        bound = bound + least(lam[i], lo[i / 3][i % 3], hi[i / 3][i % 3]);
    }
    bound
}

/// Finds good multipliers. Variables: λ (0..9), λ0 (9), t (10..19), τ (19),
/// each split into a positive and a negative part.
fn multipliers(
    objective: &[[f64; PHOTONS]; PHOTONS],
    c: &Grid,
    lo: &[[I; 3]; 3],
    hi: &[[I; 3]; 3],
    total: (I, I),
    scale: f64,
) -> Option<[f64; 9]> {
    const V: usize = 20;
    let mut rows = Vec::new();
    let mut rhs = Vec::new();
    let mut add = |terms: &[(usize, f64)], b: f64| {
        let mut row = vec![0.0; 2 * V];
        for &(v, k) in terms {
            row[v] += k;
            row[v + V] -= k;
        }
        rows.push(row);
        rhs.push(b);
    };
    for i in 0..9 {
        add(&[(10 + i, 1.0), (i, -lo[i / 3][i % 3].lo / scale)], 0.0);
        add(&[(10 + i, 1.0), (i, -hi[i / 3][i % 3].hi / scale)], 0.0);
    }
    add(&[(19, 1.0), (9, -total.0.lo / scale)], 0.0);
    add(&[(19, 1.0), (9, -total.1.hi / scale)], 0.0);
    for n in 0..PHOTONS {
        for m in 0..PHOTONS {
            let mut terms = vec![(9, 1.0)];
            terms.extend((0..9).map(|i| (i, c[i / 3][i % 3][n][m].lo)));
            add(&terms, objective[n][m]);
        }
    }
    let mut goal = vec![0.0; 2 * V];
    for v in 10..V {
        goal[v] = 1.0;
        goal[v + V] = -1.0;
    }
    let x = maximise(&goal, &rows, &rhs)?;
    Some(std::array::from_fn(|i| x[i] - x[i + V]))
}

/// A lower bound on the single-photon-pair events among `counts`, or with
/// `upper` an upper bound.
fn single_pairs(counts: &Three, tail: I, log_e: I, c: &Grid, upper: bool) -> Option<f64> {
    let mut objective = [[0.0; PHOTONS]; PHOTONS];
    objective[1][1] = if upper { -1.0 } else { 1.0 };
    let (lo, hi) = intervals(counts, tail, log_e);
    let sum: u64 = counts.iter().flatten().sum();
    let t = I::int(sum);
    let total = ((t - tail).max0(), t);
    let lam = multipliers(&objective, c, &lo, &hi, total, (sum as f64).max(1.0))?;
    let bound = dual_bound(&objective, c, &lam, &lo, &hi, total);
    Some(if upper { (-bound).hi } else { bound.lo }.max(0.0))
}

fn binary_entropy(x: f64) -> f64 {
    if x <= 0.0 || x >= 1.0 {
        0.0
    } else {
        -x * x.log2() - (1.0 - x) * (1.0 - x).log2()
    }
}

/// Estimates the key length from public counts. `sample` is the number of
/// key-basis signal-signal successes chosen at random for the key.
pub fn estimate(c: &Counts, p: &Params, sec: &Security, sample: u64) -> Result<Estimate, Error> {
    p.check()?;
    let ranges = sec.eps_sec > 0.0 && sec.eps_sec < 1.0 && sec.eps_cor > 0.0 && sec.eps_cor < 1.0;
    let consistent = (0..2).all(|basis| (0..9).all(|i| c.errors[basis][i / 3][i % 3] <= c.n[basis][i / 3][i % 3]));
    if !ranges || !consistent {
        return Err(Error::Invalid("security parameters or counts".into()));
    }
    let mut r = Estimate::default();
    let fail = |mut r: Estimate, why| {
        r.failure = Some(why);
        Ok(r)
    };
    let total = |x: &Three| x.iter().flatten().sum::<u64>();
    if total(&c.n[Z]) == 0 || total(&c.n[X]) == 0 {
        return fail(r, "no successful events");
    }
    let eps = I::point(sec.eps_sec) / I::int(EPS_UNITS);
    let log_e = (I::point(1.0) / eps).ln();
    let grid = conditional(&p.decoy);
    let tail_z = tail(&p.decoy, c.sent[Z], log_e);
    let tail_x = tail(&p.decoy, c.sent[X], log_e);
    let (Some(s_z), Some(s_x), Some(e_x)) = (
        single_pairs(&c.n[Z], tail_z, log_e, &grid, false),
        single_pairs(&c.n[X], tail_x, log_e, &grid, false),
        single_pairs(&c.errors[X], tail_x, log_e, &grid, true),
    ) else {
        return fail(r, "could not certify the bounds");
    };
    (r.single_key_basis, r.single_test_basis, r.single_errors) = (s_z, s_x, e_x);
    if !(s_z > 0.0 && s_x > 0.0) {
        return fail(r, "too few single-photon events");
    }
    let signal = c.n[Z][0][0];
    if sample == 0 || signal < sample {
        return fail(r, "not enough signal-signal successes for the key sample");
    }
    // Single-photon pairs with both intensities "signal", then those in the
    // random sample.
    let mu = grid[0][0][1][1] * I::point(s_z);
    let in_signal = (mu - (I::point(2.0) * mu * log_e).sqrt()).max0();
    let (k, n) = (I::int(sample), I::int(signal));
    let spread = ((n - k + I::point(1.0)) * log_e / (I::point(2.0) * n * k)).sqrt();
    let singles = (k * (in_signal / n - spread)).max0().lo;
    r.key_singles = singles;
    if singles <= 0.0 || singles.is_nan() {
        return fail(r, "too few single-photon pairs in the key sample");
    }
    let (tests, keys) = (I::point(s_x), I::point(singles));
    let phase = serfling_phase(I::point(e_x) / tests, tests, keys, log_e);
    r.phase_error = phase.hi;
    if phase.hi >= sec.max_phase || phase.hi.is_nan() {
        return fail(r, "phase error bound above the limit");
    }
    let observed = c.errors[Z][0][0] as f64 / signal as f64;
    r.leak = (1.16 * sample as f64 * binary_entropy(observed)).ceil() as usize;
    let l = (I::point(1.0) / eps).log2();
    let penalty = I::point(6.0) * l + (I::point(8.0) / I::point(sec.eps_cor)).log2();
    let v = keys * (I::point(1.0) - entropy_upper(phase)) - I::int(r.leak as u64) - penalty;
    r.key_bits = whole_bytes(v);
    if r.key_bits == 0 {
        r.failure = Some("no secret bits left after the corrections");
    }
    Ok(r)
}
