//! Finite-key analysis for BB84 with a weak laser and two decoy intensities:
//! Lim, Curty, Walenta, Xu, Zbinden, Phys. Rev. A 89, 022307 (2014),
//! arXiv:1311.7129, Eqs. (1)-(5).
//!
//! The differences from the paper are listed in DIFFERENCES.md and
//! SECURITY.md. No outside expert has reviewed this code.

use crate::interval::{ln2, I};
use crate::security::{entropy_upper, whole_bytes, Security};
use serde::{Deserialize, Serialize};

/// Intensities and how often Alice picks them.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct DecoyParams {
    /// Mean photon numbers μ1 > μ2 + μ3, μ2 > μ3 ≥ 0.
    pub mu: [f64; 3],
    /// Probabilities of μ1 and μ2; μ3 takes the rest.
    pub p: [f64; 2],
}

impl Default for DecoyParams {
    fn default() -> Self {
        DecoyParams {
            mu: [0.5, 0.1, 0.0],
            p: [0.5, 0.25],
        }
    }
}

impl DecoyParams {
    /// Checks the conditions the bound needs.
    pub fn valid(&self) -> bool {
        let [a, b, c] = self.mu;
        self.mu.iter().all(|m| m.is_finite() && (0.0..=10.0).contains(m))
            && a > b + c
            && b > c
            && self.p.iter().all(|p| *p > 0.0 && *p < 1.0)
            && self.p[0] + self.p[1] < 1.0
    }

    fn probs(&self) -> [I; 3] {
        let (a, b) = (I::point(self.p[0]), I::point(self.p[1]));
        [a, b, I::point(1.0) - a - b]
    }
}

/// How the bound is computed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub enum Bound {
    /// ε_sec/31 per failure event, Serfling's inequality for the phase error.
    #[default]
    Conservative,
    /// Like `Conservative`, with the relaxed Chernoff bound of Mannalath,
    /// Zapatero and Curty (arXiv:2410.04095) in place of Serfling.
    Sharp,
    /// Lim et al. as published (ε_sec/21, the γ function of Fung, Ma and
    /// Chau). For comparison only: this γ is not a true bound.
    Paper,
}

impl Bound {
    fn terms(self) -> u64 {
        if self == Bound::Paper {
            21
        } else {
            31
        }
    }
}

/// Detection counts per intensity.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Counts {
    /// Key-basis detections.
    pub key: [usize; 3],
    /// Test-basis detections.
    pub test: [usize; 3],
    /// Test-basis detections with a bit error.
    pub errors: [usize; 3],
}

/// Result of the decoy analysis. For lower bounds use `.lo`, for upper `.hi`.
#[derive(Clone, Copy, Debug)]
pub struct Estimate {
    /// `None` if the phase error rate can be estimated, else why not.
    pub failure: Option<&'static str>,
    /// Vacuum events among the key bits (lower bound).
    pub vacuum: I,
    /// Single-photon events among the key bits (lower bound).
    pub single: I,
    /// Single-photon events among the test bits (lower bound).
    pub test_single: I,
    /// Bit error rate of the test single photons (upper bound).
    pub test_error: I,
    /// Phase error rate of the single-photon key events (upper bound).
    pub phase: I,
    bound: Bound,
    eps_sec: f64,
}

/// Lim et al. Eqs. (2) and (3): vacuum and single-photon lower bounds.
fn lower(n: [usize; 3], d: &DecoyParams, log_e: I) -> (I, I) {
    let zero = I::point(0.0);
    let total: usize = n.iter().sum();
    if total == 0 {
        return (zero, zero);
    }
    let p = d.probs();
    let mu = d.mu.map(I::point);
    let delta = (I::int(total as u64) / I::point(2.0) * log_e).sqrt();
    let f = [0, 1, 2].map(|k| mu[k].exp() / p[k]);
    let plus = [0, 1, 2].map(|k| f[k] * (I::int(n[k] as u64) + delta));
    let minus = [0, 1, 2].map(|k| (f[k] * (I::int(n[k] as u64) - delta)).max0());
    let (mut tau0, mut tau1) = (zero, zero);
    for k in 0..3 {
        let e = (-mu[k]).exp();
        tau0 = tau0 + p[k] * e;
        tau1 = tau1 + p[k] * mu[k] * e;
    }
    let [m1, m2, m3] = mu;
    let s0 = (tau0 * (m2 * minus[2] - m3 * plus[1]) / (m2 - m3)).max0();
    let ratio = (m2 * m2 - m3 * m3) / (m1 * m1);
    let inner = minus[1] - plus[2] - ratio * (plus[0] - s0 / tau0);
    let s1 = (tau1 * m1 / ((m2 - m3) * (m1 - m2 - m3)) * inner).max0();
    (s0, s1)
}

/// b + μ, the Serfling bound for sampling without replacement: `c` test events
/// are a random sample of the `c + d` single-photon events.
pub(crate) fn serfling_phase(b: I, c: I, d: I, log_e: I) -> I {
    let one = I::point(1.0);
    b + ((c + d) / (c * d) * (c + one) / c * log_e / I::point(2.0)).sqrt()
}

/// Propositions 2 and 3 of arXiv:2410.04095 with the relaxed Chernoff bound.
/// `None` if a condition of the proposition does not hold.
fn sharp_phase(p_hi: f64, c: I, d: I, log_e: I) -> Option<I> {
    let (one, two, three) = (I::point(1.0), I::point(2.0), I::point(3.0));
    let p = I::point(p_hi);
    let kappa = two * log_e / (I::point(9.0) * c);
    let limit = (one - two * kappa) / (one + kappa);
    if (limit - p).lo < 0.0 {
        return None;
    }
    let root = (kappa * (kappa + p - p * p)).sqrt();
    let den = one + I::point(4.0) * kappa;
    let one2k = one - two * kappa;
    let gamma = (three * kappa + one2k * p + three * root) / den;
    let slope = (one2k + three * kappa * (one - two * p) / (two * root)) / den;
    let total = c + d;
    if (slope - c / total).lo < 0.0 || slope.lo.is_nan() {
        return None;
    }
    Some((total * gamma - c * p) / d)
}

/// Runs the decoy analysis on observed counts.
pub fn estimate(c: &Counts, d: &DecoyParams, sec: &Security, bound: Bound) -> Estimate {
    let eps = I::point(sec.eps_sec) / I::int(bound.terms());
    let log_e = (I::point(1.0) / eps).ln();
    let (s0, s1) = lower(c.key, d, log_e);
    let (_, s1_test) = lower(c.test, d, log_e);
    let zero = I::point(0.0);
    let mut r = Estimate {
        failure: None,
        vacuum: s0,
        single: s1,
        test_single: s1_test,
        test_error: I::point(1.0),
        phase: I::point(1.0),
        bound,
        eps_sec: sec.eps_sec,
    };

    // Eq. (4): upper bound on the bit errors of test single photons.
    let p = d.probs();
    let mu = d.mu.map(I::point);
    let total: usize = c.errors.iter().sum();
    let delta = if total > 0 {
        (I::int(total as u64) / I::point(2.0) * log_e).sqrt()
    } else {
        zero
    };
    let f = [0, 1, 2].map(|k| mu[k].exp() / p[k]);
    let plus = [0, 1, 2].map(|k| f[k] * (I::int(c.errors[k] as u64) + delta));
    let minus = [0, 1, 2].map(|k| (f[k] * (I::int(c.errors[k] as u64) - delta)).max0());
    let mut tau1 = zero;
    for k in 0..3 {
        tau1 = tau1 + p[k] * mu[k] * (-mu[k]).exp();
    }
    let v1 = (tau1 * (plus[1] - minus[2]) / (mu[1] - mu[2])).max0();

    if !(s1_test.lo > 0.0 && s1.lo > 0.0) {
        r.failure = Some("too few single-photon events to estimate the phase error rate");
        return r;
    }
    // Both phase bounds fall as the event numbers grow, so the lower bounds
    // can be used as exact numbers.
    let (cc, dd) = (I::point(s1_test.lo), I::point(s1.lo));
    let b = v1 / cc;
    r.test_error = b;
    match bound {
        Bound::Paper => {
            if b.hi >= 0.5 {
                r.failure = Some("single-photon bit error rate bound is not below 1/2");
                return r;
            }
            if b.hi <= 0.0 {
                r.failure = Some("no single-photon bit error: the paper's γ is undefined");
                return r;
            }
            let bh = I::point(b.hi);
            let x = bh * (I::point(1.0) - bh);
            let arg = (cc + dd) / (cc * dd * x) / (eps * eps);
            let g2 = (cc + dd) * x / (cc * dd * ln2()) * arg.log2();
            r.phase = b + g2.sqrt();
        }
        Bound::Sharp => r.phase = sharp_phase(b.hi, cc, dd, log_e).unwrap_or_else(|| serfling_phase(b, cc, dd, log_e)),
        Bound::Conservative => r.phase = serfling_phase(b, cc, dd, log_e),
    }
    r
}

/// Eq. (1): the key length from lower bounds `vacuum` and `single` and an
/// upper bound on the phase error.
pub(crate) fn length_formula(
    vacuum: f64,
    single: f64,
    phase: I,
    leak: usize,
    bound: Bound,
    eps_sec: f64,
    eps_cor: f64,
) -> usize {
    let h = entropy_upper(phase);
    let pen1 = I::point(6.0) * (I::int(bound.terms()) / I::point(eps_sec)).log2();
    let pen2 = (I::point(2.0) / I::point(eps_cor)).log2();
    whole_bytes(I::point(vacuum) + I::point(single) * (I::point(1.0) - h) - I::int(leak as u64) - pen1 - pen2)
}

impl Estimate {
    /// Key length in bits for `leak` bits revealed by error correction.
    pub fn key_length(&self, leak: usize, eps_cor: f64) -> usize {
        if self.failure.is_some() {
            return 0;
        }
        length_formula(
            self.vacuum.lo,
            self.single.lo,
            self.phase,
            leak,
            self.bound,
            self.eps_sec,
            eps_cor,
        )
    }
}
