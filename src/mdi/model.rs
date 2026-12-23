//! The quantum part: two decoy-state sources, losses and a relay.

use crate::decoy::DecoyParams;
use crate::error::Error;
use crate::random::Rng;

/// Index of the key basis.
pub const Z: usize = 0;
/// Index of the test basis.
pub const X: usize = 1;

/// The two senders and the channel. Both senders use the same intensities.
#[derive(Clone, Copy, Debug)]
pub struct Params {
    /// Intensities and their probabilities.
    pub decoy: DecoyParams,
    /// Chance that a sender picks the key basis.
    pub z_prob: f64,
    /// Transmittance from Alice to the relay.
    pub eta_a: f64,
    /// Transmittance from Bob to the relay.
    pub eta_b: f64,
    /// Pulse pairs sent.
    pub pulses: u64,
}

impl Default for Params {
    /// Intensities (0.15, 0.05, 0.005), found by a coarse search. Those meant
    /// for one sender give a much worse bound here.
    fn default() -> Self {
        Params {
            decoy: DecoyParams {
                mu: [0.15, 0.05, 0.005],
                p: [0.7, 0.15],
            },
            z_prob: 0.5,
            eta_a: 1.0,
            eta_b: 1.0,
            pulses: 1 << 22,
        }
    }
}

impl Params {
    pub(super) fn check(&self) -> Result<(), Error> {
        let bad = |s: &str| Err(Error::Invalid(s.into()));
        if !self.decoy.valid() {
            return bad("decoy intensities or probabilities");
        }
        if ![self.eta_a, self.eta_b].iter().all(|e| *e > 0.0 && *e <= 1.0) {
            return bad("transmittance must be in (0, 1]");
        }
        if !(self.z_prob > 0.0 && self.z_prob < 1.0) {
            return bad("basis probability must be in (0, 1)");
        }
        if self.pulses == 0 {
            return bad("no pulses");
        }
        Ok(())
    }

    pub(super) fn probs(&self) -> [f64; 3] {
        let [a, b] = self.decoy.p;
        [a, b, 1.0 - a - b]
    }
}

/// What a run makes public. `n[basis][a][b]` counts successes with intensity
/// `a` for Alice and `b` for Bob, when both used `basis`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Counts {
    /// Pulse pairs where both used the basis.
    pub sent: [u64; 2],
    /// Successes.
    pub n: [[[u64; 3]; 3]; 2],
    /// Successes where the bits disagree.
    pub errors: [[[u64; 3]; 3]; 2],
}

/// What only a simulation knows, to check the bounds against.
#[derive(Clone, Copy, Debug, Default)]
pub struct Truth {
    /// Successes from one photon each, per basis.
    pub single: [u64; 2],
    /// Wrong bits among them.
    pub wrong_single: [u64; 2],
}

/// The relay: from the photons arriving from each side and the basis, whether
/// it announces success and whether the bits then disagree. It may cheat.
pub trait Charlie {
    /// One announcement.
    fn announce(&self, photons_a: u32, photons_b: u32, basis: usize, rng: &mut Rng) -> (bool, bool);
}

impl<F: Fn(u32, u32, usize, &mut Rng) -> (bool, bool)> Charlie for F {
    fn announce(&self, a: u32, b: u32, basis: usize, rng: &mut Rng) -> (bool, bool) {
        self(a, b, basis, rng)
    }
}

/// A toy model of an honest linear-optics relay with two detectors. It is not
/// a physical derivation; the security estimate does not depend on it.
#[derive(Clone, Copy, Debug)]
pub struct HonestRelay {
    /// Detector efficiency.
    pub efficiency: f64,
    /// Dark count probability per detector.
    pub dark_count: f64,
    /// Error rate of single-photon pairs from misalignment.
    pub misalignment: f64,
}

impl Default for HonestRelay {
    fn default() -> Self {
        HonestRelay {
            efficiency: 0.8,
            dark_count: 1e-6,
            misalignment: 0.015,
        }
    }
}

impl HonestRelay {
    /// Probability of success and of disagreeing bits given success.
    pub fn probabilities(&self, basis: usize, na: u32, nb: u32) -> (f64, f64) {
        let (eff, dark) = (self.efficiency, self.dark_count);
        let total = na + nb;
        // In the key basis two photons of one sender have one polarisation and
        // cannot make the two different clicks a success needs.
        if basis == Z && total >= 2 && (na == 0 || nb == 0) {
            return (2.0 * eff * dark, 0.5);
        }
        match (na, nb) {
            (0, 0) => (2.0 * dark * dark, 0.5),
            (1, 0) | (0, 1) => (2.0 * eff * dark, 0.5),
            (1, 1) => (eff * eff / 2.0, self.misalignment),
            (2, 0) | (0, 2) => (eff * eff / 4.0, 0.5),
            _ => (0.5 * (1.0 - (1.0 - eff).powi(total as i32)), 0.5),
        }
    }
}

impl Charlie for HonestRelay {
    fn announce(&self, a: u32, b: u32, basis: usize, rng: &mut Rng) -> (bool, bool) {
        let (success, wrong) = self.probabilities(basis, a, b);
        if rng.bernoulli(success) {
            (true, rng.bernoulli(wrong))
        } else {
            (false, false)
        }
    }
}

fn poisson(mu: f64, rng: &mut Rng) -> u32 {
    let u = (rng.word() >> 11) as f64 / (1u64 << 53) as f64;
    let mut term = (-mu).exp();
    let mut sum = term;
    let mut n = 0;
    while u >= sum && n < 100 {
        n += 1;
        term *= mu / f64::from(n);
        sum += term;
    }
    n
}

/// Runs the quantum part pulse by pulse.
pub fn simulate(p: &Params, relay: &impl Charlie) -> Result<(Counts, Truth), Error> {
    p.check()?;
    let mut rng = Rng::default();
    let (mut c, mut t) = (Counts::default(), Truth::default());
    for _ in 0..p.pulses {
        let basis_a = usize::from(!rng.bernoulli(p.z_prob));
        let basis_b = usize::from(!rng.bernoulli(p.z_prob));
        if basis_a != basis_b {
            continue;
        }
        let (a, b) = (usize::from(rng.choose3(p.decoy.p)), usize::from(rng.choose3(p.decoy.p)));
        c.sent[basis_a] += 1;
        let n = poisson(p.decoy.mu[a], &mut rng);
        let m = poisson(p.decoy.mu[b], &mut rng);
        let arrive_a = (0..n).filter(|_| rng.bernoulli(p.eta_a)).count() as u32;
        let arrive_b = (0..m).filter(|_| rng.bernoulli(p.eta_b)).count() as u32;
        let (success, wrong) = relay.announce(arrive_a, arrive_b, basis_a, &mut rng);
        if !success {
            continue;
        }
        c.n[basis_a][a][b] += 1;
        c.errors[basis_a][a][b] += u64::from(wrong);
        if n == 1 && m == 1 {
            t.single[basis_a] += 1;
            t.wrong_single[basis_a] += u64::from(wrong);
        }
    }
    Ok((c, t))
}

/// The average counts of an honest run, without random fluctuation. This
/// allows runs of 10^12 pulses, too many to simulate one by one.
pub fn expected(p: &Params, relay: &HonestRelay) -> Result<Counts, Error> {
    p.check()?;
    const MAX: u32 = 24;
    let poisson = |mu: f64, n: u32| (1..=n).fold((-mu).exp(), |v, i| v * mu / f64::from(i));
    let binomial = |n: u32, k: u32, eta: f64| {
        let choose = (1..=k).fold(1.0, |v, i| v * f64::from(n - k + i) / f64::from(i));
        choose * eta.powi(k as i32) * (1.0 - eta).powi((n - k) as i32)
    };
    let probs = p.probs();
    let mut c = Counts::default();
    c.sent[Z] = (p.pulses as f64 * p.z_prob * p.z_prob).round() as u64;
    c.sent[X] = (p.pulses as f64 * (1.0 - p.z_prob) * (1.0 - p.z_prob)).round() as u64;
    for a in 0..3 {
        for b in 0..3 {
            let (mut success, mut wrong) = ([0.0; 2], [0.0; 2]);
            for n in 0..=MAX {
                let pn = poisson(p.decoy.mu[a], n);
                for m in 0..=MAX {
                    let pm = poisson(p.decoy.mu[b], m);
                    if pn * pm < 1e-18 {
                        continue;
                    }
                    for k in 0..=n {
                        let bk = binomial(n, k, p.eta_a);
                        for l in 0..=m {
                            let w = pn * pm * bk * binomial(m, l, p.eta_b);
                            for basis in [Z, X] {
                                let (s, e) = relay.probabilities(basis, k, l);
                                success[basis] += w * s;
                                wrong[basis] += w * s * e;
                            }
                        }
                    }
                }
            }
            for basis in [Z, X] {
                let scale = c.sent[basis] as f64 * probs[a] * probs[b];
                c.n[basis][a][b] = (scale * success[basis]).round() as u64;
                c.errors[basis][a][b] = (scale * wrong[basis]).round() as u64;
            }
        }
    }
    Ok(c)
}
