//! A simulation of the quantum channel: source, fibre and detectors. It gives
//! the raw data that real hardware would give. It is not a model of any device.

use crate::decoy::DecoyParams;
use crate::interval::I;
use crate::protocol::{AliceData, BobData, Source};
use crate::random::Rng;

/// The optical link.
#[derive(Clone, Copy, Debug)]
pub struct Link {
    /// Fibre length in km.
    pub distance_km: f64,
    /// Fibre loss in dB per km.
    pub loss_db_per_km: f64,
    /// Chance that the fibre flips the bit of a pulse.
    pub noise: f64,
    /// Detector efficiency.
    pub efficiency: f64,
    /// Dark count probability per detector and slot.
    pub dark_count: f64,
}

impl Default for Link {
    fn default() -> Self {
        Link {
            distance_km: 10.0,
            loss_db_per_km: 0.2,
            noise: 0.01,
            efficiency: 1.0,
            dark_count: 0.0,
        }
    }
}

/// Cumulative Poisson probabilities.
fn poisson_table(mu: f64) -> Vec<f64> {
    let mut term = (-I::point(mu)).exp();
    let mut sum = term;
    let mut table = vec![sum.hi];
    for n in 1..200 {
        if sum.lo >= 1.0 - 1e-15 {
            break;
        }
        term = term * I::point(mu) / I::int(n);
        sum = sum + term;
        table.push(sum.hi);
    }
    table
}

/// Sends `pulses` pulses and measures them. The test basis is picked with
/// probability `test_prob` by each side.
pub fn simulate(
    pulses: usize,
    test_prob: f64,
    source: Source,
    decoy: &DecoyParams,
    link: &Link,
) -> (AliceData, BobData) {
    let mut rng = Rng::default();
    let transmission = 10f64.powf(-link.loss_db_per_km * link.distance_km / 10.0);
    let tables = decoy.mu.map(poisson_table);
    let mut a = AliceData {
        bits: rng.bits(pulses),
        bases: Vec::with_capacity(pulses),
        intensities: Vec::new(),
    };
    let mut b = BobData {
        detected: vec![0; pulses],
        bases: Vec::with_capacity(pulses),
        bits: vec![0; pulses],
    };
    for i in 0..pulses {
        let alice_basis = u8::from(rng.bernoulli(test_prob));
        let bob_basis = u8::from(rng.bernoulli(test_prob));
        a.bases.push(alice_basis);
        b.bases.push(bob_basis);
        let mut photons = 1;
        if source == Source::Decoy {
            let k = rng.choose3(decoy.p);
            a.intensities.push(k);
            let u = (rng.word() >> 11) as f64 / (1u64 << 53) as f64;
            let t = &tables[usize::from(k)];
            photons = t.iter().position(|&c| u < c).unwrap_or(t.len());
        }
        let flipped = a.bits[i] ^ u8::from(rng.bernoulli(link.noise));
        let mut click = [false; 2];
        for _ in 0..photons {
            if rng.bernoulli(transmission) && rng.bernoulli(link.efficiency) {
                let bit = if alice_basis == bob_basis {
                    flipped
                } else {
                    (rng.word() & 1) as u8
                };
                click[usize::from(bit)] = true;
            }
        }
        for c in &mut click {
            if rng.bernoulli(link.dark_count) {
                *c = true;
            }
        }
        if click[0] || click[1] {
            b.detected[i] = 1;
            b.bits[i] = if click[0] && click[1] {
                (rng.word() & 1) as u8
            } else {
                u8::from(click[1])
            };
        }
    }
    (a, b)
}
