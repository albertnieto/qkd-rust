//! Sifting and parameter estimation, run by both sides on public numbers.

use super::config::{Config, Protocol, Reconciliation, Source, Stats};
use crate::bits::{pack, unpack};
use crate::cascade::ec_budget;
use crate::decoy::{estimate, Counts};
use crate::error::Error;
use crate::ldpc;
use crate::security::{exceeds, single_photon_length};

/// The key and test positions after sifting.
pub(super) struct Sifted {
    pub(super) key: Vec<usize>,
    pub(super) test: Vec<usize>,
    /// Matching third-basis positions (six-state).
    pub(super) check: Vec<usize>,
}

pub(super) fn sift(alice_bases: &[u8], bob_bases: &[u8], detected: &[u8]) -> Sifted {
    let mut s = Sifted {
        key: Vec::new(),
        test: Vec::new(),
        check: Vec::new(),
    };
    for i in 0..detected.len() {
        if detected[i] == 1 && alice_bases[i] == bob_bases[i] {
            match alice_bases[i] {
                0 => s.key.push(i),
                1 => s.test.push(i),
                _ => s.check.push(i),
            }
        }
    }
    s
}

pub(super) fn apply(idx: &[usize], mask: &[u8]) -> Vec<usize> {
    idx.iter()
        .zip(mask)
        .filter(|(_, m)| **m == 1)
        .map(|(i, _)| *i)
        .collect()
}

pub(super) fn pick(bits: &[u8], idx: &[usize]) -> Vec<u8> {
    idx.iter().map(|&i| bits[i]).collect()
}

pub(super) fn ones(bits: &[u8]) -> usize {
    bits.iter().map(|&b| usize::from(b)).sum()
}

/// Both proofs assume that Bob's detection probability does not depend on his
/// basis. This rejects a difference of more than 7 standard errors. It is a
/// monitor, not a proof: a smaller bias stays hidden.
pub(super) fn detector_symmetric(detected: &[u8], bases: &[u8]) -> bool {
    let (mut n, mut d) = ([0f64; 3], [0f64; 3]);
    for (&det, &b) in detected.iter().zip(bases) {
        n[usize::from(b)] += 1.0;
        d[usize::from(b)] += f64::from(det);
    }
    (1..3).all(|b| same_rate([n[0], n[b]], [d[0], d[b]]))
}

fn same_rate(n: [f64; 2], d: [f64; 2]) -> bool {
    if n[0] < 100.0 || n[1] < 100.0 {
        return true;
    }
    let p = (d[0] + d[1]) / (n[0] + n[1]);
    if p == 0.0 || p == 1.0 {
        return true;
    }
    let se = (p * (1.0 - p) * (1.0 / n[0] + 1.0 / n[1])).sqrt();
    (d[0] / n[0] - d[1] / n[1]).abs() <= 7.0 * se
}

/// What parameter estimation allows.
pub(super) struct Allowed {
    pub(super) budget: usize,
    pub(super) length: usize,
}

/// Parameter estimation, run by both sides on the same public numbers.
pub(super) fn judge(
    cfg: &Config,
    stats: &mut Stats,
    intensity: &[u8],
    alice: &[u8],
    bob: &[u8],
    min_bits: usize,
) -> Result<Allowed, Error> {
    let (n, k) = (stats.key_bits, stats.test_bits);
    // The test bits come first, then the third-basis bits.
    let (alice, check_a) = alice.split_at(k);
    let (bob, check_b) = bob.split_at(k);
    stats.check_bits = check_a.len();
    stats.check_errors = check_a.iter().zip(check_b).filter(|(a, b)| a != b).count();
    if cfg.protocol == Protocol::SixState {
        if stats.check_bits == 0 {
            return Err(Error::NotEnoughKey("no third-basis bits".into()));
        }
        if exceeds(stats.check_errors, stats.check_bits, cfg.security.max_qber) {
            return Err(Error::Eavesdropper);
        }
    }
    let errors = alice.iter().zip(bob).filter(|(a, b)| a != b).count();
    stats.test_errors = errors;
    stats.qber = errors as f64 / k as f64;
    let budget = match (cfg.fixed, cfg.reconciliation) {
        (Some(f), _) => f.leak,
        (None, Reconciliation::Cascade) => ec_budget(n, k, stats.qber),
        (None, Reconciliation::Ldpc) => ldpc::budget(n, k, stats.qber),
    };
    stats.leak_budget = budget;

    let too_short = |l: usize| {
        Err(Error::NotEnoughKey(format!(
            "at most {l} bits possible, need {min_bits}"
        )))
    };
    let (mut length, best) = match cfg.source {
        Source::Single => {
            if exceeds(errors, k, cfg.security.max_qber) {
                return Err(Error::Eavesdropper);
            }
            (
                single_photon_length(n, k, budget, &cfg.security),
                single_photon_length(n, k, 0, &cfg.security),
            )
        }
        Source::Decoy => {
            // `intensity` lists the key bits first, then the test bits.
            let mut c = Counts::default();
            for (pos, &i) in intensity.iter().enumerate() {
                let i = usize::from(i);
                if pos < n {
                    c.key[i] += 1;
                } else {
                    c.test[i] += 1;
                    c.errors[i] += usize::from(alice[pos - n] != bob[pos - n]);
                }
            }
            let e = estimate(&c, &cfg.decoy, &cfg.security, cfg.bound);
            stats.single_photons = e.single.lo;
            if let Some(why) = e.failure {
                return Err(Error::NotEnoughKey(why.into()));
            }
            stats.phase_error = e.phase.hi;
            if e.phase.hi >= cfg.security.max_qber {
                return Err(Error::Eavesdropper);
            }
            if let Some(why) = cfg.fixed.and_then(|f| f.missed(&e)) {
                return Err(Error::NotEnoughKey(why.into()));
            }
            (
                e.key_length(budget, cfg.security.eps_cor),
                e.key_length(0, cfg.security.eps_cor),
            )
        }
    };
    if let Some(f) = &cfg.fixed {
        length = cfg.fixed_length(f);
    } else if best < min_bits {
        return too_short(best);
    }
    Ok(Allowed { budget, length })
}

pub(super) fn check_bits(v: &[u8], limit: u8) -> bool {
    v.iter().all(|&x| x < limit)
}

/// Two-basis choices take one bit each; three bases take one byte each.
pub(super) fn pack_bases(bases: &[u8], protocol: Protocol) -> Vec<u8> {
    if protocol.bases() == 2 {
        pack(bases)
    } else {
        bases.to_vec()
    }
}

pub(super) fn unpack_bases(data: &[u8], n: usize, protocol: Protocol) -> Option<Vec<u8>> {
    if protocol.bases() == 2 {
        unpack(data, n)
    } else {
        (data.len() == n && check_bits(data, 3)).then(|| data.to_vec())
    }
}
