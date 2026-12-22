//! Security parameters, binary entropy and the finite-key length for an ideal
//! single-photon source (Tomamichel, Lim, Gisin, Renner, Nature Communications
//! 3, 634 (2012), arXiv:1103.4130, Eq. (2)).

use crate::interval::I;
use serde::{Deserialize, Serialize};

/// The values the key length depends on.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Security {
    /// The protocol stops above this error rate (for decoy states: above this
    /// phase error bound).
    pub max_qber: f64,
    /// Secrecy parameter ε_sec.
    pub eps_sec: f64,
    /// Correctness parameter ε_cor.
    pub eps_cor: f64,
}

impl Security {
    /// Defaults for the single-photon source.
    pub const SINGLE: Security = Security {
        max_qber: 0.05,
        eps_sec: 1e-10,
        eps_cor: 1e-15,
    };
    /// Defaults for decoy states.
    pub const DECOY: Security = Security {
        max_qber: 0.11,
        eps_sec: 1e-10,
        eps_cor: 1e-15,
    };

    /// Checks the ranges.
    pub fn valid(&self) -> bool {
        self.max_qber > 0.0
            && self.max_qber < 0.5
            && self.eps_sec > 0.0
            && self.eps_sec < 1.0
            && self.eps_cor >= 1e-30
            && self.eps_cor < 1.0
    }

    /// Whether `self` is at least as strict as `limit`.
    pub fn at_least_as_strong_as(&self, limit: &Security) -> bool {
        self.max_qber <= limit.max_qber && self.eps_sec <= limit.eps_sec && self.eps_cor <= limit.eps_cor
    }

    /// Length of the key check hash, ⌈log2(1/ε_cor)⌉.
    pub fn verify_bits(&self) -> usize {
        (I::point(1.0) / I::point(self.eps_cor)).log2().hi.ceil() as usize
    }
}

/// An upper bound on h(y) for every y in `x`, where h is the binary entropy
/// for y ≤ 1/2 and 1 above.
pub(crate) fn entropy_upper(x: I) -> I {
    if x.hi >= 0.5 || x.hi.is_nan() {
        return I::point(1.0);
    }
    if x.hi <= 0.0 {
        return I::point(0.0);
    }
    let y = I::point(x.hi);
    let z = I::point(1.0) - y;
    -(y * y.log2()) - z * z.log2()
}

/// Rounds down to whole bytes; less than one byte is no key.
pub(crate) fn whole_bytes(v: I) -> usize {
    let bits = v.lo.floor();
    if bits >= 8.0 {
        let bits = bits as usize;
        bits - bits % 8
    } else {
        0
    }
}

/// Key length in bits for `n` key bits, `k` test bits and `leak` bits revealed
/// by error correction.
pub fn single_photon_length(n: usize, k: usize, leak: usize, s: &Security) -> usize {
    if n == 0 || k == 0 {
        return 0;
    }
    let (n_i, k_i) = (I::int(n as u64), I::int(k as u64));
    let r = (n_i + k_i) / (n_i * k_i) * (k_i + I::point(1.0)) / k_i;
    let eps = I::point(s.eps_sec);
    let mu = (r * (I::point(4.0) / eps).ln()).sqrt();
    let h = entropy_upper(I::point(s.max_qber) + mu);
    let penalty = (I::point(2.0) / (eps * eps * I::point(s.eps_cor))).log2();
    whole_bytes(n_i * (I::point(1.0) - h) - I::int(leak as u64) - penalty)
}

/// Whether `errors / total > tol`, computed exactly.
pub(crate) fn exceeds(errors: usize, total: usize, tol: f64) -> bool {
    let (e, t) = (errors as f64, total as f64);
    let product = tol * t;
    let rounding = tol.mul_add(t, -product); // exact: tol·t = product + rounding
    e > product || (e == product && rounding < 0.0)
}
