//! Fixed-length mode: the key length is agreed before the session.
//!
//! A protocol that picks the length from what it observed is variable-length,
//! and fixed-length proofs do not cover it (Wiesemann et al., Quantum 2026,
//! arXiv:2405.16578). Here both sides agree on an error correction limit and
//! acceptance thresholds. The session gives exactly the resulting length or no
//! key. The length formula is still Lim et al.'s (or Tomamichel et al.'s).

use crate::decoy::{length_formula, serfling_phase, Bound, Estimate};
use crate::interval::I;
use crate::security::Security;
use serde::{Deserialize, Serialize};

/// Values agreed before a fixed-length session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Fixed {
    /// Parity bits error correction may reveal.
    pub leak: usize,
    /// Smallest accepted vacuum bound (decoy only).
    pub min_vacuum: usize,
    /// Smallest accepted single-photon bound, key basis (decoy only).
    pub min_single: usize,
    /// Smallest accepted single-photon bound, test basis (decoy only).
    pub min_test_single: usize,
    /// Largest accepted single-photon test error rate (decoy only).
    pub max_test_error: f64,
}

impl Fixed {
    /// The fixed key length of a decoy-state session (0: no key possible).
    pub fn decoy_length(&self, sec: &Security) -> usize {
        if self.min_single == 0 || self.min_test_single == 0 || !(0.0..0.5).contains(&self.max_test_error) {
            return 0;
        }
        let log_e = (I::int(31) / I::point(sec.eps_sec)).ln();
        let phase = serfling_phase(
            I::point(self.max_test_error),
            I::int(self.min_test_single as u64),
            I::int(self.min_single as u64),
            log_e,
        );
        if phase.hi >= sec.max_qber {
            return 0;
        }
        length_formula(
            self.min_vacuum as f64,
            self.min_single as f64,
            phase,
            self.leak,
            Bound::Conservative,
            sec.eps_sec,
            sec.eps_cor,
        )
    }

    /// Why the observed estimate misses a threshold, if it does.
    pub(crate) fn missed(&self, e: &Estimate) -> Option<&'static str> {
        if e.vacuum.lo < self.min_vacuum as f64 {
            Some("vacuum events below the agreed number")
        } else if e.single.lo < self.min_single as f64 {
            Some("single-photon events below the agreed number")
        } else if e.test_single.lo < self.min_test_single as f64 {
            Some("test single-photon events below the agreed number")
        } else if e.test_error.hi > self.max_test_error {
            Some("single-photon error rate above the agreed value")
        } else {
            None
        }
    }
}
