//! Settings, raw data and results of a session.

use crate::decoy::{Bound, DecoyParams};
use crate::error::Error;
use crate::fixed::Fixed;
use crate::psk::Pool;
use crate::security::{single_photon_length, Security};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Version of the frames. Both sides must use the same.
pub const VERSION: u32 = 1;
/// Pre-shared key bytes one session uses (and puts back).
pub const AUTH_BYTES: usize = 48;
/// Most pulses in one session.
pub const MAX_PULSES: usize = 1 << 25;
/// Largest frame accepted.
pub const MAX_FRAME: usize = 1 << 26;

/// The light source.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub enum Source {
    /// Ideal single photons.
    Single,
    /// A phase-randomised weak laser with decoy intensities.
    Decoy,
}

/// How the public messages are authenticated.
pub enum Auth {
    /// With a pre-shared key pool.
    Psk(Pool),
    /// Not at all. A man in the middle can then read everything. Tests only.
    Insecure,
}

/// Settings. Alice's are sent to Bob, who refuses weaker security.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Config {
    /// Light source.
    pub source: Source,
    /// Security parameters.
    pub security: Security,
    /// Decoy bound.
    pub bound: Bound,
    /// Decoy intensities.
    pub decoy: DecoyParams,
    /// Key-basis detections analysed, chosen at random (0: all).
    pub key_block: usize,
    /// Test-basis detections analysed (0: all).
    pub test_block: usize,
    /// Fixed-length mode; both sides must give the same.
    pub fixed: Option<Fixed>,
}

impl Config {
    /// Ideal single photons, all detections used.
    pub fn single() -> Config {
        Config {
            source: Source::Single,
            security: Security::SINGLE,
            bound: Bound::Conservative,
            decoy: DecoyParams::default(),
            key_block: 0,
            test_block: 0,
            fixed: None,
        }
    }

    /// Decoy states with sample sizes 200000 and 40000.
    pub fn decoy() -> Config {
        Config {
            source: Source::Decoy,
            security: Security::DECOY,
            key_block: 200_000,
            test_block: 40_000,
            ..Config::single()
        }
    }

    pub(super) fn check(&self) -> Result<(), Error> {
        let bad = |s: &str| Err(Error::Invalid(s.into()));
        if !self.security.valid() {
            return bad("security parameters out of range");
        }
        if self.key_block > MAX_PULSES || self.test_block > MAX_PULSES {
            return bad("sample sizes too large");
        }
        if self.source == Source::Decoy {
            if !self.decoy.valid() {
                return bad("decoy intensities or probabilities");
            }
            if self.key_block == 0 || self.test_block == 0 {
                return bad("decoy states need fixed sample sizes");
            }
        }
        if let Some(f) = &self.fixed {
            if self.key_block == 0 || self.test_block == 0 {
                return bad("fixed-length mode needs fixed sample sizes");
            }
            if f.leak == 0 || f.leak >= self.key_block {
                return bad("fixed-length error correction limit out of range");
            }
            if self.source == Source::Decoy && self.bound != Bound::Conservative {
                return bad("fixed-length mode uses the conservative bound");
            }
        }
        Ok(())
    }

    pub(super) fn fixed_length(&self, f: &Fixed) -> usize {
        match self.source {
            Source::Single => single_photon_length(self.key_block, self.test_block, f.leak, &self.security),
            Source::Decoy => f.decoy_length(&self.security),
        }
    }
}

/// What Alice sent, one entry per pulse.
#[derive(Clone, Default)]
pub struct AliceData {
    /// Bit values.
    pub bits: Vec<u8>,
    /// 0 = key basis, 1 = test basis.
    pub bases: Vec<u8>,
    /// Intensity index 0..3 (decoy), empty for single photons.
    pub intensities: Vec<u8>,
}

/// What Bob measured, one entry per time slot.
#[derive(Clone, Default)]
pub struct BobData {
    /// 1 if a detector clicked.
    pub detected: Vec<u8>,
    /// Bob's basis, 0 = key, 1 = test.
    pub bases: Vec<u8>,
    /// Measured bit (ignored where nothing was detected).
    pub bits: Vec<u8>,
}

/// What happened in a session.
#[derive(Clone, Debug, Default)]
pub struct Stats {
    /// Pulses sent.
    pub pulses: usize,
    /// Slots with a detection.
    pub detected: usize,
    /// Key bits used.
    pub key_bits: usize,
    /// Test bits used.
    pub test_bits: usize,
    /// Errors among the test bits.
    pub test_errors: usize,
    /// Test error rate.
    pub qber: f64,
    /// Lower bound on single-photon key bits (decoy).
    pub single_photons: f64,
    /// Upper bound on their phase error rate (decoy).
    pub phase_error: f64,
    /// Parity bits error correction was allowed to reveal.
    pub leak_budget: usize,
    /// Parity bits it did reveal.
    pub leaked: usize,
    /// Bits Bob corrected.
    pub corrected: usize,
    /// Length of the final key in bits, before the pool refill.
    pub secret_bits: usize,
    /// Whether the messages were authenticated.
    pub authenticated: bool,
}

/// A finished session.
#[derive(Clone)]
pub struct Outcome {
    /// Shared secret key for the application (the pool refill is removed).
    pub key: Vec<u8>,
    /// Numbers for display.
    pub stats: Stats,
}

impl Drop for AliceData {
    fn drop(&mut self) {
        self.bits.zeroize();
    }
}

impl Drop for BobData {
    fn drop(&mut self) {
        self.bits.zeroize();
    }
}

impl Drop for Outcome {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}
