//! The sending side.

use super::common::Common;
use super::config::*;
use super::frames::Frame;
use super::sifting::*;
use crate::bits::{pack, unpack};
use crate::cascade::Server;
use crate::error::Error;
use crate::hash;
use crate::ldpc;
use crate::random::Rng;
use zeroize::Zeroizing;

/// Sending side.
pub struct Alice {
    cfg: Config,
    data: AliceData,
    common: Common,
    state: AliceState,
    outcome: Option<Outcome>,
}

enum AliceState {
    Hello,
    Detect,
    TestBits {
        raw: Zeroizing<Vec<u8>>,
        test: Vec<u8>,
        intensity: Vec<u8>,
    },
    Correcting {
        /// `None` for LDPC, which asks no questions.
        server: Option<Server>,
        raw: Zeroizing<Vec<u8>>,
        allowed: Allowed,
    },
    Verifying {
        raw: Zeroizing<Vec<u8>>,
        length: usize,
    },
    Tag {
        key: Zeroizing<Vec<u8>>,
    },
    Accepted {
        key: Zeroizing<Vec<u8>>,
    },
    Finished,
}

impl Alice {
    /// Checks the input and prepares the first frame (read it with
    /// [`Alice::start`]).
    pub fn new(cfg: Config, auth: Auth, data: AliceData) -> Result<Alice, Error> {
        cfg.check()?;
        let n = data.bits.len();
        let intensities_ok = match cfg.source {
            Source::Single => data.intensities.is_empty(),
            Source::Decoy => data.intensities.len() == n && check_bits(&data.intensities, 3),
        };
        let detected_ok = match cfg.protocol {
            Protocol::Bbm92 => data.detected.len() == n && check_bits(&data.detected, 2),
            _ => data.detected.is_empty(),
        };
        if n == 0
            || !detected_ok
            || n > MAX_PULSES
            || data.bases.len() != n
            || !intensities_ok
            || !check_bits(&data.bits, 2)
            || !check_bits(&data.bases, cfg.protocol.bases())
        {
            return Err(Error::Invalid("Alice's pulse data".into()));
        }
        let mut a = Alice {
            cfg,
            data,
            common: Common::new(auth),
            state: AliceState::Hello,
            outcome: None,
        };
        if let Some(f) = a.cfg.fixed {
            let l = a.cfg.fixed_length(&f);
            if l < a.common.min_key_bits() {
                return Err(Error::NotEnoughKey(format!(
                    "these fixed-length settings give {l} bits"
                )));
            }
        }
        a.common.stats.pulses = n;
        Ok(a)
    }

    /// The frames that open the session.
    pub fn start(&mut self) -> Result<Vec<Vec<u8>>, Error> {
        let hello = Frame::Hello {
            version: VERSION,
            config: self.cfg.clone(),
            pool: self.common.pool_position(),
        };
        self.common.send(true, &hello)?;
        Ok(std::mem::take(&mut self.common.out))
    }

    fn step(&mut self, frame: Frame) -> Result<(), Error> {
        let bad = |s: &str| Error::Protocol(s.into());
        let state = std::mem::replace(&mut self.state, AliceState::Finished);
        self.state = match (state, frame) {
            (AliceState::Hello, Frame::Hello { version, pool, .. }) => {
                if version != VERSION {
                    return Err(Error::Incompatible("protocol version".into()));
                }
                self.common.take_key(pool)?;
                AliceState::Detect
            }
            (AliceState::Detect, Frame::Detect { slots, detected, bases }) => {
                let n = self.data.bits.len();
                if slots != n as u64 {
                    return Err(bad("detection report has the wrong size"));
                }
                let detected = unpack(&detected, n).ok_or_else(|| bad("detections"))?;
                let bob_bases = unpack_bases(&bases, n, self.cfg.protocol).ok_or_else(|| bad("bases"))?;
                if !detector_symmetric(&detected, &bob_bases) {
                    return Err(Error::DetectorMismatch);
                }
                if !check_bits(&bob_bases, self.cfg.protocol.bases()) {
                    return Err(bad("bases"));
                }
                let mut coincidences = detected.clone();
                if self.cfg.protocol == Protocol::Bbm92 {
                    if !detector_symmetric(&self.data.detected, &self.data.bases) {
                        return Err(Error::DetectorMismatch);
                    }
                    coincidences
                        .iter_mut()
                        .zip(&self.data.detected)
                        .for_each(|(c, a)| *c &= a);
                }
                let mut s = sift(&self.data.bases, &bob_bases, &coincidences);
                let (mut key_mask, mut test_mask) = (Vec::new(), Vec::new());
                if self.cfg.key_block > 0 || self.cfg.test_block > 0 {
                    if s.key.len() < self.cfg.key_block || s.test.len() < self.cfg.test_block {
                        return Err(Error::NotEnoughKey(format!(
                            "only {} key and {} test detections",
                            s.key.len(),
                            s.test.len()
                        )));
                    }
                    let mut rng = Rng::default();
                    let km = rng.sample(s.key.len(), self.cfg.key_block);
                    let tm = rng.sample(s.test.len(), self.cfg.test_block);
                    s = Sifted {
                        key: apply(&s.key, &km),
                        test: apply(&s.test, &tm),
                        check: s.check,
                    };
                    (key_mask, test_mask) = (pack(&km), pack(&tm));
                }
                if s.key.is_empty() || s.test.is_empty() {
                    return Err(Error::NotEnoughKey("no key or test bits".into()));
                }
                let mut intensities = Vec::new();
                let mut chosen = Vec::new();
                if self.cfg.source == Source::Decoy {
                    intensities = (0..n)
                        .filter(|&i| detected[i] == 1)
                        .map(|i| self.data.intensities[i])
                        .collect();
                    chosen = s.key.iter().chain(&s.test).map(|&i| self.data.intensities[i]).collect();
                }
                let stats = &mut self.common.stats;
                stats.detected = ones(&coincidences);
                stats.key_bits = s.key.len();
                stats.test_bits = s.test.len();
                let mut test = pick(&self.data.bits, &s.test);
                test.extend(pick(&self.data.bits, &s.check));
                let raw = Zeroizing::new(pick(&self.data.bits, &s.key));
                let sifted = Frame::Sift {
                    bases: pack_bases(&self.data.bases, self.cfg.protocol),
                    detected: pack(&self.data.detected),
                    intensities,
                    key_mask,
                    test_mask,
                    test_bits: pack(&test),
                };
                self.common.send(true, &sifted)?;
                AliceState::TestBits {
                    raw,
                    test,
                    intensity: chosen,
                }
            }
            (AliceState::TestBits { raw, test, intensity }, Frame::TestBits(bits)) => {
                let bob = unpack(&bits, test.len()).ok_or_else(|| bad("test bits"))?;
                let min = self.common.min_key_bits();
                let allowed = judge(&self.cfg, &mut self.common.stats, &intensity, &test, &bob, min)?;
                self.common.send(true, &Frame::Proceed)?;
                let server = match self.cfg.reconciliation {
                    Reconciliation::Cascade => Some(Server::new(raw.to_vec(), allowed.budget)),
                    Reconciliation::Ldpc => {
                        let mut seed = [0; 32];
                        seed.copy_from_slice(&Rng::default().bytes(32));
                        let parities = ldpc::syndrome(&raw, allowed.budget, seed)
                            .ok_or_else(|| Error::NotEnoughKey("too few key bits to correct".into()))?;
                        self.common.send(
                            true,
                            &Frame::Syndrome {
                                seed,
                                bits: pack(&parities),
                            },
                        )?;
                        None
                    }
                };
                AliceState::Correcting { server, raw, allowed }
            }
            (
                AliceState::Correcting {
                    server: Some(mut server),
                    raw,
                    allowed,
                },
                Frame::Ask(request),
            ) => {
                let parities = server.answer(&request)?;
                self.common.send(
                    true,
                    &Frame::Parities {
                        count: parities.len() as u64,
                        bits: pack(&parities),
                    },
                )?;
                AliceState::Correcting {
                    server: Some(server),
                    raw,
                    allowed,
                }
            }
            (AliceState::Correcting { server, raw, allowed }, Frame::Corrected) => {
                self.common.stats.leaked = server.map_or(allowed.budget, |s| s.revealed);
                let t = self.cfg.security.verify_bits();
                let seed = Rng::default().bits(hash::seed_len(raw.len(), t));
                let check = hash::toeplitz(&seed, &raw, t).ok_or_else(|| bad("key check size"))?;
                self.common.send(
                    true,
                    &Frame::Verify {
                        seed: pack(&seed),
                        hash: pack(&check),
                    },
                )?;
                AliceState::Verifying {
                    raw,
                    length: allowed.length,
                }
            }
            (AliceState::Verifying { raw, length }, Frame::Verified(ok)) => {
                if !ok {
                    return Err(Error::KeyMismatch);
                }
                if length < self.common.min_key_bits() {
                    return Err(Error::NotEnoughKey(format!("only {length} secret bits left")));
                }
                let seed = Rng::default().bits(hash::seed_len(raw.len(), length));
                let key = hash::toeplitz(&seed, &raw, length)
                    .map(Zeroizing::new)
                    .ok_or_else(|| bad("amplification size"))?;
                self.common.send(
                    true,
                    &Frame::Amplify {
                        length: length as u64,
                        seed: pack(&seed),
                    },
                )?;
                if matches!(self.common.auth, Auth::Psk(_)) {
                    let [r, s, _] = *self.common.key;
                    let tag = hash::tag(&r, &s, &self.common.transcript);
                    self.common.send(true, &Frame::Tag(tag))?;
                    AliceState::Tag { key }
                } else {
                    AliceState::Accepted { key }
                }
            }
            (AliceState::Tag { key }, Frame::Tag(_)) => {
                // Checked in `handle`, against the transcript before this frame.
                self.common.send(true, &Frame::Done)?;
                self.outcome = Some(self.common.finish(&key)?);
                AliceState::Finished
            }
            (AliceState::Accepted { key }, Frame::Done) => {
                self.outcome = Some(self.common.finish(&key)?);
                AliceState::Finished
            }
            _ => return Err(bad("unexpected frame")),
        };
        Ok(())
    }

    /// Processes one frame from Bob and returns the frames to send back. After
    /// an error the session is dead; send [`abort_frame`] to the peer.
    pub fn handle(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        let frame = Common::decode(bytes)?;
        if let (AliceState::Tag { .. }, Frame::Tag(tag)) = (&self.state, &frame) {
            let [r, _, s] = *self.common.key;
            if !hash::verify(&r, &s, &self.common.transcript, tag) {
                self.state = AliceState::Finished;
                return Err(Error::AuthFailed);
            }
        }
        self.common.record(false, bytes);
        self.step(frame)?;
        Ok(std::mem::take(&mut self.common.out))
    }

    /// The result, once the session is complete.
    pub fn outcome(&self) -> Option<&Outcome> {
        self.outcome.as_ref()
    }

    /// Gives back the key pool.
    pub fn into_auth(self) -> Auth {
        self.common.auth
    }
}
