//! The receiving side.

use super::common::Common;
use super::config::*;
use super::frames::Frame;
use super::sifting::*;
use crate::bits::{pack, unpack};
use crate::cascade::Client;
use crate::error::Error;
use crate::hash;
use crate::ldpc;
use zeroize::Zeroizing;

/// Receiving side.
pub struct Bob {
    cfg: Config,
    data: BobData,
    common: Common,
    state: BobState,
    outcome: Option<Outcome>,
}

enum BobState {
    Hello,
    Sift,
    Proceed { raw: Zeroizing<Vec<u8>>, allowed: Allowed },
    Syndrome { raw: Zeroizing<Vec<u8>>, allowed: Allowed },
    Correcting { client: Client, allowed: Allowed },
    Verify { raw: Zeroizing<Vec<u8>>, allowed: Allowed },
    Amplify { raw: Zeroizing<Vec<u8>>, allowed: Allowed },
    Tag { key: Zeroizing<Vec<u8>> },
    Done { key: Zeroizing<Vec<u8>> },
    Finished,
}

impl Bob {
    /// Checks the input. `cfg.security` is the weakest Bob accepts; the source
    /// and fixed-length settings must match Alice's. Sample sizes and decoy
    /// intensities are Alice's.
    pub fn new(cfg: Config, auth: Auth, data: BobData) -> Result<Bob, Error> {
        cfg.check()?;
        let n = data.detected.len();
        if n == 0
            || n > MAX_PULSES
            || data.bases.len() != n
            || data.bits.len() != n
            || !check_bits(&data.detected, 2)
            || !check_bits(&data.bases, cfg.protocol.bases())
            || !check_bits(&data.bits, 2)
        {
            return Err(Error::Invalid("Bob's measurement data".into()));
        }
        Ok(Bob {
            cfg,
            data,
            common: Common::new(auth),
            state: BobState::Hello,
            outcome: None,
        })
    }

    fn accept(&mut self, theirs: Config) -> Result<(), Error> {
        let no = |s: &str| Err(Error::Incompatible(s.into()));
        if theirs.check().is_err() {
            return no("Alice's settings are not valid");
        }
        if theirs.protocol != self.cfg.protocol {
            return no("protocol");
        }
        if theirs.reconciliation != self.cfg.reconciliation {
            return no("error correction method");
        }
        if theirs.source != self.cfg.source {
            return no("light source");
        }
        if theirs.bound != self.cfg.bound {
            return no("decoy bound");
        }
        if theirs.fixed != self.cfg.fixed
            || (theirs.fixed.is_some()
                && (theirs.key_block, theirs.test_block) != (self.cfg.key_block, self.cfg.test_block))
        {
            return no("fixed-length settings");
        }
        if !theirs.security.at_least_as_strong_as(&self.cfg.security) {
            return no("Alice's security parameters are weaker than ours");
        }
        self.cfg = theirs;
        Ok(())
    }

    fn step(&mut self, frame: Frame) -> Result<(), Error> {
        let bad = |s: &str| Error::Protocol(s.into());
        let state = std::mem::replace(&mut self.state, BobState::Finished);
        self.state = match (state, frame) {
            (BobState::Hello, Frame::Hello { version, config, pool }) => {
                if version != VERSION {
                    return Err(Error::Incompatible("protocol version".into()));
                }
                self.accept(config)?;
                let mine = self.common.pool_position();
                self.common.take_key(pool)?;
                let hello = Frame::Hello {
                    version: VERSION,
                    config: self.cfg.clone(),
                    pool: mine,
                };
                self.common.send(false, &hello)?;
                let detect = Frame::Detect {
                    slots: self.data.detected.len() as u64,
                    detected: pack(&self.data.detected),
                    bases: pack_bases(&self.data.bases, self.cfg.protocol),
                };
                self.common.send(false, &detect)?;
                if !detector_symmetric(&self.data.detected, &self.data.bases) {
                    // Alice reaches the same verdict from the same data.
                    BobState::Finished
                } else {
                    BobState::Sift
                }
            }
            (
                BobState::Sift,
                Frame::Sift {
                    bases,
                    detected: alice_detected,
                    intensities,
                    key_mask,
                    test_mask,
                    test_bits,
                },
            ) => {
                let n = self.data.detected.len();
                let alice_bases = unpack_bases(&bases, n, self.cfg.protocol).ok_or_else(|| bad("bases"))?;
                let mut coincidences = self.data.detected.clone();
                if self.cfg.protocol == Protocol::Bbm92 {
                    let theirs = unpack(&alice_detected, n).ok_or_else(|| bad("Alice's detections"))?;
                    if !detector_symmetric(&theirs, &alice_bases) {
                        return Err(Error::DetectorMismatch);
                    }
                    coincidences.iter_mut().zip(&theirs).for_each(|(c, a)| *c &= a);
                } else if !alice_detected.is_empty() {
                    return Err(bad("unexpected detections"));
                }
                let detected = &coincidences;
                let mut s = sift(&alice_bases, &self.data.bases, detected);
                if self.cfg.key_block > 0 || self.cfg.test_block > 0 {
                    let km = unpack(&key_mask, s.key.len()).ok_or_else(|| bad("key sample"))?;
                    let tm = unpack(&test_mask, s.test.len()).ok_or_else(|| bad("test sample"))?;
                    if ones(&km) != self.cfg.key_block || ones(&tm) != self.cfg.test_block {
                        return Err(bad("wrong sample sizes"));
                    }
                    s = Sifted {
                        key: apply(&s.key, &km),
                        test: apply(&s.test, &tm),
                        check: s.check,
                    };
                } else if !key_mask.is_empty() || !test_mask.is_empty() {
                    return Err(bad("unexpected sample"));
                }
                if s.key.is_empty() || s.test.is_empty() {
                    return Err(bad("no key or test bits"));
                }
                let mut chosen = Vec::new();
                if self.cfg.source == Source::Decoy {
                    if intensities.len() != ones(detected) || !check_bits(&intensities, 3) {
                        return Err(bad("intensities"));
                    }
                    let mut per_slot = vec![0; n];
                    let mut it = intensities.iter();
                    for i in (0..n).filter(|&i| detected[i] == 1) {
                        per_slot[i] = *it.next().ok_or_else(|| bad("intensities"))?;
                    }
                    chosen = s.key.iter().chain(&s.test).map(|&i| per_slot[i]).collect();
                } else if !intensities.is_empty() {
                    return Err(bad("unexpected intensities"));
                }
                let alice = unpack(&test_bits, s.test.len() + s.check.len()).ok_or_else(|| bad("test bits"))?;
                let mut mine = pick(&self.data.bits, &s.test);
                mine.extend(pick(&self.data.bits, &s.check));
                let stats = &mut self.common.stats;
                stats.pulses = n;
                stats.detected = ones(detected);
                stats.key_bits = s.key.len();
                stats.test_bits = s.test.len();
                let raw = Zeroizing::new(pick(&self.data.bits, &s.key));
                let min = self.common.min_key_bits();
                let allowed = judge(&self.cfg, &mut self.common.stats, &chosen, &alice, &mine, min);
                self.common.send(false, &Frame::TestBits(pack(&mine)))?;
                // A failed test ends here; Alice gets the reason in an abort frame.
                BobState::Proceed { raw, allowed: allowed? }
            }
            (BobState::Proceed { raw, allowed }, Frame::Proceed) => match self.cfg.reconciliation {
                Reconciliation::Cascade => {
                    let mut client = Client::new(raw.to_vec(), self.common.stats.qber, allowed.budget);
                    self.ask(&mut client)?;
                    BobState::Correcting { client, allowed }
                }
                Reconciliation::Ldpc => BobState::Syndrome { raw, allowed },
            },
            (BobState::Syndrome { mut raw, allowed }, Frame::Syndrome { seed, bits }) => {
                // The length is the one Bob computed, so the leak cannot grow.
                let parities = unpack(&bits, allowed.budget).ok_or_else(|| bad("syndrome"))?;
                let qber = self.common.stats.qber;
                let flipped = ldpc::correct(&mut raw, &parities, seed, qber).ok_or(Error::CorrectionFailed)?;
                self.common.stats.leaked = parities.len();
                self.common.stats.corrected = flipped;
                self.common.send(false, &Frame::Corrected)?;
                BobState::Verify { raw, allowed }
            }
            (BobState::Correcting { mut client, allowed }, Frame::Parities { count, bits }) => {
                let count = usize::try_from(count)
                    .ok()
                    .filter(|c| *c <= allowed.budget)
                    .ok_or_else(|| bad("parity count"))?;
                client.reply(&unpack(&bits, count).ok_or_else(|| bad("parities"))?)?;
                if self.ask(&mut client)? {
                    BobState::Correcting { client, allowed }
                } else {
                    let stats = &mut self.common.stats;
                    stats.leaked = client.revealed;
                    stats.corrected = client.corrected;
                    BobState::Verify {
                        raw: Zeroizing::new(client.bits().to_vec()),
                        allowed,
                    }
                }
            }
            (BobState::Verify { raw, allowed }, Frame::Verify { seed, hash: theirs }) => {
                let t = self.cfg.security.verify_bits();
                let seed = unpack(&seed, hash::seed_len(raw.len(), t)).ok_or_else(|| bad("key check seed"))?;
                let theirs = unpack(&theirs, t).ok_or_else(|| bad("key check hash"))?;
                let mine = hash::toeplitz(&seed, &raw, t).ok_or_else(|| bad("key check size"))?;
                self.common.send(false, &Frame::Verified(mine == theirs))?;
                if mine != theirs {
                    return Err(Error::KeyMismatch);
                }
                BobState::Amplify { raw, allowed }
            }
            (BobState::Amplify { raw, allowed }, Frame::Amplify { length, seed }) => {
                // Bob checks the length himself.
                let length = usize::try_from(length).unwrap_or(usize::MAX);
                let exact = self.cfg.fixed.is_some();
                if length > allowed.length
                    || (exact && length != allowed.length)
                    || length % 8 != 0
                    || length < self.common.min_key_bits()
                {
                    return Err(bad("key length not allowed"));
                }
                let seed = unpack(&seed, hash::seed_len(raw.len(), length)).ok_or_else(|| bad("amplification seed"))?;
                let key = hash::toeplitz(&seed, &raw, length)
                    .map(Zeroizing::new)
                    .ok_or_else(|| bad("amplification size"))?;
                if matches!(self.common.auth, Auth::Psk(_)) {
                    BobState::Tag { key }
                } else {
                    self.common.send(false, &Frame::Done)?;
                    self.outcome = Some(self.common.finish(&key)?);
                    BobState::Finished
                }
            }
            (BobState::Tag { key }, Frame::Tag(_)) => {
                // Checked in `handle`, against the transcript before this frame.
                let [r, _, s] = *self.common.key;
                let tag = hash::tag(&r, &s, &self.common.transcript);
                self.common.send(false, &Frame::Tag(tag))?;
                BobState::Done { key }
            }
            (BobState::Done { key }, Frame::Done) => {
                self.outcome = Some(self.common.finish(&key)?);
                BobState::Finished
            }
            _ => return Err(bad("unexpected frame")),
        };
        Ok(())
    }

    /// Sends Bob's next error correction question, or says he is done.
    fn ask(&mut self, client: &mut Client) -> Result<bool, Error> {
        match client.question() {
            Some(request) => {
                self.common.send(false, &Frame::Ask(request))?;
                Ok(true)
            }
            None => {
                self.common.send(false, &Frame::Corrected)?;
                Ok(false)
            }
        }
    }

    /// Processes one frame from Alice and returns the frames to send back.
    pub fn handle(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        let frame = Common::decode(bytes)?;
        if let (BobState::Tag { .. }, Frame::Tag(tag)) = (&self.state, &frame) {
            let [r, s, _] = *self.common.key;
            if !hash::verify(&r, &s, &self.common.transcript, tag) {
                self.state = BobState::Finished;
                return Err(Error::AuthFailed);
            }
        }
        self.common.record(true, bytes);
        // Frames queued before an error stay unsent: the session is over.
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
