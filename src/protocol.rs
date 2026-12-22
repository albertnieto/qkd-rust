//! The post-processing protocol as two state machines, [`Alice`] and [`Bob`].
//!
//! The library opens no connection. Each side takes a received frame and
//! returns the frames to send, so any transport can carry them (TCP, a P2P
//! overlay, a file). Each side gets the raw data of the quantum channel as
//! input: from hardware, or from [`crate::sim`].
//!
//! The connection must deliver frames completely and in order. Secrecy and
//! authenticity of the frames are not needed: they are public, and the
//! transcript is authenticated at the end with the pre-shared key.

use crate::bits::{pack, unpack};
use crate::cascade::{ec_budget, Client, Request, Server};
use crate::decoy::{estimate, Bound, Counts, DecoyParams};
use crate::error::Error;
use crate::fixed::Fixed;
use crate::hash;
use crate::psk::Pool;
use crate::random::Rng;
use crate::security::{exceeds, single_photon_length, Security};
use serde::{Deserialize, Serialize};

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

    fn check(&self) -> Result<(), Error> {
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

    fn fixed_length(&self, f: &Fixed) -> usize {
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

#[derive(Serialize, Deserialize)]
enum Frame {
    Hello {
        version: u32,
        config: Config,
        pool: Option<([u8; 16], u64)>,
    },
    Detect {
        slots: u64,
        detected: Vec<u8>,
        bases: Vec<u8>,
    },
    Sift {
        bases: Vec<u8>,
        intensities: Vec<u8>,
        key_mask: Vec<u8>,
        test_mask: Vec<u8>,
        test_bits: Vec<u8>,
    },
    TestBits(Vec<u8>),
    Proceed,
    Ask(Request),
    Parities {
        count: u64,
        bits: Vec<u8>,
    },
    Corrected,
    Verify {
        seed: Vec<u8>,
        hash: Vec<u8>,
    },
    Verified(bool),
    Amplify {
        length: u64,
        seed: Vec<u8>,
    },
    Tag([u8; 16]),
    Done,
    Abort(String),
}

/// The frame telling the peer why this side stopped.
pub fn abort_frame(e: &Error) -> Vec<u8> {
    postcard::to_stdvec(&Frame::Abort(e.to_string())).unwrap_or_default()
}

/// State shared by both sides.
struct Common {
    auth: Auth,
    transcript: Vec<u8>,
    out: Vec<Vec<u8>>,
    key: [[u8; 16]; 3], // r, Alice's s, Bob's s
    stats: Stats,
}

impl Common {
    fn new(auth: Auth) -> Common {
        Common {
            auth,
            transcript: Vec::new(),
            out: Vec::new(),
            key: [[0; 16]; 3],
            stats: Stats::default(),
        }
    }

    fn record(&mut self, from_alice: bool, frame: &[u8]) {
        self.transcript.push(u8::from(from_alice));
        self.transcript.extend_from_slice(&(frame.len() as u64).to_le_bytes());
        self.transcript.extend_from_slice(frame);
    }

    fn send(&mut self, from_alice: bool, frame: &Frame) -> Result<(), Error> {
        let bytes = postcard::to_stdvec(frame).map_err(|e| Error::Protocol(e.to_string()))?;
        self.record(from_alice, &bytes);
        self.out.push(bytes);
        Ok(())
    }

    fn decode(bytes: &[u8]) -> Result<Frame, Error> {
        if bytes.len() > MAX_FRAME {
            return Err(Error::Protocol("frame too large".into()));
        }
        match postcard::from_bytes(bytes) {
            Ok(Frame::Abort(why)) => Err(Error::PeerAborted(why.chars().take(200).collect())),
            Ok(f) => Ok(f),
            Err(_) => Err(Error::Protocol("unreadable frame".into())),
        }
    }

    fn pool_position(&self) -> Option<([u8; 16], u64)> {
        match &self.auth {
            Auth::Psk(p) => Some((p.id(), p.position())),
            Auth::Insecure => None,
        }
    }

    fn take_key(&mut self, peer: Option<([u8; 16], u64)>) -> Result<(), Error> {
        let incompatible = |s: &str| Err(Error::Incompatible(s.into()));
        match (&mut self.auth, peer) {
            (Auth::Insecure, None) => Ok(()),
            (Auth::Psk(pool), Some((id, position))) => {
                if id != pool.id() {
                    return incompatible("different pre-shared key pools");
                }
                let at = position.max(pool.position());
                let bytes = pool.take(at, AUTH_BYTES)?;
                for (i, k) in self.key.iter_mut().enumerate() {
                    k.copy_from_slice(&bytes[16 * i..16 * i + 16]);
                }
                Ok(())
            }
            _ => incompatible("one side has authentication off"),
        }
    }

    fn min_key_bits(&self) -> usize {
        let auth = if matches!(self.auth, Auth::Psk(_)) {
            AUTH_BYTES
        } else {
            0
        };
        8 * (32 + auth)
    }

    fn finish(&mut self, bits: &[u8]) -> Result<Outcome, Error> {
        let mut key = pack(bits);
        self.stats.secret_bits = bits.len();
        if let Auth::Psk(pool) = &mut self.auth {
            pool.append(&key[..AUTH_BYTES])?;
            key.drain(..AUTH_BYTES);
            self.stats.authenticated = true;
        }
        Ok(Outcome {
            key,
            stats: self.stats.clone(),
        })
    }
}

/// The key and test positions after sifting.
struct Sifted {
    key: Vec<usize>,
    test: Vec<usize>,
}

fn sift(alice_bases: &[u8], bob_bases: &[u8], detected: &[u8]) -> Sifted {
    let mut s = Sifted {
        key: Vec::new(),
        test: Vec::new(),
    };
    for i in 0..detected.len() {
        if detected[i] == 1 && alice_bases[i] == bob_bases[i] {
            if alice_bases[i] == 0 {
                s.key.push(i);
            } else {
                s.test.push(i);
            }
        }
    }
    s
}

fn apply(idx: &[usize], mask: &[u8]) -> Vec<usize> {
    idx.iter()
        .zip(mask)
        .filter(|(_, m)| **m == 1)
        .map(|(i, _)| *i)
        .collect()
}

fn pick(bits: &[u8], idx: &[usize]) -> Vec<u8> {
    idx.iter().map(|&i| bits[i]).collect()
}

fn ones(bits: &[u8]) -> usize {
    bits.iter().map(|&b| usize::from(b)).sum()
}

/// Both proofs assume that Bob's detection probability does not depend on his
/// basis. This rejects a difference of more than 7 standard errors. It is a
/// monitor, not a proof: a smaller bias stays hidden.
fn detector_symmetric(detected: &[u8], bases: &[u8]) -> bool {
    let (mut n, mut d) = ([0f64; 2], [0f64; 2]);
    for (&det, &b) in detected.iter().zip(bases) {
        n[usize::from(b)] += 1.0;
        d[usize::from(b)] += f64::from(det);
    }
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
struct Allowed {
    budget: usize,
    length: usize,
}

/// Parameter estimation, run by both sides on the same public numbers.
fn judge(
    cfg: &Config,
    stats: &mut Stats,
    intensity: &[u8],
    alice: &[u8],
    bob: &[u8],
    min_bits: usize,
) -> Result<Allowed, Error> {
    let (n, k) = (stats.key_bits, stats.test_bits);
    let errors = alice.iter().zip(bob).filter(|(a, b)| a != b).count();
    stats.test_errors = errors;
    stats.qber = errors as f64 / k as f64;
    let budget = cfg.fixed.map_or_else(|| ec_budget(n, k, stats.qber), |f| f.leak);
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

fn check_bits(v: &[u8], limit: u8) -> bool {
    v.iter().all(|&x| x < limit)
}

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
        raw: Vec<u8>,
        test: Vec<u8>,
        intensity: Vec<u8>,
    },
    Correcting {
        server: Server,
        allowed: Allowed,
    },
    Verifying {
        raw: Vec<u8>,
        length: usize,
    },
    Tag {
        key: Vec<u8>,
    },
    Accepted {
        key: Vec<u8>,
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
        if n == 0
            || n > MAX_PULSES
            || data.bases.len() != n
            || !intensities_ok
            || !check_bits(&data.bits, 2)
            || !check_bits(&data.bases, 2)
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
                let bob_bases = unpack(&bases, n).ok_or_else(|| bad("bases"))?;
                if !detector_symmetric(&detected, &bob_bases) {
                    return Err(Error::DetectorMismatch);
                }
                let mut s = sift(&self.data.bases, &bob_bases, &detected);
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
                stats.detected = ones(&detected);
                stats.key_bits = s.key.len();
                stats.test_bits = s.test.len();
                let test = pick(&self.data.bits, &s.test);
                let raw = pick(&self.data.bits, &s.key);
                let sifted = Frame::Sift {
                    bases: pack(&self.data.bases),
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
                AliceState::Correcting {
                    server: Server::new(raw, allowed.budget),
                    allowed,
                }
            }
            (AliceState::Correcting { mut server, allowed }, Frame::Ask(request)) => {
                let parities = server.answer(&request)?;
                self.common.send(
                    true,
                    &Frame::Parities {
                        count: parities.len() as u64,
                        bits: pack(&parities),
                    },
                )?;
                AliceState::Correcting { server, allowed }
            }
            (AliceState::Correcting { server, allowed }, Frame::Corrected) => {
                self.common.stats.leaked = server.revealed;
                let raw = server.bits().to_vec();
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
                let key = hash::toeplitz(&seed, &raw, length).ok_or_else(|| bad("amplification size"))?;
                self.common.send(
                    true,
                    &Frame::Amplify {
                        length: length as u64,
                        seed: pack(&seed),
                    },
                )?;
                if matches!(self.common.auth, Auth::Psk(_)) {
                    let [r, s, _] = self.common.key;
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
            let [r, _, s] = self.common.key;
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
    Proceed { raw: Vec<u8>, allowed: Allowed },
    Correcting { client: Client, allowed: Allowed },
    Verify { raw: Vec<u8>, allowed: Allowed },
    Amplify { raw: Vec<u8>, allowed: Allowed },
    Tag { key: Vec<u8> },
    Done { key: Vec<u8> },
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
            || !check_bits(&data.bases, 2)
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
                    bases: pack(&self.data.bases),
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
                    intensities,
                    key_mask,
                    test_mask,
                    test_bits,
                },
            ) => {
                let n = self.data.detected.len();
                let detected = &self.data.detected;
                let alice_bases = unpack(&bases, n).ok_or_else(|| bad("bases"))?;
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
                let alice = unpack(&test_bits, s.test.len()).ok_or_else(|| bad("test bits"))?;
                let mine = pick(&self.data.bits, &s.test);
                let stats = &mut self.common.stats;
                stats.pulses = n;
                stats.detected = ones(detected);
                stats.key_bits = s.key.len();
                stats.test_bits = s.test.len();
                let raw = pick(&self.data.bits, &s.key);
                let min = self.common.min_key_bits();
                let allowed = judge(&self.cfg, &mut self.common.stats, &chosen, &alice, &mine, min);
                self.common.send(false, &Frame::TestBits(pack(&mine)))?;
                // A failed test ends here; Alice gets the reason in an abort frame.
                BobState::Proceed { raw, allowed: allowed? }
            }
            (BobState::Proceed { raw, allowed }, Frame::Proceed) => {
                let mut client = Client::new(raw, self.common.stats.qber, allowed.budget);
                self.ask(&mut client)?;
                BobState::Correcting { client, allowed }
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
                        raw: client.bits().to_vec(),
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
                let key = hash::toeplitz(&seed, &raw, length).ok_or_else(|| bad("amplification size"))?;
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
                let [r, _, s] = self.common.key;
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
            let [r, s, _] = self.common.key;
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
