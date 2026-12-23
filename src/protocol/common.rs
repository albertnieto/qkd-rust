//! State both sides keep: authentication, transcript and the key pool.

use super::config::{Auth, Outcome, Stats, AUTH_BYTES, MAX_FRAME};
use super::frames::Frame;
use crate::bits::pack;
use crate::error::Error;
use zeroize::Zeroizing;

/// State shared by both sides.
pub(super) struct Common {
    pub(super) auth: Auth,
    pub(super) transcript: Vec<u8>,
    pub(super) out: Vec<Vec<u8>>,
    pub(super) key: Zeroizing<[[u8; 16]; 3]>, // r, Alice's s, Bob's s
    pub(super) stats: Stats,
}

impl Common {
    pub(super) fn new(auth: Auth) -> Common {
        Common {
            auth,
            transcript: Vec::new(),
            out: Vec::new(),
            key: Zeroizing::new([[0; 16]; 3]),
            stats: Stats::default(),
        }
    }

    pub(super) fn record(&mut self, from_alice: bool, frame: &[u8]) {
        self.transcript.push(u8::from(from_alice));
        self.transcript.extend_from_slice(&(frame.len() as u64).to_le_bytes());
        self.transcript.extend_from_slice(frame);
    }

    pub(super) fn send(&mut self, from_alice: bool, frame: &Frame) -> Result<(), Error> {
        let bytes = postcard::to_stdvec(frame).map_err(|e| Error::Protocol(e.to_string()))?;
        self.record(from_alice, &bytes);
        self.out.push(bytes);
        Ok(())
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Frame, Error> {
        if bytes.len() > MAX_FRAME {
            return Err(Error::Protocol("frame too large".into()));
        }
        match postcard::from_bytes(bytes) {
            Ok(Frame::Abort(why)) => Err(Error::PeerAborted(why.chars().take(200).collect())),
            Ok(f) => Ok(f),
            Err(_) => Err(Error::Protocol("unreadable frame".into())),
        }
    }

    pub(super) fn pool_position(&self) -> Option<([u8; 16], u64)> {
        match &self.auth {
            Auth::Psk(p) => Some((p.id(), p.position())),
            Auth::Insecure => None,
        }
    }

    pub(super) fn take_key(&mut self, peer: Option<([u8; 16], u64)>) -> Result<(), Error> {
        let incompatible = |s: &str| Err(Error::Incompatible(s.into()));
        match (&mut self.auth, peer) {
            (Auth::Insecure, None) => Ok(()),
            (Auth::Psk(pool), Some((id, position))) => {
                if id != pool.id() {
                    return incompatible("different pre-shared key pools");
                }
                let at = position.max(pool.position());
                let bytes = Zeroizing::new(pool.take(at, AUTH_BYTES)?);
                for (i, k) in self.key.iter_mut().enumerate() {
                    k.copy_from_slice(&bytes[16 * i..16 * i + 16]);
                }
                Ok(())
            }
            _ => incompatible("one side has authentication off"),
        }
    }

    pub(super) fn min_key_bits(&self) -> usize {
        let auth = if matches!(self.auth, Auth::Psk(_)) {
            AUTH_BYTES
        } else {
            0
        };
        8 * (32 + auth)
    }

    pub(super) fn finish(&mut self, bits: &[u8]) -> Result<Outcome, Error> {
        let packed = Zeroizing::new(pack(bits));
        self.stats.secret_bits = bits.len();
        if let Auth::Psk(pool) = &mut self.auth {
            pool.append(&packed[..AUTH_BYTES])?;
            self.stats.authenticated = true;
        }
        let skip = if self.stats.authenticated { AUTH_BYTES } else { 0 };
        Ok(Outcome {
            key: packed[skip..].to_vec(),
            stats: self.stats.clone(),
        })
    }
}
