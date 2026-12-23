//! Cascade error correction (Brassard and Salvail, 1993).
//!
//! Every parity Alice reveals is public. The number that may be revealed is
//! fixed before error correction starts ([`ec_budget`]); Alice refuses to go
//! past it and the key length is computed with it.

use crate::error::Error;
use crate::random::Rng;
use rand_chacha::rand_core::{RngCore, SeedableRng};
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};

/// Number of passes. Errors left over are caught by the key check.
const PASSES: usize = 8;

/// First block size for an error rate.
fn block_size(qber: f64, n: usize) -> usize {
    ((0.73 / qber.max(0.01)).ceil() as usize).min(n).max(1)
}

/// The parity bits error correction may reveal for `n` key bits, when `qber`
/// was seen on `tested` test bits: the first parity of every block of every
/// pass, plus the binary searches for an error rate four standard errors above
/// the observed one. Uses public data only. A budget that is too small stops
/// the session; it cannot weaken a key.
pub fn ec_budget(n: usize, tested: usize, qber: f64) -> usize {
    if n == 0 {
        return 0;
    }
    let t = tested.max(1) as f64;
    let high = (qber + 4.0 * (qber * (1.0 - qber) / t).sqrt() + 3.0 / t).min(0.5);
    let first_size = block_size(qber, n);
    let largest = (n / 4).max(1);
    let mut size = first_size;
    let mut parities = 0;
    for _ in 0..PASSES {
        parities += n.div_ceil(size);
        size = (size * 2).min(largest);
    }
    parities + (n as f64 * high * ((first_size as f64).log2() + 1.0)).ceil() as usize + 64
}

/// What Bob asks Alice.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Request {
    /// Start a pass with blocks of `size` bits, shuffled by `seed`.
    Pass {
        /// `None` keeps the original order.
        seed: Option<[u8; 32]>,
        /// Block size.
        size: u32,
    },
    /// Parities of `[pass, block, start, end]` ranges.
    Ranges(Vec<[u32; 4]>),
}

/// One pass: a public permutation cut into blocks.
struct Layout {
    order: Vec<u32>,
    size: usize,
}

impl Layout {
    fn new(n: usize, size: usize, seed: Option<[u8; 32]>) -> Layout {
        let mut order: Vec<u32> = (0..n as u32).collect();
        if let Some(seed) = seed {
            let mut rng = ChaCha8Rng::from_seed(seed);
            for i in (1..n).rev() {
                let bound = i as u64 + 1;
                let limit = u64::MAX - u64::MAX % bound;
                let v = std::iter::repeat_with(|| rng.next_u64())
                    .find(|v| *v < limit)
                    .unwrap_or(0);
                order.swap(i, (v % bound) as usize);
            }
        }
        Layout { order, size }
    }

    fn blocks(&self) -> usize {
        self.order.len().div_ceil(self.size)
    }

    fn block(&self, b: usize) -> &[u32] {
        let start = b * self.size;
        &self.order[start..(start + self.size).min(self.order.len())]
    }
}

fn parity(bits: &[u8], idx: &[u32]) -> u8 {
    idx.iter().fold(0, |p, &i| p ^ bits[i as usize])
}

impl Drop for Server {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.bits);
    }
}

/// Alice's side: answers parity questions within the budget.
pub struct Server {
    bits: Vec<u8>,
    passes: Vec<Layout>,
    budget: usize,
    /// Parity bits revealed so far.
    pub revealed: usize,
}

impl Server {
    /// `bits` holds Alice's key bits, one per byte.
    pub fn new(bits: Vec<u8>, budget: usize) -> Server {
        Server {
            bits,
            passes: Vec::new(),
            budget,
            revealed: 0,
        }
    }

    /// Alice's key bits.
    pub fn bits(&self) -> &[u8] {
        &self.bits
    }

    /// The parities for one request.
    pub fn answer(&mut self, request: &Request) -> Result<Vec<u8>, Error> {
        let bad = |s: &str| Error::Protocol(s.into());
        let over = || Error::Protocol(format!("error correction needs more than {} parity bits", self.budget));
        let n = self.bits.len();
        let reply = match request {
            Request::Pass { seed, size } => {
                let size = *size as usize;
                if size == 0 || size > n || self.passes.len() >= 4 * PASSES {
                    return Err(bad("invalid error correction pass"));
                }
                if self.revealed + n.div_ceil(size) > self.budget {
                    return Err(over());
                }
                let l = Layout::new(n, size, *seed);
                let out: Vec<u8> = (0..l.blocks()).map(|b| parity(&self.bits, l.block(b))).collect();
                self.passes.push(l);
                out
            }
            Request::Ranges(ranges) => {
                if self.revealed + ranges.len() > self.budget {
                    return Err(over());
                }
                ranges
                    .iter()
                    .map(|&[p, b, start, end]| {
                        let l = self.passes.get(p as usize).ok_or_else(|| bad("unknown pass"))?;
                        if b as usize >= l.blocks() {
                            return Err(bad("unknown block"));
                        }
                        let block = l.block(b as usize);
                        if start >= end || end as usize > block.len() {
                            return Err(bad("invalid range"));
                        }
                        Ok(parity(&self.bits, &block[start as usize..end as usize]))
                    })
                    .collect::<Result<_, _>>()?
            }
        };
        self.revealed += reply.len();
        Ok(reply)
    }
}

struct Search {
    pass: usize,
    block: usize,
    lo: usize,
    hi: usize,
}

enum Waiting {
    Pass(Layout),
    Ranges(Vec<usize>),
}

impl Drop for Client {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.bits);
    }
}

/// Bob's side: corrects his bits to match Alice's.
pub struct Client {
    bits: Vec<u8>,
    passes: Vec<(Layout, Vec<u8>)>,
    searches: Vec<Search>,
    waiting: Option<Waiting>,
    size: usize,
    budget: usize,
    /// Parity bits revealed so far.
    pub revealed: usize,
    /// Bits flipped so far.
    pub corrected: usize,
}

impl Client {
    /// `bits` holds Bob's key bits; `qber` is the observed test error rate.
    pub fn new(bits: Vec<u8>, qber: f64, budget: usize) -> Client {
        let size = block_size(qber, bits.len());
        Client {
            bits,
            passes: Vec::new(),
            searches: Vec::new(),
            waiting: None,
            size,
            budget,
            revealed: 0,
            corrected: 0,
        }
    }

    /// Bob's key bits (corrected once [`Client::question`] returns `None`).
    pub fn bits(&self) -> &[u8] {
        &self.bits
    }

    fn mismatched(&self) -> Vec<Search> {
        let mut out = Vec::new();
        for (p, (l, alice)) in self.passes.iter().enumerate() {
            for (b, &theirs) in alice.iter().enumerate() {
                if parity(&self.bits, l.block(b)) != theirs {
                    out.push(Search {
                        pass: p,
                        block: b,
                        lo: 0,
                        hi: l.block(b).len(),
                    });
                }
            }
        }
        out
    }

    /// The next question for Alice, or `None` when finished.
    pub fn question(&mut self) -> Option<Request> {
        loop {
            let mut ranges = Vec::new();
            let mut open = Vec::new();
            for (i, s) in self.searches.iter().enumerate() {
                if s.hi - s.lo > 1 {
                    ranges.push([s.pass as u32, s.block as u32, s.lo as u32, ((s.lo + s.hi) / 2) as u32]);
                    open.push(i);
                }
            }
            if !ranges.is_empty() {
                self.waiting = Some(Waiting::Ranges(open));
                return Some(Request::Ranges(ranges));
            }
            if !self.searches.is_empty() {
                // Every search ended on a wrong bit. Two may find the same one.
                let mut wrong: Vec<u32> = self
                    .searches
                    .iter()
                    .map(|s| self.passes[s.pass].0.block(s.block)[s.lo])
                    .collect();
                wrong.sort_unstable();
                wrong.dedup();
                for i in wrong {
                    self.bits[i as usize] ^= 1;
                    self.corrected += 1;
                }
                self.searches = self.mismatched();
                continue;
            }
            if self.passes.len() >= PASSES || self.bits.is_empty() {
                return None;
            }
            let seed = (!self.passes.is_empty()).then(|| {
                let mut s = [0; 32];
                s.copy_from_slice(&Rng::default().bytes(32));
                s
            });
            let size = self.size;
            self.size = (size * 2).min((self.bits.len() / 4).max(1));
            self.waiting = Some(Waiting::Pass(Layout::new(self.bits.len(), size, seed)));
            return Some(Request::Pass {
                seed,
                size: size as u32,
            });
        }
    }

    /// Takes Alice's answer to the last question.
    pub fn reply(&mut self, parities: &[u8]) -> Result<(), Error> {
        let bad = || Error::Protocol("unexpected number of parities".into());
        self.revealed += parities.len();
        if self.revealed > self.budget {
            return Err(Error::Protocol("error correction budget exceeded".into()));
        }
        match self.waiting.take().ok_or_else(bad)? {
            Waiting::Pass(l) => {
                if parities.len() != l.blocks() {
                    return Err(bad());
                }
                self.passes.push((l, parities.to_vec()));
                self.searches = self.mismatched();
            }
            Waiting::Ranges(open) => {
                if parities.len() != open.len() {
                    return Err(bad());
                }
                for (&i, &alice) in open.iter().zip(parities) {
                    let s = &mut self.searches[i];
                    let mid = (s.lo + s.hi) / 2;
                    if parity(&self.bits, &self.passes[s.pass].0.block(s.block)[s.lo..mid]) != alice {
                        s.hi = mid;
                    } else {
                        s.lo = mid;
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corrects_errors_within_the_budget() {
        let mut rng = Rng::default();
        for (n, q) in [(1, 0.0), (1000, 0.0), (20_000, 0.01), (50_000, 0.03), (20_000, 0.08)] {
            let alice = rng.bits(n);
            let mut bob = alice.clone();
            bob.iter_mut().for_each(|b| *b ^= u8::from(rng.bernoulli(q)));
            let budget = ec_budget(n, n / 5 + 1, q);
            let mut server = Server::new(alice.clone(), budget);
            let mut client = Client::new(bob, q, budget);
            while let Some(request) = client.question() {
                let reply = server.answer(&request).unwrap();
                client.reply(&reply).unwrap();
            }
            assert_eq!(client.bits(), alice, "n={n} q={q}");
            assert!(server.revealed <= budget);
        }
    }

    #[test]
    fn server_refuses_to_pass_the_budget() {
        let mut server = Server::new(vec![0; 100], 10);
        assert!(server.answer(&Request::Pass { seed: None, size: 5 }).is_err());
        assert_eq!(server.revealed, 0);
    }
}
