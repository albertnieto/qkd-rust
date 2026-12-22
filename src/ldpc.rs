//! One-way error correction with low-density parity-check (LDPC) codes.
//!
//! Alice sends the syndrome of her bits (the parities of many small random
//! sets). Bob searches for the string closest to his own that has the same
//! syndrome. The syndrome is public, so its length is the leak, and it is fixed
//! from public data before it is sent. If Bob does not find a string, the
//! session stops.
//!
//! It takes one message where [`crate::cascade`] takes many, and reveals more
//! bits. The codes are random graphs made from a public seed, not optimised
//! codes from the literature. In the `failure_rates` measurement (error rates
//! up to 10%, up to 200000 bits, 100 tries each) decoding failed once in 3000
//! tries.

use rand_chacha::rand_core::{RngCore, SeedableRng};
use rand_chacha::ChaCha8Rng;

/// Most bits in one block; a longer key is cut into blocks.
pub const BLOCK: usize = 1 << 16;
const ITERATIONS: usize = 500;

/// The parity bits for `n` key bits, when `qber` was seen on `tested` test
/// bits. Uses public data only.
pub fn budget(n: usize, tested: usize, qber: f64) -> usize {
    if n == 0 {
        return 0;
    }
    let t = tested.max(1) as f64;
    // Two standard errors above the observed rate, and at least 0.5%.
    let q = (qber + 2.0 * (qber * (1.0 - qber) / t).sqrt()).clamp(0.005, 0.5);
    let h = -q * q.log2() - (1.0 - q) * (1.0 - q).log2();
    let block = n.min(BLOCK) as f64;
    // The overhead over the Shannon limit n·h, found by measurement (see the
    // `failure_rates` test). It grows for short blocks and for very few errors.
    let factor = 1.26 + 0.03 / h + 4.0 / block.sqrt();
    ((n as f64 * h * factor).ceil() as usize + 64).min(n)
}

/// Fisher-Yates. The small bias of `%` does not matter for the choice of a code.
fn shuffle(v: &mut [u32], rng: &mut ChaCha8Rng) {
    for i in (1..v.len()).rev() {
        let j = (rng.next_u64() % (i as u64 + 1)) as usize;
        v.swap(i, j);
    }
}

/// A sparse parity-check matrix.
struct Code {
    /// Variables of check `c` are `vars[start[c]..start[c + 1]]`.
    start: Vec<usize>,
    vars: Vec<u32>,
}

impl Code {
    /// `n` variables and `m` checks: some variables of degree 2 and 8, the
    /// rest of degree 3, with the check degrees as equal as possible.
    fn new(n: usize, m: usize, seed: [u8; 32], block: u64) -> Code {
        let mut rng = ChaCha8Rng::from_seed(seed);
        rng.set_stream(block);
        // Degree-2 variables form one chain through the checks, so they make no
        // cycles among themselves (the main cause of decoding failures).
        let two = (n / 5).min(m / 2);
        let ten = n / 10;
        let degree = |v: usize| if v < two + ten { 8 } else { 3 };
        let mut sockets = Vec::with_capacity(4 * n);
        for v in two..n {
            for _ in 0..degree(v).min(m) {
                sockets.push(v as u32);
            }
        }
        shuffle(&mut sockets, &mut rng);
        let mut order: Vec<u32> = (0..m as u32).collect();
        shuffle(&mut order, &mut rng);
        let mut chain = vec![[None; 2]; m];
        for v in 0..two {
            chain[order[v] as usize][0] = Some(v as u32);
            chain[order[v + 1] as usize][1] = Some(v as u32);
        }
        // Give every check about the same total degree.
        let total = sockets.len() + 2 * two;
        let mut start = Vec::with_capacity(m + 1);
        let mut vars = Vec::with_capacity(total);
        start.push(0);
        let (mut used, mut chained) = (0, 0);
        for (c, ends) in chain.iter().enumerate() {
            chained += ends.iter().flatten().count();
            let goal = ((c + 1) * total / m).saturating_sub(chained).clamp(used, sockets.len());
            let to = if c + 1 == m { sockets.len() } else { goal };
            let mut set = sockets[used..to].to_vec();
            used = to;
            set.sort_unstable();
            // A variable listed twice in a check cancels out: drop the pairs.
            let mut i = 0;
            while i < set.len() {
                if i + 1 < set.len() && set[i] == set[i + 1] {
                    i += 2;
                } else {
                    vars.push(set[i]);
                    i += 1;
                }
            }
            vars.extend(ends.iter().flatten());
            start.push(vars.len());
        }
        Code { start, vars }
    }

    fn checks(&self) -> usize {
        self.start.len() - 1
    }

    fn check(&self, c: usize) -> &[u32] {
        &self.vars[self.start[c]..self.start[c + 1]]
    }

    fn syndrome(&self, bits: &[u8]) -> Vec<u8> {
        (0..self.checks())
            .map(|c| self.check(c).iter().fold(0, |p, &v| p ^ bits[v as usize]))
            .collect()
    }

    /// Belief propagation (layered, normalised min-sum) for the error pattern
    /// with syndrome `target`, each bit wrong with probability `q`.
    fn decode(&self, target: &[u8], q: f64) -> Option<Vec<u8>> {
        let n = self.vars.iter().max().map_or(0, |&v| v as usize + 1);
        let prior = ((1.0 - q) / q).ln() as f32;
        let mut total = vec![prior; n];
        let mut sent = vec![0f32; self.vars.len()];
        let mut error = vec![0u8; n];
        for _ in 0..ITERATIONS {
            for (c, &wanted) in target.iter().enumerate() {
                let range = self.start[c]..self.start[c + 1];
                let (mut low, mut second, mut at) = (f32::MAX, f32::MAX, 0);
                let mut negative = wanted == 1;
                for e in range.clone() {
                    let v = self.vars[e] as usize;
                    total[v] -= sent[e];
                    let a = total[v].abs();
                    negative ^= total[v] < 0.0;
                    if a < low {
                        (second, low, at) = (low, a, e);
                    } else if a < second {
                        second = a;
                    }
                }
                for e in range {
                    let v = self.vars[e] as usize;
                    let size = 0.875 * if e == at { second } else { low }.min(30.0);
                    let out = if negative ^ (total[v] < 0.0) { -size } else { size };
                    sent[e] = out;
                    total[v] += out;
                }
            }
            for (e, t) in error.iter_mut().zip(&total) {
                *e = u8::from(*t < 0.0);
            }
            if self.syndrome(&error) == target {
                return Some(error);
            }
        }
        None
    }
}

/// Block lengths and parity bits of each block.
fn blocks(n: usize, m: usize) -> impl Iterator<Item = (std::ops::Range<usize>, usize)> {
    let count = n.div_ceil(BLOCK).max(1);
    (0..count).map(move |i| {
        let range = i * n / count..(i + 1) * n / count;
        let part = (i + 1) * m / count - i * m / count;
        (range, part)
    })
}

/// Alice's message: `m` parities of `bits` (one bit per byte). `None` if the
/// sizes do not make a code.
pub fn syndrome(bits: &[u8], m: usize, seed: [u8; 32]) -> Option<Vec<u8>> {
    let count = bits.len().div_ceil(BLOCK).max(1);
    if bits.is_empty() || m < 2 * count || m > bits.len() {
        return None;
    }
    let mut out = Vec::with_capacity(m);
    for (i, (range, part)) in blocks(bits.len(), m).enumerate() {
        let code = Code::new(range.len(), part, seed, i as u64);
        out.extend(code.syndrome(&bits[range]));
    }
    Some(out)
}

/// Bob's side: corrects `bits` to match the syndrome and returns how many bits
/// it flipped, or `None` if it found no solution. `qber` is the error rate
/// seen on the test bits.
pub fn correct(bits: &mut [u8], syndrome: &[u8], seed: [u8; 32], qber: f64) -> Option<usize> {
    let m = syndrome.len();
    let count = bits.len().div_ceil(BLOCK).max(1);
    if bits.is_empty() || m < 2 * count || m > bits.len() {
        return None;
    }
    let q = qber.clamp(0.005, 0.25);
    let (mut at, mut flipped) = (0, 0);
    for (i, (range, part)) in blocks(bits.len(), m).enumerate() {
        let code = Code::new(range.len(), part, seed, i as u64);
        let mine = &mut bits[range];
        let target: Vec<u8> = code
            .syndrome(mine)
            .iter()
            .zip(&syndrome[at..at + part])
            .map(|(a, b)| a ^ b)
            .collect();
        at += part;
        if target.contains(&1) {
            let error = code.decode(&target, q)?;
            for (b, e) in mine.iter_mut().zip(error) {
                *b ^= e;
                flipped += usize::from(e);
            }
        }
    }
    Some(flipped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random::Rng;

    fn attempt(n: usize, q: f64) -> bool {
        let mut rng = Rng::default();
        let alice = rng.bits(n);
        let mut bob = alice.clone();
        bob.iter_mut().for_each(|b| *b ^= u8::from(rng.bernoulli(q)));
        let mut seed = [0; 32];
        seed.copy_from_slice(&rng.bytes(32));
        let m = budget(n, n / 5, q);
        let s = syndrome(&alice, m, seed).unwrap();
        assert_eq!(s.len(), m);
        correct(&mut bob, &s, seed, q).is_some() && bob == alice
    }

    #[test]
    fn corrects_errors() {
        for (n, q) in [
            (1000, 0.0),
            (10_000, 0.02),
            (50_000, 0.01),
            (50_000, 0.05),
            (20_000, 0.08),
        ] {
            assert!(attempt(n, q), "n={n} q={q}");
        }
    }

    /// Prints how often decoding fails. Run with
    /// `cargo test --release failure_rates -- --ignored --nocapture`.
    #[test]
    #[ignore = "slow measurement"]
    fn failure_rates() {
        for n in [1_000, 5_000, 20_000, BLOCK, 200_000] {
            for q in [0.005, 0.01, 0.03, 0.05, 0.08, 0.1] {
                let fails = (0..100).filter(|_| !attempt(n, q)).count();
                println!(
                    "n={n:6} q={q:.3} parity/n={:.3} failed {fails}/100",
                    budget(n, n / 5, q) as f64 / n as f64
                );
            }
        }
    }

    #[test]
    fn refuses_impossible_sizes() {
        assert!(syndrome(&[0; 10], 11, [0; 32]).is_none());
        assert!(syndrome(&[], 0, [0; 32]).is_none());
    }
}
