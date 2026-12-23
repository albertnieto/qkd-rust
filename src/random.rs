//! Randomness from the operating system, with exact sampling.

/// Buffered operating system randomness.
pub struct Rng {
    buf: [u8; 4096],
    pos: usize,
}

impl Drop for Rng {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.buf);
    }
}

impl Default for Rng {
    fn default() -> Self {
        Rng {
            buf: [0; 4096],
            pos: 4096,
        }
    }
}

impl Rng {
    /// A uniform 64-bit word.
    ///
    /// # Panics
    /// If the operating system cannot provide randomness.
    pub fn word(&mut self) -> u64 {
        if self.pos + 8 > self.buf.len() {
            getrandom::fill(&mut self.buf).expect("operating system randomness failed");
            self.pos = 0;
        }
        let mut w = [0; 8];
        w.copy_from_slice(&self.buf[self.pos..self.pos + 8]);
        self.buf[self.pos..self.pos + 8].fill(0);
        self.pos += 8;
        u64::from_le_bytes(w)
    }

    /// `n` uniform bytes.
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut out = vec![0; n];
        getrandom::fill(&mut out).expect("operating system randomness failed");
        out
    }

    /// `n` uniform bits, one per byte.
    pub fn bits(&mut self, n: usize) -> Vec<u8> {
        let mut out = self.bytes(n);
        out.iter_mut().for_each(|b| *b &= 1);
        out
    }

    /// True with probability exactly `p` (the `f64` value, clamped to [0, 1]).
    pub fn bernoulli(&mut self, mut p: f64) -> bool {
        loop {
            if p.is_nan() || p <= 0.0 {
                return false;
            }
            if p >= 1.0 {
                return true;
            }
            // p·2^64 is exact. Its fraction is resolved by repeating.
            let t = p * 18_446_744_073_709_551_616.0;
            let floor = t.floor();
            let (u, f) = (self.word(), floor as u64);
            if u != f {
                return u < f;
            }
            p = t - floor;
        }
    }

    /// Uniform in `0..bound` (`bound > 0`), by rejection.
    pub fn below(&mut self, bound: u64) -> u64 {
        let limit = u64::MAX - u64::MAX % bound;
        loop {
            let v = self.word();
            if v < limit {
                return v % bound;
            }
        }
    }

    /// A mask of `total` entries with exactly `size` ones, uniformly chosen.
    pub fn sample(&mut self, total: usize, size: usize) -> Vec<u8> {
        let mut perm: Vec<usize> = (0..total).collect();
        let mut mask = vec![0; total];
        for i in 0..size.min(total) {
            let j = i + self.below((total - i) as u64) as usize;
            perm.swap(i, j);
            mask[perm[i]] = 1;
        }
        mask
    }

    /// Index 0, 1 or 2 with probabilities `p[0]`, `p[1]` and the rest.
    /// Exact for probabilities of at least 2^-64.
    pub fn choose3(&mut self, p: [f64; 2]) -> u8 {
        let fixed = |x: f64| (x * 340_282_366_920_938_463_463_374_607_431_768_211_456.0) as u128;
        let u = (u128::from(self.word()) << 64) | u128::from(self.word());
        let first = fixed(p[0]);
        if u < first {
            0
        } else if u - first < fixed(p[1]) {
            1
        } else {
            2
        }
    }
}
