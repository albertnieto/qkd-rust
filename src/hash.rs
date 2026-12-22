//! Universal hashing: Toeplitz matrices (key check and privacy amplification)
//! and a polynomial over GF(2^127 - 1) (Wegman-Carter authentication). Neither
//! relies on a computational assumption.

/// Seed length in bits to hash `n` bits to `m` bits.
pub fn seed_len(n: usize, m: usize) -> usize {
    n + m - 1
}

/// `T·x` over GF(2), with `T[i][j] = seed[i - j + n - 1]`. Inputs hold one bit
/// per byte. `None` if the sizes do not match.
pub fn toeplitz(seed: &[u8], x: &[u8], m: usize) -> Option<Vec<u8>> {
    let n = x.len();
    if n == 0 || m == 0 || seed.len() != seed_len(n, m) {
        return None;
    }
    // Row i is the window seed[i..i+n] against x reversed, 64 bits at a time.
    let mut xr = vec![0u64; n.div_ceil(64)];
    for t in 0..n {
        xr[t / 64] |= u64::from(x[n - 1 - t] & 1) << (t % 64);
    }
    let mut sw = vec![0u64; seed.len().div_ceil(64) + 1];
    for (i, b) in seed.iter().enumerate() {
        sw[i / 64] |= u64::from(b & 1) << (i % 64);
    }
    let window = |pos: usize| {
        let (w, off) = (pos / 64, pos % 64);
        let mut v = sw[w] >> off;
        if off != 0 && w + 1 < sw.len() {
            v |= sw[w + 1] << (64 - off);
        }
        v
    };
    Some(
        (0..m)
            .map(|i| {
                let acc = xr
                    .iter()
                    .enumerate()
                    .fold(0, |a, (w, xw)| a ^ (window(i + 64 * w) & xw));
                (acc.count_ones() & 1) as u8
            })
            .collect(),
    )
}

const P: u128 = (1 << 127) - 1;

/// Brings any 128-bit number into `0..P` without data-dependent branches.
fn reduce(x: u128) -> u128 {
    let x = (x & P) + (x >> 127); // at most P + 1
    let (diff, borrow) = x.overflowing_sub(P);
    let keep = 0u128.wrapping_sub(u128::from(borrow));
    (x & keep) | (diff & !keep)
}

fn mul(x: u128, y: u128) -> u128 {
    const M: u128 = u64::MAX as u128;
    let (a0, a1, b0, b1) = (x & M, x >> 64, y & M, y >> 64);
    let (p00, p01, p10, p11) = (a0 * b0, a0 * b1, a1 * b0, a1 * b1);
    let mid = (p00 >> 64) + (p01 & M) + (p10 & M);
    let low = (p00 & M) | (mid << 64);
    let high = p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64);
    // x·y = low + high·2^128, and 2^127 = 1 (mod P).
    let lo127 = low & P;
    let hi127 = (low >> 127) | (high << 1);
    reduce(lo127 + hi127)
}

/// Bytes of one tag, and of each key part.
pub const TAG: usize = 16;

fn element(b: &[u8; TAG]) -> u128 {
    reduce(u128::from_be_bytes(*b) & P)
}

/// The Wegman-Carter tag `h_r(msg) + s`. `r` may be reused, `s` never.
/// A forgery succeeds with probability about `blocks / 2^127`.
pub fn tag(r: &[u8; TAG], s: &[u8; TAG], msg: &[u8]) -> [u8; TAG] {
    let r = element(r);
    let mut h = 0u128;
    for chunk in msg.chunks(15) {
        let mut block = [0; TAG];
        block[1..1 + chunk.len()].copy_from_slice(chunk);
        h = mul(reduce(h + u128::from_be_bytes(block)), r);
    }
    h = mul(reduce(h + msg.len() as u128), r);
    reduce(h + element(s)).to_be_bytes()
}

/// Checks a tag in constant time.
pub fn verify(r: &[u8; TAG], s: &[u8; TAG], msg: &[u8], got: &[u8]) -> bool {
    if got.len() != TAG {
        return false;
    }
    let want = tag(r, s, msg);
    let diff = want.iter().zip(got).fold(0u8, |d, (a, b)| d | (a ^ b));
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    // Slow double-and-add, to check the fast multiplication.
    fn mul_slow(mut x: u128, mut y: u128) -> u128 {
        let mut acc = 0;
        while y > 0 {
            if y & 1 == 1 {
                acc = reduce(acc + x);
            }
            x = reduce(x + x);
            y >>= 1;
        }
        acc
    }

    #[test]
    fn field_multiplication() {
        let mut rng = crate::random::Rng::default();
        let mut big = || reduce((u128::from(rng.word()) << 64) | u128::from(rng.word()));
        let mut cases = vec![(0, 0), (P - 1, P - 1), (1, P - 1), (1 << 126, 1 << 126)];
        cases.extend((0..500).map(|_| (big(), big())));
        for (a, b) in cases {
            assert_eq!(mul(a, b), mul_slow(a, b), "{a} * {b}");
        }
    }

    #[test]
    fn toeplitz_matches_the_definition() {
        let mut rng = crate::random::Rng::default();
        for (n, m) in [(1, 1), (7, 3), (64, 64), (65, 130), (300, 77)] {
            let seed = rng.bits(seed_len(n, m));
            let x = rng.bits(n);
            let want: Vec<u8> = (0..m)
                .map(|i| (0..n).fold(0, |a, j| a ^ (seed[i + n - 1 - j] & x[j])))
                .collect();
            assert_eq!(toeplitz(&seed, &x, m).unwrap(), want);
        }
    }

    #[test]
    fn tags_detect_changes() {
        let (r, s) = ([7; TAG], [9; TAG]);
        let t = tag(&r, &s, b"hello");
        assert!(verify(&r, &s, b"hello", &t));
        assert!(!verify(&r, &s, b"hellp", &t));
        assert!(!verify(&r, &s, b"hello\0", &t));
    }
}
