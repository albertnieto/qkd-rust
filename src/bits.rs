//! Bit strings held as one bit per byte, and their packed form.

/// Packs bits, most significant bit first.
pub fn pack(bits: &[u8]) -> Vec<u8> {
    let mut out = vec![0; bits.len().div_ceil(8)];
    for (i, b) in bits.iter().enumerate() {
        out[i / 8] |= (b & 1) << (7 - i % 8);
    }
    out
}

/// Unpacks exactly `n` bits. `None` if the length or padding is wrong.
pub fn unpack(data: &[u8], n: usize) -> Option<Vec<u8>> {
    if data.len() != n.div_ceil(8) {
        return None;
    }
    let bit = |i: usize| (data[i / 8] >> (7 - i % 8)) & 1;
    if (n..data.len() * 8).any(|i| bit(i) != 0) {
        return None;
    }
    Some((0..n).map(bit).collect())
}
