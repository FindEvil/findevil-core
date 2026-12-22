//! Marvin32 hash used by new-format (HvLE) registry transaction logs.
//!
//! Algorithm matches the public .NET / floodyberry Marvin32 description.
//! HvLE stores the full 64-bit state (lo, hi) little-endian, not the 32-bit XOR
//! collapse used by `string.GetHashCode`.
//!
//! Seed for registry logs (published format docs): `0x82EF4D887A4E55C5`
//! → lo = `0x7A4E55C5`, hi = `0x82EF4D88`.

/// Seed used for Hash-1 / Hash-2 in HvLE log entries.
pub const HVLE_MARVIN_SEED: u64 = 0x82EF4D887A4E55C5;

#[inline]
fn rotl32(x: u32, k: u32) -> u32 {
    x.rotate_left(k)
}

#[inline]
fn mix(lo: &mut u32, hi: &mut u32, v: u32) {
    *lo = lo.wrapping_add(v);
    *hi ^= *lo;
    *lo = rotl32(*lo, 20).wrapping_add(*hi);
    *hi = rotl32(*hi, 9) ^ *lo;
    *lo = rotl32(*lo, 27).wrapping_add(*hi);
    *hi = rotl32(*hi, 19);
}

/// Compute the 8-byte Marvin32 digest (lo then hi, each little-endian) for `data`.
pub fn marvin32_hash64(data: &[u8], seed: u64) -> [u8; 8] {
    let mut lo = seed as u32;
    let mut hi = (seed >> 32) as u32;

    let mut i = 0usize;
    while i + 4 <= data.len() {
        let v = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        mix(&mut lo, &mut hi, v);
        i += 4;
    }

    // Pad remaining 0..=3 bytes with a trailing 0x80 marker (floodyberry / .NET).
    let mut final_word = 0x80u32;
    match data.len() - i {
        3 => {
            final_word = (final_word << 8) | data[i + 2] as u32;
            final_word = (final_word << 8) | data[i + 1] as u32;
            final_word = (final_word << 8) | data[i] as u32;
        }
        2 => {
            final_word = (final_word << 8) | data[i + 1] as u32;
            final_word = (final_word << 8) | data[i] as u32;
        }
        1 => {
            final_word = (final_word << 8) | data[i] as u32;
        }
        _ => {}
    }
    mix(&mut lo, &mut hi, final_word);
    mix(&mut lo, &mut hi, 0);

    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&lo.to_le_bytes());
    out[4..8].copy_from_slice(&hi.to_le_bytes());
    out
}

/// HvLE Hash-1 / Hash-2 with the registry seed.
pub fn hvle_marvin32(data: &[u8]) -> [u8; 8] {
    marvin32_hash64(data, HVLE_MARVIN_SEED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floodyberry_utf16_vector_matches_32bit_collapse() {
        // "Abcdefg" as UTF-16LE; seed and expected 32-bit XOR from floodyberry/Marvin32.
        let data: [u8; 14] = [
            b'A', 0, b'b', 0, b'c', 0, b'd', 0, b'e', 0, b'f', 0, b'g', 0,
        ];
        let digest = marvin32_hash64(&data, 0x5D70D359C498B3F8);
        let lo = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
        let hi = u32::from_le_bytes([digest[4], digest[5], digest[6], digest[7]]);
        assert_eq!(lo ^ hi, 0xba627c81);
    }

    #[test]
    fn empty_input_is_stable() {
        let a = hvle_marvin32(&[]);
        let b = hvle_marvin32(&[]);
        assert_eq!(a, b);
    }
}
