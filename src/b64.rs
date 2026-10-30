//! §13.1: base64url (RFC 4648 §5) without padding, with the strictness §4 asks of every encoding: one byte string
//! has one text, so a character outside the alphabet (`=` included), a wrong length and non-zero trailing bits are
//! each refused.

use crate::Error;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The characters that hold `n` bytes: 22 for 16, 43 for 32.
pub const fn encoded_len(n: usize) -> usize {
    (n * 4).div_ceil(3)
}

pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(encoded_len(bytes.len()));
    for chunk in bytes.chunks(3) {
        let mut group = [0u8; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes([0, group[0], group[1], group[2]]);
        for i in 0..encoded_len(chunk.len()) {
            out.push(char::from(ALPHABET[((bits >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

fn value(c: u8) -> Result<u32, Error> {
    ALPHABET.iter().position(|&a| a == c).map(|i| i as u32).ok_or(Error::Base64Character)
}

/// Decodes any length the encoding allows: every character in the alphabet, a length that is not 1 more than a
/// multiple of 4, and no bits past the last byte.
pub fn decode(text: &str) -> Result<Vec<u8>, Error> {
    let text = text.as_bytes();
    if text.len() % 4 == 1 {
        return Err(Error::Base64Length);
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    for chunk in text.chunks(4) {
        let mut bits = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            bits |= value(c)? << (18 - 6 * i);
        }
        let n = chunk.len() * 6 / 8;
        out.extend_from_slice(&bits.to_be_bytes()[1..1 + n]);
        // The bits of the last character that no byte uses.
        let spare = chunk.len() * 6 - n * 8;
        if spare > 0 && (value(chunk[chunk.len() - 1])? & ((1 << spare) - 1)) != 0 {
            return Err(Error::Base64TrailingBits);
        }
    }
    Ok(out)
}

/// Decodes exactly `N` bytes: the text must be `encoded_len(N)` characters.
pub fn decode_exact<const N: usize>(text: &str) -> Result<[u8; N], Error> {
    if text.len() != encoded_len(N) {
        return Err(Error::Base64Length);
    }
    Ok(decode(text)?.try_into().expect("encoded_len(N) characters hold N bytes"))
}
