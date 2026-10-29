//! §4.4: X25519 key validity. §4.6: SEC1 decompression and validation of a P-256 key.

use crate::Error;
use p256::{PublicKey, elliptic_curve::sec1::ToSec1Point};

/// The two points of order 8 that libsodium's `has_small_order` lists (1.0.18), as little-endian `u`.
const ORDER_8: [[u8; 32]; 2] = [
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a, 0xda, 0x09,
        0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b, 0x04, 0x44,
        0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57,
    ],
];

/// `p = 2^255 − 19`, little-endian.
const P: [u8; 32] = {
    let mut p = [0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    p
};

/// `u < p`, both little-endian.
fn below_p(u: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if u[i] != P[i] {
            return u[i] < P[i];
        }
    }
    false
}

/// §4.4: the 32 bytes, read as RFC 7748 §5's little-endian `u`, have the top bit 0, are below `p`, and are not
/// of low order: not 0, 1, `p − 1`, or either point of order 8. (`p` and `p + 1` fall to the `u < p` check.)
pub fn check_x25519_public(key: &[u8; 32]) -> Result<(), Error> {
    if key[31] & 0x80 != 0 {
        return Err(Error::X25519TopBitSet);
    }
    if !below_p(key) {
        return Err(Error::X25519NotBelowP);
    }
    let zero = [0u8; 32];
    let mut one = zero;
    one[0] = 1;
    let mut p_minus_1 = P;
    p_minus_1[0] = 0xec;
    if *key == zero || *key == one || *key == p_minus_1 || ORDER_8.contains(key) {
        return Err(Error::X25519LowOrder);
    }
    Ok(())
}

/// §4.6: a 33-byte SEC1 compressed P-256 key, decompressed to the 65-byte uncompressed form an entry carries.
/// Refuses a point off the curve; the identity has no 33-byte encoding.
pub fn decompress_p256(compressed: &[u8; 33]) -> Result<[u8; 65], Error> {
    if compressed[0] != 0x02 && compressed[0] != 0x03 {
        return Err(Error::Sec1Encoding);
    }
    uncompressed(compressed)
}

/// §4.6: a 65-byte SEC1 uncompressed key as the 33-byte compressed form a QR code carries. Refuses a point off the curve.
pub fn compress_p256(uncompressed: &[u8; 65]) -> Result<[u8; 33], Error> {
    if uncompressed[0] != 0x04 {
        return Err(Error::Sec1Encoding);
    }
    let key = PublicKey::from_sec1_bytes(uncompressed).map_err(|_| Error::P256PointInvalid)?;
    Ok(key.to_sec1_point(true).as_bytes().try_into().expect("a compressed point is 33 bytes"))
}

/// §6.4: a 65-byte SEC1 uncompressed key that is a point of the curve other than the identity.
pub fn validate_p256_uncompressed(key: &[u8; 65]) -> Result<(), Error> {
    if key[0] != 0x04 {
        return Err(Error::Sec1Encoding);
    }
    uncompressed(key).map(|_| ())
}

fn uncompressed(sec1: &[u8]) -> Result<[u8; 65], Error> {
    let key = PublicKey::from_sec1_bytes(sec1).map_err(|_| Error::P256PointInvalid)?;
    let mut out = [0u8; 65];
    out.copy_from_slice(key.to_sec1_point(false).as_bytes());
    Ok(out)
}
