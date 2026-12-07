//! §4.5: a device's signature, ECDSA on P-256 with SHA-256 in the fixed 64-byte `r ‖ s` form.

use crate::Error;
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};

/// The group order `n`, big-endian.
const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa,
    0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// `⌊n / 2⌋`, big-endian.
const HALF_N: [u8; 32] = {
    let mut half = [0u8; 32];
    let mut carry = 0u8;
    let mut i = 0;
    while i < 32 {
        half[i] = (N[i] >> 1) | (carry << 7);
        carry = N[i] & 1;
        i += 1;
    }
    half
};

/// FIPS 186-5 verification of the 64-byte `r ‖ s` signature over `message`, under the 65-byte uncompressed key.
/// This accepts a high-S signature, as FIPS 186-5 does: a batch needs no more (§4.5).
pub fn verify_p256(public_key: &[u8; 65], message: &[u8], signature: &[u8; 64]) -> Result<(), Error> {
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public_key)
        .verify(message, signature)
        .map_err(|_| Error::EcdsaVerifyFailed)
}

/// `s ≤ ⌊n / 2⌋`.
pub fn is_low_s(signature: &[u8; 64]) -> bool {
    signature[32..] <= HALF_N[..]
}

/// A signer's step: replaces `s` with `n − s` when `s` is high. A signature already low-S is unchanged.
pub fn normalize_low_s(signature: &[u8; 64]) -> [u8; 64] {
    let mut out = *signature;
    if !is_low_s(signature) {
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let d = i16::from(N[i]) - i16::from(signature[32 + i]) - borrow;
            borrow = i16::from(d < 0);
            out[32 + i] = (d & 0xff) as u8;
        }
    }
    out
}

/// §4.5, in a log entry and in a request (§13.2): the signature MUST be low-S, then it verifies.
pub fn verify_p256_low_s(public_key: &[u8; 65], message: &[u8], signature: &[u8; 64]) -> Result<(), Error> {
    if !is_low_s(signature) {
        return Err(Error::EcdsaHighS);
    }
    verify_p256(public_key, message, signature)
}
