//! §4.5: every Ed25519 signature is verified by one rule, at the service and at members alike.
//!
//! `ring` does the signing. Its verifier makes no small-order check on `A` or `R` (measured in
//! `tests/ed25519_ring.rs`), so the rule is checked here, on `curve25519-dalek`'s point arithmetic.

use crate::Error;
use curve25519_dalek::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
};
use ring::{digest, signature::Ed25519KeyPair};

fn keypair(seed: &[u8; 32]) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(seed).expect("a 32-byte seed")
}

/// RFC 8032 §5.1.5: the public key of the key pair a 32-byte seed gives.
pub fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    use ring::signature::KeyPair;
    let mut out = [0u8; 32];
    out.copy_from_slice(keypair(seed).public_key().as_ref());
    out
}

/// RFC 8032 §5.1.6: the 64-byte signature of `message` under the key pair a seed gives.
pub fn sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out.copy_from_slice(keypair(seed).sign(message).as_ref());
    out
}

/// A point of the curve whose 32 bytes are its canonical encoding: RFC 8032 §5.1.3 decodes it, `y < p`, and a
/// `x` of 0 has its sign bit clear. Decoding then encoding gives the same bytes exactly when all of this holds.
fn canonical_point(bytes: &[u8; 32]) -> Option<EdwardsPoint> {
    let point = CompressedEdwardsY(*bytes).decompress()?;
    (point.compress().as_bytes() == bytes).then_some(point)
}

/// §4.5's rules 2 and 3 on a public key alone: canonical, decoding, and not of small order. A log refuses to list a
/// key no signature could verify under.
pub fn check_public_key(a: &[u8; 32]) -> Result<(), Error> {
    let point = canonical_point(a).ok_or(Error::Ed25519KeyEncoding)?;
    if point.is_small_order() {
        return Err(Error::Ed25519SmallOrderKey);
    }
    Ok(())
}

/// The rule of §4.5, with `A` the public key and `R ‖ S` the signature:
/// 1. `S < L`; 2. `A` and `R` canonical and decoding; 3. neither of small order;
/// 4. the encoding of `[S]B − [k]A` is `R`'s 32 bytes (the cofactorless equation).
pub fn verify(a: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> Result<(), Error> {
    let (r_bytes, s_bytes) = signature.split_at(32);
    let r_bytes: &[u8; 32] = r_bytes.try_into().expect("32 bytes");
    let s_bytes: [u8; 32] = s_bytes.try_into().expect("32 bytes");

    let s: Option<Scalar> = Scalar::from_canonical_bytes(s_bytes).into();
    let s = s.ok_or(Error::Ed25519SNotReduced)?;

    let a_point = canonical_point(a).ok_or(Error::Ed25519KeyEncoding)?;
    let r_point = canonical_point(r_bytes).ok_or(Error::Ed25519REncoding)?;

    if a_point.is_small_order() {
        return Err(Error::Ed25519SmallOrderKey);
    }
    if r_point.is_small_order() {
        return Err(Error::Ed25519SmallOrderR);
    }

    let mut hash = digest::Context::new(&digest::SHA512);
    hash.update(r_bytes);
    hash.update(a);
    hash.update(message);
    let mut wide = [0u8; 64];
    wide.copy_from_slice(hash.finish().as_ref());
    let k = Scalar::from_bytes_mod_order_wide(&wide);

    // [S]B − [k]A, as k·(−A) + S·B. The point is negated, not the scalar: a scalar is reduced mod L, so
    // (L − k)·A differs from −(k·A) by the torsion part of A, which this rule keeps (anchor case 3).
    let check = EdwardsPoint::vartime_double_scalar_mul_basepoint(&k, &-a_point, &s);
    if check.compress().as_bytes() == r_bytes { Ok(()) } else { Err(Error::Ed25519EquationFails) }
}
