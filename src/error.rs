//! One variant per refusal the spec names.

use core::fmt;

/// A primitive or the recovery code refused its input. `envelope::Refusal` is the envelope's own list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// §4.4: the 32 bytes' top bit is 1.
    X25519TopBitSet,
    /// §4.4: `u ≥ p = 2^255 − 19`.
    X25519NotBelowP,
    /// §4.4: `u` is 0, 1, `p − 1`, or one of the two points of order 8 libsodium lists.
    X25519LowOrder,

    /// §4.6: a SEC1 encoding of the wrong length or with the wrong tag byte.
    Sec1Encoding,
    /// §4.6: the point is off the curve, or its `x` has no `y`.
    P256PointInvalid,

    /// §4.5: a log entry's signature has `s > n/2`.
    EcdsaHighS,
    /// §4.5: FIPS 186-5 verification fails (this includes `r` or `s` out of range).
    EcdsaVerifyFailed,

    /// §4.5 rule 1: `S ≥ L`.
    Ed25519SNotReduced,
    /// §4.5 rule 2: `A` does not decode by RFC 8032 §5.1.3, or is not canonical.
    Ed25519KeyEncoding,
    /// §4.5 rule 2: `R` does not decode by RFC 8032 §5.1.3, or is not canonical.
    Ed25519REncoding,
    /// §4.5 rule 3: `A` is a point of small order.
    Ed25519SmallOrderKey,
    /// §4.5 rule 3: `R` is a point of small order.
    Ed25519SmallOrderR,
    /// §4.5 rule 4: `[S]B ≠ R + [k]A`.
    Ed25519EquationFails,

    /// An AEAD seal did not open: wrong key, nonce, associated data, or a changed byte.
    AeadOpenFailed,
    /// RFC 9180: encapsulation failed (a recipient key that gives an all-zero shared secret).
    HpkeEncapFailed,
    /// RFC 9180: decapsulation failed, or the HPKE seal did not open.
    HpkeOpenFailed,
    /// An HPKE key that does not parse.
    HpkeKeyInvalid,

    /// RFC 5869: more than `255 × 32` bytes asked of one HKDF-Expand.
    HkdfLengthTooLarge,

    /// §5.1: a payload longer than the envelope's `u32` length can hold.
    PayloadTooLong,
    /// §5.1: `n` is 0; batch numbers start at 1.
    BatchNumberZero,
    /// §5.1: the author's first batch has `prev` of 32 zero bytes.
    FirstBatchPrevNotZero,
    /// §13.3: the padded envelope is longer than 16 MiB, which no device writes.
    EnvelopeTooLarge,

    /// §8.1 Typing: a character that is not in the alphabet after folding.
    CodeInvalidCharacter,
    /// §8.1 Typing: not exactly 25 symbols.
    CodeWrongLength,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}
