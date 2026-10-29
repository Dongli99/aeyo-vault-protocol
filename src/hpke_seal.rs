//! §4.4: HPKE, suite `0x0020, 0x0001, 0x0003`, single-shot, in base mode (slots) and PSK mode (pairing).
//!
//! The ephemeral key pair is `DeriveKeyPair(ikm_e)` of RFC 9180 §7.1.3, with `ikm_e` the 32 bytes the crate draws from
//! its RNG argument: this is what `rust-hpke` does with the bytes an RNG hands it (`gen_keypair_with_rng`), and what
//! RFC 9180 Appendix A calls `ikmE`. So a test that replays `ikm_e` through its RNG fixes the seal.

use crate::Error;
use hpke::{
    Deserializable, Kem as _, OpModeR, OpModeS, PskBundle, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    kem::X25519HkdfSha256, single_shot_open, single_shot_seal_with_rng,
};
use rand_core::CryptoRng;

type Kem = X25519HkdfSha256;

/// An HPKE seal: the 32-byte encapsulated key, and the ciphertext with its tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    pub enc: [u8; 32],
    pub ciphertext: Vec<u8>,
}

/// An X25519 key pair as RFC 9180 §7.1.3 derives it from `ikm`.
pub fn derive_keypair(ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let (sk, pk) = Kem::derive_keypair(ikm);
    (sk.to_bytes().into(), pk.to_bytes().into())
}

/// The X25519 public key of a secret key.
pub(crate) fn public_from_secret(sk: &[u8; 32]) -> Result<[u8; 32], Error> {
    let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(sk).map_err(|_| Error::HpkeKeyInvalid)?;
    Ok(Kem::sk_to_pk(&sk).to_bytes().into())
}

fn seal_with(
    mode: &OpModeS<Kem>,
    pk_r: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<Sealed, Error> {
    let pk = <Kem as hpke::Kem>::PublicKey::from_bytes(pk_r).map_err(|_| Error::HpkeKeyInvalid)?;
    let (enc, ciphertext) =
        single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, Kem>(mode, &pk, info, plaintext, aad, rng)
            .map_err(|_| Error::HpkeEncapFailed)?;
    Ok(Sealed { enc: enc.to_bytes().into(), ciphertext })
}

fn open_with(
    mode: &OpModeR<Kem>,
    sk_r: &[u8; 32],
    enc: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(sk_r).map_err(|_| Error::HpkeKeyInvalid)?;
    let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(enc).map_err(|_| Error::HpkeKeyInvalid)?;
    single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(mode, &sk, &enc, info, ciphertext, aad)
        .map_err(|_| Error::HpkeOpenFailed)
}

/// §6.3: a slot's seal, in base mode. Crate-private: the recipient's key comes from checked state (`slot`).
pub(crate) fn seal_base(
    pk_r: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<Sealed, Error> {
    seal_with(&OpModeS::Base, pk_r, info, aad, plaintext, rng)
}

pub fn open_base(
    sk_r: &[u8; 32],
    enc: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    open_with(&OpModeR::Base, sk_r, enc, info, aad, ciphertext)
}

/// §7: the pairing message's seal, in PSK mode. The pairing secret has 32 bytes of entropy. Crate-private: the
/// recipient's key comes from a parsed QR code (`pairing`).
pub(crate) fn seal_psk(
    pk_r: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    psk: &[u8; 32],
    psk_id: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<Sealed, Error> {
    let bundle = PskBundle::new(psk, psk_id).map_err(|_| Error::HpkeKeyInvalid)?;
    seal_with(&OpModeS::Psk(bundle), pk_r, info, aad, plaintext, rng)
}

pub fn open_psk(
    sk_r: &[u8; 32],
    enc: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    psk: &[u8; 32],
    psk_id: &[u8],
) -> Result<Vec<u8>, Error> {
    let bundle = PskBundle::new(psk, psk_id).map_err(|_| Error::HpkeKeyInvalid)?;
    open_with(&OpModeR::Psk(bundle), sk_r, enc, info, aad, ciphertext)
}
