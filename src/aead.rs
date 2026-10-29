//! ChaCha20-Poly1305 (RFC 8439). §4.3 seals every object under a fresh key with a nonce of 12 zero bytes.

use crate::Error;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};

pub const ZERO_NONCE: [u8; 12] = [0u8; 12];
pub const TAG_LEN: usize = 16;

fn key(key: &[u8; 32]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).expect("a 32-byte key"))
}

/// The ciphertext followed by its 16-byte tag.
pub fn seal(k: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut buf = plaintext.to_vec();
    key(k)
        .seal_in_place_append_tag(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), &mut buf)
        .expect("a 12-byte nonce, and a buffer within ChaCha20-Poly1305's limit");
    buf
}

pub fn open(k: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext_and_tag: &[u8]) -> Result<Vec<u8>, Error> {
    let mut buf = ciphertext_and_tag.to_vec();
    let plaintext_len = key(k)
        .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), &mut buf)
        .map_err(|_| Error::AeadOpenFailed)?
        .len();
    buf.truncate(plaintext_len);
    Ok(buf)
}

/// §4.3: a seal under the object's own key, with the zero nonce.
pub fn seal_object(object_key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    seal(object_key, &ZERO_NONCE, aad, plaintext)
}

pub fn open_object(object_key: &[u8; 32], aad: &[u8], ciphertext_and_tag: &[u8]) -> Result<Vec<u8>, Error> {
    open(object_key, &ZERO_NONCE, aad, ciphertext_and_tag)
}
