//! §4.2 and §4.3: the generation secret's derivations, and the per-object key.

use crate::Error;
use ring::{hkdf, hmac};

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-Extract (RFC 5869) with SHA-256. ring's `Prk` cannot be read back, and the vectors carry `PRK_g`.
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, salt), ikm);
    let mut prk = [0u8; 32];
    prk.copy_from_slice(tag.as_ref());
    prk
}

/// HKDF-Expand (RFC 5869) with SHA-256, for any length up to `255 × 32`.
pub fn hkdf_expand(prk: &[u8; 32], info: &[u8], len: usize) -> Result<Vec<u8>, Error> {
    let mut out = vec![0u8; len];
    hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, prk)
        .expand(&[info], Len(len))
        .and_then(|okm| okm.fill(&mut out))
        .map_err(|_| Error::HkdfLengthTooLarge)?;
    Ok(out)
}

/// `HKDF-Expand(prk, info, 32)`, the only length the spec's derivations use.
pub fn expand32(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, prk)
        .expand(&[info], Len(32))
        .and_then(|okm| okm.fill(&mut out))
        .expect("32 bytes is within HKDF-Expand's limit");
    out
}

/// `HKDF(salt, IKM, info, L)`: Extract, then Expand.
pub fn hkdf(salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> Result<Vec<u8>, Error> {
    hkdf_expand(&hkdf_extract(salt, ikm), info, len)
}

fn labelled(label: &[u8], generation: u32) -> Vec<u8> {
    let mut info = label.to_vec();
    info.extend_from_slice(&generation.to_be_bytes());
    info
}

/// §4.2: what one generation's secret `G_g` derives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenerationKeys {
    pub prk: [u8; 32],
    pub batch_root: [u8; 32],
    pub log_root: [u8; 32],
    pub commit: [u8; 32],
}

impl GenerationKeys {
    pub fn derive(vault_id: &[u8; 16], generation: u32, secret: &[u8; 32]) -> Self {
        let prk = hkdf_extract(vault_id, secret);
        GenerationKeys {
            prk,
            batch_root: expand32(&prk, &labelled(b"aeyo-vault/1 batch", generation)),
            log_root: expand32(&prk, &labelled(b"aeyo-vault/1 log", generation)),
            commit: expand32(&prk, &labelled(b"aeyo-vault/1 commitment", generation)),
        }
    }
}

/// §4.3: `K_obj = HKDF(salt = r, IKM = batch_root_g, info = "aeyo-vault/1 object key", L = 32)`.
pub fn object_key(batch_root: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    expand32(&hkdf_extract(r, batch_root), b"aeyo-vault/1 object key")
}
