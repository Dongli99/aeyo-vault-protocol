//! §4.2 and §4.3: the generation secret's derivations, and the per-object key.

#[cfg(feature = "vectors")]
use crate::Error;
use ring::{hkdf, hmac};

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-Extract (RFC 5869) with SHA-256. ring's `Prk` cannot be read back, and the vectors carry `PRK_g`.
pub(crate) fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, salt), ikm);
    let mut prk = [0u8; 32];
    prk.copy_from_slice(tag.as_ref());
    prk
}

/// HKDF-Expand (RFC 5869) with SHA-256, for any length up to `255 × 32`: what a test tool asks of it; the crate itself
/// asks for 32 bytes.
#[cfg(feature = "vectors")]
pub(crate) fn hkdf_expand(prk: &[u8; 32], info: &[u8], len: usize) -> Result<Vec<u8>, Error> {
    let mut out = vec![0u8; len];
    hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, prk)
        .expand(&[info], Len(len))
        .and_then(|okm| okm.fill(&mut out))
        .map_err(|_| Error::HkdfLengthTooLarge)?;
    Ok(out)
}

/// `HKDF-Expand(prk, info, 32)`, the only length the spec's derivations use.
pub(crate) fn expand32(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, prk)
        .expand(&[info], Len(32))
        .and_then(|okm| okm.fill(&mut out))
        .expect("32 bytes is within HKDF-Expand's limit");
    out
}

/// `HKDF(salt, IKM, info, L)`: Extract, then Expand.
#[cfg(feature = "vectors")]
pub(crate) fn hkdf(salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> Result<Vec<u8>, Error> {
    hkdf_expand(&hkdf_extract(salt, ikm), info, len)
}

fn labelled(label: &[u8], generation: u32) -> Vec<u8> {
    let mut info = label.to_vec();
    info.extend_from_slice(&generation.to_be_bytes());
    info
}

/// §4.2: what one generation's secret `G_g` derives, with the vault and the generation it belongs to. **Made only from
/// a secret the crate drew (a writer's `G_new`) or opened and checked against the generation's commitment** (a slot, a
/// previous secret, a walk back, `State::keys_from_secret`), so a batch is sealed under keys of a log that holds them.
#[derive(Clone, PartialEq, Eq)]
pub struct GenerationKeys {
    pub(crate) vault_id: [u8; 16],
    pub(crate) generation: u32,
    pub(crate) secret: [u8; 32],
    pub(crate) prk: [u8; 32],
    pub(crate) batch_root: [u8; 32],
    pub(crate) log_root: [u8; 32],
    pub(crate) commit: [u8; 32],
}

impl GenerationKeys {
    pub(crate) fn derive(vault_id: &[u8; 16], generation: u32, secret: &[u8; 32]) -> Self {
        let prk = hkdf_extract(vault_id, secret);
        GenerationKeys {
            vault_id: *vault_id,
            generation,
            secret: *secret,
            prk,
            batch_root: expand32(&prk, &labelled(b"aeyo-vault/1 batch", generation)),
            log_root: expand32(&prk, &labelled(b"aeyo-vault/1 log", generation)),
            commit: expand32(&prk, &labelled(b"aeyo-vault/1 commitment", generation)),
        }
    }

    pub fn vault_id(&self) -> &[u8; 16] {
        &self.vault_id
    }

    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// `G_g`: what a device keeps in its own secure storage, and gives back to `State::keys_from_secret`.
    pub fn secret(&self) -> &[u8; 32] {
        &self.secret
    }

    pub fn prk(&self) -> &[u8; 32] {
        &self.prk
    }

    /// What opens an envelope of this generation (`envelope::Lookup`).
    pub fn batch_root(&self) -> &[u8; 32] {
        &self.batch_root
    }

    pub fn log_root(&self) -> &[u8; 32] {
        &self.log_root
    }

    /// The commitment an entry of this generation carries (§4.2).
    pub fn commit(&self) -> &[u8; 32] {
        &self.commit
    }
}

impl core::fmt::Debug for GenerationKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GenerationKeys").field("generation", &self.generation).finish_non_exhaustive()
    }
}

/// §4.3: `K_obj = HKDF(salt = r, IKM = batch_root_g, info = "aeyo-vault/1 object key", L = 32)`.
pub(crate) fn object_key(batch_root: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    expand32(&hkdf_extract(r, batch_root), b"aeyo-vault/1 object key")
}
