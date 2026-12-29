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

pub(crate) fn labelled(label: &[u8], generation: u32) -> Vec<u8> {
    let mut info = label.to_vec();
    info.extend_from_slice(&generation.to_be_bytes());
    info
}

/// §4.2: what one generation's secret `G_g` derives, with the vault and the generation it belongs to. **Made only from
/// a secret the crate drew (a writer's `G_new`) or opened and checked against the generation's commitment** (a slot, a
/// previous secret, a walk back), so a batch is sealed under keys of a log that holds them.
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

    /// `G_g`.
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

/// §4.2: a generation of version 3, which starts from an **upper secret** `U_g`: its `G_g` is derived from it, so a holder
/// of this holds that generation's `GenerationKeys` too, and nothing leads back from those to `U_g`. **Only a full
/// device and the code hold one**: what needs `U_g` takes this type, which an assistant's reading never makes. Made only
/// from a secret the crate drew (a writer's `U_new`) or opened and checked against the generation's commitment.
#[derive(Clone, PartialEq, Eq)]
pub struct UpperKeys {
    pub(crate) secret: [u8; 32],
    pub(crate) uprk: [u8; 32],
    pub(crate) keys: GenerationKeys,
}

impl UpperKeys {
    pub(crate) fn derive(vault_id: &[u8; 16], generation: u32, secret: &[u8; 32]) -> Self {
        let uprk = hkdf_extract(vault_id, secret);
        let g = expand32(&uprk, &labelled(b"aeyo-vault/1 generation", generation));
        UpperKeys { secret: *secret, uprk, keys: GenerationKeys::derive(vault_id, generation, &g) }
    }

    /// The keys of this generation that a full device and an assistant share, from `G_g`.
    pub fn generation_keys(&self) -> &GenerationKeys {
        &self.keys
    }

    pub fn generation(&self) -> u32 {
        self.keys.generation
    }

    /// `U_g`.
    pub fn secret(&self) -> &[u8; 32] {
        &self.secret
    }

    /// `UPRK_g`: what only a full device may derive comes from it.
    pub fn uprk(&self) -> &[u8; 32] {
        &self.uprk
    }

    /// §4.2's copy key, as this generation would give it. It is the vault's only where this generation is the one the
    /// log's first entry of version 3 starts (`log::UpperChain::copy_key`).
    pub(crate) fn copy_key_of_first(&self) -> [u8; 32] {
        expand32(&self.uprk, &labelled(b"aeyo-vault/1 copy key", self.keys.generation))
    }
}

impl core::fmt::Debug for UpperKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UpperKeys").field("generation", &self.keys.generation).finish_non_exhaustive()
    }
}

/// §4.3: `K_obj = HKDF(salt = r, IKM = batch_root_g, info = "aeyo-vault/1 object key", L = 32)`.
pub(crate) fn object_key(batch_root: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    expand32(&hkdf_extract(r, batch_root), b"aeyo-vault/1 object key")
}
