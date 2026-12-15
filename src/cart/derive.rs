//! §4.5: what a cart vault's generation secret derives, the per-object key, the sealed previous secret's key, and the
//! HPKE `info` of a slot. The constructions are format 1's (`SPEC.md` §4.2, §4.3, §6.3); the labels are format 2's and
//! the salt is the cart vault's id.
//!
//! The envelope (§5) and the log (§6) are their callers in a build that ships; `vectors` exposes them for the tests.
//! `previous_secret_key` and `slot_info` await the log.
#![cfg_attr(not(feature = "vectors"), allow(dead_code))]

use crate::derive::{expand32, hkdf_extract, labelled};

/// What one generation's secret `G_g` derives, with the vault and the generation it belongs to. **Made only from a
/// secret the crate drew or opened and checked against the generation's commitment,** as format 1's is.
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

impl core::fmt::Debug for GenerationKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GenerationKeys").field("generation", &self.generation).finish_non_exhaustive()
    }
}

impl GenerationKeys {
    pub(crate) fn derive(vault_id: &[u8; 16], generation: u32, secret: &[u8; 32]) -> Self {
        let prk = hkdf_extract(vault_id, secret);
        GenerationKeys {
            vault_id: *vault_id,
            generation,
            secret: *secret,
            prk,
            batch_root: expand32(&prk, &labelled(b"aeyo-cart/2 batch", generation)),
            log_root: expand32(&prk, &labelled(b"aeyo-cart/2 log", generation)),
            commit: expand32(&prk, &labelled(b"aeyo-cart/2 commitment", generation)),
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

    pub fn batch_root(&self) -> &[u8; 32] {
        &self.batch_root
    }

    pub fn log_root(&self) -> &[u8; 32] {
        &self.log_root
    }

    /// The commitment an entry of this generation carries (§6.2).
    pub fn commit(&self) -> &[u8; 32] {
        &self.commit
    }
}

/// `K_obj = HKDF(salt = r, IKM = batch_root_g, info = "aeyo-cart/2 object key", L = 32)`.
pub(crate) fn object_key(batch_root: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    expand32(&hkdf_extract(r, batch_root), b"aeyo-cart/2 object key")
}

/// The key of an entry's sealed previous secret, from `log_root` of the generation the entry starts.
pub(crate) fn previous_secret_key(log_root: &[u8; 32]) -> [u8; 32] {
    expand32(log_root, b"aeyo-cart/2 log previous secret")
}

/// §6.3: `"aeyo-cart/2 slot" ‖ vault_id ‖ u64(index) ‖ u32(new generation) ‖ label`.
pub(crate) fn slot_info(vault_id: &[u8; 16], index: u64, new_generation: u32, label: &[u8; 16]) -> Vec<u8> {
    let mut info = b"aeyo-cart/2 slot".to_vec();
    info.extend_from_slice(vault_id);
    info.extend_from_slice(&index.to_be_bytes());
    info.extend_from_slice(&new_generation.to_be_bytes());
    info.extend_from_slice(label);
    info
}
