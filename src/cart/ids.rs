//! §4.3 to §4.5: format 2's ids and the lane tag. No id is drawn or carried beside its key: each is the first 16 bytes
//! of a hash of a key, or of a lane and number, so the service, every member and a traffic capture can recompute it.

use crate::ids::derived;

/// §4.4: a cart vault's id, from the founding membership's first signing public key.
pub fn vault_id(founding_signing: &[u8; 32]) -> [u8; 16] {
    derived(b"aeyo-cart/2 vault id", founding_signing)
}

/// §4.3: a membership's id, from the vault and the membership's **first** signing public key. A re-key keeps it.
pub fn member_id(vault_id: &[u8; 16], first_signing: &[u8; 32]) -> [u8; 16] {
    derived(b"aeyo-cart/2 member id", &[vault_id.as_slice(), first_signing].concat())
}

/// §4.3: the id of a membership's assistants, all of them together. The membership's id fixes it, and no re-key changes
/// it.
pub fn assistants_id(vault_id: &[u8; 16], member_id: &[u8; 16]) -> [u8; 16] {
    derived(b"aeyo-cart/2 assistants id", &[vault_id.as_slice(), member_id].concat())
}

/// §4.4: an invite's id, from the vault and the invite's signing public key.
pub fn invite_id(vault_id: &[u8; 16], signing: &[u8; 32]) -> [u8; 16] {
    derived(b"aeyo-cart/2 invite id", &[vault_id.as_slice(), signing].concat())
}

/// §4.5: the tag of the batch a lane writes as number `n`, the only trace of either the service sees.
pub fn lane_tag(vault_id: &[u8; 16], lane: &[u8; 16], n: u64) -> [u8; 16] {
    derived(b"aeyo-cart/2 lane tag", &[vault_id.as_slice(), lane, &n.to_be_bytes()].concat())
}
