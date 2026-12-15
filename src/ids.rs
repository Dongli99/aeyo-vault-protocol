//! The three ids the format derives from a key, each in one function: no id is drawn, carried beside its key, or
//! chosen by a client, so the service, every member and a traffic capture can recompute it.

use crate::envelope::hash;

/// The first 16 bytes of `H(label ‖ key)`.
pub(crate) fn derived(label: &[u8], key: &[u8]) -> [u8; 16] {
    hash(&[label, key].concat())[..16].try_into().expect("16 bytes")
}

/// §4.1: a device's id, from its P-256 public key in SEC1 **uncompressed** form. The QR code carries the compressed
/// form, so a member decompresses it first: hashing the 33 bytes gives another id.
pub fn device_id(p256: &[u8; 65]) -> [u8; 16] {
    derived(b"aeyo-vault/1 device id", p256)
}

/// §7 step 1: the mailbox id of a pairing attempt, from the new device's HPKE public key.
pub fn mailbox_id(hpke_public: &[u8; 32]) -> [u8; 16] {
    derived(b"aeyo-vault/1 mailbox", hpke_public)
}

/// §6.2: a vault's id, from the code's signing key R that its genesis sets. A later code replacement leaves it the
/// first R's.
pub fn vault_id(r: &[u8; 32]) -> [u8; 16] {
    derived(b"aeyo-vault/1 vault id", r)
}
