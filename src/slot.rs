//! §6.3: slots, and §4.2's commitment: sealing a generation's secret to each recipient, opening one, and what a
//! device that opens a secret checks against the commitment, forward from its slot and back through the previous
//! secrets.

use crate::{
    Error,
    derive::GenerationKeys,
    entry::{self, Entry, Kind, MAX_MEMBERS, Slot},
    hpke_seal,
    pairing::NewDevice,
    recovery::Derived,
};
use rand_core::CryptoRng;

/// One recipient of a new generation's secret: a member's device id, or the code's zeros, and its HPKE public key.
/// Crate-private: a key reaches here only from checked state, a scanned QR code, or the writer's own keys.
#[derive(Clone, Copy)]
pub(crate) struct Recipient {
    pub(crate) label: [u8; 16],
    pub(crate) pk: [u8; 32],
}

/// §6.3: `"aeyo-vault/1 slot" ‖ vault_id ‖ u64(index) ‖ u32(new generation) ‖ label`.
pub fn slot_info(vault_id: &[u8; 16], index: u64, new_generation: u32, label: &[u8; 16]) -> Vec<u8> {
    let mut info = b"aeyo-vault/1 slot".to_vec();
    info.extend_from_slice(vault_id);
    info.extend_from_slice(&index.to_be_bytes());
    info.extend_from_slice(&new_generation.to_be_bytes());
    info.extend_from_slice(label);
    info
}

/// §6.3: one slot per recipient, in strictly ascending label order, each an HPKE base-mode seal of `secret` with the
/// entry's `head` as associated data. Refuses more than 15 members and the code, and a label twice. Draws one 32-byte
/// ephemeral seed per slot, in label order.
pub(crate) fn seal_slots(
    vault_id: &[u8; 16],
    index: u64,
    new_generation: u32,
    head: &[u8],
    secret: &[u8; 32],
    recipients: &[Recipient],
    rng: &mut impl CryptoRng,
) -> Result<Vec<Slot>, Error> {
    if recipients.len() > MAX_MEMBERS + 1 {
        return Err(Error::SlotsTooMany);
    }
    let mut sorted = recipients.to_vec();
    sorted.sort_by_key(|r| r.label);
    if sorted.windows(2).any(|w| w[0].label == w[1].label) {
        return Err(Error::SlotLabelRepeated);
    }
    sorted
        .iter()
        .map(|r| {
            let info = slot_info(vault_id, index, new_generation, &r.label);
            let sealed = hpke_seal::seal_base(&r.pk, &info, head, secret, rng)?;
            Ok(Slot {
                label: r.label,
                enc: sealed.enc,
                ciphertext: sealed.ciphertext.try_into().expect("32 + 16 bytes"),
            })
        })
        .collect()
}

/// Opens a slot with its recipient's HPKE secret key. The caller checks the commitment.
pub(crate) fn open_slot(
    slot: &Slot,
    sk: &[u8; 32],
    vault_id: &[u8; 16],
    index: u64,
    new_generation: u32,
    head: &[u8],
) -> Result<[u8; 32], Error> {
    let info = slot_info(vault_id, index, new_generation, &slot.label);
    let plain = hpke_seal::open_base(sk, &slot.enc, &info, head, &slot.ciphertext)?;
    Ok(plain.try_into().expect("48 − 16 bytes"))
}

/// Why a secret, a previous secret or a name in an entry fails the checks of §6.5 and §7 step 5.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretRefusal {
    SlotDoesNotOpen,
    /// The secret a slot gave does not reproduce the commitment in the entry (§4.2).
    SlotCommitmentMismatch,
    PreviousSecretDoesNotOpen,
    /// The previous secret does not reproduce the commitment of the generation it closes.
    PreviousSecretCommitmentMismatch,
    NameDoesNotOpen,
    NameLength,
    NameNotUtf8,
    NameHasZeroByte,
    NamePaddingNotZero,
    /// Walking back: no change entry starts the generation.
    WalkBackEntryMissing,
}

/// What opens an entry's secrets: the label of the slot to try, and its HPKE secret key. The label is a device's id,
/// or zeros for the code (whose key is RH). `held` is the keys of the generation the entry starts, where the reader
/// already holds them, such as the device that wrote the entry: only its secret is used, and it is checked against the
/// entry's commitment like a slot's.
#[derive(Clone)]
pub struct Reader {
    pub(crate) label: [u8; 16],
    pub(crate) hpke_secret: [u8; 32],
    pub(crate) held: Option<GenerationKeys>,
}

impl Reader {
    /// A device reading with its own HPKE key.
    pub fn device(me: &NewDevice) -> Reader {
        Reader { label: me.id, hpke_secret: me.hpke_secret, held: None }
    }

    /// The code reading with RH.
    pub fn code(code: &Derived) -> Reader {
        Reader { label: entry::CODE_ID, hpke_secret: code.rh_secret, held: None }
    }

    /// The same reader, holding the keys of the generation an entry starts.
    pub fn holding(mut self, keys: &GenerationKeys) -> Reader {
        self.held = Some(keys.clone());
        self
    }

    /// The public key the reader's slots are sealed to.
    pub(crate) fn hpke_public(&self) -> [u8; 32] {
        hpke_seal::public_from_secret(&self.hpke_secret).expect("an X25519 secret key is any 32 bytes")
    }
}

impl core::fmt::Debug for Reader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Reader").field("label", &self.label).field("held", &self.held).finish_non_exhaustive()
    }
}

/// What opening an entry gave. Made only by the crate's opening code, so each key set has passed its commitment.
#[derive(Clone, PartialEq, Eq)]
pub struct EntrySecrets {
    pub(crate) new_keys: GenerationKeys,
    pub(crate) previous_keys: Option<GenerationKeys>,
    pub(crate) name: Option<Vec<u8>>,
}

impl EntrySecrets {
    /// The keys of the generation the entry starts, whose secret reproduced the entry's commitment.
    pub fn new_keys(&self) -> &GenerationKeys {
        &self.new_keys
    }

    /// `G_g`, in a change: the keys of the generation the entry closes, checked against the log's commitment for it.
    pub fn previous_keys(&self) -> Option<&GenerationKeys> {
        self.previous_keys.as_ref()
    }

    /// The added device's name, in the clear.
    pub fn name(&self) -> Option<&[u8]> {
        self.name.as_deref()
    }
}

impl core::fmt::Debug for EntrySecrets {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EntrySecrets")
            .field("new_keys", &self.new_keys)
            .field("previous_keys", &self.previous_keys)
            .field("name", &self.name.as_ref().map(|n| format!("<{} bytes>", n.len())))
            .finish()
    }
}

fn name_refusal(e: Error) -> SecretRefusal {
    match e {
        Error::NameLength => SecretRefusal::NameLength,
        Error::NameNotUtf8 => SecretRefusal::NameNotUtf8,
        Error::NameHasZeroByte => SecretRefusal::NameHasZeroByte,
        _ => SecretRefusal::NamePaddingNotZero,
    }
}

/// §4.2: the keys of the generation `entry` closes, from the previous secret it carries, sealed under `new_keys`, the
/// generation it starts. Refused unless the secret reproduces `commitment`, the log's for the generation closed.
pub(crate) fn open_previous_keys(
    entry: &Entry,
    new_keys: &GenerationKeys,
    commitment: Option<&[u8; 32]>,
) -> Result<GenerationKeys, SecretRefusal> {
    let sealed = entry.previous_secret.as_ref().ok_or(SecretRefusal::PreviousSecretDoesNotOpen)?;
    let secret = entry::open_previous_secret(&new_keys.log_root, &entry.through_slots(), sealed)
        .map_err(|_| SecretRefusal::PreviousSecretDoesNotOpen)?;
    let keys = GenerationKeys::derive(&entry.head.vault_id, entry.head.generation, &secret);
    if commitment != Some(&keys.commit) {
        return Err(SecretRefusal::PreviousSecretCommitmentMismatch);
    }
    Ok(keys)
}

/// §6.2: the name `entry` adds, in the clear, from the keys of the generation it starts.
pub(crate) fn open_name_of(entry: &Entry, new_keys: &GenerationKeys) -> Result<Vec<u8>, SecretRefusal> {
    let sealed = entry.name.as_ref().ok_or(SecretRefusal::NameDoesNotOpen)?;
    let plain = entry::open_name(&new_keys.log_root, &entry.through_previous_secret(), sealed)
        .map_err(|_| SecretRefusal::NameDoesNotOpen)?;
    Ok(entry::read_name(&plain).map_err(name_refusal)?.to_vec())
}

/// §6.5, §7 step 5: opens the reader's slot and checks it against the entry's commitment; opens the previous secret
/// and checks it against the commitment of the generation it closes (`previous_commitment`, which a change must
/// have); opens the name and checks it. Returns `None` when the reader holds no secret of the generation the entry
/// starts, such as a device the entry removes. An erase has nothing to open.
pub(crate) fn open_entry_secrets(
    entry: &Entry,
    reader: &Reader,
    previous_commitment: Option<&[u8; 32]>,
) -> Result<Option<EntrySecrets>, SecretRefusal> {
    let head = &entry.head;
    if head.kind == Kind::Erase {
        return Ok(None);
    }
    let new_generation = head.new_generation();
    let secret = match entry.slots.iter().find(|s| s.label == reader.label) {
        Some(slot) => {
            let aad = head.encode();
            open_slot(slot, &reader.hpke_secret, &head.vault_id, head.index, new_generation, &aad)
                .map_err(|_| SecretRefusal::SlotDoesNotOpen)?
        }
        None => match &reader.held {
            Some(held) => held.secret,
            None => return Ok(None),
        },
    };
    let new_keys = GenerationKeys::derive(&head.vault_id, new_generation, &secret);
    if new_keys.commit != head.commitment {
        return Err(SecretRefusal::SlotCommitmentMismatch);
    }

    let previous_keys = match &entry.previous_secret {
        Some(_) => Some(open_previous_keys(entry, &new_keys, previous_commitment)?),
        None => None,
    };
    let name = match &entry.name {
        Some(_) => Some(open_name_of(entry, &new_keys)?),
        None => None,
    };
    Ok(Some(EntrySecrets { new_keys, previous_keys, name }))
}

/// §4.2: walks back from keys the device holds. `changes` are the log's change entries, in any order;
/// `commitments[g − 1]` is generation `g`'s. Returns the keys of every generation below `from`'s, newest first, each
/// checked against its commitment. The crate's own: a device reads a log with `log::open_log`, which passes the
/// commitments the log itself gives.
#[cfg_attr(not(feature = "vectors"), allow(dead_code))]
pub(crate) fn walk_back(
    from: &GenerationKeys,
    changes: &[Entry],
    commitments: &[[u8; 32]],
) -> Result<Vec<GenerationKeys>, SecretRefusal> {
    walk_back_at(from, changes, commitments).map_err(|(_, refusal)| refusal)
}

/// `walk_back`, and where it stopped: the position in `changes` of the entry whose previous secret failed, or
/// `changes.len()` where no entry starts the generation.
pub(crate) fn walk_back_at(
    from: &GenerationKeys,
    changes: &[Entry],
    commitments: &[[u8; 32]],
) -> Result<Vec<GenerationKeys>, (usize, SecretRefusal)> {
    let commitment_of = |g: u32| (g as usize).checked_sub(1).and_then(|i| commitments.get(i));
    if commitment_of(from.generation) != Some(&from.commit) {
        return Err((changes.len(), SecretRefusal::SlotCommitmentMismatch));
    }
    let mut out: Vec<GenerationKeys> = vec![];
    let mut current = from.clone();
    while current.generation > 1 {
        let at = changes
            .iter()
            .position(|e| e.head.kind == Kind::Change && e.head.generation == current.generation - 1)
            .ok_or((changes.len(), SecretRefusal::WalkBackEntryMissing))?;
        let keys = open_previous_keys(&changes[at], &current, commitment_of(current.generation - 1))
            .map_err(|refusal| (at, refusal))?;
        out.push(keys.clone());
        current = keys;
    }
    Ok(out)
}
