//! §6.3: format 2's slots and sealed previous secret, the commitment each opened secret is checked against, and the walk
//! back through earlier generations. The constructions are format 1's (`SPEC.md` §6.2, §6.3); the labels are format 2's,
//! there is no code slot, and there is no bound of 15 members.
//!
//! **A key reaches a seal from a checked place only:** sealing is the crate's own, and a key set comes from a secret the
//! crate drew, or opened and checked against the commitment in the entry that started its generation.

use crate::{
    Error, aead,
    cart::{
        derive::{GenerationKeys, previous_secret_key, slot_info},
        entry::{Entry, SEALED_SECRET_LEN, Slot},
        ids,
        keys::{AssistantKeys, InviteKeys, MemberKeys},
    },
    hpke_seal,
};
use rand_core::CryptoRng;

pub use crate::slot::SecretRefusal;

/// One recipient of a new generation's secret: a seat's id and its HPKE public key.
#[derive(Clone, Copy)]
pub(crate) struct Recipient {
    pub(crate) label: [u8; 16],
    pub(crate) pk: [u8; 32],
}

/// §6.3: one slot per recipient (the seats after the entry, and in an open cart their assistants), in strictly ascending label order, each an HPKE base-mode seal of `secret`
/// with the entry's `head` as associated data. Refuses a label twice and more than a `u8` can count. Draws one 32-byte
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
    if recipients.len() > usize::from(u8::MAX) {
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
fn open_slot(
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

/// Seals `G_g`: ChaCha20-Poly1305, the zero nonce, `aad` every byte before it (`Entry::through_slots`), under the key of
/// `log_root_{g+1}`.
pub(crate) fn seal_previous_secret(log_root: &[u8; 32], aad: &[u8], secret: &[u8; 32]) -> [u8; SEALED_SECRET_LEN] {
    aead::seal(&previous_secret_key(log_root), &aead::ZERO_NONCE, aad, secret).try_into().expect("32 + 16 bytes")
}

/// What opens an entry's secrets: the label of the slot to try, and its HPKE secret key. `held` is the keys of the
/// generation the entry starts, where the reader already holds them, such as the device that wrote the entry: only its
/// secret is used, and it is checked against the entry's commitment like a slot's.
#[derive(Clone)]
pub struct Reader {
    pub(crate) label: [u8; 16],
    hpke_secret: [u8; 32],
    pub(crate) hpke_public: [u8; 32],
    held: Option<GenerationKeys>,
}

impl Reader {
    /// A membership reading with its keys. `membership_id` is passed, since a re-keyed membership's id is its first
    /// key's.
    pub fn member(membership_id: [u8; 16], keys: &MemberKeys) -> Reader {
        Reader { label: membership_id, hpke_secret: keys.0.hpke_secret, hpke_public: keys.0.hpke_public, held: None }
    }

    /// An assistant reading with its member's assistants' keys, under their id, which the membership's id gives. It has
    /// a slot only in an entry that leaves the cart open, and reads the other generations by walking back.
    pub fn assistant(vault_id: &[u8; 16], membership_id: &[u8; 16], keys: &AssistantKeys) -> Reader {
        let label = ids::assistants_id(vault_id, membership_id);
        Reader { label, hpke_secret: keys.0.hpke_secret, hpke_public: keys.0.hpke_public, held: None }
    }

    /// An invite reading with its keys, whose id its signing key and the vault give.
    pub fn invite(vault_id: &[u8; 16], keys: &InviteKeys) -> Reader {
        let label = ids::invite_id(vault_id, keys.signing_public());
        Reader { label, hpke_secret: keys.0.hpke_secret, hpke_public: keys.0.hpke_public, held: None }
    }

    /// The same reader, holding no generation's keys.
    pub(crate) fn holding_nothing(self) -> Reader {
        Reader { held: None, ..self }
    }

    /// The same reader, holding the keys of the generation an entry starts.
    pub fn holding(mut self, keys: &GenerationKeys) -> Reader {
        self.held = Some(keys.clone());
        self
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
    new_keys: GenerationKeys,
    previous_keys: Option<GenerationKeys>,
}

impl EntrySecrets {
    /// The keys of the generation the entry starts, whose secret reproduced the entry's commitment.
    pub fn new_keys(&self) -> &GenerationKeys {
        &self.new_keys
    }

    /// `G_g`, in every entry but genesis: the keys of the generation the entry closes, checked against the log's
    /// commitment for it.
    pub fn previous_keys(&self) -> Option<&GenerationKeys> {
        self.previous_keys.as_ref()
    }
}

impl core::fmt::Debug for EntrySecrets {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EntrySecrets")
            .field("new_keys", &self.new_keys)
            .field("previous_keys", &self.previous_keys)
            .finish()
    }
}

/// The keys of the generation `entry` closes, from the previous secret it carries, sealed under `new_keys`, the
/// generation it starts. Refused unless the secret reproduces `commitment`, the log's for the generation closed.
fn open_previous_keys(
    entry: &Entry,
    new_keys: &GenerationKeys,
    commitment: Option<&[u8; 32]>,
) -> Result<GenerationKeys, SecretRefusal> {
    let sealed = entry.previous_secret.as_ref().ok_or(SecretRefusal::PreviousSecretDoesNotOpen)?;
    let key = previous_secret_key(&new_keys.log_root);
    let secret = aead::open(&key, &aead::ZERO_NONCE, &entry.through_slots(), sealed)
        .map_err(|_| SecretRefusal::PreviousSecretDoesNotOpen)?
        .try_into()
        .expect("48 − 16 bytes");
    let keys = GenerationKeys::derive(&entry.head.vault_id, entry.head.generation, &secret);
    if commitment != Some(&keys.commit) {
        return Err(SecretRefusal::PreviousSecretCommitmentMismatch);
    }
    Ok(keys)
}

/// Opens the reader's slot and checks it against the entry's commitment; opens the previous secret and checks it
/// against the commitment of the generation it closes (`previous_commitment`, which an entry that carries one must
/// have). Returns `None` when the reader holds no secret of the generation the entry starts, such as a seat the entry
/// removes. The erase has nothing to open.
pub(crate) fn open_entry_secrets(
    entry: &Entry,
    reader: &Reader,
    previous_commitment: Option<&[u8; 32]>,
) -> Result<Option<EntrySecrets>, SecretRefusal> {
    if entry.is_erase() {
        return Ok(None);
    }
    let head = &entry.head;
    let new_generation = entry.new_generation();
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
    Ok(Some(EntrySecrets { new_keys, previous_keys }))
}

/// `SPEC.md` §4.2: walks back from keys the device holds. `entries` are the log's, in any order; `commitments[g − 1]` is
/// generation `g`'s. Returns the keys of every generation below `from`'s, newest first, each checked against its
/// commitment; or why it stopped, and the position in `entries` of the entry whose previous secret failed, or
/// `entries.len()` where no entry starts the generation. The crate's own: a device reads a log with `log::open_log`,
/// which passes the commitments the log itself gives.
pub(crate) fn walk_back(
    from: &GenerationKeys,
    entries: &[Entry],
    commitments: &[[u8; 32]],
) -> Result<Vec<GenerationKeys>, (usize, SecretRefusal)> {
    let commitment_of = |g: u32| (g as usize).checked_sub(1).and_then(|i| commitments.get(i));
    if commitment_of(from.generation) != Some(&from.commit) {
        return Err((entries.len(), SecretRefusal::SlotCommitmentMismatch));
    }
    let mut out: Vec<GenerationKeys> = vec![];
    let mut current = from.clone();
    while current.generation > 1 {
        let at = entries
            .iter()
            .position(|e| e.previous_secret.is_some() && e.head.generation == current.generation - 1)
            .ok_or((entries.len(), SecretRefusal::WalkBackEntryMissing))?;
        current = open_previous_keys(&entries[at], &current, commitment_of(current.generation - 1))
            .map_err(|refusal| (at, refusal))?;
        out.push(current.clone());
    }
    Ok(out)
}
