//! §6.3: slots, and §4.2's commitment: sealing a generation's secret to each recipient, opening one, and what a
//! device that opens a secret checks against the commitment, forward from its slot and back through the previous
//! secrets.

use crate::{
    Error,
    derive::{GenerationKeys, UpperKeys},
    entry::{self, DeviceKind, Entry, Kind, MAX_MEMBERS, Slot, Version},
    hpke_seal,
    pairing::NewDevice,
    recovery::Derived,
};
use rand_core::CryptoRng;

/// One recipient of a new generation's secret: a member's device id, or the code's zeros, its HPKE public key, and the
/// secret it is given: in version 3 `U` for a full device and the code, and `G` for an assistant.
/// Crate-private: a key reaches here only from checked state, a scanned QR code, or the writer's own keys.
#[derive(Clone, Copy)]
pub(crate) struct Recipient {
    pub(crate) label: [u8; 16],
    pub(crate) pk: [u8; 32],
    pub(crate) secret: [u8; 32],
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

/// §6.3: one slot per recipient, in strictly ascending label order, each an HPKE base-mode seal of its secret with the
/// entry's `head` as associated data. Refuses more than 15 members and the code, and a label twice. Draws one 32-byte
/// ephemeral seed per slot, in label order.
pub(crate) fn seal_slots(
    vault_id: &[u8; 16],
    index: u64,
    new_generation: u32,
    head: &[u8],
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
            let sealed = hpke_seal::seal_base(&r.pk, &info, head, &r.secret, rng)?;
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
    PreviousUpperSecretDoesNotOpen,
    /// The `G_g` the previous upper secret gives does not reproduce the commitment of the generation it closes.
    PreviousUpperSecretCommitmentMismatch,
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
    pub(crate) upper: Option<UpperKeys>,
    pub(crate) previous_upper: Option<UpperKeys>,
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

    /// `U` of the generation the entry starts: in version 3, a full device's and the code's. An assistant never holds it.
    pub fn upper(&self) -> Option<&UpperKeys> {
        self.upper.as_ref()
    }

    /// `U_g`, the upper keys of the generation the entry closes, where the entry's version 3 carries them.
    pub fn previous_upper(&self) -> Option<&UpperKeys> {
        self.previous_upper.as_ref()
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
            .field("upper", &self.upper)
            .field("previous_upper", &self.previous_upper)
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

/// §4.2: the upper keys of the generation `entry` closes, from the previous upper secret it carries, sealed under
/// `new_upper`, the upper keys of the generation it starts. Refused unless the `G_g` it gives reproduces `commitment`.
/// **The log's first entry of version 3 carries zeros, since generation `g` has no upper secret:** the caller passes no
/// such entry.
pub(crate) fn open_previous_upper(
    entry: &Entry,
    new_upper: &UpperKeys,
    commitment: Option<&[u8; 32]>,
) -> Result<UpperKeys, SecretRefusal> {
    let sealed = entry.previous_upper_secret.as_ref().ok_or(SecretRefusal::PreviousUpperSecretDoesNotOpen)?;
    let aad = entry.through_previous_secret();
    let secret = entry::open_previous_upper(&new_upper.uprk, new_upper.generation(), &aad, sealed)
        .map_err(|_| SecretRefusal::PreviousUpperSecretDoesNotOpen)?;
    let upper = UpperKeys::derive(&entry.head.vault_id, entry.head.generation, &secret);
    if commitment != Some(&upper.keys.commit) {
        return Err(SecretRefusal::PreviousUpperSecretCommitmentMismatch);
    }
    Ok(upper)
}

/// Whether `entry` carries a previous upper secret to open: a change of version 3, after the first.
pub(crate) fn carries_previous_upper(entry: &Entry) -> bool {
    entry.previous_upper_secret.is_some_and(|sealed| sealed != [0; entry::SEALED_SECRET_LEN])
}

/// §6.2: the name `entry` adds, in the clear, from the keys of the generation it starts.
pub(crate) fn open_name_of(entry: &Entry, new_keys: &GenerationKeys) -> Result<Vec<u8>, SecretRefusal> {
    let sealed = entry.name.as_ref().ok_or(SecretRefusal::NameDoesNotOpen)?;
    let plain = entry::open_name(&new_keys.log_root, &entry.through_previous_secrets(), sealed)
        .map_err(|_| SecretRefusal::NameDoesNotOpen)?;
    Ok(entry::read_name(&plain).map_err(name_refusal)?.to_vec())
}

/// §6.5, §7 step 5: opens the reader's slot and checks it against the entry's commitment; opens the previous secret
/// and checks it against the commitment of the generation it closes (`previous_commitment`, which a change must
/// have); a full device and the code, the previous upper secret too; opens the name and checks it. Returns `None` when
/// the reader holds no secret of the generation the entry starts, such as a device the entry removes. An erase has
/// nothing to open.
///
/// `kind` is the reader's, by the membership after the entry (the code reads as a full device): in version 3 it says
/// whether the slot holds `U` or `G`. **An assistant passes the previous upper secret, which it cannot open: that is no
/// fault of the entry.** A held secret is a `G`, so a reader that holds one and has no slot reaches no upper secret.
pub(crate) fn open_entry_secrets(
    entry: &Entry,
    reader: &Reader,
    kind: DeviceKind,
    previous_commitment: Option<&[u8; 32]>,
) -> Result<Option<EntrySecrets>, SecretRefusal> {
    let head = &entry.head;
    if head.kind == Kind::Erase {
        return Ok(None);
    }
    let new_generation = head.new_generation();
    let (secret, from_slot) = match entry.slots.iter().find(|s| s.label == reader.label) {
        Some(slot) => {
            let aad = head.encode();
            let secret = open_slot(slot, &reader.hpke_secret, &head.vault_id, head.index, new_generation, &aad)
                .map_err(|_| SecretRefusal::SlotDoesNotOpen)?;
            (secret, true)
        }
        None => match &reader.held {
            Some(held) => (held.secret, false),
            None => return Ok(None),
        },
    };
    let upper = (from_slot && head.version == Version::Three && kind == DeviceKind::Full)
        .then(|| UpperKeys::derive(&head.vault_id, new_generation, &secret));
    let new_keys = match &upper {
        Some(upper) => upper.keys.clone(),
        None => GenerationKeys::derive(&head.vault_id, new_generation, &secret),
    };
    if new_keys.commit != head.commitment {
        return Err(SecretRefusal::SlotCommitmentMismatch);
    }

    let previous_keys = match &entry.previous_secret {
        Some(_) => Some(open_previous_keys(entry, &new_keys, previous_commitment)?),
        None => None,
    };
    let previous_upper = match &upper {
        Some(upper) if carries_previous_upper(entry) => Some(open_previous_upper(entry, upper, previous_commitment)?),
        _ => None,
    };
    let name = match &entry.name {
        Some(_) => Some(open_name_of(entry, &new_keys)?),
        None => None,
    };
    Ok(Some(EntrySecrets { new_keys, previous_keys, upper, previous_upper, name }))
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

/// §4.2: walks the upper chain back from upper keys the device holds, down to the first entry of version 3, whose
/// generation is `first`. `commitments[g − 1]` is generation `g`'s. Returns every upper keys below `from`'s, newest first,
/// each checked against its commitment; or why it stopped, and the position in `changes` of the entry that failed, or
/// `changes.len()` where no entry starts the generation.
pub(crate) fn walk_back_upper_at(
    from: &UpperKeys,
    first: u32,
    changes: &[Entry],
    commitments: &[[u8; 32]],
) -> Result<Vec<UpperKeys>, (usize, SecretRefusal)> {
    let mut out: Vec<UpperKeys> = vec![];
    let mut current = from.clone();
    while current.generation() > first {
        let closed = current.generation() - 1;
        let at = changes
            .iter()
            .position(|e| e.head.kind == Kind::Change && e.head.generation == closed && carries_previous_upper(e))
            .ok_or((changes.len(), SecretRefusal::WalkBackEntryMissing))?;
        let commitment = (closed as usize).checked_sub(1).and_then(|i| commitments.get(i));
        current = open_previous_upper(&changes[at], &current, commitment).map_err(|refusal| (at, refusal))?;
        out.push(current.clone());
    }
    Ok(out)
}
