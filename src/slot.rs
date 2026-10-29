//! §6.3: slots, and §4.2's commitment: sealing a generation's secret to each recipient, opening one, and what a
//! device that opens a secret checks against the commitment, forward from its slot and back through the previous
//! secrets.

use crate::{
    Error,
    derive::GenerationKeys,
    entry::{self, Entry, Kind, MAX_MEMBERS, Slot},
    hpke_seal,
};

/// One recipient of a new generation's secret: a member's device id, or the code's zeros; its HPKE public key; and
/// the 32 random bytes the writer draws for this slot's ephemeral key.
#[derive(Clone, Copy, Debug)]
pub struct Recipient {
    pub label: [u8; 16],
    pub pk: [u8; 32],
    pub ikm_e: [u8; 32],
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
/// entry's `head` as associated data. Refuses more than 15 members and the code, and a label twice.
pub fn seal_slots(
    vault_id: &[u8; 16],
    index: u64,
    new_generation: u32,
    head: &[u8],
    secret: &[u8; 32],
    recipients: &[Recipient],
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
            let sealed = hpke_seal::seal_base(&r.pk, &info, head, secret, &r.ikm_e)?;
            Ok(Slot {
                label: r.label,
                enc: sealed.enc,
                ciphertext: sealed.ciphertext.try_into().expect("32 + 16 bytes"),
            })
        })
        .collect()
}

/// Opens a slot with its recipient's HPKE secret key. The caller checks the commitment.
pub fn open_slot(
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

/// §4.2: whether `secret` is the generation's, by its commitment.
pub fn commits(vault_id: &[u8; 16], generation: u32, secret: &[u8; 32], commitment: &[u8; 32]) -> bool {
    GenerationKeys::derive(vault_id, generation, secret).commit == *commitment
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
/// or zeros for the code (whose key is RH). `held` is the secret of the generation the entry starts, where the
/// reader already holds it, such as the device that wrote the entry.
#[derive(Clone, Copy, Debug)]
pub struct Reader {
    pub label: [u8; 16],
    pub hpke_secret: [u8; 32],
    pub held: Option<[u8; 32]>,
}

/// What opening an entry gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntrySecrets {
    /// The secret of the generation the entry starts.
    pub new_secret: [u8; 32],
    /// `G_g`, in a change.
    pub previous_secret: Option<[u8; 32]>,
    /// The added device's name, in the clear.
    pub name: Option<Vec<u8>>,
}

fn name_refusal(e: Error) -> SecretRefusal {
    match e {
        Error::NameLength => SecretRefusal::NameLength,
        Error::NameNotUtf8 => SecretRefusal::NameNotUtf8,
        Error::NameHasZeroByte => SecretRefusal::NameHasZeroByte,
        _ => SecretRefusal::NamePaddingNotZero,
    }
}

/// §6.5, §7 step 5: opens the reader's slot and checks it against the entry's commitment; opens the previous secret
/// and, where the generation it closes has a commitment (`previous_commitment`), checks it; opens the name and checks
/// it. Returns `None` when the reader holds no secret of the generation the entry starts, such as a device the entry
/// removes. An erase has nothing to open.
pub fn open_entry_secrets(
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
        None => match reader.held {
            Some(held) => held,
            None => return Ok(None),
        },
    };
    if !commits(&head.vault_id, new_generation, &secret, &head.commitment) {
        return Err(SecretRefusal::SlotCommitmentMismatch);
    }
    let log_root = GenerationKeys::derive(&head.vault_id, new_generation, &secret).log_root;

    let previous_secret = match &entry.previous_secret {
        Some(sealed) => {
            let g = entry::open_previous_secret(&log_root, &entry.through_slots(), sealed)
                .map_err(|_| SecretRefusal::PreviousSecretDoesNotOpen)?;
            if let Some(commitment) = previous_commitment
                && !commits(&head.vault_id, head.generation, &g, commitment)
            {
                return Err(SecretRefusal::PreviousSecretCommitmentMismatch);
            }
            Some(g)
        }
        None => None,
    };
    let name = match &entry.name {
        Some(sealed) => {
            let plain = entry::open_name(&log_root, &entry.through_previous_secret(), sealed)
                .map_err(|_| SecretRefusal::NameDoesNotOpen)?;
            Some(entry::read_name(&plain).map_err(name_refusal)?.to_vec())
        }
        None => None,
    };
    Ok(Some(EntrySecrets { new_secret: secret, previous_secret, name }))
}

/// §4.2: walks back from a secret the device holds. `changes` are the log's change entries, in any order;
/// `commitments[g − 1]` is generation `g`'s. Returns `(g, G_g)` for every generation below `from_generation`,
/// newest first, each checked against its commitment.
pub fn walk_back(
    vault_id: &[u8; 16],
    from_generation: u32,
    from_secret: &[u8; 32],
    changes: &[Entry],
    commitments: &[[u8; 32]],
) -> Result<Vec<(u32, [u8; 32])>, SecretRefusal> {
    let commitment_of = |g: u32| (g as usize).checked_sub(1).and_then(|i| commitments.get(i));
    match commitment_of(from_generation) {
        Some(c) if commits(vault_id, from_generation, from_secret, c) => {}
        _ => return Err(SecretRefusal::SlotCommitmentMismatch),
    }
    let mut out = vec![];
    let (mut generation, mut secret) = (from_generation, *from_secret);
    while generation > 1 {
        let entry = changes
            .iter()
            .find(|e| e.head.kind == Kind::Change && e.head.generation == generation - 1)
            .ok_or(SecretRefusal::WalkBackEntryMissing)?;
        let sealed = entry.previous_secret.as_ref().ok_or(SecretRefusal::PreviousSecretDoesNotOpen)?;
        let log_root = GenerationKeys::derive(vault_id, generation, &secret).log_root;
        let previous = entry::open_previous_secret(&log_root, &entry.through_slots(), sealed)
            .map_err(|_| SecretRefusal::PreviousSecretDoesNotOpen)?;
        generation -= 1;
        match commitment_of(generation) {
            Some(c) if commits(vault_id, generation, &previous, c) => {}
            _ => return Err(SecretRefusal::PreviousSecretCommitmentMismatch),
        }
        out.push((generation, previous));
        secret = previous;
    }
    Ok(out)
}
