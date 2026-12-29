//! §6.2: a membership-log entry's layout, its hash, the bytes its actor and its code proof sign, and its two sealed
//! parts. This module only encodes and decodes. What may be written, and what a reader checks, is `log`.

use crate::{Error, aead, derive, envelope::hash, ids};

pub const FORMAT_VERSION: u8 = 1;
/// §6.2: the version of the entries that let an assistant in. Version 2 is the shared cart's (`CART.md`).
pub const FORMAT_VERSION_3: u8 = 3;
/// §6.3: at most 15 member devices, so at most 16 slots with the code's.
pub const MAX_MEMBERS: usize = 15;
pub const SEALED_SECRET_LEN: usize = 48;
/// The name's plaintext: its length, then 64 bytes. Sealed it is 16 bytes longer.
pub const NAME_PLAIN_LEN: usize = 65;
pub const SEALED_NAME_LEN: usize = NAME_PLAIN_LEN + aead::TAG_LEN;
pub const NAME_MAX: usize = 64;
/// The label of the code's slot, and the actor field of an entry the code writes.
pub const CODE_ID: [u8; 16] = [0; 16];

const SIGNATURE_LABEL: &[u8] = b"aeyo-vault/1 log";
const PROOF_LABEL: &[u8] = b"aeyo-vault/1 code proof";
const ZEROS_32: [u8; 32] = [0; 32];

/// §6.2: an entry's format version. A vault starts at `One`, and once it writes `Three` every entry after is `Three`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    One,
    Three,
}

impl Version {
    pub fn code(self) -> u8 {
        match self {
            Version::One => FORMAT_VERSION,
            Version::Three => FORMAT_VERSION_3,
        }
    }

    pub(crate) fn from_code(code: u8) -> Option<Version> {
        match code {
            FORMAT_VERSION => Some(Version::One),
            FORMAT_VERSION_3 => Some(Version::Three),
            _ => None,
        }
    }
}

/// §6.2, §6.9: which kind of device a member is. Fixed for a device: another kind is a new device, with new keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceKind {
    /// Every device that is not an assistant: it holds the upper secrets, and writes entries.
    Full,
    /// §6.9: reads and writes batches, and changes nothing about the vault.
    Assistant,
}

impl DeviceKind {
    pub fn code(self) -> u8 {
        match self {
            DeviceKind::Full => 1,
            DeviceKind::Assistant => 2,
        }
    }

    fn from_code(code: u8) -> Option<DeviceKind> {
        match code {
            1 => Some(DeviceKind::Full),
            2 => Some(DeviceKind::Assistant),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Genesis,
    Change,
    Erase,
}

impl Kind {
    pub fn code(self) -> u8 {
        match self {
            Kind::Genesis => 1,
            Kind::Change => 2,
            Kind::Erase => 3,
        }
    }

    fn from_code(code: u8) -> Option<Kind> {
        match code {
            1 => Some(Kind::Genesis),
            2 => Some(Kind::Change),
            3 => Some(Kind::Erase),
            _ => None,
        }
    }
}

/// Who wrote an entry: a device, by its id, or the code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Actor {
    Device([u8; 16]),
    Code,
}

impl Actor {
    fn encode(&self) -> [u8; 17] {
        let mut out = [0u8; 17];
        match self {
            Actor::Device(id) => {
                out[0] = 1;
                out[1..].copy_from_slice(id);
            }
            Actor::Code => out[0] = 2,
        }
        out
    }
}

/// The device a change or a genesis adds. Its id is the one its P-256 key derives (§4.1) and the entry does not carry
/// it, so the struct is made only by `new`, which derives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddedDevice {
    id: [u8; 16],
    /// Carried only by an entry of version 3; a device an entry of version 1 adds is a full device.
    pub kind: DeviceKind,
    /// SEC1 uncompressed.
    pub p256: [u8; 65],
    pub hpke: [u8; 32],
}

impl AddedDevice {
    /// A full device.
    pub fn new(p256: [u8; 65], hpke: [u8; 32]) -> AddedDevice {
        AddedDevice::of_kind(DeviceKind::Full, p256, hpke)
    }

    pub fn of_kind(kind: DeviceKind, p256: [u8; 65], hpke: [u8; 32]) -> AddedDevice {
        AddedDevice { id: ids::device_id(&p256), kind, p256, hpke }
    }

    /// The id the P-256 key derives.
    pub fn id(&self) -> &[u8; 16] {
        &self.id
    }
}

/// One HPKE seal of the new generation's secret to one recipient (§6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    /// The recipient's device id, or zeros for the code.
    pub label: [u8; 16],
    pub enc: [u8; 32],
    pub ciphertext: [u8; 48],
}

/// §6.2: every field from the format version through the removed devices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    pub version: Version,
    pub kind: Kind,
    pub vault_id: [u8; 16],
    pub index: u64,
    pub prev: [u8; 32],
    /// Genesis `1`; a change, the generation it closes; an erase, the current one.
    pub generation: u32,
    pub actor: Actor,
    pub new_code_sign: [u8; 32],
    pub new_code_hpke: [u8; 32],
    pub commitment: [u8; 32],
    pub added: Option<AddedDevice>,
    /// In strictly ascending bytewise order. At most 255 can be encoded; a vault has at most 15 members.
    pub removed: Vec<[u8; 16]>,
}

impl Head {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.version.code(), self.kind.code()];
        out.extend_from_slice(&self.vault_id);
        out.extend_from_slice(&self.index.to_be_bytes());
        out.extend_from_slice(&self.prev);
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.extend_from_slice(&self.actor.encode());
        out.extend_from_slice(&self.new_code_sign);
        out.extend_from_slice(&self.new_code_hpke);
        out.extend_from_slice(&self.commitment);
        match &self.added {
            None => out.push(0),
            Some(a) => {
                out.push(1);
                if self.version == Version::Three {
                    out.push(a.kind.code());
                }
                out.extend_from_slice(&a.p256);
                out.extend_from_slice(&a.hpke);
            }
        }
        out.push(u8::try_from(self.removed.len()).expect("a head removes at most 255 devices"));
        for id in &self.removed {
            out.extend_from_slice(id);
        }
        out
    }

    /// §6.2: a change replaces the code's keys when it carries either of the two.
    pub fn sets_code_keys(&self) -> bool {
        self.new_code_sign != ZEROS_32 || self.new_code_hpke != ZEROS_32
    }

    /// The generation the entry starts: `1` for genesis, `g + 1` for a change that closes `g`, and `g` for an erase.
    pub fn new_generation(&self) -> u32 {
        match self.kind {
            Kind::Genesis => 1,
            Kind::Change => self.generation.saturating_add(1),
            Kind::Erase => self.generation,
        }
    }
}

/// An entry, field by field. `encode` and `parse` are inverse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub head: Head,
    pub slots: Vec<Slot>,
    /// Change only: `G_g` sealed, with its tag.
    pub previous_secret: Option<[u8; SEALED_SECRET_LEN]>,
    /// A change of version 3 only: `U_g` sealed, with its tag; zeros in the log's first entry of version 3.
    pub previous_upper_secret: Option<[u8; SEALED_SECRET_LEN]>,
    /// When the head adds a device: its name, sealed, with its tag.
    pub name: Option<[u8; SEALED_NAME_LEN]>,
    /// A change that sets code keys: Ed25519 by the new R.
    pub code_proof: Option<[u8; 64]>,
    pub signature: [u8; 64],
}

/// Why bytes are not an entry's layout (§6.2). A version or kind this build does not know is its own case: a
/// member does not call that broken (§6.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    UnknownVersion,
    UnknownKind,
    Truncated,
    TrailingBytes,
    /// The actor byte is neither `1` nor `2`.
    ActorUnknown,
    /// The code's actor field carries an id that is not zeros.
    CodeActorIdNotZero,
    /// The added count is neither `0` nor `1`.
    AddedCountInvalid,
    /// An entry of version 3 adds a device whose kind byte is neither `1` nor `2`.
    AddedKindInvalid,
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Cursor<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], ParseError> {
        let end = self.pos.checked_add(n).filter(|&e| e <= self.bytes.len()).ok_or(ParseError::Truncated)?;
        let out = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], ParseError> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }

    fn u8(&mut self) -> Result<u8, ParseError> {
        Ok(self.take(1)?[0])
    }
}

impl Entry {
    pub fn parse(bytes: &[u8]) -> Result<Entry, ParseError> {
        let mut c = Cursor { bytes, pos: 0 };
        let version = Version::from_code(c.u8()?).ok_or(ParseError::UnknownVersion)?;
        let kind = Kind::from_code(c.u8()?).ok_or(ParseError::UnknownKind)?;
        let vault_id = c.array()?;
        let index = u64::from_be_bytes(c.array()?);
        let prev = c.array()?;
        let generation = u32::from_be_bytes(c.array()?);
        let actor = match (c.u8()?, c.array::<16>()?) {
            (1, id) => Actor::Device(id),
            (2, id) if id == CODE_ID => Actor::Code,
            (2, _) => return Err(ParseError::CodeActorIdNotZero),
            _ => return Err(ParseError::ActorUnknown),
        };
        let new_code_sign = c.array()?;
        let new_code_hpke = c.array()?;
        let commitment = c.array()?;
        let added = match c.u8()? {
            0 => None,
            1 => {
                let kind = match version {
                    Version::One => DeviceKind::Full,
                    Version::Three => DeviceKind::from_code(c.u8()?).ok_or(ParseError::AddedKindInvalid)?,
                };
                Some(AddedDevice::of_kind(kind, c.array()?, c.array()?))
            }
            _ => return Err(ParseError::AddedCountInvalid),
        };
        let removed_count = c.u8()?;
        let removed = (0..removed_count).map(|_| c.array()).collect::<Result<Vec<_>, _>>()?;
        let head = Head {
            version,
            kind,
            vault_id,
            index,
            prev,
            generation,
            actor,
            new_code_sign,
            new_code_hpke,
            commitment,
            added,
            removed,
        };

        let slot_count = c.u8()?;
        let slots = (0..slot_count)
            .map(|_| Ok(Slot { label: c.array()?, enc: c.array()?, ciphertext: c.array()? }))
            .collect::<Result<Vec<_>, ParseError>>()?;
        let previous_secret = if kind == Kind::Change { Some(c.array()?) } else { None };
        let previous_upper_secret =
            if kind == Kind::Change && version == Version::Three { Some(c.array()?) } else { None };
        let name = if head.added.is_some() { Some(c.array()?) } else { None };
        let code_proof = if kind == Kind::Change && head.sets_code_keys() { Some(c.array()?) } else { None };
        let signature = c.array()?;
        if c.pos != bytes.len() {
            return Err(ParseError::TrailingBytes);
        }
        Ok(Entry { head, slots, previous_secret, previous_upper_secret, name, code_proof, signature })
    }

    /// The head, the slot count and the slots: the associated data of the previous secret.
    pub fn through_slots(&self) -> Vec<u8> {
        let mut out = self.head.encode();
        out.push(u8::try_from(self.slots.len()).expect("an entry has at most 16 slots"));
        for s in &self.slots {
            out.extend_from_slice(&s.label);
            out.extend_from_slice(&s.enc);
            out.extend_from_slice(&s.ciphertext);
        }
        out
    }

    /// Through the previous secret: the associated data of the previous upper secret, and, in version 1, of the name.
    pub fn through_previous_secret(&self) -> Vec<u8> {
        let mut out = self.through_slots();
        out.extend(self.previous_secret.iter().flatten());
        out
    }

    /// Through both previous secrets: the associated data of the name.
    pub fn through_previous_secrets(&self) -> Vec<u8> {
        let mut out = self.through_previous_secret();
        out.extend(self.previous_upper_secret.iter().flatten());
        out
    }

    /// Through the name: every byte above the code proof.
    pub fn through_name(&self) -> Vec<u8> {
        let mut out = self.through_previous_secrets();
        out.extend(self.name.iter().flatten());
        out
    }

    /// Through the code proof: every byte above the signature.
    pub fn through_proof(&self) -> Vec<u8> {
        let mut out = self.through_name();
        out.extend(self.code_proof.iter().flatten());
        out
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.through_proof();
        out.extend_from_slice(&self.signature);
        out
    }

    /// `H` of the entry's full bytes: what the next entry's `prev` names.
    pub fn hash(&self) -> [u8; 32] {
        hash(&self.encode())
    }

    /// What the new code key signs: `"aeyo-vault/1 code proof" ‖` every byte above the proof.
    pub fn proof_message(&self) -> Vec<u8> {
        [PROOF_LABEL, &self.through_name()].concat()
    }

    /// What the actor signs: `"aeyo-vault/1 log" ‖` every byte above the signature.
    pub fn signed_message(&self) -> Vec<u8> {
        [SIGNATURE_LABEL, &self.through_proof()].concat()
    }
}

/// §6.2: the key of the sealed previous secret, from `log_root` of the generation the entry starts.
pub(crate) fn previous_secret_key(log_root: &[u8; 32]) -> [u8; 32] {
    derive::expand32(log_root, b"aeyo-vault/1 log previous secret")
}

/// §6.2: the key of the sealed previous upper secret, from `UPRK` of the generation the entry starts, `g + 1`.
pub(crate) fn previous_upper_key(uprk: &[u8; 32], new_generation: u32) -> [u8; 32] {
    derive::expand32(uprk, &derive::labelled(b"aeyo-vault/1 log previous upper secret", new_generation))
}

/// Seals `U_g`: ChaCha20-Poly1305, the zero nonce, `aad` every byte before it (`Entry::through_previous_secret`).
pub(crate) fn seal_previous_upper(
    uprk: &[u8; 32],
    new_generation: u32,
    aad: &[u8],
    secret: &[u8; 32],
) -> [u8; SEALED_SECRET_LEN] {
    let key = previous_upper_key(uprk, new_generation);
    aead::seal(&key, &aead::ZERO_NONCE, aad, secret).try_into().expect("32 + 16 bytes")
}

pub(crate) fn open_previous_upper(
    uprk: &[u8; 32],
    new_generation: u32,
    aad: &[u8],
    sealed: &[u8; SEALED_SECRET_LEN],
) -> Result<[u8; 32], Error> {
    let plain = aead::open(&previous_upper_key(uprk, new_generation), &aead::ZERO_NONCE, aad, sealed)?;
    Ok(plain.try_into().expect("48 − 16 bytes"))
}

/// §6.2: the key of the sealed name.
pub(crate) fn name_key(log_root: &[u8; 32]) -> [u8; 32] {
    derive::expand32(log_root, b"aeyo-vault/1 log name")
}

/// Seals `G_g`: ChaCha20-Poly1305, the zero nonce, `aad` every byte before it (`Entry::through_slots`).
pub(crate) fn seal_previous_secret(log_root: &[u8; 32], aad: &[u8], secret: &[u8; 32]) -> [u8; SEALED_SECRET_LEN] {
    aead::seal(&previous_secret_key(log_root), &aead::ZERO_NONCE, aad, secret).try_into().expect("32 + 16 bytes")
}

pub(crate) fn open_previous_secret(
    log_root: &[u8; 32],
    aad: &[u8],
    sealed: &[u8; SEALED_SECRET_LEN],
) -> Result<[u8; 32], Error> {
    let plain = aead::open(&previous_secret_key(log_root), &aead::ZERO_NONCE, aad, sealed)?;
    Ok(plain.try_into().expect("48 − 16 bytes"))
}

/// §6.2, §7: a device name of 1 to `max` bytes of UTF-8 with no zero byte.
pub fn check_name_bytes(name: &[u8], max: usize) -> Result<(), Error> {
    if name.is_empty() || name.len() > max {
        return Err(Error::NameLength);
    }
    if core::str::from_utf8(name).is_err() {
        return Err(Error::NameNotUtf8);
    }
    if name.contains(&0) {
        return Err(Error::NameHasZeroByte);
    }
    Ok(())
}

/// A name's 65 plaintext bytes: its length, then the name padded with zero bytes to 64.
pub fn name_plaintext(name: &[u8]) -> Result<[u8; NAME_PLAIN_LEN], Error> {
    check_name_bytes(name, NAME_MAX)?;
    let mut out = [0u8; NAME_PLAIN_LEN];
    out[0] = name.len() as u8;
    out[1..1 + name.len()].copy_from_slice(name);
    Ok(out)
}

/// Reads a name's plaintext: the length is 1 to 64, the name is UTF-8 with no zero byte, and what follows is zeros.
pub fn read_name(plain: &[u8; NAME_PLAIN_LEN]) -> Result<&[u8], Error> {
    let len = usize::from(plain[0]);
    if len > NAME_MAX {
        return Err(Error::NameLength);
    }
    let name = &plain[1..1 + len];
    check_name_bytes(name, NAME_MAX)?;
    if plain[1 + len..].iter().any(|&b| b != 0) {
        return Err(Error::NamePaddingNotZero);
    }
    Ok(name)
}

pub(crate) fn seal_name(log_root: &[u8; 32], aad: &[u8], name: &[u8]) -> Result<[u8; SEALED_NAME_LEN], Error> {
    let plain = name_plaintext(name)?;
    Ok(aead::seal(&name_key(log_root), &aead::ZERO_NONCE, aad, &plain).try_into().expect("65 + 16 bytes"))
}

pub(crate) fn open_name(
    log_root: &[u8; 32],
    aad: &[u8],
    sealed: &[u8; SEALED_NAME_LEN],
) -> Result<[u8; NAME_PLAIN_LEN], Error> {
    let plain = aead::open(&name_key(log_root), &aead::ZERO_NONCE, aad, sealed)?;
    Ok(plain.try_into().expect("81 − 16 bytes"))
}
