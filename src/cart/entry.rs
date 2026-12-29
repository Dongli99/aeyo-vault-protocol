//! §6.2: a membership-log entry of format 2, of version 2 or version 3, its layout, its hash, and the bytes its actor and its proof sign. This
//! module only encodes, decodes and verifies under a key given: what may be written, and what a reader accepts of a
//! log, is the log's. The parser refuses what is malformed for every reader, and nothing that needs the log's state:
//! the seats, the caps, who the actor may be.

use crate::{
    Error,
    cart::{
        cursor::Cursor,
        keys::{InviteKeys, MemberKeys},
    },
    eddsa,
    envelope::hash,
};

/// One HPKE seal of the new generation's secret to one recipient (§6.3), in format 1's layout.
pub use crate::entry::Slot;

pub const FORMAT_VERSION: u8 = 2;
/// §6.1: the version of every entry from a log's first yes on. Its head has one field more, the answer.
pub const FORMAT_VERSION_3: u8 = 3;
pub const SEALED_SECRET_LEN: usize = 48;

const SIGNATURE_LABEL: &[u8] = b"aeyo-cart/2 log";
const MEMBER_PROOF_LABEL: &[u8] = b"aeyo-cart/2 member proof";
const KEY_PROOF_LABEL: &[u8] = b"aeyo-cart/2 key proof";
const ZEROS_32: [u8; 32] = [0; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Genesis,
    Invite,
    Join,
    Rotate,
    Leave,
    Remove,
    Rekey,
    /// A membership's own answer on assistants. Version 3 alone has it.
    Answer,
}

impl Kind {
    pub fn code(self) -> u8 {
        match self {
            Kind::Genesis => 1,
            Kind::Invite => 2,
            Kind::Join => 3,
            Kind::Rotate => 4,
            Kind::Leave => 5,
            Kind::Remove => 6,
            Kind::Rekey => 7,
            Kind::Answer => 8,
        }
    }

    /// The kind `code` names in an entry of `version3` or not: an answer is version 3's alone, so in version 2 its code
    /// is one the version does not know.
    fn from_code(code: u8, version3: bool) -> Option<Kind> {
        use Kind::{Answer, Genesis, Invite, Join, Leave, Rekey, Remove, Rotate};
        [Genesis, Invite, Join, Rotate, Leave, Remove, Rekey, Answer]
            .into_iter()
            .find(|k| k.code() == code && (version3 || *k != Answer))
    }
}

/// §6.2's answer field, which version 3 alone has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// `0`: none, and every entry of version 3 of a kind that carries no yes.
    No,
    /// `1`: a yes, with the membership's assistants' keys (§4.3).
    Yes(Keys),
}

/// Who wrote an entry: a membership, or, in a join only, an invite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Actor {
    Member([u8; 16]),
    Invite([u8; 16]),
}

impl Actor {
    fn encode(&self) -> [u8; 17] {
        let (code, id) = match self {
            Actor::Member(id) => (1, id),
            Actor::Invite(id) => (2, id),
        };
        let mut out = [0u8; 17];
        out[0] = code;
        out[1..].copy_from_slice(id);
        out
    }
}

/// A membership's two public keys: an added member's, or a re-key's successors. No id is carried (§4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keys {
    pub signing: [u8; 32],
    pub hpke: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InviteKind {
    Link,
    Qr,
    Crossover,
}

impl InviteKind {
    pub fn code(self) -> u8 {
        match self {
            InviteKind::Link => 1,
            InviteKind::Qr => 2,
            InviteKind::Crossover => 3,
        }
    }

    fn from_code(code: u8) -> Option<InviteKind> {
        [InviteKind::Link, InviteKind::Qr, InviteKind::Crossover].into_iter().find(|k| k.code() == code)
    }
}

/// The invite an invite entry adds. No id is carried (§4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Invite {
    pub kind: InviteKind,
    /// Milliseconds.
    pub not_after: u64,
    pub uses: u8,
    pub signing: [u8; 32],
    pub hpke: [u8; 32],
    /// The batch hash of the snapshot's last part; zeros for a crossover.
    pub snapshot: [u8; 32],
}

/// §6.2: every field from the format version through the removed invites.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    pub kind: Kind,
    pub vault_id: [u8; 16],
    pub index: u64,
    pub prev: [u8; 32],
    /// Genesis `1`; else the current generation, which the entry closes.
    pub generation: u32,
    pub actor: Actor,
    pub floor: u64,
    pub commitment: [u8; 32],
    pub added_member: Option<Keys>,
    pub added_invite: Option<Invite>,
    pub new_keys: Option<Keys>,
    /// The answer field, and so the version: `None` in an entry of version 2, which has no field.
    pub answer: Option<Answer>,
    /// Strictly ascending. At most 255 can be encoded.
    pub removed_members: Vec<[u8; 16]>,
    /// Strictly ascending. At most 255 can be encoded.
    pub removed_invites: Vec<[u8; 16]>,
}

fn push_keys(out: &mut Vec<u8>, keys: &Option<Keys>) {
    out.push(u8::from(keys.is_some()));
    if let Some(k) = keys {
        out.extend_from_slice(&k.signing);
        out.extend_from_slice(&k.hpke);
    }
}

fn push_ids(out: &mut Vec<u8>, ids: &[[u8; 16]]) {
    out.push(u8::try_from(ids.len()).expect("a head removes at most 255 of a kind"));
    for id in ids {
        out.extend_from_slice(id);
    }
}

impl Head {
    /// The entry's format version: 3 where it has an answer field.
    pub fn version(&self) -> u8 {
        if self.answer.is_some() { FORMAT_VERSION_3 } else { FORMAT_VERSION }
    }

    /// The assistants' keys its yes lists.
    pub fn yes(&self) -> Option<&Keys> {
        match &self.answer {
            Some(Answer::Yes(keys)) => Some(keys),
            _ => None,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.version(), self.kind.code()];
        out.extend_from_slice(&self.vault_id);
        out.extend_from_slice(&self.index.to_be_bytes());
        out.extend_from_slice(&self.prev);
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.extend_from_slice(&self.actor.encode());
        out.extend_from_slice(&self.floor.to_be_bytes());
        out.extend_from_slice(&self.commitment);
        push_keys(&mut out, &self.added_member);
        out.push(u8::from(self.added_invite.is_some()));
        if let Some(i) = &self.added_invite {
            out.push(i.kind.code());
            out.extend_from_slice(&i.not_after.to_be_bytes());
            out.push(i.uses);
            out.extend_from_slice(&i.signing);
            out.extend_from_slice(&i.hpke);
            out.extend_from_slice(&i.snapshot);
        }
        push_keys(&mut out, &self.new_keys);
        match &self.answer {
            None => {}
            Some(Answer::No) => out.push(0),
            Some(Answer::Yes(keys)) => push_keys(&mut out, &Some(*keys)),
        }
        push_ids(&mut out, &self.removed_members);
        push_ids(&mut out, &self.removed_invites);
        out
    }
}

/// An entry, field by field. `encode` and `parse` are inverse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub head: Head,
    /// One per seat after the entry; none in an erase.
    pub slots: Vec<Slot>,
    /// `G_g` sealed, with its tag, in every entry that starts a generation but genesis.
    pub previous_secret: Option<[u8; SEALED_SECRET_LEN]>,
    /// A join's and a re-key's.
    pub proof: Option<[u8; 64]>,
    pub signature: [u8; 64],
}

/// Reads a count that the entry's kind fixes at 0 or 1.
fn one_or_none(c: &mut Cursor, expected: bool, refusal: Error) -> Result<bool, Error> {
    if c.u8()? != u8::from(expected) {
        return Err(refusal);
    }
    Ok(expected)
}

fn read_keys(c: &mut Cursor) -> Result<Keys, Error> {
    Ok(Keys { signing: c.array()?, hpke: c.array()? })
}

/// Reads `count` ids, which must ascend strictly.
fn read_ids(c: &mut Cursor, count: u8) -> Result<Vec<[u8; 16]>, Error> {
    let ids = (0..count).map(|_| c.array()).collect::<Result<Vec<[u8; 16]>, _>>()?;
    if ids.windows(2).any(|w| w[0] >= w[1]) {
        return Err(Error::EntryRemovedOrder);
    }
    Ok(ids)
}

/// §6.2: a yes is allowed in a genesis, a join, an answer and a re-key, and the field is `0` in every other kind.
fn read_answer(c: &mut Cursor, kind: Kind) -> Result<Answer, Error> {
    match c.u8()? {
        0 => Ok(Answer::No),
        1 if matches!(kind, Kind::Genesis | Kind::Join | Kind::Answer | Kind::Rekey) => Ok(Answer::Yes(read_keys(c)?)),
        1 => Err(Error::EntryFieldNotZero),
        _ => Err(Error::EntryAnswerUnknown),
    }
}

fn read_invite(c: &mut Cursor) -> Result<Invite, Error> {
    let kind = InviteKind::from_code(c.u8()?).ok_or(Error::EntryInviteKind)?;
    let not_after = c.u64()?;
    let uses = c.u8()?;
    if uses == 0 {
        return Err(Error::EntryInviteUses);
    }
    let invite = Invite { kind, not_after, uses, signing: c.array()?, hpke: c.array()?, snapshot: c.array()? };
    if kind == InviteKind::Crossover && invite.snapshot != ZEROS_32 {
        return Err(Error::EntryFieldNotZero);
    }
    Ok(invite)
}

impl Entry {
    /// Refuses, for every reader, a version or kind this build does not know, a count or an actor the kind does not
    /// allow, a field that must be zero and is not, ids or labels not strictly ascending, and bytes missing or left
    /// over (§6.2).
    pub fn parse(bytes: &[u8]) -> Result<Entry, Error> {
        let mut c = Cursor::new(bytes, Error::EntryTruncated);
        let version3 = match c.u8()? {
            FORMAT_VERSION => false,
            FORMAT_VERSION_3 => true,
            _ => return Err(Error::EntryUnknownVersion),
        };
        let kind = Kind::from_code(c.u8()?, version3).ok_or(Error::EntryUnknownKind)?;
        let (vault_id, index, prev, generation) = (c.array()?, c.u64()?, c.array()?, c.u32()?);
        let actor = match (c.u8()?, c.array()?) {
            (1, id) => Actor::Member(id),
            (2, id) => Actor::Invite(id),
            _ => return Err(Error::EntryActorUnknown),
        };
        if matches!(actor, Actor::Invite(_)) != (kind == Kind::Join) {
            return Err(Error::EntryActorNotAllowed);
        }
        let floor = c.u64()?;
        let commitment = c.array()?;
        let zero_floor = matches!(kind, Kind::Genesis | Kind::Rotate | Kind::Leave | Kind::Remove | Kind::Answer);
        if zero_floor && floor != 0 || kind == Kind::Genesis && (index != 0 || prev != ZEROS_32) {
            return Err(Error::EntryFieldNotZero);
        }
        if kind == Kind::Genesis && generation != 1 {
            return Err(Error::EntryGenesisGeneration);
        }

        let has_member = matches!(kind, Kind::Genesis | Kind::Join);
        let added_member =
            one_or_none(&mut c, has_member, Error::EntryAddedMemberCount)?.then(|| read_keys(&mut c)).transpose()?;
        let added_invite = one_or_none(&mut c, kind == Kind::Invite, Error::EntryAddedInviteCount)?
            .then(|| read_invite(&mut c))
            .transpose()?;
        let new_keys = one_or_none(&mut c, kind == Kind::Rekey, Error::EntryNewKeyCount)?
            .then(|| read_keys(&mut c))
            .transpose()?;
        let answer = if version3 { Some(read_answer(&mut c, kind)?) } else { None };

        let count = c.u8()?;
        let allowed = match kind {
            Kind::Leave => count == 1,
            Kind::Remove => count >= 1,
            _ => count == 0,
        };
        if !allowed {
            return Err(Error::EntryRemovedMemberCount);
        }
        let removed_members = read_ids(&mut c, count)?;
        let count = c.u8()?;
        let allowed = match kind {
            Kind::Genesis | Kind::Invite | Kind::Answer => count == 0,
            Kind::Join => count <= 1,
            _ => true,
        };
        if !allowed {
            return Err(Error::EntryRemovedInviteCount);
        }
        let removed_invites = read_ids(&mut c, count)?;

        let count = c.u8()?;
        // A leave with no slot is the erase: the only entry that seats nobody.
        let erase = kind == Kind::Leave && count == 0;
        let allowed = match kind {
            // One seat, and where it says yes the cart is open, so its assistants have the other slot (§6.3).
            Kind::Genesis => count == 1 + u8::from(matches!(answer, Some(Answer::Yes(_)))),
            Kind::Leave => true,
            _ => count >= 1,
        };
        if !allowed {
            return Err(Error::EntrySlotCount);
        }
        if erase && commitment != ZEROS_32 {
            return Err(Error::EntryFieldNotZero);
        }
        let slots = (0..count)
            .map(|_| Ok(Slot { label: c.array()?, enc: c.array()?, ciphertext: c.array()? }))
            .collect::<Result<Vec<_>, Error>>()?;
        if slots.windows(2).any(|w| w[0].label >= w[1].label) {
            return Err(Error::EntrySlotOrder);
        }
        let previous_secret = if kind != Kind::Genesis && !erase { Some(c.array()?) } else { None };
        let proof = if matches!(kind, Kind::Join | Kind::Rekey) { Some(c.array()?) } else { None };
        let signature = c.array()?;
        if !c.rest.is_empty() {
            return Err(Error::EntryTrailingBytes);
        }

        let head = Head {
            kind,
            vault_id,
            index,
            prev,
            generation,
            actor,
            floor,
            commitment,
            added_member,
            added_invite,
            new_keys,
            answer,
            removed_members,
            removed_invites,
        };
        Ok(Entry { head, slots, previous_secret, proof, signature })
    }

    /// The last membership's leave (§7.8): the one entry with no slot.
    pub fn is_erase(&self) -> bool {
        self.head.kind == Kind::Leave && self.slots.is_empty()
    }

    /// The generation the entry starts: `1` for genesis, `g + 1` for an entry that closes `g`, and `g` for the erase.
    pub fn new_generation(&self) -> u32 {
        match self.head.kind {
            Kind::Genesis => 1,
            _ if self.is_erase() => self.head.generation,
            _ => self.head.generation.saturating_add(1),
        }
    }

    /// The head, the slot count and the slots: the associated data of the previous secret.
    pub fn through_slots(&self) -> Vec<u8> {
        let mut out = self.head.encode();
        out.push(u8::try_from(self.slots.len()).expect("an entry has at most 255 slots"));
        for s in &self.slots {
            out.extend_from_slice(&s.label);
            out.extend_from_slice(&s.enc);
            out.extend_from_slice(&s.ciphertext);
        }
        out
    }

    /// Through the previous secret: every byte above the proof.
    fn through_previous_secret(&self) -> Vec<u8> {
        let mut out = self.through_slots();
        out.extend(self.previous_secret.iter().flatten());
        out
    }

    /// Through the proof: every byte above the signature.
    fn through_proof(&self) -> Vec<u8> {
        let mut out = self.through_previous_secret();
        out.extend(self.proof.iter().flatten());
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

    /// What a join's or a re-key's proof signs: its label, then every byte above the proof. `None` for the other kinds.
    pub fn proof_message(&self) -> Option<Vec<u8>> {
        let label = match self.head.kind {
            Kind::Join => MEMBER_PROOF_LABEL,
            Kind::Rekey => KEY_PROOF_LABEL,
            _ => return None,
        };
        Some([label, &self.through_previous_secret()].concat())
    }

    /// What the actor signs: `"aeyo-cart/2 log" ‖` every byte above the signature.
    pub fn signed_message(&self) -> Vec<u8> {
        [SIGNATURE_LABEL, &self.through_proof()].concat()
    }

    /// The actor's signature, under `key`: a membership's current key, the invite's in a join, and in genesis the key it
    /// adds.
    pub fn verify_signature(&self, key: &[u8; 32]) -> Result<(), Error> {
        eddsa::verify(key, &self.signed_message(), &self.signature).map_err(|_| Error::EntrySignatureInvalid)
    }

    /// A join's proof under the key it adds, and a re-key's under its new key: the entry carries the key. The other kinds
    /// carry no proof.
    pub fn verify_proof(&self) -> Result<(), Error> {
        let Some(message) = self.proof_message() else {
            return Ok(());
        };
        let keys = match self.head.kind {
            Kind::Join => &self.head.added_member,
            _ => &self.head.new_keys,
        };
        let (Some(keys), Some(proof)) = (keys, &self.proof) else {
            return Err(Error::EntryProofInvalid);
        };
        eddsa::verify(&keys.signing, &message, proof).map_err(|_| Error::EntryProofInvalid)
    }

    /// Signs the proof with the added member's key, or a re-key's new key. Before the signature, which covers it.
    pub(crate) fn prove(&mut self, keys: &MemberKeys) {
        if let Some(message) = self.proof_message() {
            self.proof = Some(eddsa::sign(&keys.0.sign_seed, &message));
        }
    }

    /// Signs the entry as a membership.
    pub(crate) fn sign_member(&mut self, keys: &MemberKeys) {
        self.signature = eddsa::sign(&keys.0.sign_seed, &self.signed_message());
    }

    /// Signs a join as the invite.
    pub(crate) fn sign_invite(&mut self, keys: &InviteKeys) {
        self.signature = eddsa::sign(&keys.0.sign_seed, &self.signed_message());
    }
}
