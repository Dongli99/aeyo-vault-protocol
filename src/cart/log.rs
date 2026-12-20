//! §6: a cart vault's membership log as state. One pure fold over the entries gives the head, the generation and each
//! generation's commitment, every membership and invite the log ever listed, whether the vault's opening is still on,
//! and whether the log is erased. The service's verdict on an entry (§6.4) and a member's (§6.5) are the same checks
//! against that state: the service adds what only its clock and its store can tell, a member the secrets it holds.
//! `open_log` is the fold with what its reader opens.

use crate::{
    Error,
    cart::{
        derive::GenerationKeys,
        entry::{Actor, Entry, FORMAT_VERSION, Head, InviteKind, Keys, Kind},
        ids,
        keys::{InviteKeys, MemberKeys},
        slot::{self, EntrySecrets, Reader, SecretRefusal},
    },
    eddsa,
    envelope::hash,
    keys::check_x25519_public,
};
use std::collections::BTreeMap;

pub use crate::log::Moved;

/// §10.1: memberships plus seated invites, expired ones included. The service's cap.
pub const MAX_SEATS: usize = 32;
/// §10.1: the longest entry, in bytes. The service's cap.
pub const MAX_ENTRY_LEN: usize = 4096;
/// §6.4: how long a link lives at most, in milliseconds.
pub const LINK_LIFETIME_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// §6.4: how long a QR code lives at most.
pub const QR_LIFETIME_MS: u64 = 10 * 60 * 1000;
/// §6.4: what the service allows a writer's attested time to run ahead of its own.
pub const LIFETIME_SKEW_MS: u64 = 60 * 1000;

/// Two keys a membership has had, and since when.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Term {
    pub signing: [u8; 32],
    pub hpke: [u8; 32],
    /// The index of the entry that listed these keys: the genesis or join that added the membership, or a re-key.
    pub from_index: u64,
    /// The generation that entry started: the first whose batches these keys sign.
    pub from_generation: u32,
}

/// The end of a membership in the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Removal {
    /// The index of the entry that removed it.
    pub index: u64,
    /// The first generation it is not a member of.
    pub generation: u32,
}

/// A membership the log has listed, current or removed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Membership {
    id: [u8; 16],
    floor: u64,
    /// Never empty; oldest first.
    terms: Vec<Term>,
    removed: Option<Removal>,
}

impl Membership {
    pub fn id(&self) -> &[u8; 16] {
        &self.id
    }

    /// §8: the bottom of its range.
    pub fn floor(&self) -> u64 {
        self.floor
    }

    /// The keys the log lists for it now; for a removed membership, the last it had.
    pub fn key(&self) -> &Term {
        self.terms.last().expect("a membership has keys")
    }

    /// The keys it has had, oldest first: the last is `key`.
    pub fn terms(&self) -> &[Term] {
        &self.terms
    }

    /// Each signing key a re-key replaced, with the index of that re-key (§9.2).
    pub fn superseded(&self) -> impl Iterator<Item = (&[u8; 32], u64)> {
        self.terms.windows(2).map(|w| (&w[0].signing, w[1].from_index))
    }

    pub fn removed(&self) -> Option<&Removal> {
        self.removed.as_ref()
    }
}

/// How an invite that is no longer seated died.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Death {
    /// A join spent its last use.
    Used,
    /// Another entry removed it: a revocation, an expiry, or a drop rule.
    Dropped,
}

/// An invite the log has listed, seated or dead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteRecord {
    pub id: [u8; 16],
    pub kind: InviteKind,
    pub signing: [u8; 32],
    pub hpke: [u8; 32],
    /// Milliseconds.
    pub not_after: u64,
    pub uses_left: u8,
    pub floor: u64,
    /// The batch hash of the snapshot's last part; zeros for a crossover.
    pub snapshot: [u8; 32],
    /// The membership whose entry added it: derived from the entry's actor, so nothing on the wire carries it. Every entry that
    /// adds an invite is a member's (§6.2: an invite is an actor only of a join, which adds nothing), so it is `None` in no checked
    /// log.
    pub maker: Option<[u8; 16]>,
    /// `None` while it is a seat.
    pub death: Option<Death>,
}

/// What an invite is to someone who holds it, at a time the service names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// Seated, and `now < not_after`.
    Live,
    Used,
    Dropped,
    /// Still seated, past `not_after`.
    Expired,
}

/// What the log says after some entries.
///
/// **A device holds a log's bytes and its head's hash, never a `State`:** it persists the entries it has and the hash of
/// the last it applied, and on a restart folds them again from that anchor (`State::fold`). A `State` is made only by
/// an anchored fold or a member's verdict (`Outcome::Apply`); nothing builds one from fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    vault_id: [u8; 16],
    /// How many entries: the next entry's index.
    entries: u64,
    /// `H` of the newest entry's bytes; zeros for the empty log.
    head_hash: [u8; 32],
    /// The current generation; `0` before genesis.
    generation: u32,
    /// `commitments[g − 1]` is generation `g`'s.
    commitments: Vec<[u8; 32]>,
    /// Every membership ever listed, by id.
    memberships: BTreeMap<[u8; 16], Membership>,
    /// Every invite ever listed, by id.
    invites: BTreeMap<[u8; 16], InviteRecord>,
    /// The membership genesis added.
    founding: Option<[u8; 16]>,
    /// Every entry so far is genesis or an invite entry adding a crossover invite.
    opening: bool,
    erased: bool,
}

impl State {
    pub(crate) fn new(vault_id: [u8; 16]) -> State {
        State {
            vault_id,
            entries: 0,
            head_hash: [0; 32],
            generation: 0,
            commitments: vec![],
            memberships: BTreeMap::new(),
            invites: BTreeMap::new(),
            founding: None,
            opening: true,
            erased: false,
        }
    }

    pub fn vault_id(&self) -> &[u8; 16] {
        &self.vault_id
    }

    /// How many entries the log has: the next entry's index.
    pub fn entries(&self) -> u64 {
        self.entries
    }

    /// `H` of the newest entry's bytes; zeros for the empty log. A device persists this with the log's bytes.
    pub fn head_hash(&self) -> &[u8; 32] {
        &self.head_hash
    }

    /// The current generation; `0` before genesis.
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// `commitments()[g − 1]` is generation `g`'s.
    pub fn commitments(&self) -> &[[u8; 32]] {
        &self.commitments
    }

    pub fn erased(&self) -> bool {
        self.erased
    }

    /// Whether a crossover invite can still be written (§6.4).
    pub fn opening(&self) -> bool {
        self.opening
    }

    /// Every membership the log has listed, current or removed, in ascending id order.
    pub fn memberships(&self) -> impl Iterator<Item = &Membership> {
        self.memberships.values()
    }

    /// Every invite the log has listed, seated or dead, in ascending id order.
    pub fn invites(&self) -> impl Iterator<Item = &InviteRecord> {
        self.invites.values()
    }

    /// The current memberships, in ascending id order.
    pub fn members(&self) -> impl Iterator<Item = &Membership> {
        self.memberships().filter(|m| m.removed.is_none())
    }

    /// A membership the log has listed, current or removed.
    pub fn membership(&self, id: &[u8; 16]) -> Option<&Membership> {
        self.memberships.get(id)
    }

    /// The founding membership, which genesis added: its id, and in its first term the founding key.
    pub fn founding(&self) -> Option<&Membership> {
        self.memberships.get(&self.founding?)
    }

    /// The seated invites, expired ones included, in ascending id order.
    pub fn seated_invites(&self) -> impl Iterator<Item = &InviteRecord> {
        self.invites().filter(|i| i.death.is_none())
    }

    /// An invite the log has listed, seated or dead.
    pub fn invite(&self, id: &[u8; 16]) -> Option<&InviteRecord> {
        self.invites.get(id)
    }

    /// What the invite `id` is at `now`, the service's time; `None` for an id the log never listed.
    pub fn invite_standing(&self, id: &[u8; 16], now: u64) -> Option<Standing> {
        self.invites.get(id).map(|i| standing(i, Some(now)))
    }

    /// §5.2: the signing key the log lists for the membership `id` in `generation`, `None` where it was not a member of
    /// that generation: from the generation its adding entry started, up to the one its removal closed. A batch of a
    /// removed member's last generation is still its own.
    pub fn member_key_in(&self, id: &[u8; 16], generation: u32) -> Option<&[u8; 32]> {
        let m = self.memberships.get(id)?;
        if m.removed.is_some_and(|r| generation >= r.generation) {
            return None;
        }
        m.terms.iter().rev().find(|t| t.from_generation <= generation).map(|t| &t.signing)
    }

    /// The ids of the seats after `entry`: the memberships and seated invites, less the removed, plus the added,
    /// ascending. They are its slot labels (§6.3).
    pub fn seats_after(&self, entry: &Entry) -> Vec<[u8; 16]> {
        self.seat_keys_after(&entry.head).into_keys().collect()
    }

    /// Each seat after an entry with the head `head`, and the HPKE key the log lists for it then: where the entry's
    /// slots are sealed.
    pub(crate) fn seat_keys_after(&self, head: &Head) -> BTreeMap<[u8; 16], [u8; 32]> {
        let mut seats: BTreeMap<[u8; 16], [u8; 32]> =
            self.members().map(|m| (m.id, m.key().hpke)).chain(self.seated_invites().map(|i| (i.id, i.hpke))).collect();
        for gone in head.removed_members.iter().chain(&head.removed_invites) {
            seats.remove(gone);
        }
        seats.extend(head.added_member.map(|k| (ids::member_id(&head.vault_id, &k.signing), k.hpke)));
        seats.extend(head.added_invite.map(|i| (ids::invite_id(&head.vault_id, &i.signing), i.hpke)));
        if let (Some(keys), Actor::Member(id)) = (head.new_keys, head.actor) {
            seats.insert(id, keys.hpke);
        }
        seats
    }

    /// §6.1's drop rules: the invites an entry of `kind`, by `actor`, removing `removed_members`, must remove, ascending.
    /// `None` for a rotate, which removes whichever seated invites its writer chooses. Time plays no part: an expired
    /// invite is still seated, so it is among them.
    pub fn drops(&self, kind: Kind, actor: Actor, removed_members: &[[u8; 16]]) -> Option<Vec<[u8; 16]>> {
        let links_and_qr = |i: &InviteRecord| i.kind != InviteKind::Crossover;
        let all = |_: &InviteRecord| true;
        let seated = |rule: &dyn Fn(&InviteRecord) -> bool| -> Vec<[u8; 16]> {
            self.seated_invites().filter(|i| rule(i)).map(|i| i.id).collect()
        };
        match kind {
            Kind::Genesis | Kind::Invite => Some(vec![]),
            Kind::Join => Some(match actor {
                Actor::Invite(id) => seated(&|i| i.id == id && i.uses_left == 1),
                Actor::Member(_) => vec![],
            }),
            Kind::Rotate => None,
            // With no member left, the leave is the erase, which drops every invite.
            Kind::Leave if self.members().all(|m| removed_members.contains(&m.id)) => Some(seated(&all)),
            Kind::Remove if self.founding.is_some_and(|f| removed_members.contains(&f)) => Some(seated(&all)),
            Kind::Leave | Kind::Remove | Kind::Rekey => Some(seated(&links_and_qr)),
        }
    }

    #[cfg(feature = "vectors")]
    pub(crate) fn with_generation(mut self, generation: u32) -> State {
        self.generation = generation;
        self
    }

    /// Whether the log ever listed `key` as a membership's signing key, under any of its terms, removed ones included.
    fn lists_member_key(&self, key: &[u8; 32]) -> bool {
        self.memberships.values().any(|m| m.terms.iter().any(|t| t.signing == *key))
    }

    /// Whether the log ever listed `key` as a signing key: a membership's or an invite's.
    fn lists_key(&self, key: &[u8; 32]) -> bool {
        self.lists_member_key(key) || self.invites.values().any(|i| i.signing == *key)
    }

    /// The state after an entry that has passed its checks. `bytes` are the entry's full bytes.
    pub(crate) fn apply(&self, entry: &Entry, bytes: &[u8]) -> State {
        let mut next = self.clone();
        let head = &entry.head;
        next.entries += 1;
        next.head_hash = hash(bytes);
        next.opening &=
            head.kind == Kind::Genesis || head.added_invite.is_some_and(|i| i.kind == InviteKind::Crossover);

        for id in &head.removed_members {
            if let Some(m) = next.memberships.get_mut(id) {
                // The entry closes its generation: the next is the first the member is not of, erase included.
                m.removed = Some(Removal { index: head.index, generation: head.generation.saturating_add(1) });
            }
        }
        if let (Kind::Join, Actor::Invite(id)) = (head.kind, head.actor)
            && let Some(i) = next.invites.get_mut(&id)
        {
            i.uses_left = i.uses_left.saturating_sub(1);
        }
        let death = if head.kind == Kind::Join { Death::Used } else { Death::Dropped };
        for id in &head.removed_invites {
            if let Some(i) = next.invites.get_mut(id) {
                i.death = Some(death);
            }
        }
        if entry.is_erase() {
            next.erased = true;
            return next;
        }

        next.generation = entry.new_generation();
        next.commitments.push(head.commitment);
        let term = |k: Keys| Term {
            signing: k.signing,
            hpke: k.hpke,
            from_index: head.index,
            from_generation: entry.new_generation(),
        };
        if let Some(keys) = head.added_member {
            let id = ids::member_id(&head.vault_id, &keys.signing);
            next.founding.get_or_insert(id);
            next.memberships.insert(id, Membership { id, floor: head.floor, terms: vec![term(keys)], removed: None });
        }
        if let Some(i) = head.added_invite {
            let id = ids::invite_id(&head.vault_id, &i.signing);
            let record = InviteRecord {
                id,
                kind: i.kind,
                signing: i.signing,
                hpke: i.hpke,
                not_after: i.not_after,
                uses_left: i.uses,
                floor: head.floor,
                snapshot: i.snapshot,
                maker: match head.actor {
                    Actor::Member(id) => Some(id),
                    Actor::Invite(_) => None,
                },
                death: None,
            };
            next.invites.insert(id, record);
        }
        if let (Some(keys), Actor::Member(id)) = (head.new_keys, head.actor)
            && let Some(m) = next.memberships.get_mut(&id)
        {
            m.terms.push(term(keys));
        }
        next
    }

    /// Folds the entries of a log from its first, with the checks of a member that holds no secret, and **trusts the
    /// result only from `anchor`**: something the device holds that the log must agree with. Stops at the first entry
    /// that fails the checks, or that this build does not know, and refuses a log that does not hold the anchor.
    pub fn fold(vault_id: [u8; 16], entries: &[&[u8]], anchor: &Anchor) -> Result<State, FoldStop> {
        let state = State::fold_unanchored(vault_id, entries)?;
        state.hold(entries, anchor)?;
        Ok(state)
    }

    /// The fold without an anchor: the checks of every entry, but no ground the log stands on.
    pub(crate) fn fold_unanchored(vault_id: [u8; 16], entries: &[&[u8]]) -> Result<State, FoldStop> {
        let mut state = State::new(vault_id);
        for (at, bytes) in entries.iter().enumerate() {
            let entry = fold_step(&state, at, bytes)?;
            state = state.apply(&entry, bytes);
        }
        Ok(state)
    }

    /// Whether the log this state was folded from holds `anchor`.
    fn hold(&self, entries: &[&[u8]], anchor: &Anchor) -> Result<(), FoldStop> {
        let unanchored_at = |at| FoldStop { at, reason: StopReason::Unanchored };
        let (index, anchor_hash) = match anchor {
            // No index to stop at: the whole log was read, and it lists no such key.
            Anchor::Own { keys } => {
                let listed = self.lists_member_key(keys.signing_public());
                return if listed { Ok(()) } else { Err(unanchored_at(entries.len())) };
            }
            Anchor::Applied { index, hash } | Anchor::Invite { index, hash, .. } | Anchor::Mark { index, hash, .. } => {
                (*index, hash)
            }
        };
        let unanchored = unanchored_at(usize::try_from(index).unwrap_or(usize::MAX));
        let held = usize::try_from(index)
            .ok()
            .and_then(|i| entries.get(i))
            .filter(|bytes| hash(bytes) == *anchor_hash)
            .ok_or(unanchored)?;
        let seated = |keys: &InviteKeys| {
            let id = ids::invite_id(&self.vault_id, keys.signing_public());
            self.invites.get(&id).is_some_and(|i| i.death.is_none())
        };
        let holds = match anchor {
            Anchor::Own { .. } | Anchor::Applied { .. } => true,
            Anchor::Invite { keys, .. } => {
                let added = Entry::parse(held).ok().and_then(|e| e.head.added_invite);
                added.is_some_and(|i| i.signing == *keys.signing_public()) && seated(keys)
            }
            Anchor::Mark { keys, .. } => seated(keys),
        };
        if holds { Ok(()) } else { Err(unanchored) }
    }
}

/// What a device trusts a log from: something it holds that the log must agree with.
pub enum Anchor<'a> {
    /// The last entry this member applied, by its index and hash: a founder's genesis among them.
    Applied { index: u64, hash: [u8; 32] },
    /// The device's own membership keys, under any root it has had, which the log lists for a membership, current or
    /// removed (§6.5): the anchor of a device that holds no entry. Every entry that lists a membership's key carries
    /// that key's signature or proof, so such a log is one the account signed into.
    Own { keys: &'a MemberKeys },
    /// A joiner's, from its link or QR code (§7.4, §7.5): the log holds this hash at this index, that entry adds this
    /// invite's key, and the invite is a seat at the head.
    Invite { index: u64, hash: [u8; 32], keys: &'a InviteKeys },
    /// A crosser's, from the relay's mark (§7.3, §7.5): the log holds the mark's hash at its index, the vault's first
    /// crossover invite entry, and the crosser's own invite is a seat at the head.
    Mark { index: u64, hash: [u8; 32], keys: &'a InviteKeys },
}

/// Why a fold stopped, and at which entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FoldStop {
    pub at: usize,
    pub reason: StopReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    /// A format version or kind this build does not know (§6.5): not broken.
    Unknown,
    Broken(Reject),
    /// Every entry passes, and the log does not hold the anchor.
    Unanchored,
}

/// §6.4: why an entry is not appended, as the service answers it, in this order: `410`, `409`, `403`, `400`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// `410`: the log ends in an erase, and nothing follows it.
    Erased,
    Moved(Moved),
    Forbidden(Forbidden),
    Invalid(Invalid),
}

impl Reject {
    pub fn status(&self) -> u16 {
        match self {
            Reject::Erased => 410,
            Reject::Moved(_) => 409,
            Reject::Forbidden(_) => 403,
            Reject::Invalid(_) => 400,
        }
    }

    pub fn reason(&self) -> String {
        match self {
            Reject::Erased => "Erased".into(),
            Reject::Moved(r) => format!("{r:?}"),
            Reject::Forbidden(r) => format!("{r:?}"),
            Reject::Invalid(r) => format!("{r:?}"),
        }
    }
}

/// `403`: the actor or its authority fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forbidden {
    /// The entry's actor is not the party that authenticated the request.
    ActorNotParty,
    /// The actor is no current membership, or an invite the log never listed.
    ActorNotCurrent,
    /// Genesis's actor is not the membership it adds.
    ActorNotAdded,
    /// The actor is an invite whose last use a join spent.
    InviteUsed,
    /// The actor is an invite another entry removed.
    InviteDropped,
    /// The actor is a seated invite past `not_after`.
    InviteExpired,
    SignatureInvalid,
    /// A join's proof does not verify under the key it adds, or a re-key's under its new key.
    ProofInvalid,
    /// An invite whose `not_after` has passed.
    NotAfterPassed,
    /// A link's or a QR code's `not_after` beyond its lifetime.
    LifetimeTooLong,
    /// A link's or a QR code's floor above the current arrival sequence, or a crossover invite's floor not 0.
    InviteFloor,
    /// A crossover invite after the vault's opening.
    OpeningOver,
    /// A join's floor is not its invite's.
    JoinFloor,
    /// A leave that removes another membership.
    LeaveNotSelf,
    /// A remove that removes its own actor.
    RemovesSelf,
    /// A remove of a membership that is not current.
    RemovedNotMember,
    /// A rotate of an invite that is not seated.
    RemovedNotInvite,
    /// The removed invites are not exactly those §6.1's table drops.
    DropRules,
    /// A re-key's floor is not its actor's.
    RekeyFloor,
    /// More than 32 seats after the entry.
    CartFull,
}

impl Forbidden {
    /// §6.4: the reason byte of the `403`.
    pub fn code(self) -> u8 {
        match self {
            Forbidden::InviteUsed => 1,
            Forbidden::InviteDropped => 2,
            Forbidden::InviteExpired => 3,
            Forbidden::CartFull => 4,
            _ => 0,
        }
    }
}

/// `400`: any other fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// §6.2's layout, or a version or kind the service does not know.
    Malformed(Error),
    VaultMismatch,
    /// Genesis whose vault id is not the one its added key derives (§4.4).
    VaultIdNotDerived,
    /// A first entry that is not a genesis.
    KindNotExpected,
    /// The entry's generation is not the current one.
    GenerationNotCurrent,
    /// An entry other than the erase at generation `2^32 − 1`, which has no next.
    GenerationExhausted,
    /// An added Ed25519 key fails `SPEC.md` §4.5's rules 2 or 3.
    SigningKeyInvalid,
    /// An added X25519 key is not valid (`SPEC.md` §4.4).
    HpkeKeyInvalid,
    /// An added membership id, invite id or signing key was listed before.
    KeyListed,
    /// The slot labels are not exactly the seats after the entry.
    SlotLabels,
    /// The entry is longer than 4,096 bytes.
    TooLarge,
}

/// What only the service knows: its time, and the highest arrival sequence it has stored.
struct Service {
    now: u64,
    arrival: u64,
}

fn standing(invite: &InviteRecord, now: Option<u64>) -> Standing {
    match invite.death {
        Some(Death::Used) => Standing::Used,
        Some(Death::Dropped) => Standing::Dropped,
        None if now.is_some_and(|now| now >= invite.not_after) => Standing::Expired,
        None => Standing::Live,
    }
}

/// §6.4: what the service answers to an entry posted by `party`, as `Ok` with the parsed entry and the log's state
/// after it when it appends it, so that a service holds that state and need not fold the log again.
/// `state` is `None` for a genesis, which arrives only through `POST /v2/carts`; a vault that already holds one is
/// given its state, and answers `409`. `now` is the service's time in milliseconds, `arrival` the highest arrival
/// sequence it has stored for the vault.
pub fn service_verdict(
    state: Option<&State>,
    bytes: &[u8],
    party: &Actor,
    now: u64,
    arrival: u64,
) -> Result<(Entry, State), Reject> {
    if let Some(state) = state {
        if state.erased {
            return Err(Reject::Erased);
        }
        // The index and `prev` sit at fixed offsets of a format-2 entry, so `409` can come before the rest is read.
        if bytes.first() == Some(&FORMAT_VERSION) && bytes.len() >= 58 {
            let index = u64::from_be_bytes(bytes[18..26].try_into().expect("8 bytes"));
            moved(state, index, &bytes[26..58])?;
        }
    }
    let entry = Entry::parse(bytes).map_err(|e| Reject::Invalid(Invalid::Malformed(e)))?;
    let empty;
    let state = match state {
        Some(state) => state,
        None if entry.head.kind == Kind::Genesis => {
            empty = State::new(entry.head.vault_id);
            &empty
        }
        None => return Err(Reject::Invalid(Invalid::KindNotExpected)),
    };
    check(state, &entry, party, Some(&Service { now, arrival }))?;
    let next = state.apply(&entry, bytes);
    Ok((entry, next))
}

/// 409: the head has moved.
fn moved(state: &State, index: u64, prev: &[u8]) -> Result<(), Reject> {
    if index != state.entries {
        return Err(Reject::Moved(Moved::IndexNotNext));
    }
    if prev != state.head_hash {
        return Err(Reject::Moved(Moved::PrevNotHead));
    }
    Ok(())
}

/// Every check of §6.4 on a parsed entry, in its order: `410`, `409`, `403`, `400`. Without `service`, the checks of a
/// member, which §6.5 lists.
fn check(state: &State, entry: &Entry, party: &Actor, service: Option<&Service>) -> Result<(), Reject> {
    if state.erased {
        return Err(Reject::Erased);
    }
    moved(state, entry.head.index, &entry.head.prev)?;
    actor_checks(state, entry, party, service).map_err(Reject::Forbidden)?;
    authority_checks(state, entry, service).map_err(Reject::Forbidden)?;
    layout_and_key_checks(state, entry, service).map_err(Reject::Invalid)
}

/// §6.4, *its actor*: the party that authenticated, current or live, signing under its key, with the proof.
fn actor_checks(state: &State, entry: &Entry, party: &Actor, service: Option<&Service>) -> Result<(), Forbidden> {
    let head = &entry.head;
    if head.actor != *party {
        return Err(Forbidden::ActorNotParty);
    }
    let key = match head.actor {
        // Genesis is signed under the key it adds.
        Actor::Member(id) if head.kind == Kind::Genesis => match head.added_member {
            Some(k) if ids::member_id(&head.vault_id, &k.signing) == id => k.signing,
            _ => return Err(Forbidden::ActorNotAdded),
        },
        Actor::Member(id) => match state.memberships.get(&id) {
            Some(m) if m.removed.is_none() => m.key().signing,
            _ => return Err(Forbidden::ActorNotCurrent),
        },
        Actor::Invite(id) => {
            let invite = state.invites.get(&id).ok_or(Forbidden::ActorNotCurrent)?;
            match standing(invite, service.map(|s| s.now)) {
                Standing::Live => invite.signing,
                Standing::Used => return Err(Forbidden::InviteUsed),
                Standing::Dropped => return Err(Forbidden::InviteDropped),
                Standing::Expired => return Err(Forbidden::InviteExpired),
            }
        }
    };
    entry.verify_signature(&key).map_err(|_| Forbidden::SignatureInvalid)?;
    entry.verify_proof().map_err(|_| Forbidden::ProofInvalid)
}

/// §6.4, *its authority*, kind by kind; then the drop rules, and the 32 seats.
fn authority_checks(state: &State, entry: &Entry, service: Option<&Service>) -> Result<(), Forbidden> {
    let head = &entry.head;
    let actor = |id: &[u8; 16]| state.memberships.get(id);
    match head.kind {
        Kind::Genesis => {}
        Kind::Invite => {
            let invite = head.added_invite.expect("the parser: an invite adds one");
            if invite.kind == InviteKind::Crossover {
                if head.floor != 0 {
                    return Err(Forbidden::InviteFloor);
                }
                if !state.opening {
                    return Err(Forbidden::OpeningOver);
                }
            }
            if let Some(s) = service {
                if s.now >= invite.not_after {
                    return Err(Forbidden::NotAfterPassed);
                }
                let lifetime = match invite.kind {
                    InviteKind::Link => Some(LINK_LIFETIME_MS),
                    InviteKind::Qr => Some(QR_LIFETIME_MS),
                    InviteKind::Crossover => None,
                };
                if lifetime.is_some_and(|l| invite.not_after > s.now.saturating_add(l + LIFETIME_SKEW_MS)) {
                    return Err(Forbidden::LifetimeTooLong);
                }
                if head.floor > s.arrival {
                    return Err(Forbidden::InviteFloor);
                }
            }
        }
        Kind::Join => {
            let Actor::Invite(id) = head.actor else { unreachable!("the parser: a join is by an invite") };
            if state.invites.get(&id).is_some_and(|i| i.floor != head.floor) {
                return Err(Forbidden::JoinFloor);
            }
        }
        Kind::Leave => {
            if !matches!(head.actor, Actor::Member(id) if head.removed_members == [id]) {
                return Err(Forbidden::LeaveNotSelf);
            }
        }
        Kind::Remove => {
            if matches!(head.actor, Actor::Member(id) if head.removed_members.contains(&id)) {
                return Err(Forbidden::RemovesSelf);
            }
            if head.removed_members.iter().any(|id| actor(id).is_none_or(|m| m.removed.is_some())) {
                return Err(Forbidden::RemovedNotMember);
            }
        }
        Kind::Rekey => {
            if matches!(head.actor, Actor::Member(id) if actor(&id).is_some_and(|m| m.floor != head.floor)) {
                return Err(Forbidden::RekeyFloor);
            }
        }
        Kind::Rotate => {
            if head.removed_invites.iter().any(|id| state.invites.get(id).is_none_or(|i| i.death.is_some())) {
                return Err(Forbidden::RemovedNotInvite);
            }
        }
    }
    if state.drops(head.kind, head.actor, &head.removed_members).is_some_and(|d| d != head.removed_invites) {
        return Err(Forbidden::DropRules);
    }
    if service.is_some() {
        check_seats(state, entry)?;
    }
    Ok(())
}

/// §10.1: at most 32 seats after the entry. The service's cap, and a writer's own.
fn check_seats(state: &State, entry: &Entry) -> Result<(), Forbidden> {
    if state.seats_after(entry).len() > MAX_SEATS {
        return Err(Forbidden::CartFull);
    }
    Ok(())
}

/// §10.1: at most 4,096 bytes. The service's cap, and a writer's own.
fn check_size(entry: &Entry) -> Result<(), Invalid> {
    if entry.encode().len() > MAX_ENTRY_LEN {
        return Err(Invalid::TooLarge);
    }
    Ok(())
}

/// §6.4, *its generation, its layout, its keys*: what answers `400`. The counts and the zero fields are the parser's.
fn layout_and_key_checks(state: &State, entry: &Entry, service: Option<&Service>) -> Result<(), Invalid> {
    let head = &entry.head;
    if head.vault_id != state.vault_id {
        return Err(Invalid::VaultMismatch);
    }
    match (head.kind, head.added_member) {
        (Kind::Genesis, Some(k)) => {
            if head.vault_id != ids::vault_id(&k.signing) {
                return Err(Invalid::VaultIdNotDerived);
            }
        }
        _ => {
            if head.generation != state.generation {
                return Err(Invalid::GenerationNotCurrent);
            }
            if head.generation == u32::MAX && !entry.is_erase() {
                return Err(Invalid::GenerationExhausted);
            }
        }
    }

    let invite = head.added_invite.map(|i| Keys { signing: i.signing, hpke: i.hpke });
    for keys in head.added_member.iter().chain(&invite).chain(&head.new_keys) {
        eddsa::check_public_key(&keys.signing).map_err(|_| Invalid::SigningKeyInvalid)?;
        check_x25519_public(&keys.hpke).map_err(|_| Invalid::HpkeKeyInvalid)?;
        // A re-key adds no id; its key is new all the same, so it can never return to an old one.
        if state.lists_key(&keys.signing) {
            return Err(Invalid::KeyListed);
        }
    }
    let member_id = head.added_member.map(|k| ids::member_id(&head.vault_id, &k.signing));
    let invite_id = invite.map(|k| ids::invite_id(&head.vault_id, &k.signing));
    if member_id.iter().chain(&invite_id).any(|id| state.memberships.contains_key(id) || state.invites.contains_key(id))
    {
        return Err(Invalid::KeyListed);
    }

    if entry.slots.iter().map(|s| s.label).ne(state.seats_after(entry)) {
        return Err(Invalid::SlotLabels);
    }
    if service.is_some() {
        check_size(entry)?;
    }
    Ok(())
}

/// Every check of §6.4 a writer can make of its own entry before it is posted: a member's (§6.5), and the two caps the
/// service alone checks of another's. `now` against `not_after` and a floor against the arrival sequence stay the
/// service's, which has the clock and the store.
pub(crate) fn writer_verdict(state: &State, bytes: &[u8]) -> Result<Entry, Reject> {
    let entry = Entry::parse(bytes).map_err(|e| Reject::Invalid(Invalid::Malformed(e)))?;
    check(state, &entry, &entry.head.actor, None)?;
    check_seats(state, &entry).map_err(Reject::Forbidden)?;
    check_size(&entry).map_err(Reject::Invalid)?;
    Ok(entry)
}

/// What stopped a member: an entry this build does not know, or a broken one.
enum Stop {
    Unknown,
    Rejected(Reject),
}

/// §6.5's checks that need no secret. A member reads who signed from the entry itself, and has neither the service's
/// time nor its arrival sequences.
fn member_checks(state: &State, bytes: &[u8]) -> Result<Entry, Stop> {
    let entry = match Entry::parse(bytes) {
        Ok(entry) => entry,
        Err(Error::EntryUnknownVersion | Error::EntryUnknownKind) => return Err(Stop::Unknown),
        Err(e) => return Err(Stop::Rejected(Reject::Invalid(Invalid::Malformed(e)))),
    };
    check(state, &entry, &entry.head.actor, None).map_err(Stop::Rejected)?;
    Ok(entry)
}

/// One step of a fold: a member's checks of the entry at `at`.
fn fold_step(state: &State, at: usize, bytes: &[u8]) -> Result<Entry, FoldStop> {
    member_checks(state, bytes).map_err(|stop| FoldStop {
        at,
        reason: match stop {
            Stop::Unknown => StopReason::Unknown,
            Stop::Rejected(r) => StopReason::Broken(r),
        },
    })
}

/// What `reader` opens of an entry that takes the log from `before` to `after`, each secret checked against its
/// commitment. **A reader holds a slot only where the HPKE key the log lists for its seat after the entry is its own:**
/// a re-keyed membership keeps its id, so its slots before the re-key are sealed to its old key and those after to its
/// new one. Where the key is another, nothing is opened, and nothing fails.
fn open_secrets(
    before: &State,
    after: &State,
    entry: &Entry,
    reader: &Reader,
) -> Result<Option<EntrySecrets>, SecretRefusal> {
    if after.membership(&reader.label).is_some_and(|m| m.key().hpke != reader.hpke_public) {
        return Ok(None);
    }
    // The commitment of the generation the entry closes, which its previous secret must reproduce.
    let previous = (entry.head.generation as usize).checked_sub(1).and_then(|i| before.commitments.get(i));
    slot::open_entry_secrets(entry, reader, previous)
}

/// Why a member does not apply an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Broken {
    /// It fails a check of §6.5 against the state this device derived.
    Rejected(Reject),
    /// Its slot or previous secret fails.
    Secret(SecretRefusal),
}

/// §6.5: a member's verdict on the next entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Every check passes. `state` is the log after the entry; `secrets` is what the reader could open, if it holds the
    /// new generation.
    Apply {
        entry: Box<Entry>,
        state: Box<State>,
        secrets: Option<Box<EntrySecrets>>,
    },
    Broken(Broken),
    /// A format version or kind this build does not know: apply nothing past the last entry understood.
    Unknown,
}

/// §6.5: every check the service makes but `not_after` against now, the invite's floor against the arrival sequence,
/// the 32 seats and the 4,096 bytes; then the reader's own slot and the previous secret, each against its commitment.
pub fn member_verdict(state: &State, bytes: &[u8], reader: &Reader) -> Outcome {
    let entry = match member_checks(state, bytes) {
        Ok(entry) => entry,
        Err(Stop::Unknown) => return Outcome::Unknown,
        Err(Stop::Rejected(r)) => return Outcome::Broken(Broken::Rejected(r)),
    };
    let next = state.apply(&entry, bytes);
    // A reader whose key a re-key replaced applies the entry with nothing opened, so that it sees the re-key (§7.6).
    match open_secrets(state, &next, &entry, reader) {
        Ok(secrets) => Outcome::Apply { state: Box::new(next), entry: Box::new(entry), secrets: secrets.map(Box::new) },
        Err(e) => Outcome::Broken(Broken::Secret(e)),
    }
}

/// What a log gives its reader: see `open_log`, which alone makes one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenLog {
    state: State,
    keys: Vec<GenerationKeys>,
}

impl OpenLog {
    /// The log, folded and held by the anchor.
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Every generation the reader reaches, ascending: the ones its own slots and previous secrets give, and those
    /// below them by walking back (§4.2). Each secret reproduced its generation's commitment.
    pub fn keys(&self) -> &[GenerationKeys] {
        &self.keys
    }
}

/// Why a log is not opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenStop {
    /// The log fails a check that needs no secret, or does not hold the anchor, as `State::fold` stops.
    Log(FoldStop),
    /// The reader's slot or a previous secret fails, in entry `at`: a log with such an entry is broken, since the entry
    /// is the reader's own to open.
    Secret { at: usize, refusal: SecretRefusal },
}

/// The one read of what a log gives a holder of a key: a membership by the key the log lists for it now, or an invite.
/// It is `State::fold`'s checks and anchor, with what the reader opens along the way, and then §4.2's walk back from the
/// lowest generation it holds, which reaches every generation below. An entry the reader holds no slot in is passed, as
/// one before a join or after a removal, or one before the reader's membership was re-keyed to its key. **A slot or
/// previous secret that fails to open or to reproduce its commitment stops the read at its entry.**
///
/// `reader`'s own `holding` is ignored: what a log is opened to comes out of the log.
pub fn open_log(vault_id: [u8; 16], entries: &[&[u8]], anchor: &Anchor, reader: &Reader) -> Result<OpenLog, OpenStop> {
    let reader = reader.clone().holding_nothing();
    let (mut state, mut parsed) = (State::new(vault_id), Vec::with_capacity(entries.len()));
    let mut keys: BTreeMap<u32, GenerationKeys> = BTreeMap::new();
    for (at, bytes) in entries.iter().enumerate() {
        let entry = fold_step(&state, at, bytes).map_err(OpenStop::Log)?;
        let next = state.apply(&entry, bytes);
        let opened =
            open_secrets(&state, &next, &entry, &reader).map_err(|refusal| OpenStop::Secret { at, refusal })?;
        for k in opened.iter().flat_map(|s| std::iter::once(s.new_keys()).chain(s.previous_keys())) {
            keys.insert(k.generation(), k.clone());
        }
        state = next;
        parsed.push(entry);
    }
    state.hold(entries, anchor).map_err(OpenStop::Log)?;

    if let Some(lowest) = keys.values().next().cloned() {
        let below = slot::walk_back(&lowest, &parsed, &state.commitments)
            .map_err(|(at, refusal)| OpenStop::Secret { at, refusal })?;
        keys.extend(below.into_iter().map(|k| (k.generation(), k)));
    }
    Ok(OpenLog { state, keys: keys.into_values().collect() })
}

/// Why a removed member does not take its removal as verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemovalRefusal {
    /// The entry fails a check that needs no secret.
    Rejected(Reject),
    /// The entry is of a version or kind this build does not know.
    Unknown,
    /// The membership is not among the entry's removed memberships.
    NotRemoved,
}

/// `SPEC.md` §6.7 step 3, for a cart: the checks of §6.5 that need no secret, which a removed member makes on the entry
/// that removed it against the state it derived from the log before it: the chain, the actor's signature and authority,
/// and its own membership among the removed.
pub fn check_removal(state: &State, bytes: &[u8], own_id: &[u8; 16]) -> Result<(), RemovalRefusal> {
    let entry = member_checks(state, bytes).map_err(|s| match s {
        Stop::Unknown => RemovalRefusal::Unknown,
        Stop::Rejected(r) => RemovalRefusal::Rejected(r),
    })?;
    if entry.head.removed_members.contains(own_id) { Ok(()) } else { Err(RemovalRefusal::NotRemoved) }
}
