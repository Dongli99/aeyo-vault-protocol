//! §6.1 to §6.4, §7: writing a log entry of a cart vault. A writer composes the entry from the log's `State` and a
//! plan, signs and proves it, and returns it only if every check of §6.4 the writer can make passes. `now` against an
//! invite's `not_after` and a floor against the arrival sequence are the service's alone.
//!
//! **Writing is one step.** A membership's keys and an invite's are software, derived from the account root and `s`, so
//! `write` signs and proves itself and returns a `Written`. Format 1's writer returns a `Draft` for a platform key to
//! sign.
//!
//! **A secret is wrapped to checked keys only** (§6.3). Each slot goes to a seat's HPKE key, or to a membership's
//! assistants', as the log lists it after the entry: for the seats the entry adds, a re-key's successor and a yes's
//! assistants, that is the key the plan's own `MemberKeys`, `AssistantKeys` or `InviteSecret` gives. No function here takes a recipient's key as bytes. The actor is found by its signing key in the
//! state, and a key the log does not list is refused before anything is drawn.
//!
//! **An entry's version is the writer's own** (§6.1): 2 until the log's first yes, and 3 from then on. A genesis, a
//! join and an answer say yes where their plan gives the assistants' keys; a re-key says yes where its actor's answer is
//! yes, and lists the keys its plan gives.
//!
//! **Every call draws afresh,** `G_new`, then each slot's HPKE seed in ascending label order, so an entry signed again
//! after a `409` shares nothing with the attempt before it; an erase draws nothing. `s` is not drawn here: the invite's
//! plan takes the one the caller drew and persisted (§7.3).

use crate::{
    Error,
    cart::{
        derive::GenerationKeys,
        entry::{Actor, Answer, Entry, Head, Invite, InviteKind, Keys, Kind},
        ids,
        keys::{AssistantKeys, InviteKeys, InviteSecret, MemberKeys},
        log::{self, Death, Forbidden, Invalid, Moved, Reject, State},
        slot::{self, Recipient},
    },
};
use rand_core::CryptoRng;

/// What an entry does: one of §6.1's eight kinds, with what each takes. A leave that is the last membership's is written
/// as the erase (§7.8), which has no plan of its own. `generation` is the keys of the current generation, which every
/// entry but genesis seals as the previous secret. Which invites a leave, a remove, a re-key and a join remove is
/// §6.1's table's, and no plan names them.
#[derive(Clone, Copy, Debug)]
pub enum Plan<'a> {
    /// A vault's first entry, by its founding membership. Takes no state.
    Genesis {
        founder: &'a MemberKeys,
        /// Its assistants' keys, from the root `founder` comes from, for a yes; `None` for none.
        assistants: Option<&'a AssistantKeys>,
    },
    Invite {
        actor: &'a MemberKeys,
        generation: &'a GenerationKeys,
        /// `s`, drawn with `InviteSecret::draw` and persisted with this entry's bytes (§7.3).
        secret: &'a InviteSecret,
        kind: InviteKind,
        /// Milliseconds, from the writer's attested time (§6.4: `LINK_LIFETIME_MS`, `QR_LIFETIME_MS`).
        not_after: u64,
        uses: u8,
        /// `F`, the writer's fetch position; 0 for a crossover.
        floor: u64,
        /// The batch hash of the snapshot's last part; zeros for a crossover.
        snapshot: [u8; 32],
    },
    /// A join, by the invite, adding the joiner's membership.
    Join {
        invite: &'a InviteKeys,
        member: &'a MemberKeys,
        generation: &'a GenerationKeys,
        /// The joiner's assistants' keys, from the root `member` comes from, for a yes; `None` for none, which closes
        /// an open cart.
        assistants: Option<&'a AssistantKeys>,
    },
    /// Removes the invites named, any number including none, each one seated.
    Rotate {
        actor: &'a MemberKeys,
        generation: &'a GenerationKeys,
        invites: &'a [[u8; 16]],
    },
    Leave {
        actor: &'a MemberKeys,
        generation: &'a GenerationKeys,
    },
    /// Removes other memberships.
    Remove {
        actor: &'a MemberKeys,
        generation: &'a GenerationKeys,
        members: &'a [[u8; 16]],
    },
    /// `actor` is the key the log lists now, and `successor` the key from the new root that replaces it.
    Rekey {
        actor: &'a MemberKeys,
        successor: &'a MemberKeys,
        generation: &'a GenerationKeys,
        /// The assistants' keys from the new root, which the entry lists where the actor's answer is yes. Every account
        /// derives them, whether it has an assistant or not.
        assistants: Option<&'a AssistantKeys>,
    },
    /// A membership's own answer: a yes with its assistants' keys, or none with `None`.
    Answer {
        actor: &'a MemberKeys,
        generation: &'a GenerationKeys,
        assistants: Option<&'a AssistantKeys>,
    },
}

impl Plan<'_> {
    fn kind(&self) -> Kind {
        match self {
            Plan::Genesis { .. } => Kind::Genesis,
            Plan::Invite { .. } => Kind::Invite,
            Plan::Join { .. } => Kind::Join,
            Plan::Rotate { .. } => Kind::Rotate,
            Plan::Leave { .. } => Kind::Leave,
            Plan::Remove { .. } => Kind::Remove,
            Plan::Rekey { .. } => Kind::Rekey,
            Plan::Answer { .. } => Kind::Answer,
        }
    }

    fn generation(&self) -> Option<&GenerationKeys> {
        match *self {
            Plan::Genesis { .. } => None,
            Plan::Invite { generation, .. }
            | Plan::Join { generation, .. }
            | Plan::Rotate { generation, .. }
            | Plan::Leave { generation, .. }
            | Plan::Remove { generation, .. }
            | Plan::Rekey { generation, .. }
            | Plan::Answer { generation, .. } => Some(generation),
        }
    }
}

/// Why the writer does not write an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The plan's inputs cannot be written: the generation keys are not the current generation's, or the lists or seats
    /// are more than the layout counts.
    Writer(Error),
    /// §6.4 would refuse the entry: the service's own verdict.
    Service(Reject),
}

/// A signed entry that passes every check of §6.4 the writer can make, against the state it was written on. Made only
/// by `write`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Written {
    entry: Entry,
    bytes: Vec<u8>,
    state: State,
    keys: Option<GenerationKeys>,
}

impl Written {
    pub fn entry(&self) -> &Entry {
        &self.entry
    }

    /// What is posted, and what a device persists (§13.3).
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The log after this entry: the writer's own next state, which it holds without folding the log again.
    pub fn state(&self) -> &State {
        &self.state
    }

    /// The keys of the generation the entry starts, from the `G_new` the writer drew. None in the erase.
    pub fn keys(&self) -> Option<&GenerationKeys> {
        self.keys.as_ref()
    }
}

fn forbidden(why: Forbidden) -> Refusal {
    Refusal::Service(Reject::Forbidden(why))
}

/// The current membership that lists `keys`' signing key.
fn member_of(state: &State, keys: &MemberKeys) -> Result<[u8; 16], Refusal> {
    let listed = state.members().find(|m| m.key().signing == *keys.signing_public());
    listed.map(|m| *m.id()).ok_or(forbidden(Forbidden::ActorNotCurrent))
}

/// The seated invite of `keys`, and its floor. Whether it has expired is the service's to say, by its own time.
fn invite_of(state: &State, keys: &InviteKeys) -> Result<([u8; 16], u64), Refusal> {
    let id = ids::invite_id(state.vault_id(), keys.signing_public());
    let invite = state.invite(&id).ok_or(forbidden(Forbidden::ActorNotCurrent))?;
    match invite.death {
        None => Ok((id, invite.floor)),
        Some(Death::Used) => Err(forbidden(Forbidden::InviteUsed)),
        Some(Death::Dropped) => Err(forbidden(Forbidden::InviteDropped)),
    }
}

fn keys_of(keys: &MemberKeys) -> Keys {
    Keys { signing: *keys.signing_public(), hpke: *keys.hpke_public() }
}

/// §6.1, §7.10: the answer field of the entry `plan` writes by `actor`, or `None` for an entry of version 2. An answer
/// is version 3's alone, so it is written in version 3 whatever it says, and refused where it says none on a log that
/// has no yes.
fn answer_of(state: &State, plan: &Plan, actor: Actor) -> Option<Answer> {
    let yes = match *plan {
        Plan::Genesis { assistants, .. } | Plan::Join { assistants, .. } | Plan::Answer { assistants, .. } => {
            assistants
        }
        // The answer as it stands.
        Plan::Rekey { assistants, .. } => {
            let Actor::Member(id) = actor else { unreachable!("a re-key is by a membership") };
            assistants.filter(|_| state.membership(&id).is_some_and(|m| m.assistants().is_some()))
        }
        _ => None,
    };
    let version3 = state.version3() || yes.is_some() || plan.kind() == Kind::Answer;
    version3.then(|| match yes {
        Some(keys) => Answer::Yes(Keys { signing: *keys.signing_public(), hpke: *keys.hpke_public() }),
        None => Answer::No,
    })
}

/// Ascending and each once, as an entry carries them.
fn ascending(ids: &[[u8; 16]]) -> Vec<[u8; 16]> {
    let mut ids = ids.to_vec();
    ids.sort();
    ids.dedup();
    ids
}

/// Writes the entry for `plan` on `state`, which is `None` for a genesis and only then: composes it, draws `G_new` and
/// every slot's seed from `rng`, seals, signs, proves, and checks it as the service will. A refusal is the verdict's, or
/// one of the plan's own.
pub fn write(state: Option<&State>, plan: &Plan, rng: &mut impl CryptoRng) -> Result<Written, Refusal> {
    let empty;
    let state = match (state, plan) {
        (Some(state), _) if state.erased() => return Err(Refusal::Service(Reject::Erased)),
        // As the service answers a second genesis (§6.4).
        (Some(_), Plan::Genesis { .. }) => return Err(Refusal::Service(Reject::Moved(Moved::IndexNotNext))),
        (Some(state), _) => state,
        (None, Plan::Genesis { founder, .. }) => {
            empty = State::new(ids::vault_id(founder.signing_public()));
            &empty
        }
        (None, _) => return Err(Refusal::Service(Reject::Invalid(Invalid::KindNotExpected))),
    };
    let vault_id = *state.vault_id();

    // Who writes, and what the entry carries: all found in the state before anything is drawn.
    let mut head = Head {
        kind: plan.kind(),
        vault_id,
        index: state.entries(),
        prev: *state.head_hash(),
        generation: state.generation().max(1),
        actor: Actor::Member([0; 16]),
        floor: 0,
        commitment: [0; 32],
        added_member: None,
        added_invite: None,
        new_keys: None,
        answer: None,
        removed_members: vec![],
        removed_invites: vec![],
    };
    match *plan {
        Plan::Genesis { founder, .. } => {
            head.actor = Actor::Member(ids::member_id(&vault_id, founder.signing_public()));
            head.added_member = Some(keys_of(founder));
        }
        Plan::Invite { actor, secret, kind, not_after, uses, floor, snapshot, .. } => {
            head.actor = Actor::Member(member_of(state, actor)?);
            head.floor = floor;
            let keys = InviteKeys::derive(secret);
            let (signing, hpke) = (*keys.signing_public(), *keys.hpke_public());
            head.added_invite = Some(Invite { kind, not_after, uses, signing, hpke, snapshot });
        }
        Plan::Join { invite, member, .. } => {
            let (id, floor) = invite_of(state, invite)?;
            (head.actor, head.floor) = (Actor::Invite(id), floor);
            head.added_member = Some(keys_of(member));
        }
        Plan::Rotate { actor, invites, .. } => {
            head.actor = Actor::Member(member_of(state, actor)?);
            head.removed_invites = ascending(invites);
        }
        Plan::Leave { actor, .. } => {
            let id = member_of(state, actor)?;
            (head.actor, head.removed_members) = (Actor::Member(id), vec![id]);
        }
        Plan::Remove { actor, members, .. } => {
            head.actor = Actor::Member(member_of(state, actor)?);
            head.removed_members = ascending(members);
        }
        Plan::Rekey { actor, successor, .. } => {
            let id = member_of(state, actor)?;
            head.actor = Actor::Member(id);
            head.floor = state.membership(&id).expect("found above").floor();
            head.new_keys = Some(keys_of(successor));
        }
        Plan::Answer { actor, .. } => head.actor = Actor::Member(member_of(state, actor)?),
    }
    head.answer = answer_of(state, plan, head.actor);
    if let Some(keys) = plan.generation()
        && state.commitments().last() != Some(keys.commit())
    {
        return Err(Refusal::Writer(Error::KeysNotCurrentGeneration));
    }
    if let Some(drops) = state.drops(head.kind, head.actor, &head.removed_members) {
        head.removed_invites = drops;
    }
    if head.removed_members.len().max(head.removed_invites.len()) > usize::from(u8::MAX) {
        return Err(Refusal::Writer(Error::EntryRemovedTooMany));
    }

    let seats = state.slot_keys_after(&head);
    let mut entry = Entry { head, slots: vec![], previous_secret: None, proof: None, signature: [0; 64] };
    // With no seat left, the leave is the erase (§7.8): no slot, commitment or previous secret.
    let keys = if seats.is_empty() {
        None
    } else {
        let new_generation = match entry.head.kind {
            Kind::Genesis => 1,
            _ => entry.head.generation.saturating_add(1),
        };
        let mut secret = [0u8; 32];
        rng.fill_bytes(&mut secret);
        let keys = GenerationKeys::derive(&vault_id, new_generation, &secret);
        entry.head.commitment = keys.commit;
        let recipients: Vec<Recipient> = seats.into_iter().map(|(label, pk)| Recipient { label, pk }).collect();
        let aad = entry.head.encode();
        entry.slots = slot::seal_slots(&vault_id, entry.head.index, new_generation, &aad, &secret, &recipients, rng)
            .map_err(Refusal::Writer)?;
        if let Some(previous) = plan.generation() {
            let aad = entry.through_slots();
            entry.previous_secret = Some(slot::seal_previous_secret(&keys.log_root, &aad, previous.secret()));
        }
        Some(keys)
    };

    match *plan {
        Plan::Genesis { founder: key, .. }
        | Plan::Invite { actor: key, .. }
        | Plan::Rotate { actor: key, .. }
        | Plan::Leave { actor: key, .. }
        | Plan::Remove { actor: key, .. }
        | Plan::Answer { actor: key, .. } => entry.sign_member(key),
        Plan::Join { invite, member, .. } => {
            entry.prove(member);
            entry.sign_invite(invite);
        }
        Plan::Rekey { actor, successor, .. } => {
            entry.prove(successor);
            entry.sign_member(actor);
        }
    }

    let bytes = entry.encode();
    let entry = log::writer_verdict(state, &bytes).map_err(Refusal::Service)?;
    let state = state.apply(&entry, &bytes);
    Ok(Written { entry, bytes, state, keys })
}
