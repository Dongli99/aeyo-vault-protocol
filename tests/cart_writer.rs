//! Format 2's writer (`CART.md` §6, §7). Every entry of the vector logs is written again, with the draws the generator
//! made for it, and passes the service's verdict and every seat's member verdict; then each refusal the writer makes,
//! and what a writer's entry must and must not share with another.

mod common;

use aeyo_vault::{
    Error,
    cart::{
        derive::GenerationKeys,
        entry::{Actor, Entry, InviteKind, Kind},
        ids,
        keys::{InviteSecret, JoinValue, MemberKeys},
        log::{self, Forbidden, Invalid, Moved, Outcome, Reject, State},
        slot::Reader,
        writer::{self, Plan, Refusal, Written},
    },
    vectors::cart as raw,
};
use common::{
    Draws, Script,
    vecgen::seed,
    vecgen_cart_envelope::account_root,
    vecgen_cart_log::{self, CartLog, Ticket, the_log, ticket},
    vecgen_cart_state::{ARRIVAL, NOW, crossover_log, full_log, logs, opening, two_uses_log},
};
use std::collections::BTreeSet;

/// Every membership key and invite of the vector logs.
struct Ring {
    members: Vec<MemberKeys>,
    tickets: Vec<Ticket>,
}

fn ring() -> Ring {
    let (_, cast) = the_log();
    let (_, x) = opening();
    let (_, two) = two_uses_log();
    let (_, full) = full_log();
    let members = [&cast.a, &cast.b, &cast.b_next, &cast.c, &x.a, &x.a_next, &x.b, &two.a, &two.b, &two.d];
    let mut members: Vec<MemberKeys> = members.map(|m| m.keys.clone()).to_vec();
    members.extend([full.a.keys.clone(), full.b.keys.clone()]);
    let tickets = [cast.invite_link, cast.invite_qr, cast.invite_link_c, cast.invite_dropped];
    let other = ticket(&vecgen_cart_log::crossover_log().vault_id, "cart log crossover invite");
    let tickets =
        tickets.into_iter().chain([x.cx1, x.cx2, x.link1, x.link2, two.t, other]).chain(full.tickets).collect();
    Ring { members, tickets }
}

impl Ring {
    fn member(&self, signing: &[u8; 32]) -> &MemberKeys {
        self.members.iter().find(|m| m.signing_public() == signing).expect("a member of the logs")
    }

    fn ticket(&self, signing: &[u8; 32]) -> &Ticket {
        self.tickets.iter().find(|t| t.keys.signing_public() == signing).expect("an invite of the logs")
    }

    /// The plan that writes `entry` on `state`: the ring's keys for what the entry names.
    fn plan_of<'a>(&'a self, entry: &'a Entry, state: &State, generation: Option<&'a GenerationKeys>) -> Plan<'a> {
        let head = &entry.head;
        let listed = |id: &[u8; 16]| self.member(&state.membership(id).expect("a member of the state").key().signing);
        let actor = match head.actor {
            Actor::Member(id) if head.kind != Kind::Genesis => Some(listed(&id)),
            _ => None,
        };
        let generation = || generation.expect("every entry but genesis seals a previous secret");
        match head.kind {
            Kind::Genesis => {
                Plan::Genesis { founder: self.member(&head.added_member.unwrap().signing), assistants: None }
            }
            Kind::Invite => {
                let i = head.added_invite.unwrap();
                Plan::Invite {
                    actor: actor.unwrap(),
                    generation: generation(),
                    secret: &self.ticket(&i.signing).s,
                    kind: i.kind,
                    not_after: i.not_after,
                    uses: i.uses,
                    floor: head.floor,
                    snapshot: i.snapshot,
                }
            }
            Kind::Join => {
                let Actor::Invite(id) = head.actor else { panic!("a join is by an invite") };
                let t = self.tickets.iter().find(|t| ids::invite_id(&head.vault_id, t.keys.signing_public()) == id);
                Plan::Join {
                    invite: &t.expect("an invite of the logs").keys,
                    member: self.member(&head.added_member.unwrap().signing),
                    generation: generation(),
                    assistants: None,
                }
            }
            Kind::Rotate => {
                Plan::Rotate { actor: actor.unwrap(), generation: generation(), invites: &head.removed_invites }
            }
            Kind::Leave => Plan::Leave { actor: actor.unwrap(), generation: generation() },
            Kind::Remove => {
                Plan::Remove { actor: actor.unwrap(), generation: generation(), members: &head.removed_members }
            }
            Kind::Answer => unreachable!("an answer is in no log of version 2"),
            Kind::Rekey => Plan::Rekey {
                actor: actor.unwrap(),
                successor: self.member(&head.new_keys.unwrap().signing),
                generation: generation(),
                assistants: None,
            },
        }
    }

    /// The reader of a seat after an entry: the member by the key the log lists, or the invite by its secret.
    fn reader(&self, after: &State, vault_id: &[u8; 16], seat: &[u8; 16]) -> Reader {
        match after.membership(seat) {
            Some(m) => Reader::member(*seat, self.member(&m.key().signing)),
            None => Reader::invite(vault_id, &self.ticket(&after.invite(seat).expect("a seat").signing).keys),
        }
    }
}

/// The entry passes the service's verdict at its time and arrival sequence, and every seat after it opens the
/// generation it starts and reaches the writer's state.
fn assert_everyone_opens(ring: &Ring, before: &State, on: Option<&State>, w: &Written, name: &str) {
    let actor = w.entry().head.actor;
    log::service_verdict(on, w.bytes(), &actor, NOW, ARRIVAL).unwrap_or_else(|r| panic!("{name}: {r:?}"));
    let seats = before.seats_after(w.entry());
    assert_eq!(w.keys().is_none(), seats.is_empty(), "{name}: only the erase starts no generation");
    for seat in seats {
        let reader = ring.reader(w.state(), w.state().vault_id(), &seat);
        match log::member_verdict(before, w.bytes(), &reader) {
            Outcome::Apply { secrets: Some(s), state, .. } => {
                assert_eq!(Some(s.new_keys()), w.keys(), "{name}");
                assert_eq!(*state, *w.state(), "{name}: the writer's own next state is the reader's");
            }
            other => panic!("{name}: a seat opens nothing: {other:?}"),
        }
    }
}

#[test]
fn every_entry_of_the_vector_logs_is_written_with_the_generators_draws() {
    let ring = ring();
    let (mut kinds, mut count) = (BTreeSet::new(), 0);
    // The logs of the state vectors, and the opening the entry vectors write.
    for (name, log) in logs().into_iter().chain([("the entry vectors' opening", vecgen_cart_log::crossover_log())]) {
        let mut state = raw::empty_state(log.vault_id);
        for (at, built) in log.built.iter().enumerate() {
            let name = format!("{name}, entry {at}");
            let entry = &built.entry;
            let generation = (at > 0).then(|| log.generation_keys(state.generation()));
            let on = (at > 0).then_some(&state);
            let mut rng = Script::new(built.draws());
            let w = writer::write(on, &ring.plan_of(entry, &state, generation.as_ref()), &mut rng)
                .unwrap_or_else(|r| panic!("{name}: {r:?}"));
            rng.assert_drained();
            assert_eq!(w.bytes(), entry.encode(), "{name}");
            assert_eq!(w.entry(), entry, "{name}");
            assert_eq!(*w.state(), raw::apply(&state, entry, w.bytes()), "{name}");
            assert_everyone_opens(&ring, &state, on, &w, &name);
            kinds.insert((entry.head.kind.code(), entry.head.added_invite.map(|i| i.kind.code())));
            count += 1;
            state = w.state().clone();
        }
    }
    println!("{count} entries written, {} kinds with each invite kind", kinds.len());
    assert!(count >= 60, "{count}");
    assert_eq!(kinds.len(), 9, "the seven kinds, with link, QR code and crossover invites");
}

/// An invite names the membership that added it, for a list of invites out that says whose each is.
#[test]
fn an_invites_maker_is_the_member_whose_entry_added_it() {
    let (mut count, mut makers) = (0, BTreeSet::new());
    for (name, log) in logs().into_iter().chain([("the entry vectors' opening", vecgen_cart_log::crossover_log())]) {
        for (at, built) in log.built.iter().enumerate() {
            let head = &built.entry.head;
            let Some(added) = head.added_invite else { continue };
            let Actor::Member(actor) = head.actor else { panic!("{name}, entry {at}: an invite added by an invite") };
            let state = state_at(&log, at + 1);
            let invite = state.invite(&ids::invite_id(&head.vault_id, &added.signing)).expect("listed");
            assert_eq!(invite.maker, Some(actor), "{name}, entry {at}");
            makers.insert(actor);
            count += 1;
        }
    }
    assert!(count >= 10, "{count}");
    assert!(makers.len() >= 2, "one maker only: the test cannot tell the actor from the founder");
}

fn state_at(log: &CartLog, applied: usize) -> State {
    let bytes = log.bytes();
    let entries: Vec<&[u8]> = bytes[..applied].iter().map(Vec::as_slice).collect();
    raw::fold_unanchored(log.vault_id, &entries).unwrap()
}

/// What a refusal that comes before any draw gives: the script holds none.
#[track_caller]
fn refused_undrawn(state: Option<&State>, plan: &Plan, expected: Refusal) {
    assert_eq!(writer::write(state, plan, &mut Script::new([])).unwrap_err(), expected);
}

#[track_caller]
fn refused(state: &State, plan: &Plan, expected: Reject) {
    assert_eq!(writer::write(Some(state), plan, &mut Draws(0)).unwrap_err(), Refusal::Service(expected));
}

fn forbidden(why: Forbidden) -> Refusal {
    Refusal::Service(Reject::Forbidden(why))
}

fn stranger() -> MemberKeys {
    MemberKeys::derive(&JoinValue::restore(&[4; 32]), &account_root("cart writer stranger"))
}

/// A rotation that removes nothing.
fn rotate<'a>(actor: &'a MemberKeys, generation: &'a GenerationKeys) -> Plan<'a> {
    Plan::Rotate { actor, generation, invites: &[] }
}

#[test]
fn the_writer_refuses_what_it_cannot_write_before_it_draws() {
    let (log, cast) = the_log();
    let gen_at = |applied: usize| log.generation_keys(state_at(&log, applied).generation());
    let (s3, g3) = (state_at(&log, 3), gen_at(3));
    // Which state.
    let second = Plan::Genesis { founder: &cast.a.keys, assistants: None };
    refused_undrawn(Some(&s3), &second, Refusal::Service(Reject::Moved(Moved::IndexNotNext)));
    let kind_not_expected = Refusal::Service(Reject::Invalid(Invalid::KindNotExpected));
    refused_undrawn(None, &rotate(&cast.a.keys, &g3), kind_not_expected);
    let erased = state_at(&log, 12);
    let g = log.generation_keys(erased.generation());
    refused_undrawn(Some(&erased), &rotate(&cast.a.keys, &g), Refusal::Service(Reject::Erased));
    refused_undrawn(Some(&erased), &second, Refusal::Service(Reject::Erased));

    // Who writes: a key the log does not list for a current membership.
    let (gone, g10) = (state_at(&log, 10), gen_at(10));
    let (rekeyed, g6, outsider) = (state_at(&log, 6), gen_at(6), stranger());
    for (keys, state, generation) in [(&outsider, &s3, &g3), (&cast.c.keys, &gone, &g10), (&cast.b.keys, &rekeyed, &g6)]
    {
        refused_undrawn(Some(state), &rotate(keys, generation), forbidden(Forbidden::ActorNotCurrent));
    }

    // A join by an invite that is no seat.
    let d = stranger();
    let (s5, g5) = (state_at(&log, 5), gen_at(5));
    let never = ticket(&log.vault_id, "cart writer never listed");
    for (invite, state, generation, why) in [
        (&cast.invite_link, &s3, &g3, Forbidden::InviteUsed),
        (&cast.invite_qr, &s5, &g5, Forbidden::InviteDropped),
        (&never, &s3, &g3, Forbidden::ActorNotCurrent),
    ] {
        let join = Plan::Join { invite: &invite.keys, member: &d, generation, assistants: None };
        refused_undrawn(Some(state), &join, forbidden(why));
    }

    // Keys that are not the current generation's.
    let earlier = log.generation_keys(s3.generation() - 1);
    let elsewhere = raw::generation_keys(&[9; 16], s3.generation(), &seed("cart writer elsewhere"));
    for generation in [&earlier, &elsewhere] {
        let wrong = Refusal::Writer(Error::KeysNotCurrentGeneration);
        refused_undrawn(Some(&s3), &rotate(&cast.a.keys, generation), wrong);
    }

    // A head counts its removed ids with a u8.
    let many: Vec<[u8; 16]> = (0..=255).map(|i| [i; 16]).collect();
    let over = Plan::Rotate { actor: &cast.a.keys, generation: &g3, invites: &many };
    refused_undrawn(Some(&s3), &over, Refusal::Writer(Error::EntryRemovedTooMany));
}

#[test]
fn the_writer_refuses_what_the_service_would() {
    let (log, cast) = the_log();
    let gen_at = |applied: usize| log.generation_keys(state_at(&log, applied).generation());
    let a = &cast.a.keys;
    let (s1, g1) = (state_at(&log, 1), gen_at(1));
    let (s3, g3) = (state_at(&log, 3), gen_at(3));
    let invite = |generation, secret, kind, uses, floor, snapshot| Plan::Invite {
        actor: a,
        generation,
        secret,
        kind,
        not_after: NOW,
        uses,
        floor,
        snapshot,
    };
    let fresh = InviteSecret::restore(&seed("cart writer invite"));
    let malformed = |e| Reject::Invalid(Invalid::Malformed(e));

    let (myself, nobody) = ([cast.a_id], []);
    let remove = |members| Plan::Remove { actor: a, generation: &g3, members };
    refused(&s3, &remove(&myself), Reject::Forbidden(Forbidden::RemovesSelf));
    refused(&s3, &remove(&nobody), malformed(Error::EntryRemovedMemberCount));
    let gone = state_at(&log, 10);
    let remove_c = [cast.c_id];
    let plan = Plan::Remove { actor: a, generation: &gen_at(10), members: &remove_c };
    refused(&gone, &plan, Reject::Forbidden(Forbidden::RemovedNotMember));
    let (s5, g5) = (state_at(&log, 5), gen_at(5));
    let dead = [ids::invite_id(&log.vault_id, cast.invite_qr.keys.signing_public())];
    let plan = Plan::Rotate { actor: a, generation: &g5, invites: &dead };
    refused(&s5, &plan, Reject::Forbidden(Forbidden::RemovedNotInvite));

    let plan = invite(&g1, &fresh, InviteKind::Link, 0, 0, [0; 32]);
    refused(&s1, &plan, malformed(Error::EntryInviteUses));
    let plan = invite(&g1, &fresh, InviteKind::Crossover, 1, 0, [1; 32]);
    refused(&s1, &plan, malformed(Error::EntryFieldNotZero));
    let plan = invite(&g1, &fresh, InviteKind::Crossover, 1, 1, [0; 32]);
    refused(&s1, &plan, Reject::Forbidden(Forbidden::InviteFloor));
    let (s2, g2) = (state_at(&log, 2), gen_at(2));
    let plan = invite(&g2, &fresh, InviteKind::Crossover, 1, 0, [0; 32]);
    refused(&s2, &plan, Reject::Forbidden(Forbidden::OpeningOver));

    // Nothing is listed twice.
    let listed = Reject::Invalid(Invalid::KeyListed);
    let plan =
        Plan::Rekey { actor: &cast.b_next.keys, successor: &cast.b.keys, generation: &gen_at(6), assistants: None };
    refused(&state_at(&log, 6), &plan, listed);
    let plan = invite(&g5, &cast.invite_qr.s, InviteKind::Qr, 1, 9, [0; 32]);
    refused(&s5, &plan, listed);
    let plan = Plan::Join {
        invite: &cast.invite_link_c.keys,
        member: &cast.b_next.keys,
        generation: &gen_at(7),
        assistants: None,
    };
    refused(&state_at(&log, 7), &plan, listed);

    // The last generation has no next one.
    let last = raw::with_generation(s3.clone(), u32::MAX);
    let plan = Plan::Rotate { actor: a, generation: &g3, invites: &[] };
    refused(&last, &plan, Reject::Invalid(Invalid::GenerationExhausted));

    // A full cart takes no invite.
    let (full, w) = full_log();
    let state = state_at(&full, 32);
    let generation = full.generation_keys(state.generation());
    let thirty_third = Plan::Invite {
        actor: &w.a.keys,
        generation: &generation,
        secret: &w.tickets[31].s,
        kind: InviteKind::Link,
        not_after: NOW,
        uses: 1,
        floor: 40,
        snapshot: [0; 32],
    };
    refused(&state, &thirty_third, Reject::Forbidden(Forbidden::CartFull));
}

/// `now` against `not_after` and a floor against the arrival sequence are the service's alone: the writer writes them,
/// and the service answers.
#[test]
fn the_writer_leaves_the_services_checks_to_it() {
    let (log, cast) = the_log();
    let (s1, g1) = (state_at(&log, 1), log.generation_keys(1));
    let secret = InviteSecret::restore(&seed("cart writer invite"));
    for (not_after, floor, at_service) in [
        (1, 7, Forbidden::NotAfterPassed),
        (u64::MAX, 7, Forbidden::LifetimeTooLong),
        (NOW, u64::MAX, Forbidden::InviteFloor),
    ] {
        let plan = Plan::Invite {
            actor: &cast.a.keys,
            generation: &g1,
            secret: &secret,
            kind: InviteKind::Link,
            not_after,
            uses: 1,
            floor,
            snapshot: [0; 32],
        };
        let w = writer::write(Some(&s1), &plan, &mut Draws(0)).unwrap();
        let got = log::service_verdict(Some(&s1), w.bytes(), &w.entry().head.actor, NOW - 1, ARRIVAL);
        assert_eq!(got, Err(Reject::Forbidden(at_service)));
    }
}

#[test]
fn a_rotation_takes_its_invites_in_any_order() {
    let (log, w) = full_log();
    let state = state_at(&log, 32);
    let generation = log.generation_keys(state.generation());
    let id = |t: &Ticket| ids::invite_id(&log.vault_id, t.keys.signing_public());
    let (one, two) = (id(&w.tickets[0]), id(&w.tickets[1]));
    let (low, high) = (one.min(two), one.max(two));
    let plan = Plan::Rotate { actor: &w.a.keys, generation: &generation, invites: &[high, low, high] };
    let written = writer::write(Some(&state), &plan, &mut Draws(0)).unwrap();
    assert_eq!(written.entry().head.removed_invites, [low, high]);
}

/// §7.3 step 4: an invite signed again after a `409` keeps its `s`, floor and snapshot, and shares no draw with the
/// attempt before it.
#[test]
fn a_retry_shares_no_draw() {
    let (log, cast) = the_log();
    let secret = InviteSecret::restore(&seed("cart writer invite"));
    let first_head = state_at(&log, 3);
    let second_head = state_at(&log, 4);
    let mut rng = Draws(0);
    let mut invite = |state: &State| {
        let generation = log.generation_keys(state.generation());
        let plan = Plan::Invite {
            actor: &cast.a.keys,
            generation: &generation,
            secret: &secret,
            kind: InviteKind::Link,
            not_after: NOW,
            uses: 1,
            floor: 7,
            snapshot: [8; 32],
        };
        writer::write(Some(state), &plan, &mut rng).unwrap()
    };
    let first = invite(&first_head);
    let second = invite(&second_head);
    assert_eq!(rng.0, (1 + first.entry().slots.len() + 1 + second.entry().slots.len()) as u64);
    assert_ne!(first.keys().unwrap().secret(), second.keys().unwrap().secret(), "G_new");
    let ephemerals = |w: &Written| w.entry().slots.iter().map(|s| s.enc).collect::<Vec<_>>();
    for enc in ephemerals(&second) {
        assert!(!ephemerals(&first).contains(&enc), "a slot's seed");
    }
}

/// §7.8: the last membership's leave is the erase, with no slot, commitment or previous secret, every invite removed,
/// the crossover's among them. It draws nothing, the service appends it, and nothing follows.
#[test]
fn the_last_leave_is_written_as_the_erase() {
    let (log, x) = crossover_log();
    let state = state_at(&log, 8);
    assert_eq!(state.members().count(), 1);
    let generation = log.generation_keys(state.generation());
    let plan = Plan::Leave { actor: &x.b.keys, generation: &generation };
    let w = writer::write(Some(&state), &plan, &mut Script::new([])).unwrap();
    let head = &w.entry().head;
    assert!(w.entry().is_erase() && w.entry().slots.is_empty() && w.entry().previous_secret.is_none());
    assert_eq!((head.kind, head.commitment, w.keys()), (Kind::Leave, [0; 32], None));
    assert_eq!(head.removed_invites, [ids::invite_id(&log.vault_id, x.cx2.keys.signing_public())]);
    assert!(w.state().erased());
    let actor = head.actor;
    assert_eq!(log::service_verdict(Some(&state), w.bytes(), &actor, NOW, ARRIVAL).map(drop), Ok(()));
    assert_eq!(log::service_verdict(Some(w.state()), w.bytes(), &actor, NOW, ARRIVAL), Err(Reject::Erased));
    refused_undrawn(Some(w.state()), &plan, Refusal::Service(Reject::Erased));
}
