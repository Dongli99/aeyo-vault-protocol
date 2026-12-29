//! Version 3 of a cart vault (`CART.md` §0, §6, §7.10): the members' answers, when the cart is open and who has a slot,
//! what the service and every reader say of every entry and of each of its fields changed, and what an assistant may
//! not do. Every log here is written by the crate's own writer.

mod common;

use aeyo_vault::{
    aead,
    cart::{
        entry::{Actor, Answer, Entry, InviteKind, Keys, Kind, Slot as EntrySlot},
        envelope::{self, AssistantBatch, Batch, Lookup, Verdict},
        ids,
        keys::{AssistantKeys, AssistantRoot, InviteKeys, InviteSecret, JoinValue, MemberKeys, draw_lane},
        log::{self, Anchor, Broken, Forbidden, Invalid, OpenLog, Outcome, Reject, State, StopReason, service_verdict},
        request::{self, Authoriser},
        slot::{Reader, SecretRefusal},
        snapshot::{Coverage, Snapshot},
        writer::{self, Plan, Refusal, Written},
    },
    eddsa,
    entry::DeviceKind,
    envelope::size_class,
    vectors::cart as raw,
};
use common::{Draws, vecgen::seed};
use std::collections::BTreeSet;

/// The service's time, and the arrival sequence it has reached.
const NOW: u64 = 1_000_000_000_000;
const ARRIVAL: u64 = 1_000;
/// A link's `not_after`: a day on.
const NOT_AFTER: u64 = NOW + 24 * 60 * 60 * 1000;

/// One account: its join value for the cart, and its keys under the root it has now.
#[derive(Clone)]
struct Account {
    name: &'static str,
    j: JoinValue,
    roots: u32,
    member: MemberKeys,
    assistants: AssistantKeys,
}

impl Account {
    fn new(name: &'static str) -> Account {
        let j = JoinValue::restore(&seed(&format!("v3 join {name}")));
        let (member, assistants) = Account::keys(name, 1, &j);
        Account { name, j, roots: 1, member, assistants }
    }

    fn keys(name: &str, root: u32, j: &JoinValue) -> (MemberKeys, AssistantKeys) {
        let account = seed(&format!("v3 account root {name} {root}"));
        let assistant = seed(&format!("v3 assistant root {name} {root}"));
        // The assistants' keys as an assistant derives them, from its own root alone.
        let theirs = AssistantKeys::derive(j, &AssistantRoot::restore(&assistant));
        (MemberKeys::derive(j, &raw::account_root_from(&account, &assistant)), theirs)
    }

    /// The same account under a newer root.
    fn newer(&self) -> Account {
        let roots = self.roots + 1;
        let (member, assistants) = Account::keys(self.name, roots, &self.j);
        Account { roots, member, assistants, ..self.clone() }
    }
}

/// An invite written into a cart.
#[derive(Clone)]
struct Ticket {
    keys: InviteKeys,
    id: [u8; 16],
}

/// Who signs an entry, and whose key a join's or a re-key's proof is under: what an edited entry is signed again with.
#[derive(Clone)]
struct Signing {
    member: Option<MemberKeys>,
    invite: Option<InviteKeys>,
    prover: Option<MemberKeys>,
}

impl Signing {
    fn member(keys: &MemberKeys) -> Signing {
        Signing { member: Some(keys.clone()), invite: None, prover: None }
    }

    fn resign(&self, e: &mut Entry) {
        if let Some(prover) = &self.prover {
            raw::prove(e, prover);
        }
        match (&self.member, &self.invite) {
            (Some(m), _) => raw::sign_member(e, m),
            (_, Some(i)) => raw::sign_invite(e, i),
            _ => unreachable!("every entry is signed"),
        }
    }
}

/// An entry as it was written: its bytes, the state it was written on, who signed, the accounts after it and the
/// invites written by then.
#[derive(Clone)]
struct Step {
    bytes: Vec<u8>,
    before: Option<State>,
    after: State,
    signing: Signing,
    accounts: Vec<Account>,
    tickets: Vec<Ticket>,
}

struct Cart {
    steps: Vec<Step>,
    /// Each account that was ever a member, with the keys it has now.
    accounts: Vec<Account>,
    tickets: Vec<Ticket>,
    /// The generation secrets, `g` at `g − 1`.
    secrets: Vec<[u8; 32]>,
    draws: Draws,
}

impl Cart {
    fn state(&self) -> &State {
        &self.steps.last().expect("a genesis").after
    }

    fn vault_id(&self) -> [u8; 16] {
        *self.state().vault_id()
    }

    fn genesis(founder: &str, yes: bool) -> Cart {
        let a = Account::new(Box::leak(founder.to_owned().into_boxed_str()));
        let mut draws = Draws(0);
        let plan = Plan::Genesis { founder: &a.member, yes };
        let written = writer::write(None, &plan, &mut draws).unwrap();
        let mut cart = Cart { steps: vec![], accounts: vec![a.clone()], tickets: vec![], secrets: vec![], draws };
        cart.push(None, written, Signing::member(&a.member));
        cart
    }

    fn push(&mut self, before: Option<State>, written: Written, signing: Signing) {
        if let Some(keys) = written.keys() {
            self.secrets.push(*keys.secret());
        }
        self.steps.push(Step {
            bytes: written.bytes().to_vec(),
            before,
            after: written.state().clone(),
            signing,
            accounts: self.accounts.clone(),
            tickets: self.tickets.clone(),
        });
    }

    fn account(&self, name: &str) -> Account {
        self.accounts.iter().find(|a| a.name == name).unwrap_or_else(|| panic!("{name}")).clone()
    }

    fn member_id(&self, name: &str) -> [u8; 16] {
        let first = Account::new(Box::leak(name.to_owned().into_boxed_str())).member;
        ids::member_id(&self.vault_id(), first.signing_public())
    }

    fn assistants_id(&self, name: &str) -> [u8; 16] {
        ids::assistants_id(&self.vault_id(), &self.member_id(name))
    }

    fn generation_keys(&self) -> aeyo_vault::cart::derive::GenerationKeys {
        let g = self.state().generation();
        raw::generation_keys(&self.vault_id(), g, &self.secrets[g as usize - 1])
    }

    /// Writes `plan` on the head, signed as `signing` says.
    fn write(&mut self, plan: &Plan, signing: Signing) {
        let before = self.state().clone();
        let written = writer::write(Some(&before), plan, &mut self.draws).unwrap();
        self.push(Some(before), written, signing);
    }

    fn try_write(&mut self, plan: &Plan) -> Result<Written, Refusal> {
        let before = self.state().clone();
        writer::write(Some(&before), plan, &mut self.draws)
    }

    fn invite(&mut self, by: &str) -> usize {
        let secret = InviteSecret::restore(&seed(&format!("v3 invite {}", self.tickets.len())));
        let keys = InviteKeys::derive(&secret);
        let id = ids::invite_id(&self.vault_id(), keys.signing_public());
        let at = self.tickets.len();
        self.tickets.push(Ticket { keys, id });
        let (actor, generation) = (self.account(by), self.generation_keys());
        let plan = Plan::Invite {
            actor: &actor.member,
            generation: &generation,
            secret: &secret,
            kind: InviteKind::Link,
            not_after: NOT_AFTER,
            uses: 1,
            floor: 0,
            snapshot: [7; 32],
        };
        self.write(&plan, Signing::member(&actor.member));
        at
    }

    fn join(&mut self, ticket: usize, name: &str, yes: bool) {
        let newcomer = Account::new(Box::leak(name.to_owned().into_boxed_str()));
        self.accounts.push(newcomer.clone());
        let (invite, generation) = (self.tickets[ticket].keys.clone(), self.generation_keys());
        let plan = Plan::Join { invite: &invite, member: &newcomer.member, generation: &generation, yes };
        let signing = Signing { member: None, invite: Some(invite.clone()), prover: Some(newcomer.member.clone()) };
        self.write(&plan, signing);
    }

    /// `join` by a fresh invite of `by`'s.
    fn admit(&mut self, by: &str, name: &str, yes: bool) {
        let ticket = self.invite(by);
        self.join(ticket, name, yes);
    }

    fn answer(&mut self, by: &str, yes: bool) {
        let (actor, generation) = (self.account(by), self.generation_keys());
        let plan = Plan::Answer { actor: &actor.member, generation: &generation, yes };
        self.write(&plan, Signing::member(&actor.member));
    }

    fn rekey(&mut self, by: &str) {
        let (old, generation) = (self.account(by), self.generation_keys());
        let new = old.newer();
        let at = self.accounts.iter().position(|a| a.name == by).unwrap();
        self.accounts[at] = new.clone();
        let plan = Plan::Rekey { actor: &old.member, successor: &new.member, generation: &generation };
        let signing = Signing { member: Some(old.member.clone()), invite: None, prover: Some(new.member.clone()) };
        self.write(&plan, signing);
    }

    fn leave(&mut self, by: &str) {
        let (actor, generation) = (self.account(by), self.generation_keys());
        let plan = Plan::Leave { actor: &actor.member, generation: &generation };
        self.write(&plan, Signing::member(&actor.member));
    }

    fn remove(&mut self, by: &str, gone: &str) {
        let (actor, generation) = (self.account(by), self.generation_keys());
        let members = [self.member_id(gone)];
        let plan = Plan::Remove { actor: &actor.member, generation: &generation, members: &members };
        self.write(&plan, Signing::member(&actor.member));
    }

    fn rotate(&mut self, by: &str, tickets: &[usize]) {
        let (actor, generation) = (self.account(by), self.generation_keys());
        let invites: Vec<[u8; 16]> = tickets.iter().map(|&t| self.tickets[t].id).collect();
        let plan = Plan::Rotate { actor: &actor.member, generation: &generation, invites: &invites };
        self.write(&plan, Signing::member(&actor.member));
    }

    fn bytes(&self) -> Vec<&[u8]> {
        self.steps.iter().map(|s| s.bytes.as_slice()).collect()
    }

    fn open_log(&self, entries: usize, anchor: &Anchor, reader: &Reader) -> OpenLog {
        log::open_log(self.vault_id(), &self.bytes()[..entries], anchor, reader).unwrap()
    }

    /// An assistant's reading of the whole log, anchored as one is.
    fn assistant_reads(&self, name: &str) -> OpenLog {
        let account = self.account(name);
        let member_id = self.member_id(name);
        let anchor = Anchor::Assistant { member_id, keys: &account.assistants };
        let reader = Reader::assistant(&self.vault_id(), &member_id, &account.assistants);
        self.open_log(self.steps.len(), &anchor, &reader)
    }

    /// The generations the reading reaches.
    fn reached(log: &OpenLog) -> Vec<u32> {
        log.keys().iter().map(|k| k.generation()).collect()
    }
}

/// §6.3's slot labels, from a state's memberships, invites and answers alone, by the rule of §0 written out again.
fn labels_of(state: &State) -> BTreeSet<[u8; 16]> {
    let members: Vec<_> = state.members().collect();
    let invites: Vec<_> = state.seated_invites().collect();
    let mut labels: BTreeSet<[u8; 16]> = members.iter().map(|m| *m.id()).chain(invites.iter().map(|i| i.id)).collect();
    let yes = members.iter().all(|m| m.assistants().is_some());
    if yes && !members.is_empty() && 2 * members.len() + invites.len() <= 32 {
        labels.extend(members.iter().map(|m| ids::assistants_id(state.vault_id(), m.id())));
    }
    labels
}

/// Every entry's slots are those the rule says, and `open` says what `expected` does after each, from the entry
/// `from` on.
fn assert_open(cart: &Cart, from: usize, expected: &[bool]) {
    assert_eq!(from + expected.len(), cart.steps.len(), "an expectation per entry");
    for (step, &open) in cart.steps[from..].iter().zip(expected) {
        assert_eq!(step.after.open(), open, "open after entry {}", step.after.entries() - 1);
    }
    for step in &cart.steps {
        let entry = Entry::parse(&step.bytes).unwrap();
        let labels: Vec<[u8; 16]> = entry.slots.iter().map(|s| s.label).collect();
        let want: Vec<[u8; 16]> = labels_of(&step.after).into_iter().collect();
        assert_eq!(labels, want, "the slots of entry {}", step.after.entries() - 1);
    }
}

// ---- the logs -------------------------------------------------------------------------------------------------------

/// A founder's yes, a join that closes and one that does not, a yes taken back and given again, a re-key, leaves and a
/// remove that open the cart.
fn mixed() -> Cart {
    let mut c = Cart::genesis("a", true); // 0, open
    c.admit("a", "b", false); // 1 open, 2 closed
    c.answer("b", true); // 3 open
    c.answer("a", false); // 4 closed
    c.answer("a", true); // 5 open: the same key again
    c.admit("b", "c", true); // 6, 7 open
    c.rekey("b"); // 8 open
    c.leave("c"); // 9 open
    c.answer("b", false); // 10 closed
    c.remove("a", "b"); // 11 open: a remove opens it
    c.admit("a", "d", false); // 12 open, 13 closed
    c.leave("d"); // 14 open: a leave opens it
    c.rotate("a", &[]); // 15
    c.rekey("a"); // 16
    c
}

const MIXED: [bool; 17] =
    [true, true, false, true, false, true, true, true, true, true, false, true, true, false, true, true, true];

/// A cart of version 2 whose first yes is a join's.
fn first_yes_a_joins() -> Cart {
    let mut c = Cart::genesis("a", false); // 0 version 2
    c.admit("a", "b", true); // 1, 2: version 3 begins, closed since a says none
    c.admit("a", "c", false); // 3, 4
    c.answer("a", true); // 5
    c.answer("c", true); // 6 open
    c.rekey("b"); // 7
    c.invite("c"); // 8
    c.rotate("a", &[2]); // 9
    c
}

/// A cart of version 2 whose first yes is an answer's.
fn first_yes_an_answers() -> Cart {
    let mut c = Cart::genesis("a", false);
    c.admit("a", "b", false); // 1, 2
    c.answer("a", true); // 3: version 3 begins
    c.answer("b", true); // 4 open
    c
}

/// Sixteen members who all say yes, then a seventeenth's invite, its join and its leave.
fn sixteen_and_seventeen() -> Cart {
    const NAMES: [&str; 17] = [
        "m00", "m01", "m02", "m03", "m04", "m05", "m06", "m07", "m08", "m09", "m10", "m11", "m12", "m13", "m14", "m15",
        "m16",
    ];
    let mut c = Cart::genesis(NAMES[0], true);
    for name in &NAMES[1..16] {
        c.admit(NAMES[0], name, true);
    }
    assert_eq!(c.state().members().count(), 16);
    assert!(c.state().open(), "sixteen members, all yes");
    let ticket = c.invite(NAMES[0]);
    c.join(ticket, NAMES[16], true);
    c.leave(NAMES[16]);
    c
}

/// Invites that fill the 32 seats, and one rotated away.
fn thirty_two() -> Cart {
    let mut c = Cart::genesis("a", true);
    for _ in 0..31 {
        c.invite("a");
    }
    c.rotate("a", &[0]);
    c
}

#[test]
fn the_cart_is_open_and_the_slots_follow_it() {
    assert_open(&mixed(), 0, &MIXED);
    assert_open(&first_yes_a_joins(), 0, &[false, false, false, false, false, false, true, true, true, true]);
    assert_open(&first_yes_an_answers(), 0, &[false, false, false, false, true]);

    let sixteen = sixteen_and_seventeen();
    let n = sixteen.steps.len();
    // Genesis, then an invite and a join for each of fifteen; then the 17th's invite, its join and its leave.
    let mut expected = vec![true; n - 3];
    expected.extend([false, false, true]);
    assert_open(&sixteen, 0, &expected);
    assert_eq!(Entry::parse(&sixteen.steps[n - 4].bytes).unwrap().slots.len(), 32, "the widest open cart");

    let full = thirty_two();
    // 30 seated invites and one member make 32; the 31st closes it; rotating one away opens it again.
    let mut expected = vec![true; 31];
    expected.extend([false, true]);
    assert_open(&full, 0, &expected);
}

/// The 33rd seat is the service's to refuse, and no member's: §6.5.
#[test]
fn a_member_checks_no_cap_on_seats_and_the_open_32_it_does() {
    let mut c = thirty_two();
    c.invite("a");
    let secret = InviteSecret::restore(&seed("v3 one seat too many"));
    let (actor, generation) = (c.account("a"), c.generation_keys());
    let plan = Plan::Invite {
        actor: &actor.member,
        generation: &generation,
        secret: &secret,
        kind: InviteKind::Link,
        not_after: NOT_AFTER,
        uses: 1,
        floor: 0,
        snapshot: [7; 32],
    };
    assert_eq!(
        c.try_write(&plan).unwrap_err(),
        Refusal::Service(Reject::Forbidden(Forbidden::CartFull)),
        "the writer keeps the service's cap"
    );
}

// ---- the service and a member ---------------------------------------------------------------------------------------

/// What a changed field breaks among the sealed parts only a member opens, where the service takes the entry.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Breaks {
    /// The head, the slots' associated data: every slot.
    Head,
    /// The one reader's slot, and every other holder's previous secret, sealed over all the slots.
    Slot([u8; 16]),
    PreviousSecret,
    /// Nothing a member can take: the service refuses it, and so does every reader, with the same reason.
    Refused,
}

impl Breaks {
    /// The fault a reader that holds a slot finds, in an entry that carries a previous secret or, as genesis, none.
    fn fault(self, label: &[u8; 16], sealed_previous: bool) -> Option<SecretRefusal> {
        use SecretRefusal::*;
        match self {
            Breaks::Head => Some(SlotDoesNotOpen),
            Breaks::Slot(slot) if slot == *label => Some(SlotDoesNotOpen),
            Breaks::Slot(_) | Breaks::PreviousSecret => sealed_previous.then_some(PreviousSecretDoesNotOpen),
            Breaks::Refused => None,
        }
    }
}

struct Mutation {
    what: String,
    breaks: Breaks,
    /// Set where only the service refuses, as §6.5 says: with this reason, while a member takes it as `breaks` says.
    service_only: Option<Reject>,
    edit: Box<dyn Fn(&mut Entry)>,
}

fn mutation(what: impl Into<String>, breaks: Breaks, edit: impl Fn(&mut Entry) + 'static) -> Mutation {
    Mutation { what: what.into(), breaks, service_only: None, edit: Box::new(edit) }
}

fn service_alone(what: &str, why: Forbidden, edit: impl Fn(&mut Entry) + 'static) -> Mutation {
    let mut m = mutation(what, Breaks::Head, edit);
    m.service_only = Some(Reject::Forbidden(why));
    m
}

/// A key no log lists.
fn fresh_keys() -> Keys {
    let other = Account::new("another");
    Keys { signing: *other.assistants.signing_public(), hpke: *other.assistants.hpke_public() }
}

/// Every field of an entry, changed in turn. `step` is the entry as written, whose state before it names keys a yes may
/// not list.
fn mutations(e: &Entry, step: &Step, holders: &[[u8; 16]]) -> Vec<Mutation> {
    use Breaks::*;
    let version3 = e.head.answer.is_some();
    let mut all = vec![
        mutation("vault id", Refused, |e| e.head.vault_id[0] ^= 1),
        mutation("index", Refused, |e| e.head.index += 1),
        mutation("prev", Refused, |e| e.head.prev[0] ^= 1),
        mutation("generation", Refused, |e| e.head.generation += 1),
        mutation("commitment", Head, |e| e.head.commitment[0] ^= 1),
        mutation("a removed id no member", Refused, |e| e.head.removed_members.push([0xee; 16])),
        mutation("a removed id no invite", Refused, |e| e.head.removed_invites.push([0xee; 16])),
        mutation("no slot", Refused, |e| e.slots.clear()),
        mutation("a slot fewer", Refused, |e| {
            e.slots.pop();
        }),
        mutation("a slot more", Refused, |e| {
            e.slots.push(EntrySlot { label: [0xff; 16], ..e.slots[0] });
        }),
        mutation("a slot's label", Refused, |e| e.slots.last_mut().unwrap().label[15] ^= 1),
    ];
    // Each slot alike: in a wide entry the first two, a middle one and the last two stand for them.
    let sample: Vec<[u8; 16]> = match holders.len() {
        n if n > 5 => [0, 1, n / 2, n - 2, n - 1].into_iter().map(|i| holders[i]).collect(),
        _ => holders.to_vec(),
    };
    for label in sample {
        if let Some(at) = e.slots.iter().position(|s| s.label == label) {
            all.push(mutation(format!("slot {at} key"), Slot(label), move |e| e.slots[at].enc[0] ^= 1));
            all.push(mutation(format!("slot {at} box"), Slot(label), move |e| e.slots[at].ciphertext[0] ^= 1));
        }
    }
    if e.previous_secret.is_some() {
        all.push(mutation("previous secret", PreviousSecret, |e| e.previous_secret.as_mut().unwrap()[0] ^= 1));
    }
    if version3 {
        // As version 2 the answer is gone; an answer entry is then of a kind that version does not know.
        all.push(mutation("version 2", if e.head.kind == Kind::Answer { Refused } else { Head }, |e| {
            e.head.answer = None
        }));
        // What a changed answer breaks depends on the log: whether the cart's open moves with it, and whether the new
        // keys may be listed. So these are asserted below, case by case.
    }
    if let Some(keys) = e.head.added_member {
        let hpke = fresh_keys().hpke;
        all.push(mutation("the added HPKE key", Head, move |e| e.head.added_member.as_mut().unwrap().hpke = hpke));
        all.push(mutation("the added HPKE key of low order", Refused, |e| {
            e.head.added_member.as_mut().unwrap().hpke = [0; 32]
        }));
        let signing = fresh_keys().signing;
        all.push(mutation("the added signing key", Refused, move |e| {
            e.head.added_member = Some(Keys { signing, ..keys })
        }));
    }
    if let Some(keys) = e.head.new_keys {
        let hpke = fresh_keys().hpke;
        all.push(mutation("the new HPKE key", Head, move |e| e.head.new_keys.as_mut().unwrap().hpke = hpke));
        let signing = fresh_keys().signing;
        all.push(mutation("the new signing key", Refused, move |e| e.head.new_keys = Some(Keys { signing, ..keys })));
        all.push(mutation("floor", Refused, |e| e.head.floor += 1));
    }
    if e.head.added_invite.is_some() {
        let invite =
            |f: fn(&mut aeyo_vault::cart::entry::Invite)| move |e: &mut Entry| f(e.head.added_invite.as_mut().unwrap());
        all.push(mutation("the invite's HPKE key", Head, invite(|i| i.hpke = fresh_keys().hpke)));
        all.push(mutation("the invite's uses", Head, invite(|i| i.uses = 2)));
        all.push(mutation("the invite's snapshot", Head, invite(|i| i.snapshot[0] ^= 1)));
        all.push(mutation("the invite's signing key", Refused, invite(|i| i.signing = fresh_keys().signing)));
        all.push(service_alone("a not_after that passed", Forbidden::NotAfterPassed, invite(|i| i.not_after = NOW)));
        all.push(service_alone(
            "a lifetime too long",
            Forbidden::LifetimeTooLong,
            invite(|i| i.not_after = NOW + 1000 * 24 * 60 * 60 * 1000),
        ));
        all.push(service_alone("a floor past the arrival", Forbidden::InviteFloor, |e| e.head.floor = ARRIVAL + 1));
    }
    // Every yes of another kind is asserted by the answer cases; a yes the kind must not have is a layout.
    if version3 && !matches!(e.head.kind, Kind::Genesis | Kind::Join | Kind::Answer | Kind::Rekey) {
        all.push(mutation("a yes this kind has none of", Refused, |e| e.head.answer = Some(Answer::Yes(fresh_keys()))));
    }
    // Nor is a yes the key the entry adds as its member's.
    if let (Some(Answer::Yes(_)), Some(added)) = (e.head.answer, e.head.added_member.or(e.head.new_keys)) {
        all.push(mutation("a yes listing the entry's own member key", Refused, move |e| {
            e.head.answer = Some(Answer::Yes(Keys { signing: added.signing, ..fresh_keys() }))
        }));
    }
    // The yes a log lists, which no entry but an answer may list again.
    if let (Some(Answer::Yes(_)), Some(before)) = (e.head.answer, &step.before) {
        let listed: Vec<Keys> = before.memberships().filter_map(|m| m.assistants().copied()).collect();
        for (i, keys) in listed.into_iter().enumerate() {
            let own =
                before.memberships().any(|m| Actor::Member(*m.id()) == e.head.actor && m.assistants() == Some(&keys));
            let relisting = own && e.head.kind == Kind::Answer;
            all.push(mutation(format!("a yes listing key {i}"), if relisting { Head } else { Refused }, move |e| {
                e.head.answer = Some(Answer::Yes(keys))
            }));
        }
        let member = before.members().next().map(|m| m.key().signing);
        if let Some(signing) = member {
            all.push(mutation("a yes listing a member's key", Refused, move |e| {
                e.head.answer = Some(Answer::Yes(Keys { signing, ..fresh_keys() }))
            }));
        }
        let weak = Keys { signing: fresh_keys().signing, hpke: [0; 32] };
        all.push(mutation("a yes with an HPKE key of low order", Refused, move |e| {
            e.head.answer = Some(Answer::Yes(weak))
        }));
    }
    all
}

/// Who reads an entry: each account as a member and as its assistants, each invite, and someone who was never there,
/// each by its label and with the HPKE public key it holds.
fn readers(step: &Step, vault_id: &[u8; 16]) -> Vec<([u8; 16], Reader, [u8; 32])> {
    let mut readers = vec![];
    for a in &step.accounts {
        let id = ids::member_id(vault_id, Account::new(a.name).member.signing_public());
        readers.push((id, Reader::member(id, &a.member), *a.member.hpke_public()));
        let assistants_id = ids::assistants_id(vault_id, &id);
        let reader = Reader::assistant(vault_id, &id, &a.assistants);
        readers.push((assistants_id, reader, *a.assistants.hpke_public()));
    }
    for t in &step.tickets {
        readers.push((t.id, Reader::invite(vault_id, &t.keys), *t.keys.hpke_public()));
    }
    let outsider = Account::new("an outsider");
    let id = ids::member_id(vault_id, outsider.member.signing_public());
    readers.push((id, Reader::member(id, &outsider.member), *outsider.member.hpke_public()));
    readers
}

/// Whether a reader holds a slot of `entry`: its label has one, and where the log then lists a key for that label, a
/// membership's or its assistants', it is the reader's own.
fn holds(before: &State, entry: &Entry, bytes: &[u8], label: &[u8; 16], hpke: &[u8; 32]) -> bool {
    let after = raw::apply(before, entry, bytes);
    let listed = after.membership(label).map(|m| m.key().hpke).or_else(|| {
        let theirs = after.memberships().find(|m| m.assistants_id() == label);
        theirs.and_then(|m| m.assistants()).map(|k| k.hpke)
    });
    listed.is_none_or(|k| k == *hpke) && entry.slots.iter().any(|s| s.label == *label)
}

/// One entry, checked by the service and by every reader, honest and with each field changed.
fn agree(cart: &Cart, at: usize) -> usize {
    let step = &cart.steps[at];
    let honest = Entry::parse(&step.bytes).unwrap();
    let state = match &step.before {
        Some(state) => state.clone(),
        None => raw::empty_state(cart.vault_id()),
    };
    let verdict = |bytes: &[u8], actor: &Actor| service_verdict(step.before.as_ref(), bytes, actor, NOW, ARRIVAL);
    let (_, after) = verdict(&step.bytes, &honest.head.actor).unwrap_or_else(|r| panic!("entry {at}: {r:?}"));
    assert_eq!(after, step.after, "entry {at}");

    let readers = readers(step, after.vault_id());
    for (label, reader, hpke) in &readers {
        let got = log::member_verdict(&state, &step.bytes, reader);
        let Outcome::Apply { state: applied, secrets, .. } = got else { panic!("entry {at}, {label:?}: {got:?}") };
        assert_eq!(*applied, after, "entry {at}: a member's state is the service's");
        assert_eq!(secrets.is_some(), holds(&state, &honest, &step.bytes, label, hpke), "entry {at}, {label:?}: opens");
    }

    let holders = |r: &&([u8; 16], Reader, [u8; 32])| holds(&state, &honest, &step.bytes, &r.0, &r.2);
    let holders: Vec<[u8; 16]> = readers.iter().filter(holders).map(|r| r.0).collect();
    let mutations = mutations(&honest, step, &holders);
    let count = mutations.len();
    for m in mutations {
        let what = format!("entry {at}: {}", m.what);
        let mut e = honest.clone();
        (m.edit)(&mut e);
        step.signing.resign(&mut e);
        let bytes = e.encode();
        let service = verdict(&bytes, &e.head.actor);
        if let Some(only) = m.service_only {
            assert_eq!(service.as_ref().unwrap_err(), &only, "{what}");
        }
        for (label, reader, hpke) in &readers {
            let got = log::member_verdict(&state, &bytes, reader);
            let holds = holds(&state, &e, &bytes, label, hpke);
            match (&service, m.service_only) {
                (Err(r), None) => match (&got, r) {
                    // §6.5: a version or kind this build does not know is not broken.
                    (Outcome::Unknown, Reject::Invalid(Invalid::Malformed(p))) => {
                        use aeyo_vault::Error::{EntryUnknownKind, EntryUnknownVersion};
                        assert!(matches!(p, EntryUnknownVersion | EntryUnknownKind), "{what}: {p:?}");
                    }
                    (Outcome::Broken(Broken::Rejected(member)), r) => assert_eq!(member, r, "{what}"),
                    _ => panic!("{what}: the service refuses {r:?}, a member says {got:?}"),
                },
                _ => {
                    assert_ne!(m.breaks, Breaks::Refused, "{what}: the service takes what it is meant to refuse");
                    let fault = holds.then(|| m.breaks.fault(label, e.previous_secret.is_some())).flatten();
                    match got {
                        Outcome::Broken(Broken::Secret(refusal)) => {
                            assert_eq!(Some(refusal), fault, "{what}: {label:?}")
                        }
                        Outcome::Apply { state: applied, .. } => {
                            assert_eq!(fault, None, "{what}: {label:?} applies what it cannot open");
                            if let Ok((_, next)) = &service {
                                assert_eq!(*applied, *next, "{what}");
                            }
                        }
                        other => panic!("{what}: the service takes it, a member says {other:?}"),
                    }
                }
            }
        }
    }
    count
}

#[test]
fn the_service_and_a_member_agree_on_every_entry() {
    let mut count = 0;
    for cart in [mixed(), first_yes_a_joins(), first_yes_an_answers()] {
        for at in 0..cart.steps.len() {
            count += agree(&cart, at);
        }
    }
    let sixteen = sixteen_and_seventeen();
    let n = sixteen.steps.len();
    for at in [n - 4, n - 3, n - 2, n - 1] {
        count += agree(&sixteen, at);
    }
    let full = thirty_two();
    let n = full.steps.len();
    for at in [n - 3, n - 2, n - 1] {
        count += agree(&full, at);
    }
    assert!(count > 900, "{count} changed entries");
}

/// Every entry of each log folds from each anchor a member or an assistant can hold, and a log of version 3 reads the
/// same through the writer's state and through the fold.
#[test]
fn the_fold_holds_what_the_writer_wrote() {
    for cart in [mixed(), first_yes_a_joins(), first_yes_an_answers()] {
        let last = cart.steps.last().unwrap();
        let anchor =
            Anchor::Applied { index: cart.steps.len() as u64 - 1, hash: aeyo_vault::envelope::hash(&last.bytes) };
        assert_eq!(State::fold(cart.vault_id(), &cart.bytes(), &anchor).unwrap(), last.after);
    }
}

/// An erase of a version 3 log is version 3, with no slot.
#[test]
fn the_last_leave_of_a_version_3_log_is_a_version_3_erase() {
    let mut c = first_yes_an_answers();
    c.leave("b");
    c.leave("a");
    let erase = Entry::parse(&c.steps.last().unwrap().bytes).unwrap();
    assert!(erase.is_erase() && erase.head.answer == Some(Answer::No));
    assert!(c.state().erased() && !c.state().open());
}

/// §6.1: once a log has an entry of version 3 every entry is one, and the first carries a yes.
#[test]
fn version_3_begins_with_a_yes_and_does_not_end() {
    // Entry `at` of `c`, its answer set to `answer`, signed again: what the service and a member say.
    let rewritten = |c: &Cart, at: usize, answer: Option<Answer>| {
        let step = &c.steps[at];
        let mut e = Entry::parse(&step.bytes).unwrap();
        e.head.answer = answer;
        step.signing.resign(&mut e);
        let (bytes, before) = (e.encode(), step.before.as_ref().unwrap());
        let service = service_verdict(Some(before), &bytes, &e.head.actor, NOW, ARRIVAL).unwrap_err();
        let outsider = Account::new("an outsider");
        let reader = Reader::member([0; 16], &outsider.member);
        assert_eq!(log::member_verdict(before, &bytes, &reader), Outcome::Broken(Broken::Rejected(service)));
        service
    };
    let want = Reject::Invalid(Invalid::VersionNotExpected);

    // A rotate of a version 3 log written as version 2.
    let mut c = Cart::genesis("a", true);
    c.rotate("a", &[]);
    assert_eq!(rewritten(&c, 1, None), want, "version 2 after version 3");

    // A rotate of a version 2 log written as version 3, with no yes to begin it.
    let mut c = Cart::genesis("a", false);
    c.rotate("a", &[]);
    assert_eq!(rewritten(&c, 1, Some(Answer::No)), want, "version 3 with no yes");
}

// ---- yes ------------------------------------------------------------------------------------------------------------

/// A yes says nothing of whether the account has an assistant: every account derives the keys, so each yes is as long
/// as the other, whatever the account.
#[test]
fn a_yes_has_one_shape() {
    let (mut with, mut without) = (Cart::genesis("a", true), Cart::genesis("e", true));
    with.answer("a", false);
    with.answer("a", true);
    without.answer("e", false);
    without.answer("e", true);
    for (x, y) in with.steps.iter().zip(&without.steps) {
        assert_eq!(x.bytes.len(), y.bytes.len());
    }
}

/// §6.4: a yes lists no key the log ever listed, but the one its own membership has listed since it joined or was last
/// re-keyed, and only by an answer.
#[test]
fn a_yes_lists_no_key_ever_listed_but_the_one_its_own_answer_lists_again() {
    let forbidden = |got: Result<Written, Refusal>| {
        assert_eq!(got.unwrap_err(), Refusal::Service(Reject::Invalid(Invalid::KeyListed)));
    };
    let mut c = Cart::genesis("a", true);
    c.admit("a", "b", true);
    let (a, b) = (c.account("a"), c.account("b"));
    let answer = |c: &mut Cart, who: &Account, keys: &AssistantKeys| {
        let generation = c.generation_keys();
        let actor = raw::with_assistants(&who.member, keys);
        let plan = Plan::Answer { actor: &actor, generation: &generation, yes: true };
        c.try_write(&plan)
    };

    // Its own, again and after a none: taken.
    assert!(answer(&mut c, &a, &a.assistants).is_ok());
    c.answer("a", false);
    assert!(answer(&mut c, &a, &a.assistants).is_ok());
    // Another membership's: refused, by either.
    forbidden(answer(&mut c, &b, &a.assistants));
    forbidden(answer(&mut c, &a, &b.assistants));

    // After a re-key, the key listed before it is another membership term's.
    c.rekey("b");
    let newer = c.account("b");
    assert!(answer(&mut c, &newer, &newer.assistants).is_ok());
    forbidden(answer(&mut c, &newer, &b.assistants));

    // A re-key lists a key no entry has, and so does a join: the same key of any membership is refused.
    let (old, generation) = (c.account("b"), c.generation_keys());
    let next = old.newer();
    let successor = raw::with_assistants(&next.member, &old.assistants);
    let plan = Plan::Rekey { actor: &old.member, successor: &successor, generation: &generation };
    forbidden(c.try_write(&plan));

    let ticket = c.invite("a");
    let newcomer = Account::new("f");
    let (invite, generation) = (c.tickets[ticket].keys.clone(), c.generation_keys());
    let member = raw::with_assistants(&newcomer.member, &a.assistants);
    let plan = Plan::Join { invite: &invite, member: &member, generation: &generation, yes: true };
    forbidden(c.try_write(&plan));
}

/// §6.4: a key listed as an assistants' is listed, so an invite that adds it is refused.
#[test]
fn an_assistants_key_is_never_listed_again_as_another_seats() {
    let c = Cart::genesis("a", true);
    let a = c.account("a");
    let secret = InviteSecret::restore(&seed("v3 invite of an assistants' key"));
    let keys = InviteKeys::derive(&secret);
    let generation = c.generation_keys();
    let plan = Plan::Invite {
        actor: &a.member,
        generation: &generation,
        secret: &secret,
        kind: InviteKind::Link,
        not_after: NOT_AFTER,
        uses: 1,
        floor: 0,
        snapshot: [7; 32],
    };
    let mut entry = Entry::parse(writer::write(Some(c.state()), &plan, &mut Draws(9)).unwrap().bytes()).unwrap();
    entry.head.added_invite.as_mut().unwrap().signing = *a.assistants.signing_public();
    // The invite's id moves with its key: the slot goes with it, so only the key is wrong.
    let old = ids::invite_id(&c.vault_id(), keys.signing_public());
    let new = ids::invite_id(&c.vault_id(), a.assistants.signing_public());
    entry.slots.iter_mut().find(|s| s.label == old).unwrap().label = new;
    entry.slots.sort_by_key(|s| s.label);
    raw::sign_member(&mut entry, &a.member);
    let got = service_verdict(Some(c.state()), &entry.encode(), &entry.head.actor, NOW, ARRIVAL);
    assert_eq!(got.unwrap_err(), Reject::Invalid(Invalid::KeyListed));
}

/// §6.1, §7.6: the writer begins version 3 with a yes and no other way, carries a standing yes through a re-key, and
/// refuses what it cannot write.
#[test]
fn the_writer_writes_the_answer_that_stands() {
    let mut c = Cart::genesis("a", false);
    assert!(!c.state().version3());
    let a = c.account("a");
    let generation = c.generation_keys();
    let none = Plan::Answer { actor: &a.member, generation: &generation, yes: false };
    assert_eq!(c.try_write(&none).unwrap_err(), Refusal::Service(Reject::Invalid(Invalid::VersionNotExpected)));

    // With no yes, a re-key stays version 2, though the keys it lists carry assistants'.
    let before = c.steps.len();
    c.rekey("a");
    assert_eq!(c.steps.len(), before + 1);
    assert_eq!(c.steps[before].bytes[0], 2);
    assert!(!c.state().version3());

    c.answer("a", true);
    assert!(c.state().version3() && c.steps.last().unwrap().bytes[0] == 3);
    // A standing yes is carried to the new root's keys, with nothing said of it.
    c.rekey("a");
    let entry = Entry::parse(&c.steps.last().unwrap().bytes).unwrap();
    assert_eq!(entry.head.yes().unwrap().signing, *c.account("a").assistants.signing_public());

    // An answer of none, after which a re-key says none.
    c.answer("a", false);
    assert_eq!(c.steps.last().unwrap().bytes[0], 3);
    c.rekey("a");
    assert_eq!(Entry::parse(&c.steps.last().unwrap().bytes).unwrap().head.answer, Some(Answer::No));
}

/// A yes of a re-key that says none, and a none where the actor says yes: §6.4, the re-key's authority.
#[test]
fn a_re_key_keeps_the_answer_that_stands_to_both_readers() {
    let mut c = Cart::genesis("a", true);
    c.admit("a", "b", false);
    for who in ["a", "b"] {
        c.rekey(who);
        let at = c.steps.len() - 1;
        let step = c.steps[at].clone();
        let mut e = Entry::parse(&step.bytes).unwrap();
        e.head.answer = Some(match e.head.answer.unwrap() {
            Answer::Yes(_) => Answer::No,
            Answer::No => Answer::Yes(fresh_keys()),
        });
        step.signing.resign(&mut e);
        let bytes = e.encode();
        let want = Reject::Forbidden(Forbidden::RekeyAnswer);
        let before = step.before.as_ref().unwrap();
        assert_eq!(service_verdict(Some(before), &bytes, &e.head.actor, NOW, ARRIVAL).unwrap_err(), want);
        let reader = Reader::member(c.member_id("a"), &c.account("a").member);
        let got = log::member_verdict(before, &bytes, &reader);
        assert_eq!(got, Outcome::Broken(Broken::Rejected(want)));
    }
}

// ---- assistants -----------------------------------------------------------------------------------------------------

/// §0, §5.2, §6.3: a closing entry leaves no assistant a slot, none of its keys is accepted for the new generation, and
/// what it holds does not open it; once the cart is open again, it reads all that came between.
#[test]
fn the_cart_closes_at_once_and_reads_back_once_open() {
    let mut c = Cart::genesis("a", true);
    c.admit("a", "b", true); // 1 invite, 2 join
    let open_at = c.state().generation();
    let aid = c.assistants_id("a");
    assert_eq!(c.state().author_in(&aid, open_at).map(|(kind, _)| kind), Some(DeviceKind::Assistant));
    assert_eq!(Cart::reached(&c.assistant_reads("a")), (1..=open_at).collect::<Vec<_>>());

    c.answer("b", false);
    let closed_at = c.state().generation();
    assert!(!c.state().open());
    assert!(Entry::parse(&c.steps.last().unwrap().bytes).unwrap().slots.iter().all(|s| s.label != aid));
    assert_eq!(c.state().author_in(&aid, closed_at), None, "its key is not accepted");
    assert_eq!(c.state().author_in(&aid, open_at).map(|(k, _)| k), Some(DeviceKind::Assistant), "an earlier one is");
    assert_eq!(Cart::reached(&c.assistant_reads("a")), (1..=open_at).collect::<Vec<_>>(), "it cannot open it");
    c.invite("a");
    c.rotate("a", &[1]);
    assert_eq!(Cart::reached(&c.assistant_reads("a")), (1..=open_at).collect::<Vec<_>>());

    c.answer("b", true);
    let reopened = c.state().generation();
    assert!(c.state().open());
    let read = c.assistant_reads("a");
    assert_eq!(
        Cart::reached(&read),
        (1..=reopened).collect::<Vec<_>>(),
        "it walks back through what it had no slot in"
    );
    for (g, keys) in (1..).zip(read.keys()) {
        assert_eq!(keys.commit(), &c.state().commitments()[g as usize - 1]);
    }
}

/// §5.2: a re-key lists new assistants' keys, which the old ones open nothing of, and a member's removal takes its
/// assistants out at once.
#[test]
fn a_re_key_and_a_removal_take_an_assistants_old_keys_out() {
    let mut c = Cart::genesis("a", true);
    c.admit("a", "b", true);
    let (aid, old) = (c.assistants_id("b"), c.account("b"));
    let before = c.state().generation();
    c.rekey("b");
    let after = c.state().generation();
    let member_id = c.member_id("b");
    let anchor = Anchor::Assistant { member_id, keys: &old.assistants };
    let reader = Reader::assistant(&c.vault_id(), &member_id, &old.assistants);
    assert_eq!(Cart::reached(&c.open_log(c.steps.len(), &anchor, &reader)), (1..=before).collect::<Vec<_>>());
    let signing = *c.account("b").assistants.signing_public();
    assert_eq!(c.state().author_in(&aid, after), Some((DeviceKind::Assistant, &signing)));
    assert_eq!(c.state().author_in(&aid, before), Some((DeviceKind::Assistant, old.assistants.signing_public())));

    c.remove("a", "b");
    let gone = c.state().generation();
    assert_eq!(c.state().author_in(&aid, gone), None);
    assert!(Entry::parse(&c.steps.last().unwrap().bytes).unwrap().slots.iter().all(|s| s.label != aid));
}

/// §6.5: an assistant anchors on the membership its record names, which the log lists with a key it derives.
#[test]
fn an_assistants_anchor_needs_its_member_and_its_key() {
    let c = {
        let mut c = Cart::genesis("a", false);
        c.admit("a", "b", true);
        c.answer("b", false);
        c
    };
    let (b, b_id, a_id) = (c.account("b"), c.member_id("b"), c.member_id("a"));
    let n = c.steps.len();
    let held =
        |member_id, keys: &AssistantKeys| State::fold(c.vault_id(), &c.bytes(), &Anchor::Assistant { member_id, keys });
    // The key was listed, though the answer is none now.
    assert!(held(b_id, &b.assistants).is_ok());
    let stop = |r: Result<State, log::FoldStop>| {
        let r = r.unwrap_err();
        (r.at, r.reason)
    };
    assert_eq!(stop(held(a_id, &b.assistants)), (n, StopReason::Unanchored), "another membership");
    assert_eq!(stop(held(b_id, &c.account("a").assistants)), (n, StopReason::Unanchored), "a key it never listed");
    assert_eq!(stop(held([0; 16], &b.assistants)), (n, StopReason::Unanchored), "no membership");
}

/// An assistant holds its member's assistants' keys and nothing that signs an entry: of no kind is one accepted, as its
/// member or as itself.
#[test]
fn an_assistant_signs_no_entry_of_any_kind() {
    let carts = [mixed(), first_yes_a_joins()];
    let mut kinds = BTreeSet::new();
    for c in &carts {
        for (at, step) in c.steps.iter().enumerate().skip(1) {
            let e = Entry::parse(&step.bytes).unwrap();
            if e.head.kind == Kind::Join {
                continue; // signed by the invite, whose key no assistant holds
            }
            let before = step.before.as_ref().unwrap();
            let Actor::Member(member) = e.head.actor else { panic!("entry {at}") };
            let account = step
                .accounts
                .iter()
                .find(|a| ids::member_id(&c.vault_id(), Account::new(a.name).member.signing_public()) == member);
            // The assistants' keys as they stood before the entry.
            let assistants = match e.head.kind {
                Kind::Rekey => c.steps[at - 1].accounts.iter().find(|a| a.name == account.unwrap().name),
                _ => account,
            };
            let (seed, _) = raw::assistant_secrets(&assistants.unwrap().assistants);
            for (actor, why) in [
                (e.head.actor, Forbidden::SignatureInvalid),
                (Actor::Member(ids::assistants_id(&c.vault_id(), &member)), Forbidden::ActorNotCurrent),
            ] {
                let mut forged = e.clone();
                forged.head.actor = actor;
                forged.signature = eddsa::sign(&seed, &forged.signed_message());
                let bytes = forged.encode();
                let want = Reject::Forbidden(why);
                let service = service_verdict(Some(before), &bytes, &actor, NOW, ARRIVAL);
                assert_eq!(service.unwrap_err(), want, "entry {at}");
                let outsider = Account::new("an outsider");
                let got = log::member_verdict(before, &bytes, &Reader::member(member, &outsider.member));
                assert_eq!(got, Outcome::Broken(Broken::Rejected(want)), "entry {at}");
            }
            kinds.insert(e.head.kind.code());
        }
    }
    assert_eq!(kinds.into_iter().collect::<Vec<_>>(), [2, 4, 5, 6, 7, 8], "every kind a member signs");
}

/// The assistants' id signs a request as a member does, under the assistants' key.
#[test]
fn an_assistants_id_signs_a_request() {
    let a = Account::new("a");
    let auth = request::sign_assistant(&a.assistants, [7; 16], "GET", "/v2/carts", &[1; 16], b"").unwrap();
    assert_eq!((auth.authoriser, auth.principal_id), (Authoriser::Membership, [7; 16]));
    let check = |key: &[u8; 32]| request::verify(&auth, "GET", "/v2/carts", &[1; 16], b"", key);
    assert!(check(a.assistants.signing_public()).is_ok());
    assert!(check(a.member.signing_public()).is_err());
}

// ---- the envelope ---------------------------------------------------------------------------------------------------

/// §5: an assistant's envelope is version 3 and a membership's version 2, each refused the other way round, and no
/// snapshot part comes from an assistant.
#[test]
fn an_assistants_envelope_is_version_3_and_a_memberships_is_not() {
    let mut c = Cart::genesis("a", true);
    c.admit("a", "b", true);
    let (a, keys) = (c.account("a"), c.generation_keys());
    let (vault_id, g) = (c.vault_id(), keys.generation());
    let (member_id, aid) = (c.member_id("a"), c.assistants_id("a"));
    let lookup = |id: &[u8; 16]| {
        let (author_kind, author_key) = c.state().author_in(id, g).unwrap();
        Lookup::Keys { batch_root: *keys.batch_root(), author_key: *author_key, author_kind }
    };
    let lane = draw_lane(Some(&aid), &mut Draws(5));
    let batch =
        |membership_id| Batch { vault_id, membership_id, lane, n: 1, prev: [0; 32], payload: b"oats", snapshot: None };
    let theirs = AssistantBatch { batch: batch(aid), latest: 1_800_000_000_000 };
    let sealed = envelope::seal_assistant_batch(&theirs, &keys, &a.assistants, &mut Draws(1)).unwrap();
    assert_eq!((sealed[0], &sealed[86..92]), (3, &1_800_000_000_000_u64.to_be_bytes()[2..]));
    let Verdict::Accept(got) = envelope::open_batch(&sealed, &vault_id, |h| lookup(&h.membership_id), |_| None) else {
        panic!("the assistant's batch is accepted");
    };
    assert_eq!((got.header.latest, got.batch_hash), (Some(1_800_000_000_000), theirs.hash().unwrap()));

    // `SPEC.md` §13.3: at most 1 MiB, and a membership's envelope of the same payload goes.
    let most = aeyo_vault::envelope::MAX_ASSISTANT_ENVELOPE as usize - (92 + 62 + 64 + 16);
    for (len, fits) in [(most, true), (most + 1, false)] {
        let payload = vec![7; len];
        let theirs = AssistantBatch { batch: Batch { payload: &payload, ..batch(aid) }, latest: 0 };
        let sealed = envelope::seal_assistant_batch(&theirs, &keys, &a.assistants, &mut Draws(1)).map(|e| e.len());
        assert_eq!(sealed, if fits { Ok(1 << 20) } else { Err(aeyo_vault::Error::EnvelopeTooLarge) });
        let ours = Batch { payload: &payload, ..batch(member_id) };
        assert!(envelope::seal_batch(&ours, &keys, &a.member, &mut Draws(2)).is_ok());
    }

    let ours = envelope::seal_batch(&batch(member_id), &keys, &a.member, &mut Draws(2)).unwrap();
    assert_eq!(ours[0], 2);
    let other_way = |sealed: &[u8], id: [u8; 16]| envelope::open_batch(sealed, &vault_id, |_| lookup(&id), |_| None);
    let refused = Verdict::Refuse(aeyo_vault::Error::EnvelopeVersionNotAuthorKind);
    assert_eq!(other_way(&sealed, member_id), refused, "version 3 under a membership's id");
    assert_eq!(other_way(&ours, aid), refused, "version 2 under an assistants' id");

    let snapshot = Snapshot { part: 1, parts: 1, coverage: Some(Coverage::default()) };
    let part = Batch { snapshot: Some(&snapshot), ..batch(aid) };
    let asked = AssistantBatch { batch: part.clone(), latest: 0 };
    let refusal = Err(aeyo_vault::Error::EnvelopeAssistantSnapshot);
    assert_eq!(asked.signed_message().map(|_| ()), refusal);
    assert_eq!(envelope::seal_assistant_batch(&asked, &keys, &a.assistants, &mut Draws(3)).map(|_| ()), refusal);
    let handmade = handmade_part(&part, &keys, &a.assistants);
    assert_eq!(
        envelope::open_batch(&handmade, &vault_id, |h| lookup(&h.membership_id), |_| None),
        Verdict::Refuse(aeyo_vault::Error::EnvelopeAssistantSnapshot)
    );
}

/// §5.1: an assistant's batch in any lane but its assistants' id's own is refused by a reader that has seen no lane at
/// all, as by one that has: the bytes say whose the lane is, so a joiner whose snapshot covers a person's lane refuses
/// what every member refused. A person's own lane is held to no such rule.
#[test]
fn an_assistants_lane_is_its_ids_whatever_the_reader_has_seen() {
    let mut c = Cart::genesis("a", true);
    c.admit("a", "b", true);
    let (a, keys, vault_id) = (c.account("a"), c.generation_keys(), c.vault_id());
    let (member_id, aid, bs) = (c.member_id("a"), c.assistants_id("a"), c.assistants_id("b"));
    let lookup = |h: &envelope::Header| {
        let (author_kind, author_key) = c.state().author_in(&h.membership_id, h.generation).unwrap();
        Lookup::Keys { batch_root: *keys.batch_root(), author_key: *author_key, author_kind }
    };
    let batch = |membership_id, lane| Batch {
        vault_id,
        membership_id,
        lane,
        n: 1,
        prev: [0; 32],
        payload: b"oats",
        snapshot: None,
    };
    let theirs = |lane| {
        let batch = AssistantBatch { batch: batch(aid, lane), latest: 1 };
        envelope::seal_assistant_batch(&batch, &keys, &a.assistants, &mut Draws(1)).unwrap()
    };
    let own = draw_lane(Some(&aid), &mut Draws(5));
    assert_eq!((&own[..8], own[8..] == aid[8..]), (&aid[..8], false), "the id's first 8 bytes, and 8 drawn");
    let persons = draw_lane(None, &mut Draws(6));
    let mut seventh = own;
    seventh[7] ^= 1;
    let refused = Verdict::Refuse(aeyo_vault::Error::LaneOfAnotherMembership);
    for (lane, whose) in [
        (persons, "a person's"),
        (draw_lane(Some(&bs), &mut Draws(5)), "another member's assistants'"),
        (seventh, "one byte off its own"),
    ] {
        let sealed = theirs(lane);
        let got = envelope::open_batch(&sealed, &vault_id, lookup, |_| panic!("nothing seen is asked for"));
        assert_eq!(got, refused, "{whose}");
    }
    assert!(matches!(envelope::open_batch(&theirs(own), &vault_id, lookup, |_| None), Verdict::Accept(_)));
    assert_eq!(
        envelope::open_batch(&theirs(own), &vault_id, lookup, |_| Some(member_id)),
        refused,
        "seen, under another"
    );
    for lane in [persons, own] {
        let ours = envelope::seal_batch(&batch(member_id, lane), &keys, &a.member, &mut Draws(2)).unwrap();
        assert!(matches!(envelope::open_batch(&ours, &vault_id, lookup, |_| None), Verdict::Accept(_)), "a person's");
    }
}

/// A snapshot part under an assistants' id as modified code would seal it: signed and sealed by the spec's bytes.
fn handmade_part(part: &Batch, keys: &aeyo_vault::cart::derive::GenerationKeys, assistants: &AssistantKeys) -> Vec<u8> {
    let latest = 9u64.to_be_bytes();
    let mut m = b"aeyo-cart/2 batch".to_vec();
    m.extend_from_slice(&part.vault_id);
    m.extend_from_slice(&part.membership_id);
    m.extend_from_slice(&latest[2..]);
    let mut inner = part.inner_prefix().unwrap();
    m.extend_from_slice(&inner);
    let (seed, _) = raw::assistant_secrets(assistants);
    inner.extend_from_slice(&eddsa::sign(&seed, &m));
    let class = size_class((92 + inner.len() + 16) as u64) as usize;
    inner.resize(class - 92 - 16, 0);

    let r = [3; 32];
    let header = envelope::Header {
        vault_id: part.vault_id,
        generation: keys.generation(),
        membership_id: part.membership_id,
        tag: part.tag(),
        r,
        latest: Some(9),
    }
    .encode();
    let sealed = aead::seal_object(&raw::object_key(keys.batch_root(), &r), &header, &inner);
    [header, sealed].concat()
}
