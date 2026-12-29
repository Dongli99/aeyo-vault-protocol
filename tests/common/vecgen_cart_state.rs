//! The vector generator for format 2's log rules (`CART.md` §6.1, §6.4, §6.5): the log as state, the drop rules, the
//! folds from each anchor, the service's verdict and a member's. Each case is asserted to give the verdict it is named
//! for before it is written, so a vector cannot be refused for another rule than its own.

use super::vecgen::{file, seed};
use super::vecgen_cart_envelope::{Member, account_root};
use super::vecgen_cart_log::{
    CartLog, Cast, Change, NOT_AFTER, Signer, Ticket, add_invite, invite_reader, keys_of, member_reader, the_log,
    ticket,
};
use super::{cart_outcome_json, cart_reject_json, cart_state_json, hex};
use aeyo_vault::{
    cart::{
        entry::{Actor, Entry, InviteKind, Kind},
        ids,
        keys::{InviteKeys, JoinValue},
        log::{self, Anchor, Broken, LIFETIME_SKEW_MS, LINK_LIFETIME_MS, Outcome, QR_LIFETIME_MS, State},
        rules,
        slot::Reader,
    },
    vectors::cart as raw,
};
use serde_json::{Value, json};

/// A time at which every invite of these logs is live and within its lifetime.
pub const NOW: u64 = NOT_AFTER - 60_000;
/// An arrival sequence above every invite floor of these logs.
pub const ARRIVAL: u64 = 100;
/// The identity point: canonical, and of order 1.
const SMALL_ORDER_KEY: [u8; 32] = {
    let mut k = [0; 32];
    k[0] = 1;
    k
};

// ---- the logs ----------------------------------------------------------------------------------------------------

/// A vault's opening at the crossover: the founder `a`, and crossover invites for `b` and `c`; `d` is who joins by a
/// link.
pub struct Crossed {
    pub a: Member,
    pub a_next: Member,
    pub a_id: [u8; 16],
    pub b: Member,
    pub b_id: [u8; 16],
    pub cx1: Ticket,
    pub cx2: Ticket,
    pub link1: Ticket,
    pub link2: Ticket,
}

fn member(label: &str, j: JoinValue) -> Member {
    Member::new(label, j)
}

fn relay_member(label: &str) -> Member {
    member(label, JoinValue::for_relay(&account_root(label), "0f8a3c5e-1b2d-4e6f-9a0b-c1d2e3f40516").unwrap())
}

fn sorted(ids: &[[u8; 16]]) -> Vec<[u8; 16]> {
    let mut ids = ids.to_vec();
    ids.sort();
    ids
}

fn removing(members: &[[u8; 16]], invites: &[[u8; 16]]) -> Change {
    Change { removed_members: sorted(members), removed_invites: sorted(invites), ..Change::default() }
}

/// A join by `t` with `floor`, adding `who`, and removing `t` when `spent`.
fn joining(t: &Ticket, floor: u64, who: &Member, spent: bool) -> Change {
    let removed_invites = if spent { vec![t.id] } else { vec![] };
    Change { floor, add_member: Some(keys_of(who)), removed_invites, ..Change::default() }
}

pub fn opening() -> (CartLog, Crossed) {
    let a = relay_member("cart log account A");
    let vault_id = ids::vault_id(a.keys.signing_public());
    let b = relay_member("cart log account B");
    let crossed = Crossed {
        a_id: ids::member_id(&vault_id, a.keys.signing_public()),
        a_next: relay_member("cart log account A after a new root"),
        b_id: ids::member_id(&vault_id, b.keys.signing_public()),
        cx1: ticket(&vault_id, "cart state crossover invite 1"),
        cx2: ticket(&vault_id, "cart state crossover invite 2"),
        link1: ticket(&vault_id, "cart state link 1"),
        link2: ticket(&vault_id, "cart state link 2"),
        a,
        b,
    };
    let mut log = CartLog::new(vault_id);
    let by_a = Actor::Member(crossed.a_id);
    let change = Change { add_member: Some(keys_of(&crossed.a)), ..Change::default() };
    log.push("state crossover genesis", Kind::Genesis, by_a, change, Signer::Member(&crossed.a), None);
    for (name, t) in [("state crossover invite 1", &crossed.cx1), ("state crossover invite 2", &crossed.cx2)] {
        let change = add_invite(t, InviteKind::Crossover, 0);
        log.push(name, Kind::Invite, by_a, change, Signer::Member(&crossed.a), None);
    }
    (log, crossed)
}

/// The opening, then `b` joins by the first crossover invite.
pub fn joined() -> (CartLog, Crossed) {
    let (mut log, x) = opening();
    let change = joining(&x.cx1, 0, &x.b, true);
    let by = Actor::Invite(x.cx1.id);
    log.push("state crossover join", Kind::Join, by, change, Signer::Invite(&x.cx1), Some(&x.b));
    (log, x)
}

fn link_by(log: &mut CartLog, name: &str, by: &Member, by_id: [u8; 16], t: &Ticket, floor: u64) {
    let change = add_invite(t, InviteKind::Link, floor);
    log.push(name, Kind::Invite, Actor::Member(by_id), change, Signer::Member(by), None);
}

/// A removal of another member keeps the crossover invite; a removal of the founder drops it.
pub fn removal_logs() -> (CartLog, CartLog, Crossed) {
    let (base, x) = joined();
    let mut another = base.clone();
    link_by(&mut another, "state link by A", &x.a, x.a_id, &x.link1, 4);
    let change = removing(&[x.b_id], &[x.link1.id]);
    another.push("state removal of B", Kind::Remove, Actor::Member(x.a_id), change, Signer::Member(&x.a), None);

    let mut founder = base;
    link_by(&mut founder, "state link by B", &x.b, x.b_id, &x.link1, 4);
    let change = removing(&[x.a_id], &[x.cx2.id, x.link1.id]);
    founder.push("state removal of A", Kind::Remove, Actor::Member(x.b_id), change, Signer::Member(&x.b), None);
    (another, founder, x)
}

/// The crossover's vault to its end: a re-key, the founder's leave and the last member's, which erases.
pub fn crossover_log() -> (CartLog, Crossed) {
    let (mut log, x) = joined();
    link_by(&mut log, "state link before the re-key", &x.a, x.a_id, &x.link1, 4);
    let change = Change { new_keys: Some(keys_of(&x.a_next)), removed_invites: vec![x.link1.id], ..Change::default() };
    let by_a = Actor::Member(x.a_id);
    log.push("state re-key of A", Kind::Rekey, by_a, change, Signer::Member(&x.a), Some(&x.a_next));
    link_by(&mut log, "state link before the leave", &x.b, x.b_id, &x.link2, 6);
    let change = removing(&[x.a_id], &[x.link2.id]);
    log.push("state leave of the founder", Kind::Leave, by_a, change, Signer::Member(&x.a_next), None);
    let change = removing(&[x.b_id], &[x.cx2.id]);
    log.push("state the erase", Kind::Leave, Actor::Member(x.b_id), change, Signer::Member(&x.b), None);
    (log, x)
}

pub struct TwoUses {
    pub a: Member,
    pub a_id: [u8; 16],
    pub t: Ticket,
    pub b: Member,
    pub d: Member,
}

/// An invite of two uses, which its second join spends.
pub fn two_uses_log() -> (CartLog, TwoUses) {
    let a = member("cart log account A", JoinValue::for_share(&account_root("cart log account A"), &seed("two uses")));
    let vault_id = ids::vault_id(a.keys.signing_public());
    let t = ticket(&vault_id, "cart state two uses");
    let w = TwoUses {
        a_id: ids::member_id(&vault_id, a.keys.signing_public()),
        b: member("cart log account B", JoinValue::for_invite(&account_root("cart log account B"), &t.id)),
        d: member("cart log account D", JoinValue::for_invite(&account_root("cart log account D"), &t.id)),
        t,
        a,
    };
    let mut log = CartLog::new(vault_id);
    let by_a = Actor::Member(w.a_id);
    let change = Change { add_member: Some(keys_of(&w.a)), ..Change::default() };
    log.push("state two uses genesis", Kind::Genesis, by_a, change, Signer::Member(&w.a), None);
    let mut change = add_invite(&w.t, InviteKind::Link, 2);
    change.add_invite.as_mut().unwrap().uses = 2;
    log.push("state invite of two uses", Kind::Invite, by_a, change, Signer::Member(&w.a), None);
    let by_t = Actor::Invite(w.t.id);
    let change = joining(&w.t, 2, &w.b, false);
    log.push("state its first join", Kind::Join, by_t, change, Signer::Invite(&w.t), Some(&w.b));
    let change = joining(&w.t, 2, &w.d, true);
    log.push("state its last join", Kind::Join, by_t, change, Signer::Invite(&w.t), Some(&w.d));
    (log, w)
}

pub struct Full {
    pub a: Member,
    pub a_id: [u8; 16],
    pub tickets: Vec<Ticket>,
    pub b: Member,
}

/// The founder and 31 links: 32 seats.
pub fn full_log() -> (CartLog, Full) {
    let a = member("cart log account A", JoinValue::for_share(&account_root("cart log account A"), &seed("full")));
    let vault_id = ids::vault_id(a.keys.signing_public());
    let tickets: Vec<Ticket> = (1..=32).map(|i| ticket(&vault_id, &format!("cart state full invite {i}"))).collect();
    let w = Full {
        a_id: ids::member_id(&vault_id, a.keys.signing_public()),
        b: member("cart log account B", JoinValue::for_invite(&account_root("cart log account B"), &tickets[0].id)),
        tickets,
        a,
    };
    let mut log = CartLog::new(vault_id);
    let change = Change { add_member: Some(keys_of(&w.a)), ..Change::default() };
    log.push("state full genesis", Kind::Genesis, Actor::Member(w.a_id), change, Signer::Member(&w.a), None);
    for (i, t) in w.tickets[..31].iter().enumerate() {
        link_by(&mut log, &format!("state full invite {}", i + 1), &w.a, w.a_id, t, i as u64 + 1);
    }
    (log, w)
}

/// Every log the state, service and member vectors name.
pub fn logs() -> Vec<(&'static str, CartLog)> {
    let (another, founder, _) = removal_logs();
    vec![
        ("every kind", the_log().0),
        ("the crossover's vault, to its erase", crossover_log().0),
        ("a removal that keeps the crossover invite", another),
        ("a removal of the founder", founder),
        ("an invite of two uses", two_uses_log().0),
        ("a full cart", full_log().0),
    ]
}

fn state_of(log: &CartLog, applied: usize) -> State {
    let bytes = log.bytes();
    let entries: Vec<&[u8]> = bytes[..applied].iter().map(Vec::as_slice).collect();
    raw::fold_unanchored(log.vault_id, &entries).unwrap_or_else(|s| panic!("a log of the vectors stops: {s:?}"))
}

fn actor_json(a: &Actor) -> Value {
    match a {
        Actor::Member(id) => json!({ "membership": hex(id) }),
        Actor::Invite(id) => json!({ "invite": hex(id) }),
    }
}

// ---- cart-log.json: the log as state, and the drop rules --------------------------------------------------------

fn log_vectors() -> Value {
    let mut v = vec![];
    for (name, log) in logs() {
        // Every entry of these logs is one the service appends.
        let mut state = raw::empty_state(log.vault_id);
        let mut states = vec![];
        for (at, built) in log.built.iter().enumerate() {
            let bytes = built.entry.encode();
            let on = (at > 0).then_some(&state);
            let got = log::service_verdict(on, &bytes, &built.entry.head.actor, NOW, ARRIVAL);
            assert_eq!(got.map(drop), Ok(()), "{name}: entry {at}");
            state = raw::apply(&state, &built.entry, &bytes);
            // A full cart's states are long and alike: its last is enough.
            if name != "a full cart" || at + 1 == log.built.len() {
                states.push(json!({ "applied": at + 1, "state": cart_state_json(&state) }));
            }
        }
        assert_eq!(state, state_of(&log, log.built.len()), "{name}: the member's fold agrees");
        v.push(json!({
            "op": "log", "name": name, "vault_id": hex(&log.vault_id),
            "entries": log.bytes().iter().map(|b| hex(b)).collect::<Vec<_>>(), "states": states,
        }));
    }
    drop_vectors(&mut v);
    lookup_vectors(&mut v);
    file(
        "cart-log",
        "CART.md §6: logs as state after each entry ('log'; a full cart gives its last state only), the invites §6.1's table says an entry must remove ('drops'; null for a rotate, which removes whichever its writer chooses), the signing key a batch of a generation verifies under ('member_key'; §5.2), and what an invite is at a time ('standing'; §6.4). A state lists every membership and invite the log ever listed.",
        v,
    )
}

fn drop_vectors(v: &mut Vec<Value>) {
    let logs = logs();
    let (main, cast) = the_log();
    let (_, x) = opening();
    let (_, two) = two_uses_log();
    let mut case = |name: &str, log_name: &str, applied: usize, kind: Kind, actor: Actor, members: &[[u8; 16]]| {
        let log = &logs.iter().find(|(n, _)| *n == log_name).expect("a log").1;
        let drops = state_of(log, applied).drops(kind, actor, &sorted(members));
        v.push(json!({
            "op": "drops", "name": name, "log": log_name, "applied": applied, "kind": kind.code(),
            "actor": actor_json(&actor), "removed_members": sorted(members).iter().map(|i| hex(i)).collect::<Vec<_>>(),
            "drops": drops.map(|d| d.iter().map(|i| hex(i)).collect::<Vec<_>>()),
        }));
    };
    let by = |id: [u8; 16]| Actor::Member(id);
    let _ = &main;
    case("last use: the join removes its invite", "every kind", 2, Kind::Join, Actor::Invite(cast.invite_link.id), &[]);
    case("a use left: the join removes none", "an invite of two uses", 2, Kind::Join, Actor::Invite(two.t.id), &[]);
    case("revocation: the writer's choice", "every kind", 4, Kind::Rotate, by(cast.a_id), &[]);
    case("expiry: the writer's choice", "every kind", 7, Kind::Rotate, by(cast.a_id), &[]);
    case(
        "an account already seated: the writer's choice",
        "the crossover's vault, to its erase",
        4,
        Kind::Rotate,
        by(x.b_id),
        &[],
    );
    case(
        "removal of a member: links and QR codes, the crossover invite kept",
        "a removal that keeps the crossover invite",
        5,
        Kind::Remove,
        by(x.a_id),
        &[x.b_id],
    );
    case("removal of the founder: all", "a removal of the founder", 5, Kind::Remove, by(x.b_id), &[x.a_id]);
    case(
        "leave: the crossover invite kept",
        "a removal that keeps the crossover invite",
        5,
        Kind::Leave,
        by(x.b_id),
        &[x.b_id],
    );
    case(
        "leave of the founder: the crossover invite kept",
        "the crossover's vault, to its erase",
        7,
        Kind::Leave,
        by(x.a_id),
        &[x.a_id],
    );
    case("the erase: all", "the crossover's vault, to its erase", 8, Kind::Leave, by(x.b_id), &[x.b_id]);
    case(
        "re-key: the crossover invite kept",
        "a removal that keeps the crossover invite",
        5,
        Kind::Rekey,
        by(x.b_id),
        &[],
    );
    case("an invite removes none", "every kind", 3, Kind::Invite, by(cast.a_id), &[]);
}

/// §5.2's key by generation, and §6.4's standing of an invite.
fn lookup_vectors(v: &mut Vec<Value>) {
    let logs = logs();
    let (_, cast) = the_log();
    let state = |log_name: &str, applied: usize| {
        state_of(&logs.iter().find(|(n, _)| *n == log_name).expect("a log").1, applied)
    };
    for (name, applied, id, generation) in [
        ("the founder in its first generation", 12, cast.a_id, 1),
        ("a joiner in the generation before its join", 12, cast.b_id, 2),
        ("a joiner in the generation its join started", 12, cast.b_id, 3),
        ("the generation a re-key closed: the old key", 12, cast.b_id, 6),
        ("the generation a re-key started: the new key", 12, cast.b_id, 7),
        ("a removed member's last generation", 12, cast.c_id, 10),
        ("the generation its removal started", 12, cast.c_id, 11),
        ("the last member's generation, after the erase", 12, cast.a_id, 12),
        ("a membership the log never listed", 12, [3; 16], 1),
    ] {
        let key = state("every kind", applied).member_key_in(&id, generation).map(|k| hex(k));
        v.push(json!({
            "op": "member_key", "name": name, "log": "every kind", "applied": applied, "membership": hex(&id),
            "generation": generation, "key": key,
        }));
    }
    for (name, applied, id, now, expected) in [
        ("a seated invite", 2, cast.invite_link.id, NOW, "live"),
        ("a millisecond before not_after", 2, cast.invite_link.id, NOT_AFTER - 1, "live"),
        ("seated at not_after", 2, cast.invite_link.id, NOT_AFTER, "expired"),
        ("spent by a join", 3, cast.invite_link.id, NOW, "used"),
        ("spent by a join, long after", 3, cast.invite_link.id, u64::MAX, "used"),
        ("revoked", 5, cast.invite_qr.id, NOW, "dropped"),
        ("never listed", 5, [3; 16], NOW, "never listed"),
    ] {
        let standing = match state("every kind", applied).invite_standing(&id, now) {
            Some(s) => format!("{s:?}").to_lowercase(),
            None => "never listed".to_string(),
        };
        assert_eq!(standing, expected, "{name}");
        v.push(json!({
            "op": "standing", "name": name, "log": "every kind", "applied": applied, "invite": hex(&id), "now": now,
            "standing": standing,
        }));
    }
}

// ---- cart-log-service.json and cart-log-member.json: the verdicts ------------------------------------------------

/// Whether a member, which has no clock, no arrival sequences and no cap, answers as the service does.
#[derive(Clone, Copy, PartialEq)]
enum Side {
    Both,
    Service,
}

struct Verdicts {
    logs: Vec<(&'static str, CartLog)>,
    service: Vec<Value>,
    member: Vec<Value>,
}

/// One request: an entry posted to a log as it was after `applied` entries.
struct Posted {
    log: &'static str,
    applied: usize,
    bytes: Vec<u8>,
    party: Actor,
    now: u64,
    arrival: u64,
}

impl Posted {
    fn new(log: &'static str, applied: usize, entry: &Entry) -> Posted {
        Posted { log, applied, bytes: entry.encode(), party: entry.head.actor, now: NOW, arrival: ARRIVAL }
    }

    fn at(mut self, now: u64) -> Posted {
        self.now = now;
        self
    }

    fn arrival(mut self, arrival: u64) -> Posted {
        self.arrival = arrival;
        self
    }

    fn by(mut self, party: Actor) -> Posted {
        self.party = party;
        self
    }
}

impl Verdicts {
    fn log(&self, name: &str) -> &CartLog {
        &self.logs.iter().find(|(n, _)| *n == name).unwrap_or_else(|| panic!("no log {name}")).1
    }

    /// The reader a member vector uses where none matters: the log's first entry's actor.
    fn founder(&self, name: &str) -> (Reader, Value) {
        let (_, cast) = the_log();
        let (_, x) = opening();
        let (_, two) = two_uses_log();
        let (_, full) = full_log();
        let first = self.log(name).built[0].entry.head.actor;
        let all = [(cast.a_id, &cast.a), (x.a_id, &x.a), (two.a_id, &two.a), (full.a_id, &full.a)];
        let (id, m) = all.into_iter().find(|(id, _)| Actor::Member(*id) == first).expect("a founder");
        (Reader::member(id, &m.keys), member_reader(&id, m))
    }

    /// Writes the service's vector, and the member's where both answer alike, after checking that the verdict is
    /// `expected`: `append`, or a status and a reason.
    fn case(&mut self, name: &str, side: Side, p: Posted, expected: &str) {
        let state = (p.applied > 0).then(|| state_of(self.log(p.log), p.applied));
        let got = log::service_verdict(state.as_ref(), &p.bytes, &p.party, p.now, p.arrival);
        let said = match &got {
            Ok(_) => "append".to_string(),
            Err(r) => format!("{} {}", r.status(), r.reason()),
        };
        assert_eq!(said, expected, "{name}");
        let verdict = match &got {
            Ok(_) => json!("append"),
            Err(r) => cart_reject_json(r),
        };
        self.service.push(json!({
            "name": name, "log": (p.applied > 0).then_some(p.log), "applied": p.applied, "entry": hex(&p.bytes),
            "party": actor_json(&p.party), "now": p.now, "arrival": p.arrival, "verdict": verdict,
        }));
        if side == Side::Both && p.applied > 0 {
            let (reader, reader_json) = self.founder(p.log);
            let state = state.expect("applied");
            let outcome = log::member_verdict(&state, &p.bytes, &reader);
            let agrees = match (&outcome, &got) {
                (Outcome::Apply { .. }, Ok(_)) => true,
                (Outcome::Broken(Broken::Rejected(m)), Err(s)) => m == s,
                _ => false,
            };
            assert!(agrees, "{name}: the member says {outcome:?}");
            self.member.push(member_json(name, p.log, p.applied, &p.bytes, reader_json, &outcome));
        }
    }

    /// A member's verdict alone, with `reader`, checked to be `expected` (`apply`, `unknown`, or what is broken).
    fn member_case(&mut self, name: &str, p: Posted, reader: (Reader, Value), expected: &str) {
        let state = state_of(self.log(p.log), p.applied);
        let outcome = log::member_verdict(&state, &p.bytes, &reader.0);
        let said = match &outcome {
            Outcome::Apply { .. } => "apply".to_string(),
            Outcome::Unknown => "unknown".to_string(),
            Outcome::Broken(Broken::Rejected(r)) => format!("{} {}", r.status(), r.reason()),
            Outcome::Broken(Broken::Secret(s)) => format!("{s:?}"),
        };
        assert_eq!(said, expected, "{name}");
        self.member.push(member_json(name, p.log, p.applied, &p.bytes, reader.1, &outcome));
    }

    fn removal(&mut self, name: &str, p: Posted, own_id: [u8; 16], expected: &str) {
        let state = state_of(self.log(p.log), p.applied);
        let got = log::check_removal(&state, &p.bytes, &own_id);
        let said = match got {
            Ok(()) => "ok".to_string(),
            Err(log::RemovalRefusal::NotRemoved) => "NotRemoved".to_string(),
            Err(log::RemovalRefusal::Unknown) => "Unknown".to_string(),
            Err(log::RemovalRefusal::Rejected(r)) => format!("{} {}", r.status(), r.reason()),
        };
        assert_eq!(said, expected, "{name}");
        self.member.push(json!({
            "op": "check_removal", "name": name, "log": p.log, "applied": p.applied, "entry": hex(&p.bytes),
            "own_id": hex(&own_id), "result": said,
        }));
    }
}

fn member_json(name: &str, log: &str, applied: usize, bytes: &[u8], reader: Value, outcome: &Outcome) -> Value {
    json!({
        "op": "verdict", "name": name, "log": log, "applied": applied, "entry": hex(bytes), "reader": reader,
        "outcome": cart_outcome_json(outcome),
    })
}

const MAIN: &str = "every kind";
const CROSS: &str = "the crossover's vault, to its erase";
const KEPT: &str = "a removal that keeps the crossover invite";
const FOUNDER: &str = "a removal of the founder";
const TWO: &str = "an invite of two uses";
const FULL: &str = "a full cart";

/// A new invite of kind `kind`, at a floor, with the fields `change` may then break.
fn inviting(t: &Ticket, kind: InviteKind, floor: u64) -> Change {
    add_invite(t, kind, floor)
}

fn with_not_after(mut c: Change, not_after: u64) -> Change {
    c.add_invite.as_mut().unwrap().not_after = not_after;
    c
}

/// Every entry here is written from the logs, then broken in exactly one way; the order cases break two.
fn verdicts() -> Verdicts {
    let mut v = Verdicts { logs: logs(), service: vec![], member: vec![] };
    main_cases(&mut v);
    crossover_cases(&mut v);
    other_cases(&mut v);
    secret_and_removal_cases(&mut v);
    v
}

/// What a log's `applied` entries are followed by: the entry `change` writes, by `actor`, signed by `signer`.
#[allow(clippy::too_many_arguments)]
fn write(
    v: &Verdicts,
    log: &'static str,
    applied: usize,
    name: &str,
    kind: Kind,
    actor: Actor,
    change: Change,
    signer: Signer,
    prover: Option<&Member>,
) -> Entry {
    edited(v, log, applied, name, kind, actor, change, signer, prover, &|_| {})
}

#[allow(clippy::too_many_arguments)]
fn edited(
    v: &Verdicts,
    log: &'static str,
    applied: usize,
    name: &str,
    kind: Kind,
    actor: Actor,
    change: Change,
    signer: Signer,
    prover: Option<&Member>,
    edit: &dyn Fn(&mut Entry),
) -> Entry {
    v.log(log).at(applied).compose(name, kind, actor, change, signer, prover, edit).entry
}

fn main_cases(v: &mut Verdicts) {
    use Side::{Both, Service};
    let (main, cast) = the_log();
    let Cast { a, a_id, b, b_id, b_next, c, c_id, invite_link: link, invite_qr: qr, invite_link_c: link_c, .. } = &cast;
    let (a_id, b_id, c_id) = (*a_id, *b_id, *c_id);
    let (by_a, by_b, by_c) = (Actor::Member(a_id), Actor::Member(b_id), Actor::Member(c_id));
    let entry = |i: usize| main.built[i].entry.clone();
    let vault_id = main.vault_id;
    let extra = ticket(&vault_id, "cart state extra invite");
    let d =
        |t: &Ticket| member("cart log account D", JoinValue::for_invite(&account_root("cart log account D"), &t.id));
    let rotate = |v: &Verdicts, k, name: &str, actor, who: &Member| {
        write(v, MAIN, k, name, Kind::Rotate, actor, Change::default(), Signer::Member(who), None)
    };

    // Appended, each kind from the log itself.
    v.case("genesis, to a vault with none", Service, Posted::new(MAIN, 0, &entry(0)), "append");
    for (name, i) in [
        ("an invite", 1),
        ("a join", 2),
        ("a rotate that revokes", 4),
        ("a re-key", 5),
        ("a remove", 9),
        ("a leave", 10),
        ("the erase", 11),
    ] {
        v.case(&format!("append: {name}"), Both, Posted::new(MAIN, i, &entry(i)), "append");
    }

    // 410, 409.
    v.case("nothing follows an erase", Both, Posted::new(MAIN, 12, &entry(11)), "410 Erased");
    v.case("an index that is not the next", Both, Posted::new(MAIN, 3, &entry(2)), "409 IndexNotNext");
    let e = edited(v, MAIN, 3, "wrong prev", Kind::Rotate, by_a, Change::default(), Signer::Member(a), None, &|e| {
        e.head.prev[0] ^= 1
    });
    v.case("a prev that is not the head's hash", Both, Posted::new(MAIN, 3, &e), "409 PrevNotHead");
    v.case("a second genesis", Both, Posted::new(MAIN, 1, &entry(0)), "409 IndexNotNext");

    // 410 and 409 come before the entry is read: bytes that are no entry at all answer them too.
    for (name, applied, expected) in [
        ("an unreadable entry to an erased vault", 12, "410 Erased"),
        ("an unreadable entry at a stale index", 4, "409 IndexNotNext"),
    ] {
        let mut p = Posted::new(MAIN, applied, &entry(3));
        p.bytes.pop();
        v.case(name, Service, p, expected);
    }

    // 403: the actor.
    let e = rotate(v, 3, "party", by_a, a);
    v.case("the party is not the actor", Service, Posted::new(MAIN, 3, &e).by(by_b), "403 ActorNotParty");
    let e = rotate(v, 10, "removed", by_c, c);
    v.case("a removed member writes", Both, Posted::new(MAIN, 10, &e), "403 ActorNotCurrent");
    let e = rotate(v, 3, "wrong signer", by_a, b);
    v.case("signed by another key", Both, Posted::new(MAIN, 3, &e), "403 SignatureInvalid");
    let e = rotate(v, 6, "old key", by_b, b);
    v.case("signed by the key a re-key replaced", Both, Posted::new(MAIN, 6, &e), "403 SignatureInvalid");
    let join_by = |v: &Verdicts, k, name: &str, t: &Ticket, who: &Member, prover: &Member| {
        let change = joining(t, t_floor(t, &cast), who, true);
        write(v, MAIN, k, name, Kind::Join, Actor::Invite(t.id), change, Signer::Invite(t), Some(prover))
    };
    let new_d = d(link);
    let e = join_by(v, 2, "proof", link, b, &new_d);
    v.case("a join whose proof is by another key", Both, Posted::new(MAIN, 2, &e), "403 ProofInvalid");
    let change = Change { floor: 5, new_keys: Some(keys_of(b_next)), ..Change::default() };
    let e = write(v, MAIN, 5, "rekey proof", Kind::Rekey, by_b, change, Signer::Member(b), Some(b));
    v.case("a re-key whose proof is by the old key", Both, Posted::new(MAIN, 5, &e), "403 ProofInvalid");

    // 403: the invite that is the actor.
    let e = join_by(v, 3, "used", link, &new_d, &new_d);
    v.case("a second join on a one-use invite", Both, Posted::new(MAIN, 3, &e), "403 InviteUsed");
    let new_d = d(qr);
    let e = join_by(v, 5, "dropped", qr, &new_d, &new_d);
    v.case("a join on a revoked invite", Both, Posted::new(MAIN, 5, &e), "403 InviteDropped");
    let new_d = d(link_c);
    let e = join_by(v, 7, "expired", link_c, &new_d, &new_d);
    v.case("a join at not_after", Service, Posted::new(MAIN, 7, &e).at(NOT_AFTER), "403 InviteExpired");
    v.case("a join a millisecond before it", Service, Posted::new(MAIN, 7, &e).at(NOT_AFTER - 1), "append");
    let never = ticket(&vault_id, "cart state never listed");
    let new_d = d(&never);
    let e = join_by(v, 3, "never", &never, &new_d, &new_d);
    v.case("a join by an invite never listed", Both, Posted::new(MAIN, 3, &e), "403 ActorNotCurrent");

    // 403: an invite entry's authority. The invite is new, written by the founder after the genesis.
    let link_at = |v: &Verdicts, name: &str, kind, not_after, floor| {
        let change = with_not_after(inviting(&extra, kind, floor), not_after);
        write(v, MAIN, 1, name, Kind::Invite, by_a, change, Signer::Member(a), None)
    };
    let e = link_at(v, "boundary", InviteKind::Link, NOT_AFTER, 7);
    v.case("an invite at its not_after", Service, Posted::new(MAIN, 1, &e).at(NOT_AFTER), "403 NotAfterPassed");
    v.case("an invite a millisecond before it", Service, Posted::new(MAIN, 1, &e).at(NOT_AFTER - 1), "append");
    for (what, kind, lifetime) in
        [("link", InviteKind::Link, LINK_LIFETIME_MS), ("QR code", InviteKind::Qr, QR_LIFETIME_MS)]
    {
        let now = NOT_AFTER - lifetime - LIFETIME_SKEW_MS;
        let e = link_at(v, &format!("lifetime {what}"), kind, NOT_AFTER, 7);
        v.case(&format!("a {what} of the longest lifetime"), Service, Posted::new(MAIN, 1, &e).at(now), "append");
        let name = format!("a {what} a millisecond longer");
        v.case(&name, Service, Posted::new(MAIN, 1, &e).at(now - 1), "403 LifetimeTooLong");
    }
    let e = link_at(v, "floor", InviteKind::Link, NOT_AFTER, 7);
    v.case("a floor at the arrival sequence", Service, Posted::new(MAIN, 1, &e).arrival(7), "append");
    v.case("a floor above the arrival sequence", Service, Posted::new(MAIN, 1, &e).arrival(6), "403 InviteFloor");
    let change = inviting(&extra, InviteKind::Crossover, 0);
    let e = write(v, MAIN, 2, "late crossover", Kind::Invite, by_a, change, Signer::Member(a), None);
    v.case("a crossover invite after a link invite", Both, Posted::new(MAIN, 2, &e), "403 OpeningOver");

    // 403: a join's authority.
    let new_d = d(link);
    let e = write(
        v,
        MAIN,
        2,
        "kept",
        Kind::Join,
        Actor::Invite(link.id),
        joining(link, 5, &new_d, false),
        Signer::Invite(link),
        Some(&new_d),
    );
    v.case("a join that keeps a one-use invite", Both, Posted::new(MAIN, 2, &e), "403 DropRules");
    let e = write(
        v,
        MAIN,
        2,
        "floor",
        Kind::Join,
        Actor::Invite(link.id),
        joining(link, 6, &new_d, true),
        Signer::Invite(link),
        Some(&new_d),
    );
    v.case("a join at another floor than its invite's", Both, Posted::new(MAIN, 2, &e), "403 JoinFloor");

    // 403: leave, remove, re-key, rotate.
    let e = write(v, MAIN, 3, "leave other", Kind::Leave, by_b, removing(&[a_id], &[]), Signer::Member(b), None);
    v.case("a leave that removes another", Both, Posted::new(MAIN, 3, &e), "403 LeaveNotSelf");
    let e = write(v, MAIN, 3, "self", Kind::Remove, by_a, removing(&[a_id], &[]), Signer::Member(a), None);
    v.case("a remove of the actor", Both, Posted::new(MAIN, 3, &e), "403 RemovesSelf");
    let e = write(v, MAIN, 10, "gone", Kind::Remove, by_a, removing(&[c_id], &[]), Signer::Member(a), None);
    v.case("a remove of a removed member", Both, Posted::new(MAIN, 10, &e), "403 RemovedNotMember");
    let e = write(v, MAIN, 5, "revoked", Kind::Rotate, by_a, removing(&[], &[qr.id]), Signer::Member(a), None);
    v.case("a rotate of a dead invite", Both, Posted::new(MAIN, 5, &e), "403 RemovedNotInvite");
    let change = Change { floor: 6, new_keys: Some(keys_of(b_next)), ..Change::default() };
    let e = write(v, MAIN, 5, "rekey floor", Kind::Rekey, by_b, change, Signer::Member(b), Some(b_next));
    v.case("a re-key at another floor than the actor's", Both, Posted::new(MAIN, 5, &e), "403 RekeyFloor");

    // The drop rules, with a link seated.
    let e = write(v, MAIN, 7, "leave kept", Kind::Leave, by_b, removing(&[b_id], &[]), Signer::Member(b_next), None);
    v.case("a leave that keeps a link", Both, Posted::new(MAIN, 7, &e), "403 DropRules");
    let e = write(v, MAIN, 7, "remove kept", Kind::Remove, by_a, removing(&[b_id], &[]), Signer::Member(a), None);
    v.case("a remove that keeps a link", Both, Posted::new(MAIN, 7, &e), "403 DropRules");
    let next = member(
        "cart log account B after another root",
        JoinValue::for_invite(&account_root("cart log account B"), &link.id),
    );
    let change = Change { floor: 5, new_keys: Some(keys_of(&next)), ..Change::default() };
    let e = write(v, MAIN, 7, "rekey kept", Kind::Rekey, by_b, change, Signer::Member(b_next), Some(&next));
    v.case("a re-key that keeps a link", Both, Posted::new(MAIN, 7, &e), "403 DropRules");
    let e =
        write(v, MAIN, 7, "expired drop", Kind::Remove, by_a, removing(&[b_id], &[link_c.id]), Signer::Member(a), None);
    v.case("a removal drops an expired link too", Both, Posted::new(MAIN, 7, &e).at(NOT_AFTER), "append");
    let e = write(v, MAIN, 7, "expired keep", Kind::Remove, by_a, removing(&[b_id], &[]), Signer::Member(a), None);
    v.case("a removal that keeps an expired link", Both, Posted::new(MAIN, 7, &e).at(NOT_AFTER), "403 DropRules");

    // 400: layout.
    let bytes = rotate(v, 3, "malformed", by_a, a).encode();
    let mut p = Posted::new(MAIN, 3, &entry(2));
    p.bytes = bytes[..bytes.len() - 1].to_vec();
    p.applied = 3;
    p.party = by_a;
    v.case("a byte short", Service, p, "400 Malformed(EntryTruncated)");
    let e = edited(v, MAIN, 3, "vault", Kind::Rotate, by_a, Change::default(), Signer::Member(a), None, &|e| {
        e.head.vault_id[0] ^= 1
    });
    v.case("another vault's id", Both, Posted::new(MAIN, 3, &e), "400 VaultMismatch");
    let e = edited(v, MAIN, 3, "generation", Kind::Rotate, by_a, Change::default(), Signer::Member(a), None, &|e| {
        e.head.generation += 1
    });
    v.case("a generation that is not the current one", Both, Posted::new(MAIN, 3, &e), "400 GenerationNotCurrent");
    let e = edited(v, MAIN, 3, "short", Kind::Rotate, by_a, Change::default(), Signer::Member(a), None, &|e| {
        e.slots.pop();
    });
    v.case("a seat without a slot", Both, Posted::new(MAIN, 3, &e), "400 SlotLabels");
    let e = edited(v, MAIN, 3, "extra", Kind::Rotate, by_a, Change::default(), Signer::Member(a), None, &|e| {
        let mut slot = e.slots[0];
        slot.label = [0xff; 16];
        e.slots.push(slot);
    });
    v.case("a slot for no seat", Both, Posted::new(MAIN, 3, &e), "400 SlotLabels");
    // A leave of a member who is not the last, written with no slot, as the erase is.
    let e =
        edited(v, MAIN, 3, "false erase", Kind::Leave, by_b, removing(&[b_id], &[]), Signer::Member(b), None, &|e| {
            e.slots.clear();
            e.head.commitment = [0; 32];
            e.previous_secret = None;
        });
    v.case("a leave with no slot while a member remains", Both, Posted::new(MAIN, 3, &e), "400 SlotLabels");

    // 400: keys.
    let bad_invite = |v: &Verdicts, name: &str, signing: Option<[u8; 32]>, hpke: Option<[u8; 32]>| {
        let mut change = inviting(&extra, InviteKind::Link, 7);
        let invite = change.add_invite.as_mut().unwrap();
        invite.signing = signing.unwrap_or(invite.signing);
        edited(v, MAIN, 1, name, Kind::Invite, by_a, change, Signer::Member(a), None, &|e| {
            let i = e.head.added_invite.as_mut().unwrap();
            i.hpke = hpke.unwrap_or(i.hpke);
        })
    };
    let e = bad_invite(v, "small order", Some(SMALL_ORDER_KEY), None);
    v.case("an invite key of small order", Both, Posted::new(MAIN, 1, &e), "400 SigningKeyInvalid");
    let e = bad_invite(v, "invite hpke", None, Some([0; 32]));
    v.case("an invite HPKE key of low order", Both, Posted::new(MAIN, 1, &e), "400 HpkeKeyInvalid");
    let new_d = d(link);
    let e = edited(
        v,
        MAIN,
        2,
        "member hpke",
        Kind::Join,
        Actor::Invite(link.id),
        joining(link, 5, &new_d, true),
        Signer::Invite(link),
        Some(&new_d),
        &|e| e.head.added_member.as_mut().unwrap().hpke = [0; 32],
    );
    v.case("a member HPKE key of low order", Both, Posted::new(MAIN, 2, &e), "400 HpkeKeyInvalid");
    let change = Change { floor: 5, new_keys: Some(keys_of(b_next)), ..Change::default() };
    let e = edited(v, MAIN, 5, "new hpke", Kind::Rekey, by_b, change, Signer::Member(b), Some(b_next), &|e| {
        e.head.new_keys.as_mut().unwrap().hpke = [0; 32]
    });
    v.case("a re-key to an HPKE key of low order", Both, Posted::new(MAIN, 5, &e), "400 HpkeKeyInvalid");

    // 400: nothing is listed twice.
    let e =
        write(v, MAIN, 5, "twice invite", Kind::Invite, by_a, inviting(qr, InviteKind::Qr, 9), Signer::Member(a), None);
    v.case("a dead invite's key again", Both, Posted::new(MAIN, 5, &e), "400 KeyListed");
    let member_as_invite = {
        let mut change = inviting(&extra, InviteKind::Link, 7);
        change.add_invite.as_mut().unwrap().signing = *a.keys.signing_public();
        write(v, MAIN, 1, "member key", Kind::Invite, by_a, change, Signer::Member(a), None)
    };
    v.case("a member's key as an invite's", Both, Posted::new(MAIN, 1, &member_as_invite), "400 KeyListed");
    // `b_next` was listed by a re-key, so no membership id derives from it: only the key tells.
    let e = write(
        v,
        MAIN,
        7,
        "join rekeyed",
        Kind::Join,
        Actor::Invite(link_c.id),
        joining(link_c, 12, b_next, true),
        Signer::Invite(link_c),
        Some(b_next),
    );
    v.case("a join that adds a re-key's key", Both, Posted::new(MAIN, 7, &e), "400 KeyListed");
    for (name, old) in [("its first key, replaced", b), ("its current key", b_next)] {
        let change = Change { floor: 5, new_keys: Some(keys_of(old)), ..Change::default() };
        let e = write(v, MAIN, 6, name, Kind::Rekey, by_b, change, Signer::Member(b_next), Some(old));
        v.case(&format!("a re-key back to {name}"), Both, Posted::new(MAIN, 6, &e), "400 KeyListed");
    }

    // The order of §6.4: each entry breaks two rules, and the first in order answers.
    let e = rotate(v, 11, "erased", by_a, b);
    v.case("order: 410 before a bad signature", Both, Posted::new(MAIN, 12, &e), "410 Erased");
    let e = rotate(v, 3, "stale", by_a, b);
    v.case("order: 409 before a bad signature", Both, Posted::new(MAIN, 4, &e), "409 IndexNotNext");
    let e = edited(v, MAIN, 3, "bad both", Kind::Rotate, by_a, Change::default(), Signer::Member(b), None, &|e| {
        e.slots.pop();
    });
    v.case("order: 403 before a missing slot", Both, Posted::new(MAIN, 3, &e), "403 SignatureInvalid");
}

/// The floor an invite of `the_log` was written with.
fn t_floor(t: &Ticket, cast: &Cast) -> u64 {
    match t.id {
        id if id == cast.invite_link.id => 5,
        id if id == cast.invite_qr.id => 9,
        id if id == cast.invite_link_c.id => 12,
        _ => 0,
    }
}

fn crossover_cases(v: &mut Verdicts) {
    use Side::{Both, Service};
    let (log, x) = crossover_log();
    let (by_a, by_b) = (Actor::Member(x.a_id), Actor::Member(x.b_id));
    v.case("append: a crossover invite at the opening", Both, Posted::new(CROSS, 1, &log.built[1].entry), "append");
    v.case("append: a re-key keeping the crossover invite", Both, Posted::new(CROSS, 5, &log.built[5].entry), "append");
    v.case("append: the founder leaves, keeping it", Both, Posted::new(CROSS, 7, &log.built[7].entry), "append");
    v.case("append: the erase drops it", Both, Posted::new(CROSS, 8, &log.built[8].entry), "append");
    let extra = ticket(&log.vault_id, "cart state extra crossover");
    let e = write(
        v,
        CROSS,
        1,
        "cx floor",
        Kind::Invite,
        by_a,
        inviting(&extra, InviteKind::Crossover, 1),
        Signer::Member(&x.a),
        None,
    );
    v.case("a crossover invite with a floor", Both, Posted::new(CROSS, 1, &e), "403 InviteFloor");
    let e = write(
        v,
        CROSS,
        4,
        "cx late",
        Kind::Invite,
        by_b,
        inviting(&extra, InviteKind::Crossover, 0),
        Signer::Member(&x.b),
        None,
    );
    v.case("a crossover invite after a join", Both, Posted::new(CROSS, 4, &e), "403 OpeningOver");
    // A crossover invite has no lifetime bound, only its expiry.
    let change = with_not_after(inviting(&extra, InviteKind::Crossover, 0), u64::MAX);
    let e = write(v, CROSS, 1, "cx long", Kind::Invite, by_a, change, Signer::Member(&x.a), None);
    v.case("append: a crossover invite far in the future", Service, Posted::new(CROSS, 1, &e), "append");

    let keeps = |v: &Verdicts, log: &'static str, k, name: &str, kind, actor, who: &Member, change: Change| {
        write(v, log, k, name, kind, actor, change, Signer::Member(who), None)
    };
    let e = keeps(v, KEPT, 5, "drops cx", Kind::Remove, by_a, &x.a, removing(&[x.b_id], &[x.link1.id, x.cx2.id]));
    v.case("a removal of another that drops the crossover invite", Both, Posted::new(KEPT, 5, &e), "403 DropRules");
    let e = keeps(v, FOUNDER, 5, "keeps cx", Kind::Remove, by_b, &x.b, removing(&[x.a_id], &[x.link1.id]));
    v.case("a removal of the founder that keeps it", Both, Posted::new(FOUNDER, 5, &e), "403 DropRules");
    let e = keeps(v, KEPT, 5, "leave cx", Kind::Leave, by_b, &x.b, removing(&[x.b_id], &[x.link1.id, x.cx2.id]));
    v.case("a leave that drops the crossover invite", Both, Posted::new(KEPT, 5, &e), "403 DropRules");
    let change = Change {
        new_keys: Some(keys_of(&x.a_next)),
        removed_invites: sorted(&[x.link1.id, x.cx2.id]),
        ..Change::default()
    };
    let e = write(v, CROSS, 5, "rekey cx", Kind::Rekey, by_a, change, Signer::Member(&x.a), Some(&x.a_next));
    v.case("a re-key that drops the crossover invite", Both, Posted::new(CROSS, 5, &e), "403 DropRules");
    let e = keeps(v, CROSS, 8, "erase keeps", Kind::Leave, by_b, &x.b, removing(&[x.b_id], &[]));
    v.case("a last leave that keeps an invite", Both, Posted::new(CROSS, 8, &e), "403 DropRules");
}

fn other_cases(v: &mut Verdicts) {
    use Side::{Both, Service};
    // An invite of two uses.
    let (log, w) = two_uses_log();
    v.case("append: a join with a use left", Both, Posted::new(TWO, 2, &log.built[2].entry), "append");
    let e = write(
        v,
        TWO,
        2,
        "spent early",
        Kind::Join,
        Actor::Invite(w.t.id),
        joining(&w.t, 2, &w.b, true),
        Signer::Invite(&w.t),
        Some(&w.b),
    );
    v.case("a join that removes an invite with a use left", Both, Posted::new(TWO, 2, &e), "403 DropRules");

    // A full cart.
    let (log, w) = full_log();
    let e = write(
        v,
        FULL,
        32,
        "one too many",
        Kind::Invite,
        Actor::Member(w.a_id),
        inviting(&w.tickets[31], InviteKind::Link, 40),
        Signer::Member(&w.a),
        None,
    );
    v.case("a 33rd seat", Service, Posted::new(FULL, 32, &e), "403 CartFull");
    let t = &w.tickets[0];
    let e = write(
        v,
        FULL,
        32,
        "join full",
        Kind::Join,
        Actor::Invite(t.id),
        joining(t, 1, &w.b, true),
        Signer::Invite(t),
        Some(&w.b),
    );
    v.case("append: a join on a full cart", Both, Posted::new(FULL, 32, &e), "append");
    let e = edited(
        v,
        FULL,
        32,
        "full and short",
        Kind::Invite,
        Actor::Member(w.a_id),
        inviting(&w.tickets[31], InviteKind::Link, 40),
        Signer::Member(&w.a),
        None,
        &|e| {
            e.slots.pop();
        },
    );
    v.case("order: a full cart before a missing slot", Service, Posted::new(FULL, 32, &e), "403 CartFull");
    let e = log.built[0].entry.clone();
    let mut p = Posted::new(FULL, 0, &e);
    p.bytes = the_log().0.built[2].entry.encode();
    p.party = the_log().0.built[2].entry.head.actor;
    v.case("a join to no vault", Service, p, "400 KindNotExpected");

    // Genesis, which has no state to be judged on.
    let (main, cast) = the_log();
    let genesis = |vault_id: [u8; 16], name: &str, edit: &dyn Fn(&mut Entry), signer: &Member| {
        let by = Actor::Member(ids::member_id(&vault_id, cast.a.keys.signing_public()));
        let change = Change { add_member: Some(keys_of(&cast.a)), ..Change::default() };
        CartLog::new(vault_id).compose(name, Kind::Genesis, by, change, Signer::Member(signer), None, edit).entry
    };
    let e = genesis([7; 16], "underived", &|_| {}, &cast.a);
    v.case("a vault id its key does not derive", Service, Posted::new(MAIN, 0, &e), "400 VaultIdNotDerived");
    let e = genesis(main.vault_id, "genesis signer", &|_| {}, &cast.b);
    v.case("a genesis signed by another key", Service, Posted::new(MAIN, 0, &e), "403 SignatureInvalid");
    let e = genesis(main.vault_id, "genesis actor", &|e| e.head.actor = Actor::Member([3; 16]), &cast.a);
    v.case("a genesis whose actor it does not add", Service, Posted::new(MAIN, 0, &e), "403 ActorNotAdded");
    let e = genesis(main.vault_id, "genesis hpke", &|e| e.head.added_member.as_mut().unwrap().hpke = [0; 32], &cast.a);
    v.case("a genesis with an HPKE key of low order", Service, Posted::new(MAIN, 0, &e), "400 HpkeKeyInvalid");
}

fn secret_and_removal_cases(v: &mut Verdicts) {
    let (main, cast) = the_log();
    let (a_id, b_id, c_id) = (cast.a_id, cast.b_id, cast.c_id);
    let vault_id = main.vault_id;
    let entry = |i: usize| main.built[i].entry.clone();
    let as_member = |id: [u8; 16], m: &Member| (Reader::member(id, &m.keys), member_reader(&id, m));
    let as_invite = |t: &Ticket| (Reader::invite(&vault_id, &t.keys), invite_reader(&vault_id, t));
    let a = || as_member(a_id, &cast.a);

    // What a member opens, entry by entry.
    for (name, i, reader) in [
        ("the founder opens the genesis", 0, a()),
        ("the invite opens its own entry", 1, as_invite(&cast.invite_link)),
        ("the joiner opens its join", 2, as_member(b_id, &cast.b)),
        ("a re-keying member opens it with its new key", 5, as_member(b_id, &cast.b_next)),
        ("a removed member opens nothing of its removal", 9, as_member(c_id, &cast.c)),
        ("the erase opens nothing", 11, a()),
    ] {
        v.member_case(name, Posted::new(MAIN, i, &entry(i)), reader, "apply");
    }

    // A key a re-key replaced reads the re-key, and opens nothing of it (§7.6).
    let reader = as_member(b_id, &cast.b);
    v.member_case("a replaced key applies the re-key", Posted::new(MAIN, 5, &entry(5)), reader, "apply");

    // What a member does not check.
    let extra = ticket(&vault_id, "cart state extra invite");
    let by_a = Actor::Member(a_id);
    for (name, not_after, floor) in [
        ("an invite long expired", 1, 7),
        ("an invite far too long-lived", u64::MAX, 7),
        ("a floor past anything", NOT_AFTER, u64::MAX),
    ] {
        let change = with_not_after(inviting(&extra, InviteKind::Link, floor), not_after);
        let e = write(v, MAIN, 1, name, Kind::Invite, by_a, change, Signer::Member(&cast.a), None);
        v.member_case(&format!("no check of {name}"), Posted::new(MAIN, 1, &e), a(), "apply");
    }
    let (_, full) = full_log();
    let change = inviting(&full.tickets[31], InviteKind::Link, 40);
    let by = Actor::Member(full.a_id);
    let e = write(v, FULL, 32, "one too many", Kind::Invite, by, change, Signer::Member(&full.a), None);
    let reader = as_member(full.a_id, &full.a);
    v.member_case("no cap on seats", Posted::new(FULL, 32, &e), reader, "apply");

    // What only a member finds.
    let e = edited(v, MAIN, 3, "slot", Kind::Rotate, by_a, Change::default(), Signer::Member(&cast.a), None, &|e| {
        let at = e.slots.iter().position(|s| s.label == a_id).unwrap();
        e.slots[at].ciphertext[0] ^= 1;
    });
    v.member_case("a slot that does not open", Posted::new(MAIN, 3, &e), a(), "SlotDoesNotOpen");
    let e =
        edited(v, MAIN, 3, "previous", Kind::Rotate, by_a, Change::default(), Signer::Member(&cast.a), None, &|e| {
            e.previous_secret.as_mut().unwrap()[0] ^= 1;
        });
    v.member_case("a previous secret that does not open", Posted::new(MAIN, 3, &e), a(), "PreviousSecretDoesNotOpen");

    // What a member does not know: apply nothing past the last entry understood.
    for (name, at, byte) in [("a version this build does not know", 0, 4), ("a kind this build does not know", 1, 8)] {
        let mut bytes = entry(3).encode();
        bytes[at] = byte;
        let mut p = Posted::new(MAIN, 3, &entry(3));
        p.bytes = bytes;
        v.member_case(name, p, a(), "unknown");
    }
    let mut bytes = entry(3).encode();
    bytes.pop();
    let mut p = Posted::new(MAIN, 3, &entry(3));
    p.bytes = bytes;
    v.member_case("a broken layout", p, a(), "400 Malformed(EntryTruncated)");

    // A removed member's check of its own removal.
    v.removal("removed by a remove", Posted::new(MAIN, 9, &entry(9)), c_id, "ok");
    v.removal("removed by its leave", Posted::new(MAIN, 10, &entry(10)), b_id, "ok");
    v.removal("removed by the erase", Posted::new(MAIN, 11, &entry(11)), a_id, "ok");
    v.removal("another was removed", Posted::new(MAIN, 9, &entry(9)), b_id, "NotRemoved");
    let mut bad = entry(9);
    bad.signature[0] ^= 1;
    v.removal("a removal signed by nobody", Posted::new(MAIN, 9, &bad), c_id, "403 SignatureInvalid");
    let mut p = Posted::new(MAIN, 9, &entry(9));
    p.bytes[1] = 8;
    v.removal("an entry of a kind this build does not know", p, c_id, "Unknown");
}

fn service_and_member_vectors() -> (Value, Value) {
    let v = verdicts();
    (
        file(
            "cart-log-service",
            "CART.md §6.4: the service's verdict on an entry posted by 'party' at its time 'now' (ms), its highest stored arrival sequence being 'arrival', to the vault of a log in cart-log.json after 'applied' of its entries; a null log is a genesis posted to POST /v2/carts. 'append', or a status, a reason and, on 403, the reason byte. Each negative breaks one rule, but those named 'order:', which break two.",
            v.service,
        ),
        file(
            "cart-log-member",
            "CART.md §6.5: a member's verdict on the next entry of a log in cart-log.json ('verdict': 'apply' with the head and the secrets the reader opens, 'broken', or 'unknown'), and a removed member's check of its own removal ('check_removal').",
            v.member,
        ),
    )
}

// ---- cart-log-anchor.json: a log trusted only from an anchor the device holds ------------------------------------

/// What the device holds besides the anchor's own fields: an invite's secret, or its membership's keys.
#[derive(Clone, Copy)]
enum Held<'a> {
    Nothing,
    Invite(&'a Ticket),
    Own(&'a Member),
}

fn anchor_json(a: &Anchor, held: Held) -> Value {
    let (kind, index, hash) = match a {
        Anchor::Own { .. } => ("own", None, None),
        Anchor::Assistant { .. } => unreachable!("no anchor vector of version 2 is an assistant's"),
        Anchor::Applied { index, hash } => ("applied", Some(index), Some(hash)),
        Anchor::Invite { index, hash, .. } => ("invite", Some(index), Some(hash)),
        Anchor::Mark { index, hash, .. } => ("mark", Some(index), Some(hash)),
    };
    let s = match held {
        Held::Invite(t) => Some(hex(t.s.as_bytes())),
        _ => None,
    };
    let mut out = json!({ "kind": kind, "index": index, "hash": hash.map(|h| hex(h)), "s": s });
    if let Held::Own(m) = held {
        out["keys"] = m.json();
    }
    out
}

fn fold_vector(name: &str, log: &CartLog, bytes: &[Vec<u8>], anchor: &Anchor, held: Held, expected: &str) -> Value {
    let entries: Vec<&[u8]> = bytes.iter().map(Vec::as_slice).collect();
    let got = State::fold(log.vault_id, &entries, anchor);
    let (said, result) = match &got {
        Ok(state) => ("folds".to_string(), json!({ "entries": state.entries(), "head_hash": hex(state.head_hash()) })),
        Err(stop) => {
            let (reason, detail) = match stop.reason {
                log::StopReason::Unknown => ("Unknown", Value::Null),
                log::StopReason::Unanchored => ("Unanchored", Value::Null),
                log::StopReason::Broken(r) => ("Broken", cart_reject_json(&r)),
            };
            (reason.to_string(), json!({ "stop": { "at": stop.at, "reason": reason, "broken": detail } }))
        }
    };
    assert_eq!(said, expected, "{name}");
    json!({
        "name": name, "vault_id": hex(&log.vault_id), "entries": bytes.iter().map(|b| hex(b)).collect::<Vec<_>>(),
        "anchor": anchor_json(anchor, held), "result": result,
    })
}

fn anchor_vectors() -> Value {
    let (main, cast) = the_log();
    let (cross, x) = opening();
    let (joined, _) = joined();
    let mut v = vec![];
    let hash = |log: &CartLog, i: usize| log.built[i].entry.hash();
    let mut case = |name: &str, log: &CartLog, anchor: Anchor, held: Held, expected: &str| {
        v.push(fold_vector(name, log, &log.bytes(), &anchor, held, expected));
    };
    let keys = |t: &Ticket| InviteKeys::derive(&t.s);
    let link = keys(&cast.invite_link);
    let link_c = keys(&cast.invite_link_c);
    let cx1 = keys(&x.cx1);
    let cx2 = keys(&x.cx2);

    // A founder's own genesis, its last applied entry.
    let founder = Anchor::Applied { index: 0, hash: hash(&main, 0) };
    case("a founder's genesis", &main, founder, Held::Nothing, "folds");
    let other = Anchor::Applied { index: 0, hash: hash(&main, 1) };
    case("another hash than the genesis'", &main, other, Held::Nothing, "Unanchored");

    // A member's own last applied entry.
    let applied = Anchor::Applied { index: 5, hash: hash(&main, 5) };
    case("a member's last applied entry", &main, applied, Held::Nothing, "folds");
    let index = Anchor::Applied { index: 4, hash: hash(&main, 5) };
    case("the applied entry at another index", &main, index, Held::Nothing, "Unanchored");
    let wrong = Anchor::Applied { index: 5, hash: [9; 32] };
    case("an applied entry the log does not hold", &main, wrong, Held::Nothing, "Unanchored");
    let past = Anchor::Applied { index: 40, hash: hash(&main, 5) };
    case("an index past the log", &main, past, Held::Nothing, "Unanchored");

    // A joiner's invite anchor, on the log as the joiner reads it.
    let seated = main.at(2);
    let invite = |index: usize, hash_of: &CartLog, keys| Anchor::Invite {
        index: index as u64,
        hash: hash(hash_of, index),
        keys,
    };
    case("a joiner's invite, a seat", &seated, invite(1, &seated, &link), Held::Invite(&cast.invite_link), "folds");
    let wrong = Anchor::Invite { index: 1, hash: [9; 32], keys: &link };
    case("the invite anchor's hash is wrong", &seated, wrong, Held::Invite(&cast.invite_link), "Unanchored");
    let index = Anchor::Invite { index: 0, hash: hash(&seated, 1), keys: &link };
    case("the invite anchor's index is wrong", &seated, index, Held::Invite(&cast.invite_link), "Unanchored");
    let joined_main = main.at(3);
    case(
        "the invite is no longer a seat",
        &joined_main,
        invite(1, &joined_main, &link),
        Held::Invite(&cast.invite_link),
        "Unanchored",
    );
    let both = main.at(7);
    case(
        "an entry that adds another key",
        &both,
        invite(3, &both, &link_c),
        Held::Invite(&cast.invite_link_c),
        "Unanchored",
    );

    // A crosser's mark anchor: the first crossover invite, not necessarily its own.
    let mark = |index: usize, log: &CartLog, keys| Anchor::Mark { index: index as u64, hash: hash(log, index), keys };
    case("a crosser's mark, its invite the second", &cross, mark(1, &cross, &cx2), Held::Invite(&x.cx2), "folds");
    case("a crosser's mark, its invite the first", &cross, mark(1, &cross, &cx1), Held::Invite(&x.cx1), "folds");
    let wrong = Anchor::Mark { index: 1, hash: [9; 32], keys: &cx2 };
    case("the mark's hash is wrong", &cross, wrong, Held::Invite(&x.cx2), "Unanchored");
    let index = Anchor::Mark { index: 2, hash: hash(&cross, 1), keys: &cx2 };
    case("the mark's index is wrong", &cross, index, Held::Invite(&x.cx2), "Unanchored");
    case("a crosser whose invite is spent", &joined, mark(1, &joined, &cx1), Held::Invite(&x.cx1), "Unanchored");

    // A device's own key, listed for a membership under any of its terms: the anchor of a device that holds no entry.
    fn own(m: &Member) -> Anchor<'_> {
        Anchor::Own { keys: &m.keys }
    }
    let sibling = main.at(1);
    case("own key: a sibling after a genesis 409", &sibling, own(&cast.a), Held::Own(&cast.a), "folds");
    let joined_b = main.at(3);
    case("own key: a second device after a join", &joined_b, own(&cast.b), Held::Own(&cast.b), "folds");
    let rekeyed = main.at(6);
    case("own key: a re-keyed membership's new key", &rekeyed, own(&cast.b_next), Held::Own(&cast.b_next), "folds");
    case("own key: a re-keyed membership's old key", &rekeyed, own(&cast.b), Held::Own(&cast.b), "folds");
    case("own key: a removed membership's key", &main, own(&cast.c), Held::Own(&cast.c), "folds");
    let d = member("cart log account D", JoinValue::for_invite(&account_root("cart log account D"), &[0; 16]));
    case("own key: a key the log never listed", &main, own(&d), Held::Own(&d), "Unanchored");
    let before = main.at(5);
    let early = Held::Own(&cast.b_next);
    case(
        "own key: a re-keyed membership's new key, before its re-key",
        &before,
        own(&cast.b_next),
        early,
        "Unanchored",
    );
    case("own key: another vault's log", &cross, own(&cast.a), Held::Own(&cast.a), "Unanchored");

    // Where a fold stops.
    let held = Anchor::Applied { index: 0, hash: hash(&main, 0) };
    let mut bytes = main.bytes();
    let last = bytes[2].len() - 1;
    bytes[2][last] ^= 1;
    v.push(fold_vector("a broken entry stops the fold", &main, &bytes, &held, Held::Nothing, "Broken"));
    let mut bytes = main.bytes();
    bytes[2][1] = 8;
    v.push(fold_vector("an unknown kind stops the fold", &main, &bytes, &held, Held::Nothing, "Unknown"));
    let bytes = main.bytes()[1..].to_vec();
    v.push(fold_vector("a log without its genesis", &main, &bytes, &held, Held::Nothing, "Broken"));

    file(
        "cart-log-anchor",
        "CART.md §6.5, §7.5: a log folded from an anchor the device holds: its last applied entry ('applied', a founder's genesis at index 0 among them), its own membership keys ('own', from 'keys'), a joiner's invite anchor, or a crosser's mark anchor ('s' is the invite secret the device holds). The result is the head, or the entry at which the fold stops: 'Unanchored', 'Broken' or 'Unknown'. An 'own' anchor that holds no listed key stops after the last entry.",
        v,
    )
}

// ---- cart-rules.json: §6.1, §7.7 ---------------------------------------------------------------------------------

fn rules_vectors() -> Value {
    let logs = logs();
    let (main, cast) = the_log();
    let (crossed, x) = crossover_log();
    let state =
        |name: &str, applied: usize| state_of(&logs.iter().find(|(n, _)| *n == name).expect("a log").1, applied);
    let ids = |v: &[[u8; 16]]| v.iter().map(|i| hex(i)).collect::<Vec<_>>();
    let (a, b, c) = (cast.a_id, cast.b_id, cast.c_id);
    let nobody = [9; 16];
    let mut v = vec![];

    // "every kind": A, B and C are seated after 8 entries; C is removed after 10; B left after 11; 12 is the erase.
    let mut removal = |name: &str, applied: usize, chosen: &[[u8; 16]], expect: Vec<[u8; 16]>| {
        let got = rules::removal_set(&state("every kind", applied), &a, chosen);
        assert_eq!(got, expect, "{name}");
        v.push(json!({
            "op": "removal_set", "name": name, "log": "every kind", "applied": applied, "writer": hex(&a),
            "chosen": ids(chosen), "result": ids(&got),
        }));
    };
    removal("every other membership, in ascending order", 8, &[c, b], sorted(&[b, c]));
    removal("one that joined meanwhile and was not chosen stays", 8, &[b], vec![b]);
    removal("one already removed is left out", 10, &[b, c], vec![b]);
    removal("the writer is never removed", 8, &[a, b], vec![b]);
    removal("one that was never a member is left out", 8, &[nobody], vec![]);
    removal("one chosen twice is removed once", 8, &[b, b], vec![b]);
    removal("none chosen", 8, &[], vec![]);

    let mut stops = |name: &str, applied: usize, writer: [u8; 16], expect: bool| {
        let got = rules::writer_stops(&state("every kind", applied), &writer);
        assert_eq!(got, expect, "{name}");
        v.push(json!({
            "op": "writer_stops", "name": name, "log": "every kind", "applied": applied, "writer": hex(&writer),
            "result": got,
        }));
    };
    stops("a membership that is still seated", 8, c, false);
    stops("a membership that a removal removed stops", 10, c, true);
    stops("a membership that left stops", 11, b, true);
    stops("a membership the log never listed stops", 8, nobody, true);
    stops("after the erase every writer stops", 12, a, true);

    let mut due = |name: &str, entry: &Entry, expect: bool| {
        let got = rules::rotation_due(entry);
        assert_eq!(got, expect, "{name}");
        v.push(json!({ "op": "rotation_due", "name": name, "entry": hex(&entry.encode()), "result": got }));
    };
    let entry = |log: &CartLog, at: usize| log.built[at].entry.clone();
    due("a leave: its writer drew the generation", &entry(&main, 10), true);
    due("a founder's leave", &entry(&crossed, 7), true);
    due("the erase starts no generation", &entry(&main, 11), false);
    for (at, what) in
        [(0, "genesis"), (1, "an invite"), (2, "a join"), (4, "a rotate"), (5, "a re-key"), (9, "a remove")]
    {
        due(what, &entry(&main, at), false);
    }

    let mut expired = |name: &str, log_name: &str, applied: usize, now: u64, expect: Vec<[u8; 16]>| {
        let got = rules::expired_invites(&state(log_name, applied), now);
        assert_eq!(got, expect, "{name}");
        v.push(json!({
            "op": "expired_invites", "name": name, "log": log_name, "applied": applied, "now": now,
            "result": ids(&got),
        }));
    };
    let link = vec![cast.invite_link.id];
    expired("a millisecond before not_after", "every kind", 2, NOT_AFTER - 1, vec![]);
    expired("at not_after", "every kind", 2, NOT_AFTER, link);
    expired("a used invite is no seat", "every kind", 3, u64::MAX, vec![]);
    let crossover = "the crossover's vault, to its erase";
    let both = sorted(&[x.cx1.id, x.cx2.id]);
    expired("crossover invites expire too, in ascending order", crossover, 3, NOT_AFTER, both);
    expired("the one a join used is left out", crossover, 4, NOT_AFTER, vec![x.cx2.id]);

    file(
        "cart-rules",
        "CART.md §6.1, §7.7: what a writer decides from the log's state, named by a log in cart-log.json and the number of its entries applied. 'removal_set': the memberships an attempt removes, ascending: those 'chosen' that are still seated, never the 'writer'. 'writer_stops': whether the writer's membership is no longer seated. 'rotation_due': whether the head, an entry, is a leave that is not the erase. 'expired_invites': the seated invites whose not_after is at or before 'now', ascending.",
        v,
    )
}

pub fn all() -> Vec<(&'static str, Value)> {
    let (service, member) = service_and_member_vectors();
    vec![
        ("cart-log.json", log_vectors()),
        ("cart-log-anchor.json", anchor_vectors()),
        ("cart-log-service.json", service),
        ("cart-log-member.json", member),
        ("cart-rules.json", rules_vectors()),
    ]
}
