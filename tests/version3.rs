//! Version 3 of the log and of an envelope (§6.2, §5.1), with the writer that makes them and every reader that opens
//! them: the service and a member agree on every entry but where §6.5 lets them differ, an assistant is refused what it
//! may not do, and a full device and the code walk back both chains.

mod common;

use aeyo_vault::{
    Error, cart,
    derive::{GenerationKeys, UpperKeys},
    entry::{Entry, Version},
    envelope::{self, AssistantBatch, Batch, Hold, Lookup, Refusal, Verdict},
    log::{
        self, Anchor, Broken, Chain, DeviceKind, Forbidden, Invalid, OpenLog, Outcome, Party, Reject, State, UpperChain,
    },
    pairing::{self, JoinRefusal, NewDevice, Offer},
    recovery::Derived,
    rules,
    slot::{Reader, SecretRefusal},
    vectors as tools, wire,
    writer::{self, Added, Plan, Refusal as Refused, Written},
};
use common::{
    Draws,
    vecgen::sign_raw,
    vecgen_log::{Dev, code, dev},
};

fn new_device(d: &Dev) -> NewDevice {
    NewDevice::from_fields(d.p256, d.hpke_pk, d.hpke_sk)
}

/// The device a link or a code of `kind` adds, through the pairing's own text and parse.
fn pairs(d: &Dev, kind: DeviceKind, name: &str) -> Added {
    let (nd, offer) = (new_device(d), Offer::draw(&mut Draws(900)));
    let text = match kind {
        DeviceKind::Full => pairing::qr_text(&nd, &offer, name).unwrap(),
        DeviceKind::Assistant => pairing::assistant_text(&nd, &offer, name).unwrap(),
    };
    Added::from_qr(&pairing::parse_qr_text(&text).unwrap())
}

#[derive(Clone, Copy)]
enum By<'a> {
    Device(&'a Dev),
    Code(&'a Derived),
}

impl By<'_> {
    fn party(&self) -> Party {
        match self {
            By::Device(d) => Party::Device(d.id),
            By::Code(_) => Party::Code,
        }
    }
}

/// What a change does besides being a change.
#[derive(Default)]
struct Edit<'c> {
    start: bool,
    added: Option<Added>,
    removed: Vec<[u8; 16]>,
    code: Option<&'c Derived>,
}

struct Vault {
    code: Derived,
    state: State,
    /// Every entry's bytes, and the state before each.
    bytes: Vec<Vec<u8>>,
    before: Vec<State>,
    /// The current generation's keys, and in version 3 its upper keys, as a full device holds them.
    keys: GenerationKeys,
    upper: Option<UpperKeys>,
    /// The upper keys of the first entry of version 3.
    first: Option<UpperKeys>,
    draws: Draws,
}

impl Vault {
    fn genesis(first: &Dev) -> Vault {
        let code = code("version 3 code");
        let empty = State::new_vault(&code);
        let mut draws = Draws(0);
        let plan = Plan::genesis(&code, Added::from_fields(first.p256, first.hpke_pk, b"first"));
        let written = writer::write(&empty, &plan, &mut draws).unwrap().finish_code(&code).unwrap();
        Vault {
            code,
            state: written.state,
            bytes: vec![written.bytes],
            before: vec![empty],
            keys: written.keys.unwrap(),
            upper: None,
            first: None,
            draws,
        }
    }

    /// Writes and applies `plan`, signed by `by`.
    fn send(&mut self, plan: &Plan, by: By) -> Written {
        let written = self.try_send(plan, by).unwrap();
        self.before.push(self.state.clone());
        self.bytes.push(written.bytes.clone());
        self.state = written.state.clone();
        if let Some(keys) = &written.keys {
            self.keys = keys.clone();
        }
        if let Some(upper) = &written.upper {
            self.upper = Some(upper.clone());
            self.first.get_or_insert(upper.clone());
        }
        written
    }

    fn try_send(&mut self, plan: &Plan, by: By) -> Result<Written, Refused> {
        let draft = writer::write(&self.state, plan, &mut self.draws)?;
        match by {
            By::Device(d) => {
                let signature = sign_raw(&d.sk, &draft.message());
                draft.finish_device(&signature)
            }
            By::Code(c) => draft.finish_code(c),
        }
    }

    /// A change of the current log: version 1's where it is, `change_v3` once it is of version 3.
    fn change(&mut self, by: By, edit: Edit) -> Written {
        let (keys, upper) = (self.keys.clone(), self.upper.clone());
        let mut plan = match &upper {
            Some(upper) => tools::change(by.party(), upper),
            None => tools::change(by.party(), &keys),
        };
        if let Some(added) = edit.added {
            plan = plan.adding(added);
        }
        if let Some(code) = edit.code {
            plan = plan.replacing_code(code);
        }
        if edit.start {
            plan = plan.starting_version3();
        }
        self.send(&plan.removing(&edit.removed), by)
    }

    fn start_version3(&mut self, by: By) -> Written {
        self.change(by, Edit { start: true, ..Edit::default() })
    }

    fn add(&mut self, by: By, d: &Dev, kind: DeviceKind, name: &str) -> Written {
        let added = pairs(d, kind, name);
        self.change(by, Edit { added: Some(added), ..Edit::default() })
    }

    fn open(&self, reader: &Reader) -> OpenLog {
        let entries: Vec<&[u8]> = self.bytes.iter().map(Vec::as_slice).collect();
        let anchor = Anchor::Code(&self.code);
        log::open_log(*self.state.vault_id(), &entries, &anchor, reader).unwrap()
    }
}

/// Genesis, version 3, a second full device, two assistants, a removal of one, a code replacement, a rotation, in that
/// order: every kind of change, by a member and by the code. Returns the vault and its devices.
struct Story {
    vault: Vault,
    a: Dev,
    b: Dev,
    x: Dev,
    y: Dev,
    first_code: Derived,
    next_code: Derived,
}

/// Index in the story's log of each kind of entry.
const FIRST_V3: usize = 1;
const ADD_FULL: usize = 2;
const ADD_ASSISTANT: usize = 3;
const REMOVAL: usize = 5;
const REPLACEMENT: usize = 6;
const ROTATION: usize = 7;

fn story() -> Story {
    let (a, b, x, y) = (dev("A"), dev("B"), dev("X"), dev("Y"));
    let next_code = code("version 3 second code");
    let mut vault = Vault::genesis(&a);
    vault.start_version3(By::Device(&a));
    vault.add(By::Device(&a), &b, DeviceKind::Full, "b");
    vault.add(By::Device(&b), &x, DeviceKind::Assistant, "x");
    vault.add(By::Device(&a), &y, DeviceKind::Assistant, "y");
    vault.change(By::Device(&a), Edit { removed: vec![y.id], ..Edit::default() });
    let first_code = vault.code.clone();
    vault.change(By::Code(&first_code), Edit { code: Some(&next_code), ..Edit::default() });
    vault.code = next_code.clone();
    vault.change(By::Device(&b), Edit::default());
    Story { vault, a, b, x, y, first_code, next_code }
}

// ---- the service and a member ---------------------------------------------------------------------------------------

/// What a changed field breaks among the sealed parts only a member opens, where the service takes the entry. Every
/// sealed part has every byte before it as associated data, so a change breaks each part that follows it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Breaks {
    /// The head, the slots' associated data: every slot.
    Head,
    /// The one reader's slot, and every reader's previous secret, sealed over all the slots.
    Slot([u8; 16]),
    PreviousSecret,
    /// The previous upper secret, which an assistant passes; the name sealed over it is every reader's.
    PreviousUpper {
        named: bool,
    },
    Name,
    /// The service refuses it, so no reader is expected to fail on a secret.
    Refused,
}

impl Breaks {
    /// The fault a reader that holds a slot finds, if any.
    fn fault(self, label: &[u8; 16], kind: DeviceKind) -> Option<SecretRefusal> {
        use SecretRefusal::*;
        match self {
            Breaks::Head => Some(SlotDoesNotOpen),
            Breaks::Slot(slot) if slot == *label => Some(SlotDoesNotOpen),
            Breaks::Slot(_) | Breaks::PreviousSecret => Some(PreviousSecretDoesNotOpen),
            Breaks::PreviousUpper { .. } if kind == DeviceKind::Full => Some(PreviousUpperSecretDoesNotOpen),
            Breaks::PreviousUpper { named } => named.then_some(NameDoesNotOpen),
            Breaks::Name => Some(NameDoesNotOpen),
            Breaks::Refused => None,
        }
    }
}

struct Mutation {
    what: String,
    breaks: Breaks,
    edit: Box<dyn Fn(&mut Entry)>,
}

fn mutation(what: impl Into<String>, breaks: Breaks, edit: impl Fn(&mut Entry) + 'static) -> Mutation {
    Mutation { what: what.into(), breaks, edit: Box::new(edit) }
}

/// Every field of an entry of version 3, changed in turn.
fn mutations(e: &Entry, other: &Dev, own: &[[u8; 16]]) -> Vec<Mutation> {
    use Breaks::*;
    // The log's first entry of version 3 written as version 1 is an ordinary change, but its slots were sealed under
    // another head.
    let first_v3 = e.previous_upper_secret == Some([0; 48]);
    let as_version_1 = |e: &mut Entry| {
        e.head.version = Version::One;
        e.previous_upper_secret = None;
    };
    let mut all = vec![
        mutation("version 1", if first_v3 { Head } else { Refused }, as_version_1),
        mutation("vault id", Refused, |e| e.head.vault_id[0] ^= 1),
        mutation("index", Refused, |e| e.head.index += 1),
        mutation("prev", Refused, |e| e.head.prev[0] ^= 1),
        mutation("generation", Refused, |e| e.head.generation += 1),
        mutation("commitment", Head, |e| e.head.commitment[0] ^= 1),
        mutation("new code signing key", Refused, |e| e.head.new_code_sign[0] ^= 1),
        mutation("a removed id that is no member", Refused, |e| e.head.removed.push([0xee; 16])),
        mutation("no slot", Refused, |e| e.slots.clear()),
        mutation("a slot fewer", Refused, |e| {
            e.slots.pop();
        }),
        mutation("a slot twice", Refused, |e| {
            let slot = e.slots[0];
            e.slots.push(slot);
        }),
        mutation("a slot's label", Refused, |e| e.slots.last_mut().unwrap().label[15] ^= 1),
    ];
    for label in own {
        let label = *label;
        if let Some(at) = e.slots.iter().position(|s| s.label == label) {
            all.push(mutation(format!("slot {at} encapsulated key"), Slot(label), move |e| e.slots[at].enc[0] ^= 1));
            all.push(mutation(format!("slot {at} ciphertext"), Slot(label), move |e| e.slots[at].ciphertext[0] ^= 1));
        }
    }
    if e.previous_secret.is_some() {
        all.push(mutation("previous secret", PreviousSecret, |e| e.previous_secret.as_mut().unwrap()[0] ^= 1));
    }
    if e.previous_upper_secret.is_some_and(|p| p != [0; 48]) {
        let named = e.name.is_some();
        all.push(mutation("previous upper secret", PreviousUpper { named }, |e| {
            e.previous_upper_secret.as_mut().unwrap()[0] ^= 1
        }));
        all.push(mutation("previous upper secret of zeros", Refused, |e| e.previous_upper_secret = Some([0; 48])));
    }
    if e.previous_upper_secret == Some([0; 48]) {
        all.push(mutation("a first previous upper secret that is not zeros", Refused, |e| {
            e.previous_upper_secret.as_mut().unwrap()[47] = 1
        }));
        assert!(e.head.added.is_none(), "the first entry of version 3 adds no device");
    }
    if e.name.is_some() {
        all.push(mutation("name", Name, |e| e.name.as_mut().unwrap()[0] ^= 1));
        all.push(mutation("name tag", Name, |e| e.name.as_mut().unwrap()[80] ^= 1));
    }
    if let Some(a) = e.head.added {
        let to_kind = |kind| move |e: &mut Entry| e.head.added.as_mut().unwrap().kind = kind;
        match a.kind {
            // A change of kind the service takes where the vault keeps a full device; the slot holds `G` or `U` by
            // kind, under the head, so no reader opens it.
            DeviceKind::Assistant => all.push(mutation("the added kind", Head, to_kind(DeviceKind::Full))),
            DeviceKind::Full => all.push(mutation("the added kind", Head, to_kind(DeviceKind::Assistant))),
        }
        let hpke = other.hpke_pk;
        all.push(mutation("the added HPKE key", Head, move |e| e.head.added.as_mut().unwrap().hpke = hpke));
        all.push(mutation("the added HPKE key, of low order", Refused, |e| {
            e.head.added.as_mut().unwrap().hpke = [0; 32]
        }));
        let p256 = other.p256;
        all.push(mutation("the added P-256 key", Refused, move |e| {
            let kind = e.head.added.unwrap().kind;
            let hpke = e.head.added.unwrap().hpke;
            e.head.added = Some(aeyo_vault::entry::AddedDevice::of_kind(kind, p256, hpke));
        }));
        all.push(mutation("no added device", Refused, |e| {
            e.head.added = None;
            e.name = None;
        }));
    }
    if e.head.sets_code_keys() {
        all.push(mutation("new code HPKE key", Head, |e| e.head.new_code_hpke[1] ^= 1));
        all.push(mutation("code proof", Refused, |e| e.code_proof.as_mut().unwrap()[0] ^= 1));
    }
    all
}

/// Signs an edited entry again as its actor would, with the code proof made again where it has one.
fn resign(e: &mut Entry, by: By, new_code: Option<&Derived>) {
    if let (true, Some(new)) = (e.code_proof.is_some(), new_code) {
        e.code_proof = Some(aeyo_vault::eddsa::sign(new.sign_seed(), &e.proof_message()));
    }
    e.signature = match by {
        By::Device(d) => common::vecgen::sign_low_s(&d.sk, &e.signed_message()),
        By::Code(c) => aeyo_vault::eddsa::sign(c.sign_seed(), &e.signed_message()),
    };
}

/// One entry, checked by the service and by every reader, honest and with each field changed.
fn agree(story: &Story, at: usize, by: By, new_code: Option<&Derived>) -> usize {
    let state = &story.vault.before[at];
    let honest = Entry::parse(&story.vault.bytes[at]).unwrap();
    let none = |_: &[u8; 32]| false;
    let (_, after) = log::service_verdict(state, &story.vault.bytes[at], &by.party(), &none)
        .unwrap_or_else(|r| panic!("entry {at}: the honest entry, {r:?}"));

    // Every member after the entry, the code, and a device the entry removed or that was never added.
    let members: Vec<&Dev> = [&story.a, &story.b, &story.x, &story.y]
        .into_iter()
        .filter(|d| after.members().iter().any(|m| m.id == d.id))
        .collect();
    let outsider = dev("an outsider");
    // The code whose RH the entry's slot for the code is sealed to.
    let code_at = new_code.unwrap_or(if at > REPLACEMENT { &story.next_code } else { &story.first_code });
    let readers: Vec<([u8; 16], DeviceKind, Reader, bool)> = members
        .iter()
        .map(|d| (d.id, after.kind_of(&d.id).unwrap(), Reader::device(&new_device(d)), true))
        .chain([([0; 16], DeviceKind::Full, Reader::code(code_at), true)])
        .chain([(outsider.id, DeviceKind::Full, Reader::device(&new_device(&outsider)), false)])
        .collect();
    for (label, _, reader, _) in &readers {
        let got = log::member_verdict(state, &story.vault.bytes[at], reader);
        let Outcome::Apply { state: applied, .. } = got else { panic!("entry {at}, reader {label:?}: {got:?}") };
        assert_eq!(*applied, after, "entry {at}: a member's state is the service's");
    }

    let own: Vec<[u8; 16]> = readers.iter().filter(|r| r.3).map(|r| r.0).collect();
    let mutations = mutations(&honest, &dev("another"), &own);
    let count = mutations.len();
    for m in mutations {
        let what = format!("entry {at}: {}", m.what);
        let mut e = honest.clone();
        (m.edit)(&mut e);
        // A changed code proof is not made again.
        resign(&mut e, by, new_code.filter(|_| m.what != "code proof"));
        let bytes = e.encode();
        let service = log::service_verdict(state, &bytes, &by.party(), &none);
        for (label, kind, reader, holds) in &readers {
            let got = log::member_verdict(state, &bytes, reader);
            match &service {
                Err(r) => match (&got, r) {
                    // §6.5: a version or kind this build does not know is not broken.
                    (Outcome::Unknown, Reject::Invalid(Invalid::Malformed(p))) => {
                        use aeyo_vault::entry::ParseError::{UnknownKind, UnknownVersion};
                        assert!(matches!(p, UnknownVersion | UnknownKind), "{what}: {p:?}");
                    }
                    (Outcome::Broken(Broken::Rejected(member)), r) => assert_eq!(member, r, "{what}"),
                    _ => panic!("{what}: the service refuses {r:?}, a member says {got:?}"),
                },
                Ok((_, next)) => {
                    assert_ne!(m.breaks, Breaks::Refused, "{what}: the service takes what it is meant to refuse");
                    let fault = holds.then(|| m.breaks.fault(label, *kind)).flatten();
                    match got {
                        Outcome::Broken(Broken::Secret(refusal)) => {
                            assert_eq!(Some(refusal), fault, "{what}: {label:?}")
                        }
                        Outcome::Apply { state: applied, .. } => {
                            assert_eq!(fault, None, "{what}: reader {label:?} applies what it cannot open");
                            assert_eq!(*applied, *next, "{what}");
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
    let story = story();
    let (a, b, old) = (&story.a, &story.b, &story.first_code);
    let mut count = 0;
    for (at, by, new_code) in [
        (FIRST_V3, By::Device(a), None),
        (ADD_FULL, By::Device(a), None),
        (ADD_ASSISTANT, By::Device(b), None),
        (ADD_ASSISTANT + 1, By::Device(a), None),
        (REMOVAL, By::Device(a), None),
        (REPLACEMENT, By::Code(old), Some(&story.next_code)),
        (ROTATION, By::Device(b), None),
    ] {
        count += agree(&story, at, by, new_code);
    }
    assert!(count > 100, "{count} changed entries");
}

/// Bytes that are no layout, an unknown version or kind, and an erase of version 3.
#[test]
fn an_erase_and_the_bytes_that_are_no_entry() {
    let mut story = story();
    let (state, a) = (story.vault.state.clone(), story.a.clone());
    let erase = story.vault.try_send(&Plan::erase(Party::Device(a.id)), By::Device(&a)).unwrap();
    assert_eq!(erase.entry.head.version, Version::Three, "an erase of a version 3 log is version 3");
    assert!(erase.state.erased());
    let none = |_: &[u8; 32]| false;
    let reader = Reader::device(&new_device(&a));
    let good = erase.bytes.clone();
    let mut unknown = good.clone();
    unknown[0] = 4;
    let mut kind = good.clone();
    kind[1] = 9;
    let mut short = good.clone();
    short.pop();
    let mut long = good.clone();
    long.push(0);
    for (what, bytes) in [("version 4", unknown), ("kind 9", kind), ("short", short), ("long", long)] {
        let service = log::service_verdict(&state, &bytes, &Party::Device(a.id), &none).unwrap_err();
        assert_eq!(service.status(), 400, "{what}: {service:?}");
        match log::member_verdict(&state, &bytes, &reader) {
            Outcome::Unknown => assert!(what.starts_with("version") || what.starts_with("kind"), "{what}"),
            Outcome::Broken(Broken::Rejected(r)) => assert_eq!(r, service, "{what}"),
            other => panic!("{what}: {other:?}"),
        }
    }
    let mut v1 = Entry::parse(&good).unwrap();
    v1.head.version = Version::One;
    resign(&mut v1, By::Device(&a), None);
    let refused = log::service_verdict(&state, &v1.encode(), &Party::Device(a.id), &none).unwrap_err();
    assert_eq!(refused, Reject::Invalid(Invalid::VersionNotExpected));
}

#[test]
fn the_versions_rule() {
    let (a, b) = (dev("A"), dev("B"));
    let mut vault = Vault::genesis(&a);
    let state = vault.state.clone();

    // Adding an assistant before version 3: the writer refuses, and so does the service and a member.
    let added = pairs(&b, DeviceKind::Assistant, "b");
    let keys = vault.keys.clone();
    let plan = tools::change(Party::Device(a.id), &keys).adding(added);
    let refused = writer::write(&state, &plan, &mut Draws(7)).unwrap_err();
    assert_eq!(refused, Refused::Service(Reject::Invalid(Invalid::AssistantNeedsVersion3)));
    let mut composed = tools::compose(&state, &plan, &mut Draws(7)).unwrap().into_entry();
    resign(&mut composed, By::Device(&a), None);
    let parsed = Entry::parse(&composed.encode()).unwrap();
    assert_eq!(parsed.head.added.unwrap().kind, DeviceKind::Full, "the layout of version 1 carries no kind");

    // The first entry of version 3 adds no device.
    let adding = tools::change(Party::Device(a.id), &keys)
        .starting_version3()
        .adding(Added::from_fields(b.p256, b.hpke_pk, b"b"));
    let refused = writer::write(&state, &adding, &mut Draws(7)).unwrap_err();
    assert_eq!(refused, Refused::Service(Reject::Invalid(Invalid::VersionNotExpected)));

    vault.start_version3(By::Device(&a));
    let (keys, state) = (vault.keys.clone(), vault.state.clone());
    let plain = tools::change(Party::Device(a.id), &keys);
    assert_eq!(writer::write(&state, &plain, &mut Draws(8)).unwrap_err(), Refused::UpperSecretMissing);
}

/// The writer's commitment check reads the one value that both previous secrets come from: upper keys of another
/// generation are refused before there is anything to sign.
#[test]
fn a_change_from_an_older_generations_upper_keys_is_refused_by_the_writer() {
    let story = story();
    let (state, a) = (&story.vault.state, &story.a);
    let older = story.vault.first.clone().unwrap();
    assert!(older.generation() < state.generation());
    let plan = tools::change(Party::Device(a.id), &older);
    assert_eq!(writer::write(state, &plan, &mut Draws(60)).unwrap_err(), Refused::PreviousSecretWrong);
    let current = story.vault.upper.clone().unwrap();
    assert!(writer::write(state, &tools::change(Party::Device(a.id), &current), &mut Draws(60)).is_ok());
}

/// `Plan::change` seals what the opened log says there is: `G_g` alone in version 1 and in the first entry of version 3,
/// `U_g` beside it from then on, whoever writes. A log read by an assistant, and one that is not the head's, are refused.
#[test]
fn a_change_takes_what_it_closes_from_the_opened_log() {
    let (a, x) = (dev("A"), dev("X"));
    let mut vault = Vault::genesis(&a);
    let code = vault.code.clone();
    let full = Reader::device(&new_device(&a));
    let stale = vault.open(&full);
    vault.send(&Plan::change(Party::Device(a.id), &stale), By::Device(&a));
    let open = vault.open(&full);
    vault.send(&Plan::change(Party::Device(a.id), &open).starting_version3(), By::Device(&a));
    let open = vault.open(&full);
    let added = pairs(&x, DeviceKind::Assistant, "x");
    vault.send(&Plan::change(Party::Device(a.id), &open).adding(added), By::Device(&a));
    let open = vault.open(&Reader::code(&code));
    vault.send(&Plan::change(Party::Code, &open), By::Code(&code));
    let reached = vault.open(&full);
    assert_eq!(upper_of(&reached).keys().iter().map(|k| k.generation()).collect::<Vec<_>>(), [3, 4, 5]);
    assert_eq!(reached.keys.len(), 5);

    let refused = |open: &OpenLog| {
        writer::write(&vault.state, &Plan::change(Party::Device(a.id), open), &mut Draws(9)).unwrap_err()
    };
    assert_eq!(refused(&vault.open(&Reader::device(&new_device(&x)))), Refused::UpperSecretMissing);
    assert_eq!(refused(&stale), Refused::PreviousSecretWrong);
}

// ---- what an assistant may not do ---------------------------------------------------------------------------------

#[test]
fn an_assistant_that_signs_any_entry_is_refused_by_both() {
    let story = story();
    let (vault, a, x) = (&story.vault, &story.a, &story.x);
    let (state, upper) = (vault.state.clone(), vault.upper.clone().unwrap());
    let none = |_: &[u8; 32]| false;
    let by_x = Party::Device(x.id);
    let plans = [
        ("a rotation", tools::change(by_x, &upper)),
        ("its own removal", tools::change(by_x, &upper).removing(&[x.id])),
        ("removing a device", tools::change(by_x, &upper).removing(&[a.id])),
        ("adding a device", tools::change(by_x, &upper).adding(pairs(&dev("Z"), DeviceKind::Full, "z"))),
        ("an erase", Plan::erase(by_x)),
    ];
    for (what, plan) in plans {
        let refused = writer::write(&state, &plan, &mut Draws(11)).unwrap_err();
        assert_eq!(refused, Refused::Service(Reject::Forbidden(Forbidden::ActorIsAssistant)), "{what}");

        let mut composed = tools::compose(&state, &plan, &mut Draws(11)).unwrap().into_entry();
        resign(&mut composed, By::Device(x), None);
        let bytes = composed.encode();
        let service = log::service_verdict(&state, &bytes, &by_x, &none).unwrap_err();
        assert_eq!(service, Reject::Forbidden(Forbidden::ActorIsAssistant), "{what}");
        assert_eq!(service.status(), 403);
        for d in [a, x] {
            let got = log::member_verdict(&state, &bytes, &Reader::device(&new_device(d)));
            assert_eq!(got, Outcome::Broken(Broken::Rejected(service)), "{what}");
        }
    }
}

#[test]
fn no_assistant_is_left_without_a_full_device() {
    let story = story();
    let (vault, a, b, x) = (&story.vault, &story.a, &story.b, &story.x);
    let (state, upper) = (vault.state.clone(), vault.upper.clone().unwrap());
    let code = &story.next_code;
    let none = |_: &[u8; 32]| false;

    // Composed as given, the removal of every full device is refused.
    let plan = tools::change(Party::Code, &upper).removing(&{
        let mut ids = [a.id, b.id];
        ids.sort();
        ids
    });
    let mut composed = tools::compose(&state, &plan, &mut Draws(13)).unwrap().into_entry();
    resign(&mut composed, By::Code(code), None);
    let service = log::service_verdict(&state, &composed.encode(), &Party::Code, &none).unwrap_err();
    assert_eq!(service, Reject::Forbidden(Forbidden::AssistantAlone));
    let got = log::member_verdict(&state, &composed.encode(), &Reader::code(code));
    assert_eq!(got, Outcome::Broken(Broken::Rejected(service)));

    // The writer takes the assistants with the last full device.
    let written = writer::write(&state, &plan, &mut Draws(13)).unwrap().finish_code(code).unwrap();
    assert!(written.state.members().is_empty(), "{:?}", written.state.members());
    let mut gone = vec![a.id, b.id, x.id];
    gone.sort();
    assert_eq!(written.entry.head.removed, gone);

    // What the screen that asks for a removal lists: the assistants go with the last full device, and with no other.
    assert_eq!(rules::assistants_that_go(&state, &[a.id, b.id]), [x.id]);
    assert_eq!(rules::assistants_that_go(&state, &[a.id, b.id, x.id]), [[0; 16]; 0], "one chosen is not listed twice");
    assert_eq!(rules::assistants_that_go(&state, &[a.id]), [[0; 16]; 0]);

    // A removal that adds a full device, as a recovery does, leaves them.
    let z = dev("Z");
    let recovery = plan.clone().adding(Added::from_fields(z.p256, z.hpke_pk, b"z"));
    let written = writer::write(&state, &recovery, &mut Draws(14)).unwrap().finish_code(code).unwrap();
    let mut members: Vec<[u8; 16]> = written.state.members().iter().map(|m| m.id).collect();
    members.sort();
    let mut staying = vec![x.id, z.id];
    staying.sort();
    assert_eq!(members, staying);

    // A member that removes itself as the last full device removes them too.
    let mut ids = [a.id, b.id];
    ids.sort();
    let both = rules::removal_set(&state, &state, &ids);
    let written =
        writer::write(&state, &tools::change(Party::Device(a.id), &upper).removing(&both), &mut Draws(15)).unwrap();
    assert_eq!(written.entry().head.removed.len(), 3);
}

// ---- what each reader reaches ----------------------------------------------------------------------------------------

fn upper_of(open: &OpenLog) -> &UpperChain {
    match &open.chain {
        Chain::Full(chain) => chain,
        Chain::Assistant => panic!("a full device's chain"),
    }
}

#[test]
fn an_assistant_opens_every_entry_it_should_and_walks_back() {
    let story = story();
    let x = &story.x;
    let reader = Reader::device(&new_device(x));
    for at in ADD_ASSISTANT..story.vault.bytes.len() {
        let got = log::member_verdict(&story.vault.before[at], &story.vault.bytes[at], &reader);
        let Outcome::Apply { secrets: Some(secrets), .. } = got else { panic!("entry {at}: {got:?}") };
        assert_eq!(secrets.new_keys().generation(), at as u32 + 1, "entry {at}");
        assert_eq!(secrets.previous_keys().unwrap().generation(), at as u32);
        assert!(secrets.upper().is_none() && secrets.previous_upper().is_none(), "entry {at}: no upper secret");
    }
    let open = story.vault.open(&reader);
    assert_eq!(open.chain, Chain::Assistant);
    let generations: Vec<u32> = open.keys.iter().map(|k| k.generation()).collect();
    assert_eq!(generations, (1..=story.vault.state.generation()).collect::<Vec<_>>(), "its add on, and walking back");
    assert_eq!(open.keys.last().unwrap(), &story.vault.keys);
    assert!(open.devices.iter().all(|d| d.name.is_some()), "it opens every name");
    let kinds: Vec<DeviceKind> = open.devices.iter().map(|d| d.kind).collect();
    use DeviceKind::{Assistant, Full};
    assert_eq!(kinds, [Full, Full, Assistant, Assistant]);
}

#[test]
fn a_later_device_and_a_recovery_walk_back_both_chains() {
    let mut story = story();
    let first = story.vault.first.clone().unwrap();
    let copy_key = tools::copy_key(&first);
    assert_eq!(story.vault.state.upper_from(), Some(2));
    assert_eq!(first.generation(), 2);

    // A device added now, after every other change.
    let late = dev("late");
    let a = story.a.clone();
    story.vault.add(By::Device(&a), &late, DeviceKind::Full, "late");
    let generation = story.vault.state.generation();

    let code = story.next_code.clone();
    for (who, open) in [
        ("the founder", story.vault.open(&Reader::device(&new_device(&a)))),
        ("the late device", story.vault.open(&Reader::device(&new_device(&late)))),
        ("the code", story.vault.open(&Reader::code(&code))),
    ] {
        let chain = upper_of(&open);
        let upper: Vec<u32> = chain.keys().iter().map(UpperKeys::generation).collect();
        assert_eq!(upper, (2..=generation).collect::<Vec<_>>(), "{who}: the upper chain to the first");
        assert_eq!(chain.of(2), Some(&first), "{who}");
        assert_eq!(chain.of(generation), story.vault.upper.as_ref(), "{who}");
        assert_eq!(chain.copy_key(), Some(copy_key), "{who}");
        let all: Vec<u32> = open.keys.iter().map(|k| k.generation()).collect();
        assert_eq!(all, (1..=generation).collect::<Vec<_>>(), "{who}");
    }
    let x = story.vault.open(&Reader::device(&new_device(&story.x)));
    assert_eq!(x.chain, Chain::Assistant, "an assistant cannot");
}

#[test]
fn a_log_of_version_1_has_no_upper_chain() {
    let a = dev("A");
    let mut vault = Vault::genesis(&a);
    vault.change(By::Device(&a), Edit::default());
    let open = vault.open(&Reader::device(&new_device(&a)));
    let chain = upper_of(&open);
    assert_eq!((chain.keys().len(), chain.copy_key()), (0, None));
    assert_eq!(vault.state.upper_from(), None);
}

/// §6.5: a secret that opens and is not the commitment's is a fault, for the upper chain as for the other.
#[test]
fn a_previous_upper_secret_that_opens_to_another_secret_is_refused() {
    let story = story();
    let at = ROTATION;
    let (state, a) = (&story.vault.before[at], &story.a);
    let mut e = Entry::parse(&story.vault.bytes[at]).unwrap();
    // The same writer, sealing another secret under the right key.
    let written = story.vault.upper.clone().unwrap();
    let aad = e.through_previous_secret();
    let sealed = tools::seal_previous_upper(written.uprk(), written.generation(), &aad, &[9; 32]);
    e.previous_upper_secret = Some(sealed);
    resign(&mut e, By::Device(&story.b), None);
    let got = log::member_verdict(state, &e.encode(), &Reader::device(&new_device(a)));
    assert_eq!(got, Outcome::Broken(Broken::Secret(SecretRefusal::PreviousUpperSecretCommitmentMismatch)));
    let x = log::member_verdict(state, &e.encode(), &Reader::device(&new_device(&story.x)));
    assert!(matches!(x, Outcome::Apply { .. }), "an assistant passes it: {x:?}");
}

// ---- the envelope and the pairing -----------------------------------------------------------------------------------

#[test]
fn an_assistants_envelope_is_version_3_and_a_full_devices_is_not() {
    let story = story();
    let (vault, a, x) = (&story.vault, &story.a, &story.x);
    let keys = vault.keys.clone();
    let vault_id = *vault.state.vault_id();
    let lookup = |d: &Dev| Lookup::Keys {
        batch_root: *keys.batch_root(),
        author_key: d.p256,
        author_kind: vault.state.kind_of(&d.id).unwrap(),
    };
    let batch = |d: &Dev| Batch { vault_id, d: d.id, n: 1, prev: [0; 32], payload: b"ops" };

    let by_x = AssistantBatch { batch: batch(x), latest: 1_800_000_000_123 };
    let signature = sign_raw(&x.sk, &by_x.signed_message().unwrap());
    let envelope = envelope::seal_assistant_batch(&by_x, &keys, &signature, &mut Draws(21)).unwrap();
    assert_eq!((envelope[0], &envelope[78..84]), (3, &1_800_000_000_123u64.to_be_bytes()[2..]));
    let Verdict::Accept(opened) = envelope::open_batch(&envelope, &vault_id, |_| lookup(x)) else { panic!() };
    assert_eq!(opened.header.latest, Some(1_800_000_000_123));
    assert_eq!(opened.batch_hash, by_x.hash().unwrap());
    assert_ne!(by_x.hash().unwrap(), batch(x).hash().unwrap(), "latest stands in M");

    // `latest` is in the header the seal covers, and in M: neither can be changed.
    let mut moved = envelope.clone();
    moved[83] ^= 1;
    let got = envelope::open_batch(&moved, &vault_id, |_| lookup(x));
    assert_eq!(got, Verdict::Refuse(Refusal::AuthenticationFailed));
    let unsigned = envelope::seal_assistant_batch(
        &by_x,
        &keys,
        &sign_raw(&x.sk, &batch(x).signed_message().unwrap()),
        &mut Draws(22),
    )
    .unwrap();
    let got = envelope::open_batch(&unsigned, &vault_id, |_| lookup(x));
    assert_eq!(got, Verdict::Refuse(Refusal::SignatureInvalid));

    // The version is the author's kind's.
    let got = envelope::open_batch(&envelope, &vault_id, |_| lookup(a));
    assert_eq!(got, Verdict::Refuse(Refusal::VersionNotAuthorKind));
    let plain = batch(x);
    let v1 = envelope::seal_batch(&plain, &keys, &sign_raw(&x.sk, &plain.signed_message().unwrap()), &mut Draws(23))
        .unwrap();
    let got = envelope::open_batch(&v1, &vault_id, |_| lookup(x));
    assert_eq!(got, Verdict::Refuse(Refusal::VersionNotAuthorKind));

    // Every rule of an envelope holds at the longer header: size class, padding, the length of a header.
    assert_eq!(envelope.len(), 4096);
    let big = AssistantBatch { batch: Batch { payload: &[7; 5000], ..batch(x) }, latest: 0 };
    let signature = sign_raw(&x.sk, &big.signed_message().unwrap());
    let envelope = envelope::seal_assistant_batch(&big, &keys, &signature, &mut Draws(24)).unwrap();
    assert_eq!(envelope.len() as u64, envelope::size_class(84 + 38 + 5000 + 64 + 16));
    assert!(matches!(envelope::open_batch(&envelope, &vault_id, |_| lookup(x)), Verdict::Accept(_)));
    let got = envelope::open_batch(&envelope[..99], &vault_id, |_| lookup(x));
    assert_eq!(got, Verdict::Refuse(Refusal::FieldsOverrun));
    // §13.3: at most 1 MiB, and a full device's envelope of the same payload goes.
    let most = envelope::MAX_ASSISTANT_ENVELOPE as usize - (84 + 38 + 64 + 16);
    for (len, fits) in [(most, true), (most + 1, false)] {
        let payload = vec![7; len];
        let theirs = AssistantBatch { batch: Batch { payload: &payload, ..batch(x) }, latest: 0 };
        let sealed = envelope::seal_assistant_batch(&theirs, &keys, &[0; 64], &mut Draws(25)).map(|e| e.len());
        assert_eq!(sealed, if fits { Ok(1 << 20) } else { Err(Error::EnvelopeTooLarge) });
        assert!(envelope::seal_batch(&theirs.batch, &keys, &[0; 64], &mut Draws(26)).is_ok());
    }
    let past = AssistantBatch { batch: batch(x), latest: envelope::LATEST_MAX + 1 };
    assert_eq!(past.signed_message().unwrap_err(), Error::LatestTooLarge);
    let got = envelope::open_batch(&[2u8; 100], &vault_id, |_| lookup(x));
    assert_eq!(got, Verdict::Hold(Hold::UnknownFormatVersion), "version 2 is the cart's");
}

#[test]
fn a_link_takes_only_an_assistant_and_the_join_checks_the_kind() {
    let (a, x) = (dev("A"), dev("X"));
    let (nd, offer) = (new_device(&x), Offer::draw(&mut Draws(31)));
    let link = pairing::assistant_text(&nd, &offer, "x").unwrap();
    let code = pairing::qr_text(&nd, &offer, "x").unwrap();
    let qr = pairing::parse_pasted_text(&link).unwrap();
    assert_eq!((qr.kind(), qr.name()), (DeviceKind::Assistant, "x"));
    assert_eq!(pairing::parse_pasted_text(&code).unwrap_err(), Error::QrPastedFullDevice);
    assert_eq!(pairing::parse_qr_text(&code).unwrap().kind(), DeviceKind::Full);
    let mut payload = pairing::encode_qr(&nd, &offer, "x").unwrap();
    payload[0] = 2;
    assert_eq!(pairing::parse_qr(&payload).unwrap_err(), Error::QrUnknownVersion);

    let mut vault = Vault::genesis(&a);
    vault.start_version3(By::Device(&a));
    let written = vault.change(By::Device(&a), Edit { added: Some(Added::from_qr(&qr)), ..Edit::default() });
    let log: Vec<&[u8]> = vault.bytes.iter().map(Vec::as_slice).collect();
    let joined = pairing::join_assistant(&log, &written.bytes, &nd).unwrap();
    assert!(joined.secrets.upper().is_none());
    assert_eq!(joined.secrets.new_keys(), &vault.keys);
    assert_eq!(pairing::join(&log, &written.bytes, &nd).unwrap_err(), JoinRefusal::AddedKindMismatch);

    // A full device added in version 3 joins with its upper keys, and not as an assistant.
    let b = dev("B");
    let added = pairs(&b, DeviceKind::Full, "b");
    let written = vault.change(By::Device(&a), Edit { added: Some(added), ..Edit::default() });
    let log: Vec<&[u8]> = vault.bytes.iter().map(Vec::as_slice).collect();
    let nd = new_device(&b);
    let joined = pairing::join(&log, &written.bytes, &nd).unwrap();
    assert_eq!(joined.secrets.upper(), vault.upper.as_ref());
    assert!(joined.secrets.previous_upper().is_some());
    assert_eq!(pairing::join_assistant(&log, &written.bytes, &nd).unwrap_err(), JoinRefusal::AddedKindMismatch);
}

#[test]
fn a_409_of_reason_3_is_read_back() {
    let body = wire::encode_conflict(&wire::Conflict::Ahead);
    assert_eq!(body, [3]);
    assert_eq!(wire::parse_conflict(&body), Ok(wire::Conflict::Ahead));
}

// ---- the cart's roots (CART.md §4.3) --------------------------------------------------------------------------------

/// `HKDF-Expand(prk, label ‖ u32(g), 32)`, by the crate's primitives alone.
fn expanded(prk: &[u8; 32], label: &str, g: u32) -> [u8; 32] {
    tools::expand32(prk, &[label.as_bytes(), &g.to_be_bytes()].concat())
}

/// The entries of a vault, parsed, and what a reader opens of them.
fn opened(vault: &Vault, reader: &Reader) -> (Vec<Entry>, OpenLog) {
    let entries = vault.bytes.iter().map(|b| Entry::parse(b).unwrap()).collect();
    (entries, vault.open(reader))
}

/// The story's root entries are genesis, the first of version 3, the removal of an assistant and the code's replacement;
/// its additions and its plain rotation are none. An account root comes from `PRK` before the first upper secret and
/// from `UPRK` after, the assistant root from `PRK` always, and an assistant reads no account root at all.
#[test]
fn a_full_device_derives_each_account_root_and_an_assistant_none() {
    let story = story();
    let (vault, a, x) = (&story.vault, &story.a, &story.x);
    let (entries, full) = opened(vault, &Reader::device(&new_device(a)));
    assert_eq!(cart::keys::root_generations(&entries), [1, 2, 6, 7]);

    let Chain::Full(upper) = &full.chain else { panic!("a full device") };
    let prk = |g: u32| *full.keys.iter().find(|k| k.generation() == g).unwrap().prk();
    let accounts = cart::keys::account_roots(&full, &entries);
    let want: Vec<[u8; 32]> = [1, 2, 6, 7]
        .into_iter()
        .map(|g| {
            let secret = if g >= 2 { *upper.of(g).unwrap().uprk() } else { prk(g) };
            expanded(&secret, "aeyo-cart/2 account root", g)
        })
        .collect();
    assert_eq!(accounts.iter().map(|r| *r.as_bytes()).collect::<Vec<_>>(), want);
    let from_prk = expanded(&prk(6), "aeyo-cart/2 account root", 6);
    assert_ne!(want[2], from_prk, "a root of version 3 is not the one its assistants could derive");
    let from_upper: Vec<bool> = accounts.iter().map(|r| r.from_upper()).collect();
    assert_eq!(from_upper, [false, true, true, true], "the root of generation 1 is the one they can");

    let (_, theirs) = opened(vault, &Reader::device(&new_device(x)));
    assert!(cart::keys::account_roots(&theirs, &entries).is_empty(), "an assistant derives no account root");
    let assistants = cart::keys::assistant_roots(&theirs, &entries);
    assert_eq!(assistants, cart::keys::assistant_roots(&full, &entries));
    let want: Vec<[u8; 32]> =
        [1, 2, 6, 7].into_iter().map(|g| expanded(&prk(g), "aeyo-cart/2 assistant root", g)).collect();
    assert_eq!(assistants.iter().map(|r| *r.as_bytes()).collect::<Vec<_>>(), want);

    // The yes a member writes under each root lists the keys the account's assistants derive from their own reading.
    let join = cart::keys::JoinValue::restore(&[5; 32]);
    assert_eq!(accounts.len(), assistants.len());
    for (account, assistant) in accounts.iter().zip(&assistants) {
        let founder = cart::keys::MemberKeys::derive(&join, account);
        let plan = cart::writer::Plan::Genesis { founder: &founder, yes: true };
        let genesis = cart::writer::write(None, &plan, &mut Draws(70)).unwrap();
        let theirs = cart::keys::AssistantKeys::derive(&join, assistant);
        assert_eq!(genesis.entry().head.yes().unwrap().signing, *theirs.signing_public());
        assert_eq!(genesis.entry().head.yes().unwrap().hpke, *theirs.hpke_public());
    }
}

/// §4.3, rule 4, beside rule 3: a first entry of version 3 that is also its actor's own removal is no root entry, since
/// the removed device holds that generation's upper secret; the next change that is not one is.
#[test]
fn a_self_removal_is_no_root_entry_even_as_the_first_of_version_3() {
    let (a, b) = (dev("A"), dev("B"));
    let mut vault = Vault::genesis(&a);
    vault.add(By::Device(&a), &b, DeviceKind::Full, "b");
    vault.change(By::Device(&a), Edit { start: true, removed: vec![a.id], ..Edit::default() });
    vault.change(By::Device(&b), Edit::default());
    let (entries, open) = opened(&vault, &Reader::device(&new_device(&b)));
    assert_eq!(cart::keys::root_generations(&entries), [1, 4]);
    assert_eq!(cart::keys::account_roots(&open, &entries).len(), 2);
}
