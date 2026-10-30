//! `log::open_log`: the one read of what a log gives a holder of a key. It is the fold's checks and anchor, with each
//! slot the reader holds, each previous secret and name, and §4.2's walk back. The log is `world()`'s: generation `g`
//! starts at entry `g − 1`; A is added at 0, B at 1, C at 2, A is removed at 3, and the code replaces itself at 4,
//! adding D and removing C.

mod common;

use aeyo_vault::{
    entry::{Actor, Entry},
    envelope::hash,
    log::{self, Anchor, FoldStop, OpenLog, OpenStop, Party, State, StopReason},
    pairing::NewDevice,
    slot::{Reader, SecretRefusal},
    vectors as tools,
    writer::{self, Added, Plan},
};
use common::{
    Script,
    vecgen::{seed, sign_raw, stream},
    vecgen_log::{Dev, NAME_A, NAME_B, NAME_C, NAME_D, World, build, main_specs, resign, secret, world},
};

fn me(d: &Dev) -> NewDevice {
    NewDevice::restore(d.id, &d.p256, &d.hpke_sk).unwrap()
}

fn reader(d: &Dev) -> Reader {
    Reader::device(&me(d))
}

fn slices(bytes: &[Vec<u8>]) -> Vec<&[u8]> {
    bytes.iter().map(Vec::as_slice).collect()
}

/// The anchor a device holds when its last applied entry is `bytes[index]`.
fn anchor(bytes: &[Vec<u8>], index: usize) -> Anchor<'static> {
    Anchor::Entry { index: index as u64, hash: hash(&bytes[index]) }
}

fn open(w: &World, bytes: &[Vec<u8>], anchor: &Anchor, reader: &Reader) -> Result<OpenLog, OpenStop> {
    log::open_log(w.vault_id, &slices(bytes), anchor, reader)
}

/// The generations a read reached, and each one's secret: `[(1, secret("1")), …]`.
fn reached(log: &OpenLog) -> Vec<(u32, [u8; 32])> {
    log.keys.iter().map(|k| (k.generation(), *k.secret())).collect()
}

fn secrets(labels: &[&str]) -> Vec<(u32, [u8; 32])> {
    labels.iter().enumerate().map(|(i, l)| (i as u32 + 1, secret(l))).collect()
}

/// `(name, who added it)` of every device, in order: what §6.7's screen shows.
fn devices(log: &OpenLog) -> Vec<(Option<&str>, Actor)> {
    log.devices.iter().map(|d| (d.name.as_deref().map(|n| std::str::from_utf8(n).unwrap()), d.added_by)).collect()
}

fn by(d: &Dev) -> Actor {
    Actor::Device(d.id)
}

/// The log with entry `at` changed by `edit` and signed again, and every entry after it written again on top: the
/// entries a writer would write over a log whose entry `at` has that fault. A fault in the middle of a log would
/// otherwise break the chain, which the fold stops at before anyone's slot is opened.
fn with_fault(w: &World, at: usize, edit: impl FnOnce(&mut Entry)) -> Vec<Vec<u8>> {
    let specs = main_specs(w);
    let mut state = tools::empty_state(w.vault_id);
    let (mut bytes, mut edit) = (vec![], Some(edit));
    for (i, spec) in specs.iter().enumerate() {
        let mut entry = build(&state, spec);
        if i == at {
            (edit.take().unwrap())(&mut entry);
            resign(&mut entry, &spec.actor, spec.new_code);
        }
        let encoded = entry.encode();
        state = tools::apply(&state, &entry, &encoded);
        bytes.push(encoded);
    }
    bytes
}

#[test]
fn a_device_reads_its_own_log_after_a_restart_across_a_rotation_it_wrote() {
    let w = world();
    // B writes a rotation after the five entries: a change that adds and removes nothing.
    let st = &w.chain.states[5];
    let g5 = aeyo_vault::derive::GenerationKeys::from_secret(st.vault_id(), st.generation(), &secret("5"));
    let draws = std::iter::once(secret("6").to_vec()).chain((0..3).map(|i| stream(&format!("open_log slot {i}"), 32)));
    let draft = writer::write(st, &Plan::change(Party::Device(w.b.id), &g5), &mut Script::new(draws)).unwrap();
    let signature = sign_raw(&w.b.sk, &draft.message());
    let written = draft.finish_device(&signature).unwrap();
    let mut bytes = w.chain.bytes[..5].to_vec();
    bytes.push(written.bytes.clone());

    // After a restart B holds its id, its keys and the log's bytes, and the last head it applied.
    let log = open(&w, &bytes, &anchor(&bytes, 5), &reader(&w.b)).unwrap();
    assert_eq!(reached(&log), secrets(&["1", "2", "3", "4", "5", "6"]));
    assert_eq!(log.state, written.state, "the writer's own next state is the folded one");
    assert_eq!(log.state, State::fold(w.vault_id, &slices(&bytes), &anchor(&bytes, 5)).unwrap());
    assert_eq!(
        devices(&log),
        [(Some(NAME_A), Actor::Code), (Some(NAME_B), by(&w.a)), (Some(NAME_C), by(&w.b)), (Some(NAME_D), Actor::Code)]
    );
    assert_eq!(log.devices.iter().map(|d| d.id).collect::<Vec<_>>(), [w.a.id, w.b.id, w.c.id, w.d.id]);
}

#[test]
fn a_device_added_at_a_later_generation_reaches_generation_1() {
    let w = world();
    // D holds a slot from entry 4 on, which starts generation 5 and carries generation 4's secret.
    let bytes = &w.chain.bytes[..5];
    let log = open(&w, bytes, &anchor(bytes, 4), &reader(&w.d)).unwrap();
    assert_eq!(reached(&log), secrets(&["1", "2", "3", "4", "5"]));
    assert_eq!(log.state.generation(), 5);
    assert_eq!(
        devices(&log),
        [(Some(NAME_A), Actor::Code), (Some(NAME_B), by(&w.a)), (Some(NAME_C), by(&w.b)), (Some(NAME_D), Actor::Code)],
        "every name is under a generation D reaches"
    );
}

#[test]
fn a_genesis_only_vault_is_opened_by_the_code() {
    // The ordinary "lost my only phone": the person types the code on a new install, and the log holds one entry.
    let w = world();
    let bytes = &w.chain.bytes[..1];
    let log = open(&w, bytes, &Anchor::Code(&w.code1), &Reader::code(&w.code1)).unwrap();
    assert_eq!(reached(&log), secrets(&["1"]));
    assert_eq!(devices(&log), [(Some(NAME_A), Actor::Code)]);
    assert_eq!((log.state.entries(), log.state.generation(), log.state.members().len()), (1, 1, 1));
    // The code of another vault is not this log's: its last R is not the one typed.
    let other = open(&w, bytes, &Anchor::Code(&w.code2), &Reader::code(&w.code2));
    assert_eq!(other.unwrap_err(), OpenStop::Log(FoldStop { at: 1, reason: StopReason::Unanchored }));
}

#[test]
fn the_genesis_writer_opens_the_codes_slot_in_the_entry_it_has_not_posted() {
    // §8.2: the writer holds c while it shows the code, and checks the slot before posting. Its anchor is the entry.
    let (a, code) = (common::vecgen_log::dev("O-A"), common::vecgen_log::code("open_log genesis code"));
    let state = State::new_vault(&mut Script::one(&seed::<16>("open_log genesis vault")));
    let plan = Plan::genesis(&code, Added::own(&me(&a), "Ada’s iPhone".as_bytes()));
    let draws = Script::new([
        secret("g").to_vec(),
        stream("open_log genesis slot 0", 32),
        stream("open_log genesis slot 1", 32),
    ]);
    let written = writer::write(&state, &plan, &mut { draws }).unwrap().finish_code(&code).unwrap();
    let bytes = [written.bytes.clone()];
    let log = log::open_log(*state.vault_id(), &slices(&bytes), &anchor(&bytes, 0), &Reader::code(&code)).unwrap();
    assert_eq!(reached(&log), secrets(&["g"]));
    assert_eq!(*log.keys[0].secret(), *written.keys.as_ref().unwrap().secret());
    assert_eq!(log.state, written.state);
    assert_eq!(devices(&log), [(Some("Ada’s iPhone"), Actor::Code)]);
}

#[test]
fn a_removed_device_reaches_the_generations_up_to_its_removal_and_no_further() {
    let w = world();
    // C removes A at entry 3, which starts generation 4: A holds 1 to 3 and the removal's slots have none for it.
    let bytes = &w.chain.bytes[..4];
    let a = open(&w, bytes, &anchor(bytes, 3), &reader(&w.a)).unwrap();
    assert_eq!(reached(&a), secrets(&["1", "2", "3"]));
    assert_eq!(devices(&a), [(Some(NAME_A), Actor::Code), (Some(NAME_B), by(&w.a)), (Some(NAME_C), by(&w.b))]);

    // The code removes C at entry 4 and adds D there: D's name is sealed under generation 5, which C never reaches.
    let bytes = &w.chain.bytes[..5];
    let c = open(&w, bytes, &anchor(bytes, 4), &reader(&w.c)).unwrap();
    assert_eq!(reached(&c), secrets(&["1", "2", "3", "4"]));
    assert_eq!(
        devices(&c),
        [(Some(NAME_A), Actor::Code), (Some(NAME_B), by(&w.a)), (Some(NAME_C), by(&w.b)), (None, Actor::Code)],
        "D is listed, and its name is absent rather than an error"
    );
    assert_eq!(c.devices[3].id, w.d.id);
}

#[test]
fn a_reader_with_no_slot_anywhere_passes_every_entry_and_reaches_nothing() {
    let w = world();
    let bytes = &w.chain.bytes[..4];
    let log = open(&w, bytes, &anchor(bytes, 3), &reader(&w.x)).unwrap();
    assert!(log.keys.is_empty());
    assert_eq!(devices(&log).iter().map(|d| d.0).collect::<Vec<_>>(), [None, None, None]);
}

#[test]
fn the_code_after_it_replaced_itself_passes_the_entries_sealed_to_its_older_rh() {
    let w = world();
    // Entries 0 to 3 have a code slot sealed to RH of code one. Code two opens its slot at entry 4 and walks back.
    let bytes = &w.chain.bytes[..5];
    let log = open(&w, bytes, &Anchor::Code(&w.code2), &Reader::code(&w.code2)).unwrap();
    assert_eq!(reached(&log), secrets(&["1", "2", "3", "4", "5"]));
    // Code one reads what it could: up to the entry that replaced it, and then the log is not its own.
    let before = &w.chain.bytes[..4];
    let old = open(&w, before, &Anchor::Code(&w.code1), &Reader::code(&w.code1)).unwrap();
    assert_eq!(reached(&old), secrets(&["1", "2", "3", "4"]));
    let after = open(&w, bytes, &Anchor::Code(&w.code1), &Reader::code(&w.code1));
    assert_eq!(after.unwrap_err(), OpenStop::Log(FoldStop { at: 5, reason: StopReason::Unanchored }));
}

// ---- the fence --------------------------------------------------------------------------------------------------

#[test]
fn a_wrong_anchor_is_unanchored_as_the_fold_says() {
    let w = world();
    let bytes = &w.chain.bytes[..4];
    let wrong = Anchor::Entry { index: 3, hash: [0; 32] };
    let stop = FoldStop { at: 3, reason: StopReason::Unanchored };
    assert_eq!(open(&w, bytes, &wrong, &reader(&w.b)).unwrap_err(), OpenStop::Log(stop));
    assert_eq!(State::fold(w.vault_id, &slices(bytes), &wrong).unwrap_err(), stop);
    // An index the log does not reach.
    let beyond = Anchor::Entry { index: 9, hash: hash(&bytes[3]) };
    assert_eq!(
        open(&w, bytes, &beyond, &reader(&w.b)).unwrap_err(),
        OpenStop::Log(FoldStop { at: 9, reason: StopReason::Unanchored })
    );
}

#[test]
fn a_log_that_fails_a_check_that_needs_no_secret_stops_as_the_fold_does() {
    let w = world();
    let mut bytes = w.chain.bytes[..4].to_vec();
    *bytes[3].last_mut().unwrap() ^= 1;
    let stop = State::fold(w.vault_id, &slices(&bytes), &anchor(&bytes, 3)).unwrap_err();
    assert_eq!(stop.at, 3);
    assert!(matches!(stop.reason, StopReason::Broken(_)));
    let got = open(&w, &bytes, &anchor(&bytes, 3), &reader(&w.b)).unwrap_err();
    assert_eq!(got, OpenStop::Log(stop));
}

#[test]
fn a_tampered_slot_stops_the_read_at_its_entry() {
    let w = world();
    // B's slot in entry 2, which B wrote, has a byte changed, and the entry is signed again.
    let bytes = with_fault(&w, 2, |e| {
        e.slots.iter_mut().find(|s| s.label == w.b.id).unwrap().ciphertext[0] ^= 1;
    });
    let got = open(&w, &bytes[..4], &anchor(&bytes, 3), &reader(&w.b));
    assert_eq!(got.unwrap_err(), OpenStop::Secret { at: 2, refusal: SecretRefusal::SlotDoesNotOpen });
    // The slots are the previous secret's associated data (§6.2), so a reader whose own slot is whole stops at the
    // same entry, on the previous secret.
    let other = open(&w, &bytes[..4], &anchor(&bytes, 3), &reader(&w.c));
    assert_eq!(other.unwrap_err(), OpenStop::Secret { at: 2, refusal: SecretRefusal::PreviousSecretDoesNotOpen });
}

#[test]
fn a_tampered_previous_secret_stops_the_read_at_its_entry() {
    let w = world();
    let bytes = with_fault(&w, 2, |e| e.previous_secret.as_mut().unwrap()[0] ^= 1);
    // B holds a slot in entry 2, and opens the previous secret there.
    let got = open(&w, &bytes[..4], &anchor(&bytes, 3), &reader(&w.b));
    assert_eq!(got.unwrap_err(), OpenStop::Secret { at: 2, refusal: SecretRefusal::PreviousSecretDoesNotOpen });
    // D holds no slot there: it reaches entry 2's previous secret by walking back, and stops at the same entry.
    let got = open(&w, &bytes[..5], &anchor(&bytes, 4), &reader(&w.d));
    assert_eq!(got.unwrap_err(), OpenStop::Secret { at: 2, refusal: SecretRefusal::PreviousSecretDoesNotOpen });
}

#[test]
fn a_tampered_name_stops_the_read_at_its_entry() {
    let w = world();
    let bytes = with_fault(&w, 1, |e| e.name.as_mut().unwrap()[0] ^= 1);
    let name = SecretRefusal::NameDoesNotOpen;
    // B holds a slot in entry 1, which adds B.
    let got = open(&w, &bytes[..4], &anchor(&bytes, 3), &reader(&w.b));
    assert_eq!(got.unwrap_err(), OpenStop::Secret { at: 1, refusal: name });
    // D reaches generation 2 by walking back, which entry 1's name is sealed under.
    let got = open(&w, &bytes[..5], &anchor(&bytes, 4), &reader(&w.d));
    assert_eq!(got.unwrap_err(), OpenStop::Secret { at: 1, refusal: name });
    // A removed device that never reaches the generation reads past it: C is removed at entry 4 and the name there is D's.
    let tampered_d = with_fault(&w, 4, |e| e.name.as_mut().unwrap()[0] ^= 1);
    let got = open(&w, &tampered_d[..5], &anchor(&tampered_d, 4), &reader(&w.c)).unwrap();
    assert_eq!(devices(&got)[3], (None, Actor::Code), "a name in a generation the reader cannot reach is not opened");
}

/// The log read by a device that holds slots only in its own entries: its keys are those of the generations it was a
/// member for, and the walk back.
#[test]
fn a_device_reaches_what_its_own_slots_and_the_walk_back_give() {
    let w = world();
    let bytes = &w.chain.bytes[..5];
    let b = open(&w, bytes, &anchor(bytes, 4), &reader(&w.b)).unwrap();
    let d = open(&w, bytes, &anchor(bytes, 4), &reader(&w.d)).unwrap();
    assert_eq!(reached(&b), reached(&d), "both reach generations 1 to 5: B by its slots, D by walking back");
    assert_eq!(reached(&b), secrets(&["1", "2", "3", "4", "5"]));
}
