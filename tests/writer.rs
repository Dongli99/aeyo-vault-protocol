//! The writer (§6.1 to §6.4, §8.2, §7): each intent is written, and the entry passes the service's verdict and every
//! recipient's member verdict. The refusals the writer makes are the service's own, and come before the signature.

mod common;

use aeyo_vault::{
    derive::GenerationKeys,
    ecdsa,
    entry::Kind,
    hpke_seal,
    log::{self, Forbidden, Outcome, Party, Reject, State},
    pairing::{self, NewDevice, Offer, Qr},
    recovery::Derived,
    slot::Reader,
    writer::{self, Added, Draft, Plan, Refusal, Written},
};
use common::{
    Script, hex,
    vecgen::{seed, sign_raw, stream},
    vecgen_log::{Dev, code, dev, secret, world},
};

/// The writer's draws for one entry: the first is `secret(label)` (`G_new`), then a seed for each slot.
struct Draws {
    label: String,
    n: usize,
}

fn fresh(label: &str) -> Draws {
    Draws { label: label.into(), n: 0 }
}

impl rand_core::TryRng for Draws {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        panic!("the crate draws bytes with fill_bytes only")
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        panic!("the crate draws bytes with fill_bytes only")
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let bytes = match self.n {
            0 => secret(&self.label).to_vec(),
            n => stream(&format!("writer test slot {} {n}", self.label), dst.len()),
        };
        dst.copy_from_slice(&bytes);
        self.n += 1;
        Ok(())
    }
}

impl rand_core::TryCryptoRng for Draws {}

/// The device `d` as it holds itself.
fn me(d: &Dev) -> NewDevice {
    NewDevice::restore(d.id, &d.p256, &d.hpke_sk).unwrap()
}

/// The QR code `device` shows, as the member that scans it reads it.
fn scan(device: &NewDevice) -> Qr {
    let offer =
        Offer::draw(&mut Script::new([seed::<32>("writer test s").to_vec(), seed::<16>("writer test m").to_vec()]));
    pairing::parse_qr(&pairing::encode_qr(device, &offer, "Xavi’s phone").unwrap()).unwrap()
}

fn scanned(d: &Dev) -> Qr {
    scan(&me(d))
}

/// The keys of the generation `st` is at, from the secret the test names.
fn keys(st: &State, label: &str) -> GenerationKeys {
    GenerationKeys::from_secret(st.vault_id(), st.generation(), &secret(label))
}

fn reader(d: &Dev) -> Reader {
    Reader::device(&me(d))
}

fn code_reader(c: &Derived) -> Reader {
    Reader::code(c)
}

fn signed_by(draft: Draft, d: &Dev) -> Result<Written, Refusal> {
    let signature = sign_raw(&d.sk, &draft.message());
    draft.finish_device(&signature)
}

/// The entry passes the service's verdict, and every reader opens what it must: the new generation's secret, and the
/// previous secret and the name where the entry carries them. The entry also gives the writer's own next state, which
/// every reader's verdict reaches too.
fn assert_everyone_opens(before: &State, w: &Written, party: &Party, new_secret: &[u8; 32], readers: &[Reader]) {
    log::service_verdict(before, &w.bytes, party, &|_| false).expect("the service appends it");
    assert_eq!(w.keys.as_ref().map(|k| *k.secret()), Some(*new_secret), "the writer holds the keys it drew");
    for r in readers {
        match log::member_verdict(before, &w.bytes, r) {
            Outcome::Apply { secrets: Some(s), state, .. } => {
                assert_eq!(s.new_keys().secret(), new_secret, "{}", hex(r.label()));
                assert_eq!(*state, w.state, "the writer's own next state is the reader's");
            }
            other => panic!("reader {}: {other:?}", hex(r.label())),
        }
    }
}

#[test]
fn genesis_is_written_by_the_code_for_its_first_device() {
    let (a, c) = (dev("W-A"), code("writer code"));
    let state = State::new_vault(&mut Script::one(&seed::<16>("writer vault")));
    let plan = Plan::genesis(&c, Added::own(&me(&a), "Ada’s iPhone".as_bytes()));
    let draft = writer::write(&state, &plan, &mut fresh("g1")).unwrap();
    let w = draft.finish_code(&c).unwrap();
    assert_eq!(w.entry.head.kind, Kind::Genesis);
    assert_everyone_opens(&state, &w, &Party::Code, &secret("g1"), &[reader(&a), code_reader(&c)]);
    match log::member_verdict(&state, &w.bytes, &reader(&a)) {
        Outcome::Apply { secrets: Some(s), .. } => assert_eq!(s.name(), Some("Ada’s iPhone".as_bytes())),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_member_adds_the_device_a_qr_code_shows() {
    let w = world();
    let st = &w.chain.states[3];
    let x = &w.x;
    let prev = keys(st, "3");
    let plan = Plan::change(Party::Device(w.a.id), &prev).adding(Added::from_qr(&scanned(x)));
    let written = signed_by(writer::write(st, &plan, &mut fresh("4w")).unwrap(), &w.a).unwrap();
    let readers = [reader(&w.a), reader(&w.b), reader(&w.c), reader(x), code_reader(&w.code1)];
    assert_everyone_opens(st, &written, &Party::Device(w.a.id), &secret("4w"), &readers);
    match log::member_verdict(st, &written.bytes, &reader(x)) {
        Outcome::Apply { secrets: Some(s), .. } => {
            assert_eq!(s.previous_keys().map(|k| *k.secret()), Some(secret("3")));
            assert_eq!(s.name(), Some("Xavi’s phone".as_bytes()));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_member_removes_devices_and_none_is_left_a_slot() {
    let w = world();
    let st = &w.chain.states[3];
    let mut ids = vec![w.a.id, w.c.id];
    ids.sort();
    let prev = keys(st, "3");
    let plan = Plan::change(Party::Device(w.b.id), &prev).removing(&ids);
    let written = signed_by(writer::write(st, &plan, &mut fresh("4w")).unwrap(), &w.b).unwrap();
    assert_everyone_opens(st, &written, &Party::Device(w.b.id), &secret("4w"), &[reader(&w.b), code_reader(&w.code1)]);
    let labels: Vec<_> = written.entry.slots.iter().map(|s| s.label).collect();
    assert_eq!(labels, vec![[0; 16], w.b.id], "the code's slot, then the one member left");
    for gone in [&w.a, &w.c] {
        assert!(matches!(log::member_verdict(st, &written.bytes, &reader(gone)), Outcome::Apply { secrets: None, .. }));
    }
}

#[test]
fn a_high_s_signature_from_the_platform_is_normalized() {
    let w = world();
    let st = &w.chain.states[3];
    let prev = keys(st, "3");
    let plan = Plan::change(Party::Device(w.b.id), &prev).removing(&[w.c.id]);
    let (raw, label) = (0..64)
        .map(|i| {
            let label = format!("hs{i}");
            let draft = writer::write(st, &plan, &mut fresh(&label)).unwrap();
            (sign_raw(&w.b.sk, &draft.message()), label)
        })
        .find(|(raw, _)| !ecdsa::is_low_s(raw))
        .expect("half of all signatures are high-S");
    let written = writer::write(st, &plan, &mut fresh(&label)).unwrap().finish_device(&raw).unwrap();
    assert_ne!(written.entry.signature, raw);
    assert_eq!(written.entry.signature, ecdsa::normalize_low_s(&raw));
    ecdsa::verify_p256_low_s(&w.b.p256, &written.entry.signed_message(), &written.entry.signature).unwrap();
}

#[test]
fn the_code_replaces_itself_and_signs_with_the_old_keys() {
    let w = world();
    let st = &w.chain.states[3];
    let prev = keys(st, "3");
    let plan = Plan::change(Party::Code, &prev)
        .replacing_code(&w.code2)
        .adding(Added::from_qr(&scanned(&w.x)))
        .removing(&[w.c.id]);
    let written = writer::write(st, &plan, &mut fresh("4w")).unwrap().finish_code(&w.code1).unwrap();
    let readers = [reader(&w.a), reader(&w.b), reader(&w.x), code_reader(&w.code2)];
    assert_everyone_opens(st, &written, &Party::Code, &secret("4w"), &readers);
    assert!(written.entry.code_proof.is_some(), "the new R proves itself");
    assert!(
        matches!(log::member_verdict(st, &written.bytes, &code_reader(&w.code1)), Outcome::Broken(_)),
        "the old RH has no slot that opens"
    );
}

#[test]
fn an_erase_is_written_by_a_member_or_the_code() {
    let w = world();
    let st = &w.chain.states[3];
    let by_member =
        signed_by(writer::write(st, &Plan::erase(Party::Device(w.a.id)), &mut fresh("e")).unwrap(), &w.a).unwrap();
    assert!(by_member.entry.slots.is_empty());
    assert!(by_member.keys.is_none(), "an erase starts no generation");
    log::service_verdict(st, &by_member.bytes, &Party::Device(w.a.id), &|_| false).unwrap();
    let by_code = writer::write(st, &Plan::erase(Party::Code), &mut fresh("e")).unwrap().finish_code(&w.code1).unwrap();
    log::service_verdict(st, &by_code.bytes, &Party::Code, &|_| false).unwrap();
}

#[test]
fn the_writer_draws_g_new_then_each_slots_seed_in_label_order_and_an_erase_draws_nothing() {
    let w = world();
    let st = &w.chain.states[3];
    let prev = keys(st, "3");
    let plan = Plan::change(Party::Device(w.a.id), &prev).adding(Added::from_qr(&scanned(&w.x)));
    // The code's zeros first, then the members and the new device by ascending id.
    let mut labels = [[0u8; 16], w.a.id, w.b.id, w.c.id, w.x.id];
    labels.sort();
    let chunks: Vec<Vec<u8>> =
        (0..=labels.len()).map(|i| stream(&format!("writer draw order {i}"), 32)).collect::<Vec<_>>();
    let mut rng = Script::new(chunks.clone());
    let draft = writer::write(st, &plan, &mut rng).unwrap();
    rng.assert_drained();
    let entry = draft.entry();
    assert_eq!(
        entry.head.commitment,
        *GenerationKeys::from_secret(st.vault_id(), 4, &chunks[0].clone().try_into().unwrap()).commit()
    );
    for (i, label) in labels.iter().enumerate() {
        let slot = entry.slots.iter().find(|s| s.label == *label).expect("a slot for every recipient");
        let (_, pk) = hpke_seal::derive_keypair(&chunks[i + 1]);
        assert_eq!(slot.enc, pk, "slot {} is sealed with draw {}", hex(label), i + 1);
    }
    let mut rng = Script::new([]);
    writer::write(st, &Plan::erase(Party::Device(w.a.id)), &mut rng).unwrap();
}

#[test]
fn a_retry_draws_afresh_so_the_device_a_landed_entry_removed_never_reads_the_new_generation() {
    let w = world();
    let st = &w.chain.states[3];
    let prev = keys(st, "3");
    // Attempt 1 keeps C and does not land; the service saw it, and C opens its slot. The retry removes C.
    let first_plan = Plan::change(Party::Device(w.a.id), &prev).adding(Added::from_qr(&scanned(&w.x)));
    let first = writer::write(st, &first_plan, &mut fresh("4w")).unwrap();
    let c_saw = match log::member_verdict(st, &signed_by(first, &w.a).unwrap().bytes, &reader(&w.c)) {
        Outcome::Apply { secrets: Some(s), .. } => *s.new_keys().secret(),
        other => panic!("{other:?}"),
    };
    let retry_plan = Plan::change(Party::Device(w.a.id), &prev).removing(&[w.c.id]);
    let retry = signed_by(writer::write(st, &retry_plan, &mut fresh("4r")).unwrap(), &w.a).unwrap();
    let new = retry.keys.as_ref().unwrap();
    assert_ne!(*new.secret(), c_saw, "the retry's G_new is not the one C saw");
    assert!(matches!(log::member_verdict(st, &retry.bytes, &reader(&w.c)), Outcome::Apply { secrets: None, .. }));
}

// ---- what the writer refuses ---------------------------------------------------------------------------------------

#[test]
fn a_previous_secret_that_does_not_reproduce_its_commitment_is_not_sealed() {
    let w = world();
    let st = &w.chain.states[3];
    let wrong = keys(st, "zz");
    let plan = Plan::change(Party::Device(w.a.id), &wrong);
    assert_eq!(writer::write(st, &plan, &mut fresh("4w")).unwrap_err(), Refusal::PreviousSecretWrong);
    let right = keys(st, "3");
    let mut none = Plan::change(Party::Device(w.a.id), &right);
    none.previous = None;
    assert_eq!(writer::write(st, &none, &mut fresh("4w")).unwrap_err(), Refusal::PreviousSecretMissing);
}

#[test]
fn what_the_service_would_refuse_is_refused_before_anyone_signs() {
    let w = world();
    let st = &w.chain.states[4];
    let prev = keys(st, "4");
    let refused = |plan: Plan, state: &State| match writer::write(state, &plan, &mut fresh("5w")) {
        Err(Refusal::Service(r)) => r,
        other => panic!("{:?}", other.map(|d| d.entry().head.kind)),
    };
    // A scan of a device the log listed before: A was removed, and its id stays listed.
    let again = NewDevice::from_fields(w.a.id, w.x.p256, w.x.hpke_pk, w.x.hpke_sk);
    let r = refused(Plan::change(Party::Device(w.b.id), &prev).adding(Added::from_qr(&scan(&again))), st);
    assert_eq!(r, Reject::Forbidden(Forbidden::AddedIdListed));
    let again = NewDevice::from_fields(w.x.id, w.a.p256, w.x.hpke_pk, w.x.hpke_sk);
    let r = refused(Plan::change(Party::Device(w.b.id), &prev).adding(Added::from_qr(&scan(&again))), st);
    assert_eq!(r, Reject::Forbidden(Forbidden::AddedKeyListed));
    // A writer that is no member, a removal of one who is none, a device that replaces the code.
    let r = refused(Plan::change(Party::Device(w.a.id), &prev), st);
    assert_eq!(r, Reject::Forbidden(Forbidden::ActorNotCurrent));
    let r = refused(Plan::change(Party::Device(w.b.id), &prev).removing(&[w.x.id]), st);
    assert_eq!(r, Reject::Forbidden(Forbidden::RemovedNotMember));
    let r = refused(Plan::change(Party::Device(w.b.id), &prev).replacing_code(&w.code2), st);
    assert_eq!(r, Reject::Forbidden(Forbidden::CodeKeysByDevice));
    // Nothing follows an erase.
    let after_erase = &w.chain.states[6];
    let prev5 = keys(after_erase, "5");
    let r = refused(Plan::change(Party::Device(w.b.id), &prev5), after_erase);
    assert_eq!(r, Reject::Erased);
}

#[test]
fn a_sixteenth_member_has_no_slot_to_be_sealed() {
    let devs: Vec<Dev> = (0..16).map(|i| dev(&format!("W-full {i}"))).collect();
    let c = code("writer full code");
    let mut st = State::new_vault(&mut Script::one(&seed::<16>("writer full vault")));
    let genesis = Plan::genesis(&c, Added::own(&me(&devs[0]), b"device 0"));
    let w = writer::write(&st, &genesis, &mut fresh("f0")).unwrap().finish_code(&c).unwrap();
    st = w.state;
    for i in 1..15 {
        let prev = keys(&st, &format!("f{}", i - 1));
        let plan = Plan::change(Party::Device(devs[i - 1].id), &prev).adding(Added::from_qr(&scanned(&devs[i])));
        let w = signed_by(writer::write(&st, &plan, &mut fresh(&format!("f{i}"))).unwrap(), &devs[i - 1]).unwrap();
        st = w.state;
    }
    assert_eq!(st.members().len(), 15);
    let prev = keys(&st, "f14");
    let plan = Plan::change(Party::Device(devs[14].id), &prev).adding(Added::from_qr(&scanned(&devs[15])));
    assert!(matches!(writer::write(&st, &plan, &mut fresh("f15")), Err(Refusal::Seal(_))));
    // Swapping one for the sixteenth keeps fifteen.
    let swap = plan.removing(&[devs[0].id]);
    signed_by(writer::write(&st, &swap, &mut fresh("f15")).unwrap(), &devs[14]).unwrap();
}

#[test]
fn a_signature_that_does_not_verify_is_refused_when_the_entry_is_finished() {
    let w = world();
    let st = &w.chain.states[3];
    let prev = keys(st, "3");
    let plan = Plan::change(Party::Device(w.a.id), &prev).removing(&[w.c.id]);
    let wrong_key = signed_by(writer::write(st, &plan, &mut fresh("4w")).unwrap(), &w.b);
    assert_eq!(wrong_key.unwrap_err(), Refusal::Service(Reject::Forbidden(Forbidden::SignatureInvalid)));
    let code_plan = Plan::change(Party::Code, &prev).removing(&[w.c.id]);
    let wrong_code = writer::write(st, &code_plan, &mut fresh("4w")).unwrap().finish_code(&w.code2);
    assert_eq!(wrong_code.unwrap_err(), Refusal::Service(Reject::Forbidden(Forbidden::SignatureInvalid)));
}

// ---- pairing, keyed by the screen ----------------------------------------------------------------------------------

#[test]
fn a_member_pairs_the_device_whose_screen_it_scanned() {
    let w = world();
    let st = &w.chain.states[3];
    let x = me(&w.x);
    let offer =
        Offer::draw(&mut Script::new([seed::<32>("writer test s").to_vec(), seed::<16>("writer test m").to_vec()]));
    let qr = pairing::parse_qr(&pairing::encode_qr(&x, &offer, "Xavi’s phone").unwrap()).unwrap();
    let prev = keys(st, "3");
    let plan = Plan::change(Party::Device(w.a.id), &prev).adding(Added::from_qr(&qr));
    let written = signed_by(writer::write(st, &plan, &mut fresh("4w")).unwrap(), &w.a).unwrap();
    let message = pairing::seal_pairing(
        &qr,
        &written.bytes,
        "Ada’s iPhone".as_bytes(),
        &mut Script::one(&seed::<32>("writer pairing ikm")),
    )
    .unwrap();

    let opened = pairing::open_pairing(&x, &offer, &message).unwrap();
    assert_eq!(opened.entry, written.bytes);
    // The log the new device fetches: the entries before the pairing entry, and the pairing entry itself.
    let log: Vec<&[u8]> = w.chain.bytes[..3].iter().map(Vec::as_slice).chain([opened.entry.as_slice()]).collect();
    let joined = pairing::join(&log, &opened.entry, &x).unwrap();
    assert_eq!(joined.secrets.new_keys().secret(), &secret("4w"));
    assert_eq!(joined.state, written.state, "the joiner's state is the writer's own next state");

    // The message opens for the device on the screen alone.
    assert!(pairing::open_pairing(&me(&w.b), &offer, &message).is_err());
}
