//! The writer (§6.1 to §6.4, §8.2, §7): each intent is written, and the entry passes the service's verdict and every
//! recipient's member verdict. The refusals the writer makes are the service's own, and come before the signature.

mod common;

use aeyo_vault::{
    ecdsa,
    entry::Kind,
    log::{self, Forbidden, Outcome, Party, Reject, State},
    pairing::{self, NewDevice, Qr},
    recovery::Derived,
    slot::Reader,
    writer::{self, Added, Draft, Fresh, Plan, Refusal, Written},
};
use common::{
    hex,
    vecgen::{seed, sign_raw},
    vecgen_log::{Dev, code, dev, secret, world},
};
use std::cell::RefCell;

fn seeds(label: &[u8; 16]) -> [u8; 32] {
    seed(&format!("writer test slot {}", hex(label)))
}

fn fresh(label: &str) -> Fresh<'static> {
    Fresh { secret: secret(label), slot_seed: &seeds }
}

/// The QR code `d` shows, as the member that scans it reads it.
fn scanned(d: &Dev) -> Qr {
    let compressed: [u8; 33] = d.sk.verifying_key().to_sec1_point(true).as_bytes().try_into().unwrap();
    let payload = pairing::encode_qr(
        &d.id,
        &compressed,
        &d.hpke_pk,
        &seed("writer test s"),
        &seed("writer test m"),
        "Xavi’s phone",
    )
    .unwrap();
    pairing::parse_qr(&payload).unwrap()
}

fn reader(d: &Dev) -> Reader {
    Reader { label: d.id, hpke_secret: d.hpke_sk, held: None }
}

fn code_reader(c: &Derived) -> Reader {
    Reader { label: [0; 16], hpke_secret: c.rh_secret, held: None }
}

fn signed_by(draft: Draft, d: &Dev) -> Result<Written, Refusal> {
    let signature = sign_raw(&d.sk, &draft.message());
    draft.finish_device(&signature)
}

/// The entry passes the service's verdict, and every reader opens what it must: the new generation's secret, and the
/// previous secret and the name where the entry carries them.
fn assert_everyone_opens(before: &State, w: &Written, party: &Party, new_secret: &[u8; 32], readers: &[Reader]) {
    log::service_verdict(before, &w.bytes, party, &|_| false).expect("the service appends it");
    for r in readers {
        match log::member_verdict(before, &w.bytes, r) {
            Outcome::Apply { secrets: Some(s), .. } => assert_eq!(&s.new_secret, new_secret, "{}", hex(&r.label)),
            other => panic!("reader {}: {other:?}", hex(&r.label)),
        }
    }
}

#[test]
fn genesis_is_written_by_the_code_for_its_first_device() {
    let (a, c) = (dev("W-A"), code("writer code"));
    let me = NewDevice { id: a.id, p256: a.p256, hpke_public: a.hpke_pk, hpke_secret: a.hpke_sk };
    let state = State::new(seed("writer vault"));
    let plan = Plan::genesis(&c, Added::own(&me, "Ada’s iPhone".as_bytes()));
    let draft = writer::write(&state, &plan, &fresh("g1")).unwrap();
    let w = draft.finish_code(&c).unwrap();
    assert_eq!(w.entry.head.kind, Kind::Genesis);
    assert_everyone_opens(&state, &w, &Party::Code, &secret("g1"), &[reader(&a), code_reader(&c)]);
    match log::member_verdict(&state, &w.bytes, &reader(&a)) {
        Outcome::Apply { secrets: Some(s), .. } => assert_eq!(s.name.as_deref(), Some("Ada’s iPhone".as_bytes())),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_member_adds_the_device_a_qr_code_shows() {
    let w = world();
    let st = &w.chain.states[3];
    let x = &w.x;
    let plan = Plan::change(Party::Device(w.a.id), secret("3")).adding(Added::from_qr(&scanned(x)));
    let written = signed_by(writer::write(st, &plan, &fresh("4w")).unwrap(), &w.a).unwrap();
    let readers = [reader(&w.a), reader(&w.b), reader(&w.c), reader(x), code_reader(&w.code1)];
    assert_everyone_opens(st, &written, &Party::Device(w.a.id), &secret("4w"), &readers);
    match log::member_verdict(st, &written.bytes, &reader(x)) {
        Outcome::Apply { secrets: Some(s), .. } => {
            assert_eq!(s.previous_secret, Some(secret("3")));
            assert_eq!(s.name.as_deref(), Some("Xavi’s phone".as_bytes()));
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
    let plan = Plan::change(Party::Device(w.b.id), secret("3")).removing(&ids);
    let written = signed_by(writer::write(st, &plan, &fresh("4w")).unwrap(), &w.b).unwrap();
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
    let plan = Plan::change(Party::Device(w.b.id), secret("3")).removing(&[w.c.id]);
    let (raw, label) = (0..64)
        .map(|i| {
            let label = format!("hs{i}");
            let draft = writer::write(st, &plan, &fresh(&label)).unwrap();
            (sign_raw(&w.b.sk, &draft.message()), label)
        })
        .find(|(raw, _)| !ecdsa::is_low_s(raw))
        .expect("half of all signatures are high-S");
    let written = writer::write(st, &plan, &fresh(&label)).unwrap().finish_device(&raw).unwrap();
    assert_ne!(written.entry.signature, raw);
    assert_eq!(written.entry.signature, ecdsa::normalize_low_s(&raw));
    ecdsa::verify_p256_low_s(&w.b.p256, &written.entry.signed_message(), &written.entry.signature).unwrap();
}

#[test]
fn the_code_replaces_itself_and_signs_with_the_old_keys() {
    let w = world();
    let st = &w.chain.states[3];
    let plan = Plan::change(Party::Code, secret("3"))
        .replacing_code(&w.code2)
        .adding(Added::from_qr(&scanned(&w.x)))
        .removing(&[w.c.id]);
    let written = writer::write(st, &plan, &fresh("4w")).unwrap().finish_code(&w.code1).unwrap();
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
        signed_by(writer::write(st, &Plan::erase(Party::Device(w.a.id)), &fresh("e")).unwrap(), &w.a).unwrap();
    assert!(by_member.entry.slots.is_empty());
    log::service_verdict(st, &by_member.bytes, &Party::Device(w.a.id), &|_| false).unwrap();
    let by_code = writer::write(st, &Plan::erase(Party::Code), &fresh("e")).unwrap().finish_code(&w.code1).unwrap();
    log::service_verdict(st, &by_code.bytes, &Party::Code, &|_| false).unwrap();
}

#[test]
fn a_slot_seed_is_asked_once_for_each_label_the_entry_seals_to() {
    let w = world();
    let st = &w.chain.states[3];
    let asked = RefCell::new(vec![]);
    let record = |label: &[u8; 16]| {
        asked.borrow_mut().push(*label);
        seeds(label)
    };
    let plan = Plan::change(Party::Device(w.a.id), secret("3")).adding(Added::from_qr(&scanned(&w.x)));
    writer::write(st, &plan, &Fresh { secret: secret("4w"), slot_seed: &record }).unwrap();
    let mut got = asked.into_inner();
    got.sort();
    let mut want = vec![[0; 16], w.a.id, w.b.id, w.c.id, w.x.id];
    want.sort();
    assert_eq!(got, want);
}

// ---- what the writer refuses ---------------------------------------------------------------------------------------

#[test]
fn a_previous_secret_that_does_not_reproduce_its_commitment_is_not_sealed() {
    let w = world();
    let plan = Plan::change(Party::Device(w.a.id), secret("zz"));
    assert_eq!(writer::write(&w.chain.states[3], &plan, &fresh("4w")).unwrap_err(), Refusal::PreviousSecretWrong);
    let mut none = Plan::change(Party::Device(w.a.id), secret("3"));
    none.previous = None;
    assert_eq!(writer::write(&w.chain.states[3], &none, &fresh("4w")).unwrap_err(), Refusal::PreviousSecretMissing);
}

#[test]
fn what_the_service_would_refuse_is_refused_before_anyone_signs() {
    let w = world();
    let st = &w.chain.states[4];
    let refused = |plan: Plan, state: &State| match writer::write(state, &plan, &fresh("5w")) {
        Err(Refusal::Service(r)) => r,
        other => panic!("{:?}", other.map(|d| d.entry().head.kind)),
    };
    // A scan of a device the log listed before: A was removed, and its id stays listed.
    let mut again = scanned(&w.x);
    again.device_id = w.a.id;
    let r = refused(Plan::change(Party::Device(w.b.id), secret("4")).adding(Added::from_qr(&again)), st);
    assert_eq!(r, Reject::Forbidden(Forbidden::AddedIdListed));
    let mut again = scanned(&w.x);
    again.p256 = w.a.p256;
    let r = refused(Plan::change(Party::Device(w.b.id), secret("4")).adding(Added::from_qr(&again)), st);
    assert_eq!(r, Reject::Forbidden(Forbidden::AddedKeyListed));
    // A writer that is no member, a removal of one who is none, a device that replaces the code.
    let r = refused(Plan::change(Party::Device(w.a.id), secret("4")), st);
    assert_eq!(r, Reject::Forbidden(Forbidden::ActorNotCurrent));
    let r = refused(Plan::change(Party::Device(w.b.id), secret("4")).removing(&[w.x.id]), st);
    assert_eq!(r, Reject::Forbidden(Forbidden::RemovedNotMember));
    let r = refused(Plan::change(Party::Device(w.b.id), secret("4")).replacing_code(&w.code2), st);
    assert_eq!(r, Reject::Forbidden(Forbidden::CodeKeysByDevice));
    // Nothing follows an erase.
    let r = refused(Plan::change(Party::Device(w.b.id), secret("5")), &w.chain.states[6]);
    assert_eq!(r, Reject::Erased);
}

#[test]
fn a_sixteenth_member_has_no_slot_to_be_sealed() {
    let devs: Vec<Dev> = (0..16).map(|i| dev(&format!("W-full {i}"))).collect();
    let c = code("writer full code");
    let me = |d: &Dev| NewDevice { id: d.id, p256: d.p256, hpke_public: d.hpke_pk, hpke_secret: d.hpke_sk };
    let mut st = State::new(seed("writer full vault"));
    let genesis = Plan::genesis(&c, Added::own(&me(&devs[0]), b"device 0"));
    let w = writer::write(&st, &genesis, &fresh("f0")).unwrap().finish_code(&c).unwrap();
    st = st.apply(&w.entry, &w.bytes);
    for i in 1..15 {
        let plan = Plan::change(Party::Device(devs[i - 1].id), secret(&format!("f{}", i - 1)))
            .adding(Added::from_qr(&scanned(&devs[i])));
        let w = signed_by(writer::write(&st, &plan, &fresh(&format!("f{i}"))).unwrap(), &devs[i - 1]).unwrap();
        st = st.apply(&w.entry, &w.bytes);
    }
    assert_eq!(st.members.len(), 15);
    let plan = Plan::change(Party::Device(devs[14].id), secret("f14")).adding(Added::from_qr(&scanned(&devs[15])));
    assert!(matches!(writer::write(&st, &plan, &fresh("f15")), Err(Refusal::Seal(_))));
    // Swapping one for the sixteenth keeps fifteen.
    let swap = plan.removing(&[devs[0].id]);
    signed_by(writer::write(&st, &swap, &fresh("f15")).unwrap(), &devs[14]).unwrap();
}

#[test]
fn a_signature_that_does_not_verify_is_refused_when_the_entry_is_finished() {
    let w = world();
    let st = &w.chain.states[3];
    let plan = Plan::change(Party::Device(w.a.id), secret("3")).removing(&[w.c.id]);
    let wrong_key = signed_by(writer::write(st, &plan, &fresh("4w")).unwrap(), &w.b);
    assert_eq!(wrong_key.unwrap_err(), Refusal::Service(Reject::Forbidden(Forbidden::SignatureInvalid)));
    let code_plan = Plan::change(Party::Code, secret("3")).removing(&[w.c.id]);
    let wrong_code = writer::write(st, &code_plan, &fresh("4w")).unwrap().finish_code(&w.code2);
    assert_eq!(wrong_code.unwrap_err(), Refusal::Service(Reject::Forbidden(Forbidden::SignatureInvalid)));
}

// ---- pairing, keyed by the screen ----------------------------------------------------------------------------------

#[test]
fn a_member_pairs_the_device_whose_screen_it_scanned() {
    let w = world();
    let st = &w.chain.states[3];
    let qr = scanned(&w.x);
    let plan = Plan::change(Party::Device(w.a.id), secret("3")).adding(Added::from_qr(&qr));
    let written = signed_by(writer::write(st, &plan, &fresh("4w")).unwrap(), &w.a).unwrap();
    let message =
        pairing::seal_pairing(&qr, &written.bytes, "Ada’s iPhone".as_bytes(), &seed("writer pairing ikm")).unwrap();

    let opened = pairing::open_pairing(&w.x.hpke_sk, &qr.m, &qr.s, &message).unwrap();
    assert_eq!(opened.entry, written.bytes);
    let me = NewDevice { id: w.x.id, p256: w.x.p256, hpke_public: w.x.hpke_pk, hpke_secret: w.x.hpke_sk };
    let secrets = pairing::check_join_entry(&opened.entry, &me).unwrap();
    assert_eq!(secrets.new_secret, secret("4w"));
    pairing::entry_in_log(&opened.entry, st.entries, &written.entry.hash()).unwrap();

    // The message opens for the device on the screen alone.
    assert!(pairing::open_pairing(&w.b.hpke_sk, &qr.m, &qr.s, &message).is_err());
}
