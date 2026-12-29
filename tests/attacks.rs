//! The service as an attacker (§2.3's threat model: it serves any bytes it likes, but cannot sign as a member or read
//! what is sealed to a key it does not hold). Each test builds the log the service would serve, and a device that holds
//! an anchor refuses it.

mod common;

use aeyo_vault::{
    entry::Kind,
    log::{Anchor, Party, State, StopReason},
    pairing::{self, NewDevice, Offer},
    recovery::Code,
    vectors as tools,
    writer::{self, Added},
};
use common::{
    Script,
    vecgen::{seed, sign_raw},
    vecgen_log::{Chain, Who, code, secret, spec, world},
};

/// The entry member A writes and signs that adds `x`, on the state `st`.
fn pairing_entry(w: &common::vecgen_log::World, st: &State, x: &NewDevice) -> writer::Written {
    let offer = Offer::draw(&mut Script::one(&seed::<32>("attack s")));
    let qr = pairing::parse_qr(&pairing::encode_qr(x, &offer, "Xavi’s phone").unwrap()).unwrap();
    let prev = aeyo_vault::derive::GenerationKeys::from_secret(st.vault_id(), st.generation(), &secret("3"));
    let plan = tools::change(Party::Device(w.a.id), &prev).adding(Added::from_qr(&qr));
    let mut rng = Script::new([
        secret("4w").to_vec(),
        seed::<32>("attack slot code").to_vec(),
        seed::<32>("attack slot a").to_vec(),
        seed::<32>("attack slot b").to_vec(),
        seed::<32>("attack slot c").to_vec(),
        seed::<32>("attack slot x").to_vec(),
    ]);
    let draft = writer::write(st, &plan, &mut rng).unwrap();
    let signature = sign_raw(&w.a.sk, &draft.message());
    draft.finish_device(&signature).unwrap()
}

/// A log the service builds: a genesis under an R it made, which names the vault that R derives (§6.2) and no other,
/// adding the joiner's own keys, then a change by the joiner's device that adds a device the service holds.
fn service_log(x: &common::vecgen_log::Dev) -> Chain {
    let (r_prime, service_device) = (code("attack service R"), common::vecgen_log::dev("attack service device"));
    let mut log = Chain::new(&r_prime);
    let mut genesis = spec(Kind::Genesis, Who::Code(&r_prime), "svc 1");
    genesis.new_code = Some(&r_prime);
    genesis.added = Some(x);
    genesis.name = b"the joiner, as the service tells it".to_vec();
    log.push(&genesis);
    let mut change = spec(Kind::Change, Who::Device(x), "svc 2");
    change.previous = Some(secret("svc 1"));
    change.added = Some(&service_device);
    change.name = b"service".to_vec();
    log.push(&change);
    log
}

/// A service-built log under the real pairing entry: the service serves the real entry on top of its own log. The
/// joiner's next entry would wrap the generation secret to the service's members; the join refuses before that.
#[test]
fn a_log_the_service_built_under_the_real_pairing_entry_is_refused() {
    let w = world();
    let st = &w.chain.states[3];
    let x = NewDevice::restore(&w.x.p256, &w.x.hpke_sk).unwrap();
    let real = pairing_entry(&w, st, &x);
    let svc = service_log(&w.x);
    // The real entry is at index 3, so the service pads its log to that index with a third entry of its own.
    let mut padded = svc;
    let mut third = spec(Kind::Change, Who::Device(&w.x), "svc 3");
    third.previous = Some(secret("svc 2"));
    padded.push(&third);
    assert_eq!(padded.state().entries(), 3, "the service's log is as long as the real log before the entry");
    let log: Vec<&[u8]> = padded.bytes.iter().map(Vec::as_slice).chain([real.bytes.as_slice()]).collect();
    let got = pairing::join(&log, &real.bytes, &x).unwrap_err();
    assert_eq!(
        got.name(),
        "Log(Broken(Invalid(VaultMismatch)))",
        "the service's genesis names the vault its own R derives, and the real entry's vault is another"
    );
}

/// The control: the honest log joins, and the joiner's state is the writer's own.
#[test]
fn the_honest_log_joins() {
    let w = world();
    let st = &w.chain.states[3];
    let x = NewDevice::restore(&w.x.p256, &w.x.hpke_sk).unwrap();
    let real = pairing_entry(&w, st, &x);
    let log: Vec<&[u8]> = w.chain.bytes[..3].iter().map(Vec::as_slice).chain([real.bytes.as_slice()]).collect();
    let joined = pairing::join(&log, &real.bytes, &x).unwrap();
    assert_eq!(joined.state, real.state);
    assert_eq!(joined.secrets.new_keys().secret(), &secret("4w"));
}

/// A fake vault served to a recovering code. The service builds a vault with an R of its own and a code slot
/// sealed to the person's real RH (which the log has made public); every entry is well formed, and the fold refuses it
/// because the last R it installs is not the code's.
#[test]
fn a_fake_vault_served_to_a_recovering_code_is_refused() {
    let w = world();
    let person = Code::parse("00000-00000-00000-00000-00001").unwrap().derive();
    let fake = service_log(&w.x);
    let slices: Vec<&[u8]> = fake.bytes.iter().map(Vec::as_slice).collect();
    let stop = State::fold(*fake.state().vault_id(), &slices, &Anchor::Code(&person)).unwrap_err();
    assert_eq!(stop.reason, StopReason::Unanchored);
    // The same fold of the person's own vault holds the anchor.
    let own: Vec<&[u8]> = w.chain.bytes[..4].iter().map(Vec::as_slice).collect();
    let anchor = Anchor::Code(&w.code1);
    assert!(State::fold(w.vault_id, &own, &anchor).is_ok());
}

/// A device's own head is an anchor too: a restart folds the log it persisted from the hash of the last entry it
/// applied, and a log that has forked from it is refused.
#[test]
fn a_restart_trusts_the_log_only_from_the_head_it_applied() {
    let w = world();
    let by = &w.chain.bytes;
    let head = Anchor::Entry { index: 2, hash: aeyo_vault::envelope::hash(&by[2]) };
    let honest: Vec<&[u8]> = by[..4].iter().map(Vec::as_slice).collect();
    assert_eq!(State::fold(w.vault_id, &honest, &head).unwrap().entries(), 4);
    // A fork of the real log at index 2: B adds the device X instead of C.
    let mut fork = spec(Kind::Change, Who::Device(&w.b), "fork 3");
    fork.previous = Some(secret("2"));
    fork.added = Some(&w.x);
    fork.name = b"fork".to_vec();
    let fork2 = common::vecgen_log::build(&w.chain.states[2], &fork).encode();
    let forked: Vec<&[u8]> = vec![&by[0], &by[1], &fork2];
    assert_eq!(State::fold(w.vault_id, &forked, &head).unwrap_err().reason, StopReason::Unanchored);
}
