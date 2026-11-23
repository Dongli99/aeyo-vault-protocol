//! §4.1, §6.2, §7: the device id, the mailbox id and the vault id are derived from keys, and nothing the entry or the QR
//! code carries can say otherwise. Each test names the way it goes red when its rule is taken out of the crate.

mod common;

use aeyo_vault::{
    Error,
    entry::Kind,
    ids,
    log::{self, Invalid, Party, Reject, State, StopReason},
    pairing::{self, NewDevice, Offer},
    vectors as tools,
};
use common::{
    Script,
    vecgen_log::{Who, build_any, spec, world},
};

fn none(_: &[u8; 32]) -> bool {
    false
}

/// §6.4, "Its keys": a genesis's vault id is the one the R it sets derives. Red without `Invalid::VaultIdNotDerived`'s
/// check in `log::invalid_entry`.
#[test]
fn a_genesis_whose_vault_id_is_not_its_rs_is_refused() {
    let w = world();
    let mut genesis = spec(Kind::Genesis, Who::Code(&w.code1), "1");
    genesis.new_code = Some(&w.code1);
    genesis.added = Some(&w.a);
    genesis.name = b"Ada".to_vec();

    // The control: the vault the code derives takes it.
    let own = State::new_vault(&w.code1);
    assert_eq!(own.vault_id(), &ids::vault_id(w.code1.r_public()));
    assert!(log::genesis_verdict(&build_any(&own, &genesis).encode(), &Party::Code, &none).is_ok());

    // Any other id is refused, at `POST /vaults` and by a member folding the log.
    let other = [0x77u8; 16];
    assert_ne!(&other, own.vault_id());
    let forged = build_any(&tools::empty_state(other), &genesis).encode();
    assert_eq!(
        log::genesis_verdict(&forged, &Party::Code, &none).unwrap_err(),
        Reject::Invalid(Invalid::VaultIdNotDerived)
    );
    let stop = State::fold(other, &[forged.as_slice()], &log::Anchor::Code(&w.code1)).unwrap_err();
    assert_eq!((stop.at, stop.reason), (0, StopReason::Broken(Reject::Invalid(Invalid::VaultIdNotDerived))));
}

/// §6.4, "Its authority": the added device's id and key were never listed. A key listed before gives an id listed before,
/// so this one refusal is the rule for both. Red without the `listed_ids` check in `log::forbidden`.
#[test]
fn an_entry_adding_a_p256_key_already_listed_is_refused() {
    let w = world();
    let st = &w.chain.states[4]; // A was removed at index 3 and stays listed.
    let mut readd = spec(Kind::Change, Who::Device(&w.b), "5x");
    readd.previous = Some(common::vecgen_log::secret("4"));
    let mut again = w.x.clone();
    again.p256 = w.a.p256;
    again.id = ids::device_id(&again.p256);
    assert_eq!(again.id, w.a.id);
    readd.added = Some(&again);
    readd.name = b"again".to_vec();
    let bytes = build_any(st, &readd).encode();
    let got = log::service_verdict(st, &bytes, &Party::Device(w.b.id), &none).unwrap_err();
    assert_eq!(got, Reject::Forbidden(log::Forbidden::AddedIdListed));
}

/// §13.3: a lookup's pairs strictly ascend by `d` then `n`. Red without `wire::check_ascending` in both directions.
#[test]
fn a_lookup_out_of_order_is_refused_by_the_encoder_and_the_parser() {
    use aeyo_vault::wire;
    let ok = [([1u8; 16], 5u64), ([1; 16], 6), ([2; 16], 1)];
    let body = wire::encode_lookup(&ok).unwrap();
    assert_eq!(wire::parse_lookup(&body).unwrap(), ok);
    let descending = [([2u8; 16], 1u64), ([1; 16], 9)];
    assert_eq!(wire::encode_lookup(&descending), Err(Error::WireLookupOrder));
    // The same pairs as the bytes a client that skipped the encoder would send.
    let raw =
        [vec![2], [2u8; 16].to_vec(), 1u64.to_be_bytes().to_vec(), [1u8; 16].to_vec(), 9u64.to_be_bytes().to_vec()]
            .concat();
    assert_eq!(wire::parse_lookup(&raw), Err(Error::WireLookupOrder));
}

/// §7: a payload of 154 bytes, which the QR code carried before the device id and `m` left it, is no payload now: its
/// name field would be 56 bytes, and its 225 characters are over the 182 a code may show. Red if the crate accepts
/// the old size again (`QR_MAX`, `QR_NAME_MAX`).
#[test]
fn an_old_154_byte_qr_payload_is_refused() {
    let w = world();
    let device = NewDevice::restore(&w.x.p256, &w.x.hpke_sk).unwrap();
    let offer = Offer::draw(&mut Script::one(&[3u8; 32]));
    let good = pairing::encode_qr(&device, &offer, "Xavi’s phone").unwrap();
    assert!(good.len() <= 122);
    // The new header, so every field parses, then the old name field's 56 bytes (16 for the id and `m` each, 24 name).
    let mut old = good[..98].to_vec();
    old.extend_from_slice(&[b'n'; 56]);
    assert_eq!(old.len(), 154);
    assert_eq!(pairing::parse_qr(&old).map(|_| ()), Err(Error::NameLength));
    let text = format!("{}{}", pairing::QR_PREFIX, aeyo_vault::b64::encode(&old));
    assert_eq!(text.len(), 225);
    assert_eq!(pairing::parse_qr_text(&text).map(|_| ()), Err(Error::QrTextTooLong));
}

/// §4.1, §7: the member derives the id from the QR code's key after decompressing it, which is the id the device derives
/// from its own key; hashing the 33 compressed bytes gives another. Red if `parse_qr` hashes the compressed form.
#[test]
fn the_id_a_member_derives_from_the_qr_is_the_id_the_device_derives() {
    let w = world();
    for d in [&w.x, &w.a, &w.b] {
        let device = NewDevice::restore(&d.p256, &d.hpke_sk).unwrap();
        let offer = Offer::draw(&mut Script::one(&[3u8; 32]));
        let qr = pairing::parse_qr_text(&pairing::qr_text(&device, &offer, "phone").unwrap()).unwrap();
        assert_eq!(qr.device_id(), device.id());
        assert_eq!(qr.mailbox(), device.mailbox());
        assert_eq!(qr.p256(), device.p256());
        // And the compressed form is not what is hashed.
        let compressed = aeyo_vault::keys::compress_p256(device.p256()).unwrap();
        let of_compressed = aeyo_vault::envelope::hash(&[b"aeyo-vault/1 device id".as_slice(), &compressed].concat());
        assert_ne!(of_compressed[..16], device.id()[..]);
    }
}
