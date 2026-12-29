//! Runs the vectors for the log, slots, pairing and requests (`entry`, `log`, `log-service`, `log-member`, `slot`,
//! `pairing`, `request`, `encoding`). Like `vectors.rs`, this file reads them as data, the way a second implementation
//! would, and does not call the generator.

mod common;

use aeyo_vault::entry::Version;
use aeyo_vault::{
    Error, b64,
    derive::GenerationKeys,
    eddsa,
    entry::{Actor, AddedDevice, Entry, Head, Kind},
    envelope::hash,
    log::{self, Anchor, Party, State},
    pairing, request, rules,
    slot::Reader,
    vectors::{self as tools, Recipient},
};
use common::*;
use serde_json::{Value, json};

fn vectors(file: &str, kind: &str) -> Vec<Value> {
    let f = load(file);
    assert_eq!(f["kind"], kind, "{file}");
    assert!(f["about"].as_str().is_some_and(|a| !a.is_empty()));
    let v = f["vectors"].as_array().unwrap().clone();
    assert!(!v.is_empty());
    v
}

fn opt_hex<const N: usize>(v: &Value, key: &str) -> Option<[u8; N]> {
    v[key].as_str().map(unhex_n)
}

fn opt_bytes(v: &Value, key: &str) -> Option<Vec<u8>> {
    v[key].as_str().map(unhex)
}

/// The P-256 generator, SEC1 uncompressed: a valid key where a vector gives none.
const GENERATOR: [u8; 65] = {
    let mut k = [0u8; 65];
    k[0] = 4;
    // x = 6b17d1f2 e12c4247 f8bce6e5 63a440f2 77037d81 2deb33a0 f4a13945 d898c296
    // y = 4fe342e2 fe1a7f9b 8ee7eb4a 7c0f9e16 2bce3357 6b315ece cbb64068 37bf51f5
    let x = [
        0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2, 0x77, 0x03,
        0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
    ];
    let y = [
        0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce,
        0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
    ];
    let mut i = 0;
    while i < 32 {
        k[1 + i] = x[i];
        k[33 + i] = y[i];
        i += 1;
    }
    k
};

fn party_of(v: &Value) -> Party {
    match &v["device"] {
        Value::String(id) => Party::Device(unhex_n(id)),
        _ => {
            assert_eq!(v, "code");
            Party::Code
        }
    }
}

/// The state of a log in `log.json` after its first `applied` entries, built by the service's own steps.
fn state_at(log_name: &str, applied: usize) -> State {
    let logs = vectors("log.json", "log");
    let l = logs.iter().find(|l| s(l, "name").starts_with(log_name)).expect("a log of that name");
    let mut st = tools::empty_state(unhex_n(s(l, "vault_id")));
    for bytes in l["entries"].as_array().unwrap().iter().take(applied) {
        let bytes = unhex(bytes.as_str().unwrap());
        let (entry, _) =
            log::service_verdict(&st, &bytes, &actor_party(&bytes), &|_| false).expect("the log's own entries");
        st = tools::apply(&st, &entry, &bytes);
    }
    st
}

fn actor_party(bytes: &[u8]) -> Party {
    match Entry::parse(bytes).unwrap().head.actor {
        Actor::Device(id) => Party::Device(id),
        Actor::Code => Party::Code,
    }
}

fn reject_of(r: &log::Reject) -> Value {
    json!({ "status": r.status(), "reason": r.reason() })
}

// ---- entry.json ---------------------------------------------------------------------------------------------------

#[test]
fn entry() {
    for v in vectors("entry.json", "entry") {
        let name = s(&v, "name");
        let vault_id: [u8; 16] = unhex_n(s(&v, "vault_id"));
        let kind = match v["kind"].as_u64().unwrap() {
            1 => Kind::Genesis,
            2 => Kind::Change,
            _ => Kind::Erase,
        };
        let added = v["added"].is_object().then(|| {
            let device = AddedDevice::new(unhex_n(s(&v["added"], "p256")), unhex_n(s(&v["added"], "hpke")));
            // The entry does not carry the id; the vector gives the one the key derives.
            assert_eq!(hex(device.id()), s(&v["added"], "id"), "{name}");
            device
        });
        let secret: [u8; 32] = unhex_n(s(&v, "new_secret"));
        let new_generation = v["new_generation"].as_u64().unwrap() as u32;
        let keys = aeyo_vault::derive::GenerationKeys::from_secret(&vault_id, new_generation, &secret);
        let head = Head {
            version: Version::One,
            kind,
            vault_id,
            index: v["index"].as_u64().unwrap(),
            prev: unhex_n(s(&v, "prev")),
            generation: v["generation"].as_u64().unwrap() as u32,
            actor: match &v["actor"]["device"] {
                Value::String(id) => Actor::Device(unhex_n(id)),
                _ => Actor::Code,
            },
            new_code_sign: unhex_n(s(&v, "new_code_sign")),
            new_code_hpke: unhex_n(s(&v, "new_code_hpke")),
            commitment: unhex_n(s(&v, "commitment")),
            added,
            removed: v["removed"].as_array().unwrap().iter().map(|r| unhex_n(r.as_str().unwrap())).collect(),
        };
        assert_eq!(head.new_generation(), new_generation, "{name}");
        assert_eq!(hex(&head.encode()), s(&v, "head"), "{name}");
        if kind != Kind::Erase {
            assert_eq!(hex(keys.commit()), s(&v, "commitment"), "{name}: the commitment");
        }

        let mut given: Vec<(Recipient, Vec<u8>)> = v["recipients"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (Recipient { label: unhex_n(s(r, "label")), pk: unhex_n(s(r, "pk")) }, unhex(s(r, "ikm_e"))))
            .collect();
        let recipients: Vec<Recipient> = given.iter().map(|(r, _)| *r).collect();
        given.sort_by_key(|(r, _)| r.label);
        let mut rng = Script::new(given.into_iter().map(|(_, ikm)| ikm));
        let mut e = Entry {
            head,
            slots: vec![],
            previous_secret: None,
            previous_upper_secret: None,
            name: None,
            code_proof: None,
            signature: unhex_n(s(&v, "signature")),
        };
        if kind != Kind::Erase {
            e.slots = tools::seal_slots(
                &vault_id,
                e.head.index,
                new_generation,
                &e.head.encode(),
                &secret,
                &recipients,
                &mut rng,
            )
            .unwrap();
            rng.assert_drained();
        }
        let slots_json: Vec<Value> = e
            .slots
            .iter()
            .map(|sl| json!({ "label": hex(&sl.label), "enc": hex(&sl.enc), "ciphertext": hex(&sl.ciphertext) }))
            .collect();
        assert_eq!(Value::Array(slots_json), v["slots"], "{name}: slots");
        assert_eq!(hex(&e.through_slots()), s(&v, "previous_secret_aad"), "{name}");
        if let Some(prev) = opt_hex::<32>(&v, "previous_secret") {
            e.previous_secret = Some(tools::seal_previous_secret(keys.log_root(), &e.through_slots(), &prev));
        }
        assert_eq!(e.previous_secret.map(|p| hex(&p)).as_deref(), v["previous_secret_sealed"].as_str(), "{name}");
        assert_eq!(hex(&e.through_previous_secret()), s(&v, "name_aad"), "{name}");
        if let Some(device_name) = opt_bytes(&v, "device_name") {
            e.name = Some(tools::seal_name(keys.log_root(), &e.through_previous_secret(), &device_name).unwrap());
        }
        assert_eq!(e.name.map(|p| hex(&p)).as_deref(), v["name_sealed"].as_str(), "{name}");
        if let Some(seed) = opt_hex::<32>(&v, "code_proof_seed") {
            assert_eq!(hex(&e.proof_message()), s(&v, "proof_message"), "{name}");
            e.code_proof = Some(eddsa::sign(&seed, &e.proof_message()));
            assert_eq!(e.code_proof.map(|p| hex(&p)).as_deref(), v["code_proof"].as_str(), "{name}");
            assert!(eddsa::verify(&e.head.new_code_sign, &e.proof_message(), &e.code_proof.unwrap()).is_ok(), "{name}");
        } else {
            assert!(v["code_proof"].is_null(), "{name}");
        }
        assert_eq!(hex(&e.signed_message()), s(&v, "signed_message"), "{name}");
        match (&v["signer"]["p256_public"], &v["signer"]["r"]) {
            (Value::String(pk), _) => {
                aeyo_vault::ecdsa::verify_p256_low_s(&unhex_n(pk), &e.signed_message(), &e.signature).unwrap()
            }
            (_, Value::String(r)) => eddsa::verify(&unhex_n(r), &e.signed_message(), &e.signature).unwrap(),
            _ => panic!("{name}: no signer"),
        }
        assert_eq!(hex(&e.encode()), s(&v, "entry"), "{name}");
        assert_eq!(hex(&e.hash()), s(&v, "entry_hash"), "{name}");
        assert_eq!(hex(&hash(&e.encode())), s(&v, "entry_hash"), "{name}");
        assert_eq!(Entry::parse(&e.encode()).unwrap(), e, "{name}: parse and encode are inverse");
    }
}

// ---- log.json -----------------------------------------------------------------------------------------------------

#[test]
fn log() {
    for v in vectors("log.json", "log") {
        let name = s(&v, "name");
        let vault_id: [u8; 16] = unhex_n(s(&v, "vault_id"));
        let entries: Vec<Vec<u8>> =
            v["entries"].as_array().unwrap().iter().map(|e| unhex(e.as_str().unwrap())).collect();
        let slices: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
        let anchor = slices.last().map(|last| Anchor::Entry { index: slices.len() as u64 - 1, hash: hash(last) });
        let folded = match &anchor {
            Some(anchor) => State::fold(vault_id, &slices, anchor),
            None => tools::fold_unanchored(vault_id, &slices),
        };
        if v["stop"].is_object() {
            let stop = folded.unwrap_err();
            assert_eq!(v["stop"]["at"].as_u64().unwrap() as usize, stop.at, "{name}");
            assert_eq!(s(&v["stop"], "reason"), format!("{:?}", stop.reason), "{name}");
            continue;
        }
        let folded = folded.unwrap();
        if let Some(states) = v["states"].as_array() {
            let mut st = tools::empty_state(vault_id);
            for (i, bytes) in entries.iter().enumerate() {
                let (entry, _) = log::service_verdict(&st, bytes, &actor_party(bytes), &|_| false).unwrap();
                st = tools::apply(&st, &entry, bytes);
                assert_eq!(state_json(&st), states[i], "{name}: state after entry {i}");
            }
            assert_eq!(st, folded, "{name}: the fold is the steps");
        }
        if v["final_state"].is_object() {
            assert_eq!(state_json(&folded), v["final_state"], "{name}");
        }
    }
}

// ---- log-service.json ---------------------------------------------------------------------------------------------

#[test]
fn log_service() {
    for v in vectors("log-service.json", "log-service") {
        let name = s(&v, "name");
        let st = state_at(s(&v, "log"), v["applied"].as_u64().unwrap() as usize);
        let held: Vec<[u8; 32]> = v["held"].as_array().unwrap().iter().map(|k| unhex_n(k.as_str().unwrap())).collect();
        let got = log::service_verdict(&st, &unhex(s(&v, "entry")), &party_of(&v["party"]), &|k| held.contains(k));
        match (&v["verdict"], got) {
            (Value::String(a), Ok(_)) => assert_eq!(a, "append", "{name}"),
            (want, Err(r)) => assert_eq!(*want, reject_of(&r), "{name}"),
            (want, Ok(_)) => panic!("{name}: expected {want}, got an append"),
        }
    }
}

// ---- log-member.json ----------------------------------------------------------------------------------------------

fn outcome_of(o: &log::Outcome) -> Value {
    match o {
        log::Outcome::Apply { secrets: Some(sec), .. } => json!({ "apply": {
            "new_secret": hex(sec.new_keys().secret()), "previous_secret": sec.previous_keys().map(|p| hex(p.secret())),
            "name": sec.name().map(hex),
        } }),
        log::Outcome::Apply { secrets: None, .. } => json!({ "apply": null }),
        log::Outcome::Broken(log::Broken::Rejected(r)) => json!({ "broken": { "rejected": reject_of(r) } }),
        log::Outcome::Broken(log::Broken::Secret(e)) => json!({ "broken": { "secret": format!("{e:?}") } }),
        log::Outcome::Unknown => json!("unknown"),
    }
}

#[test]
fn log_member() {
    for v in vectors("log-member.json", "log-member") {
        let name = s(&v, "name");
        let st = state_at(s(&v, "log"), v["applied"].as_u64().unwrap() as usize);
        let bytes = unhex(s(&v, "entry"));
        match s(&v, "op") {
            "member" => {
                let r = &v["reader"];
                let held = opt_hex::<32>(r, "held").map(|h| GenerationKeys::from_secret(&[0; 16], 0, &h));
                let reader = Reader::from_fields(unhex_n(s(r, "label")), unhex_n(s(r, "hpke_secret")), held);
                assert_eq!(outcome_of(&log::member_verdict(&st, &bytes, &reader)), v["outcome"], "{name}");
            }
            "removal" => {
                let got = match log::check_removal(&st, &bytes, &unhex_n(s(&v, "own_id"))) {
                    Ok(()) => json!("verified"),
                    Err(log::RemovalRefusal::NotRemoved) => json!({ "refuse": "NotRemoved" }),
                    Err(log::RemovalRefusal::Unknown) => json!({ "refuse": "Unknown" }),
                    Err(log::RemovalRefusal::Rejected(r)) => json!({ "refuse": { "rejected": reject_of(&r) } }),
                };
                assert_eq!(got, v["result"], "{name}");
            }
            other => panic!("{name}: op {other}"),
        }
    }
}

// ---- slot.json ----------------------------------------------------------------------------------------------------

#[test]
fn slot() {
    for v in vectors("slot.json", "slot") {
        let name = s(&v, "name");
        match s(&v, "op") {
            "seal_slots" => {
                let mut given: Vec<(Recipient, Vec<u8>)> = v["recipients"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| {
                        (Recipient { label: unhex_n(s(r, "label")), pk: unhex_n(s(r, "pk")) }, unhex(s(r, "ikm_e")))
                    })
                    .collect();
                let recipients: Vec<Recipient> = given.iter().map(|(r, _)| *r).collect();
                given.sort_by_key(|(r, _)| r.label);
                let got = tools::seal_slots(
                    &unhex_n(s(&v, "vault_id")),
                    v["index"].as_u64().unwrap(),
                    v["new_generation"].as_u64().unwrap() as u32,
                    &unhex(s(&v, "head")),
                    &unhex_n(s(&v, "secret")),
                    &recipients,
                    &mut Script::new(given.into_iter().map(|(_, ikm)| ikm)),
                );
                match got {
                    Ok(slots) => {
                        let list: Vec<Value> = slots
                            .iter()
                            .map(|x| json!({ "label": hex(&x.label), "enc": hex(&x.enc), "ciphertext": hex(&x.ciphertext) }))
                            .collect();
                        assert_eq!(v["result"]["slots"], Value::Array(list), "{name}");
                    }
                    Err(e) => assert_eq!(v["result"]["error"], format!("{e:?}"), "{name}"),
                }
            }
            "commits" => {
                let got = tools::commits(
                    &unhex_n(s(&v, "vault_id")),
                    v["generation"].as_u64().unwrap() as u32,
                    &unhex_n(s(&v, "secret")),
                    &unhex_n(s(&v, "commitment")),
                );
                assert_eq!(v["result"], got, "{name}");
            }
            "walk_back" => {
                let changes: Vec<Entry> = v["changes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|c| Entry::parse(&unhex(c.as_str().unwrap())).unwrap())
                    .collect();
                let commitments: Vec<[u8; 32]> =
                    v["commitments"].as_array().unwrap().iter().map(|c| unhex_n(c.as_str().unwrap())).collect();
                let from = GenerationKeys::from_secret(
                    &unhex_n(s(&v, "vault_id")),
                    v["from_generation"].as_u64().unwrap() as u32,
                    &unhex_n(s(&v, "from_secret")),
                );
                match tools::walk_back(&from, &changes, &commitments) {
                    Ok(list) => {
                        let list: Vec<Value> = list
                            .iter()
                            .map(|k| json!({ "generation": k.generation(), "secret": hex(k.secret()) }))
                            .collect();
                        assert_eq!(v["result"]["secrets"], Value::Array(list), "{name}");
                    }
                    Err(e) => assert_eq!(v["result"]["error"], format!("{e:?}"), "{name}"),
                }
            }
            other => panic!("{name}: op {other}"),
        }
    }
}

// ---- pairing.json -------------------------------------------------------------------------------------------------

#[test]
fn pairing() {
    for v in vectors("pairing.json", "pairing") {
        let name = s(&v, "name");
        let result = &v["result"];
        let error_is = |e: Error| assert_eq!(result["error"], format!("{e:?}"), "{name}");
        match s(&v, "op") {
            "qr_encode" => {
                let device_name = String::from_utf8(unhex(s(&v, "device_name"))).unwrap();
                let p256 = aeyo_vault::keys::decompress_p256(&unhex_n(s(&v, "p256_compressed"))).unwrap();
                let me = pairing::NewDevice::from_fields(p256, unhex_n(s(&v, "hpke")), [0; 32]);
                let offer = pairing::Offer::draw(&mut Script::one(&unhex(s(&v, "s"))));
                match pairing::encode_qr(&me, &offer, &device_name) {
                    Ok(b) => assert_eq!(hex(&b), s(result, "payload"), "{name}"),
                    Err(e) => error_is(e),
                }
            }
            "qr_parse" => match pairing::parse_qr(&unhex(s(&v, "payload"))) {
                Ok(q) => {
                    let p = &result["parsed"];
                    assert_eq!(
                        (
                            hex(q.device_id()),
                            hex(q.p256()),
                            hex(q.hpke()),
                            hex(q.s()),
                            hex(q.mailbox()),
                            hex(q.name().as_bytes())
                        ),
                        (
                            s(p, "device_id").into(),
                            s(p, "p256").into(),
                            s(p, "hpke").into(),
                            s(p, "s").into(),
                            s(p, "m").into(),
                            s(p, "device_name").into()
                        ),
                        "{name}"
                    );
                }
                Err(e) => error_is(e),
            },
            "seal_pairing" => {
                // The vector gives the three things the scanned code decides; the rest of the code is no input.
                let me = pairing::NewDevice::from_fields(GENERATOR, unhex_n(s(&v, "pk_r")), [0; 32]);
                let offer = pairing::Offer::draw(&mut Script::one(&unhex(s(&v, "s"))));
                let qr = pairing::parse_qr(&pairing::encode_qr(&me, &offer, "x").unwrap()).unwrap();
                match pairing::seal_pairing(
                    &qr,
                    &unhex(s(&v, "entry")),
                    &unhex(s(&v, "member_name")),
                    &mut Script::one(&unhex_n::<32>(s(&v, "ikm_e"))),
                ) {
                    Ok(msg) if result["message"].is_string() => {
                        assert_eq!(hex(&msg), s(result, "message"), "{name}");
                        assert_eq!(hex(&pairing::pairing_info(&unhex_n(s(&v, "m")))), s(&v, "info"), "{name}");
                        assert_eq!(hex(&aeyo_vault::ids::mailbox_id(&unhex_n(s(&v, "pk_r")))), s(&v, "m"), "{name}");
                    }
                    Ok(msg) => {
                        assert_eq!(msg.len() as u64, result["length"].as_u64().unwrap(), "{name}");
                        assert_eq!(hex(&hash(&msg)), s(result, "sha256"), "{name}");
                    }
                    Err(e) => error_is(e),
                }
            }
            "open_pairing" => {
                let me = pairing::NewDevice::restore(&GENERATOR, &unhex_n(s(&v, "sk_r"))).unwrap();
                let offer = pairing::Offer::draw(&mut Script::one(&unhex(s(&v, "s"))));
                match pairing::open_pairing(&me, &offer, &unhex(s(&v, "message"))) {
                    Ok(o) => {
                        assert_eq!(hex(&o.entry), s(result, "entry"), "{name}");
                        assert_eq!(hex(&o.member_name), s(result, "member_name"), "{name}");
                    }
                    Err(e) => error_is(e),
                }
            }
            "pairing_check" => {
                let c = pairing::check(&unhex_n(s(&v, "s")), &unhex(s(&v, "entry")));
                assert_eq!(c.to_string(), s(result, "check"), "{name}");
            }
            other => panic!("{name}: op {other}"),
        }
    }
}

// ---- anchor.json --------------------------------------------------------------------------------------------------

fn stop_json(stop: &log::FoldStop) -> Value {
    json!({ "stop": { "at": stop.at, "reason": format!("{:?}", stop.reason) } })
}

#[test]
fn anchor() {
    for v in vectors("anchor.json", "anchor") {
        let name = s(&v, "name");
        let entries: Vec<Vec<u8>> =
            v["entries"].as_array().into_iter().flatten().map(|e| unhex(e.as_str().unwrap())).collect();
        match s(&v, "op") {
            "fold" => {
                let slices: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
                let vault_id: [u8; 16] = unhex_n(s(&v, "vault_id"));
                let got = match (&v["anchor"]["entry"], &v["anchor"]["code"]) {
                    (a, _) if a.is_object() => State::fold(
                        vault_id,
                        &slices,
                        &Anchor::Entry { index: a["index"].as_u64().unwrap(), hash: unhex_n(s(a, "hash")) },
                    ),
                    (_, Value::String(code)) => {
                        let derived = aeyo_vault::recovery::Code::parse(code).unwrap().derive();
                        State::fold(vault_id, &slices, &Anchor::Code(&derived))
                    }
                    _ => panic!("{name}: no anchor"),
                };
                match got {
                    Ok(state) => assert_eq!(v["result"]["state"], state_json(&state), "{name}"),
                    Err(stop) => assert_eq!(v["result"], stop_json(&stop), "{name}"),
                }
            }
            "join" => {
                let m = &v["me"];
                let p256: [u8; 65] = unhex_n(s(m, "p256"));
                let me = pairing::NewDevice::restore(&p256, &unhex_n(s(m, "hpke_secret"))).unwrap();
                let log: Vec<Vec<u8>> =
                    v["log"].as_array().unwrap().iter().map(|e| unhex(e.as_str().unwrap())).collect();
                let slices: Vec<&[u8]> = log.iter().map(Vec::as_slice).collect();
                match pairing::join(&slices, &unhex(s(&v, "entry")), &me) {
                    Ok(j) => {
                        let got = &v["result"]["joined"];
                        assert_eq!(got["state"], state_json(&j.state), "{name}");
                        assert_eq!(s(got, "new_secret"), hex(j.secrets.new_keys().secret()), "{name}");
                        assert_eq!(
                            got["previous_secret"].as_str().map(str::to_string),
                            j.secrets.previous_keys().map(|k| hex(k.secret())),
                            "{name}"
                        );
                        assert_eq!(got["name"].as_str().map(str::to_string), j.secrets.name().map(hex), "{name}");
                    }
                    Err(e) => assert_eq!(v["result"]["refuse"], e.name(), "{name}"),
                }
            }
            other => panic!("{name}: op {other}"),
        }
    }
}

// ---- sealed-parts.json --------------------------------------------------------------------------------------------

#[test]
fn sealed_parts() {
    for v in vectors("sealed-parts.json", "sealed-parts") {
        let name = s(&v, "name");
        let key = tools::expand32(&unhex_n(s(&v, "log_root")), s(&v, "key_label").as_bytes());
        match aeyo_vault::aead::open(&key, &aeyo_vault::aead::ZERO_NONCE, &unhex(s(&v, "aad")), &unhex(s(&v, "sealed")))
        {
            Ok(plain) => assert_eq!(hex(&plain), s(&v["result"], "plaintext"), "{name}"),
            Err(e) => assert_eq!(v["result"]["error"], format!("{e:?}"), "{name}"),
        }
    }
}

// ---- request.json, encoding.json ----------------------------------------------------------------------------------

#[test]
fn request() {
    for v in vectors("request.json", "request") {
        let name = s(&v, "name");
        match s(&v, "op") {
            "verify" => {
                let authoriser = match v["authoriser"].as_u64().unwrap() {
                    1 => request::Authoriser::Device,
                    _ => request::Authoriser::Code,
                };
                let vault_id: [u8; 16] = unhex_n(s(&v, "vault_id"));
                let device_id: [u8; 16] = unhex_n(s(&v, "device_id"));
                let body = unhex(s(&v, "body"));
                let (method, target) = (s(&v, "method"), s(&v, "target"));
                let signed = request::signed_bytes(method, target, &vault_id, authoriser, &device_id, &body).unwrap();
                assert_eq!(hex(&signed), s(&v, "signed_bytes"), "{name}");
                let auth = request::Auth { authoriser, device_id, signature: unhex_n(s(&v, "signature")) };
                assert_eq!(auth.encode(), s(&v, "aeyo_auth"), "{name}");
                assert_eq!(request::Auth::parse(&auth.encode()).unwrap(), auth, "{name}");
                let key = match (&v["key"]["p256"], &v["key"]["r"]) {
                    (Value::String(k), _) => request::VerifyKey::Device(unhex_n(k)),
                    (_, Value::String(k)) => request::VerifyKey::Code(unhex_n(k)),
                    _ => panic!("{name}: no key"),
                };
                match request::verify(&auth, method, target, &vault_id, &body, &key) {
                    Ok(()) => assert_eq!(v["result"], "ok", "{name}"),
                    Err(e) => assert_eq!(v["result"]["error"], format!("{e:?}"), "{name}"),
                }
            }
            "genesis_signer" => {
                let (vault, key) = request::genesis_signer(&unhex(s(&v, "entry"))).unwrap();
                assert_eq!(hex(&vault), s(&v, "vault_id"), "{name}");
                match key {
                    request::VerifyKey::Code(r) => assert_eq!(hex(&r), s(&v, "r"), "{name}"),
                    other => panic!("{name}: {other:?}"),
                }
            }
            "auth_parse" => match request::Auth::parse(s(&v, "text")) {
                Ok(a) => {
                    let p = &v["result"]["parsed"];
                    assert_eq!(
                        (a.authoriser.code() as u64, hex(&a.device_id), hex(&a.signature)),
                        (
                            p["authoriser"].as_u64().unwrap(),
                            s(p, "device_id").to_string(),
                            s(p, "signature").to_string()
                        ),
                        "{name}"
                    );
                }
                Err(e) => assert_eq!(v["result"]["error"], format!("{e:?}"), "{name}"),
            },
            other => panic!("{name}: op {other}"),
        }
    }
}

#[test]
fn encoding() {
    for v in vectors("encoding.json", "encoding") {
        let name = s(&v, "name");
        let text = s(&v, "text");
        match s(&v, "op") {
            "base64url" => {
                let got = match v["bytes"].as_u64().unwrap() {
                    16 => b64::decode_exact::<16>(text).map(|b| hex(&b)),
                    32 => b64::decode_exact::<32>(text).map(|b| hex(&b)),
                    n => panic!("{name}: {n} bytes"),
                };
                match got {
                    Ok(h) => {
                        assert_eq!(h, s(&v["result"], "bytes"), "{name}");
                        assert_eq!(b64::encode(&unhex(&h)), text, "{name}: one text per byte string");
                    }
                    Err(e) => assert_eq!(v["result"]["error"], format!("{e:?}"), "{name}"),
                }
            }
            "decimal" => match request::decimal_param(text) {
                Ok(n) => assert_eq!(s(&v["result"], "value"), n.to_string(), "{name}"),
                Err(e) => assert_eq!(v["result"]["error"], format!("{e:?}"), "{name}"),
            },
            other => panic!("{name}: op {other}"),
        }
    }
}

// ---- rules.json ---------------------------------------------------------------------------------------------------

#[test]
fn rules_vectors() {
    for v in vectors("rules.json", "rules") {
        let name = s(&v, "name");
        let ids = |key: &str| -> Vec<[u8; 16]> {
            v[key].as_array().unwrap().iter().map(|i| unhex_n(i.as_str().unwrap())).collect()
        };
        match s(&v, "op") {
            "removal_set" => {
                let state = |key: &str| state_at(s(&v, "log"), v[key].as_u64().unwrap() as usize);
                let got = rules::removal_set(&state("shown"), &state("current"), &ids("chosen"));
                assert_eq!(got, ids("result"), "{name}");
            }
            "writer_stops" => {
                let state = state_at(s(&v, "log"), v["current"].as_u64().unwrap() as usize);
                let got = rules::writer_stops(&state, &party_of(&v["writer"]));
                assert_eq!(got, v["result"].as_bool().unwrap(), "{name}");
            }
            "rotation_due" => {
                let got = rules::rotation_due(&Entry::parse(&unhex(s(&v, "entry"))).unwrap());
                assert_eq!(got, v["result"].as_bool().unwrap(), "{name}");
            }
            other => panic!("{name}: op {other}"),
        }
    }
}

// ---- what no vector can hold ---------------------------------------------------------------------------------------

#[test]
fn a_change_at_the_last_generation_has_no_next_one() {
    use common::vecgen_log::{Who, build, resign, secret, spec, world};
    let w = world();
    let st = tools::with_generation(w.chain.states[3].clone(), u32::MAX);
    let mut s = spec(Kind::Change, Who::Device(&w.a), "4x");
    s.previous = Some(secret("3"));
    // Built one generation earlier, then edited: a writer could not build it.
    let mut e = build(&w.chain.states[3], &s);
    e.head.generation = u32::MAX;
    resign(&mut e, &s.actor, None);
    let got = log::service_verdict(&st, &e.encode(), &Party::Device(w.a.id), &|_| false).unwrap_err();
    assert_eq!(got.reason(), "GenerationExhausted");
    assert_eq!(got.status(), 400);
}

#[test]
fn a_method_or_target_longer_than_a_u16_is_refused() {
    let sign = |target: &str| request::signed_bytes("GET", target, &[0; 16], request::Authoriser::Code, &[0; 16], &[]);
    assert!(sign(&"a".repeat(65535)).is_ok());
    assert_eq!(sign(&"a".repeat(65536)).unwrap_err(), Error::RequestFieldTooLong);
    let method = "G".repeat(65536);
    let got = request::signed_bytes(&method, "/v1/time", &[0; 16], request::Authoriser::Code, &[0; 16], &[]);
    assert_eq!(got.unwrap_err(), Error::RequestFieldTooLong);
}
