//! Runs the vectors for the log, slots, pairing and requests (`entry`, `log`, `log-service`, `log-member`, `slot`,
//! `pairing`, `request`, `encoding`). Like `vectors.rs`, this file reads them as data, the way a second implementation
//! would, and does not call the generator.

mod common;

use aeyo_vault::{
    Error, b64, eddsa,
    entry::{self, Actor, AddedDevice, Entry, Head, Kind},
    envelope::hash,
    log::{self, Party, State},
    pairing, request, rules,
    slot::{self, Reader, Recipient},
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
    let mut st = State::new(unhex_n(s(l, "vault_id")));
    for bytes in l["entries"].as_array().unwrap().iter().take(applied) {
        let bytes = unhex(bytes.as_str().unwrap());
        let entry = log::service_verdict(&st, &bytes, &actor_party(&bytes), &|_| false).expect("the log's own entries");
        st = st.apply(&entry, &bytes);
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
        let added = v["added"].is_object().then(|| AddedDevice {
            id: unhex_n(s(&v["added"], "id")),
            p256: unhex_n(s(&v["added"], "p256")),
            hpke: unhex_n(s(&v["added"], "hpke")),
        });
        let secret: [u8; 32] = unhex_n(s(&v, "new_secret"));
        let new_generation = v["new_generation"].as_u64().unwrap() as u32;
        let keys = aeyo_vault::derive::GenerationKeys::derive(&vault_id, new_generation, &secret);
        let head = Head {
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
            assert_eq!(hex(&keys.commit), s(&v, "commitment"), "{name}: the commitment");
        }

        let recipients: Vec<Recipient> = v["recipients"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| Recipient {
                label: unhex_n(s(r, "label")),
                pk: unhex_n(s(r, "pk")),
                ikm_e: unhex_n(s(r, "ikm_e")),
            })
            .collect();
        let mut e = Entry {
            head,
            slots: vec![],
            previous_secret: None,
            name: None,
            code_proof: None,
            signature: unhex_n(s(&v, "signature")),
        };
        if kind != Kind::Erase {
            e.slots = slot::seal_slots(&vault_id, e.head.index, new_generation, &e.head.encode(), &secret, &recipients)
                .unwrap();
        }
        let slots_json: Vec<Value> = e
            .slots
            .iter()
            .map(|sl| json!({ "label": hex(&sl.label), "enc": hex(&sl.enc), "ciphertext": hex(&sl.ciphertext) }))
            .collect();
        assert_eq!(Value::Array(slots_json), v["slots"], "{name}: slots");
        assert_eq!(hex(&e.through_slots()), s(&v, "previous_secret_aad"), "{name}");
        if let Some(prev) = opt_hex::<32>(&v, "previous_secret") {
            e.previous_secret = Some(entry::seal_previous_secret(&keys.log_root, &e.through_slots(), &prev));
        }
        assert_eq!(e.previous_secret.map(|p| hex(&p)).as_deref(), v["previous_secret_sealed"].as_str(), "{name}");
        assert_eq!(hex(&e.through_previous_secret()), s(&v, "name_aad"), "{name}");
        if let Some(device_name) = opt_bytes(&v, "device_name") {
            e.name = Some(entry::seal_name(&keys.log_root, &e.through_previous_secret(), &device_name).unwrap());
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
        let folded = State::fold(vault_id, &slices);
        if v["stop"].is_object() {
            let stop = folded.unwrap_err();
            assert_eq!(v["stop"]["at"].as_u64().unwrap() as usize, stop.at, "{name}");
            assert_eq!(s(&v["stop"], "reason"), format!("{:?}", stop.reason), "{name}");
            continue;
        }
        let folded = folded.unwrap();
        if let Some(states) = v["states"].as_array() {
            let mut st = State::new(vault_id);
            for (i, bytes) in entries.iter().enumerate() {
                let entry = log::service_verdict(&st, bytes, &actor_party(bytes), &|_| false).unwrap();
                st = st.apply(&entry, bytes);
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
            "new_secret": hex(&sec.new_secret), "previous_secret": sec.previous_secret.map(|p| hex(&p)),
            "name": sec.name.as_ref().map(|n| hex(n)),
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
                let reader = Reader {
                    label: unhex_n(s(r, "label")),
                    hpke_secret: unhex_n(s(r, "hpke_secret")),
                    held: opt_hex(r, "held"),
                };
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
                let recipients: Vec<Recipient> = v["recipients"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| Recipient {
                        label: unhex_n(s(r, "label")),
                        pk: unhex_n(s(r, "pk")),
                        ikm_e: unhex_n(s(r, "ikm_e")),
                    })
                    .collect();
                let got = slot::seal_slots(
                    &unhex_n(s(&v, "vault_id")),
                    v["index"].as_u64().unwrap(),
                    v["new_generation"].as_u64().unwrap() as u32,
                    &unhex(s(&v, "head")),
                    &unhex_n(s(&v, "secret")),
                    &recipients,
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
                let got = slot::commits(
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
                let got = slot::walk_back(
                    &unhex_n(s(&v, "vault_id")),
                    v["from_generation"].as_u64().unwrap() as u32,
                    &unhex_n(s(&v, "from_secret")),
                    &changes,
                    &commitments,
                );
                match got {
                    Ok(list) => {
                        let list: Vec<Value> =
                            list.iter().map(|(g, sec)| json!({ "generation": g, "secret": hex(sec) })).collect();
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
                match pairing::encode_qr(
                    &unhex_n(s(&v, "device_id")),
                    &unhex_n(s(&v, "p256_compressed")),
                    &unhex_n(s(&v, "hpke")),
                    &unhex_n(s(&v, "s")),
                    &unhex_n(s(&v, "m")),
                    &device_name,
                ) {
                    Ok(b) => assert_eq!(hex(&b), s(result, "payload"), "{name}"),
                    Err(e) => error_is(e),
                }
            }
            "qr_parse" => match pairing::parse_qr(&unhex(s(&v, "payload"))) {
                Ok(q) => {
                    let p = &result["parsed"];
                    assert_eq!(
                        (hex(&q.device_id), hex(&q.p256), hex(&q.hpke), hex(&q.s), hex(&q.m), hex(q.name.as_bytes())),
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
                let qr = pairing::Qr {
                    device_id: [0; 16],
                    p256: [4; 65],
                    hpke: unhex_n(s(&v, "pk_r")),
                    s: unhex_n(s(&v, "s")),
                    m: unhex_n(s(&v, "m")),
                    name: "x".into(),
                };
                match pairing::seal_pairing(
                    &qr,
                    &unhex(s(&v, "entry")),
                    &unhex(s(&v, "member_name")),
                    &unhex_n(s(&v, "ikm_e")),
                ) {
                    Ok(msg) if result["message"].is_string() => {
                        assert_eq!(hex(&msg), s(result, "message"), "{name}");
                        assert_eq!(hex(&pairing::pairing_info(&unhex_n(s(&v, "m")))), s(&v, "info"), "{name}");
                    }
                    Ok(msg) => {
                        assert_eq!(msg.len() as u64, result["length"].as_u64().unwrap(), "{name}");
                        assert_eq!(hex(&hash(&msg)), s(result, "sha256"), "{name}");
                    }
                    Err(e) => error_is(e),
                }
            }
            "open_pairing" => {
                match pairing::open_pairing(
                    &unhex_n(s(&v, "sk_r")),
                    &unhex_n(s(&v, "m")),
                    &unhex_n(s(&v, "s")),
                    &unhex(s(&v, "message")),
                ) {
                    Ok(o) => {
                        assert_eq!(hex(&o.entry), s(result, "entry"), "{name}");
                        assert_eq!(hex(&o.member_name), s(result, "member_name"), "{name}");
                    }
                    Err(e) => error_is(e),
                }
            }
            "join" => {
                let me = &v["me"];
                let me = pairing::NewDevice {
                    id: unhex_n(s(me, "id")),
                    p256: unhex_n(s(me, "p256")),
                    hpke_public: unhex_n(s(me, "hpke_public")),
                    hpke_secret: unhex_n(s(me, "hpke_secret")),
                };
                match pairing::check_join_entry(&unhex(s(&v, "entry")), &me) {
                    Ok(sec) => assert_eq!(
                        json!({
                            "new_secret": hex(&sec.new_secret), "previous_secret": sec.previous_secret.map(|p| hex(&p)),
                            "name": sec.name.as_ref().map(|n| hex(n)),
                        }),
                        result["secrets"],
                        "{name}"
                    ),
                    Err(e) => assert_eq!(result["refuse"], e.name(), "{name}"),
                }
            }
            "in_log" => {
                let got = pairing::entry_in_log(
                    &unhex(s(&v, "entry")),
                    v["log_index"].as_u64().unwrap(),
                    &unhex_n(s(&v, "log_hash")),
                );
                match got {
                    Ok(()) => assert_eq!(*result, "ok", "{name}"),
                    Err(e) => assert_eq!(result["refuse"], e.name(), "{name}"),
                }
            }
            other => panic!("{name}: op {other}"),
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
    let mut st = w.chain.states[3].clone();
    st.generation = u32::MAX;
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
