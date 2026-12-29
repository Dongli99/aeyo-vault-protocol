//! Runs every vector in `vectors/*.json` through the library. This file reads the vectors as data, the way a
//! second implementation (the vault service) would, and does not call the generator.

mod common;

use aeyo_vault::entry::DeviceKind;
use aeyo_vault::{
    Error, aead, derive, ecdsa, eddsa,
    envelope::{self, Batch, Lookup, Refusal, Verdict},
    hpke_seal, keys, recovery, vectors as tools,
};
use common::*;
use serde_json::Value;

fn vectors(file: &str, kind: &str) -> Vec<Value> {
    let f = load(file);
    assert_eq!(f["kind"], kind, "{file}");
    assert!(f["about"].as_str().is_some_and(|a| !a.is_empty()));
    let v = f["vectors"].as_array().unwrap().clone();
    assert!(!v.is_empty());
    v
}

/// `expect` is `"ok"` or `{"error": "<Error variant>"}`.
fn expect_result<T>(name: &str, expect: &Value, got: Result<T, Error>) {
    match (expect, got) {
        (Value::String(ok), Ok(_)) => assert_eq!(ok, "ok", "{name}"),
        (Value::Object(o), Err(e)) => assert_eq!(o["error"], format!("{e:?}"), "{name}"),
        (e, Ok(_)) => panic!("{name}: expected {e}, got ok"),
        (e, Err(g)) => panic!("{name}: expected {e}, got {g:?}"),
    }
}

#[test]
fn generation() {
    for v in vectors("generation.json", "generation") {
        let k = derive::GenerationKeys::from_secret(
            &unhex_n(s(&v, "vault_id")),
            v["generation"].as_u64().unwrap() as u32,
            &unhex_n(s(&v, "secret")),
        );
        for (field, got) in
            [("prk", *k.prk()), ("batch_root", *k.batch_root()), ("log_root", *k.log_root()), ("commit", *k.commit())]
        {
            assert_eq!(hex(&got), s(&v, field), "{} {field}", v["name"]);
        }
    }
}

#[test]
fn object() {
    for v in vectors("object.json", "object") {
        let name = s(&v, "name");
        let (aad, sealed) = (unhex(s(&v, "aad")), unhex(s(&v, "sealed")));
        let key: [u8; 32] = unhex_n(s(&v, "object_key"));
        if v["batch_root"].is_string() {
            assert_eq!(
                hex(&tools::object_key(&unhex_n(s(&v, "batch_root")), &unhex_n(s(&v, "r")))),
                s(&v, "object_key"),
                "{name}"
            );
            let pt = unhex(s(&v, "plaintext"));
            assert_eq!(aead::seal_object(&key, &aad, &pt), sealed, "{name}");
            assert_eq!(aead::open_object(&key, &aad, &sealed).unwrap(), pt, "{name}");
        }
        expect_result(name, &v["open"], aead::open_object(&key, &aad, &sealed));
    }
}

#[test]
fn hpke() {
    for v in vectors("hpke.json", "hpke") {
        let name = s(&v, "name");
        let psk = v["mode"] == "psk";
        let info = unhex(s(&v, "info"));
        let aad = unhex(s(&v, "aad"));
        if v["ikm_e"].is_string() {
            let pk_r: [u8; 32] = unhex_n(s(&v, "pk_r"));
            let (pt, ikm_e) = (unhex(s(&v, "plaintext")), unhex_n::<32>(s(&v, "ikm_e")));
            let sealed = if psk {
                tools::seal_psk(
                    &pk_r,
                    &info,
                    &aad,
                    &pt,
                    &unhex_n(s(&v, "psk")),
                    &unhex(s(&v, "psk_id")),
                    &mut Script::one(&ikm_e),
                )
            } else {
                tools::seal_base(&pk_r, &info, &aad, &pt, &mut Script::one(&ikm_e))
            };
            if v["seal"].is_object() {
                expect_result(name, &v["seal"], sealed);
                continue;
            }
            let sealed = sealed.unwrap();
            assert_eq!(hex(&sealed.enc), s(&v, "enc"), "{name}");
            assert_eq!(hex(&sealed.ciphertext), s(&v, "ciphertext"), "{name}");
        }
        let (sk_r, enc, ct) = (unhex_n(s(&v, "sk_r")), unhex_n(s(&v, "enc")), unhex(s(&v, "ciphertext")));
        let opened = if psk {
            hpke_seal::open_psk(&sk_r, &enc, &info, &aad, &ct, &unhex_n(s(&v, "psk")), &unhex(s(&v, "psk_id")))
        } else {
            hpke_seal::open_base(&sk_r, &enc, &info, &aad, &ct)
        };
        if v["plaintext"].is_string() {
            assert_eq!(hex(&opened.clone().unwrap()), s(&v, "plaintext"), "{name}");
        }
        expect_result(name, &v["open"], opened);
    }
}

#[test]
fn x25519_key() {
    for v in vectors("x25519-key.json", "x25519-key") {
        expect_result(s(&v, "name"), &v["expect"], keys::check_x25519_public(&unhex_n(s(&v, "key"))));
    }
}

#[test]
fn sec1() {
    for v in vectors("sec1.json", "sec1") {
        let name = s(&v, "name");
        match s(&v, "op") {
            "decompress" => match keys::decompress_p256(&unhex_n(s(&v, "input"))) {
                Ok(u) => assert_eq!(hex(&u), s(&v["expect"], "uncompressed"), "{name}"),
                Err(e) => assert_eq!(v["expect"]["error"], format!("{e:?}"), "{name}"),
            },
            "validate" => expect_result(name, &v["expect"], keys::validate_p256_uncompressed(&unhex_n(s(&v, "input")))),
            op => panic!("{op}"),
        }
    }
}

#[test]
fn ecdsa_p256() {
    for v in vectors("ecdsa-p256.json", "ecdsa-p256") {
        let name = s(&v, "name");
        let sig: [u8; 64] = unhex_n(s(&v, "signature"));
        match s(&v, "op") {
            "verify" => {
                let (pk, msg) = (unhex_n(s(&v, "public_key")), unhex(s(&v, "message")));
                let got = if v["mode"] == "entry" {
                    ecdsa::verify_p256_low_s(&pk, &msg, &sig)
                } else {
                    ecdsa::verify_p256(&pk, &msg, &sig)
                };
                expect_result(name, &v["expect"], got);
            }
            "normalize" => {
                assert_eq!(v["low_s"], ecdsa::is_low_s(&sig), "{name}");
                assert_eq!(hex(&ecdsa::normalize_low_s(&sig)), s(&v, "normalized"), "{name}");
            }
            op => panic!("{op}"),
        }
    }
}

#[test]
fn ed25519() {
    for v in vectors("ed25519.json", "ed25519") {
        let name = s(&v, "name");
        let (msg, sig) = (unhex(s(&v, "message")), unhex_n::<64>(s(&v, "signature")));
        match s(&v, "op") {
            "sign" => {
                let seed: [u8; 32] = unhex_n(s(&v, "seed"));
                assert_eq!(hex(&eddsa::public_key(&seed)), s(&v, "public_key"), "{name}");
                assert_eq!(eddsa::sign(&seed, &msg), sig, "{name}");
            }
            "verify" => expect_result(name, &v["expect"], eddsa::verify(&unhex_n(s(&v, "public_key")), &msg, &sig)),
            op => panic!("{op}"),
        }
    }
}

#[test]
fn size_class() {
    for v in vectors("size-class.json", "size-class") {
        assert_eq!(envelope::size_class(v["unpadded"].as_u64().unwrap()), v["class"].as_u64().unwrap(), "{v}");
    }
}

#[test]
fn envelope_seal() {
    for v in vectors("envelope-seal.json", "envelope-seal") {
        let name = s(&v, "name");
        let payload = vec![0u8; v["payload_zeros"].as_u64().unwrap() as usize];
        let batch = Batch {
            vault_id: unhex_n(s(&v, "vault_id")),
            d: unhex_n(s(&v, "d")),
            n: v["n"].as_u64().unwrap(),
            prev: unhex_n(s(&v, "prev")),
            payload: &payload,
        };
        let keys = derive::GenerationKeys::from_batch_root(
            &batch.vault_id,
            v["generation"].as_u64().unwrap() as u32,
            &unhex_n(s(&v, "batch_root")),
        );
        let got = envelope::seal_batch(
            &batch,
            &keys,
            &unhex_n(s(&v, "signature")),
            &mut Script::one(&unhex_n::<32>(s(&v, "r"))),
        );
        let want = &v["seal"];
        match got {
            Ok(e) => {
                assert_eq!(e.len() as u64, want["envelope_length"].as_u64().unwrap(), "{name}");
                let sha = ring::digest::digest(&ring::digest::SHA256, &e);
                assert_eq!(hex(sha.as_ref()), s(want, "envelope_sha256"), "{name}");
            }
            Err(e) => assert_eq!(want["error"], format!("{e:?}"), "{name}"),
        }
    }
}

fn lookup_of(v: &Value) -> Lookup {
    match &v["lookup"] {
        Value::String(x) if x == "unreachable" => Lookup::Unreachable,
        Value::String(x) if x == "not-member" => Lookup::NotMember,
        k => Lookup::Keys {
            batch_root: unhex_n(s(k, "batch_root")),
            author_key: unhex_n(s(k, "author_key")),
            author_kind: DeviceKind::Full,
        },
    }
}

fn refusal_name(r: Refusal) -> String {
    format!("{r:?}")
}

#[test]
fn envelope() {
    for v in vectors("envelope.json", "envelope") {
        let name = s(&v, "name");
        let vault_id: [u8; 16] = unhex_n(s(&v, "vault_id"));
        if v["verdict"] == "accept" {
            // Rebuild every derived byte from the inputs.
            let payload = unhex(s(&v, "payload"));
            let (d, prev, r): ([u8; 16], [u8; 32], [u8; 32]) =
                (unhex_n(s(&v, "d")), unhex_n(s(&v, "prev")), unhex_n(s(&v, "r")));
            let secret: [u8; 32] = unhex_n(s(&v, "generation_secret"));
            let generation = v["generation"].as_u64().unwrap() as u32;
            let keys = derive::GenerationKeys::from_secret(&vault_id, generation, &secret);
            assert_eq!(hex(keys.batch_root()), s(&v, "batch_root"), "{name}");
            let batch = Batch { vault_id, d, n: v["n"].as_u64().unwrap(), prev, payload: &payload };
            assert_eq!(hex(&batch.signed_message().unwrap()), s(&v, "signed_message"), "{name}");
            assert_eq!(hex(&batch.hash().unwrap()), s(&v, "batch_hash"), "{name}");
            let sig: [u8; 64] = unhex_n(s(&v, "signature"));
            let sealed = envelope::seal_batch(&batch, &keys, &sig, &mut Script::one(&r)).unwrap();
            assert_eq!(hex(&sealed), s(&v, "envelope"), "{name}");
            assert_eq!(sealed.len() as u64, v["envelope_length"].as_u64().unwrap(), "{name}");
            assert_eq!(envelope::size_class(v["unpadded_length"].as_u64().unwrap()), sealed.len() as u64, "{name}");

            let lookup = Lookup::Keys {
                batch_root: *keys.batch_root(),
                author_key: unhex_n(s(&v, "author_key")),
                author_kind: DeviceKind::Full,
            };
            match envelope::open_batch(&sealed, &vault_id, |_| lookup) {
                Verdict::Accept(o) => {
                    assert_eq!(
                        (o.header.d, o.header.n, o.header.generation, o.header.r),
                        (d, batch.n, generation, r),
                        "{name}"
                    );
                    assert_eq!((o.prev, o.payload, o.signature), (prev, payload, sig), "{name}");
                    assert_eq!(hex(&o.batch_hash), s(&v, "batch_hash"), "{name}");
                }
                other => panic!("{name}: {other:?}"),
            }
        } else {
            let bytes = unhex(s(&v, "envelope"));
            let got = envelope::open_batch(&bytes, &vault_id, |_| lookup_of(&v));
            let want = &v["verdict"];
            match got {
                Verdict::Refuse(r) => assert_eq!(want["refuse"], refusal_name(r), "{name}"),
                Verdict::Hold(h) => assert_eq!(want["hold"], format!("{h:?}"), "{name}"),
                Verdict::Accept(_) => panic!("{name}: accepted"),
            }
        }
    }
}

#[test]
fn recovery() {
    for v in vectors("recovery.json", "recovery") {
        let name = s(&v, "name");
        match s(&v, "op") {
            "parse" => match recovery::Code::parse(s(&v, "input")) {
                Ok(c) => {
                    assert_eq!(hex(&c.stored_form()), s(&v["expect"], "stored_form"), "{name}");
                    assert_eq!(
                        std::str::from_utf8(&c.stored_form()).unwrap(),
                        s(&v["expect"], "stored_text"),
                        "{name}"
                    );
                }
                Err(e) => assert_eq!(v["expect"]["error"], format!("{e:?}"), "{name}"),
            },
            "derive" => {
                let code = recovery::Code::parse(s(&v, "input")).unwrap();
                assert_eq!(hex(&code.stored_form()), s(&v, "stored_form"), "{name}");
                let d = code.derive();
                for (field, got) in [
                    ("c", &d.c()[..]),
                    ("prk_r", d.prk()),
                    ("sign_seed", d.sign_seed()),
                    ("r_public", d.r_public()),
                    ("hpke_ikm", d.hpke_ikm()),
                    ("rh_secret", d.rh_secret()),
                    ("rh_public", d.rh_public()),
                ] {
                    assert_eq!(hex(got), s(&v, field), "{name} {field}");
                }
            }
            op => panic!("{op}"),
        }
    }
}
