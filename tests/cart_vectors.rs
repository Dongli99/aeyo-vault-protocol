//! Runs every `vectors/cart-*.json` through the library, reading the vectors as data, as a second implementation would.

mod common;

use aeyo_vault::{
    Error,
    cart::{
        ids,
        keys::{self, AccountRoot, InviteKeys, InviteSecret, JoinValue, MemberKeys},
        link::Link,
        request::{self, Auth, Authoriser},
    },
    derive::GenerationKeys,
    entry::Entry,
    vectors::cart as raw,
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

fn n<const N: usize>(v: &Value, key: &str) -> [u8; N] {
    unhex_n(s(v, key))
}

fn number(v: &Value, key: &str) -> u64 {
    v[key].as_u64().unwrap_or_else(|| s(v, key).parse().unwrap())
}

fn error_name<T>(name: &str, r: Result<T, Error>) -> String {
    match r {
        Ok(_) => panic!("{name}: accepted"),
        Err(e) => format!("{e:?}"),
    }
}

fn expect(name: &str, v: &Value, field: &str, got: &[u8]) {
    assert_eq!(hex(got), s(v, field), "{name}: {field}");
}

#[test]
fn keys_and_ids() {
    for v in vectors("cart-keys.json", "cart-keys") {
        let name = s(&v, "name");
        match s(&v, "op") {
            "account_root" => {
                let private = GenerationKeys::from_secret(
                    &n(&v, "private_vault_id"),
                    number(&v, "generation") as u32,
                    &n(&v, "secret"),
                );
                expect(name, &v, "account_root", AccountRoot::derive(&private).as_bytes());
            }
            "join_value" => {
                let root = AccountRoot::restore(&n(&v, "account_root"));
                let id = unhex(s(&v, "id"));
                let j = match s(&v, "context") {
                    "share" => JoinValue::for_share(&root, &id.clone().try_into().unwrap()),
                    "invite" => JoinValue::for_invite(&root, &id.clone().try_into().unwrap()),
                    "relay" => JoinValue::for_relay(&root, &id),
                    other => panic!("{name}: no context {other}"),
                };
                expect(name, &v, "j", j.as_bytes());
            }
            "member" => {
                let keys =
                    MemberKeys::derive(&JoinValue::restore(&n(&v, "j")), &AccountRoot::restore(&n(&v, "account_root")));
                let (sign_seed, hpke_secret) = raw::member_secrets(&keys);
                expect(name, &v, "sign_seed", &sign_seed);
                expect(name, &v, "signing_public", keys.signing_public());
                expect(name, &v, "hpke_secret", &hpke_secret);
                expect(name, &v, "hpke_public", keys.hpke_public());
                let first: [u8; 32] = n(&v, "first_signing_public");
                let vault_id = ids::vault_id(&first);
                expect(name, &v, "vault_id", &vault_id);
                expect(name, &v, "member_id", &ids::member_id(&vault_id, &first));
            }
            "invite" => {
                let keys = InviteKeys::derive(&InviteSecret::restore(&n(&v, "s")));
                let (sign_seed, hpke_secret) = raw::invite_secrets(&keys);
                expect(name, &v, "sign_seed", &sign_seed);
                expect(name, &v, "signing_public", keys.signing_public());
                expect(name, &v, "hpke_secret", &hpke_secret);
                expect(name, &v, "hpke_public", keys.hpke_public());
                expect(name, &v, "invite_id", &ids::invite_id(&n(&v, "vault_id"), keys.signing_public()));
            }
            "draw_s" => {
                let drawn = InviteSecret::draw(&mut Script::one(&unhex(s(&v, "rng"))));
                expect(name, &v, "s", drawn.as_bytes());
            }
            "draw_lane" => {
                expect(name, &v, "lane", &keys::draw_lane(&mut Script::one(&unhex(s(&v, "rng")))));
            }
            other => panic!("{name}: no op {other}"),
        }
    }
}

#[test]
fn generations() {
    for v in vectors("cart-generation.json", "cart-generation") {
        let name = s(&v, "name");
        match s(&v, "op") {
            "generation" => {
                let k = raw::generation_keys(&n(&v, "vault_id"), number(&v, "generation") as u32, &n(&v, "secret"));
                expect(name, &v, "prk", k.prk());
                expect(name, &v, "batch_root", k.batch_root());
                expect(name, &v, "log_root", k.log_root());
                expect(name, &v, "commit", k.commit());
                expect(name, &v, "object_key", &raw::object_key(k.batch_root(), &n(&v, "r")));
                expect(name, &v, "previous_secret_key", &raw::previous_secret_key(k.log_root()));
            }
            "slot_info" => {
                let info = raw::slot_info(
                    &n(&v, "vault_id"),
                    number(&v, "index"),
                    number(&v, "generation") as u32,
                    &n(&v, "label"),
                );
                expect(name, &v, "info", &info);
            }
            "lane_tag" => {
                expect(name, &v, "tag", &ids::lane_tag(&n(&v, "vault_id"), &n(&v, "lane"), number(&v, "n")));
            }
            other => panic!("{name}: no op {other}"),
        }
    }
}

#[test]
fn root_entries() {
    for v in vectors("cart-root.json", "cart-root") {
        let log: Vec<Entry> =
            v["log"].as_array().unwrap().iter().map(|e| Entry::parse(&unhex(e.as_str().unwrap())).unwrap()).collect();
        assert_eq!(u64::from(keys::root_generation(&log)), number(&v, "root_generation"), "{}", s(&v, "name"));
    }
}

#[test]
fn requests() {
    for v in vectors("cart-request.json", "cart-request") {
        let name = s(&v, "name");
        match s(&v, "op") {
            "verify" => {
                let authoriser = match number(&v, "authoriser") {
                    1 => Authoriser::Membership,
                    3 => Authoriser::Invite,
                    other => panic!("{name}: no authoriser {other}"),
                };
                let (method, target, body) = (s(&v, "method"), s(&v, "target"), unhex(s(&v, "body")));
                let (vault, principal) = (n(&v, "vault_id"), n(&v, "principal_id"));
                let message = request::signed_bytes(method, target, &vault, authoriser, &principal, &body).unwrap();
                expect(name, &v, "signed_bytes", &message);
                let auth = Auth { authoriser, principal_id: principal, signature: n(&v, "signature") };
                assert_eq!(auth.encode(), s(&v, "aeyo_auth"), "{name}");
                assert_eq!(Auth::parse(s(&v, "aeyo_auth")), Ok(auth), "{name}");
                let got = request::verify(&auth, method, target, &vault, &body, &n(&v, "key"));
                match &v["result"] {
                    Value::String(ok) => assert_eq!((ok.as_str(), got), ("ok", Ok(())), "{name}"),
                    refusal => assert_eq!(refusal["error"], error_name(name, got), "{name}"),
                }
            }
            "auth_parse" => {
                let result = &v["result"];
                match Auth::parse(s(&v, "text")) {
                    Ok(a) => {
                        assert!(result.get("error").is_none(), "{name}: accepted");
                        assert_eq!(u64::from(a.authoriser.code()), number(result, "authoriser"), "{name}");
                        expect(name, result, "principal_id", &a.principal_id);
                    }
                    Err(e) => assert_eq!(result["error"], format!("{e:?}"), "{name}"),
                }
            }
            other => panic!("{name}: no op {other}"),
        }
    }
}

fn link_of(fields: &Value) -> Link {
    Link {
        vault_id: n(fields, "vault_id"),
        secret: InviteSecret::restore(&n(fields, "s")),
        anchor_index: number(fields, "anchor_index"),
        anchor_hash: n(fields, "anchor_hash"),
        colour: n(fields, "colour"),
        cart_name: s(fields, "cart_name").to_string(),
        inviter_name: s(fields, "inviter_name").to_string(),
    }
}

#[test]
fn links() {
    for v in vectors("cart-link.json", "cart-link") {
        let name = s(&v, "name");
        match s(&v, "op") {
            "encode" => {
                let (given, held) = (link_of(&v["given"]), link_of(&v["held"]));
                assert_eq!(hex(&given.encode().unwrap()), s(&v, "body"), "{name}");
                assert_eq!(given.text().unwrap(), s(&v, "text"), "{name}");
                assert_eq!(Link::parse(&unhex(s(&v, "body"))), Ok(held.clone()), "{name}");
                assert_eq!(Link::parse_text(s(&v, "text")), Ok(held), "{name}");
            }
            "encode_refused" => {
                assert_eq!(v["error"], error_name(name, link_of(&v["given"]).encode()), "{name}");
            }
            "parse_refused" => {
                assert_eq!(v["error"], error_name(name, Link::parse(&unhex(s(&v, "body")))), "{name}");
            }
            "text_refused" => {
                assert_eq!(v["error"], error_name(name, Link::parse_text(s(&v, "text"))), "{name}");
            }
            other => panic!("{name}: no op {other}"),
        }
    }
}
