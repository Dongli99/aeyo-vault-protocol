//! Runs every `vectors/cart-*.json` through the library, reading the vectors as data, as a second implementation would.

mod common;

use aeyo_vault::entry::DeviceKind;
use aeyo_vault::{
    Error,
    cart::{
        entry::{Actor, Entry as CartEntry, Invite, InviteKind, Keys, Kind, Slot},
        envelope::{self, Batch, Lookup, Verdict},
        ids,
        keys::{self, InviteKeys, InviteSecret, JoinValue, MemberKeys},
        link::Link,
        request::{self, Auth, Authoriser},
        slot::Reader,
        snapshot::{Coverage, LaneCoverage, Range, Snapshot},
        wire,
    },
    derive::GenerationKeys,
    entry::Entry,
    vectors::{Recipient, cart as raw},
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
                expect(name, &v, "account_root", raw::account_root(&private).as_bytes());
            }
            "join_value" => {
                let root = raw::account_root_from(&n(&v, "account_root"), &[0; 32]);
                let id = unhex(s(&v, "id"));
                let j = match s(&v, "context") {
                    "share" => JoinValue::for_share(&root, &id.clone().try_into().unwrap()),
                    "invite" => JoinValue::for_invite(&root, &id.clone().try_into().unwrap()),
                    "relay" => JoinValue::for_relay(&root, std::str::from_utf8(&id).unwrap()).unwrap(),
                    other => panic!("{name}: no context {other}"),
                };
                expect(name, &v, "j", j.as_bytes());
            }
            "member" => {
                let keys = MemberKeys::derive(
                    &JoinValue::restore(&n(&v, "j")),
                    &raw::account_root_from(&n(&v, "account_root"), &[0; 32]),
                );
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
                let assistants = v.get("assistants_id").map(|_| n(&v, "assistants_id"));
                expect(name, &v, "lane", &keys::draw_lane(assistants.as_ref(), &mut Script::one(&unhex(s(&v, "rng")))));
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
    raw::link(
        n(fields, "vault_id"),
        InviteSecret::restore(&n(fields, "s")),
        number(fields, "anchor_index"),
        n(fields, "anchor_hash"),
        n(fields, "colour"),
        s(fields, "cart_name"),
        s(fields, "inviter_name"),
    )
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

// ---- the envelope (§5) --------------------------------------------------------------------------------------------

fn member_of(v: &Value) -> MemberKeys {
    MemberKeys::derive(&JoinValue::restore(&n(v, "j")), &raw::account_root_from(&n(v, "account_root"), &[0; 32]))
}

fn snapshot_of(v: &Value) -> Option<Snapshot> {
    if v.is_null() {
        return None;
    }
    let coverage = (!v["coverage"].is_null()).then(|| Coverage {
        lanes: v["coverage"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| LaneCoverage {
                membership_id: n(l, "membership_id"),
                lane: n(l, "lane"),
                tip: n(l, "tip"),
                ranges: l["ranges"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| Range { first: r[0].as_u64().unwrap(), last: r[1].as_u64().unwrap() })
                    .collect(),
            })
            .collect(),
    });
    Some(Snapshot { part: number(v, "part") as u16, parts: number(v, "parts") as u16, coverage })
}

fn lookup_of(v: &Value) -> Lookup {
    match v {
        Value::String(x) if x == "unreachable" => Lookup::Unreachable,
        Value::String(x) if x == "not-member" => Lookup::NotMember,
        k => Lookup::Keys {
            batch_root: n(k, "batch_root"),
            author_key: n(k, "author_key"),
            author_kind: DeviceKind::Full,
        },
    }
}

fn seen_of(v: &Value) -> Option<[u8; 16]> {
    v["seen_under"].as_str().map(unhex_n)
}

/// An 'accept' vector: seals the same bytes, and opens them into what the vector gives.
fn accepted(v: &Value) {
    let name = s(v, "name");
    let vault_id: [u8; 16] = n(v, "vault_id");
    let payload = unhex(s(v, "payload"));
    let snapshot = snapshot_of(&v["snapshot"]);
    let batch = Batch {
        vault_id,
        membership_id: n(v, "membership_id"),
        lane: n(v, "lane"),
        n: number(v, "n"),
        prev: n(v, "prev"),
        payload: &payload,
        snapshot: snapshot.as_ref(),
    };
    let keys = raw::generation_keys(&vault_id, number(v, "generation") as u32, &n(v, "generation_secret"));
    expect(name, v, "batch_root", keys.batch_root());
    let member = member_of(&v["member"]);
    expect(name, v, "author_key", member.signing_public());
    expect(name, v, "signed_message", &batch.signed_message().unwrap());
    expect(name, v, "batch_hash", &batch.hash().unwrap());
    expect(name, v, "tag", &batch.tag());
    let sealed = envelope::seal_batch(&batch, &keys, &member, &mut Script::one(&n::<32>(v, "r"))).unwrap();
    expect(name, v, "envelope", &sealed);
    assert_eq!(sealed.len() as u64, number(v, "envelope_length"), "{name}");
    let unpadded = number(v, "unpadded_length");
    assert_eq!(aeyo_vault::envelope::size_class(unpadded), sealed.len() as u64, "{name}");

    let lookup = Lookup::Keys {
        batch_root: *keys.batch_root(),
        author_key: *member.signing_public(),
        author_kind: DeviceKind::Full,
    };
    let lane = batch.lane;
    let got = envelope::open_batch(&sealed, &vault_id, |_| lookup, |l| seen_of(v).filter(|_| *l == lane));
    let Verdict::Accept(o) = got else { panic!("{name}: {got:?}") };
    assert_eq!((o.header.membership_id, o.header.generation), (batch.membership_id, keys.generation()), "{name}");
    assert_eq!((o.lane, o.n, o.prev), (batch.lane, batch.n, batch.prev), "{name}");
    assert_eq!((&o.payload, &o.snapshot), (&payload, &snapshot), "{name}");
    expect(name, v, "signature", &o.signature);
    expect(name, v, "batch_hash", &o.batch_hash);
}

/// An envelope a member refuses or holds.
fn verdict_of(v: &Value) {
    let name = s(v, "name");
    let bytes = unhex(s(v, "envelope"));
    let got = envelope::open_batch(&bytes, &n(v, "vault_id"), |_| lookup_of(&v["lookup"]), |_| seen_of(v));
    match got {
        Verdict::Refuse(why) => assert_eq!(v["verdict"]["refuse"], format!("{why:?}"), "{name}"),
        Verdict::Hold(why) => assert_eq!(v["verdict"]["hold"], format!("{why:?}"), "{name}"),
        Verdict::Accept(_) => panic!("{name}: accepted"),
    }
}

#[test]
fn envelopes_and_snapshots() {
    for (file, kind) in [("cart-envelope.json", "cart-envelope"), ("cart-snapshot.json", "cart-snapshot")] {
        for v in vectors(file, kind) {
            if v["op"] == "seal_refused" {
                writer_refuses(&v);
            } else if v["verdict"] == "accept" {
                accepted(&v);
            } else {
                verdict_of(&v);
            }
        }
    }
}

/// A part a writer refuses: nothing is drawn.
fn writer_refuses(v: &Value) {
    let name = s(v, "name");
    let vault_id = [1; 16];
    let keys = raw::generation_keys(&vault_id, 1, &[2; 32]);
    let member = MemberKeys::derive(&JoinValue::restore(&[3; 32]), &raw::account_root_from(&[4; 32], &[4; 32]));
    let snapshot = snapshot_of(&v["snapshot"]);
    let batch = Batch {
        vault_id,
        membership_id: [5; 16],
        lane: [6; 16],
        n: number(v, "n"),
        prev: [7; 32],
        payload: b"",
        snapshot: snapshot.as_ref(),
    };
    let got = envelope::seal_batch(&batch, &keys, &member, &mut Script::new([]));
    assert_eq!(v["error"], error_name(name, got), "{name}");
}

#[test]
fn seals_and_reseals() {
    for v in vectors("cart-envelope-seal.json", "cart-envelope-seal") {
        let name = s(&v, "name");
        match s(&v, "op") {
            "seal" => {
                let payload = vec![0u8; number(&v, "payload_zeros") as usize];
                let g = number(&v, "generation") as u32;
                let keys = raw::generation_keys(&n(&v, "keys_vault_id"), g, &n(&v, "generation_secret"));
                let batch = Batch {
                    vault_id: n(&v, "vault_id"),
                    membership_id: n(&v, "membership_id"),
                    lane: n(&v, "lane"),
                    n: number(&v, "n"),
                    prev: n(&v, "prev"),
                    payload: &payload,
                    snapshot: None,
                };
                let member = member_of(&v["member"]);
                let got = envelope::seal_batch(&batch, &keys, &member, &mut Script::one(&n::<32>(&v, "r")));
                let want = &v["seal"];
                match got {
                    Ok(e) => {
                        assert_eq!(e.len() as u64, number(want, "envelope_length"), "{name}");
                        let sha = ring::digest::digest(&ring::digest::SHA256, &e);
                        assert_eq!(hex(sha.as_ref()), s(want, "envelope_sha256"), "{name}");
                    }
                    Err(e) => assert_eq!(want["error"], format!("{e:?}"), "{name}"),
                }
            }
            "reseal" => reseal(&v),
            other => panic!("{name}: no op {other}"),
        }
    }
}

/// §5.2: a queued batch survives a re-key. Each envelope opens under its own generation's listed key and no other,
/// with the same batch hash and tag, and another signature.
fn reseal(v: &Value) {
    let name = s(v, "name");
    let vault_id: [u8; 16] = n(v, "vault_id");
    let payload = unhex(s(v, "payload"));
    let batch = Batch {
        vault_id,
        membership_id: n(v, "membership_id"),
        lane: n(v, "lane"),
        n: number(v, "n"),
        prev: n(v, "prev"),
        payload: &payload,
        snapshot: None,
    };
    let mut opened = vec![];
    for side in [&v["first"], &v["second"]] {
        let keys = raw::generation_keys(&vault_id, number(side, "generation") as u32, &n(side, "generation_secret"));
        let member = member_of(&side["member"]);
        let sealed = envelope::seal_batch(&batch, &keys, &member, &mut Script::one(&n::<32>(side, "r"))).unwrap();
        expect(name, side, "envelope", &sealed);
        let lookup = Lookup::Keys {
            batch_root: *keys.batch_root(),
            author_key: *member.signing_public(),
            author_kind: DeviceKind::Full,
        };
        let got = envelope::open_batch(&sealed, &vault_id, |_| lookup, |_| None);
        let Verdict::Accept(o) = got else { panic!("{name}: {got:?}") };
        opened.push((sealed, *keys.batch_root(), *member.signing_public(), *o));
    }
    let [(first, root_1, key_1, one), (second, root_2, key_2, two)] = opened.try_into().ok().unwrap();
    assert_eq!((one.batch_hash, one.header.tag), (two.batch_hash, two.header.tag), "{name}");
    expect(name, v, "batch_hash", &one.batch_hash);
    expect(name, v, "tag", &one.header.tag);
    assert_ne!(one.signature, two.signature, "{name}");
    assert_ne!(one.header.generation, two.header.generation, "{name}");
    // Under the other generation's listed key, each is refused.
    for (envelope, batch_root, author_key) in [(&first, root_1, key_2), (&second, root_2, key_1)] {
        let lookup = Lookup::Keys { batch_root, author_key, author_kind: DeviceKind::Full };
        let got = envelope::open_batch(envelope, &vault_id, |_| lookup, |_| None);
        assert_eq!(got, Verdict::Refuse(Error::EnvelopeSignatureInvalid), "{name}");
    }
}

// ---- the entry (§6.2) ---------------------------------------------------------------------------------------------

fn ids_of(v: &Value) -> Vec<[u8; 16]> {
    v.as_array().unwrap().iter().map(|x| unhex_n(x.as_str().unwrap())).collect()
}

fn keys_in(v: &Value) -> Option<Keys> {
    (!v.is_null()).then(|| Keys { signing: n(v, "signing"), hpke: n(v, "hpke") })
}

fn head_matches(name: &str, v: &Value, e: &CartEntry) {
    let h = &e.head;
    let actor = match number(v, "actor") {
        1 => Actor::Member(n(v, "actor_id")),
        _ => Actor::Invite(n(v, "actor_id")),
    };
    let kind = [Kind::Genesis, Kind::Invite, Kind::Join, Kind::Rotate, Kind::Leave, Kind::Remove, Kind::Rekey]
        [number(v, "kind") as usize - 1];
    let invite = &v["added_invite"];
    let added_invite = (!invite.is_null()).then(|| Invite {
        kind: [InviteKind::Link, InviteKind::Qr, InviteKind::Crossover][number(invite, "kind") as usize - 1],
        not_after: number(invite, "not_after"),
        uses: number(invite, "uses") as u8,
        signing: n(invite, "signing"),
        hpke: n(invite, "hpke"),
        snapshot: n(invite, "snapshot"),
    });
    assert_eq!(h.kind, kind, "{name}");
    assert_eq!((h.vault_id, h.index, h.prev), (n(v, "vault_id"), number(v, "index"), n(v, "prev")), "{name}");
    assert_eq!((u64::from(h.generation), h.actor), (number(v, "generation"), actor), "{name}");
    assert_eq!((h.floor, h.commitment), (number(v, "floor"), n(v, "commitment")), "{name}");
    assert_eq!((h.added_member, h.new_keys), (keys_in(&v["added_member"]), keys_in(&v["new_keys"])), "{name}");
    assert_eq!(h.added_invite, added_invite, "{name}");
    assert_eq!(h.removed_members, ids_of(&v["removed_members"]), "{name}");
    assert_eq!(h.removed_invites, ids_of(&v["removed_invites"]), "{name}");
}

fn slot_of(v: &Value) -> Slot {
    Slot { label: n(v, "label"), enc: n(v, "enc"), ciphertext: n(v, "ciphertext") }
}

#[test]
fn entries() {
    for v in vectors("cart-entry.json", "cart-entry") {
        let name = s(&v, "name");
        let result = |r: Result<(), Error>| match r {
            Ok(()) => Value::String("ok".into()),
            Err(e) => serde_json::json!({ "error": format!("{e:?}") }),
        };
        match s(&v, "op") {
            "entry" => {
                let bytes = unhex(s(&v, "entry"));
                let e = CartEntry::parse(&bytes).unwrap_or_else(|why| panic!("{name}: {why}"));
                assert_eq!(e.encode(), bytes, "{name}");
                head_matches(name, &v["fields"], &e);
                let slots: Vec<Slot> = v["slots"].as_array().unwrap().iter().map(slot_of).collect();
                assert_eq!(e.slots, slots, "{name}");
                assert_eq!(e.previous_secret.map(|p| hex(&p)).as_deref(), v["previous_secret"].as_str(), "{name}");
                assert_eq!(e.proof.map(|p| hex(&p)).as_deref(), v["proof"].as_str(), "{name}");
                expect(name, &v, "signature", &e.signature);
                expect(name, &v, "hash", &e.hash());
                expect(name, &v, "signed_message", &e.signed_message());
                assert_eq!(e.proof_message().map(|m| hex(&m)).as_deref(), v["proof_message"].as_str(), "{name}");
                assert_eq!(e.verify_signature(&n(&v, "signer")), Ok(()), "{name}");
                assert_eq!(e.verify_proof(), Ok(()), "{name}");
                if let Some(key) = v["proof_signer"].as_str() {
                    let added = e.head.added_member.or(e.head.new_keys).unwrap();
                    assert_eq!(hex(&added.signing), key, "{name}");
                }
            }
            "verify" => {
                let e = CartEntry::parse(&unhex(s(&v, "entry"))).unwrap();
                assert_eq!(result(e.verify_signature(&n(&v, "key"))), v["signature"], "{name}");
                assert_eq!(result(e.verify_proof()), v["proof"], "{name}");
            }
            "genesis_signer" => match request::genesis_signer(&unhex(s(&v, "entry"))) {
                Ok((vault_id, key)) => {
                    expect(name, &v["result"], "vault_id", &vault_id);
                    expect(name, &v["result"], "key", &key);
                }
                Err(e) => assert_eq!(v["result"]["error"], format!("{e:?}"), "{name}"),
            },
            other => panic!("{name}: no op {other}"),
        }
    }
}

#[test]
fn entry_parse_refusals() {
    for v in vectors("cart-entry-parse.json", "cart-entry-parse") {
        let name = s(&v, "name");
        assert_eq!(v["error"], error_name(name, CartEntry::parse(&unhex(s(&v, "bytes")))), "{name}");
    }
}

// ---- slots, the previous secret and the walk back (§6.3) ------------------------------------------------------------

fn reader_of(v: &Value) -> Reader {
    if let Some(m) = v.get("member") {
        return Reader::member(n(m, "membership_id"), &member_of(&m["keys"]));
    }
    let i = &v["invite"];
    Reader::invite(&n(i, "vault_id"), &InviteKeys::derive(&InviteSecret::restore(&n(i, "s"))))
}

fn recipients_of(v: &Value) -> Vec<Recipient> {
    v.as_array().unwrap().iter().map(|r| Recipient { label: n(r, "label"), pk: n(r, "pk") }).collect()
}

#[test]
fn slots_previous_secrets_and_walk_back() {
    for v in vectors("cart-slot.json", "cart-slot") {
        let name = s(&v, "name");
        match s(&v, "op") {
            "seal" => {
                let head = unhex(s(&v, "head"));
                let ikm = v["ikm"].as_array().unwrap().iter().map(|i| unhex(i.as_str().unwrap()));
                let mut rng = Script::new(ikm);
                let slots = raw::seal_slots(
                    &n(&v, "vault_id"),
                    number(&v, "index"),
                    number(&v, "generation") as u32,
                    &head,
                    &n(&v, "secret"),
                    &recipients_of(&v["recipients"]),
                    &mut rng,
                )
                .unwrap();
                rng.assert_drained();
                let want: Vec<Slot> = v["slots"].as_array().unwrap().iter().map(slot_of).collect();
                assert_eq!(slots, want, "{name}");
            }
            "seal_refused" => {
                let recipients = match v["count"].as_u64() {
                    Some(count) => (0..count).map(|i| Recipient { label: [i as u8; 16], pk: [9; 32] }).collect(),
                    None => recipients_of(&v["recipients"]),
                };
                let got = raw::seal_slots(&[0; 16], 1, 2, b"", &[0; 32], &recipients, &mut Script::new([]));
                assert_eq!(v["error"], error_name(name, got), "{name}");
            }
            "open" => {
                let entry = CartEntry::parse(&unhex(s(&v, "entry"))).unwrap();
                let mut reader = reader_of(&v["reader"]);
                if let Some(h) = v["holding"].as_object() {
                    let h = Value::Object(h.clone());
                    let g = number(&h, "generation") as u32;
                    reader = reader.holding(&raw::generation_keys(&entry.head.vault_id, g, &n(&h, "secret")));
                }
                let previous: Option<[u8; 32]> = v["previous_commitment"].as_str().map(unhex_n);
                let got = match raw::open_entry_secrets(&entry, &reader, previous.as_ref()) {
                    Ok(Some(s)) => serde_json::json!({
                        "secret": hex(s.new_keys().secret()),
                        "previous_secret": s.previous_keys().map(|k| hex(k.secret())),
                    }),
                    Ok(None) => Value::String("none".into()),
                    Err(why) => serde_json::json!({ "refuse": format!("{why:?}") }),
                };
                assert_eq!(got, v["result"], "{name}");
            }
            "walk_back" => {
                let from = raw::generation_keys(&n(&v, "vault_id"), number(&v, "generation") as u32, &n(&v, "secret"));
                let entries: Vec<CartEntry> = v["entries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|e| CartEntry::parse(&unhex(e.as_str().unwrap())).unwrap())
                    .collect();
                let commitments: Vec<[u8; 32]> =
                    v["commitments"].as_array().unwrap().iter().map(|c| unhex_n(c.as_str().unwrap())).collect();
                let got = match raw::walk_back(&from, &entries, &commitments) {
                    Ok(keys) => serde_json::json!({
                        "secrets": keys.iter().map(|k| hex(k.secret())).collect::<Vec<_>>(),
                    }),
                    Err(why) => serde_json::json!({ "refuse": format!("{why:?}") }),
                };
                assert_eq!(got, v["result"], "{name}");
            }
            other => panic!("{name}: no op {other}"),
        }
    }
}

#[test]
fn lookup_bodies() {
    let (mut positives, mut refusals) = (0, 0);
    for v in vectors("cart-wire.json", "cart-wire") {
        let name = s(&v, "name");
        let body = unhex(s(&v, "body"));
        match s(&v, "op") {
            "lookup" => {
                let pairs: Vec<([u8; 16], [u8; 16])> = v["fields"]["pairs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| (n(p, "membership_id"), n(p, "tag")))
                    .collect();
                assert_eq!(hex(&wire::encode_lookup(&pairs).unwrap()), hex(&body), "{name}");
                assert_eq!(wire::parse_lookup(&body), Ok(pairs), "{name}");
                positives += 1;
            }
            "lookup_refused" => {
                assert_eq!(error_name(name, wire::parse_lookup(&body)), s(&v, "error"), "{name}");
                refusals += 1;
            }
            other => panic!("{name}: {other}"),
        }
    }
    println!("cart wire: {positives} bodies both ways, {refusals} refused");
    assert!(positives >= 3 && refusals >= 10, "the vectors are the point: {positives} and {refusals}");
}

/// The encoder refuses what no parser would read back.
#[test]
fn a_lookup_encoder_writes_only_what_its_parser_reads() {
    let pairs = |count: u8| (0..count).map(|i| ([1; 16], [i; 16])).collect::<Vec<_>>();
    assert_eq!(wire::encode_lookup(&[]), Err(Error::WireLookupCount));
    assert_eq!(wire::encode_lookup(&pairs(65)), Err(Error::WireLookupCount));
    assert!(wire::encode_lookup(&pairs(64)).is_ok());
    for unordered in
        [[([1; 16], [2; 16]), ([1; 16], [1; 16])], [([2; 16], [1; 16]), ([1; 16], [9; 16])], [([1; 16], [1; 16]); 2]]
    {
        assert_eq!(wire::encode_lookup(&unordered), Err(Error::WireLookupOrder), "{unordered:?}");
    }
}
