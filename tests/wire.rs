//! `wire.json` and `qr-text.json`, read as data like `vectors.rs` does: an encoder writes each positive body from its
//! fields, a parser reads the fields from it, and a parser refuses each negative body for the named reason. Then what
//! the vectors cannot say: a parser that is handed bytes after its structure never reads them as another's.

mod common;

use aeyo_vault::{
    Error,
    pairing::{self, NewDevice, Offer},
    wire::{self, Conflict, Head},
};
use common::*;
use serde_json::Value;

fn vectors(file: &str, kind: &str) -> Vec<Value> {
    let f = load(file);
    assert_eq!(f["kind"], kind, "{file}");
    assert!(f["about"].as_str().is_some_and(|a| !a.is_empty()));
    f["vectors"].as_array().unwrap().clone()
}

fn num(v: &Value, key: &str) -> u64 {
    s(v, key).parse().unwrap()
}

fn head_of(v: &Value) -> Head {
    Head { index: num(v, "index"), hash: unhex_n(s(v, "hash")) }
}

/// The error a refusal vector names, as the crate spells it.
fn named(v: &Value) -> String {
    s(v, "error").to_string()
}

fn err<T: std::fmt::Debug>(got: Result<T, Error>, name: &Value) -> String {
    format!("{:?}", got.expect_err(&format!("{name} must be refused")))
}

#[test]
fn wire_bodies() {
    let (mut positives, mut refusals) = (0, 0);
    for v in vectors("wire.json", "wire") {
        let (name, op) = (&v["name"], s(&v, "op"));
        if let Some(op) = op.strip_suffix("_refused") {
            let body = unhex(s(&v, "body"));
            let got = match op {
                "head" => err(Head::parse(&body), name),
                "entries" => err(wire::parse_entries(&body), name),
                "page" => err(wire::parse_page(&body), name),
                "conflict" => err(wire::parse_conflict(&body), name),
                "created" => err(wire::parse_created(&body), name),
                "lookup" => err(wire::parse_lookup(&body), name),
                other => panic!("{name}: {other}"),
            };
            assert_eq!(got, named(&v), "{name}");
            refusals += 1;
            continue;
        }
        let (fields, body) = (&v["fields"], unhex(s(&v, "body")));
        match op {
            "head" => {
                let head = head_of(fields);
                assert_eq!(hex(&head.encode()), hex(&body), "{name}");
                assert_eq!(Head::parse(&body), Ok(head), "{name}");
            }
            "entries" => {
                let entries: Vec<Vec<u8>> =
                    fields["entries"].as_array().unwrap().iter().map(|e| unhex(e.as_str().unwrap())).collect();
                let slices: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
                assert_eq!(hex(&wire::encode_entries(&slices).unwrap()), hex(&body), "{name}");
                assert_eq!(wire::parse_entries(&body).unwrap(), slices, "{name}");
            }
            "page" => {
                let head = head_of(&fields["head"]);
                let batches: Vec<(u64, Vec<u8>)> = fields["batches"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|b| (num(b, "seq"), unhex(s(b, "envelope"))))
                    .collect();
                let slices: Vec<(u64, &[u8])> = batches.iter().map(|(n, e)| (*n, e.as_slice())).collect();
                assert_eq!(hex(&wire::encode_page(&head, &slices).unwrap()), hex(&body), "{name}");
                let page = wire::parse_page(&body).unwrap();
                assert_eq!((page.head, page.batches), (head, slices), "{name}");
            }
            "conflict" => {
                let conflict = match fields["reason"].as_u64().unwrap() {
                    1 => Conflict::Generation(head_of(&fields["head"])),
                    2 => Conflict::Number,
                    r => panic!("{name}: reason {r}"),
                };
                assert_eq!(hex(&wire::encode_conflict(&conflict)), hex(&body), "{name}");
                assert_eq!(wire::parse_conflict(&body), Ok(conflict), "{name}");
            }
            "created" => {
                let number = num(fields, "number");
                assert_eq!(hex(&wire::encode_created(number)), hex(&body), "{name}");
                assert_eq!(wire::parse_created(&body), Ok(number), "{name}");
            }
            "lookup" => {
                let pairs: Vec<([u8; 16], u64)> =
                    fields["pairs"].as_array().unwrap().iter().map(|p| (unhex_n(s(p, "d")), num(p, "n"))).collect();
                assert_eq!(hex(&wire::encode_lookup(&pairs).unwrap()), hex(&body), "{name}");
                assert_eq!(wire::parse_lookup(&body).unwrap(), pairs, "{name}");
            }
            other => panic!("{name}: {other}"),
        }
        positives += 1;
    }
    println!("wire: {positives} bodies both ways, {refusals} refused");
    assert!(positives >= 12 && refusals >= 30, "the vectors are the point: {positives} and {refusals}");
}

/// The encoders refuse what no parser would read back: a lookup of no pair or of more than 64, a page of over 65535.
#[test]
fn an_encoder_writes_only_what_its_parser_reads() {
    assert_eq!(wire::encode_lookup(&[]), Err(Error::WireLookupCount));
    assert_eq!(wire::encode_lookup(&(1..=65).map(|n| ([1; 16], n)).collect::<Vec<_>>()), Err(Error::WireLookupCount));
    assert!(wire::encode_lookup(&(1..=64).map(|n| ([1; 16], n)).collect::<Vec<_>>()).is_ok());
    // A lookup is strictly ascending by `d` then `n`: a repeat or a descent is no lookup the service reads (§13.3).
    for pairs in [vec![([1; 16], 2), ([1; 16], 1)], vec![([1; 16], 1), ([1; 16], 1)], vec![([2; 16], 1), ([1; 16], 9)]]
    {
        assert_eq!(wire::encode_lookup(&pairs), Err(Error::WireLookupOrder), "{pairs:?}");
    }
    assert!(wire::encode_lookup(&[([1; 16], 9), ([2; 16], 1)]).is_ok());
    let head = Head { index: 0, hash: [0; 32] };
    let rows: Vec<(u64, &[u8])> = (0..=u64::from(u16::MAX)).map(|n| (n, &[][..])).collect();
    assert_eq!(wire::encode_page(&head, &rows), Err(Error::WireTooLarge));
    assert!(wire::encode_page(&head, &rows[..usize::from(u16::MAX)]).is_ok());
}

#[test]
fn qr_text() {
    let (mut texts, mut parsed, mut refused) = (0, 0, 0);
    for v in vectors("qr-text.json", "qr-text") {
        let name = &v["name"];
        match s(&v, "op") {
            "qr_text" => {
                let p256 = aeyo_vault::keys::decompress_p256(&unhex_n(s(&v, "p256_compressed"))).unwrap();
                let me = NewDevice::from_fields(p256, unhex_n(s(&v, "hpke")), [0; 32]);
                let offer = Offer::draw(&mut Script::one(&unhex(s(&v, "s"))));
                let name_text = String::from_utf8(unhex(s(&v, "device_name"))).unwrap();
                let text = pairing::qr_text(&me, &offer, &name_text).unwrap();
                assert_eq!(text, s(&v, "text"), "{name}");
                assert_eq!(text.len() as u64, v["length"].as_u64().unwrap(), "{name}");
                assert!(text.len() <= 182, "{name}: version 10-M holds 213 bytes");
                // The text is the prefix, then the payload `pairing.json` pins, in base64url.
                assert!(text.starts_with("https://aeyo.app/p#"), "{name}");
                assert_eq!(
                    hex(&aeyo_vault::b64::decode(&text["https://aeyo.app/p#".len()..]).unwrap()),
                    hex(&pairing::encode_qr(&me, &offer, &name_text).unwrap())
                );
                texts += 1;
            }
            "qr_text_parse" => {
                let result = &v["result"];
                match pairing::parse_qr_text(s(&v, "text")) {
                    Ok(q) => {
                        let p = &result["parsed"];
                        assert_eq!(
                            [
                                hex(q.device_id()),
                                hex(q.p256()),
                                hex(q.hpke()),
                                hex(q.s()),
                                hex(q.mailbox()),
                                hex(q.name().as_bytes())
                            ],
                            ["device_id", "p256", "hpke", "s", "m", "device_name"].map(|k| s(p, k).to_string()),
                            "{name}"
                        );
                        parsed += 1;
                    }
                    Err(e) => {
                        assert_eq!(result["error"], format!("{e:?}"), "{name}");
                        refused += 1;
                    }
                }
            }
            other => panic!("{name}: {other}"),
        }
    }
    println!("qr text: {texts} written, {parsed} parsed, {refused} refused");
    assert_eq!((texts, parsed >= 3, refused >= 10), (4, true, true));
}
