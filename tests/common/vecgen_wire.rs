//! The vector generator for §13.3's bodies (`wire.json`), format 2's lookup body (`cart-wire.json`, `CART.md` §9.3) and
//! §7's QR payload as text (`qr-text.json`). The bodies are
//! concatenated here by hand, from the structures the spec writes, so the crate's encoders are checked against a second
//! route; the QR text is the crate's own `qr_text`, whose inner bytes `pairing.json` already pins.

use super::vecgen::{err_name, file, stream};
use super::vecgen_log::{Dev, dev};
use super::{Script, hex};
use aeyo_vault::{
    b64,
    pairing::{self, NewDevice, Offer},
};
use serde_json::{Value, json};

fn be<const N: usize>(n: u64) -> Vec<u8> {
    n.to_be_bytes()[8 - N..].to_vec()
}

fn head_bytes(index: u64, hash: &[u8]) -> Vec<u8> {
    [be::<8>(index), hash.to_vec()].concat()
}

fn sized(bytes: &[u8]) -> Vec<u8> {
    [be::<4>(bytes.len() as u64), bytes.to_vec()].concat()
}

/// A structure that must come out of an encoder and a parser the same: its fields, as the vector gives them.
fn positive(op: &str, name: &str, fields: Value, body: &[u8]) -> Value {
    json!({ "op": op, "name": name, "fields": fields, "body": hex(body) })
}

/// A body a parser refuses, and why.
fn refused(op: &str, name: &str, body: &[u8], error: &str) -> Value {
    json!({ "op": format!("{op}_refused"), "name": name, "body": hex(body), "error": error })
}

fn wire_vectors() -> Value {
    let mut v = vec![];
    let hash: Vec<u8> = stream("wire head hash", 32);

    // head
    let head = head_bytes(7, &hash);
    v.push(positive(
        "head",
        "a head: the index and the hash of the newest entry",
        json!({ "index": "7", "hash": hex(&hash) }),
        &head,
    ));
    v.push(positive(
        "head",
        "a head of the largest index",
        json!({ "index": u64::MAX.to_string(), "hash": hex(&hash) }),
        &head_bytes(u64::MAX, &hash),
    ));
    v.push(refused("head", "a head one byte short", &head[..39], "WireTruncated"));
    v.push(refused("head", "a head with a byte after it", &[head.clone(), vec![0]].concat(), "WireTrailingBytes"));
    v.push(refused("head", "no body", &[], "WireTruncated"));

    // entries
    let e = [stream("wire entry 0", 5), stream("wire entry 1", 300), stream("wire entry 2", 1)];
    let entries = [be::<4>(3), sized(&e[0]), sized(&e[1]), sized(&e[2])].concat();
    v.push(positive(
        "entries",
        "three entries, in the order given",
        json!({ "entries": e.iter().map(|b| hex(b)).collect::<Vec<_>>() }),
        &entries,
    ));
    v.push(positive("entries", "no entries: a read from past the end", json!({ "entries": [] }), &be::<4>(0)));
    v.push(refused("entries", "the last entry one byte short", &entries[..entries.len() - 1], "WireTruncated"));
    v.push(refused(
        "entries",
        "a count of 4 over three entries",
        &[be::<4>(4), entries[4..].to_vec()].concat(),
        "WireTruncated",
    ));
    v.push(refused(
        "entries",
        "a count of 2 over three entries",
        &[be::<4>(2), entries[4..].to_vec()].concat(),
        "WireTrailingBytes",
    ));
    v.push(refused(
        "entries",
        "a length that overruns the body",
        &[be::<4>(1), be::<4>(10), vec![1; 9]].concat(),
        "WireTruncated",
    ));
    v.push(refused(
        "entries",
        "a count of 2^32 - 1 over one entry",
        &[be::<4>(u32::MAX as u64), sized(&e[0])].concat(),
        "WireTruncated",
    ));
    v.push(refused("entries", "a count cut short", &[0, 0, 1], "WireTruncated"));
    v.push(refused(
        "entries",
        "a byte after the last entry",
        &[entries.clone(), vec![0]].concat(),
        "WireTrailingBytes",
    ));

    // page
    let (b0, b1) = (stream("wire envelope 0", 40), stream("wire envelope 1", 4096));
    let page = [head.clone(), be::<2>(2), be::<8>(3), sized(&b0), be::<8>(9), sized(&b1)].concat();
    v.push(positive(
        "page",
        "a page: the head, then each batch's arrival sequence and envelope, ascending",
        json!({ "head": { "index": "7", "hash": hex(&hash) }, "batches": [{ "seq": "3", "envelope": hex(&b0) }, { "seq": "9", "envelope": hex(&b1) }] }),
        &page,
    ));
    v.push(positive(
        "page",
        "a page of no batches: the head alone, with a count of zero",
        json!({ "head": { "index": "7", "hash": hex(&hash) }, "batches": [] }),
        &[head.clone(), be::<2>(0)].concat(),
    ));
    v.push(refused("page", "a page with no count", &head, "WireTruncated"));
    v.push(refused("page", "the last envelope one byte short", &page[..page.len() - 1], "WireTruncated"));
    v.push(refused(
        "page",
        "a count of 3 over two batches",
        &[head.clone(), be::<2>(3), page[42..].to_vec()].concat(),
        "WireTruncated",
    ));
    v.push(refused(
        "page",
        "a count of 1 over two batches",
        &[head.clone(), be::<2>(1), page[42..].to_vec()].concat(),
        "WireTrailingBytes",
    ));
    v.push(refused("page", "a byte after the last envelope", &[page.clone(), vec![0]].concat(), "WireTrailingBytes"));

    // a batch's 409
    v.push(positive(
        "conflict",
        "reason 1, the generation is not the current one: the head follows",
        json!({ "reason": 1, "head": { "index": "7", "hash": hex(&hash) } }),
        &[vec![1], head.clone()].concat(),
    ));
    v.push(positive(
        "conflict",
        "reason 2, (d, n) holds another envelope: nothing follows",
        json!({ "reason": 2 }),
        &[2],
    ));
    v.push(refused("conflict", "reason 1 without its head", &[1], "WireTruncated"));
    v.push(refused(
        "conflict",
        "reason 1 with a byte missing from its head",
        &[vec![1], head[..39].to_vec()].concat(),
        "WireTruncated",
    ));
    v.push(refused(
        "conflict",
        "reason 2 with a head after it",
        &[vec![2], head.clone()].concat(),
        "WireTrailingBytes",
    ));
    v.push(refused(
        "conflict",
        "reason 1 with a byte after its head",
        &[vec![1], head.clone(), vec![0]].concat(),
        "WireTrailingBytes",
    ));
    v.push(refused("conflict", "reason 3", &[3], "WireReasonUnknown"));
    v.push(refused("conflict", "reason 0", &[0], "WireReasonUnknown"));
    v.push(refused("conflict", "no body", &[], "WireTruncated"));

    // a 201's number
    v.push(positive("created", "an index or arrival sequence", json!({ "number": "258" }), &be::<8>(258)));
    v.push(positive("created", "the largest", json!({ "number": u64::MAX.to_string() }), &[0xff; 8]));
    v.push(refused("created", "seven bytes", &[0; 7], "WireTruncated"));
    v.push(refused("created", "nine bytes", &[0; 9], "WireTrailingBytes"));

    // a lookup request
    // The pairs ascend by d then n (§13.3), so the two ids are taken in order.
    let (mut d0, mut d1): (Vec<u8>, Vec<u8>) = (stream("wire lookup d 0", 16), stream("wire lookup d 1", 16));
    if d0 > d1 {
        std::mem::swap(&mut d0, &mut d1);
    }
    let lookup = [vec![2], d0.clone(), be::<8>(5), d1.clone(), be::<8>(u64::MAX)].concat();
    v.push(positive(
        "lookup",
        "two pairs: d and n",
        json!({ "pairs": [{ "d": hex(&d0), "n": "5" }, { "d": hex(&d1), "n": u64::MAX.to_string() }] }),
        &lookup,
    ));
    let sixty_four: Vec<u8> =
        [vec![64], (0..64).flat_map(|i| [d0.clone(), be::<8>(i + 1)].concat()).collect()].concat();
    v.push(positive(
        "lookup",
        "64 pairs, the most",
        json!({ "pairs": (0..64).map(|i| json!({ "d": hex(&d0), "n": (i + 1).to_string() })).collect::<Vec<_>>() }),
        &sixty_four,
    ));
    v.push(refused("lookup", "a count of 0", &[0], "WireLookupCount"));
    v.push(refused(
        "lookup",
        "a count of 65",
        &[vec![65], (0..65).flat_map(|i| [d0.clone(), be::<8>(i + 1)].concat()).collect()].concat(),
        "WireLookupCount",
    ));
    v.push(refused("lookup", "no body", &[], "WireTruncated"));
    v.push(refused("lookup", "the last pair one byte short", &lookup[..lookup.len() - 1], "WireTruncated"));
    v.push(refused(
        "lookup",
        "a count of 3 over two pairs",
        &[vec![3], lookup[1..].to_vec()].concat(),
        "WireTruncated",
    ));
    v.push(refused(
        "lookup",
        "a count of 1 over two pairs",
        &[vec![1], lookup[1..].to_vec()].concat(),
        "WireTrailingBytes",
    ));
    v.push(refused("lookup", "a byte after the last pair", &[lookup.clone(), vec![0]].concat(), "WireTrailingBytes"));
    v.push(positive(
        "lookup",
        "one d with two numbers, ascending: d then n is the order",
        json!({ "pairs": [{ "d": hex(&d0), "n": "5" }, { "d": hex(&d0), "n": "6" }, { "d": hex(&d1), "n": "1" }] }),
        &[vec![3], d0.clone(), be::<8>(5), d0.clone(), be::<8>(6), d1.clone(), be::<8>(1)].concat(),
    ));
    let order = |pairs: &[(&Vec<u8>, u64)]| {
        [vec![pairs.len() as u8], pairs.iter().flat_map(|(d, n)| [(*d).clone(), be::<8>(*n)].concat()).collect()]
            .concat()
    };
    v.push(refused("lookup", "the ids descend", &order(&[(&d1, 1), (&d0, 2)]), "WireLookupOrder"));
    v.push(refused("lookup", "one id, the numbers descend", &order(&[(&d0, 6), (&d0, 5)]), "WireLookupOrder"));
    v.push(refused("lookup", "a pair repeated: the order is strict", &order(&[(&d0, 5), (&d0, 5)]), "WireLookupOrder"));
    v.push(refused(
        "lookup",
        "the numbers ascend but the ids descend after them",
        &order(&[(&d0, 9), (&d1, 1), (&d0, 10)]),
        "WireLookupOrder",
    ));

    file(
        "wire",
        "§13.3: the bodies the endpoints name. A 'head', 'entries', 'page', 'conflict' (a batch's 409), 'created' (a 201's number) or 'lookup' (the request) has its 'fields' and its 'body'; an encoder given the fields writes the body, and a parser given the body reads the fields. Numbers are decimal strings, since a u64 does not fit a JSON number. A '<op>_refused' vector is a body a parser refuses, with the Error variant: a body shorter than its structure, bytes after it, a lookup of no pair or of more than 64, a lookup whose pairs do not strictly ascend by d then n, or a conflict whose reason is neither 1 nor 2.",
        v,
    )
}

const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn compressed(d: &Dev) -> [u8; 33] {
    d.sk.verifying_key().to_sec1_point(true).as_bytes().try_into().unwrap()
}

fn qr_text_vectors() -> Value {
    let mut v = vec![];
    let x = dev("X");
    let nd = NewDevice::restore(&x.p256, &x.hpke_sk).unwrap();
    let s: [u8; 32] = super::vecgen::seed("pairing secret s");
    let offer = Offer::draw(&mut Script::one(&s));

    let encode = |name: &str, v: &mut Vec<Value>| {
        let text = pairing::qr_text(&nd, &offer, name).unwrap();
        v.push(json!({
            "op": "qr_text", "name": format!("name {name:?}"), "p256_compressed": hex(&compressed(&x)),
            "hpke": hex(&x.hpke_pk), "s": hex(&s), "device_name": hex(name.as_bytes()),
            "text": text, "length": text.len(),
        }));
        text
    };
    let ordinary = encode("Xavi’s phone", &mut v);
    let longest = encode("abcdefghijklmnopqrstuvwx", &mut v);
    assert_eq!(longest.len(), 182, "the prefix's 19 characters and 122 bytes' 163, within version 10-M's 213 bytes");
    let shortest = encode("a", &mut v);
    // A name of 3 bytes makes 101 bytes, which standard base64 pads.
    let padded_name = encode("abc", &mut v);

    let parse = |name: &str, text: &str, v: &mut Vec<Value>| {
        let result = match pairing::parse_qr_text(text) {
            Ok(q) => json!({ "parsed": {
                "device_id": hex(q.device_id()), "p256": hex(q.p256()), "hpke": hex(q.hpke()), "s": hex(q.s()), "m": hex(q.mailbox()),
                "device_name": hex(q.name().as_bytes()),
            } }),
            Err(e) => json!({ "error": err_name(e) }),
        };
        v.push(json!({ "op": "qr_text_parse", "name": name, "text": text, "result": result }));
    };
    parse("text as the writer makes it", &ordinary, &mut v);
    parse("the longest text, 182 characters", &longest, &mut v);
    parse("the shortest text: a name of one byte", &shortest, &mut v);
    let replace = |text: &str, at: usize, c: char| {
        let mut chars: Vec<char> = text.chars().collect();
        chars[pairing::QR_PREFIX.len() + at] = c;
        chars.into_iter().collect::<String>()
    };
    parse("padding after a text that standard base64 would pad", &format!("{padded_name}=="), &mut v);
    parse("a plus, which is standard base64's and not the url alphabet's", &replace(&ordinary, 10, '+'), &mut v);
    parse("a slash, likewise", &replace(&ordinary, 10, '/'), &mut v);
    parse("a space", &replace(&ordinary, 10, ' '), &mut v);
    parse(
        "a character that is not ASCII, in the same length",
        &format!("{}é{}", &ordinary[..pairing::QR_PREFIX.len() + 10], &ordinary[pairing::QR_PREFIX.len() + 12..]),
        &mut v,
    );
    parse("183 characters, one more than a payload holds", &format!("{longest}A"), &mut v);
    // The payload before the device id and `m` were dropped from it: 154 bytes, 225 characters.
    let old_payload: Vec<u8> =
        [&[1u8][..], &x.id, &compressed(&x), &x.hpke_pk, &s, &[0x4d; 16], b"abcdefghijklmnopqrstuvwx"].concat();
    assert_eq!(old_payload.len(), 154);
    parse(
        "the old payload, 154 bytes with a device id and m: 225 characters",
        &format!("{}{}", pairing::QR_PREFIX, b64::encode(&old_payload)),
        &mut v,
    );
    parse("a long text of the alphabet only", &format!("{}{}", pairing::QR_PREFIX, "A".repeat(1000)), &mut v);
    let body = &ordinary[pairing::QR_PREFIX.len()..];
    parse("the payload's base64url with no prefix", body, &mut v);
    parse("the prefix with no bytes after it", pairing::QR_PREFIX, &mut v);
    parse("a prefix with no fragment marker", &format!("https://aeyo.app/p{body}"), &mut v);
    parse("a prefix of http", &format!("http://aeyo.app/p#{body}"), &mut v);
    parse("a prefix in capitals", &format!("HTTPS://AEYO.APP/P#{body}"), &mut v);
    parse("a prefix of another host", &format!("https://aeyo.ca/p#{body}"), &mut v);
    parse("a prefix of another path", &format!("https://aeyo.app/q#{body}"), &mut v);
    parse("the prefix twice", &format!("{}{ordinary}", pairing::QR_PREFIX), &mut v);
    parse("a length one more than a multiple of 4", &ordinary[..ordinary.len() - 3], &mut v);
    // The longest text ends in a character whose low 4 bits no byte uses: set one, keeping the alphabet.
    let spare = ALPHABET.find(longest.chars().last().unwrap()).unwrap() | 1;
    let tweaked = format!("{}{}", &longest[..longest.len() - 1], ALPHABET.chars().nth(spare).unwrap());
    parse("the last character carries a bit no byte uses", &tweaked, &mut v);
    let mut bytes = b64::decode(body).unwrap();
    bytes.push(0);
    parse(
        "a payload with a zero byte at the end of its name",
        &format!("{}{}", pairing::QR_PREFIX, b64::encode(&bytes)),
        &mut v,
    );
    parse("empty", "", &mut v);

    file(
        "qr-text",
        "§7: the QR payload as the text a scanner returns: the prefix 'https://aeyo.app/p#' and the base64url without padding of the payload 'pairing.json' pins. 'qr_text' gives the device's keys and the offer and the text, 'qr_text_parse' reads a text or refuses it. At most 182 characters: the prefix's 19 and a payload of 122 bytes' 163.",
        v,
    )
}

fn cart_wire_vectors() -> Value {
    let mut v = vec![];
    // The pairs ascend by membership id then tag (§9.3), so each set is taken in order.
    let mut ids = [stream("cart wire membership 0", 16), stream("cart wire membership 1", 16)];
    let mut tags = [stream("cart wire tag 0", 16), stream("cart wire tag 1", 16)];
    ids.sort();
    tags.sort();
    let [m0, m1] = ids;
    let [t0, t1] = tags;
    let body = |pairs: &[(&Vec<u8>, &Vec<u8>)]| {
        [vec![pairs.len() as u8], pairs.iter().flat_map(|(m, t)| [(*m).clone(), (*t).clone()].concat()).collect()]
            .concat()
    };
    let fields = |pairs: &[(&Vec<u8>, &Vec<u8>)]| json!({ "pairs": pairs.iter().map(|(m, t)| json!({ "membership_id": hex(m), "tag": hex(t) })).collect::<Vec<_>>() });
    let mut add = |name: &str, pairs: &[(&Vec<u8>, &Vec<u8>)]| {
        v.push(positive("lookup", name, fields(pairs), &body(pairs)));
    };
    // The higher tag of the lower id comes before the lower tag of the higher id: the id is the order's first part.
    let two = [(&m0, &t1), (&m1, &t0)];
    add("two pairs: a membership id and a tag, the ids ascending and the tags not", &two);
    add("one membership with two tags, ascending", &[(&m0, &t0), (&m0, &t1), (&m1, &t0)]);
    let many: Vec<Vec<u8>> = (0..65u8).map(|i| [vec![i], vec![0; 15]].concat()).collect();
    let pairs: Vec<(&Vec<u8>, &Vec<u8>)> = many.iter().map(|t| (&m0, t)).collect();
    add("64 pairs, the most", &pairs[..64]);

    let lookup = body(&two);
    v.push(refused("lookup", "a count of 0", &[0], "WireLookupCount"));
    v.push(refused("lookup", "a count of 65", &body(&pairs), "WireLookupCount"));
    v.push(refused("lookup", "no body", &[], "WireTruncated"));
    v.push(refused("lookup", "the last pair one byte short", &lookup[..lookup.len() - 1], "WireTruncated"));
    v.push(refused(
        "lookup",
        "a count of 3 over two pairs",
        &[vec![3], lookup[1..].to_vec()].concat(),
        "WireTruncated",
    ));
    v.push(refused(
        "lookup",
        "a count of 1 over two pairs",
        &[vec![1], lookup[1..].to_vec()].concat(),
        "WireTrailingBytes",
    ));
    v.push(refused("lookup", "a byte after the last pair", &[lookup.clone(), vec![0]].concat(), "WireTrailingBytes"));
    v.push(refused("lookup", "the ids descend", &body(&[(&m1, &t0), (&m0, &t1)]), "WireLookupOrder"));
    v.push(refused("lookup", "one id, the tags descend", &body(&[(&m0, &t1), (&m0, &t0)]), "WireLookupOrder"));
    v.push(refused(
        "lookup",
        "a pair repeated: the order is strict",
        &body(&[(&m0, &t0), (&m0, &t0)]),
        "WireLookupOrder",
    ));

    file(
        "cart-wire",
        "CART.md §9.3: the lookup's request body, format 2's one body of its own; its head, page, 409 and 201 are SPEC §13.3's ('wire.json'). A 'lookup' has its 'fields' and its 'body': an encoder given the fields writes the body, and a parser given the body reads the fields. A 'lookup_refused' is a body a parser refuses, with the Error variant: a lookup of no pair or of more than 64, a body shorter than its count says, bytes after its last pair, or pairs that do not strictly ascend by membership id then tag.",
        v,
    )
}

pub fn all() -> Vec<(&'static str, Value)> {
    vec![("wire.json", wire_vectors()), ("qr-text.json", qr_text_vectors()), ("cart-wire.json", cart_wire_vectors())]
}
