//! The vector generator for format 2's sealed batch envelope (`CART.md` §5): batches and snapshot parts end to end,
//! each refusal and hold, the writer's refusals, and a reseal under a later generation. A broken envelope is built by
//! hand from the good one, so it breaks one rule. `tests/independent.rs` recomputes the accepted ones from the text.

use super::vecgen::{err_name, file, seed, stream};
use super::{Script, hex, load, unhex};
use aeyo_vault::{
    aead,
    cart::{
        derive::GenerationKeys,
        envelope::{self, Batch},
        ids,
        keys::{AccountRoot, JoinValue, MemberKeys},
        snapshot::{Coverage, LaneCoverage, Range, Snapshot},
    },
    derive::GenerationKeys as PrivateKeys,
    eddsa,
    envelope::{MAX_ENVELOPE, size_class},
    vectors::cart as raw,
};
use ring::digest;
use serde_json::{Value, json};

/// A membership of one vault, with its keys under one root.
#[derive(Clone)]
pub struct Member {
    pub j: JoinValue,
    pub root: AccountRoot,
    pub keys: MemberKeys,
}

impl Member {
    pub fn new(root_label: &str, j: JoinValue) -> Member {
        let root = account_root(root_label);
        let keys = MemberKeys::derive(&j, &root);
        Member { j, root, keys }
    }

    pub fn json(&self) -> Value {
        json!({ "j": hex(self.j.as_bytes()), "account_root": hex(self.root.as_bytes()) })
    }

    pub fn seed(&self) -> [u8; 32] {
        raw::member_secrets(&self.keys).0
    }
}

pub fn account_root(label: &str) -> AccountRoot {
    let private = PrivateKeys::from_secret(&seed("cart private vault id"), 1, &seed(label));
    raw::account_root(private.prk(), private.generation())
}

struct Fixture {
    vault_id: [u8; 16],
    membership_id: [u8; 16],
    member: Member,
    /// The same membership after a re-key, under a newer root.
    rekeyed: Member,
    lane: [u8; 16],
    keys: GenerationKeys,
    secret: [u8; 32],
}

fn fixture() -> Fixture {
    let cart: [u8; 16] = seed("cart envelope cart id");
    let root = account_root("cart envelope private secret");
    let j = JoinValue::for_share(&root, &cart);
    let member = Member::new("cart envelope private secret", j.clone());
    let vault_id = ids::vault_id(member.keys.signing_public());
    let membership_id = ids::member_id(&vault_id, member.keys.signing_public());
    let secret = seed("cart envelope generation secret");
    Fixture {
        vault_id,
        membership_id,
        rekeyed: Member::new("cart envelope private secret two", j),
        member,
        lane: seed("cart envelope lane"),
        keys: raw::generation_keys(&vault_id, 2, &secret),
        secret,
    }
}

/// The inner plaintext up to the signature, as `CART.md` §5.1 lays it out, written by hand so a vector can break it.
fn inner_prefix(kind: u8, lane: &[u8; 16], n: u64, prev: &[u8; 32], payload: &[u8], tail: &[u8]) -> Vec<u8> {
    let mut out = vec![2u8, kind];
    out.extend_from_slice(lane);
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(prev);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(tail);
    out
}

/// A record as a vector names it: its membership's and lane's byte, and its ranges.
type Record<'a> = (u8, u8, &'a [(u64, u64)]);

/// Coverage as bytes, in the order given, with nothing checked.
fn coverage_bytes(lanes: &[Record]) -> Vec<u8> {
    let mut out = (lanes.len() as u32).to_be_bytes().to_vec();
    for (membership, lane, ranges) in lanes {
        out.extend_from_slice(&[*membership; 16]);
        out.extend_from_slice(&[*lane; 16]);
        out.extend_from_slice(&[0xaa; 32]);
        out.extend_from_slice(&(ranges.len() as u16).to_be_bytes());
        for (first, last) in *ranges {
            out.extend_from_slice(&first.to_be_bytes());
            out.extend_from_slice(&last.to_be_bytes());
        }
    }
    out
}

fn part_tail(part: u16, parts: u16, coverage: &[u8]) -> Vec<u8> {
    [&part.to_be_bytes()[..], &parts.to_be_bytes(), coverage].concat()
}

/// What the header of a hand-built envelope says, which `seal` takes apart from what the plaintext says.
struct Top {
    membership_id: [u8; 16],
    tag: [u8; 16],
}

impl Fixture {
    fn top(&self, n: u64) -> Top {
        Top { membership_id: self.membership_id, tag: ids::lane_tag(&self.vault_id, &self.lane, n) }
    }

    fn sign(&self, prefix: &[u8]) -> [u8; 64] {
        eddsa::sign(&self.member.seed(), &envelope::signed_message(&self.vault_id, &self.membership_id, prefix))
    }

    /// The length the inner plaintext is padded to, for a signed prefix of `len` bytes.
    fn class_inner(&self, len: usize) -> usize {
        (size_class((86 + len + 64 + 16) as u64) - 86 - 16) as usize
    }

    fn signed_and_padded(&self, prefix: &[u8]) -> Vec<u8> {
        let mut inner = prefix.to_vec();
        inner.extend_from_slice(&self.sign(prefix));
        inner.resize(self.class_inner(prefix.len()), 0);
        inner
    }

    fn seal(&self, top: &Top, r: &[u8; 32], inner: &[u8]) -> Vec<u8> {
        let header = envelope::Header {
            vault_id: self.vault_id,
            generation: 2,
            membership_id: top.membership_id,
            tag: top.tag,
            r: *r,
            latest: None,
        }
        .encode();
        let mut out = header.to_vec();
        out.extend_from_slice(&aead::seal_object(&raw::object_key(self.keys.batch_root(), r), &header, inner));
        out
    }

    /// A whole envelope from a prefix, correct in all but what the prefix says.
    fn envelope(&self, n: u64, r: &[u8; 32], prefix: &[u8]) -> Vec<u8> {
        self.seal(&self.top(n), r, &self.signed_and_padded(prefix))
    }

    fn lookup(&self) -> Value {
        json!({ "batch_root": hex(self.keys.batch_root()), "author_key": hex(self.member.keys.signing_public()) })
    }

    fn batch<'a>(&self, n: u64, prev: [u8; 32], payload: &'a [u8], snapshot: Option<&'a Snapshot>) -> Batch<'a> {
        Batch {
            vault_id: self.vault_id,
            membership_id: self.membership_id,
            lane: self.lane,
            n,
            prev,
            payload,
            snapshot,
        }
    }
}

pub fn snapshot_json(s: &Option<&Snapshot>) -> Value {
    let Some(s) = s else {
        return Value::Null;
    };
    let coverage = s.coverage.as_ref().map(|c| {
        c.lanes
            .iter()
            .map(|l| {
                json!({
                    "membership_id": hex(&l.membership_id), "lane": hex(&l.lane), "tip": hex(&l.tip),
                    "ranges": l.ranges.iter().map(|r| json!([r.first, r.last])).collect::<Vec<_>>(),
                })
            })
            .collect::<Vec<_>>()
    });
    json!({ "part": s.part, "parts": s.parts, "coverage": coverage })
}

/// A batch end to end: every input, every derived byte, and the verdict `accept`.
fn accepted(f: &Fixture, name: &str, batch: &Batch, seen_under: Option<[u8; 16]>) -> (Value, [u8; 32]) {
    let r: [u8; 32] = seed(&format!("cart envelope r {name}"));
    let sealed = envelope::seal_batch(batch, &f.keys, &f.member.keys, &mut Script::one(&r)).unwrap();
    let m = batch.signed_message().unwrap();
    let hash = batch.hash().unwrap();
    let signature = f.sign(&batch.inner_prefix().unwrap());
    let unpadded = 86 + batch.inner_prefix().unwrap().len() + 64 + 16;
    let v = json!({
        "name": name, "vault_id": hex(&f.vault_id), "membership_id": hex(&f.membership_id), "lane": hex(&batch.lane),
        "n": batch.n, "prev": hex(&batch.prev), "payload": hex(batch.payload),
        "snapshot": snapshot_json(&batch.snapshot), "generation": 2, "generation_secret": hex(&f.secret),
        "batch_root": hex(f.keys.batch_root()), "r": hex(&r), "member": f.member.json(),
        "author_key": hex(f.member.keys.signing_public()), "tag": hex(&batch.tag()), "signed_message": hex(&m),
        "batch_hash": hex(&hash), "signature": hex(&signature), "unpadded_length": unpadded,
        "envelope_length": sealed.len(), "envelope": hex(&sealed), "seen_under": seen_under.map(|s| hex(&s)),
        "verdict": "accept",
    });
    (v, hash)
}

fn broken(name: &str, envelope: Vec<u8>, lookup: Value, vault_id: &[u8; 16], verdict: Value) -> Value {
    json!({ "name": name, "vault_id": hex(vault_id), "envelope": hex(&envelope), "lookup": lookup, "verdict": verdict })
}

fn refuse(why: &str) -> Value {
    json!({ "refuse": why })
}

fn hold(why: &str) -> Value {
    json!({ "hold": why })
}

/// The fixed inner fields before the payload.
const PREFIX: usize = 62;

fn envelope_vectors() -> Value {
    let f = fixture();
    let mut v = vec![];
    let payload = |name: &str, len: usize| stream(&format!("cart envelope payload {name}"), len);

    let first = payload("first", 100);
    let (p, h1) =
        accepted(&f, "the first batch of a lane, n = 1 (prev zeros)", &f.batch(1, [0; 32], &first, None), None);
    v.push(p);
    let at_floor = payload("floor", 3868);
    let (p, h2) = accepted(&f, "unpadded length 4096 exactly", &f.batch(2, h1, &at_floor, None), None);
    v.push(p);
    let past = payload("past the floor", 3869);
    let (p, h3) = accepted(&f, "unpadded length 4097: padded by Padme to 4352", &f.batch(3, h2, &past, None), None);
    v.push(p);
    let (p, h4) = accepted(&f, "an empty payload", &f.batch(4, h3, &[], None), None);
    v.push(p);
    let big = payload("big", 20000);
    let (p, h5) = accepted(&f, "a payload of 20000 bytes, in Padme's range", &f.batch(5, h4, &big, None), None);
    v.push(p);
    let small = payload("seen", 30);
    let (p, _) = accepted(
        &f,
        "a lane seen before under this membership is accepted",
        &f.batch(6, h5, &small, None),
        Some(f.membership_id),
    );
    v.push(p);

    // Broken envelopes, each from a good one.
    let n = 9;
    let prev = [0x11; 32];
    let body = payload("broken", 200);
    let good_prefix = inner_prefix(1, &f.lane, n, &prev, &body, &[]);
    let r: [u8; 32] = seed("cart envelope broken r");
    let good = f.envelope(n, &r, &good_prefix);
    let ok = f.lookup();

    let mut b = good.clone();
    b[0] = 4;
    v.push(broken(
        "hold: a format version this build does not know",
        b,
        ok.clone(),
        &f.vault_id,
        hold("UnknownFormatVersion"),
    ));
    let version_1 = load("envelope.json")["vectors"][0]["envelope"].as_str().unwrap().to_string();
    v.push(broken(
        "hold: a version-1 envelope, which format 2 does not know",
        unhex(&version_1),
        ok.clone(),
        &f.vault_id,
        hold("UnknownFormatVersion"),
    ));
    let mut b = good.clone();
    b[1] = 2;
    v.push(broken(
        "hold: an object kind this build does not know",
        b,
        ok.clone(),
        &f.vault_id,
        hold("UnknownObjectKind"),
    ));
    let mut b = good.clone();
    b[2] ^= 1;
    v.push(broken("refuse: another vault's id", b, ok.clone(), &f.vault_id, refuse("EnvelopeVaultMismatch")));
    v.push(broken(
        "refuse: shorter than a header and a tag",
        good[..101].to_vec(),
        ok.clone(),
        &f.vault_id,
        refuse("EnvelopeFieldsOverrun"),
    ));
    v.push(broken(
        "hold: the generation is not reachable yet",
        good.clone(),
        json!("unreachable"),
        &f.vault_id,
        hold("GenerationUnreachable"),
    ));
    v.push(broken(
        "refuse: no such membership in that generation",
        good.clone(),
        json!("not-member"),
        &f.vault_id,
        refuse("EnvelopeAuthorNotMember"),
    ));
    let mut b = good.clone();
    *b.last_mut().unwrap() ^= 1;
    v.push(broken("refuse: a tag byte changed", b, ok.clone(), &f.vault_id, refuse("AeadOpenFailed")));
    let mut b = good.clone();
    b[40] ^= 1;
    v.push(broken(
        "refuse: a header byte changed (the associated data)",
        b,
        ok.clone(),
        &f.vault_id,
        refuse("AeadOpenFailed"),
    ));

    let raw = |name: &str, prefix: &[u8], verdict: Value| {
        broken(name, f.envelope(n, &r, prefix), f.lookup(), &f.vault_id, verdict)
    };
    let mut prefix = good_prefix.clone();
    prefix[0] = 3;
    v.push(raw("hold: an inner version this build does not know", &prefix, hold("UnknownInnerVersion")));
    let mut prefix = good_prefix.clone();
    prefix[1] = 3;
    v.push(raw("hold: an inner kind this build does not know", &prefix, hold("UnknownInnerKind")));
    let inner_only = |name: &str, inner: Vec<u8>, verdict: Value| {
        broken(name, f.seal(&f.top(n), &r, &inner), f.lookup(), &f.vault_id, verdict)
    };
    v.push(inner_only(
        "refuse: an inner plaintext too short for its fixed fields",
        vec![2, 1],
        refuse("EnvelopeFieldsOverrun"),
    ));
    let mut inner = f.signed_and_padded(&good_prefix);
    inner[PREFIX - 4..PREFIX].copy_from_slice(&u32::MAX.to_be_bytes());
    v.push(inner_only("refuse: a payload length past the plaintext", inner, refuse("EnvelopeFieldsOverrun")));
    let exact = |extra: isize| {
        let mut inner = good_prefix.clone();
        inner.extend_from_slice(&f.sign(&good_prefix));
        inner.resize((f.class_inner(good_prefix.len()) as isize + extra) as usize, 0);
        inner
    };
    v.push(inner_only("refuse: padded one byte past the size class", exact(1), refuse("EnvelopeLengthNotClass")));
    v.push(inner_only("refuse: padded one byte short of the size class", exact(-1), refuse("EnvelopeLengthNotClass")));
    let mut unpadded = good_prefix.clone();
    unpadded.extend_from_slice(&f.sign(&good_prefix));
    v.push(inner_only("refuse: not padded at all", unpadded, refuse("EnvelopeLengthNotClass")));
    let mut inner = f.signed_and_padded(&good_prefix);
    *inner.last_mut().unwrap() = 1;
    v.push(inner_only("refuse: the last padding byte is not zero", inner, refuse("EnvelopePaddingNotZero")));
    let mut inner = f.signed_and_padded(&good_prefix);
    inner[good_prefix.len() + 64] = 1;
    v.push(inner_only("refuse: the first padding byte is not zero", inner, refuse("EnvelopePaddingNotZero")));

    let zero = inner_prefix(1, &f.lane, 0, &prev, &body, &[]);
    v.push(broken(
        "refuse: n is 0, signed and sealed as if it were a batch number",
        f.envelope(0, &r, &zero),
        ok.clone(),
        &f.vault_id,
        refuse("BatchNumberZero"),
    ));
    let chained = inner_prefix(1, &f.lane, 1, &prev, &body, &[]);
    v.push(broken(
        "refuse: a lane's first batch with a prev that is not zeros",
        f.envelope(1, &r, &chained),
        ok.clone(),
        &f.vault_id,
        refuse("FirstBatchPrevNotZero"),
    ));
    let mut inner = f.signed_and_padded(&good_prefix);
    inner[good_prefix.len() + 10] ^= 1;
    v.push(inner_only("refuse: a signature that does not verify", inner, refuse("EnvelopeSignatureInvalid")));
    let mut inner = good_prefix.clone();
    inner.extend_from_slice(&eddsa::sign(
        &f.rekeyed.seed(),
        &envelope::signed_message(&f.vault_id, &f.membership_id, &good_prefix),
    ));
    inner.resize(f.class_inner(good_prefix.len()), 0);
    v.push(inner_only("refuse: signed by another key than the log lists", inner, refuse("EnvelopeSignatureInvalid")));
    let mut top = f.top(n);
    top.membership_id[0] ^= 1;
    v.push(broken(
        "refuse: the header names another membership than the one signed",
        f.seal(&top, &r, &f.signed_and_padded(&good_prefix)),
        ok.clone(),
        &f.vault_id,
        refuse("EnvelopeSignatureInvalid"),
    ));
    let mut top = f.top(n);
    top.tag = ids::lane_tag(&f.vault_id, &f.lane, n + 1);
    v.push(broken(
        "refuse: the header's lane tag is that of another number",
        f.seal(&top, &r, &f.signed_and_padded(&good_prefix)),
        ok.clone(),
        &f.vault_id,
        refuse("LaneTagMismatch"),
    ));
    let mut seen = broken(
        "refuse: the lane was seen under another membership",
        good.clone(),
        ok.clone(),
        &f.vault_id,
        refuse("LaneOfAnotherMembership"),
    );
    seen["seen_under"] = json!(hex(&[0x55; 16]));
    v.push(seen);

    file(
        "cart-envelope",
        "CART.md §5: 'accept' vectors give every input and every derived byte; the others give an envelope, the vault it arrives at, the keys its header selects ('lookup': keys, 'unreachable' or 'not-member'), the membership a member has seen the lane under if any ('seen_under'), and the verdict: a refusal with its reason, or a hold. Each negative breaks one rule.",
        v,
    )
}

fn sample_coverage() -> Coverage {
    let lane = |m: u8, l: u8, ranges: &[(u64, u64)]| LaneCoverage {
        membership_id: [m; 16],
        lane: [l; 16],
        tip: seed(&format!("cart envelope tip {m} {l}")),
        ranges: ranges.iter().map(|&(first, last)| Range { first, last }).collect(),
    };
    Coverage { lanes: vec![lane(1, 2, &[(1, 4), (6, 6), (9, 12)]), lane(1, 3, &[(1, 1)]), lane(2, 1, &[(1, 7)])] }
}

fn snapshot_vectors() -> Value {
    let f = fixture();
    let mut v = vec![];
    let ops = stream("cart snapshot operations", 500);
    let one = Snapshot { part: 1, parts: 1, coverage: Some(sample_coverage()) };
    let (p, h) = accepted(
        &f,
        "a snapshot of one part, with coverage of three lanes",
        &f.batch(1, [0; 32], &ops, Some(&one)),
        None,
    );
    v.push(p);
    let first = Snapshot { part: 1, parts: 2, coverage: None };
    let (p, h1) = accepted(&f, "part 1 of 2: no coverage", &f.batch(2, h, &ops, Some(&first)), None);
    v.push(p);
    let last = Snapshot { part: 2, parts: 2, coverage: Some(sample_coverage()) };
    let (p, h2) = accepted(&f, "part 2 of 2: the coverage", &f.batch(3, h1, &ops, Some(&last)), None);
    v.push(p);
    let empty = Snapshot { part: 1, parts: 1, coverage: Some(Coverage::default()) };
    let (p, _) = accepted(&f, "coverage of no lane", &f.batch(4, h2, &ops, Some(&empty)), None);
    v.push(p);

    let n = 9;
    let prev = [0x11; 32];
    let body = stream("cart snapshot broken", 50);
    let r: [u8; 32] = seed("cart snapshot broken r");
    let raw = |name: &str, tail: Vec<u8>, verdict: Value| {
        let prefix = inner_prefix(2, &f.lane, n, &prev, &body, &tail);
        broken(name, f.envelope(n, &r, &prefix), f.lookup(), &f.vault_id, verdict)
    };
    let last_with = |coverage: Vec<u8>| part_tail(1, 1, &coverage);
    let good: &[(u64, u64)] = &[(1, 2)];
    for (name, part, parts) in [("part 0", 0, 1), ("a part past the parts", 2, 1), ("0 parts", 1, 0)] {
        v.push(raw(&format!("refuse: {name}"), part_tail(part, parts, &[]), refuse("SnapshotPartNumber")));
    }
    for (name, lanes, why) in [
        ("records descending by membership", vec![(2, 1, good), (1, 1, good)], "CoverageRecordOrder"),
        ("records descending by lane", vec![(1, 2, good), (1, 1, good)], "CoverageRecordOrder"),
        ("a record twice", vec![(1, 1, good), (1, 1, good)], "CoverageRecordOrder"),
        ("one lane under two memberships", vec![(1, 1, good), (2, 1, good)], "CoverageLaneRepeated"),
        ("a record with no range", vec![(1, 1, &[][..])], "CoverageNoRange"),
        ("a range from 0", vec![(1, 1, &[(0, 2)][..])], "CoverageRangeInvalid"),
        ("a range that ends before it starts", vec![(1, 1, &[(3, 2)][..])], "CoverageRangeInvalid"),
        ("ranges descending", vec![(1, 1, &[(5, 6), (1, 2)][..])], "CoverageRangeOrder"),
        ("ranges overlapping", vec![(1, 1, &[(1, 4), (4, 6)][..])], "CoverageRangeOrder"),
        ("ranges touching", vec![(1, 1, &[(1, 4), (5, 6)][..])], "CoverageRangeOrder"),
    ] {
        v.push(raw(&format!("refuse: {name}"), last_with(coverage_bytes(&lanes)), refuse(why)));
    }
    // These two end the plaintext inside the coverage: with no signature or padding after it, the count overruns.
    let overrun = |name: &str, coverage: Vec<u8>| {
        let inner = inner_prefix(2, &f.lane, n, &prev, &body, &last_with(coverage));
        let envelope = f.seal(&f.top(n), &r, &inner);
        broken(name, envelope, f.lookup(), &f.vault_id, refuse("EnvelopeFieldsOverrun"))
    };
    v.push(overrun("refuse: a lane count past the plaintext", u32::MAX.to_be_bytes().to_vec()));
    let mut counted = coverage_bytes(&[(1, 1, good)]);
    counted[68..70].copy_from_slice(&u16::MAX.to_be_bytes());
    v.push(overrun("refuse: a range count past the plaintext", counted));

    // What the writer refuses.
    let written = |name: &str, snapshot: Snapshot, why: &str| {
        let batch = f.batch(2, [0x11; 32], b"", Some(&snapshot));
        let got = envelope::seal_batch(&batch, &f.keys, &f.member.keys, &mut Script::new([]));
        assert_eq!(err_name(got.unwrap_err()), why, "{name}");
        json!({
            "op": "seal_refused", "name": name, "n": 2, "snapshot": snapshot_json(&Some(&snapshot)), "error": why,
        })
    };
    let cov = |ranges: &[(u64, u64)]| {
        let mut c = sample_coverage();
        c.lanes.truncate(1);
        c.lanes[0].ranges = ranges.iter().map(|&(first, last)| Range { first, last }).collect();
        Some(c)
    };
    v.push(written("writer: part 0", Snapshot { part: 0, parts: 1, coverage: None }, "SnapshotPartNumber"));
    v.push(written(
        "writer: a part past the parts",
        Snapshot { part: 3, parts: 2, coverage: None },
        "SnapshotPartNumber",
    ));
    v.push(written(
        "writer: coverage on a part that is not the last",
        Snapshot { part: 1, parts: 2, coverage: cov(&[(1, 2)]) },
        "SnapshotCoveragePlace",
    ));
    v.push(written(
        "writer: a last part without coverage",
        Snapshot { part: 2, parts: 2, coverage: None },
        "SnapshotCoveragePlace",
    ));
    v.push(written(
        "writer: ranges touching",
        Snapshot { part: 1, parts: 1, coverage: cov(&[(1, 2), (3, 4)]) },
        "CoverageRangeOrder",
    ));

    let mut twice = sample_coverage();
    twice.lanes[2].lane = twice.lanes[0].lane;
    v.push(written(
        "writer: one lane under two memberships",
        Snapshot { part: 1, parts: 1, coverage: Some(twice) },
        "CoverageLaneRepeated",
    ));

    file(
        "cart-snapshot",
        "CART.md §5.4: snapshot parts and coverage, end to end ('accept'), each envelope a reader refuses, and what a writer refuses ('seal_refused', with the part that was given).",
        v,
    )
}

fn seal_vectors() -> Value {
    let f = fixture();
    let r: [u8; 32] = seed("cart envelope-seal r");
    let mut v = vec![];
    let mut case = |name: &str, vault_id: [u8; 16], n: u64, prev: [u8; 32], payload_zeros: usize| {
        let payload = vec![0u8; payload_zeros];
        let mut batch = f.batch(n, prev, &payload, None);
        batch.vault_id = vault_id;
        let result = match envelope::seal_batch(&batch, &f.keys, &f.member.keys, &mut Script::one(&r)) {
            Ok(e) => json!({
                "envelope_length": e.len(), "envelope_sha256": hex(digest::digest(&digest::SHA256, &e).as_ref()),
            }),
            Err(e) => json!({ "error": err_name(e) }),
        };
        v.push(json!({
            "op": "seal", "name": name, "vault_id": hex(&vault_id), "keys_vault_id": hex(&f.vault_id),
            "generation": 2, "generation_secret": hex(&f.secret), "member": f.member.json(),
            "membership_id": hex(&f.membership_id), "lane": hex(&f.lane), "n": n, "prev": hex(&prev),
            "payload_zeros": payload_zeros, "r": hex(&r), "seal": result,
        }));
    };
    let vault = f.vault_id;
    // The envelope is 228 bytes longer than its payload, before padding.
    const OVERHEAD: usize = 86 + PREFIX + 64 + 16;
    let top = MAX_ENVELOPE as usize;
    let mut other = vault;
    other[0] ^= 1;
    case("keys of another vault than the batch's", other, 2, [7; 32], 10);
    case("n = 0 is refused", vault, 0, [0; 32], 10);
    case("n = 1 with a prev that is not zeros is refused", vault, 1, [1; 32], 10);
    case("n = 2 with a prev of zeros is sealed: only the first batch is held to it", vault, 2, [0; 32], 10);
    case("unpadded length 2^24 - 1 pads to 16 MiB exactly: sealed", vault, 3, [7; 32], top - 1 - OVERHEAD);
    case("unpadded length 2^24 is already a class, 16 MiB: sealed", vault, 3, [7; 32], top - OVERHEAD);
    case("unpadded length 2^24 + 1 pads to 16 MiB + 512 KiB: refused", vault, 3, [7; 32], top + 1 - OVERHEAD);

    // A queued batch and its reseal under a later generation, after a re-key.
    let payload = stream("cart reseal payload", 80);
    let batch = f.batch(5, [0x22; 32], &payload, None);
    let later = raw::generation_keys(&f.vault_id, 3, &seed("cart envelope generation secret two"));
    let (r1, r2): ([u8; 32], [u8; 32]) = (seed("cart reseal r"), seed("cart reseal r two"));
    let first = envelope::seal_batch(&batch, &f.keys, &f.member.keys, &mut Script::one(&r1)).unwrap();
    let second = envelope::seal_batch(&batch, &later, &f.rekeyed.keys, &mut Script::one(&r2)).unwrap();
    v.push(json!({
        "op": "reseal", "name": "a queued batch resealed at generation 3 after a re-key", "vault_id": hex(&f.vault_id),
        "membership_id": hex(&f.membership_id), "lane": hex(&f.lane), "n": 5, "prev": hex(&[0x22; 32]),
        "payload": hex(&payload), "batch_hash": hex(&batch.hash().unwrap()), "tag": hex(&batch.tag()),
        "first": {
            "generation": 2, "generation_secret": hex(&f.secret), "member": f.member.json(), "r": hex(&r1),
            "envelope": hex(&first),
        },
        "second": {
            "generation": 3, "generation_secret": hex(&seed::<32>("cart envelope generation secret two")),
            "member": f.rekeyed.json(), "r": hex(&r2), "envelope": hex(&second),
        },
    }));
    file(
        "cart-envelope-seal",
        "CART.md §5: the writer's refusals at seal and the 16 MiB boundary ('seal': a payload is a count of zero bytes, a sealed result its length and SHA-256), and a reseal under a later generation with a new key ('reseal'): the batch hash and tag stay, the signature does not.",
        v,
    )
}

pub fn all() -> Vec<(&'static str, Value)> {
    vec![
        ("cart-envelope.json", envelope_vectors()),
        ("cart-snapshot.json", snapshot_vectors()),
        ("cart-envelope-seal.json", seal_vectors()),
    ]
}
