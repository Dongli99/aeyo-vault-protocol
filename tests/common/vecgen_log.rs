//! The vector generator for the membership log, slots, pairing and requests (§6, §7, §13). Inputs are labelled
//! seeds, which a replaying RNG hands the crate in its own draw order; every expected value is computed by the library
//! under test, and `tests/independent.rs` recomputes the bytes from SPEC.md without it.

use super::vecgen::{err_name, file, flip_s, p256_key, public_key, seed, sign_low_s, sign_raw, stream};
use super::{Script, hex, reject_json, state_json};
use aeyo_vault::{
    aead, b64,
    derive::GenerationKeys,
    eddsa,
    entry::{self, Actor, AddedDevice, CODE_ID, Entry, Kind},
    envelope::hash,
    hpke_seal, ids,
    log::{self, Party, State},
    pairing::{NewDevice, Offer},
    recovery::{Code, Derived},
    request, rules,
    slot::Reader,
    vectors::{self as tools, Recipient},
    writer::{self, Added, Plan, Previous},
};
use p256::ecdsa::SigningKey;
use serde_json::{Value, json};

// ---- the world: devices, codes and a builder for entries ---------------------------------------------------------

#[derive(Clone)]
pub struct Dev {
    pub id: [u8; 16],
    pub sk: SigningKey,
    pub p256: [u8; 65],
    pub hpke_sk: [u8; 32],
    pub hpke_pk: [u8; 32],
}

pub fn dev(label: &str) -> Dev {
    let sk = p256_key(&format!("log device p256 {label}"));
    let (hpke_sk, hpke_pk) = hpke_seal::derive_keypair(&seed::<32>(&format!("log device hpke {label}")));
    let p256 = public_key(&sk);
    Dev { id: ids::device_id(&p256), p256, sk, hpke_sk, hpke_pk }
}

pub fn code(label: &str) -> Derived {
    Code::generate(&mut Script::one(&seed::<25>(label))).derive()
}

#[derive(Clone, Copy)]
pub enum Who<'a> {
    Device(&'a Dev),
    Code(&'a Derived),
}

impl Who<'_> {
    fn actor(&self) -> Actor {
        match self {
            Who::Device(d) => Actor::Device(d.id),
            Who::Code(_) => Actor::Code,
        }
    }

    pub fn party(&self) -> Party {
        match self {
            Who::Device(d) => Party::Device(d.id),
            Who::Code(_) => Party::Code,
        }
    }
}

#[derive(Clone)]
pub struct Spec<'a> {
    pub kind: Kind,
    pub actor: Who<'a>,
    pub secret: [u8; 32],
    pub previous: Option<[u8; 32]>,
    pub added: Option<&'a Dev>,
    pub name: Vec<u8>,
    pub removed: Vec<[u8; 16]>,
    pub new_code: Option<&'a Derived>,
}

pub fn secret(label: &str) -> [u8; 32] {
    seed(&format!("log generation secret {label}"))
}

/// The seed of the ephemeral key of the slot for `label`, in an entry at `index`.
fn slot_seed(index: u64, label: &[u8; 16]) -> [u8; 32] {
    match *label == CODE_ID {
        true => seed(&format!("log slot ikm {index} code")),
        false => seed(&format!("log slot ikm {index} {}", hex(label))),
    }
}

/// What the writer draws for the slots of recipients labelled `labels`, in the crate's order: ascending label.
fn slot_draws(index: u64, labels: impl IntoIterator<Item = [u8; 16]>) -> Vec<Vec<u8>> {
    let mut labels: Vec<[u8; 16]> = labels.into_iter().collect();
    labels.sort();
    labels.iter().map(|l| slot_seed(index, l).to_vec()).collect()
}

/// What `writer::write` draws for a spec on a state, in order: `G_new`, then each slot's seed; an erase draws nothing.
fn script_for(st: &State, s: &Spec) -> Script {
    if s.kind == Kind::Erase {
        return Script::new([]);
    }
    let mut labels: Vec<[u8; 16]> = st.members().iter().map(|m| m.id).filter(|id| !s.removed.contains(id)).collect();
    labels.extend(s.added.map(|d| d.id));
    labels.push(CODE_ID);
    Script::new(std::iter::once(s.secret.to_vec()).chain(slot_draws(st.entries(), labels)))
}

/// The keys of the generation a spec's change closes, from the secret the spec names.
fn previous_of(st: &State, s: &Spec) -> Option<GenerationKeys> {
    s.previous.map(|p| GenerationKeys::from_secret(st.vault_id(), st.generation(), &p))
}

/// What the writer is asked to write for a spec: the added device is given by its fields, as a scanned QR code or the
/// writer's own keys would give them.
fn plan_of<'a>(s: &Spec<'a>, previous: Option<&'a GenerationKeys>) -> Plan<'a> {
    let added = s.added.map(|d| Added::from_fields(d.p256, d.hpke_pk, &s.name));
    Plan {
        kind: s.kind,
        by: s.actor.party(),
        added,
        removed: s.removed.clone(),
        new_code: s.new_code,
        previous: previous.map(Previous::Generation),
        starts_version3: false,
    }
}

/// A signature the platform would give: ECDSA P-256 of the message, `s` in either half.
fn platform_sign(d: &Dev, message: &[u8]) -> [u8; 64] {
    sign_raw(&d.sk, message)
}

/// The entry the writer writes for a spec and the actor signs: the way a device writes one. Panics if the writer
/// refuses, so a spec that gets here is an entry the service appends.
pub fn build(st: &State, s: &Spec) -> Entry {
    let (previous, mut rng) = (previous_of(st, s), script_for(st, s));
    let draft = writer::write(st, &plan_of(s, previous.as_ref()), &mut rng).expect("a writable spec");
    rng.assert_drained();
    let message = draft.message();
    let written = match &s.actor {
        Who::Device(d) => draft.finish_device(&platform_sign(d, &message)),
        Who::Code(c) => draft.finish_code(c),
    };
    written.expect("the writer's own entries pass the service's checks").entry
}

/// The entry composed for a spec with none of §6.4's rules applied, then signed by the actor's test keys: for
/// entries the service refuses, which the writer will not write.
pub fn build_any(st: &State, s: &Spec) -> Entry {
    let (previous, mut rng) = (previous_of(st, s), script_for(st, s));
    let mut e = tools::compose(st, &plan_of(s, previous.as_ref()), &mut rng).expect("a composable spec").into_entry();
    rng.assert_drained();
    sign(&mut e, &s.actor);
    e
}

fn sign(e: &mut Entry, who: &Who) {
    e.signature = match who {
        Who::Device(d) => sign_low_s(&d.sk, &e.signed_message()),
        Who::Code(c) => eddsa::sign(c.sign_seed(), &e.signed_message()),
    };
}

/// After a field of an entry is edited: the code proof (if there is one) and the signature are made again.
pub fn resign(e: &mut Entry, who: &Who, new_code: Option<&Derived>) {
    if let (true, Some(c)) = (e.code_proof.is_some(), new_code) {
        e.code_proof = Some(eddsa::sign(c.sign_seed(), &e.proof_message()));
    }
    sign(e, who);
}

/// An entry's name sealed from other plaintext, under the key of the generation the entry starts: a name the writer
/// would not write. The signature is not made again.
fn reseal_name(e: &mut Entry, secret: &[u8; 32], plain: [u8; 65]) {
    let keys = GenerationKeys::from_secret(&e.head.vault_id, e.head.new_generation(), secret);
    let sealed = aead::seal(&tools::name_key(keys.log_root()), &aead::ZERO_NONCE, &e.through_previous_secret(), &plain);
    e.name = Some(sealed.try_into().unwrap());
}

/// A change by a member whose slots hold `s.secret` and whose head carries the commitment of `other` instead: a slot
/// that opens and does not reproduce the commitment. Everything below the head is sealed again, since the head is the
/// slots' associated data. The signature is not made again.
fn build_with_commitment_of(st: &State, s: &Spec, other: &[u8; 32]) -> Entry {
    let mut e = build(st, s);
    let new_generation = e.head.new_generation();
    let keys = GenerationKeys::from_secret(&e.head.vault_id, new_generation, &s.secret);
    e.head.commitment = *GenerationKeys::from_secret(&e.head.vault_id, new_generation, other).commit();
    let rec = recipients_of(st, &e, None);
    let mut rng = Script::new(slot_draws(st.entries(), rec.iter().map(|r| r.label)));
    e.slots =
        tools::seal_slots(&e.head.vault_id, e.head.index, new_generation, &e.head.encode(), &s.secret, &rec, &mut rng)
            .unwrap();
    e.previous_secret = Some(tools::seal_previous_secret(keys.log_root(), &e.through_slots(), &s.previous.unwrap()));
    if s.added.is_some() {
        e.name = Some(tools::seal_name(keys.log_root(), &e.through_previous_secret(), &s.name).unwrap());
    }
    e
}

/// The recipients of an entry's slots, read back from the state: a member's HPKE key from the log, and the code's RH
/// (the new one when the entry replaces the code). For the vectors, which show the inputs of every slot.
fn recipients_of(st: &State, e: &Entry, new_code: Option<&Derived>) -> Vec<Recipient> {
    if e.slots.is_empty() {
        return vec![];
    }
    let code_pk = new_code.map(|c| *c.rh_public()).or(st.code().map(|c| c.hpke)).expect("the code's RH");
    let mut rec: Vec<Recipient> = st.members_after(e).iter().map(|m| Recipient { label: m.id, pk: m.hpke }).collect();
    rec.push(Recipient { label: CODE_ID, pk: code_pk });
    rec
}

pub struct Chain {
    pub states: Vec<State>,
    pub entries: Vec<Entry>,
    pub bytes: Vec<Vec<u8>>,
}

impl Chain {
    /// The empty log of the vault the code's R names (§6.2).
    pub fn new(code: &Derived) -> Chain {
        Chain { states: vec![State::new_vault(code)], entries: vec![], bytes: vec![] }
    }

    pub fn state(&self) -> &State {
        self.states.last().unwrap()
    }

    pub fn push(&mut self, s: &Spec) {
        let st = self.state();
        let e = build(st, s);
        let bytes = e.encode();
        let next = tools::apply(st, &e, &bytes);
        self.states.push(next);
        self.entries.push(e);
        self.bytes.push(bytes);
    }
}

pub fn spec<'a>(kind: Kind, actor: Who<'a>, secret_label: &str) -> Spec<'a> {
    Spec {
        kind,
        actor,
        secret: secret(secret_label),
        previous: None,
        added: None,
        name: vec![],
        removed: vec![],
        new_code: None,
    }
}

pub struct World {
    pub a: Dev,
    pub b: Dev,
    pub c: Dev,
    pub d: Dev,
    pub x: Dev,
    pub code1: Derived,
    pub code2: Derived,
    pub vault_id: [u8; 16],
    pub chain: Chain,
}

pub const NAME_A: &str = "Ada’s iPhone";
pub const NAME_B: &str = "Ben’s iPad";
pub const NAME_C: &str = "Cy’s Pixel";
pub const NAME_D: &str = "Dee’s phone";

/// Six entries: genesis by the code (adds A); A adds B; B adds C; C removes A; the code replaces itself, adds D and
/// removes C; B erases. Generations 1 to 5.
pub fn world() -> World {
    let (a, b, c, d, x) = (dev("A"), dev("B"), dev("C"), dev("D"), dev("X"));
    let (code1, code2) = (code("log code one"), code("log code two"));
    let mut chain = Chain::new(&code1);
    let vault_id = *chain.state().vault_id();
    let mut s = spec(Kind::Genesis, Who::Code(&code1), "1");
    s.new_code = Some(&code1);
    s.added = Some(&a);
    s.name = NAME_A.into();
    chain.push(&s);
    let mut s = spec(Kind::Change, Who::Device(&a), "2");
    s.previous = Some(secret("1"));
    s.added = Some(&b);
    s.name = NAME_B.into();
    chain.push(&s);
    let mut s = spec(Kind::Change, Who::Device(&b), "3");
    s.previous = Some(secret("2"));
    s.added = Some(&c);
    s.name = NAME_C.into();
    chain.push(&s);
    let mut s = spec(Kind::Change, Who::Device(&c), "4");
    s.previous = Some(secret("3"));
    s.removed = vec![a.id];
    chain.push(&s);
    let mut s = spec(Kind::Change, Who::Code(&code1), "5");
    s.previous = Some(secret("4"));
    s.new_code = Some(&code2);
    s.added = Some(&d);
    s.name = NAME_D.into();
    s.removed = vec![c.id];
    chain.push(&s);
    chain.push(&spec(Kind::Erase, Who::Device(&b), "6"));
    World { a, b, c, d, x, code1, code2, vault_id, chain }
}

fn party_json(p: &Party) -> Value {
    match p {
        Party::Device(id) => json!({ "device": hex(id) }),
        Party::Code => json!("code"),
    }
}

// ---- entry.json: §6.2 ----------------------------------------------------------------------------------------

fn entry_json(name: &str, st: &State, s: &Spec, e: &Entry) -> Value {
    let h = &e.head;
    let new_generation = h.new_generation();
    let rec = recipients_of(st, e, s.new_code);
    let signer = match s.actor {
        Who::Device(d) => json!({ "p256_public": hex(&d.p256) }),
        Who::Code(c) if s.kind == Kind::Genesis => json!({ "r": hex(c.r_public()) }),
        Who::Code(_) => json!({ "r": hex(&st.code().unwrap().signing) }),
    };
    json!({
        "name": name,
        "vault_id": hex(&h.vault_id), "kind": h.kind.code(), "index": h.index, "prev": hex(&h.prev),
        "generation": h.generation,
        "actor": match h.actor { Actor::Device(id) => json!({ "device": hex(&id) }), Actor::Code => json!("code") },
        "new_code_sign": hex(&h.new_code_sign), "new_code_hpke": hex(&h.new_code_hpke),
        "added": h.added.map(|a| json!({ "id": hex(a.id()), "p256": hex(&a.p256), "hpke": hex(&a.hpke) })),
        "removed": h.removed.iter().map(|r| hex(r)).collect::<Vec<_>>(),
        "new_generation": new_generation,
        "new_secret": hex(&s.secret),
        "recipients": rec.iter().map(|r| json!({ "label": hex(&r.label), "pk": hex(&r.pk), "ikm_e": hex(&slot_seed(st.entries(), &r.label)) })).collect::<Vec<_>>(),
        "previous_secret": s.previous.map(|p| hex(&p)),
        "device_name": s.added.map(|_| hex(&s.name)),
        "code_proof_seed": if e.code_proof.is_some() { json!(hex(s.new_code.unwrap().sign_seed())) } else { Value::Null },
        "signer": signer,
        // Everything derived:
        "commitment": hex(&h.commitment), "head": hex(&h.encode()),
        "slots": e.slots.iter().map(|s| json!({ "label": hex(&s.label), "enc": hex(&s.enc), "ciphertext": hex(&s.ciphertext) })).collect::<Vec<_>>(),
        "previous_secret_aad": hex(&e.through_slots()),
        "previous_secret_sealed": e.previous_secret.map(|p| hex(&p)),
        "name_aad": hex(&e.through_previous_secret()),
        "name_sealed": e.name.map(|p| hex(&p)),
        "proof_message": hex(&e.proof_message()), "code_proof": e.code_proof.map(|p| hex(&p)),
        "signed_message": hex(&e.signed_message()), "signature": hex(&e.signature),
        "entry": hex(&e.encode()), "entry_hash": hex(&e.hash()),
    })
}

/// The `Spec` of each entry of the main chain, for the vectors that show how it was built.
pub fn main_specs(w: &World) -> Vec<Spec<'_>> {
    let mut v = vec![];
    let mut s = spec(Kind::Genesis, Who::Code(&w.code1), "1");
    s.new_code = Some(&w.code1);
    s.added = Some(&w.a);
    s.name = NAME_A.into();
    v.push(s);
    let mut s = spec(Kind::Change, Who::Device(&w.a), "2");
    s.previous = Some(secret("1"));
    s.added = Some(&w.b);
    s.name = NAME_B.into();
    v.push(s);
    let mut s = spec(Kind::Change, Who::Device(&w.b), "3");
    s.previous = Some(secret("2"));
    s.added = Some(&w.c);
    s.name = NAME_C.into();
    v.push(s);
    let mut s = spec(Kind::Change, Who::Device(&w.c), "4");
    s.previous = Some(secret("3"));
    s.removed = vec![w.a.id];
    v.push(s);
    let mut s = spec(Kind::Change, Who::Code(&w.code1), "5");
    s.previous = Some(secret("4"));
    s.new_code = Some(&w.code2);
    s.added = Some(&w.d);
    s.name = NAME_D.into();
    s.removed = vec![w.c.id];
    v.push(s);
    v.push(spec(Kind::Erase, Who::Device(&w.b), "6"));
    v
}

fn entry_vectors(w: &World) -> Value {
    let specs = main_specs(w);
    let names = [
        "genesis, by the code: adds the first device, sets the code's keys, no previous secret, no proof",
        "a change by a device that adds a device: previous secret and name sealed",
        "a change by a device that adds a second device",
        "a change by a device that removes a device and adds none: no name",
        "a change by the code that replaces the code, adds a device and removes one: a code proof by the new R",
        "an erase by a device: no slots, no sealed parts, a zero commitment",
    ];
    let v = (0..6).map(|i| entry_json(names[i], &w.chain.states[i], &specs[i], &w.chain.entries[i])).collect();
    file(
        "entry",
        "§6.2: an entry of each kind, end to end. Every input is given (the head's fields, the new generation's secret, each slot's recipient and ephemeral seed, the previous secret, the name, the new code's signing seed for the proof), then every byte derived: the head, the commitment, the slots, the sealed parts with their associated data, the bytes the code proof and the actor sign, the proof, the signature, the entry and its hash. The signature is given, not recomputed: ECDSA here is RFC 6979 and Ed25519 deterministic, but a second implementation need only verify it.",
        v,
    )
}

// ---- log.json: §6 as state ---------------------------------------------------------------------------------------

/// A full vault: genesis, then 14 devices added, each by the device added before it. 15 members.
fn full_chain() -> (Chain, Vec<Dev>, Derived, [u8; 16]) {
    let devs: Vec<Dev> = (0..15).map(|i| dev(&format!("full {i}"))).collect();
    let code = code("log full code");
    let mut full = Chain::new(&code);
    let vault_id = *full.state().vault_id();
    let mut s = spec(Kind::Genesis, Who::Code(&code), "full 0");
    s.new_code = Some(&code);
    s.added = Some(&devs[0]);
    s.name = b"device 0".to_vec();
    full.push(&s);
    for i in 1..15 {
        let mut s = spec(Kind::Change, Who::Device(&devs[i - 1]), &format!("full {i}"));
        s.previous = Some(secret(&format!("full {}", i - 1)));
        s.added = Some(&devs[i]);
        s.name = format!("device {i}").into_bytes();
        full.push(&s);
    }
    (full, devs, code, vault_id)
}

fn log_vectors(w: &World) -> Value {
    let c = &w.chain;
    let mut v = vec![json!({
        "name": "main: genesis, three changes by devices and one by the code, then an erase",
        "vault_id": hex(&w.vault_id),
        "entries": c.bytes.iter().map(|b| hex(b)).collect::<Vec<_>>(),
        "states": c.states[1..].iter().map(state_json).collect::<Vec<_>>(),
    })];
    let (full, _, _, vault_id) = full_chain();
    v.push(json!({
        "name": "full: genesis and 14 changes, each adding a device: 15 members",
        "vault_id": hex(&vault_id),
        "entries": full.bytes.iter().map(|b| hex(b)).collect::<Vec<_>>(),
        "final_state": state_json(full.state()),
    }));
    // Folds that stop.
    let mut broken = c.bytes[..3].to_vec();
    let mut e = c.entries[2].clone();
    e.signature[5] ^= 1;
    broken[2] = e.encode();
    let stop = tools::fold_unanchored(w.vault_id, &broken.iter().map(Vec::as_slice).collect::<Vec<_>>()).unwrap_err();
    v.push(json!({
        "name": "a log whose third entry's signature is changed: the fold stops there, broken",
        "vault_id": hex(&w.vault_id), "entries": broken.iter().map(|b| hex(b)).collect::<Vec<_>>(),
        "stop": { "at": stop.at, "reason": format!("{:?}", stop.reason) },
    }));
    let mut unknown = c.bytes[..3].to_vec();
    let mut b = c.bytes[3].clone();
    b[0] = 2;
    unknown.push(b);
    let stop = tools::fold_unanchored(w.vault_id, &unknown.iter().map(Vec::as_slice).collect::<Vec<_>>()).unwrap_err();
    v.push(json!({
        "name": "a log whose fourth entry has a format version this build does not know: the fold stops there, not broken",
        "vault_id": hex(&w.vault_id), "entries": unknown.iter().map(|b| hex(b)).collect::<Vec<_>>(),
        "stop": { "at": stop.at, "reason": format!("{:?}", stop.reason) },
    }));
    // A genesis whose vault id is not the one its R derives (§6.2): the fold stops at it, whoever signed it.
    let mut forged = spec(Kind::Genesis, Who::Code(&w.code1), "1");
    forged.new_code = Some(&w.code1);
    forged.added = Some(&w.a);
    forged.name = NAME_A.into();
    let forged_id = [0x77; 16];
    let forged = build_any(&tools::empty_state(forged_id), &forged).encode();
    let stop = tools::fold_unanchored(forged_id, &[forged.as_slice()]).unwrap_err();
    v.push(json!({
        "name": "a genesis whose vault id is not the one its R derives: the fold stops there, broken",
        "vault_id": hex(&forged_id), "entries": [hex(&forged)],
        "stop": { "at": stop.at, "reason": format!("{:?}", stop.reason) },
    }));
    file(
        "log",
        "§6: a log as state. 'entries' are the entries' bytes in order; 'states' the state after each (head, generation, commitments, members, the code's keys, every id and P-256 key ever listed, erased); 'final_state' only the last. A 'stop' says where the fold of the entries stops, and why: broken (a check fails) or unknown (a format version or kind this build does not know).",
        v,
    )
}

// ---- log-service.json: §6.4 ------------------------------------------------------------------------------------

/// Edits an entry built from `s`, then makes the proof and the signature again.
fn edited(st: &State, s: &Spec, f: impl FnOnce(&mut Entry)) -> Vec<u8> {
    let mut e = build_any(st, s);
    f(&mut e);
    resign(&mut e, &s.actor, s.new_code);
    e.encode()
}

/// Edits an entry's bytes, with no signature made again.
fn raw(st: &State, s: &Spec, f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut b = build_any(st, s).encode();
    f(&mut b);
    b
}

struct Cases {
    v: Vec<Value>,
}

impl Cases {
    /// One service vector: the state is `log` after `applied` entries; `expect` is the status and reason the
    /// generator intends, checked against what the library answers.
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        name: &str,
        log: &str,
        applied: usize,
        st: &State,
        party: Party,
        held: &[[u8; 32]],
        bytes: &[u8],
        expect: Option<(u16, &str)>,
    ) {
        let got = log::service_verdict(st, bytes, &party, &|k| held.contains(k));
        let verdict = match (&got, expect) {
            (Ok(_), None) => json!("append"),
            (Err(r), Some((status, reason))) => {
                assert_eq!((r.status(), r.reason().as_str()), (status, reason), "{name}");
                reject_json(r)
            }
            other => panic!("{name}: intended {expect:?}, got {:?}", other.0.as_ref().map(|_| "append")),
        };
        self.v.push(json!({
            "name": name, "log": log, "applied": applied, "party": party_json(&party),
            "held": held.iter().map(|k| hex(k)).collect::<Vec<_>>(), "entry": hex(bytes), "verdict": verdict,
        }));
    }
}

fn service_vectors(w: &World) -> Value {
    let (full, full_devs, _, _) = full_chain();
    let st = &w.chain.states;
    let (a, b, c, x) = (&w.a, &w.b, &w.c, &w.x);
    let mut k = Cases { v: vec![] };

    // The entries the main chain already shows are appended at their own state.
    for (i, bytes) in w.chain.bytes.iter().enumerate() {
        let party = match w.chain.entries[i].head.actor {
            Actor::Device(id) => Party::Device(id),
            Actor::Code => Party::Code,
        };
        let name = format!("appended: entry {i} of the main log, at its own state");
        k.add(&name, "main", i, &st[i], party, &[], bytes, None);
    }

    // Candidates at the state after three entries (members A, B, C; generation 3).
    let s3 = &st[3];
    let mut base = spec(Kind::Change, Who::Device(a), "4x");
    base.previous = Some(secret("3"));
    base.added = Some(x);
    base.name = "Xavi’s phone".into();
    let pa = Party::Device(a.id);
    let at3 = |k: &mut Cases, name: &str, party: Party, bytes: &[u8], expect: Option<(u16, &str)>| {
        k.add(name, "main", 3, s3, party, &[], bytes, expect);
    };
    at3(&mut k, "appended: a change by a member that adds a device", pa, &build(s3, &base).encode(), None);
    let mut rm = spec(Kind::Change, Who::Device(b), "4x");
    rm.previous = Some(secret("3"));
    rm.removed = vec![a.id.min(c.id), a.id.max(c.id)];
    at3(
        &mut k,
        "appended: a change that removes two devices, one of them the writer's neighbour",
        Party::Device(b.id),
        &build(s3, &rm).encode(),
        None,
    );
    let mut selfrm = spec(Kind::Change, Who::Device(c), "4x");
    selfrm.previous = Some(secret("3"));
    selfrm.removed = vec![c.id];
    at3(&mut k, "appended: a member removes itself (O3)", Party::Device(c.id), &build(s3, &selfrm).encode(), None);
    let mut by_code = spec(Kind::Change, Who::Code(&w.code1), "4x");
    by_code.previous = Some(secret("3"));
    by_code.removed = vec![c.id];
    at3(
        &mut k,
        "appended: a change by the code, with the code keys unchanged",
        Party::Code,
        &build(s3, &by_code).encode(),
        None,
    );
    let mut er = spec(Kind::Erase, Who::Device(b), "4x");
    er.previous = None;
    at3(&mut k, "appended: an erase by a member", Party::Device(b.id), &build(s3, &er).encode(), None);
    let mut er_code = spec(Kind::Erase, Who::Code(&w.code1), "4x");
    er_code.previous = None;
    at3(&mut k, "appended: an erase by the code", Party::Code, &build(s3, &er_code).encode(), None);

    // 409
    at3(
        &mut k,
        "409: the index is not the head's plus one",
        pa,
        &edited(s3, &base, |e| e.head.index += 1),
        Some((409, "IndexNotNext")),
    );
    at3(
        &mut k,
        "409: the index is the head's plus one and prev is not the head's hash",
        pa,
        &edited(s3, &base, |e| e.head.prev[0] ^= 1),
        Some((409, "PrevNotHead")),
    );
    k.add(
        "409: a second genesis at a vault that has one",
        "main",
        1,
        &st[1],
        Party::Code,
        &[],
        &w.chain.bytes[0],
        Some((409, "IndexNotNext")),
    );

    // 403
    at3(
        &mut k,
        "403: the entry's actor is not the party that authenticated the request",
        Party::Device(b.id),
        &build(s3, &base).encode(),
        Some((403, "ActorNotParty")),
    );
    let mut by_x = base.clone();
    by_x.actor = Who::Device(x);
    by_x.added = Some(&w.d);
    at3(
        &mut k,
        "403: the actor is a device that is not a member",
        Party::Device(x.id),
        &build_any(s3, &by_x).encode(),
        Some((403, "ActorNotCurrent")),
    );
    let mut code_first = spec(Kind::Change, Who::Code(&w.code1), "4x");
    code_first.previous = Some(secret("3"));
    k.add(
        "403: a change by the code in a log that has no code yet (it also breaks the kind rule, which comes later)",
        "main",
        0,
        &st[0],
        Party::Code,
        &[],
        &edited(s3, &code_first, |e| {
            e.head.index = 0;
            e.head.prev = [0; 32];
        }),
        Some((403, "ActorNotCurrent")),
    );
    // `edited` signs again, so these are edited by hand.
    at3(
        &mut k,
        "403: a device's signature with s above n/2",
        pa,
        &{
            let mut e = build(s3, &base);
            e.signature = flip_s_bytes(&e.signature);
            e.encode()
        },
        Some((403, "SignatureHighS")),
    );
    let sig_flip = |f: fn(&mut Entry)| {
        let mut e = build(s3, &base);
        f(&mut e);
        e.encode()
    };
    at3(
        &mut k,
        "403: a device's signature with a byte changed",
        pa,
        &sig_flip(|e| e.signature[3] ^= 1),
        Some((403, "SignatureInvalid")),
    );
    at3(
        &mut k,
        "403: a device's signature by another key than the log lists for it",
        pa,
        &{
            let mut e = build(s3, &base);
            sign(&mut e, &Who::Device(x));
            e.encode()
        },
        Some((403, "SignatureInvalid")),
    );
    at3(
        &mut k,
        "403: a head byte changed after signing",
        pa,
        &sig_flip(|e| e.head.commitment[0] ^= 1),
        Some((403, "SignatureInvalid")),
    );
    at3(
        &mut k,
        "403: the code's signature with a byte changed",
        Party::Code,
        &{
            let mut e = build(s3, &by_code);
            e.signature[40] ^= 1;
            e.encode()
        },
        Some((403, "SignatureInvalid")),
    );
    let mut dev_codes = base.clone();
    dev_codes.new_code = Some(&w.code2);
    at3(
        &mut k,
        "403: a device's entry sets code keys (O2)",
        pa,
        &build_any(s3, &dev_codes).encode(),
        Some((403, "CodeKeysByDevice")),
    );
    at3(
        &mut k,
        "403: the code sets one code key and not the other",
        Party::Code,
        &{
            let mut s = by_code.clone();
            s.new_code = Some(&w.code2);
            edited(s3, &s, |e| e.head.new_code_hpke = [0; 32])
        },
        Some((403, "CodeKeysIncomplete")),
    );
    let mut replace = spec(Kind::Change, Who::Code(&w.code1), "4x");
    replace.previous = Some(secret("3"));
    replace.new_code = Some(&w.code2);
    replace.added = Some(x);
    replace.name = "Xavi’s phone".into();
    at3(&mut k, "appended: the code replaces itself", Party::Code, &build(s3, &replace).encode(), None);
    at3(
        &mut k,
        "403: the code proof does not verify under the new R",
        Party::Code,
        &{
            let mut e = build(s3, &replace);
            e.code_proof.as_mut().unwrap()[0] ^= 1;
            sign(&mut e, &replace.actor);
            e.encode()
        },
        Some((403, "CodeProofInvalid")),
    );
    at3(
        &mut k,
        "403: the code proof is by another key than the new R",
        Party::Code,
        &{
            let mut e = build(s3, &replace);
            e.code_proof = Some(eddsa::sign(w.code1.sign_seed(), &e.proof_message()));
            sign(&mut e, &replace.actor);
            e.encode()
        },
        Some((403, "CodeProofInvalid")),
    );
    let mut not_member = base.clone();
    not_member.removed = vec![x.id];
    at3(
        &mut k,
        "403: a removed device is not a member",
        pa,
        &build_any(s3, &not_member).encode(),
        Some((403, "RemovedNotMember")),
    );
    // At the state after four entries, A is removed and still listed.
    let s4 = &st[4];
    let mut readd = spec(Kind::Change, Who::Device(b), "5x");
    readd.previous = Some(secret("4"));
    let mut a_again = x.clone();
    a_again.p256 = a.p256;
    a_again.id = a.id;
    readd.added = Some(&a_again);
    readd.name = b"again".to_vec();
    k.add(
        "403: the added device's P-256 key was listed before, and so the id it derives",
        "main",
        4,
        s4,
        Party::Device(b.id),
        &[],
        &build_any(s4, &readd).encode(),
        Some((403, "AddedIdListed")),
    );
    // 15 members, and a sixteenth.
    let sf = full.state();
    let mut sixteenth = spec(Kind::Change, Who::Device(&full_devs[14]), "full 15");
    sixteenth.previous = Some(secret("full 14"));
    let newcomer = dev("sixteenth");
    sixteenth.added = Some(&newcomer);
    sixteenth.name = b"sixteenth".to_vec();
    let sixteenth_bytes = {
        // Seventeen slots cannot be sealed by `seal_slots`: build with the fifteen, then add a copy of a slot.
        let mut e = build_over_cap(sf, &sixteenth);
        resign(&mut e, &sixteenth.actor, None);
        e.encode()
    };
    k.add(
        "403: a sixteenth member",
        "full",
        15,
        sf,
        Party::Device(full_devs[14].id),
        &[],
        &sixteenth_bytes,
        Some((403, "TooManyMembers")),
    );
    let mut swap = spec(Kind::Change, Who::Device(&full_devs[14]), "full 15");
    swap.previous = Some(secret("full 14"));
    swap.added = Some(&newcomer);
    swap.name = b"sixteenth".to_vec();
    swap.removed = vec![full_devs[0].id];
    k.add(
        "appended: the sixteenth is added as the first is removed: 15 members remain",
        "full",
        15,
        sf,
        Party::Device(full_devs[14].id),
        &[],
        &build(sf, &swap).encode(),
        None,
    );

    // 400
    at3(
        &mut k,
        "400: truncated by one byte",
        pa,
        &raw(s3, &base, |b| {
            b.pop();
        }),
        Some((400, "Malformed(Truncated)")),
    );
    at3(
        &mut k,
        "400: a byte after the signature",
        pa,
        &raw(s3, &base, |b| b.push(0)),
        Some((400, "Malformed(TrailingBytes)")),
    );
    at3(
        &mut k,
        "400: a format version this build does not know",
        pa,
        &raw(s3, &base, |b| b[0] = 2),
        Some((400, "Malformed(UnknownVersion)")),
    );
    at3(
        &mut k,
        "400: an entry kind this build does not know",
        pa,
        &raw(s3, &base, |b| b[1] = 9),
        Some((400, "Malformed(UnknownKind)")),
    );
    at3(
        &mut k,
        "400: an actor byte that is neither 1 nor 2",
        pa,
        &raw(s3, &base, |b| b[62] = 9),
        Some((400, "Malformed(ActorUnknown)")),
    );
    at3(
        &mut k,
        "400: the code's actor field carries an id",
        Party::Code,
        &raw(s3, &by_code, |b| {
            b[62] = 2;
            b[63] = 1;
        }),
        Some((400, "Malformed(CodeActorIdNotZero)")),
    );
    at3(
        &mut k,
        "400: an added count of 2",
        pa,
        &raw(s3, &base, |b| b[175] = 2),
        Some((400, "Malformed(AddedCountInvalid)")),
    );
    let mut other_vault = base.clone();
    other_vault.actor = Who::Device(a);
    at3(
        &mut k,
        "400: a vault id that is not the request's",
        pa,
        &edited(s3, &other_vault, |e| e.head.vault_id[0] ^= 1),
        Some((400, "VaultMismatch")),
    );
    k.add(
        "410: an entry after an erase",
        "main",
        6,
        &st[6],
        Party::Device(b.id),
        &[],
        &build_any(&st[6], &{
            let mut s = spec(Kind::Change, Who::Device(b), "7");
            s.previous = Some(secret("5"));
            s
        })
        .encode(),
        Some((410, "Erased")),
    );
    k.add(
        "410: an entry that does not parse, after an erase",
        "main",
        6,
        &st[6],
        Party::Device(b.id),
        &[],
        &[1, 2, 3],
        Some((410, "Erased")),
    );
    k.add(
        "410: an entry that does not continue the head, after an erase: 410 comes before 409",
        "main",
        6,
        &st[6],
        Party::Device(b.id),
        &[],
        &build(s3, &base).encode(),
        Some((410, "Erased")),
    );
    let mut second_genesis = spec(Kind::Genesis, Who::Code(&w.code1), "1b");
    second_genesis.new_code = Some(&w.code1);
    second_genesis.added = Some(x);
    second_genesis.name = b"x".to_vec();
    k.add(
        "400: a genesis where the log has an entry already (generation 1, so only the kind is wrong)",
        "main",
        1,
        &st[1],
        Party::Code,
        &[],
        &build_any(&st[1], &second_genesis).encode(),
        Some((400, "KindNotExpected")),
    );
    at3(
        &mut k,
        "400: a generation that is not the current one",
        pa,
        &edited(s3, &base, |e| e.head.generation = 2),
        Some((400, "GenerationNotCurrent")),
    );
    let mut g0 = spec(Kind::Genesis, Who::Code(&w.code1), "1");
    g0.new_code = Some(&w.code1);
    g0.name = b"x".to_vec();
    k.add(
        "400: a genesis that adds no device",
        "main",
        0,
        &st[0],
        Party::Code,
        &[],
        &build_any(&st[0], &g0).encode(),
        Some((400, "GenesisAddsNoDevice")),
    );
    g0.added = Some(a);
    g0.removed = vec![x.id];
    k.add(
        "400: a genesis that removes a device",
        "main",
        0,
        &st[0],
        Party::Code,
        &[],
        &build_any(&st[0], &g0).encode(),
        Some((400, "GenesisRemovesDevices")),
    );
    let mut g1 = spec(Kind::Genesis, Who::Code(&w.code1), "1");
    g1.new_code = Some(&w.code1);
    g1.added = Some(a);
    g1.name = NAME_A.into();
    k.add(
        "400: a genesis whose RH is not a valid X25519 key",
        "main",
        0,
        &st[0],
        Party::Code,
        &[],
        &edited(&st[0], &g1, |e| e.head.new_code_hpke = LOW_ORDER),
        Some((400, "NewHpkeInvalid")),
    );
    k.add(
        "400: a genesis whose R is held by a vault",
        "main",
        0,
        &st[0],
        Party::Code,
        &[*w.code1.r_public()],
        &build(&st[0], &g1).encode(),
        Some((400, "NewCodeKeyHeld")),
    );
    k.add(
        "appended: a genesis whose R no vault holds",
        "main",
        0,
        &st[0],
        Party::Code,
        &[*w.code2.r_public()],
        &build(&st[0], &g1).encode(),
        None,
    );

    // Erase entries that carry what an erase must not.
    let erase_tweak = |k: &mut Cases, name: &str, why: &str, f: fn(&mut Entry)| {
        let bytes = edited(s3, &er, f);
        k.add(name, "main", 3, s3, Party::Device(b.id), &[], &bytes, Some((400, why)));
    };
    erase_tweak(&mut k, "400: an erase that sets code keys", "EraseSetsCodeKeys", |e| e.head.new_code_hpke[0] = 1);
    erase_tweak(&mut k, "400: an erase with a commitment", "EraseHasCommitment", |e| e.head.commitment[0] = 1);
    erase_tweak(&mut k, "400: an erase that adds a device", "EraseAddsDevice", |e| {
        e.head.added = Some(AddedDevice::new([4; 65], [9; 32]));
        e.name = Some([0; 81]);
    });
    erase_tweak(&mut k, "400: an erase that removes a device", "EraseRemovesDevices", |e| {
        e.head.removed = vec![[1; 16]]
    });
    erase_tweak(&mut k, "400: an erase with a slot", "EraseHasSlots", |e| {
        e.slots.push(entry::Slot { label: [1; 16], enc: [0; 32], ciphertext: [0; 48] });
    });

    // Layout
    let mut ids = [a.id, c.id];
    ids.sort();
    let mut two = spec(Kind::Change, Who::Device(b), "4x");
    two.previous = Some(secret("3"));
    two.removed = vec![ids[1], ids[0]];
    let mut twice = two.clone();
    twice.removed = vec![ids[0], ids[0]];
    k.add(
        "400: a removed device listed twice: the order is strict",
        "main",
        3,
        s3,
        Party::Device(b.id),
        &[],
        &build_any(s3, &twice).encode(),
        Some((400, "RemovedNotAscending")),
    );
    k.add(
        "400: removed devices not in ascending order",
        "main",
        3,
        s3,
        Party::Device(b.id),
        &[],
        &build_any(s3, &two).encode(),
        Some((400, "RemovedNotAscending")),
    );
    at3(
        &mut k,
        "400: a member without a slot",
        pa,
        &edited(s3, &base, |e| {
            e.slots.remove(1);
        }),
        Some((400, "SlotLabels")),
    );
    at3(
        &mut k,
        "400: a slot for the code missing",
        pa,
        &edited(s3, &base, |e| {
            e.slots.remove(0);
        }),
        Some((400, "SlotLabels")),
    );
    at3(
        &mut k,
        "400: a slot for a device that is not a member",
        pa,
        &edited(s3, &base, |e| e.slots[1].label = [0xee; 16]),
        Some((400, "SlotLabels")),
    );
    at3(
        &mut k,
        "400: slot labels not in ascending order",
        pa,
        &edited(s3, &base, |e| e.slots.swap(1, 2)),
        Some((400, "SlotLabels")),
    );
    at3(
        &mut k,
        "400: the added P-256 key is off the curve",
        pa,
        &edited(s3, &base, |e| e.head.added.as_mut().unwrap().p256[64] ^= 1),
        Some((400, "AddedP256Invalid")),
    );
    at3(
        &mut k,
        "400: the added P-256 key does not start with 04",
        pa,
        &edited(s3, &base, |e| e.head.added.as_mut().unwrap().p256[0] = 2),
        Some((400, "AddedP256Invalid")),
    );
    at3(
        &mut k,
        "400: the added HPKE key is not a valid X25519 key",
        pa,
        &edited(s3, &base, |e| e.head.added.as_mut().unwrap().hpke = [0; 32]),
        Some((400, "AddedHpkeInvalid")),
    );
    at3(
        &mut k,
        "400: the new RH is not a valid X25519 key",
        Party::Code,
        &edited(s3, &replace, |e| e.head.new_code_hpke = LOW_ORDER),
        Some((400, "NewHpkeInvalid")),
    );
    k.add(
        "400: the new R is held by a vault",
        "main",
        3,
        s3,
        Party::Code,
        &[*w.code2.r_public()],
        &build(s3, &replace).encode(),
        Some((400, "NewCodeKeyHeld")),
    );

    // The order: 409, then 403, then 400.
    at3(
        &mut k,
        "order: a head that moved and a bad signature are a 409",
        pa,
        &raw(s3, &base, |b| {
            b[25] ^= 1;
            b[100] ^= 1;
        }),
        Some((409, "IndexNotNext")),
    );
    at3(
        &mut k,
        "order: a head that moved and an entry that does not parse are a 409",
        pa,
        &raw(s3, &base, |b| {
            b[26] ^= 1;
            b.push(0);
        }),
        Some((409, "PrevNotHead")),
    );
    at3(
        &mut k,
        "order: a bad signature and a slot fault are a 403",
        pa,
        &{
            let mut e = build(s3, &base);
            e.slots.remove(1);
            e.signature[0] ^= 1;
            e.encode()
        },
        Some((403, "SignatureInvalid")),
    );
    at3(
        &mut k,
        "order: a party that is not the actor and a layout fault are a 403",
        Party::Device(b.id),
        &edited(s3, &base, |e| {
            e.slots.remove(1);
        }),
        Some((403, "ActorNotParty")),
    );
    at3(
        &mut k,
        "order: a removed device that is no member and a layout fault are a 403",
        pa,
        &{
            let mut s = base.clone();
            s.removed = vec![x.id];
            edited(s3, &s, |e| e.head.generation = 9)
        },
        Some((403, "RemovedNotMember")),
    );

    file(
        "log-service",
        "§6.4: the service's verdict on an entry. 'log' and 'applied' name the state: the entries of the log in log.json, the first 'applied' of them applied. 'party' is who authenticated the request, 'held' the code public keys R that some vault holds, 'entry' the bytes posted. The verdict is 'append', or a status (410, 409, 403, 400) with the reason (a variant name). Each negative breaks one rule, except those named 'order', which break two and pin §6.4's order.",
        k.v,
    )
}

/// The X25519 point `u = 1`, of low order: not a valid public key (§4.4).
const LOW_ORDER: [u8; 32] = {
    let mut k = [0u8; 32];
    k[0] = 1;
    k
};

fn flip_s_bytes(sig: &[u8; 64]) -> [u8; 64] {
    // n − s, so a low-S signature becomes the high-S one that verifies as well.
    let sk = p256::ecdsa::Signature::from_bytes(sig.into()).unwrap();
    flip_s(&sk)
}

/// Builds an entry whose slots are for 16 members and the code: one more slot than `seal_slots` seals.
fn build_over_cap(st: &State, s: &Spec) -> Entry {
    let mut fewer = s.clone();
    fewer.added = None;
    let mut e = build(st, &fewer);
    e.head.added = s.added.map(|d| AddedDevice::new(d.p256, d.hpke_pk));
    let mut extra = e.slots[1];
    extra.label = s.added.unwrap().id;
    e.slots.push(extra);
    e.slots.sort_by_key(|sl| sl.label);
    e.name = Some([0; 81]);
    e
}

// ---- log-member.json: §6.5, §6.7 --------------------------------------------------------------------------------

fn reader_json(r: &Reader) -> Value {
    json!({ "label": hex(r.label()), "hpke_secret": hex(r.hpke_secret()), "held": r.held_secret().map(|h| hex(h)) })
}

fn outcome_json(o: &log::Outcome) -> (Value, String) {
    match o {
        log::Outcome::Apply { secrets: Some(s), .. } => (
            json!({ "apply": {
                "new_secret": hex(s.new_keys().secret()), "previous_secret": s.previous_keys().map(|p| hex(p.secret())),
                "name": s.name().map(hex),
            } }),
            "apply".into(),
        ),
        log::Outcome::Apply { secrets: None, .. } => (json!({ "apply": null }), "apply-nothing".into()),
        log::Outcome::Broken(log::Broken::Rejected(r)) => {
            (json!({ "broken": { "rejected": reject_json(r) } }), format!("rejected:{}:{}", r.status(), r.reason()))
        }
        log::Outcome::Broken(log::Broken::Secret(s)) => {
            (json!({ "broken": { "secret": format!("{s:?}") } }), format!("secret:{s:?}"))
        }
        log::Outcome::Unknown => (json!("unknown"), "unknown".into()),
    }
}

struct MemberCases {
    v: Vec<Value>,
}

impl MemberCases {
    #[allow(clippy::too_many_arguments)]
    fn add(&mut self, name: &str, log: &str, applied: usize, st: &State, reader: &Reader, bytes: &[u8], expect: &str) {
        let (json, label) = outcome_json(&log::member_verdict(st, bytes, reader));
        assert_eq!(label, expect, "{name}");
        self.v.push(json!({
            "op": "member", "name": name, "log": log, "applied": applied, "reader": reader_json(reader),
            "entry": hex(bytes), "outcome": json,
        }));
    }

    fn removal(&mut self, name: &str, applied: usize, st: &State, own: &[u8; 16], bytes: &[u8], expect: &str) {
        let got = log::check_removal(st, bytes, own);
        let (result, label) = match got {
            Ok(()) => (json!("verified"), "verified".to_string()),
            Err(log::RemovalRefusal::NotRemoved) => (json!({ "refuse": "NotRemoved" }), "NotRemoved".into()),
            Err(log::RemovalRefusal::Unknown) => (json!({ "refuse": "Unknown" }), "Unknown".into()),
            Err(log::RemovalRefusal::Rejected(r)) => (
                json!({ "refuse": { "rejected": reject_json(&r) } }),
                format!("rejected:{}:{}", r.status(), r.reason()),
            ),
        };
        assert_eq!(label, expect, "{name}");
        self.v.push(json!({
            "op": "removal", "name": name, "log": "main", "applied": applied, "own_id": hex(own),
            "entry": hex(bytes), "result": result,
        }));
    }
}

fn reader_of(d: &Dev) -> Reader {
    Reader::from_fields(d.id, d.hpke_sk, None)
}

fn code_reader(c: &Derived) -> Reader {
    Reader::from_fields(CODE_ID, *c.rh_secret(), None)
}

fn member_vectors(w: &World) -> Value {
    let st = &w.chain.states;
    let by = &w.chain.bytes;
    let mut k = MemberCases { v: vec![] };
    let (a, b, c, d) = (&w.a, &w.b, &w.c, &w.d);

    k.add(
        "applied: genesis, read by the first device (its slot, no previous secret, its name)",
        "main",
        0,
        &st[0],
        &reader_of(a),
        &by[0],
        "apply",
    );
    k.add(
        "applied: genesis, read by the code (its slot opens with RH)",
        "main",
        0,
        &st[0],
        &code_reader(&w.code1),
        &by[0],
        "apply",
    );
    k.add("applied: a change, read by the device it adds", "main", 1, &st[1], &reader_of(b), &by[1], "apply");
    k.add("applied: a change, read by the member that wrote it", "main", 1, &st[1], &reader_of(a), &by[1], "apply");
    k.add(
        "applied: a change, read by a member that was already there",
        "main",
        2,
        &st[2],
        &reader_of(a),
        &by[2],
        "apply",
    );
    k.add("applied: a change, read by the code", "main", 2, &st[2], &code_reader(&w.code1), &by[2], "apply");
    k.add("applied: a removal, read by a member that stays", "main", 3, &st[3], &reader_of(b), &by[3], "apply");
    k.add(
        "applied: a removal, read by the removed device: no slot, nothing to open",
        "main",
        3,
        &st[3],
        &reader_of(a),
        &by[3],
        "apply-nothing",
    );
    k.add(
        "applied: the code replaces itself, read by the device it adds",
        "main",
        4,
        &st[4],
        &reader_of(d),
        &by[4],
        "apply",
    );
    k.add(
        "applied: the code replaces itself, read by the new code",
        "main",
        4,
        &st[4],
        &code_reader(&w.code2),
        &by[4],
        "apply",
    );
    k.add(
        "broken: the code replaces itself, read by the old code, whose RH no longer has a slot that opens",
        "main",
        4,
        &st[4],
        &code_reader(&w.code1),
        &by[4],
        "secret:SlotDoesNotOpen",
    );
    k.add("applied: an erase, read by a member", "main", 5, &st[5], &reader_of(b), &by[5], "apply-nothing");
    k.add("broken: an entry after an erase", "main", 6, &st[6], &reader_of(b), &by[3], "rejected:410:Erased");
    let held = |label: &str| GenerationKeys::from_secret(&w.vault_id, 4, &secret(label));
    let writer = Reader::from_fields([0xaa; 16], [0; 32], Some(held("4")));
    k.add(
        "applied: the writer holds the new generation's secret and needs no slot",
        "main",
        3,
        &st[3],
        &writer,
        &by[3],
        "apply",
    );
    let wrong_held = Reader::from_fields([0xaa; 16], [0; 32], Some(held("zz")));
    k.add(
        "broken: a held secret that does not reproduce the commitment",
        "main",
        3,
        &st[3],
        &wrong_held,
        &by[3],
        "secret:SlotCommitmentMismatch",
    );

    // Rejected by the checks the service makes.
    let mut base = spec(Kind::Change, Who::Device(b), "3");
    base.previous = Some(secret("2"));
    base.added = Some(c);
    base.name = NAME_C.into();
    let rb = reader_of(b);
    let s2 = &st[2];
    let mut sig = build(s2, &base);
    sig.signature[7] ^= 1;
    k.add(
        "broken: a signature that does not verify",
        "main",
        2,
        s2,
        &rb,
        &sig.encode(),
        "rejected:403:SignatureInvalid",
    );
    k.add("broken: an entry that does not continue the head", "main", 2, s2, &rb, &by[3], "rejected:409:IndexNotNext");
    k.add(
        "broken: slot labels that are not the members and the code",
        "main",
        2,
        s2,
        &rb,
        &edited(s2, &base, |e| {
            e.slots.remove(0);
        }),
        "rejected:400:SlotLabels",
    );
    let mut unknown_version = by[2].clone();
    unknown_version[0] = 2;
    k.add("unknown: a format version this build does not know", "main", 2, s2, &rb, &unknown_version, "unknown");
    let mut unknown_kind = by[2].clone();
    unknown_kind[1] = 9;
    k.add("unknown: an entry kind this build does not know", "main", 2, s2, &rb, &unknown_kind, "unknown");
    // The secrets of an entry.
    let broken_by = |k: &mut MemberCases, name: &str, expect: &str, f: &dyn Fn(&mut Spec), g: &dyn Fn(&mut Entry)| {
        let mut s = base.clone();
        f(&mut s);
        let mut e = build_any(s2, &s);
        g(&mut e);
        resign(&mut e, &s.actor, None);
        k.add(name, "main", 2, s2, &rb, &e.encode(), expect);
    };
    let none_s: &dyn Fn(&mut Spec) = &|_| {};
    let none_e: &dyn Fn(&mut Entry) = &|_| {};
    broken_by(&mut k, "broken: the member's slot, a byte changed", "secret:SlotDoesNotOpen", none_s, &|e| {
        let i = e.slots.iter().position(|s| s.label == b.id).unwrap();
        e.slots[i].ciphertext[0] ^= 1;
    });
    let mut off = build_with_commitment_of(s2, &base, &secret("zz"));
    resign(&mut off, &base.actor, None);
    k.add(
        "broken: the slot opens and does not reproduce the commitment",
        "main",
        2,
        s2,
        &rb,
        &off.encode(),
        "secret:SlotCommitmentMismatch",
    );
    broken_by(
        &mut k,
        "broken: the previous secret, a byte changed",
        "secret:PreviousSecretDoesNotOpen",
        none_s,
        &|e| e.previous_secret.as_mut().unwrap()[0] ^= 1,
    );
    broken_by(
        &mut k,
        "broken: the previous secret opens and does not reproduce its generation's commitment",
        "secret:PreviousSecretCommitmentMismatch",
        &|s| s.previous = Some(secret("zz")),
        none_e,
    );
    broken_by(&mut k, "broken: the name, a byte changed", "secret:NameDoesNotOpen", none_s, &|e| {
        e.name.as_mut().unwrap()[0] ^= 1
    });
    let plain = |len: u8, bytes: &[u8], pad: Option<(usize, u8)>| {
        let mut p = [0u8; 65];
        p[0] = len;
        p[1..1 + bytes.len()].copy_from_slice(bytes);
        if let Some((i, v)) = pad {
            p[i] = v;
        }
        p
    };
    let with_name = |p: [u8; 65]| move |e: &mut Entry| reseal_name(e, &secret("3"), p);
    broken_by(&mut k, "broken: a name of length 0", "secret:NameLength", none_s, &with_name(plain(0, b"", None)));
    broken_by(&mut k, "broken: a name of length 65", "secret:NameLength", none_s, &with_name(plain(65, b"abc", None)));
    broken_by(
        &mut k,
        "broken: a name that is not UTF-8",
        "secret:NameNotUtf8",
        none_s,
        &with_name(plain(2, &[0xff, 0xfe], None)),
    );
    broken_by(
        &mut k,
        "broken: a name with a zero byte",
        "secret:NameHasZeroByte",
        none_s,
        &with_name(plain(3, b"a\0b", None)),
    );
    broken_by(
        &mut k,
        "broken: a name whose padding is not zeros",
        "secret:NamePaddingNotZero",
        none_s,
        &with_name(plain(1, b"a", Some((10, 1)))),
    );
    let longest = plain(64, &[b'n'; 64], None);
    broken_by(&mut k, "applied: a name of 64 bytes, the longest", "apply", none_s, &with_name(longest));

    // §6.7 step 3: a removed device verifies its removal without any secret.
    k.removal("verified: the removed device, on the entry that removes it", 3, &st[3], &a.id, &by[3], "verified");
    k.removal("not verified: a device the entry does not remove", 3, &st[3], &b.id, &by[3], "NotRemoved");
    let mut bad = w.chain.entries[3].clone();
    bad.signature[9] ^= 1;
    k.removal(
        "not verified: a signature that does not verify",
        3,
        &st[3],
        &a.id,
        &bad.encode(),
        "rejected:403:SignatureInvalid",
    );
    k.removal(
        "not verified: an entry that does not continue the chain",
        2,
        &st[2],
        &a.id,
        &by[3],
        "rejected:409:IndexNotNext",
    );
    let mut v2 = by[3].clone();
    v2[0] = 2;
    k.removal("not verified: an entry of a format this build does not know", 3, &st[3], &a.id, &v2, "Unknown");
    k.removal("not verified: an erase removes no device", 5, &st[5], &b.id, &by[5], "NotRemoved");

    file(
        "log-member",
        "§6.5, §6.7: a member's verdict on the next entry ('op': 'member') and a removed device's check of the entry that removed it ('op': 'removal'). 'log' and 'applied' name the state, as in log-service. A reader is a slot label (a device id, or zeros for the code), its HPKE secret key, and optionally the secret of the generation the entry starts, which a writer holds. The outcome is 'apply' (with what the reader opened, or null), 'broken' (rejected with a status and reason, or a secret refusal), or 'unknown'. A removal result is 'verified' or a refusal.",
        k.v,
    )
}

// ---- slot.json: §6.3, §4.2 -------------------------------------------------------------------------------------

fn slots_json(slots: &[entry::Slot]) -> Value {
    json!(
        slots
            .iter()
            .map(|s| json!({ "label": hex(&s.label), "enc": hex(&s.enc), "ciphertext": hex(&s.ciphertext) }))
            .collect::<Vec<_>>()
    )
}

fn slot_vectors(w: &World) -> Value {
    let mut v = vec![];
    let vault_id: [u8; 16] = seed("slot vault id");
    let head = stream("slot head", 290);
    let secret_g: [u8; 32] = seed("slot generation secret");
    let (index, generation) = (7u64, 4u32);
    let rec =
        |dv: &Dev, label: &str| (Recipient { label: dv.id, pk: dv.hpke_pk }, seed::<32>(&format!("slot ikm {label}")));
    let seal = |name: &str, recipients: &[(Recipient, [u8; 32])], v: &mut Vec<Value>| {
        let mut in_order = recipients.to_vec();
        in_order.sort_by_key(|(r, _)| r.label);
        let mut rng = Script::new(in_order.iter().map(|(_, ikm)| ikm.to_vec()));
        let just_recipients: Vec<Recipient> = recipients.iter().map(|(r, _)| *r).collect();
        let got = tools::seal_slots(&vault_id, index, generation, &head, &secret_g, &just_recipients, &mut rng);
        let result = match &got {
            Ok(slots) => json!({ "slots": slots_json(slots) }),
            Err(e) => json!({ "error": err_name(*e) }),
        };
        v.push(json!({
            "op": "seal_slots", "name": name, "vault_id": hex(&vault_id), "index": index, "new_generation": generation,
            "head": hex(&head), "secret": hex(&secret_g),
            "recipients": recipients.iter().map(|(r, ikm)| json!({ "label": hex(&r.label), "pk": hex(&r.pk), "ikm_e": hex(ikm) })).collect::<Vec<_>>(),
            "result": result,
        }));
    };
    let code_rec = (Recipient { label: CODE_ID, pk: *w.code1.rh_public() }, seed::<32>("slot ikm code"));
    seal(
        "three recipients, given out of order: the slots come out in ascending label order, the code's zeros first",
        &[rec(&w.b, "b"), rec(&w.a, "a"), code_rec],
        &mut v,
    );
    let many: Vec<Dev> = (0..16).map(|i| dev(&format!("slot many {i}"))).collect();
    let mut sixteen: Vec<(Recipient, [u8; 32])> =
        many.iter().take(15).enumerate().map(|(i, d)| rec(d, &format!("many {i}"))).collect();
    sixteen.push(code_rec);
    seal("15 members and the code: 16 slots, the most there can be", &sixteen, &mut v);
    let mut seventeen = sixteen.clone();
    seventeen.push(rec(&many[15], "many 15"));
    seal("16 members and the code: refused", &seventeen, &mut v);
    seal("two recipients with one label: refused", &[rec(&w.a, "a"), rec(&w.a, "a2"), code_rec], &mut v);

    // The commitment, forward.
    let keys = GenerationKeys::from_secret(&vault_id, generation, &secret_g);
    let commit_case = |name: &str, vault: &[u8; 16], g: u32, sec: &[u8; 32], v: &mut Vec<Value>| {
        v.push(json!({
            "op": "commits", "name": name, "vault_id": hex(vault), "generation": g, "secret": hex(sec),
            "commitment": hex(keys.commit()), "result": tools::commits(vault, g, sec, keys.commit()),
        }));
    };
    commit_case("the secret reproduces the commitment", &vault_id, generation, &secret_g, &mut v);
    commit_case("another secret", &vault_id, generation, &secret("other"), &mut v);
    commit_case("the same secret read as another generation", &vault_id, generation + 1, &secret_g, &mut v);
    commit_case("the same secret in another vault", &seed("slot other vault"), generation, &secret_g, &mut v);

    // Walking back, from generation 5 of the main log.
    let c = &w.chain;
    let changes: Vec<Vec<u8>> = c.bytes[1..5].to_vec();
    let commitments = c.states[5].commitments();
    let walk = |name: &str,
                from: u32,
                from_secret: &[u8; 32],
                changes: &[Vec<u8>],
                commitments: &[[u8; 32]],
                v: &mut Vec<Value>| {
        let parsed: Vec<Entry> = changes.iter().map(|b| Entry::parse(b).unwrap()).collect();
        let keys = GenerationKeys::from_secret(&w.vault_id, from, from_secret);
        let got = tools::walk_back(&keys, &parsed, commitments);
        let result = match got {
            Ok(list) => {
                json!({ "secrets": list.iter().map(|k| json!({ "generation": k.generation(), "secret": hex(k.secret()) })).collect::<Vec<_>>() })
            }
            Err(e) => json!({ "error": format!("{e:?}") }),
        };
        v.push(json!({
            "op": "walk_back", "name": name, "vault_id": hex(&w.vault_id), "from_generation": from,
            "from_secret": hex(from_secret), "changes": changes.iter().map(|b| hex(b)).collect::<Vec<_>>(),
            "commitments": commitments.iter().map(|x| hex(x)).collect::<Vec<_>>(), "result": result,
        }));
    };
    walk(
        "from generation 5 back to generation 1, through four change entries",
        5,
        &secret("5"),
        &changes,
        commitments,
        &mut v,
    );
    walk("from generation 3, back to generation 1", 3, &secret("3"), &changes, commitments, &mut v);
    walk("from generation 1: nothing to walk", 1, &secret("1"), &changes, commitments, &mut v);
    let mut without = changes.clone();
    without.remove(1);
    walk("the change entry that starts generation 3 is missing", 5, &secret("5"), &without, commitments, &mut v);
    let mut tampered = changes.clone();
    let mut e = Entry::parse(&tampered[2]).unwrap();
    e.previous_secret.as_mut().unwrap()[0] ^= 1;
    tampered[2] = e.encode();
    walk("a previous secret with a byte changed", 5, &secret("5"), &tampered, commitments, &mut v);
    let mut wrong_commit = commitments.to_vec();
    wrong_commit[1][0] ^= 1;
    walk("a commitment that the previous secret does not reproduce", 5, &secret("5"), &changes, &wrong_commit, &mut v);
    walk("a starting secret that does not reproduce its commitment", 5, &secret("zz"), &changes, commitments, &mut v);

    file(
        "slot",
        "§6.3, §4.2: 'seal_slots' (recipients in any order, slots out in ascending label order; at most 16; no label twice), 'commits' (a secret against a commitment: the vault id, the generation and the secret are all in it), and 'walk_back' (from a secret and its generation through the change entries' previous secrets, each checked against its commitment).",
        v,
    )
}

// ---- pairing.json: §7 ---------------------------------------------------------------------------------------------

fn compressed(d: &Dev) -> [u8; 33] {
    d.sk.verifying_key().to_sec1_point(true).as_bytes().try_into().unwrap()
}

fn pairing_vectors(w: &World) -> Value {
    let mut v = vec![];
    let x = &w.x;
    let s: [u8; 32] = seed("pairing secret s");
    let offer = Offer::draw(&mut Script::one(&s));
    let nd = |d: &Dev| NewDevice::restore(&d.p256, &d.hpke_sk).unwrap();
    let xdev = nd(x);

    // QR payloads, encoded.
    let encode = |name: &str, v: &mut Vec<Value>| {
        let got = aeyo_vault::pairing::encode_qr(&xdev, &offer, name);
        v.push(json!({
            "op": "qr_encode", "name": format!("name {name:?}"), "p256_compressed": hex(&compressed(x)),
            "hpke": hex(&x.hpke_pk), "s": hex(&s), "device_name": hex(name.as_bytes()),
            "result": match &got { Ok(b) => json!({ "payload": hex(b) }), Err(e) => json!({ "error": err_name(*e) }) },
        }));
    };
    encode("Xavi’s phone", &mut v);
    encode("abcdefghijklmnopqrstuvwx", &mut v);
    encode("abcdefghijklmnopqrstuvwxyz0123", &mut v);
    encode("ééééééééééééé", &mut v);
    encode("日本語日本語日本語日本語日", &mut v);
    encode("😀😀😀😀😀😀😀", &mut v);
    encode("a日日日日日日日日", &mut v);
    encode("", &mut v);
    encode("a\0b", &mut v);

    // QR payloads, parsed.
    let good = aeyo_vault::pairing::encode_qr(&xdev, &offer, "Xavi’s phone").unwrap();
    let parse = |name: &str, bytes: &[u8], v: &mut Vec<Value>| {
        let result = match aeyo_vault::pairing::parse_qr(bytes) {
            Ok(q) => json!({ "parsed": {
                "device_id": hex(q.device_id()), "p256": hex(q.p256()), "hpke": hex(q.hpke()), "s": hex(q.s()), "m": hex(q.mailbox()),
                "device_name": hex(q.name().as_bytes()),
            } }),
            Err(e) => json!({ "error": err_name(e) }),
        };
        v.push(json!({ "op": "qr_parse", "name": name, "payload": hex(bytes), "result": result }));
    };
    parse("a payload as the writer makes it", &good, &mut v);
    let mut name24 = good[..98].to_vec();
    name24.extend_from_slice(b"abcdefghijklmnopqrstuvwx");
    parse("a name of 24 bytes, the longest", &name24, &mut v);
    let edit = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = good.clone();
        f(&mut b);
        b
    };
    // The payload before the device id and `m` left it: 154 bytes, and no layout the member reads now.
    let old_payload: Vec<u8> = [
        &[1u8][..],
        &x.id,
        &compressed(x),
        &x.hpke_pk,
        &s,
        &aeyo_vault::ids::mailbox_id(&x.hpke_pk),
        b"abcdefghijklmnopqrstuvwx",
    ]
    .concat();
    assert_eq!(old_payload.len(), 154);
    parse("the old payload of 154 bytes, with a device id and m: refused", &old_payload, &mut v);
    parse("version 2", &edit(&|b| b[0] = 2), &mut v);
    parse("shorter than the fixed fields", &good[..97], &mut v);
    parse("empty", &[], &mut v);
    parse("an HPKE key with its top bit set", &edit(&|b| b[65] |= 0x80), &mut v);
    parse(
        "an HPKE key not below p",
        &edit(&|b| {
            b[34] = 0xed;
            b[35..65].fill(0xff);
            b[65] = 0x7f;
        }),
        &mut v,
    );
    parse(
        "an HPKE key of low order: u = 1",
        &edit(&|b| {
            b[34..66].fill(0);
            b[34] = 1;
        }),
        &mut v,
    );
    parse("a P-256 key whose tag byte is 04", &edit(&|b| b[1] = 4), &mut v);
    let off_curve = (0u32..)
        .map(|i| {
            let mut key = [0u8; 33];
            key[0] = 2;
            key[1..].copy_from_slice(&seed::<32>(&format!("pairing no y {i}")));
            key
        })
        .find(|key| aeyo_vault::keys::decompress_p256(key).is_err())
        .unwrap();
    parse("a P-256 key whose x has no y", &edit(&|b| b[1..34].copy_from_slice(&off_curve)), &mut v);
    parse("no name", &good[..98], &mut v);
    let mut long = good[..98].to_vec();
    long.extend_from_slice(&[b'n'; 25]);
    parse("a name of 25 bytes", &long, &mut v);
    parse(
        "a name that is not UTF-8",
        &edit(&|b| b.truncate(98)).into_iter().chain([0xff, 0xfe]).collect::<Vec<_>>(),
        &mut v,
    );
    parse(
        "a name with a zero byte",
        &edit(&|b| b.truncate(98)).into_iter().chain(*b"a\0b").collect::<Vec<_>>(),
        &mut v,
    );

    // The pairing message: the new device is B, the entry is the one that adds it, the depositing member is A.
    let new_device = &w.b;
    let entry1 = &w.chain.bytes[1];
    let member_name = NAME_A.as_bytes();
    let ikm_e: [u8; 32] = seed("pairing ephemeral ikm");
    let new_device_nd = nd(new_device);
    let qr = aeyo_vault::pairing::parse_qr(&aeyo_vault::pairing::encode_qr(&new_device_nd, &offer, NAME_B).unwrap())
        .unwrap();
    let message = aeyo_vault::pairing::seal_pairing(&qr, entry1, member_name, &mut Script::one(&ikm_e)).unwrap();
    let m = *qr.mailbox();
    let info = aeyo_vault::pairing::pairing_info(&m);
    let mut plain = vec![1u8];
    plain.extend_from_slice(&(entry1.len() as u16).to_be_bytes());
    plain.extend_from_slice(entry1);
    plain.extend_from_slice(&entry::name_plaintext(member_name).unwrap());
    v.push(json!({
        "op": "seal_pairing", "name": "a pairing message: HPKE PSK mode, info and psk_id both 'aeyo-vault/1 pairing' and m, aad empty, psk = s",
        "pk_r": hex(&new_device.hpke_pk), "m": hex(&m), "s": hex(&s), "ikm_e": hex(&ikm_e), "entry": hex(entry1),
        "member_name": hex(member_name), "info": hex(&info), "plaintext": hex(&plain), "result": { "message": hex(&message) },
    }));
    let seal_case = |name: &str, entry_len: usize, member_name: &[u8], v: &mut Vec<Value>| {
        let entry_bytes = stream("pairing entry stand-in", entry_len);
        let result = match aeyo_vault::pairing::seal_pairing(&qr, &entry_bytes, member_name, &mut Script::one(&ikm_e)) {
            Ok(msg) => json!({ "length": msg.len(), "sha256": hex(&hash(&msg)) }),
            Err(e) => json!({ "error": err_name(e) }),
        };
        v.push(json!({
            "op": "seal_pairing", "name": name, "pk_r": hex(&new_device.hpke_pk), "m": hex(&m), "s": hex(&s),
            "ikm_e": hex(&ikm_e), "entry": hex(&entry_bytes), "member_name": hex(member_name), "result": result,
        }));
    };
    seal_case("an entry that makes the sealed message exactly 4096 bytes", 3980, b"A", &mut v);
    seal_case("an entry one byte longer: refused", 3981, b"A", &mut v);
    seal_case("a member name of length 0: refused", 100, b"", &mut v);

    let open = |name: &str, sk: &[u8; 32], s: &[u8; 32], msg: &[u8], v: &mut Vec<Value>| {
        let me = NewDevice::restore(&new_device.p256, sk).unwrap();
        let offer = Offer::draw(&mut Script::one(s));
        let result = match aeyo_vault::pairing::open_pairing(&me, &offer, msg) {
            Ok(o) => json!({ "entry": hex(&o.entry), "member_name": hex(&o.member_name) }),
            Err(e) => json!({ "error": err_name(e) }),
        };
        v.push(json!({
            "op": "open_pairing", "name": name, "sk_r": hex(sk), "s": hex(s), "message": hex(msg), "result": result,
        }));
    };
    let sk = &new_device.hpke_sk;
    open("the message above, opened by the new device", sk, &s, &message, &mut v);
    let mut other_s = s;
    other_s[0] ^= 1;
    open("another pairing secret", sk, &other_s, &message, &mut v);
    let mut flipped = message.clone();
    flipped[40] ^= 1;
    open("a ciphertext byte changed", sk, &s, &flipped, &mut v);
    open("another device's HPKE key", &w.c.hpke_sk, &s, &message, &mut v);
    open("longer than 4096 bytes", sk, &s, &vec![0u8; 4097], &mut v);
    open("shorter than an encapsulated key and a tag", sk, &s, &message[..47], &mut v);
    let sealed = |plain: &[u8]| {
        let sealed =
            tools::seal_psk(&new_device.hpke_pk, &info, &[], plain, &s, &info, &mut Script::one(&ikm_e)).unwrap();
        [sealed.enc.as_slice(), &sealed.ciphertext].concat()
    };
    // A message sealed with another mailbox id in its info and psk_id: the new device's own `m` is the one it opens by.
    let other_info = aeyo_vault::pairing::pairing_info(&{
        let mut other_m = m;
        other_m[0] ^= 1;
        other_m
    });
    let other_sealed = {
        let sealed =
            tools::seal_psk(&new_device.hpke_pk, &other_info, &[], &plain, &s, &other_info, &mut Script::one(&ikm_e))
                .unwrap();
        [sealed.enc.as_slice(), &sealed.ciphertext].concat()
    };
    open("a message sealed with another mailbox id", sk, &s, &other_sealed, &mut v);
    let with = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut p = plain.clone();
        f(&mut p);
        sealed(&p)
    };
    let name_at = plain.len() - 65;
    open("a plaintext shorter than its fixed fields", sk, &s, &sealed(&plain[..20]), &mut v);
    open("version 2", sk, &s, &with(&|p| p[0] = 2), &mut v);
    open("an entry length that overruns the plaintext", sk, &s, &with(&|p| p[2] += 1), &mut v);
    open("a byte after the member name", sk, &s, &with(&|p| p.push(0)), &mut v);
    open("a member name of length 0", sk, &s, &with(&|p| p[name_at] = 0), &mut v);
    open(
        "a member name that is not UTF-8",
        sk,
        &s,
        &with(&|p| {
            p[name_at] = 2;
            p[name_at + 1] = 0xff;
            p[name_at + 2] = 0xfe;
        }),
        &mut v,
    );
    open(
        "a member name with a zero byte",
        sk,
        &s,
        &with(&|p| {
            p[name_at] = 3;
            p[name_at + 1..name_at + 4].copy_from_slice(b"a\0b");
        }),
        &mut v,
    );
    open("a member name whose padding is not zeros", sk, &s, &with(&|p| p[name_at + 64] = 1), &mut v);

    // The pairing check: six digits from s and the entry's hash.
    let check_case = |name: &str, s: &[u8; 32], entry_bytes: &[u8], v: &mut Vec<Value>| {
        let c = aeyo_vault::pairing::check(s, entry_bytes);
        v.push(json!({
            "op": "pairing_check", "name": name, "s": hex(s), "entry": hex(entry_bytes),
            "result": { "check": c.to_string() },
        }));
    };
    check_case("the check of the entry above", &s, entry1, &mut v);
    check_case("another pairing secret", &other_s, entry1, &mut v);
    let mut other_entry = entry1.clone();
    other_entry[10] ^= 1;
    check_case("an entry of one bit changed", &s, &other_entry, &mut v);
    // Leading zeros are written: a value under 100000 shows a zero first, a value under 1000 shows a first group of zeros.
    let find = |under: u32| {
        (0u32..)
            .map(|i| stream(&format!("pairing check entry {i}"), 96))
            .find(|e| aeyo_vault::pairing::check(&s, e).value() < under)
            .unwrap()
    };
    check_case("a value under 100000: the first digit is a zero", &s, &find(100_000), &mut v);
    check_case("a value under 1000: the first group is zeros", &s, &find(1_000), &mut v);

    file(
        "pairing",
        "§7: 'qr_encode' (the writer cuts a name on a character boundary), 'qr_parse' (the scanning member's refusals), 'seal_pairing' and 'open_pairing' (the PSK-mode message: at most 4096 bytes sealed), and 'pairing_check' (the six digits both screens show, from s and the bytes of the entry that adds the new device). What the new device checks on the entry it joins on, against the fetched log, is in anchor.json.",
        v,
    )
}

// ---- anchor.json: §6.5, §7 step 5, §8.3 step 3 ------------------------------------------------------------------

/// What a device that holds no state of its own trusts a log from, as a vector names it.
enum A<'a> {
    Entry(u64, [u8; 32]),
    /// The code, by the seed label of its symbols.
    Code(&'a str),
}

fn anchor_vectors(w: &World) -> Value {
    let (by, st) = (&w.chain.bytes, &w.chain.states);
    let specs = main_specs(w);
    let code_of = |label: &str| Code::generate(&mut Script::one(&seed::<25>(label)));
    let mut v = vec![];

    // A log of the service's own, under the vault id its own code derives: its genesis, then a change that adds a device
    // it holds. Under the person's vault id it cannot have a genesis, since that id derives from the person's R.
    let svc_code = code("anchor service code");
    let mut svc = Chain::new(&svc_code);
    let svc_vault_id = *svc.state().vault_id();
    let mut g = spec(Kind::Genesis, Who::Code(&svc_code), "svc 1");
    g.new_code = Some(&svc_code);
    g.added = Some(&w.d);
    g.name = b"service device".to_vec();
    svc.push(&g);
    let mut c = spec(Kind::Change, Who::Device(&w.d), "svc 2");
    c.previous = Some(secret("svc 1"));
    c.added = Some(&w.x);
    c.name = b"service's second".to_vec();
    svc.push(&c);
    // A fork of the real log at index 1: A adds the device X instead of B.
    let mut f1 = spec(Kind::Change, Who::Device(&w.a), "fork 2");
    f1.previous = Some(secret("1"));
    f1.added = Some(&w.x);
    f1.name = b"fork one".to_vec();
    let fork1 = build(&st[1], &f1).encode();
    // A fork of the real log at index 2: B adds the device X instead of C.
    let mut f = spec(Kind::Change, Who::Device(&w.b), "fork 3");
    f.previous = Some(secret("2"));
    f.added = Some(&w.x);
    f.name = b"fork".to_vec();
    let fork2 = build(&st[2], &f).encode();

    // A vault whose R is the service's and whose RH is the person's, which the log has made public: only R anchors.
    let mixed = vec![edited(&State::new_vault(&svc_code), &g, |e| e.head.new_code_hpke = *w.code1.rh_public())];
    let fold_in = |vault_id: [u8; 16], name: &str, entries: &[Vec<u8>], anchor: A, v: &mut Vec<Value>| {
        let slices: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
        let (anchor_json, got) = match anchor {
            A::Entry(index, hash) => (
                json!({ "entry": { "index": index, "hash": hex(&hash) } }),
                State::fold(vault_id, &slices, &log::Anchor::Entry { index, hash }),
            ),
            A::Code(label) => (
                json!({ "code": code_of(label).display() }),
                State::fold(vault_id, &slices, &log::Anchor::Code(&code_of(label).derive())),
            ),
        };
        let result = match got {
            Ok(state) => json!({ "state": state_json(&state) }),
            Err(stop) => json!({ "stop": { "at": stop.at, "reason": format!("{:?}", stop.reason) } }),
        };
        v.push(json!({
            "op": "fold", "name": name, "vault_id": hex(&vault_id),
            "entries": entries.iter().map(|b| hex(b)).collect::<Vec<_>>(), "anchor": anchor_json, "result": result,
        }));
    };
    let fold =
        |name: &str, entries: &[Vec<u8>], anchor: A, v: &mut Vec<Value>| fold_in(w.vault_id, name, entries, anchor, v);
    let h = |i: usize| hash(&by[i]);
    fold(
        "an entry anchor, held by the log at its index: the fold is the state after it",
        &by[..3],
        A::Entry(2, h(2)),
        &mut v,
    );
    fold("an entry anchor in a longer log: the entries after it fold too", &by[..5], A::Entry(2, h(2)), &mut v);
    fold("an entry anchor at the genesis: a writer's own first entry", &by[..1], A::Entry(0, h(0)), &mut v);
    fold(
        "a log that chains to another head under the anchor's entry: the fold stops at it, broken",
        &[by[0].clone(), fork1.clone(), by[2].clone()],
        A::Entry(2, h(2)),
        &mut v,
    );
    fold(
        "a log with another entry at the anchor's index: nothing holds the anchor",
        &[by[0].clone(), by[1].clone(), fork2.clone()],
        A::Entry(2, h(2)),
        &mut v,
    );
    fold("a log that ends before the anchor's index", &by[..2], A::Entry(2, h(2)), &mut v);
    fold(
        "an entry anchor whose hash is another entry's: nothing holds it at that index",
        &by[..3],
        A::Entry(2, h(1)),
        &mut v,
    );
    fold(
        "a log with a repeated entry before the anchor: the fold stops there, broken, and that is the reason",
        &[by[0].clone(), by[1].clone(), by[1].clone()],
        A::Entry(2, h(2)),
        &mut v,
    );
    fold("a code anchor: the last R the log installs is the code's", &by[..4], A::Code("log code one"), &mut v);
    fold(
        "a code anchor after the code replaced itself: the last R is the second code's",
        &by[..5],
        A::Code("log code two"),
        &mut v,
    );
    fold(
        "a code anchor: the last R is the first code's, which the log replaced",
        &by[..5],
        A::Code("log code one"),
        &mut v,
    );
    fold_in(
        svc_vault_id,
        "a code anchor: a vault the service built, with an R and a vault id of its own",
        &svc.bytes,
        A::Code("log code one"),
        &mut v,
    );
    fold(
        "a log the service built, under the person's vault id: its genesis names another vault, so the fold stops there",
        &svc.bytes,
        A::Code("log code one"),
        &mut v,
    );
    fold_in(
        svc_vault_id,
        "a code anchor: a vault with the service's R and the person's RH is not the person's",
        &mixed,
        A::Code("log code one"),
        &mut v,
    );
    fold("a code anchor: an empty log installs no R", &[], A::Code("log code one"), &mut v);

    // What the new device does on the entry its pairing message carried: B joins on the entry A wrote, C on B's.
    let me_json = |me: &NewDevice| json!({ "p256": hex(me.p256()), "hpke_secret": hex(me.hpke_secret()) });
    let me_of = |d: &Dev| NewDevice::restore(&d.p256, &d.hpke_sk).unwrap();
    let join = |name: &str, me: &NewDevice, log: &[&Vec<u8>], entry: &[u8], v: &mut Vec<Value>| {
        let slices: Vec<&[u8]> = log.iter().map(|b| b.as_slice()).collect();
        let result = match aeyo_vault::pairing::join(&slices, entry, me) {
            Ok(j) => {
                let s = &j.secrets;
                json!({ "joined": {
                    "state": state_json(&j.state), "new_secret": hex(s.new_keys().secret()),
                    "previous_secret": s.previous_keys().map(|p| hex(p.secret())), "name": s.name().map(hex),
                } })
            }
            Err(e) => json!({ "refuse": e.name() }),
        };
        v.push(json!({
            "op": "join", "name": name, "me": me_json(me), "log": log.iter().map(|b| hex(b)).collect::<Vec<_>>(),
            "entry": hex(entry), "result": result,
        }));
    };
    let (mb, mc) = (me_of(&w.b), me_of(&w.c));
    let honest = [&by[0], &by[1]];
    join(
        "the entry adds this device, the log holds it: its slot opens, the commitment holds, the previous secret and the name open",
        &mb,
        &honest,
        &by[1],
        &mut v,
    );
    join(
        "the same, with entries after the entry in the log: the state is the one after the entry",
        &mb,
        &[&by[0], &by[1], &by[2], &by[3]],
        &by[1],
        &mut v,
    );
    join(
        "the same for the next device, on the next entry: the log before it is two entries long",
        &mc,
        &[&by[0], &by[1], &by[2]],
        &by[2],
        &mut v,
    );
    join("an entry cut short", &mb, &honest, &by[1][..by[1].len() - 1], &mut v);
    join("a genesis, not a change", &mb, &honest, &by[0], &mut v);
    join("a change that adds no device", &mb, &honest, &by[3], &mut v);
    join(
        "the added device has another P-256 key",
        &NewDevice::restore(&w.x.p256, &w.b.hpke_sk).unwrap(),
        &honest,
        &by[1],
        &mut v,
    );
    join(
        "the added device has another HPKE key",
        &NewDevice::restore(&w.b.p256, &w.x.hpke_sk).unwrap(),
        &honest,
        &by[1],
        &mut v,
    );
    // Edits a member signs again, so that the fold passes and what is left to refuse is the device's own opening.
    let resigned = |f: &dyn Fn(&mut Entry)| edited(&st[1], &specs[1], f);
    let tampered_slot = resigned(&|e| {
        let i = e.slots.iter().position(|s| s.label == w.b.id).unwrap();
        e.slots[i].ciphertext[0] ^= 1;
    });
    join(
        "this device's slot, a byte changed, the entry signed again",
        &mb,
        &[&by[0], &tampered_slot],
        &tampered_slot,
        &mut v,
    );
    let mut off = build_with_commitment_of(&st[1], &specs[1], &secret("zz"));
    resign(&mut off, &Who::Device(&w.a), None);
    let off = off.encode();
    join("the slot opens and does not reproduce the commitment", &mb, &[&by[0], &off], &off, &mut v);
    let tampered_previous = resigned(&|e| e.previous_secret.as_mut().unwrap()[0] ^= 1);
    join("the previous secret, a byte changed", &mb, &[&by[0], &tampered_previous], &tampered_previous, &mut v);
    let mut wrong_previous = specs[1].clone();
    wrong_previous.previous = Some(secret("zz"));
    let wrong_previous = build_any(&st[1], &wrong_previous).encode();
    join(
        "the previous secret opens and does not reproduce the commitment of the generation it closes",
        &mb,
        &[&by[0], &wrong_previous],
        &wrong_previous,
        &mut v,
    );
    let tampered_name = resigned(&|e| e.name.as_mut().unwrap()[0] ^= 1);
    join("the name, a byte changed", &mb, &[&by[0], &tampered_name], &tampered_name, &mut v);
    // The attack the anchor stops: the service serves the real entry on top of a log of its own.
    join(
        "a log of the service's own under the real entry: its head, a fork at index 1, is not the entry's prev",
        &mc,
        &[&by[0], &fork1, &by[2]],
        &by[2],
        &mut v,
    );
    join("a log with another entry at the entry's index", &mc, &[&by[0], &by[1], &fork2], &by[2], &mut v);
    join("a log that ends before the entry's index", &mc, &[&by[0], &by[1]], &by[2], &mut v);
    let mut broken_first = Entry::parse(&by[0]).unwrap();
    broken_first.signature[5] ^= 1;
    let broken_first = broken_first.encode();
    join("a log whose first entry is broken", &mb, &[&broken_first, &by[1]], &by[1], &mut v);

    file(
        "anchor",
        "§6.5, §7 step 5, §8.3 step 3: a device that holds no state of its own trusts a log only from an anchor it holds. 'fold' folds 'entries' from the first and gives the state, or where it stops and why (broken, unknown, or unanchored: every entry passes and the log does not hold the anchor). An 'entry' anchor is an index and a hash: the log must hold that entry there; a 'code' anchor is a typed code: the last R the log installs must be the one it derives. 'join' is a new device's one call on the entry its pairing message carried: it folds 'log' through the entry, which is the anchor, then checks the entry adds this device with both its keys (its id follows from its P-256 key), and opens its slot, the previous secret and the name; the result is the state after the entry and what it opened, or the refusal.",
        v,
    )
}

// ---- sealed-parts.json: §6.2 --------------------------------------------------------------------------------------

/// An entry's two sealed parts, each opened under its own key and under the other's. The two keys come from one
/// `log_root` by different labels, and that is all that keeps a part from opening as the other.
fn sealed_parts_vectors(w: &World) -> Value {
    let e = &w.chain.entries[1];
    let keys = GenerationKeys::from_secret(&w.vault_id, e.head.new_generation(), &secret("2"));
    let previous = ("aeyo-vault/1 log previous secret", e.through_slots(), e.previous_secret.unwrap().to_vec());
    let name = ("aeyo-vault/1 log name", e.through_previous_secret(), e.name.unwrap().to_vec());
    let case = |what: &str, key_label: &str, part: &(&str, Vec<u8>, Vec<u8>)| {
        let key = tools::expand32(keys.log_root(), key_label.as_bytes());
        let result = match aead::open(&key, &aead::ZERO_NONCE, &part.1, &part.2) {
            Ok(plain) => json!({ "plaintext": hex(&plain) }),
            Err(e) => json!({ "error": err_name(e) }),
        };
        json!({
            "name": what, "log_root": hex(keys.log_root()), "key_label": key_label, "aad": hex(&part.1),
            "sealed": hex(&part.2), "result": result,
        })
    };
    let v = vec![
        case("the previous secret opens under its own key", previous.0, &previous),
        case("the name opens under its own key", name.0, &name),
        case("the previous secret does not open under the name's key", name.0, &previous),
        case("the name does not open under the previous secret's key", previous.0, &name),
    ];
    file(
        "sealed-parts",
        "§6.2: an entry's two sealed parts, the previous secret and the device name, are sealed with the zero nonce under keys that are HKDF-Expand(log_root, label, 32) for two different labels, each with every byte before it as associated data. A part opens under its own key and under no other: 'key_label' names the key tried, and the result is the plaintext or AeadOpenFailed.",
        v,
    )
}

// ---- rules.json: §6.4, §6.7 --------------------------------------------------------------------------------------

fn rules_vectors(w: &World) -> Value {
    let st = &w.chain.states;
    let (a, b, c, d, x) = (&w.a, &w.b, &w.c, &w.d, &w.x);
    let ascending = |ids: &[[u8; 16]]| {
        let mut v = ids.to_vec();
        v.sort();
        v
    };
    let ids = |v: &[[u8; 16]]| v.iter().map(|i| hex(i)).collect::<Vec<_>>();
    let mut v = vec![];

    // §6.4: the devices an attempt removes. The states are those of the main log: after 2 entries A and B are members;
    // after 3, A, B and C; after 4, B and C (A removed); after 5, B and D (C removed, D added).
    let mut removal = |name: &str, shown: usize, current: usize, chosen: &[[u8; 16]], expect: Vec<[u8; 16]>| {
        let got = rules::removal_set(&st[shown], &st[current], chosen);
        assert_eq!(got, expect, "{name}");
        v.push(json!({
            "op": "removal_set", "name": name, "log": "main", "shown": shown, "current": current,
            "chosen": ids(chosen), "result": ids(&got),
        }));
    };
    removal("nothing was added after the shown head: the chosen device alone", 3, 3, &[b.id], vec![b.id]);
    removal(
        "C was added after the shown head: it is removed with A, in ascending order",
        2,
        3,
        &[a.id],
        ascending(&[a.id, c.id]),
    );
    removal("an attempt that removes nothing is not bound by the shown head", 2, 3, &[], vec![]);
    removal(
        "A is already removed by a newer entry and is left out; C was added after the shown head",
        2,
        4,
        &[a.id, b.id],
        ascending(&[b.id, c.id]),
    );
    removal("every chosen device is already removed, and nothing was added after", 3, 4, &[a.id], vec![]);
    removal("C is already removed and left out; D was added after the shown head", 3, 5, &[c.id], vec![d.id]);
    removal("a device that was never a member is left out", 3, 3, &[x.id], vec![]);
    removal("a device chosen twice is removed once", 2, 3, &[a.id, a.id], ascending(&[a.id, c.id]));
    removal("all three members chosen", 1, 3, &[a.id, b.id, c.id], ascending(&[a.id, b.id, c.id]));

    // §6.4: whether the writer stops.
    let mut stops = |name: &str, current: usize, writer: Party, expect: bool| {
        let got = rules::writer_stops(&st[current], &writer);
        assert_eq!(got, expect, "{name}");
        v.push(json!({
            "op": "writer_stops", "name": name, "log": "main", "current": current, "writer": party_json(&writer),
            "result": got,
        }));
    };
    stops("a member that is still a member", 3, Party::Device(a.id), false);
    stops("a member that a newer entry removed stops", 4, Party::Device(a.id), true);
    stops("a device that was never a member stops", 4, Party::Device(x.id), true);
    stops("an entry the code writes does not stop, whoever was removed", 4, Party::Code, false);
    stops("the code does not stop in a log with no members left to it either", 0, Party::Code, false);

    // §6.7 step 5: whether a rotation is due.
    let s3 = &st[3];
    let change = |who: &Dev, removed: Vec<[u8; 16]>, added: Option<&Dev>| {
        let mut s = spec(Kind::Change, Who::Device(who), "4x");
        s.previous = Some(secret("3"));
        s.removed = removed;
        s.added = added;
        s.name = b"Xavi".to_vec();
        build(s3, &s).encode()
    };
    let by_code = {
        let mut s = spec(Kind::Change, Who::Code(&w.code1), "4x");
        s.previous = Some(secret("3"));
        s.removed = vec![c.id];
        build(s3, &s).encode()
    };
    let mut due = |name: &str, bytes: &[u8], expect: bool| {
        let got = rules::rotation_due(&Entry::parse(bytes).unwrap());
        assert_eq!(got, expect, "{name}");
        v.push(json!({ "op": "rotation_due", "name": name, "entry": hex(bytes), "result": got }));
    };
    due("a member removes itself: the first member to apply it owes a rotation", &change(c, vec![c.id], None), true);
    due("a member removes itself and adds a device: still a self-removal", &change(c, vec![c.id], Some(x)), true);
    due("a member removes itself and another", &change(b, ascending(&[a.id, b.id]), None), true);
    due("a member removes another device", &change(c, vec![a.id], None), false);
    due("a member adds a device and removes none", &change(a, vec![], Some(x)), false);
    due("the code removes a device, whichever it is", &by_code, false);
    due("genesis", &w.chain.bytes[0], false);
    due("an erase", &w.chain.bytes[5], false);

    file(
        "rules",
        "§6.4, §6.7: what a writer decides from the log's state. 'removal_set': the devices an attempt removes, from the state the person was shown ('shown', entries applied), the current one ('current') and the devices they chose; ascending. 'writer_stops': whether a writer stops on the current state. 'rotation_due': whether the head, an entry, is a change whose device actor is among its own removed devices. 'log' and the counts name a state as in log-service.",
        v,
    )
}

// ---- request.json, encoding.json: §13.1, §13.2 ------------------------------------------------------------------

fn request_vectors(w: &World) -> Value {
    let mut v = vec![];
    let a = &w.a;
    let vault = w.vault_id;
    let vault_b64 = b64::encode(&vault);
    let body = stream("request body", 300);

    struct Req<'a> {
        name: &'a str,
        method: &'a str,
        target: String,
        vault_id: [u8; 16],
        auth: request::Auth,
        body: Vec<u8>,
        key: request::VerifyKey,
    }
    let device_req = |name: &'static str, method: &'static str, target: String, body: Vec<u8>, high_s: bool| {
        let msg = request::signed_bytes(method, &target, &vault, request::Authoriser::Device, &a.id, &body).unwrap();
        let low = sign_low_s(&a.sk, &msg);
        let signature = if high_s { flip_s_bytes(&low) } else { low };
        Req {
            name,
            method,
            target,
            vault_id: vault,
            auth: request::Auth { authoriser: request::Authoriser::Device, device_id: a.id, signature },
            body,
            key: request::VerifyKey::Device(a.p256),
        }
    };
    let code_req =
        |name: &'static str, method: &'static str, target: String, vault_id: [u8; 16], body: Vec<u8>, c: &Derived| {
            let msg =
                request::signed_bytes(method, &target, &vault_id, request::Authoriser::Code, &[0; 16], &body).unwrap();
            Req {
                name,
                method,
                target,
                vault_id,
                auth: request::Auth {
                    authoriser: request::Authoriser::Code,
                    device_id: [0; 16],
                    signature: eddsa::sign(c.sign_seed(), &msg),
                },
                body,
                key: request::VerifyKey::Code(*c.r_public()),
            }
        };
    let key_json = |k: &request::VerifyKey| match k {
        request::VerifyKey::Device(p) => json!({ "p256": hex(p) }),
        request::VerifyKey::Code(r) => json!({ "r": hex(r) }),
    };
    let authoriser_of = |r: &Req| r.auth.authoriser.code();
    let push = |r: &Req, v: &mut Vec<Value>| {
        let signed =
            request::signed_bytes(r.method, &r.target, &r.vault_id, r.auth.authoriser, &r.auth.device_id, &r.body)
                .unwrap();
        v.push(json!({
            "op": "verify", "name": r.name, "method": r.method, "target": r.target, "vault_id": hex(&r.vault_id),
            "authoriser": authoriser_of(r), "device_id": hex(&r.auth.device_id), "body": hex(&r.body),
            "key": key_json(&r.key), "signed_bytes": hex(&signed), "signature": hex(&r.auth.signature),
            "aeyo_auth": r.auth.encode(),
            "result": match request::verify(&r.auth, r.method, &r.target, &r.vault_id, &r.body, &r.key) {
                Ok(()) => json!("ok"), Err(e) => json!({ "error": err_name(e) }),
            },
        }));
    };

    let get_log = device_req(
        "a device reads the log: no body",
        "GET",
        format!("/v1/vaults/{vault_b64}/log?from=3"),
        vec![],
        false,
    );
    push(&get_log, &mut v);
    let post =
        device_req("a device uploads a batch", "POST", format!("/v1/vaults/{vault_b64}/batches"), body.clone(), false);
    push(&post, &mut v);
    push(
        &device_req(
            "a device's signature with s above n/2 is refused: §4.5's low-S rule binds requests, as it binds log entries",
            "POST",
            format!("/v1/vaults/{vault_b64}/batches"),
            body.clone(),
            true,
        ),
        &mut v,
    );
    push(
        &code_req(
            "the code looks up its vault: GET /recovery, a vault id of zeros",
            "GET",
            format!("/v1/recovery/{}", b64::encode(w.code1.r_public())),
            request::RECOVERY_VAULT_ID,
            vec![],
            &w.code1,
        ),
        &mut v,
    );
    let code_post = code_req(
        "the code posts a log entry",
        "POST",
        format!("/v1/vaults/{vault_b64}/log"),
        vault,
        w.chain.bytes[3].clone(),
        &w.code1,
    );
    push(&code_post, &mut v);
    // POST /vaults: the genesis entry's vault id, and the R it sets.
    let genesis = &w.chain.bytes[0];
    let (genesis_vault, genesis_key) = request::genesis_signer(genesis).unwrap();
    let mut create = code_req(
        "the code creates the vault: POST /vaults signs the genesis entry's vault id, under the R it sets",
        "POST",
        "/v1/vaults".into(),
        genesis_vault,
        genesis.clone(),
        &w.code1,
    );
    create.key = genesis_key;
    push(&create, &mut v);
    v.push(json!({
        "op": "genesis_signer", "name": "the vault id and R that POST /vaults reads from the genesis entry", "entry": hex(genesis),
        "vault_id": hex(&genesis_vault), "r": hex(w.code1.r_public()),
    }));

    // Each field of the request is in the signature.
    let broken = |name: &'static str, base: &Req, f: &dyn Fn(&mut Req), v: &mut Vec<Value>| {
        let mut r = Req {
            name,
            method: base.method,
            target: base.target.clone(),
            vault_id: base.vault_id,
            auth: base.auth,
            body: base.body.clone(),
            key: base.key,
        };
        f(&mut r);
        push(&r, v);
    };
    broken("a body byte changed", &post, &|r| r.body[0] ^= 1, &mut v);
    broken("the body dropped", &post, &|r| r.body.clear(), &mut v);
    broken("the method changed", &post, &|r| r.method = "PUT", &mut v);
    broken("the target changed: another path", &post, &|r| r.target = r.target.replace("batches", "log"), &mut v);
    broken("the target changed: a query added", &get_log, &|r| r.target.push_str("&x=1"), &mut v);
    broken("the vault id changed", &post, &|r| r.vault_id[0] ^= 1, &mut v);
    broken("the device id in the header changed", &post, &|r| r.auth.device_id = w.b.id, &mut v);
    broken("another device's key", &post, &|r| r.key = request::VerifyKey::Device(w.b.p256), &mut v);
    broken("a signature byte changed", &post, &|r| r.auth.signature[0] ^= 1, &mut v);
    broken(
        "a device's authoriser and a key of the code",
        &post,
        &|r| r.key = request::VerifyKey::Code(*w.code1.r_public()),
        &mut v,
    );
    broken(
        "the code's authoriser and a device's key",
        &code_post,
        &|r| r.key = request::VerifyKey::Device(a.p256),
        &mut v,
    );
    broken("another code's R", &code_post, &|r| r.key = request::VerifyKey::Code(*w.code2.r_public()), &mut v);
    broken(
        "the code's signature with S not reduced (S + L): §4.5's rule 1",
        &code_post,
        &|r| {
            let s = super::vecgen::add_l(&r.auth.signature[32..]);
            r.auth.signature[32..].copy_from_slice(&s);
        },
        &mut v,
    );
    broken(
        "the code's signature with R of small order: §4.5's rule 3",
        &code_post,
        &|r| {
            r.auth.signature[..32].fill(0);
            r.auth.signature[0] = 1;
        },
        &mut v,
    );

    // The header.
    let text = post.auth.encode();
    let parse = |name: &str, text: &str, v: &mut Vec<Value>| {
        let result = match request::Auth::parse(text) {
            Ok(a) => {
                json!({ "parsed": { "authoriser": a.authoriser.code(), "device_id": hex(&a.device_id), "signature": hex(&a.signature) } })
            }
            Err(e) => json!({ "error": err_name(e) }),
        };
        v.push(json!({ "op": "auth_parse", "name": name, "text": text, "result": result }));
    };
    parse("a device's header: 108 characters", &text, &mut v);
    parse("the code's header", &code_post.auth.encode(), &mut v);
    parse("padded: the last character is =", &format!("{}=", &text[..107]), &mut v);
    parse("a character outside the alphabet: +", &format!("{}+", &text[..107]), &mut v);
    parse("one character short", &text[..107], &mut v);
    parse("one character long", &format!("{text}A"), &mut v);
    let encode_raw = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = vec![1u8];
        b.extend_from_slice(&a.id);
        b.extend_from_slice(&post.auth.signature);
        f(&mut b);
        b64::encode(&b)
    };
    parse("an authoriser of 3", &encode_raw(&|b| b[0] = 3), &mut v);
    parse("an authoriser of 0", &encode_raw(&|b| b[0] = 0), &mut v);
    parse("the code's authoriser with a device id", &encode_raw(&|b| b[0] = 2), &mut v);

    file(
        "request",
        "§13.2: a request's signed bytes, its Aeyo-Auth header and its verification ('verify', with the key it is verified under: a device's P-256 key, or R). A device's signature is FIPS 186-5's, with no low-S rule; the code's is §4.5's one rule. 'genesis_signer' is what POST /vaults reads from its body. 'auth_parse' is the header's strict parse. The negatives change one field after signing.",
        v,
    )
}

fn encoding_vectors(w: &World) -> Value {
    let mut v = vec![];
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let id: [u8; 16] = w.vault_id;
    let key: [u8; 32] = *w.code1.r_public();
    let t16 = b64::encode(&id);
    let t32 = b64::encode(&key);
    let b64_case = |name: &str, n: usize, text: &str, v: &mut Vec<Value>| {
        let result = match n {
            16 => b64::decode_exact::<16>(text).map(|b| hex(&b)),
            _ => b64::decode_exact::<32>(text).map(|b| hex(&b)),
        };
        v.push(json!({
            "op": "base64url", "name": name, "bytes": n, "text": text,
            "result": match result { Ok(h) => json!({ "bytes": h }), Err(e) => json!({ "error": err_name(e) }) },
        }));
    };
    b64_case("a vault id: 16 bytes in 22 characters", 16, &t16, &mut v);
    b64_case("a code public key: 32 bytes in 43 characters", 32, &t32, &mut v);
    b64_case("all zero bytes, 16", 16, &b64::encode(&[0u8; 16]), &mut v);
    b64_case("all 0xff bytes, 32: the alphabet's - and _", 32, &b64::encode(&[0xffu8; 32]), &mut v);
    let swap_last = |t: &str, f: &dyn Fn(usize) -> usize| {
        let last = *t.as_bytes().last().unwrap();
        let i = ALPHABET.iter().position(|&c| c == last).unwrap();
        format!("{}{}", &t[..t.len() - 1], char::from(ALPHABET[f(i)]))
    };
    b64_case(
        "22 characters: the last carries bits no byte uses (4 of them)",
        16,
        &swap_last(&t16, &|i| (i & !15) | 1),
        &mut v,
    );
    b64_case(
        "43 characters: the last carries bits no byte uses (2 of them)",
        32,
        &swap_last(&t32, &|i| (i & !3) | 1),
        &mut v,
    );
    b64_case("22 characters: the last bits are zero in another character", 16, &swap_last(&t16, &|i| i & !15), &mut v);
    b64_case("padded to 24 characters with ==: refused for its length", 16, &format!("{t16}=="), &mut v);
    b64_case("the last character replaced by =", 16, &format!("{}=", &t16[..21]), &mut v);
    b64_case("a + in place of a -", 32, &b64::encode(&[0xffu8; 32]).replace('_', "+"), &mut v);
    b64_case("a / in place of a _", 32, &b64::encode(&[0xffu8; 32]).replace('-', "/"), &mut v);
    b64_case("a space", 16, &format!("{} ", &t16[..21]), &mut v);
    b64_case("a character that is not ASCII", 16, &format!("{}é", &t16[..21]), &mut v);
    b64_case("21 characters", 16, &t16[..21], &mut v);
    b64_case("23 characters", 16, &format!("{t16}A"), &mut v);
    b64_case("empty", 16, "", &mut v);
    b64_case("a 16-byte id given where 32 bytes are asked", 32, &t16, &mut v);

    let decimal = |name: &str, text: &str, v: &mut Vec<Value>| {
        v.push(json!({
            "op": "decimal", "name": name, "text": text,
            "result": match request::decimal_param(text) { Ok(n) => json!({ "value": n.to_string() }), Err(e) => json!({ "error": err_name(e) }) },
        }));
    };
    decimal("zero", "0", &mut v);
    decimal("a number", "4096", &mut v);
    decimal("the largest u64", "18446744073709551615", &mut v);
    decimal("empty", "", &mut v);
    decimal("a plus sign", "+1", &mut v);
    decimal("a minus sign", "-1", &mut v);
    decimal("a space", " 1", &mut v);
    decimal("a letter", "1a", &mut v);
    decimal("a leading zero", "01", &mut v);
    decimal("two zeros", "00", &mut v);
    decimal("one more than the largest u64", "18446744073709551616", &mut v);
    decimal("a digit that is not ASCII: Arabic-Indic three", "٣", &mut v);

    file(
        "encoding",
        "§13.1: path parameters are base64url without padding, strict: the exact length for the bytes (22 characters for 16, 43 for 32), the alphabet only, and zero bits where no byte uses them. Query parameters are decimal ASCII with no sign and no leading zeros.",
        v,
    )
}

pub fn all() -> Vec<(&'static str, Value)> {
    let w = world();
    vec![
        ("entry.json", entry_vectors(&w)),
        ("log.json", log_vectors(&w)),
        ("log-service.json", service_vectors(&w)),
        ("log-member.json", member_vectors(&w)),
        ("slot.json", slot_vectors(&w)),
        ("pairing.json", pairing_vectors(&w)),
        ("anchor.json", anchor_vectors(&w)),
        ("sealed-parts.json", sealed_parts_vectors(&w)),
        ("rules.json", rules_vectors(&w)),
        ("request.json", request_vectors(&w)),
        ("encoding.json", encoding_vectors(&w)),
    ]
}
