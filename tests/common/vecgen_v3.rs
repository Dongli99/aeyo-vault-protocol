//! `version3.json`: every byte version 3 adds. The two derivations from an upper secret; the log's first entry of version
//! 3, an add of each kind, a later change, a removal, a code replacement and an erase; an assistant's envelope with what a
//! member refuses of it; the link; and the batch's `409` reason 3. Inputs are labelled seeds, in the crate's draw order;
//! `tests/independent.rs` recomputes the bytes from SPEC.md without the crate.

use super::vecgen::{err_name, file, seed, sign_raw, stream};
use super::vecgen_log::{Dev, code, dev};
use super::{Script, hex};
use aeyo_vault::{
    derive::{GenerationKeys, UpperKeys},
    entry::{Actor, CODE_ID, Entry, Kind},
    envelope::{self, AssistantBatch, Batch, Lookup, Verdict},
    log::{DeviceKind, Party, State},
    pairing::{self, NewDevice, Offer},
    recovery::Derived,
    vectors as tools, wire,
    writer::{self, Added, Plan},
};
use serde_json::{Value, json};

fn upper_secret(label: &str) -> [u8; 32] {
    seed(&format!("v3 upper secret {label}"))
}

fn slot_seed(index: u64, label: &[u8; 16]) -> [u8; 32] {
    seed(&format!("v3 slot ikm {index} {}", hex(label)))
}

fn new_device(d: &Dev) -> NewDevice {
    NewDevice::from_fields(d.p256, d.hpke_pk, d.hpke_sk)
}

struct Log {
    state: State,
    upper: Option<UpperKeys>,
    keys: Option<GenerationKeys>,
    entries: Vec<Value>,
}

#[derive(Clone, Copy)]
enum Signer<'a> {
    Device(&'a Dev),
    Code(&'a Derived),
}

impl Log {
    /// Writes one entry, records its inputs and bytes as a vector, and applies it. `label` names the upper secret (or the
    /// generation secret, for genesis) the writer draws.
    fn push(
        &mut self,
        name: &str,
        label: &str,
        plan: &Plan,
        by: Signer,
        code_after: &Derived,
        added: Option<(&Dev, &[u8])>,
    ) {
        let st = self.state.clone();
        let kind = plan.kind;
        let index = st.entries();
        let drawn = upper_secret(label);
        // The recipients are the members after the entry and the code, so their seeds follow from the plan.
        let mut labels: Vec<[u8; 16]> =
            st.members().iter().map(|m| m.id).filter(|id| !plan.removed.contains(id)).collect();
        if let Some((d, _)) = added {
            labels.push(d.id);
        }
        labels.push(CODE_ID);
        labels.sort();
        let mut rng = if kind == Kind::Erase {
            Script::new([])
        } else {
            Script::new(std::iter::once(drawn.to_vec()).chain(labels.iter().map(|l| slot_seed(index, l).to_vec())))
        };
        let draft = writer::write(&st, plan, &mut rng).expect("a writable plan");
        rng.assert_drained();
        let message = draft.message();
        let written = match by {
            Signer::Device(d) => draft.finish_device(&sign_raw(&d.sk, &message)),
            Signer::Code(c) => draft.finish_code(c),
        }
        .expect("the writer's own entry");
        let e: &Entry = &written.entry;
        let after = st.members_after(e);
        let mut recipients = vec![];
        for l in &labels {
            if kind == Kind::Erase {
                break;
            }
            let (pk, kind_of) = match after.iter().find(|m| m.id == *l) {
                Some(m) => (m.hpke, m.kind),
                None => (*code_after.rh_public(), DeviceKind::Full),
            };
            recipients.push(json!({
                "label": hex(l), "pk": hex(&pk), "kind": kind_of.code(), "ikm_e": hex(&slot_seed(index, l)),
            }));
        }
        let previous_upper =
            e.previous_upper_secret.map(|_| plan.previous.and_then(|p| p.upper()).map(|u| hex(u.secret())));
        let added_device = e
            .head
            .added
            .map(|a| json!({ "kind": a.kind.code(), "id": hex(a.id()), "p256": hex(&a.p256), "hpke": hex(&a.hpke) }));
        self.entries.push(json!({
            "op": "entry", "name": name, "vault_id": hex(&e.head.vault_id), "kind": e.head.kind.code(),
            "version": e.head.version.code(), "index": e.head.index, "prev": hex(&e.head.prev),
            "generation": e.head.generation, "new_generation": e.head.new_generation(),
            "actor": match e.head.actor { Actor::Device(id) => json!({ "device": hex(&id) }), Actor::Code => json!("code") },
            "new_code_sign": hex(&e.head.new_code_sign), "new_code_hpke": hex(&e.head.new_code_hpke),
            "commitment": hex(&e.head.commitment), "added": added_device,
            "removed": e.head.removed.iter().map(|r| hex(r)).collect::<Vec<_>>(),
            "upper_secret": written.upper.as_ref().map(|u| hex(u.secret())),
            "generation_secret": written.keys.as_ref().map(|k| hex(k.secret())),
            "previous_secret": plan.previous.map(|p| hex(p.keys().secret())),
            "previous_upper_secret": previous_upper.flatten(),
            "recipients": recipients,
            "slots": e.slots.iter().map(|s| json!({ "label": hex(&s.label), "enc": hex(&s.enc), "ciphertext": hex(&s.ciphertext) })).collect::<Vec<_>>(),
            "previous_secret_sealed": e.previous_secret.map(|p| hex(&p)),
            "previous_upper_secret_sealed": e.previous_upper_secret.map(|p| hex(&p)),
            "device_name": added.map(|(_, name)| hex(name)),
            "name_sealed": e.name.map(|n| hex(&n)),
            "code_proof": e.code_proof.map(|p| hex(&p)),
            "signature": hex(&e.signature),
            "signer_key": match by { Signer::Device(d) => hex(&d.p256), Signer::Code(c) => hex(c.r_public()) },
            "head": hex(&e.head.encode()),
            "entry": hex(&written.bytes),
            "entry_hash": hex(&e.hash()),
        }));
        self.state = written.state;
        if written.upper.is_some() {
            self.upper = written.upper;
        }
        if written.keys.is_some() {
            self.keys = written.keys;
        }
    }

    fn change<'a>(&'a self, by: Party) -> Plan<'a> {
        match &self.upper {
            Some(upper) => Plan::change_v3(by, upper),
            None => Plan::change(by, self.keys.as_ref().expect("genesis first")),
        }
    }
}

fn assistant(d: &Dev, name: &str, s: &[u8; 32]) -> Added {
    let text = pairing::assistant_text(&new_device(d), &Offer::restore(s), name).unwrap();
    Added::from_qr(&pairing::parse_pasted_text(&text).unwrap())
}

fn derivations() -> Vec<Value> {
    let vault_id: [u8; 16] = seed("v3 derivation vault");
    let mut v = vec![];
    for (generation, label) in [(2u32, "first"), (7, "later")] {
        let secret = upper_secret(label);
        let upper = tools::upper_keys(&vault_id, generation, &secret);
        let k = upper.generation_keys();
        v.push(json!({
            "op": "upper", "name": format!("generation {generation} from an upper secret"), "vault_id": hex(&vault_id),
            "generation": generation, "upper_secret": hex(&secret), "uprk": hex(upper.uprk()),
            "generation_secret": hex(k.secret()), "batch_root": hex(k.batch_root()), "log_root": hex(k.log_root()),
            "commit": hex(k.commit()),
            "previous_upper_key": hex(&tools::previous_upper_key(upper.uprk(), generation)),
        }));
    }
    let first = tools::upper_keys(&vault_id, 2, &upper_secret("first"));
    v.push(json!({
        "op": "copy_key", "name": "the copy key, from the first upper secret", "uprk": hex(first.uprk()), "generation": 2,
        "copy_key": hex(&tools::copy_key(&first)),
    }));
    v
}

fn log_and_envelope() -> Vec<Value> {
    let (a, b, x) = (dev("v3 A"), dev("v3 B"), dev("v3 X"));
    let (c, next) = (code("v3 code"), code("v3 second code"));
    let empty = State::new_vault(&c);
    let mut log = Log { state: empty, upper: None, keys: None, entries: vec![] };
    let genesis = Plan::genesis(&c, Added::from_fields(a.p256, a.hpke_pk, b"a"));
    log.push("genesis, of version 1", "genesis", &genesis, Signer::Code(&c), &c, Some((&a, b"a")));

    let plan = log.change(Party::Device(a.id)).starting_version3();
    let plan = owned(plan, &log);
    log.push("the first entry of version 3", "first", &plan.plan(), Signer::Device(&a), &c, None);

    let s: [u8; 32] = seed("v3 pairing s");
    let b_name = "Béa’s phone".as_bytes();
    let b_added = Added::from_fields(b.p256, b.hpke_pk, b_name);
    let with = |log: &Log, by: Party| (log.upper.clone().unwrap(), by);
    let (upper, by) = with(&log, Party::Device(a.id));
    let plan = Plan::change_v3(by, &upper).adding(b_added);
    log.push("an add of a full device", "add full", &plan, Signer::Device(&a), &c, Some((&b, b_name)));

    let (upper, by) = with(&log, Party::Device(b.id));
    let plan = Plan::change_v3(by, &upper).adding(assistant(&x, "an agent", &s));
    log.push("an add of an assistant", "add assistant", &plan, Signer::Device(&b), &c, Some((&x, b"an agent")));
    let after_add = log.state.clone();
    let keys = log.keys.clone().unwrap();

    let (upper, by) = with(&log, Party::Device(a.id));
    let plan = Plan::change_v3(by, &upper);
    log.push("a later change", "later", &plan, Signer::Device(&a), &c, None);

    let (upper, by) = with(&log, Party::Device(a.id));
    let plan = Plan::change_v3(by, &upper).removing(&[x.id]);
    log.push("a removal of an assistant", "removal", &plan, Signer::Device(&a), &c, None);

    let (upper, _) = with(&log, Party::Code);
    let plan = Plan::change_v3(Party::Code, &upper).replacing_code(&next);
    log.push("the code replaces itself", "replacement", &plan, Signer::Code(&c), &next, None);

    let plan = Plan::erase(Party::Device(b.id));
    log.push("an erase of version 3", "erase", &plan, Signer::Device(&b), &next, None);

    let mut v = log.entries;
    v.extend(envelopes(&after_add, &keys, &a, &x));
    v
}

/// The first entry's plan borrows the log it is written on; it is rebuilt from owned values.
struct OwnedPlan {
    keys: GenerationKeys,
    by: Party,
}

impl OwnedPlan {
    fn plan(&self) -> Plan<'_> {
        Plan::change(self.by, &self.keys).starting_version3()
    }
}

fn owned(plan: Plan, log: &Log) -> OwnedPlan {
    OwnedPlan { keys: log.keys.clone().unwrap(), by: plan.by }
}

fn envelopes(state: &State, keys: &GenerationKeys, a: &Dev, x: &Dev) -> Vec<Value> {
    let vault_id = *state.vault_id();
    let mut v = vec![];
    let lookup = |d: &Dev| Lookup::Keys {
        batch_root: *keys.batch_root(),
        author_key: d.p256,
        author_kind: state.kind_of(&d.id).unwrap(),
    };
    let lookup_json = |d: &Dev| json!({ "batch_root": hex(keys.batch_root()), "author_key": hex(&d.p256), "author_kind": state.kind_of(&d.id).unwrap().code() });
    let payload = stream("v3 envelope payload", 100);
    let r: [u8; 32] = seed("v3 envelope r");
    let batch = |d: &Dev| Batch { vault_id, d: d.id, n: 1, prev: [0; 32], payload: &payload };

    for (name, latest) in [("an assistant's envelope", 1_800_000_000_123u64), ("a batch with no stamp", 0)] {
        let by_x = AssistantBatch { batch: batch(x), latest };
        let m = by_x.signed_message().unwrap();
        let signature = sign_raw(&x.sk, &m);
        let sealed = envelope::seal_assistant_batch(&by_x, keys, &signature, &mut Script::one(&r)).unwrap();
        assert!(matches!(envelope::open_batch(&sealed, &vault_id, |_| lookup(x)), Verdict::Accept(_)));
        v.push(json!({
            "op": "envelope", "name": name, "vault_id": hex(&vault_id), "d": hex(&x.id), "n": 1, "prev": hex(&[0; 32]),
            "payload": hex(&payload), "latest": latest.to_string(), "generation": keys.generation(),
            "generation_secret": hex(keys.secret()), "batch_root": hex(keys.batch_root()), "r": hex(&r),
            "author_key": hex(&x.p256), "signed_message": hex(&m), "batch_hash": hex(&by_x.hash().unwrap()),
            "signature": hex(&signature), "envelope": hex(&sealed), "lookup": lookup_json(x), "verdict": "accept",
        }));
    }
    let by_x = AssistantBatch { batch: batch(x), latest: 1_800_000_000_123 };
    let signature = sign_raw(&x.sk, &by_x.signed_message().unwrap());
    let sealed = envelope::seal_assistant_batch(&by_x, keys, &signature, &mut Script::one(&r)).unwrap();
    let plain = batch(x);
    let v1 =
        envelope::seal_batch(&plain, keys, &sign_raw(&x.sk, &plain.signed_message().unwrap()), &mut Script::one(&r))
            .unwrap();
    let unsigned = envelope::seal_assistant_batch(
        &by_x,
        keys,
        &sign_raw(&x.sk, &plain.signed_message().unwrap()),
        &mut Script::one(&r),
    )
    .unwrap();
    let mut moved = sealed.clone();
    moved[83] ^= 1;
    for (name, bytes, who) in [
        ("an assistant's envelope under a full device's key", &sealed, a),
        ("an envelope of version 1 from an assistant", &v1, x),
        ("latest changed", &moved, x),
        ("signed without latest", &unsigned, x),
    ] {
        let verdict = match envelope::open_batch(bytes, &vault_id, |_| lookup(who)) {
            Verdict::Refuse(refusal) => format!("{refusal:?}"),
            other => panic!("{name}: {other:?}"),
        };
        v.push(json!({
            "op": "envelope_refused", "name": name, "vault_id": hex(&vault_id), "envelope": hex(bytes),
            "lookup": lookup_json(who), "verdict": { "refuse": verdict },
        }));
    }
    v
}

fn links() -> Vec<Value> {
    let x = dev("v3 X");
    let nd = new_device(&x);
    let s: [u8; 32] = seed("v3 pairing s");
    let offer = Offer::restore(&s);
    let link = pairing::assistant_text(&nd, &offer, "an agent").unwrap();
    let code = pairing::qr_text(&nd, &offer, "an agent").unwrap();
    let qr = pairing::parse_pasted_text(&link).unwrap();
    let refusal = pairing::parse_pasted_text(&code).unwrap_err();
    vec![
        json!({
            "op": "link", "name": "an assistant's link", "p256": hex(&x.p256), "hpke": hex(&x.hpke_pk), "s": hex(&s),
            "device_name": hex(b"an agent"), "text": link, "device_id": hex(qr.device_id()), "m": hex(qr.mailbox()),
        }),
        json!({
            "op": "link_refused", "name": "a pasted text of version 1", "text": code, "error": err_name(refusal),
        }),
    ]
}

pub fn all() -> Vec<(&'static str, Value)> {
    let mut v = derivations();
    v.extend(log_and_envelope());
    v.extend(links());
    let conflict = wire::Conflict::Ahead;
    v.push(json!({
        "op": "conflict", "name": "reason 3, an assistant's latest is too far ahead", "body": hex(&wire::encode_conflict(&conflict)),
    }));
    vec![(
        "version3.json",
        file(
            "version3",
            "SPEC.md's version 3. 'upper' is a generation's derivations from its upper secret, and the key of the sealed previous upper secret; 'copy_key' is §4.2's. 'entry' is one entry of a log, of version 3 but for genesis, with its inputs, each recipient's kind (1 full, 2 assistant: the slot holds U or G), and its bytes. 'envelope' is an assistant's envelope; 'envelope_refused' is one a member refuses, with the reason. 'link' is an assistant's link; 'link_refused' a text a paste refuses. 'conflict' is a batch's 409 body.",
            v,
        ),
    )]
}
