//! The vector generator for format 2's version 3 (`CART.md` §0, §4.3, §5, §6.2, §6.3): the two roots, the assistants'
//! keys and id, a yes in each kind that may carry one, an answer of none, a slot run with both kinds of label, and an
//! assistant's envelope. The entries are the crate's writer's own; `tests/independent.rs` rebuilds them from the text.

use super::vecgen::{err_name, file, seed, stream};
use super::{Script, hex, vecgen_log::secret};
use aeyo_vault::{
    cart::{
        entry::{Actor, Answer, Entry, InviteKind, Keys},
        envelope::{self, AssistantBatch, Batch, Lookup, Verdict},
        ids,
        keys::{AccountRoot, AssistantKeys, AssistantRoot, InviteKeys, InviteSecret, JoinValue, MemberKeys, draw_lane},
        log::State,
        writer::{self, Plan, Written},
    },
    derive::GenerationKeys as PrivateKeys,
    envelope::size_class,
    vectors::{self as tools, cart as raw},
};
use serde_json::{Value, json};

/// Draws from labelled seeds, each kept: a writer's first is its generation secret, then each slot's ephemeral seed in
/// ascending label order.
#[derive(Default)]
struct Recorded {
    count: u32,
    drawn: Vec<Vec<u8>>,
}

impl rand_core::TryRng for Recorded {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        panic!("the crate draws bytes with fill_bytes only")
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        panic!("the crate draws bytes with fill_bytes only")
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.count += 1;
        dst.copy_from_slice(&stream(&format!("cart version 3 draw {}", self.count), dst.len()));
        self.drawn.push(dst.to_vec());
        Ok(())
    }
}

impl rand_core::TryCryptoRng for Recorded {}

/// One private generation: the roots an account derives from it.
struct Private {
    vault_id: [u8; 16],
    generation: u32,
    upper_secret: Option<[u8; 32]>,
    keys: PrivateKeys,
    uprk: Option<[u8; 32]>,
    account: AccountRoot,
    assistant: AssistantRoot,
}

impl Private {
    /// A generation with an upper secret, or without.
    fn new(label: &str, generation: u32, upper: bool) -> Private {
        let vault_id: [u8; 16] = seed(&format!("cart v3 private vault {label}"));
        let drawn = secret(&format!("cart v3 private secret {label}"));
        let (upper_secret, keys, uprk, account) = if upper {
            let u = tools::upper_keys(&vault_id, generation, &drawn);
            (Some(drawn), u.generation_keys().clone(), Some(*u.uprk()), raw::account_root(&u))
        } else {
            let keys = PrivateKeys::from_secret(&vault_id, generation, &drawn);
            let account = raw::account_root(&keys);
            (None, keys, None, account)
        };
        let assistant = raw::assistant_root(&keys);
        Private { vault_id, generation, upper_secret, keys, uprk, account, assistant }
    }

    fn json(&self, name: &str) -> Value {
        json!({
            "op": "roots", "name": name, "private_vault_id": hex(&self.vault_id), "generation": self.generation,
            "upper_secret": self.upper_secret.map(|u| hex(&u)), "generation_secret": hex(self.keys.secret()),
            "prk": hex(self.keys.prk()), "uprk": self.uprk.map(|u| hex(&u)),
            "account_root": hex(self.account.as_bytes()), "assistant_root": hex(self.assistant.as_bytes()),
        })
    }
}

#[derive(Clone)]
struct Seat {
    j: JoinValue,
    member: MemberKeys,
    assistants: AssistantKeys,
}

fn seat(private: &Private, label: &str) -> Seat {
    let j = JoinValue::restore(&seed(&format!("cart v3 join value {label}")));
    let member = MemberKeys::derive(&j, &private.account);
    let assistants = AssistantKeys::derive(&j, &private.assistant);
    Seat { j, member, assistants }
}

fn pair_json(secrets: ([u8; 32], [u8; 32]), signing: &[u8; 32], hpke: &[u8; 32]) -> Value {
    json!({
        "sign_seed": hex(&secrets.0), "signing_public": hex(signing), "hpke_secret": hex(&secrets.1),
        "hpke_public": hex(hpke),
    })
}

fn keys_json(name: &str, private: &Private, seat: &Seat, vault_id: &[u8; 16]) -> Value {
    let member_id = ids::member_id(vault_id, seat.member.signing_public());
    let (m, a) = (&seat.member, &seat.assistants);
    json!({
        "op": "keys", "name": name, "j": hex(seat.j.as_bytes()),
        "account_root": hex(private.account.as_bytes()), "assistant_root": hex(private.assistant.as_bytes()),
        "member": pair_json(raw::member_secrets(m), m.signing_public(), m.hpke_public()),
        "assistants": pair_json(raw::assistant_secrets(a), a.signing_public(), a.hpke_public()),
        "vault_id": hex(vault_id), "member_id": hex(&member_id),
        "assistants_id": hex(&ids::assistants_id(vault_id, &member_id)),
    })
}

/// The HPKE key a slot of `after` is sealed to.
fn slot_key(after: &State, label: &[u8; 16]) -> [u8; 32] {
    if let Some(m) = after.membership(label) {
        return m.key().hpke;
    }
    if let Some(i) = after.invite(label) {
        return i.hpke;
    }
    let theirs = after.memberships().find(|m| m.assistants_id() == label).expect("an assistants' id");
    theirs.assistants().expect("a yes").hpke
}

fn fields_json(e: &Entry) -> Value {
    let h = &e.head;
    let (actor, id) = match h.actor {
        Actor::Member(id) => (1, id),
        Actor::Invite(id) => (2, id),
    };
    let keys = |k: &Keys| json!({ "signing": hex(&k.signing), "hpke": hex(&k.hpke) });
    let invite = h.added_invite.map(|i| {
        json!({
            "kind": i.kind.code(), "not_after": i.not_after, "uses": i.uses, "signing": hex(&i.signing),
            "hpke": hex(&i.hpke), "snapshot": hex(&i.snapshot),
        })
    });
    let answer = h.answer.map(|a| match a {
        Answer::No => json!("none"),
        Answer::Yes(k) => keys(&k),
    });
    let ids = |v: &[[u8; 16]]| v.iter().map(|i| hex(i)).collect::<Vec<_>>();
    json!({
        "kind": h.kind.code(), "vault_id": hex(&h.vault_id), "index": h.index, "prev": hex(&h.prev),
        "generation": h.generation, "actor": actor, "actor_id": hex(&id), "floor": h.floor,
        "commitment": hex(&h.commitment), "added_member": h.added_member.as_ref().map(keys), "added_invite": invite,
        "new_keys": h.new_keys.as_ref().map(keys), "answer": answer,
        "removed_members": ids(&h.removed_members), "removed_invites": ids(&h.removed_invites),
    })
}

/// A log under writing: the writer's entries, with what rebuilds each.
struct Log {
    state: Option<State>,
    secrets: Vec<[u8; 32]>,
    draws: Recorded,
    vectors: Vec<Value>,
}

impl Log {
    /// Writes `plan`, and records the entry with its signer's public key and its proof's.
    fn write(&mut self, name: &str, plan: &Plan, signer: [u8; 32], prover: Option<[u8; 32]>) -> Written {
        self.draws.drawn.clear();
        let written =
            writer::write(self.state.as_ref(), plan, &mut self.draws).unwrap_or_else(|r| panic!("{name}: {r:?}"));
        let e = written.entry().clone();
        let after = written.state();
        let previous = self.secrets.last().copied();
        let secret = written.keys().map(|k| *k.secret());
        let slots: Vec<Value> = e
            .slots
            .iter()
            .map(|s| json!({ "label": hex(&s.label), "enc": hex(&s.enc), "ciphertext": hex(&s.ciphertext) }))
            .collect();
        let seals: Vec<Value> = e
            .slots
            .iter()
            .zip(&self.draws.drawn[1..])
            .map(|(s, ikm)| json!({ "label": hex(&s.label), "pk": hex(&slot_key(after, &s.label)), "ikm_e": hex(ikm) }))
            .collect();
        self.vectors.push(json!({
            "op": "entry", "name": name, "entry": hex(written.bytes()), "fields": fields_json(&e), "slots": slots,
            "previous_secret": e.previous_secret.map(|p| hex(&p)), "proof": e.proof.map(|p| hex(&p)),
            "signature": hex(&e.signature), "signer": hex(&signer), "proof_signer": prover.map(|k| hex(&k)),
            "hash": hex(&e.hash()), "signed_message": hex(&e.signed_message()),
            "proof_message": e.proof_message().map(|m| hex(&m)), "secret": secret.map(|s| hex(&s)),
            "previous_secret_plain": previous.filter(|_| e.previous_secret.is_some()).map(|s| hex(&s)),
            "log_root": written.keys().map(|k| hex(k.log_root())), "slot_seals": seals,
        }));
        self.secrets.extend(secret);
        self.state = Some(after.clone());
        written
    }

    fn generation_keys(&self) -> aeyo_vault::cart::derive::GenerationKeys {
        let state = self.state.as_ref().unwrap();
        let g = state.generation();
        raw::generation_keys(state.vault_id(), g, &self.secrets[g as usize - 1])
    }
}

fn entries() -> Vec<Value> {
    let (pa, pa2, pb) = (
        Private::new("A", 3, true),
        Private::new("A after a root entry", 4, true),
        Private::new("B with no upper secret", 2, false),
    );
    let (a, b) = (seat(&pa, "A"), seat(&pb, "B"));
    let a_next = {
        let j = a.j.clone();
        let member = MemberKeys::derive(&j, &pa2.account);
        let assistants = AssistantKeys::derive(&j, &pa2.assistant);
        Seat { j, member, assistants }
    };
    let vault_id = ids::vault_id(a.member.signing_public());
    let mut log = Log { state: None, secrets: vec![], draws: Recorded::default(), vectors: vec![] };
    log.vectors.push(pa.json("an account with an upper secret"));
    log.vectors.push(pb.json("an account with none"));
    log.vectors.push(keys_json("an account with an upper secret", &pa, &a, &vault_id));
    log.vectors.push(keys_json("an account with none", &pb, &b, &vault_id));

    let plan = Plan::Genesis { founder: &a.member, yes: true };
    log.write(
        "genesis with a yes: a slot for the member and one for its assistants",
        &plan,
        *a.member.signing_public(),
        None,
    );
    let invite_secret = InviteSecret::restore(&seed("cart v3 invite"));
    let invite = InviteKeys::derive(&invite_secret);
    let g = log.generation_keys();
    let plan = Plan::Invite {
        actor: &a.member,
        generation: &g,
        secret: &invite_secret,
        kind: InviteKind::Link,
        not_after: 1_800_000_000_000,
        uses: 1,
        floor: 12,
        snapshot: seed("cart v3 snapshot hash"),
    };
    log.write("an invite of version 3, which carries none", &plan, *a.member.signing_public(), None);
    let g = log.generation_keys();
    let plan = Plan::Join { invite: &invite, member: &b.member, generation: &g, yes: true };
    let signer = *invite.signing_public();
    log.write("a join with a yes: both kinds of label in one run", &plan, signer, Some(*b.member.signing_public()));
    let g = log.generation_keys();
    let plan = Plan::Answer { actor: &b.member, generation: &g, yes: false };
    log.write("an answer of none, which closes the cart", &plan, *b.member.signing_public(), None);
    let g = log.generation_keys();
    let plan = Plan::Answer { actor: &b.member, generation: &g, yes: true };
    log.write("an answer of yes, listing the key listed before", &plan, *b.member.signing_public(), None);
    let g = log.generation_keys();
    let plan = Plan::Rekey { actor: &a.member, successor: &a_next.member, generation: &g };
    let prover = Some(*a_next.member.signing_public());
    log.write("a re-key, which lists the new root's assistants' keys", &plan, *a.member.signing_public(), prover);

    let id = ids::assistants_id(&vault_id, log.state.as_ref().unwrap().founding().unwrap().id());
    let lane = draw_lane(Some(&id), &mut Script::one(&stream("cart v3 lane", 8)));
    let own = envelope(&log, &a_next, &vault_id, "an assistant's batch: version 3, 92 header bytes, latest in M", lane);
    let mut last_byte_off = lane;
    last_byte_off[7] ^= 1;
    let name = "refuse: a lane whose first 8 bytes are not the assistants' id's, the eighth being another";
    let other = envelope(&log, &a_next, &vault_id, name, last_byte_off);
    log.vectors.extend([own, other]);
    log.vectors
}

/// An assistant's batch under the log's head, in `lane`, with the verdict of a reader that has not seen the lane.
fn envelope(log: &Log, a: &Seat, vault_id: &[u8; 16], name: &str, lane: [u8; 16]) -> Value {
    let keys = log.generation_keys();
    let state = log.state.as_ref().unwrap();
    let id = ids::assistants_id(vault_id, state.founding().unwrap().id());
    let (n, prev) = (2, seed("cart v3 previous batch"));
    let payload = stream("cart v3 payload", 40);
    let latest = 1_800_000_000_123;
    let batch = Batch { vault_id: *vault_id, membership_id: id, lane, n, prev, payload: &payload, snapshot: None };
    let batch = AssistantBatch { batch, latest };
    let mut draws = Recorded::default();
    let sealed = envelope::seal_assistant_batch(&batch, &keys, &a.assistants, &mut draws).unwrap();
    let m = batch.signed_message().unwrap();
    let signature = aeyo_vault::eddsa::sign(&raw::assistant_secrets(&a.assistants).0, &m);
    let unpadded = (92 + batch.batch.inner_prefix().unwrap().len() + 64 + 16) as u64;
    assert_eq!(size_class(unpadded), sealed.len() as u64);
    let lookup = |h: &envelope::Header| {
        let (author_kind, author_key) = state.author_in(&h.membership_id, h.generation).unwrap();
        Lookup::Keys { batch_root: *keys.batch_root(), author_key: *author_key, author_kind }
    };
    let verdict = match envelope::open_batch(&sealed, vault_id, lookup, |_| None) {
        Verdict::Accept(_) => json!("accept"),
        Verdict::Refuse(why) => json!({ "refuse": err_name(why) }),
        Verdict::Hold(hold) => panic!("{name}: held, {hold:?}"),
    };
    json!({
        "op": "envelope", "name": name, "verdict": verdict,
        "vault_id": hex(vault_id), "assistants_id": hex(&id), "generation": keys.generation(),
        "generation_secret": hex(keys.secret()), "batch_root": hex(keys.batch_root()), "lane": hex(&lane), "n": n,
        "prev": hex(&prev), "payload": hex(&payload), "latest": latest, "r": hex(&draws.drawn[0]),
        "author_key": hex(a.assistants.signing_public()), "signed_message": hex(&m),
        "batch_hash": hex(&batch.hash().unwrap()), "tag": hex(&batch.tag()), "signature": hex(&signature),
        "unpadded_length": unpadded, "envelope": hex(&sealed),
    })
}

pub fn all() -> Vec<(&'static str, Value)> {
    vec![(
        "cart-version3.json",
        file(
            "cart-version3",
            "CART.md version 3: the account root and the assistant root ('roots'), the membership's and its assistants' keys and ids ('keys'), a yes in each kind that carries one, an answer of none and a slot run with both kinds of label ('entry'), and an assistant's envelope with the verdict of a reader that has not seen its lane ('envelope').",
            entries(),
        ),
    )]
}
