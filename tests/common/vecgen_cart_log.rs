//! The vector generator for format 2's log bytes (`CART.md` §6.2, §6.3): an entry of each kind, end to end over one
//! coherent log, each parse refusal, the slots, the sealed previous secret and the walk back. What may be written into a
//! log is not checked here: the vectors pin bytes. `tests/independent.rs` rebuilds the entries from the text.

use super::vecgen::{err_name, file, seed};
use super::vecgen_cart::Log;
use super::vecgen_cart_envelope::{Member, account_root};
use super::vecgen_log::{code, dev};
use super::{Script, hex};
use aeyo_vault::{
    cart::{
        derive::GenerationKeys,
        entry::{Actor, Entry, Head, Invite, InviteKind, Keys, Kind, Slot},
        ids,
        keys::{InviteKeys, InviteSecret, JoinValue},
        request, slot,
    },
    eddsa,
    vectors::{Recipient, cart as raw},
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// An invite's secret, keys and id in a vault.
#[derive(Clone)]
pub struct Ticket {
    pub s: InviteSecret,
    pub keys: InviteKeys,
    pub id: [u8; 16],
}

pub fn ticket(vault_id: &[u8; 16], label: &str) -> Ticket {
    let s = InviteSecret::restore(&seed(label));
    let keys = InviteKeys::derive(&s);
    let id = ids::invite_id(vault_id, keys.signing_public());
    Ticket { s, keys, id }
}

/// What an entry adds and removes, besides what its position in the log fixes.
#[derive(Default, Clone)]
pub struct Change {
    pub floor: u64,
    pub add_member: Option<Keys>,
    pub add_invite: Option<Invite>,
    pub new_keys: Option<Keys>,
    pub removed_members: Vec<[u8; 16]>,
    pub removed_invites: Vec<[u8; 16]>,
}

#[derive(Clone, Copy)]
pub enum Signer<'a> {
    Member(&'a Member),
    Invite(&'a Ticket),
}

/// An entry with what its vector states besides its bytes.
#[derive(Clone)]
pub struct Built {
    name: String,
    pub entry: Entry,
    signer: [u8; 32],
    proof_signer: Option<[u8; 32]>,
    secret: Option<[u8; 32]>,
    previous: Option<[u8; 32]>,
    /// Each slot's recipient key and ephemeral seed, in label order.
    seals: Vec<([u8; 16], [u8; 32], [u8; 32])>,
    /// The seats after the entry, with the HPKE key each was last listed with.
    seats: BTreeMap<[u8; 16], [u8; 32]>,
}

/// A log under construction: what it writes is composed and signed here, and checked by nothing until the library is
/// asked about it.
#[derive(Clone)]
pub struct CartLog {
    pub vault_id: [u8; 16],
    pub built: Vec<Built>,
    /// Generation `g`'s secret at `g − 1`.
    secrets: Vec<[u8; 32]>,
    /// The seats now, with the HPKE key each was last listed with.
    seats: BTreeMap<[u8; 16], [u8; 32]>,
}

pub fn keys_of(m: &Member) -> Keys {
    Keys { signing: *m.keys.signing_public(), hpke: *m.keys.hpke_public() }
}

impl Built {
    /// What the writer draws to write this entry: `G_new`, then each slot's seed, in label order.
    pub fn draws(&self) -> Vec<Vec<u8>> {
        self.secret.iter().chain(self.seals.iter().map(|(_, _, ikm)| ikm)).map(|d| d.to_vec()).collect()
    }
}

impl CartLog {
    /// The keys of generation `g`, from the secret its entry drew.
    pub fn generation_keys(&self, g: u32) -> GenerationKeys {
        raw::generation_keys(&self.vault_id, g, &self.secrets[g as usize - 1])
    }

    pub fn new(vault_id: [u8; 16]) -> CartLog {
        CartLog { vault_id, built: vec![], secrets: vec![], seats: BTreeMap::new() }
    }

    /// This log as it was after its first `applied` entries, so a test can write something else from there.
    pub fn at(&self, applied: usize) -> CartLog {
        let built = self.built[..applied].to_vec();
        let secrets = built.iter().filter_map(|b| b.secret).collect();
        let seats = built.last().map(|b| b.seats.clone()).unwrap_or_default();
        CartLog { vault_id: self.vault_id, built, secrets, seats }
    }

    /// Each entry's bytes.
    pub fn bytes(&self) -> Vec<Vec<u8>> {
        self.built.iter().map(|b| b.entry.encode()).collect()
    }

    pub fn entries(&self) -> Vec<Entry> {
        self.built.iter().map(|b| b.entry.clone()).collect()
    }

    fn commitment(&self, g: u32) -> [u8; 32] {
        *self.generation_keys(g).commit()
    }

    /// Writes the entry that does `change`, by `actor`, proving a join or a re-key with `prover`, and appends it.
    pub fn push(
        &mut self,
        name: &str,
        kind: Kind,
        actor: Actor,
        change: Change,
        signer: Signer,
        prover: Option<&Member>,
    ) {
        let built = self.compose(name, kind, actor, change, signer, prover, &|_| {});
        self.append(built);
    }

    pub fn append(&mut self, built: Built) {
        self.secrets.extend(built.secret);
        self.seats = built.seats.clone();
        self.built.push(built);
    }

    /// The entry that does `change` on this log's head, not appended. `edit` changes it after its slots and previous
    /// secret are sealed and before its proof and signature are made.
    #[allow(clippy::too_many_arguments)]
    pub fn compose(
        &self,
        name: &str,
        kind: Kind,
        actor: Actor,
        change: Change,
        signer: Signer,
        prover: Option<&Member>,
        edit: &dyn Fn(&mut Entry),
    ) -> Built {
        let mut seats = self.seats.clone();
        for id in change.removed_members.iter().chain(&change.removed_invites) {
            seats.remove(id);
        }
        if let Some(keys) = change.add_member {
            seats.insert(ids::member_id(&self.vault_id, &keys.signing), keys.hpke);
        }
        if let Some(invite) = change.add_invite {
            seats.insert(ids::invite_id(&self.vault_id, &invite.signing), invite.hpke);
        }
        if let (Some(keys), Actor::Member(id)) = (change.new_keys, actor) {
            seats.insert(id, keys.hpke);
        }
        let erase = seats.is_empty();
        let generation = (self.secrets.len() as u32).max(1);
        let new_generation = match kind {
            Kind::Genesis => 1,
            _ if erase => generation,
            _ => generation + 1,
        };
        let secret = (!erase).then(|| seed::<32>(&format!("cart log secret {name}")));
        let keys = secret.map(|s| raw::generation_keys(&self.vault_id, new_generation, &s));
        let head = Head {
            kind,
            vault_id: self.vault_id,
            index: self.built.len() as u64,
            prev: self.built.last().map_or([0; 32], |b| b.entry.hash()),
            generation,
            actor,
            floor: change.floor,
            commitment: keys.as_ref().map_or([0; 32], |k| *k.commit()),
            added_member: change.add_member,
            added_invite: change.add_invite,
            new_keys: change.new_keys,
            answer: None,
            removed_members: change.removed_members,
            removed_invites: change.removed_invites,
        };
        let seals: Vec<_> = seats
            .iter()
            .map(|(label, pk)| (*label, *pk, seed::<32>(&format!("cart log ikm {name} {}", hex(label)))))
            .collect();
        let recipients: Vec<_> = seals.iter().map(|&(label, pk, _)| Recipient { label, pk }).collect();
        let slots = match secret {
            Some(secret) => raw::seal_slots(
                &self.vault_id,
                head.index,
                new_generation,
                &head.encode(),
                &secret,
                &recipients,
                &mut Script::new(seals.iter().map(|(_, _, ikm)| ikm.to_vec())),
            )
            .unwrap(),
            None => vec![],
        };
        let mut entry = Entry { head, slots, previous_secret: None, proof: None, signature: [0; 64] };
        let previous = (kind != Kind::Genesis && !erase).then(|| self.secrets[generation as usize - 1]);
        if let (Some(previous), Some(keys)) = (previous, &keys) {
            entry.previous_secret = Some(raw::seal_previous_secret(keys.log_root(), &entry.through_slots(), &previous));
        }
        edit(&mut entry);
        if let Some(prover) = prover {
            raw::prove(&mut entry, &prover.keys);
        }
        let signer = match signer {
            Signer::Member(m) => {
                raw::sign_member(&mut entry, &m.keys);
                *m.keys.signing_public()
            }
            Signer::Invite(t) => {
                raw::sign_invite(&mut entry, &t.keys);
                *t.keys.signing_public()
            }
        };
        Built {
            name: name.to_string(),
            entry,
            signer,
            proof_signer: prover.map(|m| *m.keys.signing_public()),
            secret,
            previous,
            seals: if erase { vec![] } else { seals },
            seats,
        }
    }
}

pub struct Cast {
    pub a: Member,
    pub a_id: [u8; 16],
    pub b: Member,
    pub b_id: [u8; 16],
    pub b_next: Member,
    pub c: Member,
    pub c_id: [u8; 16],
    pub invite_link: Ticket,
    pub invite_qr: Ticket,
    pub invite_link_c: Ticket,
    pub invite_dropped: Ticket,
}

pub const NOT_AFTER: u64 = 1_800_000_000_000;

pub fn add_invite(t: &Ticket, kind: InviteKind, floor: u64) -> Change {
    let snapshot = if kind == InviteKind::Crossover { [0; 32] } else { seed("cart log snapshot hash") };
    Change {
        floor,
        add_invite: Some(Invite {
            kind,
            not_after: NOT_AFTER,
            uses: 1,
            signing: *t.keys.signing_public(),
            hpke: *t.keys.hpke_public(),
            snapshot,
        }),
        ..Change::default()
    }
}

/// One log that has an entry of every kind: a member founds, invites, another joins, re-keys, a third joins and is
/// removed, one leaves and the last erases.
pub fn the_log() -> (CartLog, Cast) {
    let root = account_root("cart log account A");
    let j_a = JoinValue::for_share(&root, &seed("cart log private cart id"));
    let a = Member::new("cart log account A", j_a);
    let vault_id = ids::vault_id(a.keys.signing_public());
    let a_id = ids::member_id(&vault_id, a.keys.signing_public());
    let link = ticket(&vault_id, "cart log invite 1");
    let qr = ticket(&vault_id, "cart log invite 2");
    let link_c = ticket(&vault_id, "cart log invite 3");
    let dropped = ticket(&vault_id, "cart log invite 4");
    let b_j = JoinValue::for_invite(&account_root("cart log account B"), &link.id);
    let b = Member::new("cart log account B", b_j.clone());
    let b_next = Member::new("cart log account B after a new root", b_j);
    let c = Member::new("cart log account C", JoinValue::for_invite(&account_root("cart log account C"), &link_c.id));
    let b_id = ids::member_id(&vault_id, b.keys.signing_public());
    let c_id = ids::member_id(&vault_id, c.keys.signing_public());
    let by_a = Actor::Member(a_id);
    let by_b = Actor::Member(b_id);
    let join = |t: &Ticket, floor: u64, member: &Member| Change {
        floor,
        add_member: Some(keys_of(member)),
        removed_invites: vec![t.id],
        ..Change::default()
    };
    let remove = |members: &[[u8; 16]], invites: &[[u8; 16]]| {
        let sorted = |ids: &[[u8; 16]]| {
            let mut ids = ids.to_vec();
            ids.sort();
            ids
        };
        Change { removed_members: sorted(members), removed_invites: sorted(invites), ..Change::default() }
    };

    let mut log = CartLog::new(vault_id);
    let change = Change { add_member: Some(keys_of(&a)), ..Change::default() };
    log.push("genesis", Kind::Genesis, by_a, change, Signer::Member(&a), None);
    let change = add_invite(&link, InviteKind::Link, 5);
    log.push("invite, a link", Kind::Invite, by_a, change, Signer::Member(&a), None);
    let change = join(&link, 5, &b);
    log.push(
        "join, by the invite, with the proof",
        Kind::Join,
        Actor::Invite(link.id),
        change,
        Signer::Invite(&link),
        Some(&b),
    );
    let change = add_invite(&qr, InviteKind::Qr, 9);
    log.push("invite, a QR code", Kind::Invite, by_b, change, Signer::Member(&b), None);
    let change = remove(&[], &[qr.id]);
    log.push("rotate, revoking it", Kind::Rotate, by_a, change, Signer::Member(&a), None);
    let change = Change { floor: 5, new_keys: Some(keys_of(&b_next)), ..Change::default() };
    log.push(
        "re-key, signed by the old key, proven by the new",
        Kind::Rekey,
        by_b,
        change,
        Signer::Member(&b),
        Some(&b_next),
    );
    let change = add_invite(&link_c, InviteKind::Link, 12);
    log.push("invite, another link", Kind::Invite, by_a, change, Signer::Member(&a), None);
    let change = join(&link_c, 12, &c);
    log.push("join, the third", Kind::Join, Actor::Invite(link_c.id), change, Signer::Invite(&link_c), Some(&c));
    let change = add_invite(&dropped, InviteKind::Qr, 14);
    log.push("invite, which a removal drops", Kind::Invite, by_b, change, Signer::Member(&b_next), None);
    let change = remove(&[c_id], &[dropped.id]);
    log.push("remove, dropping the invite", Kind::Remove, by_a, change, Signer::Member(&a), None);
    let change = remove(&[b_id], &[]);
    log.push("leave", Kind::Leave, by_b, change, Signer::Member(&b_next), None);
    let change = remove(&[a_id], &[]);
    log.push("leave, the erase", Kind::Leave, by_a, change, Signer::Member(&a), None);
    let cast = Cast {
        a,
        a_id,
        b,
        b_id,
        b_next,
        c,
        c_id,
        invite_link: link,
        invite_qr: qr,
        invite_link_c: link_c,
        invite_dropped: dropped,
    };
    (log, cast)
}

/// A vault's opening at the crossover: genesis and a crossover invite, with no snapshot.
pub fn crossover_log() -> CartLog {
    let root = account_root("cart log account A");
    let a =
        Member::new("cart log account A", JoinValue::for_relay(&root, "0f8a3c5e-1b2d-4e6f-9a0b-c1d2e3f40516").unwrap());
    let vault_id = ids::vault_id(a.keys.signing_public());
    let by_a = Actor::Member(ids::member_id(&vault_id, a.keys.signing_public()));
    let mut log = CartLog::new(vault_id);
    let change = Change { add_member: Some(keys_of(&a)), ..Change::default() };
    log.push("crossover genesis", Kind::Genesis, by_a, change, Signer::Member(&a), None);
    let change = add_invite(&ticket(&vault_id, "cart log crossover invite"), InviteKind::Crossover, 0);
    log.push("crossover invite", Kind::Invite, by_a, change, Signer::Member(&a), None);
    log
}

fn head_json(head: &Head) -> Value {
    let (actor, id) = match head.actor {
        Actor::Member(id) => (1, id),
        Actor::Invite(id) => (2, id),
    };
    let keys = |k: &Option<Keys>| k.map(|k| json!({ "signing": hex(&k.signing), "hpke": hex(&k.hpke) }));
    let invite = head.added_invite.map(|i| {
        json!({
            "kind": i.kind.code(), "not_after": i.not_after, "uses": i.uses, "signing": hex(&i.signing),
            "hpke": hex(&i.hpke), "snapshot": hex(&i.snapshot),
        })
    });
    let ids = |v: &[[u8; 16]]| v.iter().map(|i| hex(i)).collect::<Vec<_>>();
    json!({
        "kind": head.kind.code(), "vault_id": hex(&head.vault_id), "index": head.index, "prev": hex(&head.prev),
        "generation": head.generation, "actor": actor, "actor_id": hex(&id), "floor": head.floor,
        "commitment": hex(&head.commitment), "added_member": keys(&head.added_member), "added_invite": invite,
        "new_keys": keys(&head.new_keys), "removed_members": ids(&head.removed_members),
        "removed_invites": ids(&head.removed_invites),
    })
}

fn entry_json(b: &Built) -> Value {
    let e = &b.entry;
    let slots = e
        .slots
        .iter()
        .map(|s| json!({ "label": hex(&s.label), "enc": hex(&s.enc), "ciphertext": hex(&s.ciphertext) }))
        .collect::<Vec<_>>();
    let seals = b
        .seals
        .iter()
        .map(|(label, pk, ikm)| json!({ "label": hex(label), "pk": hex(pk), "ikm_e": hex(ikm) }))
        .collect::<Vec<_>>();
    let log_root = b.secret.map(|s| *raw::generation_keys(&e.head.vault_id, e.new_generation(), &s).log_root());
    json!({
        "op": "entry", "name": b.name, "entry": hex(&e.encode()), "fields": head_json(&e.head), "slots": slots,
        "previous_secret": e.previous_secret.map(|p| hex(&p)), "proof": e.proof.map(|p| hex(&p)),
        "signature": hex(&e.signature), "signer": hex(&b.signer), "proof_signer": b.proof_signer.map(|k| hex(&k)),
        "hash": hex(&e.hash()), "signed_message": hex(&e.signed_message()),
        "proof_message": e.proof_message().map(|m| hex(&m)), "secret": b.secret.map(|s| hex(&s)),
        "previous_secret_plain": b.previous.map(|s| hex(&s)), "log_root": log_root.map(|k| hex(&k)),
        "slot_seals": seals,
    })
}

fn verify_json(name: &str, e: &Entry, key: &[u8; 32]) -> Value {
    let result = |r: Result<(), aeyo_vault::Error>| match r {
        Ok(()) => json!("ok"),
        Err(e) => json!({ "error": err_name(e) }),
    };
    json!({
        "op": "verify", "name": name, "entry": hex(&e.encode()), "key": hex(key),
        "signature": result(e.verify_signature(key)), "proof": result(e.verify_proof()),
    })
}

fn format_1_genesis() -> Vec<u8> {
    let code = code("cart root code");
    Log::new(&code, &dev("cart A")).chain.bytes[0].clone()
}

fn entry_vectors() -> Value {
    let (log, cast) = the_log();
    let cross = crossover_log();
    let mut v: Vec<Value> = log.built.iter().chain(&cross.built).map(entry_json).collect();

    let join = &log.built[2];
    let rekey = &log.built[5];
    v.push(verify_json("a join under the invite's key, and its proof", &join.entry, &join.signer));
    v.push(verify_json("a join checked under another key", &join.entry, cast.a.keys.signing_public()));
    let mut e = join.entry.clone();
    e.signature[0] ^= 1;
    v.push(verify_json("a changed signature", &e, &join.signer));
    let resigned = |mut e: Entry, proof: [u8; 64]| {
        e.proof = Some(proof);
        raw::sign_invite(&mut e, &cast.invite_link.keys);
        e
    };
    let mut other = join.entry.clone();
    raw::prove(&mut other, &cast.a.keys);
    v.push(verify_json(
        "a proof by another key than the one added",
        &resigned(join.entry.clone(), other.proof.unwrap()),
        &join.signer,
    ));
    let mut e = rekey.entry.clone();
    let under_the_other_label = [b"aeyo-cart/2 member proof".as_slice(), &e.proof_message().unwrap()[23..]].concat();
    e.proof = Some(eddsa::sign(&cast.b_next.seed(), &under_the_other_label));
    raw::sign_member(&mut e, &cast.b.keys);
    v.push(verify_json("a re-key whose proof is under the member proof's label", &e, &rekey.signer));

    let genesis = |name: &str, bytes: &[u8]| {
        let result = match request::genesis_signer(bytes) {
            Ok((vault_id, key)) => json!({ "vault_id": hex(&vault_id), "key": hex(&key) }),
            Err(e) => json!({ "error": err_name(e) }),
        };
        json!({ "op": "genesis_signer", "name": name, "entry": hex(bytes), "result": result })
    };
    v.push(genesis("the vault id and key POST /v2/carts reads from a genesis", &log.built[0].entry.encode()));
    v.push(genesis("a join is not a genesis", &join.entry.encode()));
    v.push(genesis("a version-1 genesis", &format_1_genesis()));

    file(
        "cart-entry",
        "CART.md §6.2: 'entry' vectors give one entry of each kind, its fields, its slots, its sealed previous secret, its proof and signature, the bytes they sign, and the secrets and ephemeral seeds its slots were sealed from; 'verify' checks the signature under a key given and the proof under the entry's own; 'genesis_signer' is what POST /v2/carts reads from its body.",
        v,
    )
}

/// Each broken entry is a good one with the bytes of one field changed, or one list out of order.
fn parse_vectors() -> Value {
    let (log, _) = the_log();
    let cross = crossover_log();
    let good = |name: &str| {
        log.built.iter().chain(&cross.built).find(|b| b.name == name).unwrap_or_else(|| panic!("{name}")).entry.clone()
    };
    let genesis = good("genesis");
    let invite = good("invite, a link");
    let join = good("join, by the invite, with the proof");
    let rotate = good("rotate, revoking it");
    let rekey = good("re-key, signed by the old key, proven by the new");
    let remove = good("remove, dropping the invite");
    let leave = good("leave");
    let erase = good("leave, the erase");
    let crossover = good("crossover invite");
    let v1 = format_1_genesis();

    let mut v = vec![];
    let mut refused = |name: &str, bytes: Vec<u8>, error: &str| {
        let got = Entry::parse(&bytes).expect_err(name);
        assert_eq!(err_name(got), error, "{name}");
        v.push(json!({ "name": name, "bytes": hex(&bytes), "error": error }));
    };
    let patched = |e: &Entry, at: usize, byte: u8| {
        let mut b = e.encode();
        b[at] = byte;
        b
    };

    // Where the fields are: the fixed part is 119 bytes, then what each count lets in.
    let counts = |e: &Entry| {
        let h = &e.head;
        let member = 119;
        let invite = member + 1 + 64 * usize::from(h.added_member.is_some());
        let key = invite + 1 + 106 * usize::from(h.added_invite.is_some());
        let removed_members = key + 1 + 64 * usize::from(h.new_keys.is_some());
        let removed_invites = removed_members + 1 + 16 * h.removed_members.len();
        let slots = removed_invites + 1 + 16 * h.removed_invites.len();
        (member, invite, key, removed_members, removed_invites, slots)
    };
    const KIND: usize = 1;
    const INDEX: usize = 25;
    const PREV: usize = 26;
    const GENERATION: usize = 61;
    const ACTOR: usize = 62;
    const FLOOR: usize = 86;
    const COMMITMENT: usize = 87;

    refused("a version-1 entry", v1, "EntryUnknownVersion");
    refused("a version this build does not know", patched(&genesis, 0, 4), "EntryUnknownVersion");
    refused("kind 0", patched(&genesis, KIND, 0), "EntryUnknownKind");
    refused("kind 8", patched(&genesis, KIND, 8), "EntryUnknownKind");
    refused("no bytes", vec![], "EntryTruncated");
    let bytes = genesis.encode();
    refused("one byte short", bytes[..bytes.len() - 1].to_vec(), "EntryTruncated");
    refused("a byte after the signature", [bytes.clone(), vec![0]].concat(), "EntryTrailingBytes");

    refused("an actor byte of 0", patched(&genesis, ACTOR, 0), "EntryActorUnknown");
    refused("an actor byte of 3", patched(&genesis, ACTOR, 3), "EntryActorUnknown");
    refused("a genesis by an invite", patched(&genesis, ACTOR, 2), "EntryActorNotAllowed");
    refused("a rotate by an invite", patched(&rotate, ACTOR, 2), "EntryActorNotAllowed");
    refused("a join by a membership", patched(&join, ACTOR, 1), "EntryActorNotAllowed");

    refused("a genesis at index 1", patched(&genesis, INDEX, 1), "EntryFieldNotZero");
    refused("a genesis with a prev", patched(&genesis, PREV, 1), "EntryFieldNotZero");
    refused("a genesis with a floor", patched(&genesis, FLOOR, 1), "EntryFieldNotZero");
    refused("a rotate with a floor", patched(&rotate, FLOOR, 1), "EntryFieldNotZero");
    refused("a leave with a floor", patched(&leave, FLOOR, 1), "EntryFieldNotZero");
    refused("a remove with a floor", patched(&remove, FLOOR, 1), "EntryFieldNotZero");
    refused("an erase with a commitment", patched(&erase, COMMITMENT, 1), "EntryFieldNotZero");
    let at = counts(&crossover).1 + 1 + 1 + 8 + 1 + 32 + 32;
    refused("a crossover invite with a snapshot hash", patched(&crossover, at, 1), "EntryFieldNotZero");
    refused("a genesis of generation 2", patched(&genesis, GENERATION, 2), "EntryGenesisGeneration");
    refused("a genesis of generation 0", patched(&genesis, GENERATION, 0), "EntryGenesisGeneration");

    for (name, e, n) in [
        ("a genesis adding no member", &genesis, 0),
        ("a genesis adding two members", &genesis, 2),
        ("a join adding no member", &join, 0),
        ("an invite adding a member", &invite, 1),
        ("a rotate adding a member", &rotate, 1),
    ] {
        refused(name, patched(e, counts(e).0, n), "EntryAddedMemberCount");
    }
    for (name, e, n) in [
        ("an invite adding no invite", &invite, 0),
        ("an invite adding two", &invite, 2),
        ("a rotate adding an invite", &rotate, 1),
    ] {
        refused(name, patched(e, counts(e).1, n), "EntryAddedInviteCount");
    }
    for (name, e, n) in [("a re-key with no new keys", &rekey, 0), ("a rotate with new keys", &rotate, 1)] {
        refused(name, patched(e, counts(e).2, n), "EntryNewKeyCount");
    }
    for (name, e, n) in [
        ("a genesis removing a member", &genesis, 1),
        ("an invite removing a member", &invite, 1),
        ("a join removing a member", &join, 1),
        ("a rotate removing a member", &rotate, 1),
        ("a re-key removing a member", &rekey, 1),
        ("a leave removing no member", &leave, 0),
        ("a leave removing two", &leave, 2),
        ("a remove of no member", &remove, 0),
    ] {
        refused(name, patched(e, counts(e).3, n), "EntryRemovedMemberCount");
    }
    for (name, e, n) in [
        ("a genesis removing an invite", &genesis, 1),
        ("an invite removing an invite", &invite, 1),
        ("a join removing two invites", &join, 2),
    ] {
        refused(name, patched(e, counts(e).4, n), "EntryRemovedInviteCount");
    }
    for (name, e, n) in [
        ("a genesis with no slot", &genesis, 0),
        ("a genesis with two slots", &genesis, 2),
        ("a rotate with no slot", &rotate, 0),
        ("a remove with no slot", &remove, 0),
        ("a join with no slot", &join, 0),
    ] {
        refused(name, patched(e, counts(e).5, n), "EntrySlotCount");
    }

    let with = |e: &Entry, edit: &dyn Fn(&mut Entry)| {
        let mut e = e.clone();
        edit(&mut e);
        e.encode()
    };
    let two = [[1u8; 16], [2u8; 16]];
    for (name, e, members) in [
        ("removed members descending", &remove, vec![two[1], two[0]]),
        ("a member removed twice", &remove, vec![two[0], two[0]]),
    ] {
        refused(name, with(e, &|e| e.head.removed_members = members.clone()), "EntryRemovedOrder");
    }
    for (name, invites) in
        [("removed invites descending", vec![two[1], two[0]]), ("an invite removed twice", vec![two[0], two[0]])]
    {
        refused(name, with(&rotate, &|e| e.head.removed_invites = invites.clone()), "EntryRemovedOrder");
    }
    refused("slot labels descending", with(&rotate, &|e| e.slots.reverse()), "EntrySlotOrder");
    refused("a slot label twice", with(&rotate, &|e| e.slots[1].label = e.slots[0].label), "EntrySlotOrder");

    let invite_at = counts(&invite).1 + 1;
    refused("an invite of kind 0", patched(&invite, invite_at, 0), "EntryInviteKind");
    refused("an invite of kind 4", patched(&invite, invite_at, 4), "EntryInviteKind");
    refused("an invite of no use", patched(&invite, invite_at + 9, 0), "EntryInviteUses");

    file(
        "cart-entry-parse",
        "CART.md §6.2: bytes a reader refuses as an entry, whatever its log says. Each is a good entry of cart-entry.json with one thing broken; a version or kind this build does not know has its own name, since a reader does not call it broken.",
        v,
    )
}

// ---- cart-slot.json: §6.3, the previous secret, the walk back --------------------------------------------------------

pub fn member_reader(id: &[u8; 16], m: &Member) -> Value {
    json!({ "member": { "membership_id": hex(id), "keys": m.json() } })
}

pub fn invite_reader(vault_id: &[u8; 16], t: &Ticket) -> Value {
    json!({ "invite": { "vault_id": hex(vault_id), "s": hex(t.s.as_bytes()) } })
}

fn open_json(
    name: &str,
    entry: &Entry,
    reader: slot::Reader,
    reader_json: Value,
    holding: Option<(u32, [u8; 32])>,
    previous_commitment: Option<[u8; 32]>,
) -> Value {
    let reader = match holding {
        Some((g, s)) => reader.holding(&raw::generation_keys(&entry.head.vault_id, g, &s)),
        None => reader,
    };
    let result = match raw::open_entry_secrets(entry, &reader, previous_commitment.as_ref()) {
        Ok(Some(s)) => json!({
            "secret": hex(s.new_keys().secret()), "previous_secret": s.previous_keys().map(|k| hex(k.secret())),
        }),
        Ok(None) => json!("none"),
        Err(why) => json!({ "refuse": format!("{why:?}") }),
    };
    json!({
        "op": "open", "name": name, "entry": hex(&entry.encode()), "reader": reader_json,
        "holding": holding.map(|(g, s)| json!({ "generation": g, "secret": hex(&s) })),
        "previous_commitment": previous_commitment.map(|c| hex(&c)), "result": result,
    })
}

fn walk_json(
    name: &str,
    vault_id: &[u8; 16],
    g: u32,
    secret: &[u8; 32],
    entries: &[Entry],
    commitments: &[[u8; 32]],
) -> Value {
    let from = raw::generation_keys(vault_id, g, secret);
    let result = match raw::walk_back(&from, entries, commitments) {
        Ok(keys) => json!({ "secrets": keys.iter().map(|k| hex(k.secret())).collect::<Vec<_>>() }),
        Err(why) => json!({ "refuse": format!("{why:?}") }),
    };
    json!({
        "op": "walk_back", "name": name, "vault_id": hex(vault_id), "generation": g, "secret": hex(secret),
        "entries": entries.iter().map(|e| hex(&e.encode())).collect::<Vec<_>>(),
        "commitments": commitments.iter().map(|c| hex(c)).collect::<Vec<_>>(), "result": result,
    })
}

fn slot_vectors() -> Value {
    let (log, cast) = the_log();
    let vault_id = log.vault_id;
    let mut v = vec![];

    // Sealing: the recipients come in any order; the slots go out ascending by label, each drawn in that order.
    let recipient = |n: u8| Recipient {
        label: [n; 16],
        pk: *ticket(&vault_id, &format!("cart slot recipient {n}")).keys.hpke_public(),
    };
    let given = [recipient(3), recipient(1), recipient(2)];
    let head = log.built[1].entry.head.encode();
    let secret: [u8; 32] = seed("cart slot secret");
    let ikms: Vec<[u8; 32]> = (1..=3).map(|n| seed(&format!("cart slot ikm {n}"))).collect();
    let mut rng = Script::new(ikms.iter().map(|i| i.to_vec()));
    let slots = raw::seal_slots(&vault_id, 1, 2, &head, &secret, &given, &mut rng).unwrap();
    rng.assert_drained();
    let slot_json = |s: &Slot| json!({ "label": hex(&s.label), "enc": hex(&s.enc), "ciphertext": hex(&s.ciphertext) });
    let recipient_json = |r: &Recipient| json!({ "label": hex(&r.label), "pk": hex(&r.pk) });
    v.push(json!({
        "op": "seal", "name": "three recipients given out of order", "vault_id": hex(&vault_id), "index": 1,
        "generation": 2, "head": hex(&head), "secret": hex(&secret),
        "recipients": given.iter().map(recipient_json).collect::<Vec<_>>(),
        "ikm": ikms.iter().map(|i| hex(i)).collect::<Vec<_>>(), "slots": slots.iter().map(slot_json).collect::<Vec<_>>(),
    }));
    let repeated = [recipient(1), recipient(1)];
    let got = raw::seal_slots(&vault_id, 1, 2, &head, &secret, &repeated, &mut Script::new([]));
    v.push(json!({
        "op": "seal_refused", "name": "a label twice", "recipients": repeated.iter().map(recipient_json).collect::<Vec<_>>(),
        "error": err_name(got.unwrap_err()),
    }));
    let many = vec![recipient(1); 256];
    let got = raw::seal_slots(&vault_id, 1, 2, &head, &secret, &many, &mut Script::new([]));
    v.push(json!({
        "op": "seal_refused", "name": "more recipients than a u8 counts", "count": 256, "error": err_name(got.unwrap_err()),
    }));

    // Opening.
    let e = |i: usize| &log.built[i].entry;
    let commitment = |g: u32| Some(log.commitment(g));
    let secret_of = |i: usize| log.built[i].secret.unwrap();
    let a_reader = || slot::Reader::member(cast.a_id, &cast.a.keys);
    let a_json = || member_reader(&cast.a_id, &cast.a);
    v.push(open_json("genesis: the founder's slot", e(0), a_reader(), a_json(), None, None));
    let link = &cast.invite_link;
    v.push(open_json(
        "the invite's slot in its own entry",
        e(1),
        slot::Reader::invite(&vault_id, &link.keys),
        invite_reader(&vault_id, link),
        None,
        commitment(1),
    ));
    let b_reader = || slot::Reader::member(cast.b_id, &cast.b.keys);
    let b_json = || member_reader(&cast.b_id, &cast.b);
    v.push(open_json("a join: the member added", e(2), b_reader(), b_json(), None, commitment(2)));
    let b_next = || slot::Reader::member(cast.b_id, &cast.b_next.keys);
    v.push(open_json(
        "a re-key: the slot is to the new key",
        e(5),
        b_next(),
        member_reader(&cast.b_id, &cast.b_next),
        None,
        commitment(5),
    ));
    v.push(open_json("a re-key: the old key opens nothing", e(5), b_reader(), b_json(), None, commitment(5)));
    let c_reader = slot::Reader::member(cast.c_id, &cast.b.keys);
    v.push(open_json(
        "a seat the entry removes has no slot",
        e(9),
        c_reader,
        member_reader(&cast.c_id, &cast.b),
        None,
        commitment(9),
    ));
    v.push(open_json(
        "the writer holds the generation and needs no slot",
        e(9),
        slot::Reader::member(cast.c_id, &cast.b.keys),
        member_reader(&cast.c_id, &cast.b),
        Some((10, secret_of(9))),
        commitment(9),
    ));
    v.push(open_json("the erase has nothing to open", e(11), a_reader(), a_json(), None, None));
    v.push(open_json(
        "the erase has nothing to open for a holder of its generation either",
        e(11),
        a_reader(),
        a_json(),
        Some((11, secret_of(10))),
        None,
    ));
    let mut bad = e(4).clone();
    let at = bad.slots.iter().position(|s| s.label == cast.a_id).unwrap();
    bad.slots[at].ciphertext[0] ^= 1;
    v.push(open_json("a changed slot", &bad, a_reader(), a_json(), None, commitment(4)));
    let mut bad = e(4).clone();
    bad.previous_secret.as_mut().unwrap()[0] ^= 1;
    v.push(open_json("a changed previous secret", &bad, a_reader(), a_json(), None, commitment(4)));
    v.push(open_json("a previous secret of another commitment", e(4), a_reader(), a_json(), None, commitment(3)));
    v.push(open_json("a previous secret with no commitment to check it", e(4), a_reader(), a_json(), None, None));
    // A commitment that is not the secret's: the head differs, so the slots are sealed again over it.
    let mut wrong = e(0).clone();
    wrong.head.commitment[0] ^= 1;
    let recipients = [Recipient { label: cast.a_id, pk: *cast.a.keys.hpke_public() }];
    wrong.slots = raw::seal_slots(
        &vault_id,
        0,
        1,
        &wrong.head.encode(),
        &secret_of(0),
        &recipients,
        &mut Script::one(&seed::<32>("cart slot wrong ikm")),
    )
    .unwrap();
    v.push(open_json("a secret that is not the commitment's", &wrong, a_reader(), a_json(), None, None));

    // The walk back, from the generation the last entry started.
    let entries = log.entries();
    let commitments: Vec<[u8; 32]> = (1..=log.secrets.len() as u32).map(|g| log.commitment(g)).collect();
    let last = log.secrets.len() as u32;
    let newest = log.secrets[last as usize - 1];
    v.push(walk_json("every generation back to genesis", &vault_id, last, &newest, &entries, &commitments));
    v.push(walk_json("from genesis there is nothing earlier", &vault_id, 1, &log.secrets[0], &entries, &commitments));
    let without: Vec<Entry> = entries.iter().enumerate().filter(|(i, _)| *i != 4).map(|(_, e)| e.clone()).collect();
    v.push(walk_json("an entry missing from the log", &vault_id, last, &newest, &without, &commitments));
    let mut bad = commitments.clone();
    bad[last as usize - 1][0] ^= 1;
    v.push(walk_json("keys that are not the log's", &vault_id, last, &newest, &entries, &bad));
    let mut bad = commitments.clone();
    bad[1][0] ^= 1;
    v.push(walk_json("an earlier commitment that does not match", &vault_id, last, &newest, &entries, &bad));
    let mut bad = entries.clone();
    bad[4].previous_secret.as_mut().unwrap()[0] ^= 1;
    v.push(walk_json("a changed previous secret on the way", &vault_id, last, &newest, &bad, &commitments));

    file(
        "cart-slot",
        "CART.md §6.3: slots sealed in label order ('seal', 'seal_refused'); an entry's secrets as a reader opens them, checked against the commitments ('open'); and the walk back through the sealed previous secrets ('walk_back'). An entry is opened by a membership's keys or an invite's.",
        v,
    )
}

pub fn all() -> Vec<(&'static str, Value)> {
    vec![
        ("cart-entry.json", entry_vectors()),
        ("cart-entry-parse.json", parse_vectors()),
        ("cart-slot.json", slot_vectors()),
    ]
}
