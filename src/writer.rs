//! §6.1 to §6.4, §8.2: writing a log entry. A writer composes an entry from the log's `State` and an intent, and the
//! caller signs it in a second step, because a device signs with a platform key this crate never holds.
//!
//! **A secret is wrapped to a key from checked state or from a device's own screen, and to no other** (§6.3). The keys
//! a slot is sealed to come from three places only: `State` (the members `members_after` gives, and the code's RH),
//! the new RH of an entry that replaces the code, and an `Added` device, which is made from a parsed QR code or, in
//! genesis, from the writer's own keys. No function here takes a recipient's HPKE key as bytes, and none takes a
//! random value: `write` draws `G_new`, or in version 3 `U_new`, and every slot's seed itself, again on every call, a
//! retry's included.
//!
//! What the service would refuse is refused here, by the same code: `write` runs `log::unsigned_verdict` before the
//! person is asked to authenticate, and `Draft::finish_*` runs `log::service_verdict` on the signed bytes.

use crate::{
    Error,
    derive::{GenerationKeys, UpperKeys},
    ecdsa, eddsa,
    entry::{self, Actor, AddedDevice, CODE_ID, Entry, Head, Kind, SEALED_SECRET_LEN, Version},
    log::{self, DeviceKind, Party, Reject, State},
    pairing::{NewDevice, Qr},
    recovery::Derived,
    slot::{self, Recipient},
};
use rand_core::CryptoRng;
use std::borrow::Cow;

/// A device an entry adds (§6.2): both public keys, its id they derive, and its name. Made from a QR code the member parsed
/// (§7 step 3), or, for genesis, from the writer's own keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Added {
    pub(crate) device: AddedDevice,
    pub(crate) name: Vec<u8>,
}

impl Added {
    /// The device a scanned QR code or a pasted link shows, of the kind it says, with the key it decompressed (§4.6) and
    /// its name.
    pub fn from_qr(qr: &Qr) -> Added {
        Added { device: AddedDevice::of_kind(qr.kind, qr.p256, qr.hpke), name: qr.name.as_bytes().to_vec() }
    }

    /// Genesis's first device: the writer itself, with its own keys.
    pub fn own(me: &NewDevice, name: &[u8]) -> Added {
        Added { device: AddedDevice::new(me.p256, me.hpke_public), name: name.to_vec() }
    }
}

/// The generation a change closes, as its writer holds it: the keys of a log of version 1, or the upper keys of a log of
/// version 3, whose `G`, and so whose commitment, come from them. **One value, so the two secrets an entry seals cannot
/// be two generations':** `write` checks its commitment against the log's.
#[derive(Clone, Copy, Debug)]
pub enum Previous<'a> {
    Generation(&'a GenerationKeys),
    Upper(&'a UpperKeys),
}

impl<'a> Previous<'a> {
    /// The keys that hold `G_g`, which either form gives.
    pub fn keys(self) -> &'a GenerationKeys {
        match self {
            Previous::Generation(keys) => keys,
            Previous::Upper(upper) => upper.generation_keys(),
        }
    }

    /// `U_g`'s holder, where the writer gave one.
    pub fn upper(self) -> Option<&'a UpperKeys> {
        match self {
            Previous::Generation(_) => None,
            Previous::Upper(upper) => Some(upper),
        }
    }
}

/// What the entry is: §6.1's three kinds, with what each may carry. `Plan::genesis`, `change` and `erase` start one.
#[derive(Clone, Debug)]
pub struct Plan<'a> {
    pub kind: Kind,
    /// The actor: a device, or the code.
    pub by: Party,
    pub added: Option<Added>,
    /// Device ids, strictly ascending as an entry carries them (§6.2).
    pub removed: Vec<[u8; 16]>,
    /// The code the entry installs: genesis's, or a change by the code that replaces itself.
    pub new_code: Option<&'a Derived>,
    /// In a change, the generation the entry closes: `G_g`, and in a log that is of version 3 already, `U_g`.
    pub previous: Option<Previous<'a>>,
    /// The change is the log's first entry of version 3 (§6.9): it gives the vault its first upper secret.
    pub starts_version3: bool,
}

impl<'a> Plan<'a> {
    /// §6.1: the code writes genesis, installs its own keys and adds the first device.
    pub fn genesis(code: &'a Derived, first: Added) -> Plan<'a> {
        Plan {
            kind: Kind::Genesis,
            by: Party::Code,
            added: Some(first),
            removed: vec![],
            new_code: Some(code),
            previous: None,
            starts_version3: false,
        }
    }

    /// §6.1: a change by a device or the code, of a log of version 1. `previous` is the keys of the generation it closes.
    /// On a log of version 3 the writer refuses it, for the previous upper secret it lacks: `change_v3`.
    pub fn change(by: Party, previous: &'a GenerationKeys) -> Plan<'a> {
        Plan {
            kind: Kind::Change,
            by,
            added: None,
            removed: vec![],
            new_code: None,
            previous: Some(Previous::Generation(previous)),
            starts_version3: false,
        }
    }

    /// §6.2: a change of a log of version 3, from the upper keys of the generation it closes. Only a full device and the
    /// code hold them (`log::Chain`).
    pub fn change_v3(by: Party, upper: &'a UpperKeys) -> Plan<'a> {
        Plan { previous: Some(Previous::Upper(upper)), ..Plan::change(by, upper.generation_keys()) }
    }

    /// §6.8: an erase by a device or the code.
    pub fn erase(by: Party) -> Plan<'a> {
        Plan {
            kind: Kind::Erase,
            by,
            added: None,
            removed: vec![],
            new_code: None,
            previous: None,
            starts_version3: false,
        }
    }

    /// §6.9 step 1: the change that starts version 3. It adds no device, and may remove some.
    pub fn starting_version3(mut self) -> Plan<'a> {
        self.starts_version3 = true;
        self
    }

    pub fn adding(mut self, device: Added) -> Plan<'a> {
        self.added = Some(device);
        self
    }

    pub fn removing(mut self, ids: &[[u8; 16]]) -> Plan<'a> {
        self.removed = ids.to_vec();
        self
    }

    /// §6.1: only the code replaces itself; the entry's slot for the code is then sealed to the new RH.
    pub fn replacing_code(mut self, new: &'a Derived) -> Plan<'a> {
        self.new_code = Some(new);
        self
    }
}

/// Why the writer does not write an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A change was planned without the previous secret.
    PreviousSecretMissing,
    /// The previous secret does not reproduce the commitment the log holds for the generation it closes (§4.2).
    PreviousSecretWrong,
    /// A change of a log of version 3 was planned without the previous upper secret.
    UpperSecretMissing,
    /// A slot for the code needs the code's RH, and neither the log nor the plan has one.
    NoCodeKey,
    /// A name, or the slots, cannot be sealed.
    Seal(Error),
    /// §6.4 would refuse the entry: the service's own verdict.
    Service(Reject),
}

/// An entry that awaits its actor's signature.
#[derive(Clone, Debug)]
pub struct Draft<'s> {
    pub(crate) state: &'s State,
    pub(crate) entry: Entry,
    /// The keys of the generation the entry starts: `G_new`, drawn here, or derived from `U_new`. None in an erase.
    keys: Option<GenerationKeys>,
    /// Its upper keys, in version 3: `U_new`, drawn here.
    upper: Option<UpperKeys>,
}

/// A signed entry that the service's checks pass against the state it was written on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Written {
    pub entry: Entry,
    pub bytes: Vec<u8>,
    /// The log after this entry: the writer's own next state, which it holds without folding the log again.
    pub state: State,
    /// The keys of the generation the entry starts (`G_new`, which the writer drew, or derived from `U_new`). None in an
    /// erase.
    pub keys: Option<GenerationKeys>,
    /// The upper keys of that generation, in a change of version 3.
    pub upper: Option<UpperKeys>,
}

fn party_of(actor: &Actor) -> Party {
    match actor {
        Actor::Device(id) => Party::Device(*id),
        Actor::Code => Party::Code,
    }
}

impl Draft<'_> {
    pub fn entry(&self) -> &Entry {
        &self.entry
    }

    /// §6.2: the bytes the actor signs. A device signs them with its platform key, ECDSA P-256 with SHA-256.
    pub fn message(&self) -> Vec<u8> {
        self.entry.signed_message()
    }

    /// A device's signature of `message()`, as the platform gives it: `r ‖ s`, either half of the group (§4.5).
    pub fn finish_device(mut self, signature: &[u8; 64]) -> Result<Written, Refusal> {
        self.entry.signature = ecdsa::normalize_low_s(signature);
        self.finish()
    }

    /// The code's signature, made here from `code`'s derived keys.
    pub fn finish_code(mut self, code: &Derived) -> Result<Written, Refusal> {
        self.entry.signature = eddsa::sign(&code.sign_seed, &self.message());
        self.finish()
    }

    fn finish(self) -> Result<Written, Refusal> {
        let bytes = self.entry.encode();
        let party = party_of(&self.entry.head.actor);
        let (entry, state) = log::service_verdict(self.state, &bytes, &party, &|_| false).map_err(Refusal::Service)?;
        Ok(Written { entry, bytes, state, keys: self.keys, upper: self.upper })
    }
}

/// Composes the entry for `plan` on `state`, unsigned, with none of §6.4's rules applied: for tests of a service's
/// refusals, which need an entry the service refuses. `write` is the way to write one. Draws `G_new`, or `U_new` in
/// version 3, then each slot's seed in label order (§6.3); an erase draws nothing.
pub(crate) fn compose<'s>(state: &'s State, plan: &Plan, rng: &mut impl CryptoRng) -> Result<Draft<'s>, Refusal> {
    let vault_id = state.vault_id;
    let generation = if plan.kind == Kind::Genesis { 1 } else { state.generation };
    let (new_code_sign, new_code_hpke) = plan.new_code.map_or(([0; 32], [0; 32]), |c| (c.r_public, c.rh_public));
    let version = if state.upper_from.is_some() || plan.starts_version3 { Version::Three } else { Version::One };
    let head = Head {
        version,
        kind: plan.kind,
        vault_id,
        index: state.entries,
        prev: state.head_hash,
        generation,
        actor: match plan.by {
            Party::Device(id) => Actor::Device(id),
            Party::Code => Actor::Code,
        },
        new_code_sign,
        new_code_hpke,
        commitment: [0; 32],
        added: plan.added.as_ref().map(|a| a.device),
        removed: plan.removed.clone(),
    };
    let mut e = Entry {
        head,
        slots: vec![],
        previous_secret: None,
        previous_upper_secret: None,
        name: None,
        code_proof: None,
        signature: [0; 64],
    };
    if plan.kind == Kind::Erase {
        return Ok(Draft { state, entry: e, keys: None, upper: None });
    }

    let code_pk = plan.new_code.map(|c| c.rh_public).or(state.code.map(|c| c.hpke)).ok_or(Refusal::NoCodeKey)?;
    let new_generation = e.head.new_generation();
    let mut drawn = [0u8; 32];
    rng.fill_bytes(&mut drawn);
    let upper = (version == Version::Three).then(|| UpperKeys::derive(&vault_id, new_generation, &drawn));
    let keys = match &upper {
        Some(upper) => upper.keys.clone(),
        None => GenerationKeys::derive(&vault_id, new_generation, &drawn),
    };
    e.head.commitment = keys.commit;

    // In version 3, `U` for a full device and the code, and `G` for an assistant.
    let secret_of = |kind| match (&upper, kind) {
        (Some(upper), DeviceKind::Full) => upper.secret,
        _ => keys.secret,
    };
    let mut recipients: Vec<Recipient> = state
        .members_after(&e)
        .iter()
        .map(|m| Recipient { label: m.id, pk: m.hpke, secret: secret_of(m.kind) })
        .collect();
    recipients.push(Recipient { label: CODE_ID, pk: code_pk, secret: secret_of(DeviceKind::Full) });
    e.slots = slot::seal_slots(&vault_id, e.head.index, new_generation, &e.head.encode(), &recipients, rng)
        .map_err(Refusal::Seal)?;

    if plan.kind == Kind::Change {
        let previous = plan.previous.ok_or(Refusal::PreviousSecretMissing)?;
        let closed_secret = &previous.keys().secret;
        e.previous_secret = Some(entry::seal_previous_secret(&keys.log_root, &e.through_slots(), closed_secret));
        if let Some(upper) = &upper {
            // The log's first entry of version 3 closes a generation that has no upper secret.
            e.previous_upper_secret = Some(match state.upper_from {
                None => [0; SEALED_SECRET_LEN],
                Some(_) => {
                    let closed = previous.upper().ok_or(Refusal::UpperSecretMissing)?;
                    let aad = e.through_previous_secret();
                    entry::seal_previous_upper(&upper.uprk, new_generation, &aad, &closed.secret)
                }
            });
        }
    }
    if let Some(a) = &plan.added {
        e.name = Some(entry::seal_name(&keys.log_root, &e.through_previous_secrets(), &a.name).map_err(Refusal::Seal)?);
    }
    if plan.kind == Kind::Change && e.head.sets_code_keys() {
        let code = plan.new_code.expect("the head sets code keys only from the plan's new code");
        e.code_proof = Some(eddsa::sign(&code.sign_seed, &e.proof_message()));
    }
    Ok(Draft { state, entry: e, keys: Some(keys), upper })
}

/// §6.4, §6.9: **the vault's last full device removes the assistants with itself,** so a removal that would leave one
/// with no full device beside it takes the assistants too. A removal that also adds a full device, such as a recovery's,
/// leaves them.
fn taking_assistants<'p, 'a>(state: &State, plan: &'p Plan<'a>) -> Cow<'p, Plan<'a>> {
    if plan.kind != Kind::Change || plan.removed.is_empty() {
        return Cow::Borrowed(plan);
    }
    let staying = state.members.iter().filter(|m| !plan.removed.contains(&m.id)).map(|m| m.kind);
    let kinds = staying.chain(plan.added.iter().map(|a| a.device.kind));
    if kinds.into_iter().any(|kind| kind == DeviceKind::Full) {
        return Cow::Borrowed(plan);
    }
    let mut plan = plan.clone();
    let assistants = state.members.iter().filter(|m| m.kind == DeviceKind::Assistant).map(|m| m.id);
    let alone: Vec<[u8; 16]> = assistants.filter(|id| !plan.removed.contains(id)).collect();
    plan.removed.extend(alone);
    plan.removed.sort();
    Cow::Owned(plan)
}

/// Writes the entry for `plan` on `state`, unsigned. It refuses a previous secret that does not reproduce its
/// generation's commitment, and anything §6.4 would refuse but the signature: so a person is asked to authenticate
/// only for an entry the service can append. A new R held by another vault is the service's alone to know. Every call
/// draws `G_new`, or `U_new`, and the slots' seeds afresh from `rng`, so a retry after a `409` shares nothing with the
/// attempt before it. **A removal that would leave an assistant with no full device removes the assistants too.**
pub fn write<'s>(state: &'s State, plan: &Plan, rng: &mut impl CryptoRng) -> Result<Draft<'s>, Refusal> {
    if let (Kind::Change, Some(previous)) = (plan.kind, plan.previous)
        && let Some(commitment) = (state.generation as usize).checked_sub(1).and_then(|i| state.commitments.get(i))
        && *commitment != previous.keys().commit
    {
        return Err(Refusal::PreviousSecretWrong);
    }
    let plan = taking_assistants(state, plan);
    let draft = compose(state, &plan, rng)?;
    log::unsigned_verdict(state, &draft.entry, &plan.by, &|_| false).map_err(Refusal::Service)?;
    Ok(draft)
}
