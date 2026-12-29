//! §6: the membership log as state. One pure fold over the entries gives the head, the generation and each
//! generation's commitment, the members, the code's keys, every device id and key ever listed, and whether the log is
//! erased. The service's verdict on an entry (§6.4) and a member's (§6.5) are the same checks against that state; a
//! member adds the secrets it holds.

use crate::{
    Error,
    derive::{GenerationKeys, UpperKeys},
    ecdsa, eddsa,
    entry::{self, Actor, CODE_ID, Entry, Kind, MAX_MEMBERS, ParseError, Version},
    envelope::hash,
    ids, keys,
    recovery::Derived,
    slot::{self, Reader, SecretRefusal},
};
use std::collections::BTreeMap;

pub use crate::entry::DeviceKind;

/// A device in the membership.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Member {
    pub id: [u8; 16],
    /// Fixed for the device's membership: the entry that added it says it.
    pub kind: DeviceKind,
    /// SEC1 uncompressed.
    pub p256: [u8; 65],
    pub hpke: [u8; 32],
}

/// The code's two public keys: R (Ed25519) and RH (X25519).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeKeys {
    pub signing: [u8; 32],
    pub hpke: [u8; 32],
}

/// What the log says after some entries.
///
/// **A device holds a log's bytes and its head's hash, never a `State`:** it persists the entries it has and the hash of
/// the last it applied, and on a restart folds them again from that anchor (`State::fold`). A `State` is made only by
/// an anchored fold, a member's verdict (`Outcome::Apply`), the writer's own entry (`writer::Written`), or the empty log
/// of a vault its code names (`State::new_vault`); nothing builds one from fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub(crate) vault_id: [u8; 16],
    /// How many entries: the next entry's index.
    pub(crate) entries: u64,
    /// `H` of the newest entry's bytes; zeros for the empty log.
    pub(crate) head_hash: [u8; 32],
    /// The current generation; `0` before genesis.
    pub(crate) generation: u32,
    /// `commitments[g − 1]` is generation `g`'s.
    pub(crate) commitments: Vec<[u8; 32]>,
    /// In ascending id order.
    pub(crate) members: Vec<Member>,
    pub(crate) code: Option<CodeKeys>,
    /// Every device id the log has listed, and every P-256 key, in the order listed.
    pub(crate) listed_ids: Vec<[u8; 16]>,
    pub(crate) listed_p256: Vec<[u8; 65]>,
    /// Per listed device, in the same order: the generation its adding entry started, and the generation its removal
    /// started (`None` while it is a member). It was a member in `added_in ..= removed_in − 1` (§10.2).
    pub(crate) added_in: Vec<u32>,
    pub(crate) removed_in: Vec<Option<u32>>,
    pub(crate) listed_kinds: Vec<DeviceKind>,
    /// The generation the first entry of version 3 started, `f`: from then on every entry is of version 3, and each
    /// generation has an upper secret. `None` while the log is of version 1.
    pub(crate) upper_from: Option<u32>,
    pub(crate) erased: bool,
}

impl State {
    /// The empty log of the vault the code's first R names (§6.2: the vault id is `ids::vault_id(R)`): the state a
    /// genesis is written on.
    pub fn new_vault(code: &Derived) -> State {
        State::new(ids::vault_id(code.r_public()))
    }

    pub(crate) fn new(vault_id: [u8; 16]) -> State {
        State {
            vault_id,
            entries: 0,
            head_hash: [0; 32],
            generation: 0,
            commitments: vec![],
            members: vec![],
            code: None,
            listed_ids: vec![],
            listed_p256: vec![],
            added_in: vec![],
            removed_in: vec![],
            listed_kinds: vec![],
            upper_from: None,
            erased: false,
        }
    }

    pub fn vault_id(&self) -> &[u8; 16] {
        &self.vault_id
    }

    /// How many entries the log has: the next entry's index.
    pub fn entries(&self) -> u64 {
        self.entries
    }

    /// `H` of the newest entry's bytes; zeros for the empty log. A device persists this with the log's bytes.
    pub fn head_hash(&self) -> &[u8; 32] {
        &self.head_hash
    }

    /// The current generation; `0` before genesis.
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// `commitments()[g − 1]` is generation `g`'s.
    pub fn commitments(&self) -> &[[u8; 32]] {
        &self.commitments
    }

    /// In ascending id order.
    pub fn members(&self) -> &[Member] {
        &self.members
    }

    pub fn code(&self) -> Option<&CodeKeys> {
        self.code.as_ref()
    }

    pub fn listed_ids(&self) -> &[[u8; 16]] {
        &self.listed_ids
    }

    pub fn listed_p256(&self) -> &[[u8; 65]] {
        &self.listed_p256
    }

    pub fn erased(&self) -> bool {
        self.erased
    }

    /// The generation the log's first entry of version 3 started, or `None` while the log is of version 1.
    pub fn upper_from(&self) -> Option<u32> {
        self.upper_from
    }

    /// The kind of a device the log has listed, a removed one included: what says which envelope version its batches
    /// have (§5.1).
    pub fn kind_of(&self, id: &[u8; 16]) -> Option<DeviceKind> {
        let at = self.listed_ids.iter().position(|listed| listed == id)?;
        Some(self.listed_kinds[at])
    }

    /// §10.2: the P-256 key the log lists for `id`, **if `id` was a member in `generation`**: the generation its adding
    /// entry started, up to the one before the generation its removal started. A batch whose author was not a member in
    /// the generation it names is refused; the last generation of a removed device is still its own, so a late batch
    /// applies.
    pub fn member_key_in(&self, id: &[u8; 16], generation: u32) -> Option<&[u8; 65]> {
        let at = self.listed_ids.iter().position(|listed| listed == id)?;
        let from = self.added_in[at];
        let until = self.removed_in[at].unwrap_or(u32::MAX);
        (from <= generation && generation < until).then(|| &self.listed_p256[at])
    }

    /// The membership after `entry`: the members less the removed devices, plus the added one.
    pub fn members_after(&self, entry: &Entry) -> Vec<Member> {
        let mut members: Vec<Member> =
            self.members.iter().filter(|m| !entry.head.removed.contains(&m.id)).copied().collect();
        if let Some(a) = &entry.head.added {
            members.push(Member { id: *a.id(), kind: a.kind, p256: a.p256, hpke: a.hpke });
        }
        members.sort_by_key(|m| m.id);
        members
    }

    /// The state after an entry that has passed its checks. `bytes` are the entry's full bytes.
    pub(crate) fn apply(&self, entry: &Entry, bytes: &[u8]) -> State {
        let mut next = self.clone();
        next.entries += 1;
        next.head_hash = hash(bytes);
        let head = &entry.head;
        if head.kind == Kind::Erase {
            next.erased = true;
            return next;
        }
        next.members = self.members_after(entry);
        next.generation = head.new_generation();
        next.commitments.push(head.commitment);
        if head.version == Version::Three {
            next.upper_from.get_or_insert(next.generation);
        }
        if head.kind == Kind::Genesis || head.sets_code_keys() {
            next.code = Some(CodeKeys { signing: head.new_code_sign, hpke: head.new_code_hpke });
        }
        for gone in &head.removed {
            if let Some(at) = next.listed_ids.iter().position(|listed| listed == gone) {
                next.removed_in[at].get_or_insert(next.generation);
            }
        }
        if let Some(a) = &head.added {
            next.listed_ids.push(*a.id());
            next.listed_p256.push(a.p256);
            next.added_in.push(next.generation);
            next.removed_in.push(None);
            next.listed_kinds.push(a.kind);
        }
        next
    }

    /// Folds the entries of a log from its first, with the checks of a member that holds no secret, and **trusts the
    /// result only from `anchor`**: something the device holds that the log must agree with. Stops at the first entry
    /// that fails the checks, or that this build does not know, and refuses a log that does not hold the anchor.
    pub fn fold(vault_id: [u8; 16], entries: &[&[u8]], anchor: &Anchor) -> Result<State, FoldStop> {
        let state = State::fold_unanchored(vault_id, entries)?;
        state.hold(entries, anchor)?;
        Ok(state)
    }

    /// The fold without an anchor: the checks of every entry, but no ground the log stands on.
    pub(crate) fn fold_unanchored(vault_id: [u8; 16], entries: &[&[u8]]) -> Result<State, FoldStop> {
        let mut state = State::new(vault_id);
        for (at, bytes) in entries.iter().enumerate() {
            let entry = fold_step(&state, at, bytes)?;
            state = state.apply(&entry, bytes);
        }
        Ok(state)
    }

    /// Whether the log this state was folded from holds `anchor`.
    fn hold(&self, entries: &[&[u8]], anchor: &Anchor) -> Result<(), FoldStop> {
        let held = match anchor {
            Anchor::Entry { index, hash: h } => {
                usize::try_from(*index).ok().and_then(|i| entries.get(i)).is_some_and(|bytes| hash(bytes) == *h)
            }
            Anchor::Code(code) => self.code.is_some_and(|c| c.signing == code.r_public),
        };
        if held {
            return Ok(());
        }
        let at = match anchor {
            Anchor::Entry { index, .. } => usize::try_from(*index).unwrap_or(usize::MAX),
            Anchor::Code(_) => entries.len(),
        };
        Err(FoldStop { at, reason: StopReason::Unanchored })
    }
}

/// One entry of a fold: a member's checks that need no secret, and where the fold stops when one fails.
fn fold_step(state: &State, at: usize, bytes: &[u8]) -> Result<Entry, FoldStop> {
    member_checks(state, bytes).map_err(|stop| FoldStop {
        at,
        reason: match stop {
            Stop::Unknown => StopReason::Unknown,
            Stop::Rejected(r) => StopReason::Broken(r),
        },
    })
}

/// What a device that holds no state of its own trusts a log from (§6.5, §7 step 5, §8.3 step 3).
pub enum Anchor<'a> {
    /// An entry the device holds, by its index and hash: the pairing entry its message carries, its own last applied
    /// head, or its own genesis. The folded log must have an entry with that hash at that index.
    Entry { index: u64, hash: [u8; 32] },
    /// The code the person typed: the last R the log installs must be the one it derives.
    Code(&'a Derived),
}

/// Why a fold stopped, and at which entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FoldStop {
    pub at: usize,
    pub reason: StopReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    /// A format version or kind this build does not know (§6.5): not broken.
    Unknown,
    Broken(Reject),
    /// Every entry passes, and the log does not hold the anchor: no entry with the anchor's hash at its index, or a last
    /// R that is not the code's.
    Unanchored,
}

/// The party that authenticated the request (§13.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Party {
    Device([u8; 16]),
    Code,
}

/// §6.4: why an entry is not appended, as the service answers it, in this order: `410`, `409`, `403`, `400`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// `410`: the log ends in an erase, and nothing follows it.
    Erased,
    Moved(Moved),
    Forbidden(Forbidden),
    Invalid(Invalid),
}

impl Reject {
    pub fn status(&self) -> u16 {
        match self {
            Reject::Erased => 410,
            Reject::Moved(_) => 409,
            Reject::Forbidden(_) => 403,
            Reject::Invalid(_) => 400,
        }
    }

    pub fn reason(&self) -> String {
        match self {
            Reject::Erased => "Erased".into(),
            Reject::Moved(r) => format!("{r:?}"),
            Reject::Forbidden(r) => format!("{r:?}"),
            Reject::Invalid(r) => format!("{r:?}"),
        }
    }
}

/// `409`: the head has moved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Moved {
    /// The index is not the head's plus one.
    IndexNotNext,
    /// The index is right and `prev` is not the head's hash.
    PrevNotHead,
}

/// `403`: the actor or its authority fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forbidden {
    /// The entry's actor is not the party that authenticated the request.
    ActorNotParty,
    /// The actor is a device that is not a current member, or the code in a log that has none.
    ActorNotCurrent,
    /// A device's signature has `s > n/2` (§4.5).
    SignatureHighS,
    SignatureInvalid,
    /// A device's entry sets code keys (O2).
    CodeKeysByDevice,
    /// §6.9: an assistant writes no entry.
    ActorIsAssistant,
    /// §6.4: an assistant would be left with no full device beside it.
    AssistantAlone,
    /// The code's change sets one code key and not the other.
    CodeKeysIncomplete,
    /// The code proof does not verify under the new R.
    CodeProofInvalid,
    RemovedNotMember,
    /// The id the added device's P-256 key derives was listed before (§6.4). A key listed before gives a listed id, so
    /// this one lookup is the rule's "id and key never listed" for both: it refuses a key again, and a different key
    /// whose id collides.
    AddedIdListed,
    TooManyMembers,
}

/// `400`: any other fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    Malformed(ParseError),
    VaultMismatch,
    /// Genesis whose vault id is not the one the R it sets derives (§6.2).
    VaultIdNotDerived,
    /// Genesis at an index other than the first, or a change or erase as the first entry.
    KindNotExpected,
    /// §6.4: version 1 until the first entry of version 3, which is a change that adds no device, and 3 from then on.
    VersionNotExpected,
    /// An entry of version 1 adds an assistant: its layout carries no kind.
    AssistantNeedsVersion3,
    /// The previous upper secret is not 48 zero bytes in the log's first entry of version 3.
    FirstPreviousUpperNotZero,
    /// The previous upper secret is 48 zero bytes in a later entry of version 3.
    PreviousUpperZero,
    /// The entry's generation is not the current one (`1` for genesis).
    GenerationNotCurrent,
    /// A change at generation `2^32 − 1` has no next generation.
    GenerationExhausted,
    GenesisAddsNoDevice,
    GenesisRemovesDevices,
    EraseSetsCodeKeys,
    EraseHasCommitment,
    EraseAddsDevice,
    EraseRemovesDevices,
    EraseHasSlots,
    RemovedNotAscending,
    /// The slot labels are not exactly the members after the entry and the code, in ascending order.
    SlotLabels,
    AddedP256Invalid,
    AddedHpkeInvalid,
    /// A new RH is not a valid X25519 key (§4.4).
    NewHpkeInvalid,
    /// A new R is held by a vault.
    NewCodeKeyHeld,
}

fn invalid(i: Invalid) -> Reject {
    Reject::Invalid(i)
}

/// 410: nothing follows an erase.
fn gone(state: &State) -> Option<Reject> {
    state.erased.then_some(Reject::Erased)
}

/// 409: the head has moved.
fn moved(state: &State, index: u64, prev: &[u8]) -> Option<Reject> {
    if index != state.entries {
        return Some(Reject::Moved(Moved::IndexNotNext));
    }
    (prev != state.head_hash).then_some(Reject::Moved(Moved::PrevNotHead))
}

/// §6.4: what the service answers to an entry posted by `party`, as `Ok` with the parsed entry and the log's state
/// after it when it appends it, so that a service holds that state and need not fold the log again.
/// `code_key_held` is the service's own fact, that some vault holds a code's public key R.
pub fn service_verdict(
    state: &State,
    bytes: &[u8],
    party: &Party,
    code_key_held: &dyn Fn(&[u8; 32]) -> bool,
) -> Result<(Entry, State), Reject> {
    if let Some(r) = gone(state) {
        return Err(r);
    }
    // The index and `prev` sit at fixed offsets of an entry of either version, so `409` can come before the rest is read.
    if bytes.first().is_some_and(|&v| Version::from_code(v).is_some()) && bytes.len() >= 58 {
        let index = u64::from_be_bytes(bytes[18..26].try_into().expect("8 bytes"));
        if let Some(r) = moved(state, index, &bytes[26..58]) {
            return Err(r);
        }
    }
    let entry = Entry::parse(bytes).map_err(|e| invalid(Invalid::Malformed(e)))?;
    check(state, &entry, party, code_key_held, true)?;
    let next = state.apply(&entry, bytes);
    Ok((entry, next))
}

/// §6.4 on the first entry of a vault, which has no state to be judged on: the vault is the entry's own, an empty log
/// of its id. The same verdict as `service_verdict`, so `POST /vaults` is answered as every other entry is.
pub fn genesis_verdict(
    bytes: &[u8],
    party: &Party,
    code_key_held: &dyn Fn(&[u8; 32]) -> bool,
) -> Result<(Entry, State), Reject> {
    let entry = Entry::parse(bytes).map_err(|e| invalid(Invalid::Malformed(e)))?;
    service_verdict(&State::new(entry.head.vault_id), bytes, party, code_key_held)
}

/// §6.4 on an entry its actor has not signed yet: every check but the signature, so that a writer learns of a
/// refusal before it asks the person to authenticate (§4.1). The code proof, which the writer makes, is checked.
pub fn unsigned_verdict(
    state: &State,
    entry: &Entry,
    party: &Party,
    code_key_held: &dyn Fn(&[u8; 32]) -> bool,
) -> Result<(), Reject> {
    check(state, entry, party, code_key_held, false)
}

/// Every check of §6.4 on a parsed entry, in its order: `410`, `409`, `403`, `400`. `signed` is whether the actor's
/// signature is checked.
fn check(
    state: &State,
    entry: &Entry,
    party: &Party,
    code_key_held: &dyn Fn(&[u8; 32]) -> bool,
    signed: bool,
) -> Result<(), Reject> {
    if let Some(r) = gone(state) {
        return Err(r);
    }
    if let Some(r) = moved(state, entry.head.index, &entry.head.prev) {
        return Err(r);
    }
    if let Some(f) = forbidden(state, entry, party, signed) {
        return Err(Reject::Forbidden(f));
    }
    if let Some(i) = invalid_entry(state, entry, code_key_held) {
        return Err(invalid(i));
    }
    Ok(())
}

/// What stopped a member: an entry this build does not know, or a broken one.
enum Stop {
    Unknown,
    Rejected(Reject),
}

/// A member's checks that need no secret: it reads who signed from the entry itself, and cannot know whether a new R
/// is held by another vault.
fn member_checks(state: &State, bytes: &[u8]) -> Result<Entry, Stop> {
    let entry = match Entry::parse(bytes) {
        Ok(entry) => entry,
        Err(ParseError::UnknownVersion | ParseError::UnknownKind) => return Err(Stop::Unknown),
        Err(e) => return Err(Stop::Rejected(invalid(Invalid::Malformed(e)))),
    };
    let party = match entry.head.actor {
        Actor::Device(id) => Party::Device(id),
        Actor::Code => Party::Code,
    };
    check(state, &entry, &party, &|_| false, true).map_err(Stop::Rejected)?;
    Ok(entry)
}

/// 403: the actor and its authority.
fn forbidden(state: &State, entry: &Entry, party: &Party, signed: bool) -> Option<Forbidden> {
    let head = &entry.head;
    let message = entry.signed_message();
    let actor_matches = match (&head.actor, party) {
        (Actor::Device(a), Party::Device(p)) => a == p,
        (Actor::Code, Party::Code) => true,
        _ => false,
    };
    if !actor_matches {
        return Some(Forbidden::ActorNotParty);
    }
    match &head.actor {
        Actor::Device(id) => {
            let Some(member) = state.members.iter().find(|m| m.id == *id) else {
                return Some(Forbidden::ActorNotCurrent);
            };
            if member.kind == DeviceKind::Assistant {
                return Some(Forbidden::ActorIsAssistant);
            }
            if signed {
                match ecdsa::verify_p256_low_s(&member.p256, &message, &entry.signature) {
                    Ok(()) => {}
                    Err(Error::EcdsaHighS) => return Some(Forbidden::SignatureHighS),
                    Err(_) => return Some(Forbidden::SignatureInvalid),
                }
            }
        }
        Actor::Code => {
            // Genesis is signed under the R it sets; every other entry under the R the log holds.
            let r = if head.kind == Kind::Genesis { Some(head.new_code_sign) } else { state.code.map(|c| c.signing) };
            let Some(r) = r else { return Some(Forbidden::ActorNotCurrent) };
            if signed && eddsa::verify(&r, &message, &entry.signature).is_err() {
                return Some(Forbidden::SignatureInvalid);
            }
        }
    }
    if head.kind != Kind::Change {
        return None;
    }
    let both = head.new_code_sign != [0; 32] && head.new_code_hpke != [0; 32];
    if head.sets_code_keys() {
        if head.actor != Actor::Code {
            return Some(Forbidden::CodeKeysByDevice);
        }
        if !both {
            return Some(Forbidden::CodeKeysIncomplete);
        }
        let proof_ok = entry
            .code_proof
            .is_some_and(|proof| eddsa::verify(&head.new_code_sign, &entry.proof_message(), &proof).is_ok());
        if !proof_ok {
            return Some(Forbidden::CodeProofInvalid);
        }
    }
    if head.removed.iter().any(|id| !state.members.iter().any(|m| m.id == *id)) {
        return Some(Forbidden::RemovedNotMember);
    }
    if head.added.as_ref().is_some_and(|a| state.listed_ids.contains(a.id())) {
        return Some(Forbidden::AddedIdListed);
    }
    let after = state.members_after(entry);
    if after.len() > MAX_MEMBERS {
        return Some(Forbidden::TooManyMembers);
    }
    if after.iter().any(|m| m.kind == DeviceKind::Assistant) && after.iter().all(|m| m.kind != DeviceKind::Full) {
        return Some(Forbidden::AssistantAlone);
    }
    None
}

/// 400: the layout, the keys, and the rest.
fn invalid_entry(state: &State, entry: &Entry, code_key_held: &dyn Fn(&[u8; 32]) -> bool) -> Option<Invalid> {
    let head = &entry.head;
    if head.vault_id != state.vault_id {
        return Some(Invalid::VaultMismatch);
    }
    if (head.kind == Kind::Genesis) != (state.entries == 0) {
        return Some(Invalid::KindNotExpected);
    }
    let expected_generation = if head.kind == Kind::Genesis { 1 } else { state.generation };
    if head.generation != expected_generation {
        return Some(Invalid::GenerationNotCurrent);
    }
    if head.kind == Kind::Change && head.generation == u32::MAX {
        return Some(Invalid::GenerationExhausted);
    }
    if let Some(i) = invalid_version(state, entry) {
        return Some(i);
    }
    match head.kind {
        Kind::Genesis => {
            if head.added.is_none() {
                return Some(Invalid::GenesisAddsNoDevice);
            }
            if !head.removed.is_empty() {
                return Some(Invalid::GenesisRemovesDevices);
            }
        }
        Kind::Erase => {
            if head.sets_code_keys() {
                return Some(Invalid::EraseSetsCodeKeys);
            }
            if head.commitment != [0; 32] {
                return Some(Invalid::EraseHasCommitment);
            }
            if head.added.is_some() {
                return Some(Invalid::EraseAddsDevice);
            }
            if !head.removed.is_empty() {
                return Some(Invalid::EraseRemovesDevices);
            }
            if !entry.slots.is_empty() {
                return Some(Invalid::EraseHasSlots);
            }
        }
        Kind::Change => {}
    }
    if head.removed.windows(2).any(|w| w[0] >= w[1]) {
        return Some(Invalid::RemovedNotAscending);
    }
    if head.kind == Kind::Genesis && head.vault_id != ids::vault_id(&head.new_code_sign) {
        return Some(Invalid::VaultIdNotDerived);
    }
    if let Some(a) = &head.added {
        if keys::validate_p256_uncompressed(&a.p256).is_err() {
            return Some(Invalid::AddedP256Invalid);
        }
        if keys::check_x25519_public(&a.hpke).is_err() {
            return Some(Invalid::AddedHpkeInvalid);
        }
    }
    if head.sets_code_keys() {
        if keys::check_x25519_public(&head.new_code_hpke).is_err() {
            return Some(Invalid::NewHpkeInvalid);
        }
        if code_key_held(&head.new_code_sign) {
            return Some(Invalid::NewCodeKeyHeld);
        }
    }
    if head.kind != Kind::Erase {
        let mut labels = vec![CODE_ID];
        labels.extend(state.members_after(entry).iter().map(|m| m.id));
        if entry.slots.iter().map(|s| s.label).ne(labels.iter().copied()) {
            return Some(Invalid::SlotLabels);
        }
    }
    None
}

/// §6.4's *its version*: `1` until the first entry of version 3, a change that adds no device, and `3` from then on; the
/// previous upper secret is zeros in that first entry, and in no other.
fn invalid_version(state: &State, entry: &Entry) -> Option<Invalid> {
    let head = &entry.head;
    let zeros = entry.previous_upper_secret == Some([0; entry::SEALED_SECRET_LEN]);
    match (state.upper_from, head.version) {
        (None, Version::One) => {
            head.added.is_some_and(|a| a.kind != DeviceKind::Full).then_some(Invalid::AssistantNeedsVersion3)
        }
        (None, Version::Three) => {
            if head.kind != Kind::Change || head.added.is_some() {
                Some(Invalid::VersionNotExpected)
            } else {
                (!zeros).then_some(Invalid::FirstPreviousUpperNotZero)
            }
        }
        (Some(_), Version::One) => Some(Invalid::VersionNotExpected),
        (Some(_), Version::Three) => zeros.then_some(Invalid::PreviousUpperZero),
    }
}

/// Why a member does not apply an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Broken {
    /// It fails a check the service makes, against the state this device derived (§6.5).
    Rejected(Reject),
    /// Its slot, previous secret or name fails.
    Secret(SecretRefusal),
}

/// §6.5: a member's verdict on the next entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Every check passes. `state` is the log after the entry; `secrets` is what the reader could open, if it holds
    /// the new generation.
    Apply {
        entry: Box<Entry>,
        state: Box<State>,
        secrets: Option<Box<slot::EntrySecrets>>,
    },
    Broken(Broken),
    /// A format version or kind this build does not know: apply nothing past the last entry understood.
    Unknown,
}

/// The log's commitment for the generation a change closes: what its previous secret must reproduce.
fn previous_commitment<'a>(state: &'a State, entry: &Entry) -> Option<&'a [u8; 32]> {
    (entry.head.kind == Kind::Change)
        .then(|| (entry.head.generation as usize).checked_sub(1).and_then(|i| state.commitments.get(i)))
        .flatten()
}

/// Which secret the reader's slot holds in `entry`, by the membership after it: an assistant's `G`, or `U`, for a full
/// device and for the code, whose label is no member's. A label that is no member after the entry holds no slot.
fn reader_kind(state: &State, entry: &Entry, label: &[u8; 16]) -> DeviceKind {
    state.members_after(entry).iter().find(|m| m.id == *label).map_or(DeviceKind::Full, |m| m.kind)
}

/// §6.5: every check the service makes, against `state`, then the reader's own slot, the previous secrets and the
/// name. The one check a member cannot make is that a new R is held by no vault.
pub fn member_verdict(state: &State, bytes: &[u8], reader: &Reader) -> Outcome {
    let entry = match member_checks(state, bytes) {
        Ok(entry) => entry,
        Err(Stop::Unknown) => return Outcome::Unknown,
        Err(Stop::Rejected(r)) => return Outcome::Broken(Broken::Rejected(r)),
    };
    let kind = reader_kind(state, &entry, &reader.label);
    match slot::open_entry_secrets(&entry, reader, kind, previous_commitment(state, &entry)) {
        Ok(secrets) => Outcome::Apply {
            state: Box::new(state.apply(&entry, bytes)),
            entry: Box::new(entry),
            secrets: secrets.map(Box::new),
        },
        Err(e) => Outcome::Broken(Broken::Secret(e)),
    }
}

/// A device the log added, as §6.7's removal screen shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoggedDevice {
    pub id: [u8; 16],
    pub kind: DeviceKind,
    /// Its name in the clear, where the reader reaches the generation the entry that added it starts; otherwise `None`.
    pub name: Option<Vec<u8>>,
    /// Who wrote the entry that added it.
    pub added_by: Actor,
}

/// What a log gives its reader: see `open_log`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenLog {
    /// The log, folded and held by the anchor.
    pub state: State,
    /// Every generation the reader reaches, ascending: the ones its own slots and previous secrets give, and those
    /// below them by walking back (§4.2). Each secret reproduced its generation's commitment.
    pub keys: Vec<GenerationKeys>,
    /// The upper chain, which only a full device and the code hold.
    pub chain: Chain,
    /// Every device the log ever added, in the order it added them.
    pub devices: Vec<LoggedDevice>,
}

/// What a reader holds of one generation: its keys, and its upper keys where it has them and the reader is a full device or
/// the code. **One value, so what seals or derives from both cannot take two generations',** and made only from the log
/// that says which there are (`OpenLog::held`), so no caller chooses.
#[derive(Clone, Copy, Debug)]
pub struct Held<'a> {
    pub(crate) keys: &'a GenerationKeys,
    pub(crate) upper: Option<&'a UpperKeys>,
}

impl OpenLog {
    /// What the reader holds of generation `g`; `None` where it does not reach it.
    pub(crate) fn held(&self, g: u32) -> Option<Held<'_>> {
        let keys = self.keys.iter().find(|k| k.generation() == g)?;
        let upper = match &self.chain {
            Chain::Full(chain) if self.state.upper_from.is_some_and(|first| g >= first) => Some(chain.of(g)?),
            _ => None,
        };
        Some(Held { keys, upper })
    }
}

/// What a reader holds of the upper secrets (§4.2): by the kind the log lists for its label, and the code as a full
/// device. An assistant's reading has no upper keys, so nothing that takes `UpperKeys` can be called with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Chain {
    Assistant,
    Full(UpperChain),
}

/// The upper keys a full device reaches: every generation from the first entry of version 3 that its slots and the walk
/// back give, ascending; none in a log of version 1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpperChain {
    first: Option<u32>,
    keys: Vec<UpperKeys>,
}

impl UpperChain {
    pub fn keys(&self) -> &[UpperKeys] {
        &self.keys
    }

    /// The upper keys of generation `g`.
    pub fn of(&self, generation: u32) -> Option<&UpperKeys> {
        self.keys.iter().find(|k| k.generation() == generation)
    }

    /// §4.2's copy key, from the upper secret of the first entry of version 3, so it never changes. `None` while the log
    /// is of version 1, or where the reader does not reach that generation.
    pub fn copy_key(&self) -> Option<[u8; 32]> {
        Some(self.of(self.first?)?.copy_key_of_first())
    }
}

/// Why a log is not opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenStop {
    /// The log fails a check that needs no secret, or does not hold the anchor, as `State::fold` stops.
    Log(FoldStop),
    /// The reader's slot, a previous secret or a name fails, in entry `at`: a log with such an entry is broken, since
    /// the entry is the reader's own to open.
    Secret { at: usize, refusal: SecretRefusal },
}

/// Whether `entry` holds a slot the reader is to open. A device's slot is labelled with its id, and one that fails to
/// open is the log's fault. The code's slot is sealed to the RH the code has after the entry, so in an entry before the
/// reader's RH was installed it is sealed to an older RH, and the reader holds nothing there (§8.2).
fn holds_slot(state: &State, entry: &Entry, reader: &Reader) -> bool {
    if entry.head.kind == Kind::Erase || !entry.slots.iter().any(|s| s.label == reader.label) {
        return false;
    }
    if reader.label != CODE_ID {
        return true;
    }
    let after = if entry.head.kind == Kind::Genesis || entry.head.sets_code_keys() {
        Some(entry.head.new_code_hpke)
    } else {
        state.code.map(|c| c.hpke)
    };
    after == Some(reader.hpke_public())
}

/// The one read of what a log gives a holder of a key. It is `State::fold`'s checks and anchor, with what the reader
/// opens along the way: each slot it holds, each previous secret and name those reach, and then §4.2's walk back from
/// the lowest generation it holds, which reaches the rest. An entry the reader holds no slot in is passed, as for a
/// device added later or removed since, or for the code in an entry before its RH was installed. **A slot, previous
/// secret or name that fails to open or to reproduce its commitment stops the read at its entry.** A name the reader
/// cannot reach, in a generation it cannot reach, is absent, not an error.
///
/// `reader`'s own `holding` is ignored: a device holds no generation's secret outside the log (§4.1).
pub fn open_log(vault_id: [u8; 16], entries: &[&[u8]], anchor: &Anchor, reader: &Reader) -> Result<OpenLog, OpenStop> {
    let reader = Reader { held: None, ..reader.clone() };
    let (mut state, mut parsed) = (State::new(vault_id), Vec::with_capacity(entries.len()));
    let mut keys: BTreeMap<u32, GenerationKeys> = BTreeMap::new();
    let mut upper: BTreeMap<u32, UpperKeys> = BTreeMap::new();
    for (at, bytes) in entries.iter().enumerate() {
        let entry = fold_step(&state, at, bytes).map_err(OpenStop::Log)?;
        if holds_slot(&state, &entry, &reader) {
            let kind = reader_kind(&state, &entry, &reader.label);
            let opened = slot::open_entry_secrets(&entry, &reader, kind, previous_commitment(&state, &entry))
                .map_err(|refusal| OpenStop::Secret { at, refusal })?;
            for k in opened.iter().flat_map(|s| std::iter::once(s.new_keys()).chain(s.previous_keys())) {
                keys.insert(k.generation(), k.clone());
            }
            for k in opened.iter().flat_map(|s| s.upper().into_iter().chain(s.previous_upper())) {
                upper.insert(k.generation(), k.clone());
            }
        }
        state = state.apply(&entry, bytes);
        parsed.push(entry);
    }
    state.hold(entries, anchor).map_err(OpenStop::Log)?;

    if let Some(lowest) = keys.values().next().cloned() {
        for k in slot::walk_back_at(&lowest, &parsed, &state.commitments)
            .map_err(|(at, refusal)| OpenStop::Secret { at, refusal })?
        {
            keys.insert(k.generation(), k);
        }
    }
    let chain = if state.kind_of(&reader.label) == Some(DeviceKind::Assistant) {
        Chain::Assistant
    } else {
        if let (Some(first), Some(lowest)) = (state.upper_from, upper.values().next().cloned()) {
            for k in slot::walk_back_upper_at(&lowest, first, &parsed, &state.commitments)
                .map_err(|(at, refusal)| OpenStop::Secret { at, refusal })?
            {
                upper.insert(k.generation(), k);
            }
        }
        Chain::Full(UpperChain { first: state.upper_from, keys: upper.into_values().collect() })
    };
    let mut devices = vec![];
    for (at, entry) in parsed.iter().enumerate() {
        let Some(added) = &entry.head.added else { continue };
        let name = match keys.get(&entry.head.new_generation()) {
            Some(k) => Some(slot::open_name_of(entry, k).map_err(|refusal| OpenStop::Secret { at, refusal })?),
            None => None,
        };
        devices.push(LoggedDevice { id: *added.id(), kind: added.kind, name, added_by: entry.head.actor });
    }
    Ok(OpenLog { state, keys: keys.into_values().collect(), chain, devices })
}

/// Why a removed device does not take its removal as verified (§6.7 step 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemovalRefusal {
    /// The entry fails a check that needs no secret.
    Rejected(Reject),
    /// The entry is of a version or kind this build does not know.
    Unknown,
    /// The device's id is not among the entry's removed devices.
    NotRemoved,
}

/// §6.7 step 3: the checks of §6.5 that need no secret, which a removed device makes on the entry that removed it
/// against the state it derived from the log before it: the chain, the actor's signature and authority, and its own
/// id among the removed.
pub fn check_removal(state: &State, bytes: &[u8], own_id: &[u8; 16]) -> Result<(), RemovalRefusal> {
    let entry = member_checks(state, bytes).map_err(|s| match s {
        Stop::Unknown => RemovalRefusal::Unknown,
        Stop::Rejected(r) => RemovalRefusal::Rejected(r),
    })?;
    if entry.head.removed.contains(own_id) { Ok(()) } else { Err(RemovalRefusal::NotRemoved) }
}
