//! The test tools, behind the `vectors` cargo feature: what the vectors and the attack tests need that the crate's API
//! refuses a caller. Each is an unchecked constructor, a raw sealer that takes a key as bytes, or the fold with no
//! anchor. **A build that ships has none of them** (`tests/surface.rs` compiles a crate against this one without the
//! feature and checks each is gone).

use crate::{
    Error,
    derive::{GenerationKeys, UpperKeys},
    entry::{self, AddedDevice, Entry},
    hpke_seal::{self, Sealed},
    log::{FoldStop, Held, Party, State},
    recovery::Derived,
    slot::{self, EntrySecrets, Reader, SecretRefusal},
    writer::{self, Added, Draft, Plan, Refusal},
};
use rand_core::CryptoRng;

impl<'a> From<&'a GenerationKeys> for Held<'a> {
    fn from(keys: &'a GenerationKeys) -> Held<'a> {
        Held { keys, upper: None }
    }
}

impl<'a> From<&'a UpperKeys> for Held<'a> {
    fn from(upper: &'a UpperKeys) -> Held<'a> {
        Held { keys: upper.generation_keys(), upper: Some(upper) }
    }
}

/// §6.1's change from the keys a test names, of the log's current generation or not: `Plan::change` takes the opened log.
pub fn change<'a>(by: Party, previous: impl Into<Held<'a>>) -> Plan<'a> {
    Plan::closing(by, Some(previous.into()))
}

/// Format 2's raw derivations (`CART.md` §4), the secrets of its keys, and what its log's writer will call.
pub mod cart {
    use super::Recipient;
    use crate::{
        Error,
        cart::{
            derive::{self, GenerationKeys},
            entry::{Entry, SEALED_SECRET_LEN, Slot},
            keys::{AccountRoot, AssistantKeys, AssistantRoot, InviteKeys, InviteSecret, MemberKeys},
            link::Link,
            log::{FoldStop, State},
            slot::{self, EntrySecrets, Reader, SecretRefusal},
        },
    };
    use rand_core::CryptoRng;

    /// §4.3's account root of one generation's keys, or upper keys: a device's roots come from `keys::account_roots`.
    pub fn account_root<'a>(private: impl Into<crate::log::Held<'a>>) -> AccountRoot {
        AccountRoot::derive(private.into())
    }

    /// An account root and an assistant root as bytes, of one generation or not; not one from an upper secret.
    pub fn account_root_from(root: &[u8; 32], assistants: &[u8; 32]) -> AccountRoot {
        AccountRoot { root: *root, assistants: AssistantRoot::restore(assistants), upper: false }
    }

    /// A membership's keys that carry other assistants' keys than their root gives: no reader may take the yes they write.
    pub fn with_assistants(keys: &MemberKeys, assistants: &AssistantKeys) -> MemberKeys {
        MemberKeys(keys.0.clone(), assistants.listed())
    }

    /// §4.3's assistant root of one generation's keys.
    pub fn assistant_root(private: &crate::derive::GenerationKeys) -> AssistantRoot {
        AssistantRoot::derive(private)
    }

    /// The Ed25519 seed and the X25519 secret key.
    pub fn assistant_secrets(keys: &AssistantKeys) -> ([u8; 32], [u8; 32]) {
        (keys.0.sign_seed, keys.0.hpke_secret)
    }

    /// The empty log of a cart vault whose id the caller names.
    pub fn empty_state(vault_id: [u8; 16]) -> State {
        State::new(vault_id)
    }

    /// The state after an entry that has passed no check.
    pub fn apply(state: &State, entry: &Entry, bytes: &[u8]) -> State {
        state.apply(entry, bytes)
    }

    /// The fold with no anchor.
    pub fn fold_unanchored(vault_id: [u8; 16], entries: &[&[u8]]) -> Result<State, FoldStop> {
        State::fold_unanchored(vault_id, entries)
    }

    /// The state with another current generation: no log gives one that way.
    pub fn with_generation(state: State, generation: u32) -> State {
        state.with_generation(generation)
    }

    /// §6.3's slots, sealed to keys given as bytes.
    pub fn seal_slots(
        vault_id: &[u8; 16],
        index: u64,
        new_generation: u32,
        head: &[u8],
        secret: &[u8; 32],
        recipients: &[Recipient],
        rng: &mut impl CryptoRng,
    ) -> Result<Vec<Slot>, Error> {
        let recipients: Vec<slot::Recipient> =
            recipients.iter().map(|r| slot::Recipient { label: r.label, pk: r.pk }).collect();
        slot::seal_slots(vault_id, index, new_generation, head, secret, &recipients, rng)
    }

    /// §7.4's link from fields given, whatever any log says.
    pub fn link(
        vault_id: [u8; 16],
        secret: InviteSecret,
        anchor_index: u64,
        anchor_hash: [u8; 32],
        colour: [u8; 3],
        cart_name: &str,
        inviter_name: &str,
    ) -> Link {
        let (cart_name, inviter_name) = (cart_name.into(), inviter_name.into());
        Link { vault_id, secret, anchor_index, anchor_hash, colour, cart_name, inviter_name }
    }

    /// §4.2's walk back, against commitments the caller names.
    pub fn walk_back(
        from: &GenerationKeys,
        entries: &[Entry],
        commitments: &[[u8; 32]],
    ) -> Result<Vec<GenerationKeys>, SecretRefusal> {
        slot::walk_back(from, entries, commitments).map_err(|(_, refusal)| refusal)
    }

    /// §6.2's sealed previous secret, under a `log_root` the caller names.
    pub fn seal_previous_secret(log_root: &[u8; 32], aad: &[u8], secret: &[u8; 32]) -> [u8; SEALED_SECRET_LEN] {
        slot::seal_previous_secret(log_root, aad, secret)
    }

    /// §6.3's opening of an entry's secrets, with the commitment the caller names for the previous generation.
    pub fn open_entry_secrets(
        entry: &Entry,
        reader: &Reader,
        previous_commitment: Option<&[u8; 32]>,
    ) -> Result<Option<EntrySecrets>, SecretRefusal> {
        slot::open_entry_secrets(entry, reader, previous_commitment)
    }

    /// §6.2's proof of a join or a re-key, under a key given; nothing for the other kinds. Before the signature.
    pub fn prove(entry: &mut Entry, keys: &MemberKeys) {
        entry.prove(keys)
    }

    pub fn sign_member(entry: &mut Entry, keys: &MemberKeys) {
        entry.sign_member(keys)
    }

    pub fn sign_invite(entry: &mut Entry, keys: &InviteKeys) {
        entry.sign_invite(keys)
    }

    /// §4.5's keys of one generation, from a secret the test names.
    pub fn generation_keys(vault_id: &[u8; 16], generation: u32, secret: &[u8; 32]) -> GenerationKeys {
        GenerationKeys::derive(vault_id, generation, secret)
    }

    pub fn object_key(batch_root: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
        derive::object_key(batch_root, r)
    }

    pub fn previous_secret_key(log_root: &[u8; 32]) -> [u8; 32] {
        derive::previous_secret_key(log_root)
    }

    pub fn slot_info(vault_id: &[u8; 16], index: u64, new_generation: u32, label: &[u8; 16]) -> Vec<u8> {
        derive::slot_info(vault_id, index, new_generation, label)
    }

    /// The Ed25519 seed and the X25519 secret key.
    pub fn member_secrets(keys: &MemberKeys) -> ([u8; 32], [u8; 32]) {
        (keys.0.sign_seed, keys.0.hpke_secret)
    }

    /// The Ed25519 seed and the X25519 secret key.
    pub fn invite_secrets(keys: &InviteKeys) -> ([u8; 32], [u8; 32]) {
        (keys.0.sign_seed, keys.0.hpke_secret)
    }
}

/// A recipient of a slot, with its HPKE key as bytes.
#[derive(Clone, Copy)]
pub struct Recipient {
    pub label: [u8; 16],
    pub pk: [u8; 32],
}

/// HKDF-Extract, Expand and the two together (RFC 5869, SHA-256).
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    crate::derive::hkdf_extract(salt, ikm)
}

pub fn hkdf_expand(prk: &[u8; 32], info: &[u8], len: usize) -> Result<Vec<u8>, Error> {
    crate::derive::hkdf_expand(prk, info, len)
}

pub fn expand32(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    crate::derive::expand32(prk, info)
}

pub fn hkdf(salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> Result<Vec<u8>, Error> {
    crate::derive::hkdf(salt, ikm, info, len)
}

/// §4.3's key for one object.
pub fn object_key(batch_root: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    crate::derive::object_key(batch_root, r)
}

/// §6.2's keys and sealers for an entry's two sealed parts, under a `log_root` the caller names.
pub fn previous_secret_key(log_root: &[u8; 32]) -> [u8; 32] {
    entry::previous_secret_key(log_root)
}

pub fn name_key(log_root: &[u8; 32]) -> [u8; 32] {
    entry::name_key(log_root)
}

pub fn seal_previous_secret(log_root: &[u8; 32], aad: &[u8], secret: &[u8; 32]) -> [u8; entry::SEALED_SECRET_LEN] {
    entry::seal_previous_secret(log_root, aad, secret)
}

pub fn seal_name(log_root: &[u8; 32], aad: &[u8], name: &[u8]) -> Result<[u8; entry::SEALED_NAME_LEN], Error> {
    entry::seal_name(log_root, aad, name)
}

/// §4.2's walk back, against commitments the caller names.
pub fn walk_back(
    from: &GenerationKeys,
    changes: &[Entry],
    commitments: &[[u8; 32]],
) -> Result<Vec<GenerationKeys>, SecretRefusal> {
    slot::walk_back(from, changes, commitments)
}

/// §4.2: whether `secret` is the generation's, by its commitment.
pub fn commits(vault_id: &[u8; 16], generation: u32, secret: &[u8; 32], commitment: &[u8; 32]) -> bool {
    GenerationKeys::derive(vault_id, generation, secret).commit == *commitment
}

/// The empty log of a vault whose id the caller names.
pub fn empty_state(vault_id: [u8; 16]) -> State {
    State::new(vault_id)
}

/// The state after an entry that has passed no check.
pub fn apply(state: &State, entry: &Entry, bytes: &[u8]) -> State {
    state.apply(entry, bytes)
}

/// The state with another current generation: no log gives one that way.
pub fn with_generation(mut state: State, generation: u32) -> State {
    state.generation = generation;
    state
}

/// The fold with no anchor.
pub fn fold_unanchored(vault_id: [u8; 16], entries: &[&[u8]]) -> Result<State, FoldStop> {
    State::fold_unanchored(vault_id, entries)
}

/// An entry composed with none of §6.4's rules applied, so a test can have the service refuse it.
pub fn compose<'s>(state: &'s State, plan: &Plan, rng: &mut impl CryptoRng) -> Result<Draft<'s>, Refusal> {
    writer::compose(state, plan, rng)
}

impl Draft<'_> {
    pub fn into_entry(self) -> Entry {
        self.entry
    }
}

/// §6.3's slots, sealed to keys given as bytes.
pub fn seal_slots(
    vault_id: &[u8; 16],
    index: u64,
    new_generation: u32,
    head: &[u8],
    secret: &[u8; 32],
    recipients: &[Recipient],
    rng: &mut impl CryptoRng,
) -> Result<Vec<crate::entry::Slot>, Error> {
    let recipients: Vec<slot::Recipient> =
        recipients.iter().map(|r| slot::Recipient { label: r.label, pk: r.pk, secret: *secret }).collect();
    slot::seal_slots(vault_id, index, new_generation, head, &recipients, rng)
}

/// An HPKE base-mode seal to a key given as bytes.
pub fn seal_base(
    pk_r: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<Sealed, Error> {
    hpke_seal::seal_base(pk_r, info, aad, plaintext, rng)
}

/// An HPKE PSK-mode seal to a key given as bytes.
pub fn seal_psk(
    pk_r: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    psk: &[u8; 32],
    psk_id: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<Sealed, Error> {
    hpke_seal::seal_psk(pk_r, info, aad, plaintext, psk, psk_id, rng)
}

/// §6.5's opening of an entry's secrets, with the commitment the caller names for the previous generation.
pub fn open_entry_secrets(
    entry: &Entry,
    reader: &Reader,
    previous_commitment: Option<&[u8; 32]>,
) -> Result<Option<EntrySecrets>, SecretRefusal> {
    slot::open_entry_secrets(entry, reader, crate::log::DeviceKind::Full, previous_commitment)
}

/// §4.2's upper keys of a secret, checked against nothing.
pub fn upper_keys(vault_id: &[u8; 16], generation: u32, secret: &[u8; 32]) -> UpperKeys {
    UpperKeys::derive(vault_id, generation, secret)
}

/// §4.2's copy key, as the upper keys of any generation would give it.
pub fn copy_key(first: &UpperKeys) -> [u8; 32] {
    first.copy_key_of_first()
}

/// §6.2's key and sealer for the previous upper secret, under a `UPRK` the caller names.
pub fn previous_upper_key(uprk: &[u8; 32], new_generation: u32) -> [u8; 32] {
    entry::previous_upper_key(uprk, new_generation)
}

pub fn seal_previous_upper(
    uprk: &[u8; 32],
    new_generation: u32,
    aad: &[u8],
    secret: &[u8; 32],
) -> [u8; entry::SEALED_SECRET_LEN] {
    entry::seal_previous_upper(uprk, new_generation, aad, secret)
}

impl GenerationKeys {
    /// The keys of a secret, checked against nothing.
    pub fn from_secret(vault_id: &[u8; 16], generation: u32, secret: &[u8; 32]) -> GenerationKeys {
        GenerationKeys::derive(vault_id, generation, secret)
    }
}

impl GenerationKeys {
    /// Keys with only a `batch_root`, as the envelope's sealing vectors give it: no secret stands behind it.
    pub fn from_batch_root(vault_id: &[u8; 16], generation: u32, batch_root: &[u8; 32]) -> GenerationKeys {
        GenerationKeys {
            vault_id: *vault_id,
            generation,
            secret: [0; 32],
            prk: [0; 32],
            batch_root: *batch_root,
            log_root: [0; 32],
            commit: [0; 32],
        }
    }
}

impl crate::pairing::NewDevice {
    /// A device from fields, with no check that the keys belong together; its id and mailbox id follow from the keys.
    pub fn from_fields(p256: [u8; 65], hpke_public: [u8; 32], hpke_secret: [u8; 32]) -> Self {
        crate::pairing::NewDevice::from_keys(&p256, hpke_public, hpke_secret)
    }
}

impl crate::pairing::Qr {
    /// The pairing secret `s` the QR code carried.
    pub fn s(&self) -> &[u8; 32] {
        &self.s
    }
}

impl Added {
    /// A device an entry adds, from fields.
    pub fn from_fields(p256: [u8; 65], hpke: [u8; 32], name: &[u8]) -> Added {
        Added { device: AddedDevice::new(p256, hpke), name: name.to_vec() }
    }
}

impl Reader {
    /// A reader from a label and an HPKE secret key.
    pub fn from_fields(label: [u8; 16], hpke_secret: [u8; 32], held: Option<GenerationKeys>) -> Reader {
        Reader { label, hpke_secret, held }
    }

    pub fn label(&self) -> &[u8; 16] {
        &self.label
    }

    pub fn hpke_secret(&self) -> &[u8; 32] {
        &self.hpke_secret
    }

    /// The secret of the keys the reader holds.
    pub fn held_secret(&self) -> Option<&[u8; 32]> {
        self.held.as_ref().map(|k| &k.secret)
    }
}

impl Derived {
    pub fn c(&self) -> &[u8; 16] {
        &self.c
    }

    pub fn prk(&self) -> &[u8; 32] {
        &self.prk
    }

    pub fn sign_seed(&self) -> &[u8; 32] {
        &self.sign_seed
    }

    pub fn hpke_ikm(&self) -> &[u8; 32] {
        &self.hpke_ikm
    }

    pub fn rh_secret(&self) -> &[u8; 32] {
        &self.rh_secret
    }
}
