//! §4.2 to §4.4: the account root and the assistant root, and the rule that says which private-vault generation they
//! come from, the join value, the membership's keys, its assistants' keys, the invite's secret and keys, and a lane.
//!
//! **A secret here comes from a checked place or from the crate's own draw:** the roots from what a reading of the
//! private vault's log opened (`crate::log::OpenLog`), everything else from those, or from `s`. A device stores the
//! join value and `s`, and restores them from what it stored; its account roots come from the log each time.
//!
//! **What one yes lists comes from one private generation:** an account root carries its generation's assistant root, and
//! a membership's keys its assistants', so no caller pairs the two.

use crate::{
    cart::{entry::Keys, ids},
    derive::{GenerationKeys, expand32, hkdf_extract, labelled},
    eddsa,
    entry::{Actor, Entry, Kind, Version},
    hpke_seal,
    log::{Chain, Held, OpenLog},
};
use rand_core::CryptoRng;

/// §4.3: `g*`, the generation started by the latest **root entry** of a private vault's log, or `0` where the log holds
/// none. `log` is as `root_generations` takes it.
pub fn root_generation(log: &[Entry]) -> u32 {
    root_generations(log).pop().unwrap_or(0)
}

/// §4.3: the generation every **root entry** of a private vault's log starts, in order, so the last is `g*`. A device
/// tries each root its account has had (§7.5). `log` is the entries a member has checked, from genesis, in order.
///
/// A root entry is genesis; a change that removes a device or sets new code keys, and whose actor, a member or the code,
/// is not among the removed; after a self-removal, the first later change that is not one; or the log's first entry of
/// version 3, which gives the account its first upper secret. A self-removal is a change whose actor is among the
/// removed: the device that wrote it holds the new generation's secret, so its generation is skipped, and that holds for
/// a self-removal that is also the first of version 3.
pub fn root_generations(log: &[Entry]) -> Vec<u32> {
    let (mut roots, mut skipped, mut version3) = (Vec::new(), false, false);
    for head in log.iter().map(|e| &e.head) {
        let first_of_version3 = head.version == Version::Three && !version3;
        version3 |= head.version == Version::Three;
        if matches!(head.actor, Actor::Device(id) if head.removed.contains(&id)) {
            skipped = true;
        } else if head.kind == Kind::Genesis
            || (head.kind == Kind::Change
                && (!head.removed.is_empty() || head.sets_code_keys() || skipped || first_of_version3))
        {
            roots.push(head.new_generation());
            skipped = false;
        }
    }
    roots
}

/// §4.3: every root the account has had, oldest first, the last current, as a full device derives them from what it
/// opened of its private log, whose entries `log` are. Each comes from that generation's `PRK`, or from its `UPRK` where
/// it has an upper secret. **Empty for an assistant's reading,** which holds no upper secret: nothing it reads gives a
/// root, or so a member's key.
pub fn account_roots(open: &OpenLog, log: &[Entry]) -> Vec<AccountRoot> {
    if open.chain == Chain::Assistant {
        return vec![];
    }
    root_generations(log).into_iter().filter_map(|g| open.held(g).map(AccountRoot::derive)).collect()
}

/// §4.3: every assistant root the account has had, in the order of `account_roots`. Every device derives them, an
/// assistant included, from each generation's `PRK` and never its `UPRK`.
pub fn assistant_roots(open: &OpenLog, log: &[Entry]) -> Vec<AssistantRoot> {
    root_generations(log).into_iter().filter_map(|g| open.held(g).map(|h| AssistantRoot::derive(h.keys))).collect()
}

/// §4.3: an account's root, which every membership key of the account comes from, with the assistant root of the same
/// private generation, so that a membership's keys and its assistants' are never two generations'. Made only by
/// `account_roots`.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountRoot {
    pub(crate) root: [u8; 32],
    pub(crate) assistants: AssistantRoot,
    pub(crate) upper: bool,
}

impl core::fmt::Debug for AccountRoot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AccountRoot").finish_non_exhaustive()
    }
}

impl AccountRoot {
    /// `HKDF-Expand(PRK, "aeyo-cart/2 account root" || u32(g*), 32)`: `PRK` is `UPRK_g*` where `g*` has an upper secret,
    /// else `PRK_g*`.
    pub(crate) fn derive(held: Held) -> AccountRoot {
        let prk = held.upper.map_or(held.keys.prk(), |upper| upper.uprk());
        AccountRoot {
            root: expand32(prk, &labelled(b"aeyo-cart/2 account root", held.keys.generation())),
            assistants: AssistantRoot::derive(held.keys),
            upper: held.upper.is_some(),
        }
    }

    /// Whether it comes from an upper secret, so that none of the account's assistants derives it. A membership whose
    /// listed key comes from a root of before the first one opens to an assistant (§7.10).
    pub fn from_upper(&self) -> bool {
        self.upper
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.root
    }
}

/// §4.3: an account's assistant root, which its assistants' keys come from, and which every device of the account
/// derives: from `PRK_g*`, never `UPRK_g*`. Nothing leads from it to an account root.
#[derive(Clone, PartialEq, Eq)]
pub struct AssistantRoot([u8; 32]);

impl core::fmt::Debug for AssistantRoot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AssistantRoot").finish_non_exhaustive()
    }
}

impl AssistantRoot {
    /// `HKDF-Expand(PRK_g*, "aeyo-cart/2 assistant root" || u32(g*), 32)`. `private` is the private vault's generation
    /// `g*`, which `root_generation` names.
    pub(crate) fn derive(private: &GenerationKeys) -> AssistantRoot {
        AssistantRoot(expand32(private.prk(), &labelled(b"aeyo-cart/2 assistant root", private.generation())))
    }

    /// A root as the device stored it: it keeps each one its account has had.
    pub fn restore(bytes: &[u8; 32]) -> AssistantRoot {
        AssistantRoot(*bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// §4.2: the join value `j`, one per account and cart, computed once with the root current then and stored.
#[derive(Clone, PartialEq, Eq)]
pub struct JoinValue([u8; 32]);

impl core::fmt::Debug for JoinValue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("JoinValue").finish_non_exhaustive()
    }
}

impl JoinValue {
    /// At a share, from the private cart's id, so two devices of one account creating one cart derive one.
    pub fn for_share(root: &AccountRoot, private_cart_id: &[u8; 16]) -> JoinValue {
        JoinValue::derive(root, b"share", private_cart_id)
    }

    /// At a join, from the invite's id.
    pub fn for_invite(root: &AccountRoot, invite_id: &[u8; 16]) -> JoinValue {
        JoinValue::derive(root, b"invite", invite_id)
    }

    /// At the crossover, from the relay cart's id: the ASCII text the relay holds, not the bytes it encodes (§4.2).
    /// `None` unless the text is a UUID in its exact form: 36 characters, hyphens at 8, 13, 18 and 23, and lower-case
    /// hex elsewhere. One character in another case is another `j`, so another vault for the same account.
    pub fn for_relay(root: &AccountRoot, relay_cart_id: &str) -> Option<JoinValue> {
        relay_id_exact(relay_cart_id).then(|| JoinValue::derive(root, b"relay", relay_cart_id.as_bytes()))
    }

    fn derive(root: &AccountRoot, context: &[u8], id: &[u8]) -> JoinValue {
        let prk = hkdf_extract(b"aeyo-cart/2 join value", &root.root);
        JoinValue(expand32(&prk, &[context, id].concat()))
    }

    /// The value as the private vault's record holds it.
    pub fn restore(bytes: &[u8; 32]) -> JoinValue {
        JoinValue(*bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// §4.2: a relay cart id as the relay writes it, lower-case, hyphenated.
fn relay_id_exact(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(at, b)| match at {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(b),
        })
}

/// An Ed25519 and an X25519 key pair, both from one PRK: the same shape for a membership and an invite.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Pairs {
    pub(crate) sign_seed: [u8; 32],
    pub(crate) sign_public: [u8; 32],
    #[cfg_attr(not(feature = "vectors"), allow(dead_code))] // opens this key's slots
    pub(crate) hpke_secret: [u8; 32],
    pub(crate) hpke_public: [u8; 32],
}

impl Pairs {
    fn derive(prk: &[u8; 32], sign_label: &[u8], hpke_label: &[u8]) -> Pairs {
        let sign_seed = expand32(prk, sign_label);
        let (hpke_secret, hpke_public) = hpke_seal::derive_keypair(&expand32(prk, hpke_label));
        Pairs { sign_seed, sign_public: eddsa::public_key(&sign_seed), hpke_secret, hpke_public }
    }
}

/// §4.3: one membership's keys, under one root, and its assistants' public keys under the same one, which a yes lists. A
/// re-key makes another of each under a newer root.
#[derive(Clone, PartialEq, Eq)]
pub struct MemberKeys(pub(crate) Pairs, pub(crate) Keys);

impl core::fmt::Debug for MemberKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MemberKeys").field("signing", &self.0.sign_public).finish_non_exhaustive()
    }
}

impl MemberKeys {
    /// `PRK_m = HKDF-Extract(salt = j, IKM = root)`, then the two pairs; the assistants' as `AssistantKeys::derive` has it.
    pub fn derive(join: &JoinValue, root: &AccountRoot) -> MemberKeys {
        let prk = hkdf_extract(&join.0, &root.root);
        let own = Pairs::derive(&prk, b"aeyo-cart/2 member signing", b"aeyo-cart/2 member hpke");
        MemberKeys(own, AssistantKeys::derive(join, &root.assistants).listed())
    }

    pub fn signing_public(&self) -> &[u8; 32] {
        &self.0.sign_public
    }

    pub fn hpke_public(&self) -> &[u8; 32] {
        &self.0.hpke_public
    }
}

/// §4.3: the keys of one membership's assistants, all of them together, under one assistant root. A re-key lists
/// another pair under a newer root.
#[derive(Clone, PartialEq, Eq)]
pub struct AssistantKeys(pub(crate) Pairs);

impl core::fmt::Debug for AssistantKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AssistantKeys").field("signing", &self.0.sign_public).finish_non_exhaustive()
    }
}

impl AssistantKeys {
    /// `PRK_a = HKDF-Extract(salt = j, IKM = assistant_root)`, then the two pairs.
    pub fn derive(join: &JoinValue, root: &AssistantRoot) -> AssistantKeys {
        let prk = hkdf_extract(&join.0, &root.0);
        AssistantKeys(Pairs::derive(&prk, b"aeyo-cart/2 assistant signing", b"aeyo-cart/2 assistant hpke"))
    }

    /// The two keys as a yes lists them.
    pub(crate) fn listed(&self) -> Keys {
        Keys { signing: self.0.sign_public, hpke: self.0.hpke_public }
    }

    pub fn signing_public(&self) -> &[u8; 32] {
        &self.0.sign_public
    }

    pub fn hpke_public(&self) -> &[u8; 32] {
        &self.0.hpke_public
    }
}

/// §4.4: the invite secret `s`, which the link carries. **A link is a key:** whoever holds `s` can join.
#[derive(Clone, PartialEq, Eq)]
pub struct InviteSecret([u8; 32]);

impl core::fmt::Debug for InviteSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InviteSecret").finish_non_exhaustive()
    }
}

impl InviteSecret {
    /// Draws `s`.
    pub fn draw(rng: &mut impl CryptoRng) -> InviteSecret {
        let mut s = [0u8; 32];
        rng.fill_bytes(&mut s);
        InviteSecret(s)
    }

    /// `s` as the device stored it with the invite entry, or as a link or the relay's mark gave it.
    pub fn restore(s: &[u8; 32]) -> InviteSecret {
        InviteSecret(*s)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// §4.4: the keys `s` gives, the same for whoever holds it.
#[derive(Clone, PartialEq, Eq)]
pub struct InviteKeys(pub(crate) Pairs);

impl core::fmt::Debug for InviteKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InviteKeys").field("signing", &self.0.sign_public).finish_non_exhaustive()
    }
}

impl InviteKeys {
    pub fn derive(secret: &InviteSecret) -> InviteKeys {
        let prk = hkdf_extract(b"aeyo-cart/2 invite", &secret.0);
        InviteKeys(Pairs::derive(&prk, b"aeyo-cart/2 invite signing", b"aeyo-cart/2 invite hpke"))
    }

    pub fn signing_public(&self) -> &[u8; 32] {
        &self.0.sign_public
    }

    pub fn hpke_public(&self) -> &[u8; 32] {
        &self.0.hpke_public
    }
}

/// §5.3: a lane, drawn at a device's first write under a membership and kept in the cart's state. **`assistants` is the
/// assistants' id an assistant writes under,** whose lane begins with that id's first 8 bytes; `None` for a member's
/// device, whose lane is 16 drawn bytes.
pub fn draw_lane(assistants: Option<&[u8; 16]>, rng: &mut impl CryptoRng) -> [u8; 16] {
    let mut lane = assistants.copied().unwrap_or_default();
    let drawn = if assistants.is_some() { ids::ASSISTANT_LANE_PREFIX } else { 0 };
    rng.fill_bytes(&mut lane[drawn..]);
    lane
}
