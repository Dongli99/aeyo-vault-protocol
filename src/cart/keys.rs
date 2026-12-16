//! §4.2 to §4.4: the account root and the rule that says which private-vault generation it comes from, the join value,
//! the membership's keys, the invite's secret and keys, and a lane.
//!
//! **A secret here comes from a checked place or from the crate's own draw:** the root from a format-1 generation whose
//! secret the crate opened and checked (`crate::derive::GenerationKeys`), everything else from that root, or from `s`.
//! A device stores the root, the join value and `s`, and restores them from what it stored.

use crate::{
    derive::{GenerationKeys, expand32, hkdf_extract},
    eddsa,
    entry::{Actor, Entry, Kind},
    hpke_seal,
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
/// is not among the removed; or, after a self-removal, the first later change that is not one. A self-removal is a
/// change whose actor is among the removed: the device that wrote it holds the new generation's secret, so its
/// generation is skipped.
pub fn root_generations(log: &[Entry]) -> Vec<u32> {
    let (mut roots, mut skipped) = (Vec::new(), false);
    for head in log.iter().map(|e| &e.head) {
        if matches!(head.actor, Actor::Device(id) if head.removed.contains(&id)) {
            skipped = true;
        } else if head.kind == Kind::Genesis
            || (head.kind == Kind::Change && (!head.removed.is_empty() || head.sets_code_keys() || skipped))
        {
            roots.push(head.new_generation());
            skipped = false;
        }
    }
    roots
}

/// §4.3: an account's root, which every membership key of the account comes from.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountRoot([u8; 32]);

impl core::fmt::Debug for AccountRoot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AccountRoot").finish_non_exhaustive()
    }
}

impl AccountRoot {
    /// `HKDF-Expand(PRK_g*, "aeyo-cart/2 account root" || u32(g*), 32)`. `private` is the private vault's generation
    /// `g*`, which `root_generation` names.
    pub fn derive(private: &GenerationKeys) -> AccountRoot {
        let info = [b"aeyo-cart/2 account root".as_slice(), &private.generation().to_be_bytes()].concat();
        AccountRoot(expand32(private.prk(), &info))
    }

    /// A root as the device stored it: it keeps each one its account has had.
    pub fn restore(bytes: &[u8; 32]) -> AccountRoot {
        AccountRoot(*bytes)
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
        let prk = hkdf_extract(b"aeyo-cart/2 join value", &root.0);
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

/// §4.3: one membership's keys, under one root. A re-key makes another pair under a newer root.
#[derive(Clone, PartialEq, Eq)]
pub struct MemberKeys(pub(crate) Pairs);

impl core::fmt::Debug for MemberKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MemberKeys").field("signing", &self.0.sign_public).finish_non_exhaustive()
    }
}

impl MemberKeys {
    /// `PRK_m = HKDF-Extract(salt = j, IKM = root)`, then the two pairs.
    pub fn derive(join: &JoinValue, root: &AccountRoot) -> MemberKeys {
        let prk = hkdf_extract(&join.0, &root.0);
        MemberKeys(Pairs::derive(&prk, b"aeyo-cart/2 member signing", b"aeyo-cart/2 member hpke"))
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

/// §5.3: a lane, drawn at a device's first write under a membership and kept in the cart's state.
pub fn draw_lane(rng: &mut impl CryptoRng) -> [u8; 16] {
    let mut lane = [0u8; 16];
    rng.fill_bytes(&mut lane);
    lane
}
