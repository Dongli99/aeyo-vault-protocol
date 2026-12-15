//! Format 2's properties (`CART.md`) that no single vector states.

mod common;

use aeyo_vault::{
    Error,
    cart::{
        ids,
        keys::{self, AccountRoot, InviteKeys, InviteSecret, JoinValue, MemberKeys},
        link::{LINK_MAX, LINK_PREFIX, Link},
        request::{self, Auth},
    },
    derive::GenerationKeys,
    entry::{Actor, Entry},
    vectors::cart as raw,
};
use common::{hex, vecgen::seed, vecgen_cart::root_cases};

fn root(label: &str) -> AccountRoot {
    AccountRoot::derive(&GenerationKeys::from_secret(&seed("cart private vault id"), 1, &seed(label)))
}

/// §7.2 and §7.9: a second device of the account derives the first's keys and vault id from the root and the private
/// cart id, which is what makes its genesis meet `409`; another cart is another vault.
#[test]
fn two_devices_of_one_account_sharing_one_cart_derive_one_vault_id() {
    let cart: [u8; 16] = seed("cart private cart id");
    let vault_of = |root: &AccountRoot, cart: &[u8; 16]| {
        ids::vault_id(MemberKeys::derive(&JoinValue::for_share(root, cart), root).signing_public())
    };
    let (one_device, other_device) = (root("account"), root("account"));
    assert_eq!(vault_of(&one_device, &cart), vault_of(&other_device, &cart));
    assert_ne!(vault_of(&one_device, &cart), vault_of(&one_device, &seed("cart private cart id two")));
    assert_ne!(vault_of(&one_device, &cart), vault_of(&root("another account"), &cart));
}

/// §4.3: a removed device never derives a root that came with or after its removal. Over every log of the root-entry
/// rule: the newest generation a device can reach is the last it was given a slot in or wrote itself (walking back gives
/// the older ones), and each later change of `g*` must be a generation beyond it.
#[test]
fn a_removed_device_reaches_no_later_root() {
    let mut removals = 0;
    for case in root_cases() {
        let log: Vec<Entry> = case.bytes.iter().map(|b| Entry::parse(b).unwrap()).collect();
        for d in &case.devices {
            let newest = |upto: usize| {
                log[..=upto]
                    .iter()
                    .filter(|e| e.slots.iter().any(|s| s.label == d.id) || e.head.actor == Actor::Device(d.id))
                    .map(|e| e.head.new_generation())
                    .max()
                    .unwrap_or(0)
            };
            let Some(removal) = log.iter().position(|e| e.head.removed.contains(&d.id)) else {
                // A device that stayed reaches the current root.
                let g = keys::root_generation(&log);
                assert!(newest(log.len() - 1) >= g, "{}: a member cannot derive the root", case.name);
                continue;
            };
            removals += 1;
            let held = newest(removal);
            let before = keys::root_generation(&log[..removal]);
            for upto in removal..log.len() {
                let g = keys::root_generation(&log[..=upto]);
                assert!(g == before || held < g, "{}: a removed device reaches g* = {g}, holding {held}", case.name);
            }
        }
    }
    assert!(removals >= 15, "the cases remove devices: {removals}");
}

/// The longest link is 207 characters, inside a version-10 QR code at level M (213 bytes).
#[test]
fn the_longest_link_fits_a_version_10_qr_code() {
    let link = Link {
        vault_id: [0xff; 16],
        secret: InviteSecret::restore(&[0xff; 32]),
        anchor_index: u64::MAX,
        anchor_hash: [0xff; 32],
        colour: [0xff; 3],
        cart_name: "a".repeat(24),
        inviter_name: "b".repeat(24),
    };
    assert_eq!((link.encode().unwrap().len(), LINK_MAX), (141, 141));
    let text = link.text().unwrap();
    assert_eq!((text.len(), LINK_PREFIX.len()), (207, 19));
    assert!(text.len() <= 213);

    // A 25-byte name is cut, never written whole and never refused.
    let long = Link { cart_name: "a".repeat(25), inviter_name: "b".repeat(1000), ..link.clone() };
    assert_eq!(long.text().unwrap().len(), 207);
    let read = Link::parse_text(&long.text().unwrap()).unwrap();
    assert_eq!((read.cart_name.len(), read.inviter_name.len()), (24, 24));
}

#[test]
fn a_method_or_target_too_long_to_count_is_refused() {
    let keys = InviteKeys::derive(&InviteSecret::restore(&[1; 32]));
    let long = "a".repeat(usize::from(u16::MAX) + 1);
    for (method, target) in [(long.as_str(), "/v2/carts"), ("GET", long.as_str())] {
        let got = request::sign_invite(&keys, method, target, &[0; 16], b"");
        assert_eq!(got, Err(Error::RequestFieldTooLong));
    }
    let auth = Auth { authoriser: request::Authoriser::Invite, principal_id: [0; 16], signature: [0; 64] };
    let got = request::verify(&auth, &long, "/v2/carts", &[0; 16], b"", keys.signing_public());
    assert_eq!(got, Err(Error::RequestFieldTooLong));
}

/// `Debug` prints no secret of format 2: the root, `j`, `s`, the membership's and invite's private keys, and a
/// generation's secret.
#[test]
fn no_type_that_holds_a_secret_prints_it() {
    let a = root("account");
    let j = JoinValue::for_share(&a, &seed("cart private cart id"));
    let member = MemberKeys::derive(&j, &a);
    let s = InviteSecret::restore(&seed("cart redaction s"));
    let invite = InviteKeys::derive(&s);
    let generation = raw::generation_keys(&[1; 16], 1, &seed("cart redaction secret"));
    let link = Link {
        vault_id: [1; 16],
        secret: s.clone(),
        anchor_index: 1,
        anchor_hash: [2; 32],
        colour: [3; 3],
        cart_name: "Groceries".into(),
        inviter_name: "Ada".into(),
    };
    let (member_seed, member_hpke) = raw::member_secrets(&member);
    let (invite_seed, invite_hpke) = raw::invite_secrets(&invite);
    let secrets: [[u8; 32]; 12] = [
        *a.as_bytes(),
        *j.as_bytes(),
        *s.as_bytes(),
        member_seed,
        member_hpke,
        invite_seed,
        invite_hpke,
        *generation.secret(),
        *generation.prk(),
        *generation.batch_root(),
        *generation.log_root(),
        *generation.commit(),
    ];
    let shown = [
        format!("{a:?}"),
        format!("{j:?}"),
        format!("{member:?}"),
        format!("{s:?}"),
        format!("{invite:?}"),
        format!("{generation:?}"),
        format!("{link:?}"),
    ];
    for text in &shown {
        for secret in &secrets {
            let head = secret[..8].iter().map(|b| b.to_string()).collect::<Vec<_>>().join(", ");
            assert!(!text.contains(&head) && !text.contains(&hex(secret)), "a secret is shown:\n{text}");
        }
    }
}
