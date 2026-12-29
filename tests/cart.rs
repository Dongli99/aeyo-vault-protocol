//! Format 2's properties (`CART.md`) that no single vector states.

mod common;

use aeyo_vault::{
    Error,
    cart::{
        entry::{Actor as CartActor, Answer, Entry as CartEntry, Head, Invite, InviteKind, Keys, Kind, Slot},
        envelope::{self, Batch, Lookup, Verdict},
        ids,
        keys::{self, AccountRoot, InviteKeys, InviteSecret, JoinValue, MemberKeys},
        link::{LINK_MAX, LINK_PREFIX, Link},
        request::{self, Auth},
        slot::Reader,
        snapshot::{Coverage, LaneCoverage, Range, Snapshot},
    },
    derive::GenerationKeys,
    entry::{Actor, Entry, ParseError},
    envelope as format_1,
    slot::Reader as PrivateReader,
    vectors::{self as tools, cart as raw},
};
use common::{
    hex, load, unhex, unhex_n,
    vecgen::seed,
    vecgen_cart::{Log, root_cases},
    vecgen_cart_log::{Signer, add_invite, the_log},
    vecgen_log::{Who, code, dev, secret},
};

/// The root of a generation with no upper secret.
fn account_root(private: &GenerationKeys) -> AccountRoot {
    raw::account_root(private.prk(), private.generation())
}

fn root(label: &str) -> AccountRoot {
    account_root(&GenerationKeys::from_secret(&seed("cart private vault id"), 1, &seed(label)))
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

/// §4.3: a phone is taken with its code. The account removes it, then replaces the code: the old code, which opens the
/// removal's slot, derives no current root, since the replacement's generation goes to the new code alone.
#[test]
fn a_replaced_code_derives_no_current_root() {
    let (a, stolen) = (dev("cart A"), dev("cart stolen"));
    let (old_code, new_code) = (code("cart root code"), code("cart root code two"));
    let mut log = Log::new(&old_code, &a);
    log.change(Who::Device(&a), Some(&stolen), &[], None);
    log.change(Who::Device(&a), None, &[&stolen], None);
    let by = log.by_code();
    log.change(by, None, &[], Some(&new_code));
    let entries: Vec<Entry> = log.chain.bytes.iter().map(|b| Entry::parse(b).unwrap()).collect();
    // The old code opens the removal's slot, and none after the replacement.
    let opened = |i: usize| {
        let previous = Some(&entries[i - 1].head.commitment);
        tools::open_entry_secrets(&entries[i], &PrivateReader::code(&old_code), previous).ok().flatten()
    };
    let removal = opened(2).expect("the old code has a slot at the removal");
    assert!(opened(3).is_none());

    // What the account derives its keys from now, from the secret the replacement drew.
    let g = keys::root_generation(&entries);
    let current = GenerationKeys::from_secret(&entries[0].head.vault_id, g, &secret(&format!("cart root {}", g - 1)));
    assert_eq!(current.commit(), &entries[g as usize - 1].head.commitment);
    assert!(account_root(removal.new_keys()) != account_root(&current), "the old code has the root");
    // Every root the account has had: genesis's, the removal's and the replacement's.
    assert_eq!(keys::root_generations(&entries), [1, 3, 4]);
}

/// The longest link is 207 characters, inside a version-10 QR code at level M (213 bytes).
#[test]
fn the_longest_link_fits_a_version_10_qr_code() {
    let linked = |cart_name: &str, inviter_name: &str| {
        let secret = InviteSecret::restore(&[0xff; 32]);
        raw::link([0xff; 16], secret, u64::MAX, [0xff; 32], [0xff; 3], cart_name, inviter_name)
    };
    let link = linked(&"a".repeat(24), &"b".repeat(24));
    assert_eq!((link.encode().unwrap().len(), LINK_MAX), (141, 141));
    let text = link.text().unwrap();
    assert_eq!((text.len(), LINK_PREFIX.len()), (207, 19));
    assert!(text.len() <= 213);

    // A 25-byte name is cut, never written whole and never refused.
    let long = linked(&"a".repeat(25), &"b".repeat(1000));
    assert_eq!(long.text().unwrap().len(), 207);
    let read = Link::parse_text(&long.text().unwrap()).unwrap();
    assert_eq!((read.cart_name().len(), read.inviter_name().len()), (24, 24));
}

/// §7.4: a nameless inviter's link ends at the cart name, and reads back nameless. One byte more is a one-byte name.
#[test]
fn a_nameless_inviters_link_reads_back_nameless() {
    let linked = |inviter_name: &str| {
        raw::link([7; 16], InviteSecret::restore(&[7; 32]), 1, [7; 32], [7; 3], "Groceries", inviter_name)
    };
    let nameless = linked("");
    let body = nameless.encode().unwrap();
    assert_eq!(body.len(), 93 + "Groceries".len(), "the fixed fields and the cart name, nothing after");
    assert_eq!(linked("A").encode().unwrap().len(), body.len() + 1);
    let read = Link::parse_text(&nameless.text().unwrap()).unwrap();
    assert_eq!((read.cart_name(), read.inviter_name()), ("Groceries", ""));
    assert_eq!(read, nameless);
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
    let link = raw::link([1; 16], s.clone(), 1, [2; 32], [3; 3], "Groceries", "Ada");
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
        format!("{:?}", Reader::member([1; 16], &member)),
        format!("{:?}", Reader::invite(&[1; 16], &invite).holding(&generation)),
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

/// An entry of `kind` whose fields are filled only as far as its layout needs: `slots` labelled in ascending order.
fn entry_of(kind: Kind, slots: u8, removed_members: u8, removed_invites: u8) -> CartEntry {
    let keys = Keys { signing: [1; 32], hpke: [2; 32] };
    let invite =
        Invite { kind: InviteKind::Link, not_after: 1, uses: 1, signing: [3; 32], hpke: [4; 32], snapshot: [5; 32] };
    let ids = |count: u8| (0..count).map(|i| [i + 1; 16]).collect::<Vec<_>>();
    let erase = kind == Kind::Leave && slots == 0;
    let head = Head {
        kind,
        vault_id: [6; 16],
        index: u64::from(kind != Kind::Genesis),
        prev: [u8::from(kind != Kind::Genesis); 32],
        generation: 1,
        actor: if kind == Kind::Join { CartActor::Invite([7; 16]) } else { CartActor::Member([7; 16]) },
        floor: 0,
        commitment: if erase { [0; 32] } else { [8; 32] },
        added_member: matches!(kind, Kind::Genesis | Kind::Join).then_some(keys),
        added_invite: (kind == Kind::Invite).then_some(invite),
        new_keys: (kind == Kind::Rekey).then_some(keys),
        answer: None,
        removed_members: ids(removed_members),
        removed_invites: ids(removed_invites),
    };
    CartEntry {
        head,
        slots: (0..slots).map(|i| Slot { label: [i; 16], enc: [9; 32], ciphertext: [10; 48] }).collect(),
        previous_secret: (kind != Kind::Genesis && !erase).then_some([11; 48]),
        proof: matches!(kind, Kind::Join | Kind::Rekey).then_some([12; 64]),
        signature: [13; 64],
    }
}

/// §10.2's sizes, from the encoder, each of an entry the parser takes. A join at 32 seats is the largest entry; one
/// more seat is still inside the service's 4,096-byte cap, which members do not check.
#[test]
fn an_entry_has_the_size_the_spec_names() {
    let size = |e: &CartEntry| {
        let bytes = e.encode();
        assert_eq!(CartEntry::parse(&bytes).as_ref(), Ok(e), "{:?}", e.head.kind);
        bytes.len()
    };
    assert_eq!(entry_of(Kind::Rotate, 1, 0, 0).head.encode().len(), 124, "the head, nothing added or removed");
    assert_eq!(size(&entry_of(Kind::Genesis, 1, 0, 0)), 349);
    assert_eq!(size(&entry_of(Kind::Join, 32, 0, 1)), 3453);
    assert_eq!(size(&entry_of(Kind::Invite, 32, 0, 0)), 3415);
    assert_eq!(size(&entry_of(Kind::Rekey, 32, 0, 0)), 3437);
    assert_eq!(size(&entry_of(Kind::Rotate, 32, 0, 0)), 3309);
    // Removing one of 32 memberships leaves 31 seats.
    assert_eq!(size(&entry_of(Kind::Remove, 31, 1, 0)), 3229);
    // The erase: the leaver among the removed, and every invite it takes with it.
    assert_eq!(size(&entry_of(Kind::Leave, 0, 1, 0)), 205);
    assert_eq!(size(&entry_of(Kind::Leave, 0, 1, 3)), 205 + 3 * 16);
    assert!(size(&entry_of(Kind::Join, 32, 0, 1)) <= 4096);
    assert_eq!(size(&entry_of(Kind::Join, 33, 0, 1)), 3453 + 96, "one more seat");
}

/// Every format 2 label starts `aeyo-cart/2 ` and every format byte is 2, so no format 1 input is a format 2 input: an
/// envelope of either is held by the other, and an entry of either is of an unknown version to the other.
#[test]
fn no_format_1_input_is_a_format_2_input() {
    let first = |file: &str, field: &str| unhex(load(file)["vectors"][0][field].as_str().unwrap());
    let (old_envelope, new_envelope) = (first("envelope.json", "envelope"), first("cart-envelope.json", "envelope"));
    let held = Verdict::Hold(format_1::Hold::UnknownFormatVersion);
    let vault_of = |file: &str| unhex_n::<16>(load(file)["vectors"][0]["vault_id"].as_str().unwrap());
    let got = envelope::open_batch(&old_envelope, &vault_of("envelope.json"), |_| Lookup::Unreachable, |_| None);
    assert_eq!(got, held, "a format 1 envelope to format 2");
    let got = format_1::open_batch(&new_envelope, &vault_of("cart-envelope.json"), |_| format_1::Lookup::Unreachable);
    assert_eq!(got, format_1::Verdict::Hold(format_1::Hold::UnknownFormatVersion), "a format 2 envelope to format 1");

    let old_entry = first("entry.json", "entry");
    assert_eq!(CartEntry::parse(&old_entry), Err(Error::EntryUnknownVersion), "a format 1 entry to format 2");
    let new_entry = first("cart-entry.json", "entry");
    assert_eq!(Entry::parse(&new_entry), Err(ParseError::UnknownVersion), "a format 2 entry to format 1");
}

/// A join or a re-key with no proof is not verified, however it was built: the parser never makes one.
#[test]
fn an_entry_without_the_proof_its_kind_needs_does_not_verify() {
    for kind in [Kind::Join, Kind::Rekey] {
        let mut e = entry_of(kind, 1, 0, 0);
        e.proof = None;
        assert_eq!(e.verify_proof(), Err(Error::EntryProofInvalid), "{kind:?}");
    }
}

/// A record's ranges are counted in a `u16`; a writer refuses more, and draws nothing.
#[test]
fn coverage_of_more_ranges_than_it_can_count_is_refused() {
    let member = MemberKeys::derive(&JoinValue::restore(&[1; 32]), &AccountRoot::restore(&[2; 32]));
    let keys = raw::generation_keys(&[3; 16], 1, &[4; 32]);
    let ranges = |count: u64| (0..count).map(|i| Range { first: 2 * i + 1, last: 2 * i + 1 }).collect();
    let seal = |count: u64, rng: &mut common::Script| {
        let coverage = Coverage {
            lanes: vec![LaneCoverage { membership_id: [5; 16], lane: [6; 16], tip: [7; 32], ranges: ranges(count) }],
        };
        let snapshot = Snapshot { part: 1, parts: 1, coverage: Some(coverage) };
        let batch = Batch {
            vault_id: [3; 16],
            membership_id: [5; 16],
            lane: [6; 16],
            n: 2,
            prev: [8; 32],
            payload: b"",
            snapshot: Some(&snapshot),
        };
        envelope::seal_batch(&batch, &keys, &member, rng)
    };
    assert!(seal(65535, &mut common::Script::one(&[9; 32])).is_ok());
    assert_eq!(seal(65536, &mut common::Script::new([])), Err(Error::CoverageTooLarge));
}

/// A coverage's bytes read back as the coverage, and what a reader of an envelope refuses is refused here too.
#[test]
fn a_coverage_kept_as_bytes_reads_back_as_itself() {
    let r = |first, last| Range { first, last };
    let lane = |membership: u8, lane: u8, ranges| LaneCoverage {
        membership_id: [membership; 16],
        lane: [lane; 16],
        tip: [9; 32],
        ranges,
    };
    let coverage = Coverage { lanes: vec![lane(1, 2, vec![r(1, 3), r(5, 5)]), lane(1, 3, vec![r(2, 2)])] };
    let bytes = coverage.to_bytes().unwrap();
    assert_eq!(Coverage::from_bytes(&bytes), Ok(coverage.clone()));
    assert_eq!(Coverage::from_bytes(&Coverage::default().to_bytes().unwrap()), Ok(Coverage::default()), "no lane");
    assert_eq!(
        Coverage::from_bytes(&[bytes.as_slice(), &[0]].concat()),
        Err(Error::EnvelopeFieldsOverrun),
        "a byte over"
    );
    assert_eq!(Coverage::from_bytes(&bytes[..bytes.len() - 1]), Err(Error::EnvelopeFieldsOverrun), "a byte short");
    let touching = Coverage { lanes: vec![lane(1, 2, vec![r(1, 2), r(3, 3)])] };
    assert_eq!(touching.to_bytes(), Err(Error::CoverageRangeOrder), "the writer refuses what breaks §5.4");
    let mut broken = bytes.clone();
    // The first lane's first range's `last`, set below its `first`: offset 4 + 16 + 16 + 32 + 2 + 8.
    broken[78..86].copy_from_slice(&0u64.to_be_bytes());
    assert_eq!(Coverage::from_bytes(&broken), Err(Error::CoverageRangeInvalid), "the reader checks too");
}

/// §7.4, §7.5: a link is made from the invite entry and its secret alone, so it cannot carry an anchor the joiner would
/// refuse: the vault id, the index and `H` are the entry's, and another kind of entry or another secret's invite is
/// refused.
#[test]
fn a_link_cannot_carry_a_foreign_anchor() {
    let (log, cast) = the_log();
    let bytes = log.bytes();
    let link = |entry: &[u8], s: &InviteSecret| Link::new(entry, s, [1, 2, 3], "Groceries", "Ada");

    let made = link(&bytes[1], &cast.invite_link.s).unwrap();
    assert_eq!(made.vault_id(), &log.vault_id);
    assert_eq!((made.anchor_index(), made.anchor_hash()), (1, &format_1::hash(&bytes[1])));
    assert_eq!((made.colour(), made.cart_name(), made.inviter_name()), ([1, 2, 3], "Groceries", "Ada"));
    let read = Link::parse_text(&made.text().unwrap()).unwrap();
    assert_eq!(read, made);

    for (what, entry) in [("genesis", &bytes[0]), ("a join", &bytes[2]), ("a rotate", &bytes[4])] {
        assert_eq!(link(entry, &cast.invite_link.s), Err(Error::LinkNotItsInvite), "{what}");
    }
    assert_eq!(link(&bytes[1], &cast.invite_qr.s), Err(Error::LinkNotItsInvite), "another secret's invite");
    // An entry that adds the secret's signing key with another HPKE key: the joiner's slot would not open.
    let other = log.at(1);
    let mut change = add_invite(&cast.invite_link, InviteKind::Link, 5);
    change.add_invite.as_mut().unwrap().hpke = *cast.invite_qr.keys.hpke_public();
    let by_a = CartActor::Member(cast.a_id);
    let mixed = other.compose("mixed keys", Kind::Invite, by_a, change, Signer::Member(&cast.a), None, &|_| {});
    assert_eq!(link(&mixed.entry.encode(), &cast.invite_link.s), Err(Error::LinkNotItsInvite));
    assert!(link(&bytes[1][1..], &cast.invite_link.s).is_err(), "bytes that are no entry");
}

#[test]
fn a_lanes_numbers_are_its_ranges_and_its_holes_are_what_lies_below_its_highest() {
    use aeyo_vault::cart::snapshot::{holes, merged, ranges};
    let r = |first, last| Range { first, last };
    assert_eq!(ranges([5, 1, 2, 2, 0, 4, 9]), vec![r(1, 2), r(4, 5), r(9, 9)], "sorted, merged, 0 left out");
    assert_eq!(ranges([]), vec![]);
    // What `ranges` gives is a coverage §5.4's checks accept: the sealer refuses one that breaks them.
    let member = MemberKeys::derive(&JoinValue::restore(&[1; 32]), &AccountRoot::restore(&[2; 32]));
    let keys = raw::generation_keys(&[3; 16], 1, &[4; 32]);
    let seal = |ranges: Vec<Range>| {
        let coverage =
            Coverage { lanes: vec![LaneCoverage { membership_id: [5; 16], lane: [6; 16], tip: [7; 32], ranges }] };
        let snapshot = Snapshot { part: 1, parts: 1, coverage: Some(coverage) };
        let batch = Batch {
            vault_id: [3; 16],
            membership_id: [5; 16],
            lane: [6; 16],
            n: 2,
            prev: [8; 32],
            payload: b"",
            snapshot: Some(&snapshot),
        };
        envelope::seal_batch(&batch, &keys, &member, &mut common::Script::one(&[9; 32]))
    };
    assert!(seal(ranges([9, 1, 5, 2, 4, 4])).is_ok());
    assert_eq!(
        seal(vec![r(1, 2), r(3, 3)]),
        Err(Error::CoverageRangeOrder),
        "the control: touching ranges are refused"
    );

    assert_eq!(holes(&[]), vec![], "a lane with nothing held has no hole: nothing names a number yet");
    assert_eq!(holes(&ranges([1, 2, 3])), vec![]);
    assert_eq!(holes(&ranges([3])), vec![r(1, 2)], "everything below the first held");
    assert_eq!(holes(&ranges([1, 2, 4, 5, 9])), vec![r(3, 3), r(6, 8)]);
    // A coverage and applied numbers together, overlapping and out of order: what a floored reader holds.
    assert_eq!(holes(&[r(7, 7), r(1, 5), r(3, 4), r(6, 6)]), vec![], "covered 1 to 5, then 6 and 7 applied");
    assert_eq!(holes(&[r(8, 8), r(1, 5)]), vec![r(6, 7)]);
    assert_eq!(holes(&[r(u64::MAX, u64::MAX), r(1, 1)]), vec![r(2, u64::MAX - 1)], "the last number overflows nothing");

    // Ranges a reader holds, merged as ranges: never counted out, and the last number overflows nothing.
    assert_eq!(merged(&[]), vec![]);
    assert_eq!(
        merged(&[r(7, 7), r(1, 5), r(3, 4), r(6, 6), r(9, 9)]),
        vec![r(1, 7), r(9, 9)],
        "touching merges, a gap stays"
    );
    assert_eq!(merged(&[r(0, 3), r(5, 4), r(2, 2)]), vec![r(2, 2)], "a range from 0, or inverted, is left out");
    assert_eq!(
        merged(&[r(1, 1 << 62), r(2, 3), r(1 << 62, u64::MAX)]),
        vec![r(1, u64::MAX)],
        "as wide as u64, at once"
    );
    assert_eq!(merged(&[r(u64::MAX, u64::MAX), r(1, u64::MAX - 1)]), vec![r(1, u64::MAX)]);
    assert!(seal(merged(&[r(9, 9), r(1, 2), r(2, 5)])).is_ok(), "what `merged` gives, §5.4's checks accept");
}

/// §10.2: version 3 is one byte longer in every entry, and 65 more with a yes.
#[test]
fn a_version_3_entry_has_the_size_the_spec_names() {
    let yes = Answer::Yes(Keys { signing: [13; 32], hpke: [14; 32] });
    // A join of the last use removes its invite.
    let size = |kind, answer| {
        let mut entry = entry_of(kind, 32, 0, u8::from(kind == Kind::Join));
        entry.head.answer = Some(answer);
        entry.encode().len()
    };
    assert_eq!(size(Kind::Join, yes), 3518);
    assert_eq!(size(Kind::Answer, yes), 3374);
    assert_eq!(size(Kind::Answer, Answer::No), 3310);
}
