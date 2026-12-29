//! A cart vault from its share to a joiner's first batch, by what a build that ships can call: nothing here comes from
//! the `vectors` feature.

mod common;

use aeyo_vault::cart::{
    entry::InviteKind,
    envelope::{self, Batch, Lookup, Verdict},
    ids,
    keys::{AccountRoot, InviteKeys, InviteSecret, JoinValue, MemberKeys, account_roots},
    link::Link,
    log::{self, Anchor, Outcome},
    slot::Reader,
    writer::{self, Plan},
};
use aeyo_vault::{
    entry::{self, DeviceKind},
    log as private_log,
    pairing::NewDevice,
    recovery::Code,
    slot, writer as private_writer,
};
use common::{Draws, vecgen_log::dev};

/// The root of an account whose private vault its code founds now: the one way a build that ships comes by one.
fn account_root(rng: &mut Draws) -> AccountRoot {
    let code = Code::generate(rng).derive();
    let state = private_log::State::new_vault(&code);
    let me = NewDevice::generate(&dev("ships").p256, rng).unwrap();
    let plan = private_writer::Plan::genesis(&code, private_writer::Added::own(&me, b"phone"));
    let genesis = private_writer::write(&state, &plan, rng).unwrap().finish_code(&code).unwrap().bytes;
    let (anchor, reader) = (private_log::Anchor::Code(&code), slot::Reader::code(&code));
    let open = private_log::open_log(*state.vault_id(), &[&genesis], &anchor, &reader).unwrap();
    account_roots(&open, &[entry::Entry::parse(&genesis).unwrap()]).pop().unwrap()
}

#[test]
fn a_shipping_build_shares_a_cart_joins_it_and_seals_a_batch_the_founder_opens() {
    let mut rng = Draws(0);
    let founder_root = account_root(&mut rng);
    let founder = MemberKeys::derive(&JoinValue::for_share(&founder_root, &[2; 16]), &founder_root);

    // The share, and the invite with its link.
    let genesis = writer::write(None, &Plan::Genesis { founder: &founder, yes: false }, &mut rng).unwrap();
    let vault = *genesis.state().vault_id();
    let s = InviteSecret::draw(&mut rng);
    let plan = Plan::Invite {
        actor: &founder,
        generation: genesis.keys().unwrap(),
        secret: &s,
        kind: InviteKind::Link,
        not_after: 1_000,
        uses: 1,
        floor: 0,
        snapshot: [0; 32],
    };
    let invited = writer::write(Some(genesis.state()), &plan, &mut rng).unwrap();
    let text = Link::new(invited.bytes(), &s, [3; 3], "Groceries", "Ada").unwrap().text().unwrap();

    // The joiner holds the link alone: it reads the log from the link's anchor.
    let link = Link::parse_text(&text).unwrap();
    let invite = InviteKeys::derive(link.secret());
    let entries = [genesis.bytes(), invited.bytes()];
    let anchor = Anchor::Invite { index: link.anchor_index(), hash: *link.anchor_hash(), keys: &invite };
    let reader = Reader::invite(link.vault_id(), &invite);
    let opened = log::open_log(*link.vault_id(), &entries, &anchor, &reader).unwrap();
    let generation = opened.keys().last().unwrap();
    assert_eq!(generation.generation(), opened.state().generation());

    // It joins, and seals its first batch under the keys its join started.
    let root = account_root(&mut rng);
    let invite_id = ids::invite_id(&vault, invite.signing_public());
    let joiner = MemberKeys::derive(&JoinValue::for_invite(&root, &invite_id), &root);
    let plan = Plan::Join { invite: &invite, member: &joiner, generation, yes: false };
    let joined = writer::write(Some(opened.state()), &plan, &mut rng).unwrap();
    let joiner_id = ids::member_id(&vault, joiner.signing_public());
    let batch = Batch {
        vault_id: vault,
        membership_id: joiner_id,
        lane: [5; 16],
        n: 1,
        prev: [0; 32],
        payload: b"milk",
        snapshot: None,
    };
    let sealed = envelope::seal_batch(&batch, joined.keys().unwrap(), &joiner, &mut rng).unwrap();

    // The founder applies the join and opens the batch.
    let reader = Reader::member(ids::member_id(&vault, founder.signing_public()), &founder);
    let Outcome::Apply { state, secrets: Some(secrets), .. } =
        log::member_verdict(invited.state(), joined.bytes(), &reader)
    else {
        panic!("the founder does not apply the join");
    };
    let lookup = |h: &envelope::Header| Lookup::Keys {
        batch_root: *secrets.new_keys().batch_root(),
        author_key: *state.member_key_in(&h.membership_id, h.generation).unwrap(),
        author_kind: DeviceKind::Full,
    };
    let Verdict::Accept(got) = envelope::open_batch(&sealed, &vault, lookup, |_| None) else {
        panic!("the founder does not open the batch");
    };
    assert_eq!((got.payload.as_slice(), got.header.membership_id), (b"milk".as_slice(), joiner_id));
}
