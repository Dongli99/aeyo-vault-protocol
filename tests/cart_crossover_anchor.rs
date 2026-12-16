//! §7.3: the relay's mark carries the vault's first crossover invite entry, by index and hash; a vault with no other
//! member has none, and its anchor is the genesis entry's. A crosser's log holds what the mark names.

mod common;

use aeyo_vault::{
    cart::{
        log::{self, Anchor},
        rules,
        slot::Reader,
    },
    envelope::hash,
};
use common::vecgen_cart_state::{crossover_log, opening, two_uses_log};

fn slices(bytes: &[Vec<u8>]) -> Vec<&[u8]> {
    bytes.iter().map(Vec::as_slice).collect()
}

#[test]
fn the_anchor_is_the_first_crossover_invite_entry_or_the_genesis() {
    let (log, x) = opening();
    let entries = log.bytes();
    let first = (1, hash(&entries[1]));
    assert_eq!(rules::crossover_anchor(&slices(&entries)), Some(first), "two crossover invites: the first");
    assert_eq!(rules::crossover_anchor(&slices(&entries[..2])), Some(first), "one");
    assert_eq!(rules::crossover_anchor(&slices(&entries[..1])), Some((0, hash(&entries[0]))), "none: the genesis");
    assert_eq!(rules::crossover_anchor(&[]), None, "an empty log");
    assert_eq!(rules::crossover_anchor(&slices(&entries[1..])), None, "a first entry that is no genesis");

    // Later entries move nothing: a join, a link, a re-key, a leave and the erase.
    let (later, _) = crossover_log();
    assert_eq!(rules::crossover_anchor(&slices(&later.bytes())), Some((1, hash(&later.bytes()[1]))));

    // A link invite is no crossover's: a log of links alone anchors at its genesis.
    let (links, _) = two_uses_log();
    let genesis = (0, hash(&links.bytes()[0]));
    assert_eq!(rules::crossover_anchor(&slices(&links.bytes())), Some(genesis));

    // Each crosser's log holds the anchor named, with its own invite a seat.
    let (index, anchor_hash) = first;
    for t in [&x.cx1, &x.cx2] {
        let anchor = Anchor::Mark { index, hash: anchor_hash, keys: &t.keys };
        let opened = log::open_log(log.vault_id, &slices(&entries), &anchor, &Reader::invite(&log.vault_id, &t.keys));
        assert!(opened.is_ok(), "{:?}", opened.err());
    }
}
