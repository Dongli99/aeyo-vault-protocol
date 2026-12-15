//! `cart::log::open_log`: the one read of what a cart vault's log gives a holder of a key. It is the fold's checks and
//! anchor, with each slot the reader holds, each previous secret, and §4.2's walk back. In the vector log of every kind,
//! entry `i` starts generation `i + 1`: A founds at 0, B joins at 2 and re-keys at 5, C joins at 7 and is removed at 9,
//! B leaves at 10, and A's leave erases at 11.

mod common;

use aeyo_vault::{
    cart::{
        entry::{Actor, Entry, InviteKind, Kind},
        keys::MemberKeys,
        log::{self, Anchor, FoldStop, OpenLog, OpenStop, State, StopReason},
        slot::{Reader, SecretRefusal},
    },
    envelope::hash,
    vectors::cart as raw,
};
use common::{
    vecgen_cart_log::{CartLog, Cast, Change, Signer, add_invite, keys_of, the_log, ticket},
    vecgen_cart_state::{crossover_log, opening},
};

fn slices(bytes: &[Vec<u8>]) -> Vec<&[u8]> {
    bytes.iter().map(Vec::as_slice).collect()
}

/// The first `applied` entries of `log`, opened.
fn open(log: &CartLog, applied: usize, anchor: &Anchor, reader: &Reader) -> Result<OpenLog, OpenStop> {
    log::open_log(log.vault_id, &slices(&log.bytes()[..applied]), anchor, reader)
}

/// The anchor a device holds when its last applied entry is `index`.
fn applied(log: &CartLog, index: usize) -> Anchor<'static> {
    Anchor::Applied { index: index as u64, hash: hash(&log.bytes()[index]) }
}

/// The generations a read reached, and each one's secret.
fn reached(opened: &OpenLog) -> Vec<(u32, [u8; 32])> {
    opened.keys().iter().map(|k| (k.generation(), *k.secret())).collect()
}

/// Generations 1 to `last` of `log`, with the secrets their entries drew.
fn up_to(log: &CartLog, last: u32) -> Vec<(u32, [u8; 32])> {
    (1..=last).map(|g| (g, *log.generation_keys(g).secret())).collect()
}

/// The same read from the log's first `n` entries and `anchor`: the reader reaches generations 1 to `last`, and its
/// state is the anchored fold's.
#[track_caller]
fn reads(log: &CartLog, n: usize, anchor: &Anchor, reader: &Reader, last: u32) {
    let opened = open(log, n, anchor, reader).unwrap_or_else(|s| panic!("{s:?}"));
    assert_eq!(reached(&opened), up_to(log, last));
    assert_eq!(*opened.state(), State::fold(log.vault_id, &slices(&log.bytes()[..n]), anchor).unwrap());
}

fn member_b(cast: &Cast, keys: &MemberKeys) -> Reader {
    Reader::member(cast.b_id, keys)
}

#[test]
fn a_member_reads_every_generation_from_each_anchor_it_can_hold() {
    let (log, cast) = the_log();
    let a = Reader::member(cast.a_id, &cast.a.keys);
    reads(&log, 1, &applied(&log, 0), &a, 1);
    reads(&log, 9, &applied(&log, 4), &a, 9);
    reads(&log, 9, &Anchor::Own { keys: &cast.a.keys }, &a, 9);
    // The erase starts no generation, and a member reads it by its own key after it.
    reads(&log, 12, &Anchor::Own { keys: &cast.a.keys }, &a, 11);

    // A member that joined later walks back to generation 1.
    let c = Reader::member(cast.c_id, &cast.c.keys);
    reads(&log, 8, &Anchor::Own { keys: &cast.c.keys }, &c, 8);
}

#[test]
fn a_removed_member_reads_up_to_its_removal() {
    let (log, cast) = the_log();
    // C is removed by entry 9: its last slot is entry 8's, which starts generation 9.
    let c = Reader::member(cast.c_id, &cast.c.keys);
    reads(&log, 12, &Anchor::Own { keys: &cast.c.keys }, &c, 9);
    reads(&log, 12, &applied(&log, 9), &c, 9);
}

/// §6.5, §9.2: a re-keyed membership keeps its id. The new key holds its slots from the re-key on and walks back to the
/// rest; the old key holds its slots up to the re-key. Neither stops at the other's.
#[test]
fn a_re_keyed_member_reads_across_its_re_key() {
    let (log, cast) = the_log();
    let new = member_b(&cast, &cast.b_next.keys);
    let old = member_b(&cast, &cast.b.keys);
    reads(&log, 10, &Anchor::Own { keys: &cast.b_next.keys }, &new, 10);
    reads(&log, 10, &Anchor::Own { keys: &cast.b.keys }, &old, 5);
    reads(&log, 12, &applied(&log, 5), &new, 10);
    reads(&log, 12, &applied(&log, 2), &old, 5);

    // The founder's, at the crossover's vault.
    let (log, x) = crossover_log();
    let new = Reader::member(x.a_id, &x.a_next.keys);
    let old = Reader::member(x.a_id, &x.a.keys);
    reads(&log, 7, &Anchor::Own { keys: &x.a_next.keys }, &new, 7);
    reads(&log, 7, &Anchor::Own { keys: &x.a.keys }, &old, 5);
}

/// §7.5: a joiner reads as its invite, from its link's anchor; a crosser from the relay's mark.
#[test]
fn an_invite_reads_from_its_link_or_its_mark() {
    let (log, cast) = the_log();
    for (t, index, n) in [(&cast.invite_link, 1, 2), (&cast.invite_link_c, 6, 7)] {
        let anchor = Anchor::Invite { index: index as u64, hash: hash(&log.bytes()[index]), keys: &t.keys };
        reads(&log, n, &anchor, &Reader::invite(&log.vault_id, &t.keys), n as u32);
    }
    let (log, x) = opening();
    for t in [&x.cx1, &x.cx2] {
        let anchor = Anchor::Mark { index: 1, hash: hash(&log.bytes()[1]), keys: &t.keys };
        reads(&log, 3, &anchor, &Reader::invite(&log.vault_id, &t.keys), 3);
    }
}

/// The reader opens nothing it holds no slot for, and what it holds already counts for nothing.
#[test]
fn a_reader_with_no_seat_reaches_no_generation() {
    let (log, cast) = the_log();
    let t = ticket(&log.vault_id, "cart open log never listed");
    let stranger = Reader::invite(&log.vault_id, &t.keys);
    for reader in [stranger.clone(), stranger.holding(&log.generation_keys(3))] {
        let opened = open(&log, 9, &applied(&log, 8), &reader).unwrap();
        assert!(opened.keys().is_empty());
        assert_eq!(opened.state().generation(), 9);
    }
    // A member's `holding` is ignored too: the keys come out of the log.
    let a = Reader::member(cast.a_id, &cast.a.keys).holding(&log.generation_keys(3));
    reads(&log, 9, &applied(&log, 8), &a, 9);
}

#[test]
fn a_log_that_does_not_hold_the_anchor_or_breaks_is_not_opened() {
    let (log, cast) = the_log();
    let a = Reader::member(cast.a_id, &cast.a.keys);
    let foreign = Anchor::Applied { index: 2, hash: [7; 32] };
    let stop = open(&log, 4, &foreign, &a).unwrap_err();
    assert_eq!(stop, OpenStop::Log(FoldStop { at: 2, reason: StopReason::Unanchored }));

    let bytes = log.bytes();
    let gap: Vec<&[u8]> = [&bytes[0], &bytes[2]].iter().map(|b| b.as_slice()).collect();
    let stop = log::open_log(log.vault_id, &gap, &applied(&log, 0), &a).unwrap_err();
    assert!(matches!(stop, OpenStop::Log(FoldStop { at: 1, reason: StopReason::Broken(_) })), "{stop:?}");
}

/// The log of every kind up to `keep` entries, then the invite of a second link with `edit`'s fault in it.
fn with_fault(keep: usize, edit: impl Fn(&mut Entry)) -> (CartLog, Cast) {
    let (log, cast) = the_log();
    let mut bad = log.at(keep);
    let t = ticket(&bad.vault_id, "cart open log faulty invite");
    let change = add_invite(&t, InviteKind::Link, 12);
    let by = Actor::Member(cast.a_id);
    let built = bad.compose("open log fault", Kind::Invite, by, change, Signer::Member(&cast.a), None, &edit);
    bad.append(built);
    (bad, cast)
}

/// §6.5: a slot or a previous secret that fails stops the read at its entry, for the reader whose it is.
#[test]
fn a_slot_or_previous_secret_that_fails_stops_the_read_at_its_entry() {
    let secret = |at, refusal| Err(OpenStop::Secret { at, refusal });
    let own = |log: &CartLog, keys: &MemberKeys, id| {
        open(log, log.built.len(), &Anchor::Own { keys }, &Reader::member(id, keys)).map(drop)
    };

    // B's slot, in the entry after its re-key.
    let (_, cast) = the_log();
    let b_id = cast.b_id;
    let (log, cast) = with_fault(6, |e| {
        e.slots.iter_mut().find(|s| s.label == b_id).expect("B's slot").ciphertext[0] ^= 1;
    });
    assert_eq!(own(&log, &cast.b_next.keys, cast.b_id), secret(6, SecretRefusal::SlotDoesNotOpen));
    // The old key holds no slot there, and passes it: the entry is not its own to open.
    assert_eq!(own(&log, &cast.b.keys, cast.b_id), Ok(()));
    // A's slot opens, and the previous secret, sealed with every slot, does not.
    assert_eq!(own(&log, &cast.a.keys, cast.a_id), secret(6, SecretRefusal::PreviousSecretDoesNotOpen));
}

/// §4.2: a previous secret the walk back reaches, below every slot the reader holds, stops the read at its entry.
#[test]
fn a_previous_secret_the_walk_back_reaches_stops_the_read_at_its_entry() {
    // The fault is in entry 1; B joins at entry 2, so it reaches entry 1's previous secret by walking back only.
    let (mut log, cast) = with_fault(1, |e| e.previous_secret.as_mut().expect("an invite's")[0] ^= 1);
    let t = ticket(&log.vault_id, "cart open log second invite");
    let by = Actor::Member(cast.a_id);
    let change = add_invite(&t, InviteKind::Link, 12);
    log.push("open log second invite", Kind::Invite, by, change, Signer::Member(&cast.a), None);
    let change =
        Change { floor: 12, add_member: Some(keys_of(&cast.b)), removed_invites: vec![t.id], ..Change::default() };
    let by_t = Actor::Invite(t.id);
    log.push("open log join", Kind::Join, by_t, change, Signer::Invite(&t), Some(&cast.b));

    let stop = open(&log, 4, &applied(&log, 3), &Reader::member(cast.b_id, &cast.b.keys)).unwrap_err();
    assert_eq!(stop, OpenStop::Secret { at: 1, refusal: SecretRefusal::PreviousSecretDoesNotOpen });
    // The fold alone opens nothing, so it passes the log.
    State::fold(log.vault_id, &slices(&log.bytes()), &applied(&log, 3)).unwrap();
}

/// Every key set `open_log` hands a device is the one its generation's commitment names.
#[test]
fn the_keys_are_the_log_commitments_own() {
    let (log, cast) = the_log();
    let opened = open(&log, 9, &applied(&log, 8), &Reader::member(cast.a_id, &cast.a.keys)).unwrap();
    for keys in opened.keys() {
        assert_eq!(keys.commit(), &opened.state().commitments()[keys.generation() as usize - 1]);
        assert_eq!(keys.vault_id(), &log.vault_id);
        assert_eq!(*keys, raw::generation_keys(&log.vault_id, keys.generation(), keys.secret()));
    }
}
