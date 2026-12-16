//! §6.1, §7.3, §7.6 and §7.7: what a writer of a cart vault decides from the log's state before it composes an entry,
//! and what the relay's mark names. Six pure functions: which memberships a removal removes, whether the writer stops,
//! whether a rotation is due, which invites have expired, whether the log lists the key the account derives now, and the
//! anchor a crossing vault's mark carries. The procedures that use them are their caller's.

use crate::{
    cart::{
        entry::{Entry, InviteKind, Kind},
        keys::{AccountRoot, JoinValue, MemberKeys},
        log::State,
    },
    envelope::hash,
};

/// §7.6, §9.2: what the log lists for a membership, against the roots its account holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Listed {
    /// The log lists the key the current root derives: the member signs with it.
    Current(MemberKeys),
    /// The log lists a key an older root derives: the member owes one re-key, signed by `listed`, naming `current`.
    Owed { listed: MemberKeys, current: MemberKeys },
    /// No root the account holds derives the listed key: another device's root entry is not yet applied here, or the
    /// seat is no longer this account's.
    Unknown,
}

/// §7.6: the key `state` lists for `member`, matched against what `join` derives under each of `roots`, oldest first,
/// the last current. `None` when the log never listed the membership.
pub fn listed(state: &State, member: &[u8; 16], join: &JoinValue, roots: &[AccountRoot]) -> Option<Listed> {
    let signing = state.membership(member)?.key().signing;
    let current = MemberKeys::derive(join, roots.last()?);
    if *current.signing_public() == signing {
        return Some(Listed::Current(current));
    }
    let mut older = roots.iter().rev().skip(1).map(|r| MemberKeys::derive(join, r));
    Some(match older.find(|k| *k.signing_public() == signing) {
        Some(listed) => Listed::Owed { listed, current },
        None => Listed::Unknown,
    })
}

/// §7.7: the memberships an attempt removes, ascending, as an entry carries them. `chosen` are those the person chose,
/// and the attempt removes the ones still seated in `current`, never its own `writer`. So an attempt written again after
/// a `409` removes only whom the person chose: a membership that joined meanwhile stays.
pub fn removal_set(current: &State, writer: &[u8; 16], chosen: &[[u8; 16]]) -> Vec<[u8; 16]> {
    let members = current.members().map(|m| *m.id());
    members.filter(|id| id != writer && chosen.contains(id)).collect()
}

/// §7.7: whether the writer stops: its membership is no longer seated in `current`.
pub fn writer_stops(current: &State, writer: &[u8; 16]) -> bool {
    !current.members().any(|m| m.id() == writer)
}

/// §7.7, `SPEC.md` §6.7 step 5: whether a member that applies `head` owes the log a rotation before it seals anything
/// new: the head is a leave, whose writer drew the generation it starts. The erase starts none. The caller passes the
/// head only while no entry follows it, since every other entry settles it.
pub fn rotation_due(head: &Entry) -> bool {
    head.head.kind == Kind::Leave && !head.is_erase()
}

/// §6.1, *Expiry*: the seated invites a member drops, by a rotate, before it seals anything new, ascending. `now` is the
/// member's attested time in milliseconds.
pub fn expired_invites(state: &State, now: u64) -> Vec<[u8; 16]> {
    state.seated_invites().filter(|i| now >= i.not_after).map(|i| i.id).collect()
}

/// §7.3: the anchor the relay's mark carries for a crossing vault, by its index and its entry's hash: the first entry
/// that adds a crossover invite, or the genesis when none does (a vault with no other member). `None` for a log that is
/// empty or whose first entry is no genesis. `entries` are the log's full entries from index 0; it reads them only as far
/// as the anchor.
pub fn crossover_anchor(entries: &[&[u8]]) -> Option<(u64, [u8; 32])> {
    let genesis = entries.first().filter(|b| Entry::parse(b).is_ok_and(|e| e.head.kind == Kind::Genesis))?;
    let crossover = |b: &&[u8]| {
        Entry::parse(b).ok().and_then(|e| e.head.added_invite).is_some_and(|i| i.kind == InviteKind::Crossover)
    };
    Some(match entries.iter().position(crossover) {
        Some(at) => (at as u64, hash(entries[at])),
        None => (0, hash(genesis)),
    })
}
