//! §6.1 and §7.7: what a writer of a cart vault decides from the log's state before it composes an entry. Four pure
//! functions: which memberships a removal removes, whether the writer stops, whether a rotation is due, and which
//! invites have expired. The procedures that use them are their caller's.

use crate::cart::{entry::Entry, entry::Kind, log::State};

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
