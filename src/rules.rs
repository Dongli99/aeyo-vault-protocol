//! §6.4 and §6.7: what a writer decides from the log's state before it composes an entry. Four pure functions: which
//! devices a removal removes, which assistants go with them, whether the writer stops, and whether a rotation is due.

use crate::{
    entry::{Actor, DeviceKind, Entry},
    log::{Party, State},
};

/// §6.4: the devices an attempt removes. `shown` is the state the person was shown when they confirmed, `current` the
/// state the writer now holds, and `chosen` the devices they chose. **An attempt that removes any device also removes
/// every device added after the shown head,** and leaves out a device a newer entry already removed; an attempt that
/// chooses none is not bound by the shown head. Ascending, as the members are and as an entry carries them.
pub fn removal_set(shown: &State, current: &State, chosen: &[[u8; 16]]) -> Vec<[u8; 16]> {
    if chosen.is_empty() {
        return vec![];
    }
    let members = current.members.iter().map(|m| m.id);
    members.filter(|id| chosen.contains(id) || !shown.listed_ids.contains(id)).collect()
}

/// §6.4, §6.9: the assistants that go too when `removing` leave, since no assistant is left without a full device beside
/// it: every one still in `current` where no full device would remain, and none where one does. The screen that asks for
/// the removal lists them. A change that adds a full device, as a recovery's does, keeps them, and does not ask.
pub fn assistants_that_go(current: &State, removing: &[[u8; 16]]) -> Vec<[u8; 16]> {
    let stays = || current.members.iter().filter(|m| !removing.contains(&m.id));
    if stays().any(|m| m.kind == DeviceKind::Full) {
        return vec![];
    }
    stays().map(|m| m.id).collect()
}

/// §6.4: whether the writer stops on a new entry. **A member writer that a newer entry removed stops; an entry the
/// code writes does not,** since its authority is the code's.
pub fn writer_stops(current: &State, writer: &Party) -> bool {
    match writer {
        Party::Device(id) => !current.members.iter().any(|m| m.id == *id),
        Party::Code => false,
    }
}

/// §6.7 step 5: whether a member that applies `head` owes the log a rotation: the head's device actor is among its own
/// removed devices. Only a change removes a device, so the head's kind needs no test. The caller passes the head only
/// while no change follows it.
pub fn rotation_due(head: &Entry) -> bool {
    match head.head.actor {
        Actor::Device(id) => head.head.removed.contains(&id),
        Actor::Code => false,
    }
}
