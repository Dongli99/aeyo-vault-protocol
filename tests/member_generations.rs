//! Audit F-8 (2026-11-18), SPEC §10.2: a batch is accepted only if its signature verifies under the P-256 key the log
//! lists for `d`, **a member in that generation**. The state records, for each listed device, the generation its adding
//! entry started and the generation its removal started, and `member_key_in` reads both edges.

mod common;

use common::vecgen_log::world;

/// The `world`'s chain: genesis adds A (generation 1); A adds B (2); B adds C (3); C removes A (4); the code adds D and
/// removes C (5); B erases.
#[test]
fn a_device_was_a_member_from_the_generation_its_add_started_to_the_one_before_its_removal_started() {
    let w = world();
    let st = w.chain.states.last().unwrap();
    let key = |d: &common::vecgen_log::Dev, g: u32| st.member_key_in(&d.id, g).copied();
    // A: added by genesis (1), removed by the entry that starts generation 4.
    assert_eq!(key(&w.a, 0), None, "before generation 1 nothing was a member");
    assert_eq!(key(&w.a, 1), Some(w.a.p256));
    assert_eq!(key(&w.a, 3), Some(w.a.p256), "a removed device's last generation: a late batch still applies");
    assert_eq!(key(&w.a, 4), None, "the generation its removal started: refused");
    assert_eq!(key(&w.a, 5), None);
    // B: added at generation 2, never removed.
    assert_eq!(key(&w.b, 1), None, "before its add: refused");
    assert_eq!(key(&w.b, 2), Some(w.b.p256));
    assert_eq!(key(&w.b, 5), Some(w.b.p256));
    // C: added at 3, removed by the entry that starts generation 5.
    assert_eq!(key(&w.c, 2), None);
    assert_eq!(key(&w.c, 3), Some(w.c.p256));
    assert_eq!(key(&w.c, 4), Some(w.c.p256));
    assert_eq!(key(&w.c, 5), None);
    // D: added at 5.
    assert_eq!(key(&w.d, 4), None);
    assert_eq!(key(&w.d, 5), Some(w.d.p256));
    // A device the log never listed.
    assert_eq!(key(&w.x, 1), None);
    assert_eq!(key(&w.x, 5), None);
}

#[test]
fn the_read_follows_the_log_as_it_grows() {
    let w = world();
    // After the entry that removed A (four entries), A's removal is recorded; before it, A was still a member.
    let before = &w.chain.states[3];
    let after = &w.chain.states[4];
    assert_eq!(before.member_key_in(&w.a.id, 3), Some(&w.a.p256));
    assert_eq!(after.member_key_in(&w.a.id, 3), Some(&w.a.p256));
    assert_eq!(before.member_key_in(&w.a.id, 4), Some(&w.a.p256), "no removal was in the log yet");
    assert_eq!(after.member_key_in(&w.a.id, 4), None);
}
