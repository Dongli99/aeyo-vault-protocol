//! Runs every `vectors/cart-log*.json` through the library, reading the vectors as data, as a second implementation
//! would; then what no vector can hold.

mod common;

use aeyo_vault::{
    cart::{
        entry::{Actor, Entry, Kind},
        ids,
        keys::{InviteKeys, InviteSecret, JoinValue, MemberKeys},
        log::{self, Anchor, Broken, FoldStop, Forbidden, Invalid, Outcome, Reject, Standing, State, StopReason},
        rules,
        slot::Reader,
        writer::{self, Plan},
    },
    vectors::cart as raw,
};
use common::{
    Script, cart_outcome_json, cart_reject_json, cart_state_json, hex, load, s, unhex, unhex_n,
    vecgen::seed,
    vecgen_cart_envelope::{Member, account_root},
    vecgen_cart_log::{CartLog, Change, Signer, add_invite, keys_of, the_log, ticket},
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn vectors(file: &str, kind: &str) -> Vec<Value> {
    let f = load(file);
    assert_eq!(f["kind"], kind, "{file}");
    assert!(f["about"].as_str().is_some_and(|a| !a.is_empty()));
    let v = f["vectors"].as_array().unwrap().clone();
    assert!(!v.is_empty());
    v
}

fn hexes(v: &Value) -> Vec<Vec<u8>> {
    v.as_array().unwrap().iter().map(|e| unhex(e.as_str().unwrap())).collect()
}

fn ids_of(v: &Value) -> Vec<[u8; 16]> {
    v.as_array().unwrap().iter().map(|i| unhex_n(i.as_str().unwrap())).collect()
}

fn actor_of(v: &Value) -> Actor {
    match v.get("membership") {
        Some(id) => Actor::Member(unhex_n(id.as_str().unwrap())),
        None => Actor::Invite(unhex_n(s(v, "invite"))),
    }
}

fn kind_of(code: u64) -> Kind {
    [Kind::Genesis, Kind::Invite, Kind::Join, Kind::Rotate, Kind::Leave, Kind::Remove, Kind::Rekey]
        .into_iter()
        .find(|k| u64::from(k.code()) == code)
        .expect("a kind")
}

/// The logs of `cart-log.json`, by name.
fn logs() -> BTreeMap<String, ([u8; 16], Vec<Vec<u8>>)> {
    vectors("cart-log.json", "cart-log")
        .iter()
        .filter(|v| v["op"] == "log")
        .map(|v| (s(v, "name").to_string(), (unhex_n(s(v, "vault_id")), hexes(&v["entries"]))))
        .collect()
}

/// The state of a named log after `applied` entries, by a member's fold.
fn state_of(logs: &BTreeMap<String, ([u8; 16], Vec<Vec<u8>>)>, name: &str, applied: u64) -> State {
    let (vault_id, entries) = &logs[name];
    let entries: Vec<&[u8]> = entries[..applied as usize].iter().map(Vec::as_slice).collect();
    raw::fold_unanchored(*vault_id, &entries).unwrap()
}

#[test]
fn the_log_as_state_and_the_drop_rules() {
    let logs = logs();
    for v in vectors("cart-log.json", "cart-log") {
        let name = s(&v, "name");
        match s(&v, "op") {
            "log" => {
                for state in v["states"].as_array().unwrap() {
                    let got = state_of(&logs, name, state["applied"].as_u64().unwrap());
                    assert_eq!(cart_state_json(&got), state["state"], "{name}");
                }
                // The founder's own genesis, its last applied entry, anchors the whole log.
                let (vault_id, entries) = &logs[name];
                let genesis = Anchor::Applied { index: 0, hash: Entry::parse(&entries[0]).unwrap().hash() };
                let entries: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
                let folded = State::fold(*vault_id, &entries, &genesis).unwrap();
                assert_eq!(folded, state_of(&logs, name, entries.len() as u64), "{name}");
            }
            "drops" => {
                let state = state_of(&logs, s(&v, "log"), v["applied"].as_u64().unwrap());
                let got = state.drops(
                    kind_of(v["kind"].as_u64().unwrap()),
                    actor_of(&v["actor"]),
                    &ids_of(&v["removed_members"]),
                );
                let want = v["drops"].is_array().then(|| ids_of(&v["drops"]));
                assert_eq!(got, want, "{name}");
            }
            "member_key" => {
                let state = state_of(&logs, s(&v, "log"), v["applied"].as_u64().unwrap());
                let generation = u32::try_from(v["generation"].as_u64().unwrap()).unwrap();
                let got = state.member_key_in(&unhex_n(s(&v, "membership")), generation).map(|k| hex(k));
                assert_eq!(got.as_deref(), v["key"].as_str(), "{name}");
            }
            "standing" => {
                let state = state_of(&logs, s(&v, "log"), v["applied"].as_u64().unwrap());
                let got = match state.invite_standing(&unhex_n(s(&v, "invite")), v["now"].as_u64().unwrap()) {
                    Some(Standing::Live) => "live",
                    Some(Standing::Used) => "used",
                    Some(Standing::Dropped) => "dropped",
                    Some(Standing::Expired) => "expired",
                    None => "never listed",
                };
                assert_eq!(got, s(&v, "standing"), "{name}");
            }
            other => panic!("unknown op {other}"),
        }
    }
}

#[test]
fn the_services_verdict() {
    let logs = logs();
    for v in vectors("cart-log-service.json", "cart-log-service") {
        let name = s(&v, "name");
        let state = v["log"].as_str().map(|log| state_of(&logs, log, v["applied"].as_u64().unwrap()));
        let got = log::service_verdict(
            state.as_ref(),
            &unhex(s(&v, "entry")),
            &actor_of(&v["party"]),
            v["now"].as_u64().unwrap(),
            v["arrival"].as_u64().unwrap(),
        );
        let got = match got {
            Ok(_) => json!("append"),
            Err(r) => cart_reject_json(&r),
        };
        assert_eq!(got, v["verdict"], "{name}");
    }
}

fn member_keys_of(keys: &Value) -> MemberKeys {
    let j = JoinValue::restore(&unhex_n(s(keys, "j")));
    let root = aeyo_vault::vectors::cart::account_root_from(&unhex_n(s(keys, "account_root")), &[0; 32]);
    MemberKeys::derive(&j, &root)
}

fn reader_of(v: &Value) -> Reader {
    if let Some(m) = v.get("member") {
        return Reader::member(unhex_n(s(m, "membership_id")), &member_keys_of(&m["keys"]));
    }
    let i = &v["invite"];
    Reader::invite(&unhex_n(s(i, "vault_id")), &InviteKeys::derive(&InviteSecret::restore(&unhex_n(s(i, "s")))))
}

#[test]
fn a_members_verdict_and_a_removed_members_check() {
    let logs = logs();
    for v in vectors("cart-log-member.json", "cart-log-member") {
        let name = s(&v, "name");
        let state = state_of(&logs, s(&v, "log"), v["applied"].as_u64().unwrap());
        let bytes = unhex(s(&v, "entry"));
        match s(&v, "op") {
            "verdict" => {
                let got = log::member_verdict(&state, &bytes, &reader_of(&v["reader"]));
                assert_eq!(cart_outcome_json(&got), v["outcome"], "{name}");
            }
            "check_removal" => {
                let got = match log::check_removal(&state, &bytes, &unhex_n(s(&v, "own_id"))) {
                    Ok(()) => "ok".to_string(),
                    Err(log::RemovalRefusal::NotRemoved) => "NotRemoved".to_string(),
                    Err(log::RemovalRefusal::Unknown) => "Unknown".to_string(),
                    Err(log::RemovalRefusal::Rejected(r)) => format!("{} {}", r.status(), r.reason()),
                };
                assert_eq!(got, s(&v, "result"), "{name}");
            }
            other => panic!("unknown op {other}"),
        }
    }
}

#[test]
fn a_log_is_folded_only_from_its_anchor() {
    for v in vectors("cart-log-anchor.json", "cart-log-anchor") {
        let name = s(&v, "name");
        let a = &v["anchor"];
        let hash = || -> [u8; 32] { unhex_n(s(a, "hash")) };
        let index = a["index"].as_u64();
        let keys = a["s"].as_str().map(|secret| InviteKeys::derive(&InviteSecret::restore(&unhex_n(secret))));
        let member = a.get("keys").map(member_keys_of);
        let anchor = match s(a, "kind") {
            "own" => Anchor::Own { keys: member.as_ref().unwrap() },
            "applied" => Anchor::Applied { index: index.unwrap(), hash: hash() },
            "invite" => Anchor::Invite { index: index.unwrap(), hash: hash(), keys: keys.as_ref().unwrap() },
            "mark" => Anchor::Mark { index: index.unwrap(), hash: hash(), keys: keys.as_ref().unwrap() },
            other => panic!("unknown anchor {other}"),
        };
        let bytes = hexes(&v["entries"]);
        let entries: Vec<&[u8]> = bytes.iter().map(Vec::as_slice).collect();
        let got = match State::fold(unhex_n(s(&v, "vault_id")), &entries, &anchor) {
            Ok(state) => json!({ "entries": state.entries(), "head_hash": hex(state.head_hash()) }),
            Err(FoldStop { at, reason }) => {
                let (reason, broken) = match reason {
                    StopReason::Unknown => ("Unknown", Value::Null),
                    StopReason::Unanchored => ("Unanchored", Value::Null),
                    StopReason::Broken(r) => ("Broken", cart_reject_json(&r)),
                };
                json!({ "stop": { "at": at, "reason": reason, "broken": broken } })
            }
        };
        assert_eq!(got, v["result"], "{name}");
    }
}

// ---- what no vector can hold --------------------------------------------------------------------------------------

/// §6.5: a service that ignores counts cannot admit more. A second join on a one-use invite, stored: the fold stops at
/// it, and a member's verdict on it is broken.
#[test]
fn a_second_join_on_a_one_use_invite_breaks_the_log() {
    let (main, cast) = the_log();
    let t = &cast.invite_link;
    let d = Member::new("cart log account D", JoinValue::for_invite(&account_root("cart log account D"), &t.id));
    let change = Change { floor: 5, add_member: Some(keys_of(&d)), removed_invites: vec![t.id], ..Change::default() };
    let second = main.at(3).compose(
        "a second join",
        Kind::Join,
        Actor::Invite(t.id),
        change,
        Signer::Invite(t),
        Some(&d),
        &|_| {},
    );
    let mut bytes = main.bytes()[..3].to_vec();
    bytes.push(second.entry.encode());
    let entries: Vec<&[u8]> = bytes.iter().map(Vec::as_slice).collect();
    let anchor = Anchor::Applied { index: 2, hash: main.built[2].entry.hash() };
    let stopped = State::fold(main.vault_id, &entries, &anchor).unwrap_err();
    let state = State::fold(main.vault_id, &entries[..3], &anchor).unwrap();
    let verdict = log::member_verdict(&state, &bytes[3], &Reader::member(cast.a_id, &cast.a.keys));
    println!("fold: {stopped:?}\nmember: {verdict:?}");
    let used = Reject::Forbidden(Forbidden::InviteUsed);
    assert_eq!(stopped, FoldStop { at: 3, reason: StopReason::Broken(used) });
    assert_eq!(verdict, Outcome::Broken(Broken::Rejected(used)));
}

/// A founder and 81 invites, which no service would seat: members accept it, the cap being the service's.
fn overfull() -> (CartLog, Member, Vec<[u8; 16]>) {
    let a = Member::new("cart log account A", JoinValue::for_share(&account_root("cart log account A"), &seed("over")));
    let vault_id = ids::vault_id(a.keys.signing_public());
    let by_a = Actor::Member(ids::member_id(&vault_id, a.keys.signing_public()));
    let mut log = CartLog::new(vault_id);
    let change = Change { add_member: Some(keys_of(&a)), ..Change::default() };
    log.push("over genesis", Kind::Genesis, by_a, change, Signer::Member(&a), None);
    let mut invites = vec![];
    for i in 0..81 {
        let t = ticket(&vault_id, &format!("over invite {i}"));
        let change = add_invite(&t, aeyo_vault::cart::entry::InviteKind::Link, 1);
        log.push(&format!("over invite entry {i}"), Kind::Invite, by_a, change, Signer::Member(&a), None);
        invites.push(t.id);
    }
    (log, a, invites)
}

/// §10.1: 4,096 bytes. An entry over it needs more than 32 seats before it, so only a log no service would grow can
/// show the check: a rotate removing 50 invites and leaving 32 seats.
#[test]
fn an_entry_over_4096_bytes_is_refused_by_the_service_alone() {
    let (log, a, invites) = overfull();
    let by_a = Actor::Member(ids::member_id(&log.vault_id, a.keys.signing_public()));
    let mut gone = invites[..50].to_vec();
    gone.sort();
    let change = Change { removed_invites: gone.clone(), ..Change::default() };
    let entry = log.compose("over rotate", Kind::Rotate, by_a, change, Signer::Member(&a), None, &|_| {}).entry;
    let bytes = entry.encode();
    assert!(bytes.len() > log::MAX_ENTRY_LEN, "{}", bytes.len());

    let entries = log.bytes();
    let entries: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
    let state = raw::fold_unanchored(log.vault_id, &entries).unwrap();
    assert_eq!(state.seats_after(&entry).len(), 32);
    let now = common::vecgen_cart_state::NOW;
    assert_eq!(log::service_verdict(Some(&state), &bytes, &by_a, now, 100), Err(Reject::Invalid(Invalid::TooLarge)));
    let reader = Reader::member(*state.founding().unwrap().id(), &a.keys);
    assert!(matches!(log::member_verdict(&state, &bytes, &reader), Outcome::Apply { .. }));

    // The writer holds the same cap.
    let generation = log.generation_keys(state.generation());
    let plan = Plan::Rotate { actor: &a.keys, generation: &generation, invites: &gone };
    let mut draws = Script::new((0..=32).map(|i| common::vecgen::stream(&format!("over writer {i}"), 32)));
    let refused = writer::write(Some(&state), &plan, &mut draws).unwrap_err();
    assert_eq!(refused, writer::Refusal::Service(Reject::Invalid(Invalid::TooLarge)));
}

/// An entry at the last generation has no next one: only the erase can follow.
#[test]
fn an_entry_at_the_last_generation_has_no_next_one() {
    let (main, cast) = the_log();
    let now = common::vecgen_cart_state::NOW;
    let at_the_last = |applied: usize, edit: Entry, signer: &Member| {
        let entries = main.bytes();
        let entries: Vec<&[u8]> = entries[..applied].iter().map(Vec::as_slice).collect();
        let state = raw::with_generation(raw::fold_unanchored(main.vault_id, &entries).unwrap(), u32::MAX);
        let mut entry = edit;
        entry.head.generation = u32::MAX;
        raw::sign_member(&mut entry, &signer.keys);
        let party = entry.head.actor;
        log::service_verdict(Some(&state), &entry.encode(), &party, now, 100).map(drop)
    };
    let rotate = main.at(3).compose(
        "a rotate",
        Kind::Rotate,
        Actor::Member(cast.a_id),
        Change::default(),
        Signer::Member(&cast.a),
        None,
        &|_| {},
    );
    assert_eq!(at_the_last(3, rotate.entry, &cast.a), Err(Reject::Invalid(Invalid::GenerationExhausted)));
    assert_eq!(at_the_last(11, main.built[11].entry.clone(), &cast.a), Ok(()));
}

/// §6.1, §7.7: the four rules, over the logs of `cart-log.json`.
#[test]
fn the_rules_a_writer_decides_by() {
    let logs = logs();
    for v in vectors("cart-rules.json", "cart-rules") {
        let name = s(&v, "name");
        let state = || state_of(&logs, s(&v, "log"), v["applied"].as_u64().unwrap());
        match s(&v, "op") {
            "removal_set" => {
                let got = rules::removal_set(&state(), &unhex_n(s(&v, "writer")), &ids_of(&v["chosen"]));
                assert_eq!(got, ids_of(&v["result"]), "{name}");
            }
            "writer_stops" => {
                let got = rules::writer_stops(&state(), &unhex_n(s(&v, "writer")));
                assert_eq!(got, v["result"].as_bool().unwrap(), "{name}");
            }
            "rotation_due" => {
                let got = rules::rotation_due(&Entry::parse(&unhex(s(&v, "entry"))).unwrap());
                assert_eq!(got, v["result"].as_bool().unwrap(), "{name}");
            }
            "expired_invites" => {
                let got = rules::expired_invites(&state(), v["now"].as_u64().unwrap());
                assert_eq!(got, ids_of(&v["result"]), "{name}");
            }
            other => panic!("{name}: op {other}"),
        }
    }
}
