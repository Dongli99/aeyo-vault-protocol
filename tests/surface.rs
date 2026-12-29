//! The crate's public surface with the `vectors` feature off: a crate that depends on `aeyo-vault` as a build that ships
//! does, and tries each thing the feature is there to keep out. Each case is a snippet that must fail to compile for
//! the reason named; one more must compile, so a fixture that cannot build at all cannot pass for a closed door.

use std::{path::PathBuf, process::Command};

/// What a caller of the shipped crate can do: everything a device needs, and none of the test tools.
const CONTROL: &str = r#"
use aeyo_vault::{
    cart::{
        self,
        keys::{InviteKeys, InviteSecret, JoinValue, MemberKeys},
        link::Link,
        wire as cart_wire,
    },
    derive::GenerationKeys,
    envelope::{self, Batch, Header},
    ids,
    log::{self, Anchor, Party, State},
    pairing::{self, NewDevice, Offer},
    recovery::Code,
    request, wire,
    slot::Reader,
    writer::{self, Added, Plan},
};
use rand_core::CryptoRng;

pub fn everything_a_device_does(
    rng: &mut impl CryptoRng,
    p256: &[u8; 65],
    keys: &GenerationKeys,
    cart_keys: &cart::derive::GenerationKeys,
) {
    let code = Code::generate(rng);
    let derived = code.derive();
    let me = NewDevice::generate(p256, rng).unwrap();
    let offer = Offer::draw(rng);
    let _qr = pairing::encode_qr(&me, &offer, "phone");
    let state = State::new_vault(&derived);
    let plan = Plan::genesis(&derived, Added::own(&me, b"phone"));
    let _draft = writer::write(&state, &plan, rng);
    let _joined = pairing::join(&[], &[], &me);
    let _fold = State::fold([0; 16], &[], &Anchor::Code(&derived));
    let opened = log::open_log([0; 16], &[], &Anchor::Code(&derived), &Reader::code(&derived));
    let _genesis = log::genesis_verdict(&[], &Party::Code, &|_| false);
    let _header = Header::parse(&[], &[0; 16]);
    let _signed = request::sign_code(&derived, "GET", "/v1/time", &[0; 16], b"");
    let _headers = request::HEADERS;
    let _device = request::device_auth([0; 16], &[1; 64]);
    let _text = pairing::qr_text(&me, &offer, "phone").map(|text| pairing::parse_qr_text(&text));
    let _check = pairing::check(offer.secret(), &[]).to_string();
    let _restored = Offer::restore(offer.secret());
    let _ids = (me.id(), me.mailbox(), ids::vault_id(derived.r_public()));
    let _page = wire::parse_page(&[]);
    let _verdict = log::member_verdict(&state, &[], &Reader::device(&me));
    let batch = Batch { vault_id: [0; 16], d: [0; 16], n: 1, prev: [0; 32], payload: b"" };
    let _sealed = envelope::seal_batch(&batch, keys, &[0; 64], rng);

    // Format 2: what a device does with a cart vault's keys, its requests and its link.
    let open = opened.unwrap();
    let _change = Plan::change(Party::Code, &open);
    let _assistants = cart::keys::assistant_roots(&open, &[]);
    let root = cart::keys::account_roots(&open, &[]).pop().unwrap();
    let _root_entries = (cart::keys::root_generation(&[]), cart::keys::root_generations(&[]));
    let j = JoinValue::for_share(&root, &[0; 16]);
    let _join = (JoinValue::for_invite(&root, &[0; 16]), JoinValue::for_relay(&root, "0f8a3c5e-1b2d-4e6f-9a0b-c1d2e3f40516"), j.as_bytes());
    let member = MemberKeys::derive(&j, &root);
    let vault = cart::ids::vault_id(member.signing_public());
    let id = cart::ids::member_id(&vault, member.signing_public());
    let secret = InviteSecret::draw(rng);
    let invite = InviteKeys::derive(&secret);
    let _invite = (cart::ids::invite_id(&vault, invite.signing_public()), invite.hpke_public(), member.hpke_public());
    let _lane = (cart::keys::draw_lane(None, rng), cart::ids::lane_tag(&vault, &[0; 16], 1));
    let assistants = cart::keys::AssistantKeys::derive(&j, &cart::keys::AssistantRoot::restore(&[0; 32]));
    let _theirs = (cart::ids::assistants_id(&vault, &id), assistants.signing_public(), assistants.hpke_public());
    let auth = cart::request::sign_member(&member, id, "GET", "/v2/carts", &vault, b"").unwrap();
    let _invited = cart::request::sign_invite(&invite, "GET", "/v2/carts", &vault, b"");
    let _parsed = cart::request::Auth::parse(&auth.encode());
    let _checked = cart::request::verify(&auth, "GET", "/v2/carts", &vault, b"", member.signing_public());
    let _text = Link::new(&[], &secret, [0; 3], "Groceries", "Ada").map(|link| {
        let _held = (link.vault_id(), link.secret(), link.anchor_index(), link.anchor_hash(), link.colour());
        (link.cart_name().len(), link.inviter_name().len(), link.text().map(|text| Link::parse_text(&text)))
    });
    let _bytes = Link::parse(&[]);
    let _lookup = (cart_wire::encode_lookup(&[]), cart_wire::parse_lookup(&[]));

    // Format 2's envelope and log bytes: what a device reads and writes, under keys it was given.
    let generation: &cart::derive::GenerationKeys = cart_keys;
    let snapshot = cart::snapshot::Snapshot { part: 1, parts: 2, coverage: None };
    let batch = cart::envelope::Batch {
        vault_id: vault,
        membership_id: id,
        lane: [0; 16],
        n: 1,
        prev: [0; 32],
        payload: b"",
        snapshot: Some(&snapshot),
    };
    let _sealed = cart::envelope::seal_batch(&batch, generation, &member, rng);
    let lookup = cart::envelope::Lookup::Unreachable;
    let _opened = cart::envelope::open_batch(&[], &vault, |_| lookup, |_| None);
    let parsed = cart::entry::Entry::parse(&[]).map(|e| {
        let _checked = (e.verify_signature(member.signing_public()), e.verify_proof(), e.hash(), e.signed_message());
        (e.encode(), e.new_generation(), e.is_erase())
    });
    let _founder = (parsed, cart::request::genesis_signer(&[]));
    let _reader = (cart::slot::Reader::member(id, &member), cart::slot::Reader::invite(&vault, &invite));
    // Its log: folded only from an anchor, and the two verdicts.
    let anchor = cart::log::Anchor::Invite { index: 1, hash: [0; 32], keys: &invite };
    if let Ok(state) = cart::log::State::fold(vault, &[], &anchor) {
        let _appended = cart::log::service_verdict(Some(&state), &[], &cart::entry::Actor::Member(id), 0, 0);
        let _applied = cart::log::member_verdict(&state, &[], &cart::slot::Reader::member(id, &member));
        let _removed = cart::log::check_removal(&state, &[], &id);
        let _asked = (state.member_key_in(&id, 1), state.invite_standing(&id, 0), state.founding());
    }
    for anchor in [
        cart::log::Anchor::Applied { index: 0, hash: [0; 32] },
        cart::log::Anchor::Own { keys: &member },
        cart::log::Anchor::Mark { index: 1, hash: [0; 32], keys: &invite },
    ] {
        let _folded = cart::log::State::fold(vault, &[], &anchor);
    }
}

/// Format 2's writer, the opened log, the rules and the link: what a device writes and what it reads.
pub fn what_a_device_writes_and_reads(
    rng: &mut impl CryptoRng,
    state: &cart::log::State,
    member: &MemberKeys,
    successor: &MemberKeys,
    invite: &InviteKeys,
    s: &InviteSecret,
    generation: &cart::derive::GenerationKeys,
    entries: &[&[u8]],
    roots: &[cart::keys::AccountRoot],
    id: [u8; 16],
) {
    use cart::{
        entry::InviteKind,
        rules,
        writer::{self, Plan, Refusal, Written},
    };
    let invited = Plan::Invite {
        actor: member,
        generation,
        secret: s,
        kind: InviteKind::Link,
        not_after: cart::log::LINK_LIFETIME_MS,
        uses: 1,
        floor: 0,
        snapshot: [0; 32],
    };
    let plans = [
        invited,
        Plan::Join { invite, member, generation, yes: false },
        Plan::Rotate { actor: member, generation, invites: &rules::expired_invites(state, 0) },
        Plan::Leave { actor: member, generation },
        Plan::Remove { actor: member, generation, members: &rules::removal_set(state, &id, &[id]) },
        Plan::Rekey { actor: member, successor, generation },
    ];
    let _genesis: Result<Written, Refusal> = writer::write(None, &Plan::Genesis { founder: member, yes: false }, rng);
    for plan in &plans {
        if let Ok(written) = writer::write(Some(state), plan, rng) {
            let _held = (written.bytes(), written.state(), written.keys(), rules::rotation_due(written.entry()));
            let _link = cart::link::Link::new(written.bytes(), s, [0; 3], "Groceries", "Ada");
        }
    }
    let _stops = rules::writer_stops(state, &id);
    let _listed: Option<rules::Listed> = rules::listed(state, &id, &cart::keys::JoinValue::restore(&[0; 32]), roots);
    let reader = cart::slot::Reader::member(id, member);
    let anchor = cart::log::Anchor::Own { keys: member };
    let opened: Result<cart::log::OpenLog, cart::log::OpenStop> =
        cart::log::open_log(*state.vault_id(), entries, &anchor, &reader);
    if let Ok(log) = opened {
        let _read = (log.state(), log.keys());
    }
}
"#;

/// A refusal is the compiler saying a name is private or not there; a snippet that fails for another reason (a type it
/// could not infer) is no evidence of a closed door.
const REFUSALS: &[&str] =
    &["E0603", "E0624", "E0616", "E0451", "E0599", "E0432", "E0433", "E0425", "E0423", "E0446", "E0364", "E0365"];

/// Each: a snippet, and a phrase the compiler's refusal must contain.
const CLOSED: &[(&str, &str, &str)] = &[
    ("the vectors module", "pub fn f() { let _ = aeyo_vault::vectors::empty_state([0; 16]); }", "vectors"),
    ("writer::compose", "pub fn f() { let _ = aeyo_vault::writer::compose; }", "compose"),
    ("Draft::into_entry", "pub fn f(d: aeyo_vault::writer::Draft<'_>) { let _ = d.into_entry(); }", "into_entry"),
    (
        "the unanchored fold",
        "pub fn f() { let _ = aeyo_vault::log::State::fold_unanchored([0; 16], &[]); }",
        "fold_unanchored",
    ),
    (
        "State::apply",
        "pub fn f(s: &aeyo_vault::log::State, e: &aeyo_vault::entry::Entry) { let _ = s.apply(e, &[]); }",
        "apply",
    ),
    ("State::new", "pub fn f() { let _ = aeyo_vault::log::State::new([0; 16]); }", "new"),
    ("a State's fields", "pub fn f(s: &aeyo_vault::log::State) -> usize { s.members.len() }", "members"),
    (
        "the cart's generation derivation",
        "pub fn f() { let _ = aeyo_vault::cart::derive::GenerationKeys::derive; }",
        "derive",
    ),
    ("the cart's object key", "pub fn f() { let _ = aeyo_vault::cart::derive::object_key; }", "object_key"),
    (
        "the cart's previous secret key",
        "pub fn f() { let _ = aeyo_vault::cart::derive::previous_secret_key; }",
        "previous_secret_key",
    ),
    ("the cart's slot info", "pub fn f() { let _ = aeyo_vault::cart::derive::slot_info; }", "slot_info"),
    (
        "a cart GenerationKeys's fields",
        "pub fn f(k: &aeyo_vault::cart::derive::GenerationKeys) -> [u8; 32] { k.log_root }",
        "log_root",
    ),
    (
        "a MemberKeys's secrets",
        "pub fn f(k: &aeyo_vault::cart::keys::MemberKeys) -> [u8; 32] { k.0.sign_seed }",
        "private",
    ),
    (
        "an InviteKeys's secrets",
        "pub fn f(k: &aeyo_vault::cart::keys::InviteKeys) -> [u8; 32] { k.0.hpke_secret }",
        "private",
    ),
    (
        "an AccountRoot from fields",
        "pub fn f(a: aeyo_vault::cart::keys::AssistantRoot) { let _ = aeyo_vault::cart::keys::AccountRoot { root: [0; 32], assistants: a, upper: true }; }",
        "private",
    ),
    ("the cart's test tools", "pub fn f() { let _ = aeyo_vault::vectors::cart::member_secrets; }", "vectors"),
    ("the cart's slot sealer", "pub fn f() { let _ = aeyo_vault::cart::slot::seal_slots; }", "seal_slots"),
    (
        "the cart's previous secret sealer",
        "pub fn f() { let _ = aeyo_vault::cart::slot::seal_previous_secret; }",
        "seal_previous_secret",
    ),
    (
        "the cart's entry secrets opener",
        "pub fn f() { let _ = aeyo_vault::cart::slot::open_entry_secrets; }",
        "open_entry_secrets",
    ),
    (
        "the cart's slot recipient",
        "pub fn f() { let _: Option<aeyo_vault::cart::slot::Recipient> = None; }",
        "Recipient",
    ),
    ("signing a cart entry", "pub fn f() { let _ = aeyo_vault::cart::entry::Entry::sign_member; }", "sign_member"),
    (
        "signing a cart entry as an invite",
        "pub fn f() { let _ = aeyo_vault::cart::entry::Entry::sign_invite; }",
        "sign_invite",
    ),
    ("proving a cart entry", "pub fn f() { let _ = aeyo_vault::cart::entry::Entry::prove; }", "prove"),
    (
        "a cart Reader's HPKE secret field",
        "pub fn f(r: &aeyo_vault::cart::slot::Reader) -> [u8; 32] { r.hpke_secret }",
        "hpke_secret",
    ),
    (
        "a cart EntrySecrets' keys field",
        "pub fn f(s: &aeyo_vault::cart::slot::EntrySecrets) { let _ = &s.new_keys; }",
        "new_keys",
    ),
    (
        "the cart's unanchored fold",
        "pub fn f() { let _ = aeyo_vault::cart::log::State::fold_unanchored([0; 16], &[]); }",
        "fold_unanchored",
    ),
    (
        "applying a cart entry to a state",
        "pub fn f(s: &aeyo_vault::cart::log::State, e: &aeyo_vault::cart::entry::Entry) { let _ = s.apply(e, &[]); }",
        "apply",
    ),
    ("a cart State::new", "pub fn f() { let _ = aeyo_vault::cart::log::State::new([0; 16]); }", "new"),
    (
        "a cart State's fields",
        "pub fn f(s: &aeyo_vault::cart::log::State) -> usize { s.memberships.len() }",
        "memberships",
    ),
    (
        "an account root from bytes, whose assistant root could be another generation's",
        "pub fn f() { let _ = aeyo_vault::cart::keys::AccountRoot::restore; }",
        "restore",
    ),
    (
        "what a change closes, from keys of the caller's choosing",
        "pub fn f<'a>(k: &'a aeyo_vault::derive::GenerationKeys) -> aeyo_vault::log::Held<'a> { aeyo_vault::log::Held { keys: k, upper: None } }",
        "private",
    ),
    (
        "the assistants' keys a membership's carry",
        "pub fn f(k: &aeyo_vault::cart::keys::MemberKeys) { let _ = &k.1; }",
        "private",
    ),
    (
        "an account root from a PRK of the caller's choosing",
        "pub fn f() { let _ = aeyo_vault::cart::keys::AccountRoot::derive; }",
        "derive",
    ),
    (
        "an assistant root from a generation of the caller's choosing",
        "pub fn f() { let _ = aeyo_vault::cart::keys::AssistantRoot::derive; }",
        "derive",
    ),
    ("the cart's walk back", "pub fn f() { let _ = aeyo_vault::cart::slot::walk_back; }", "walk_back"),
    ("the cart writer's self-check", "pub fn f() { let _ = aeyo_vault::cart::log::writer_verdict; }", "writer_verdict"),
    (
        "a cart State's slot keys",
        "pub fn f() { let _ = aeyo_vault::cart::log::State::slot_keys_after; }",
        "slot_keys_after",
    ),
    (
        "a cart Reader emptied of its held keys",
        "pub fn f() { let _ = aeyo_vault::cart::slot::Reader::holding_nothing; }",
        "holding_nothing",
    ),
    ("a cart Written's fields", "pub fn f(w: &aeyo_vault::cart::writer::Written) { let _ = &w.keys; }", "keys"),
    (
        "a cart Written from fields",
        "pub fn f(e: aeyo_vault::cart::entry::Entry, s: aeyo_vault::cart::log::State) -> aeyo_vault::cart::writer::Written { aeyo_vault::cart::writer::Written { entry: e, bytes: vec![], state: s, keys: None } }",
        "private",
    ),
    (
        "a cart OpenLog from fields",
        "pub fn f(s: aeyo_vault::cart::log::State) -> aeyo_vault::cart::log::OpenLog { aeyo_vault::cart::log::OpenLog { state: s, keys: vec![] } }",
        "private",
    ),
    ("a Link's fields", "pub fn f(l: &aeyo_vault::cart::link::Link) -> [u8; 32] { l.anchor_hash }", "anchor_hash"),
    (
        "a Link from fields",
        "pub fn f(s: aeyo_vault::cart::keys::InviteSecret) -> aeyo_vault::cart::link::Link { aeyo_vault::cart::link::Link { vault_id: [0; 16], secret: s, anchor_index: 1, anchor_hash: [0; 32], colour: [0; 3], cart_name: String::new(), inviter_name: String::new() } }",
        "private",
    ),
    ("the cart's link tool", "pub fn f() { let _ = aeyo_vault::vectors::cart::link; }", "vectors"),
    ("the cart's walk back tool", "pub fn f() { let _ = aeyo_vault::vectors::cart::walk_back; }", "vectors"),
    (
        "cart generation keys from a secret",
        "pub fn f() { let _ = aeyo_vault::vectors::cart::generation_keys; }",
        "vectors",
    ),
    ("a cart Membership's fields", "pub fn f(m: &aeyo_vault::cart::log::Membership) -> u64 { m.floor }", "floor"),
    ("the aead module", "pub fn f() { let _ = aeyo_vault::aead::seal_object; }", "aead"),
    ("the hpke_seal module", "pub fn f() { let _ = aeyo_vault::hpke_seal::derive_keypair; }", "hpke_seal"),
    ("the eddsa module", "pub fn f() { let _ = aeyo_vault::eddsa::sign; }", "eddsa"),
    ("the ecdsa module", "pub fn f() { let _ = aeyo_vault::ecdsa::verify_p256; }", "ecdsa"),
    ("the keys module", "pub fn f() { let _ = aeyo_vault::keys::check_x25519_public; }", "keys"),
    ("derive::object_key", "pub fn f() { let _ = aeyo_vault::derive::object_key; }", "object_key"),
    ("derive::expand32", "pub fn f() { let _ = aeyo_vault::derive::expand32; }", "expand32"),
    ("entry::seal_name", "pub fn f() { let _ = aeyo_vault::entry::seal_name; }", "seal_name"),
    (
        "entry::seal_previous_secret",
        "pub fn f() { let _ = aeyo_vault::entry::seal_previous_secret; }",
        "seal_previous_secret",
    ),
    ("hpke_seal::seal_base", "pub fn f() { let _ = aeyo_vault::hpke_seal::seal_base; }", "hpke_seal"),
    ("hpke_seal::seal_psk", "pub fn f() { let _ = aeyo_vault::hpke_seal::seal_psk; }", "hpke_seal"),
    ("slot::open_slot", "pub fn f() { let _ = aeyo_vault::slot::open_slot; }", "open_slot"),
    ("slot::walk_back", "pub fn f() { let _ = aeyo_vault::slot::walk_back; }", "walk_back"),
    ("slot::commits", "pub fn f() { let _ = aeyo_vault::slot::commits; }", "commits"),
    ("slot::seal_slots", "pub fn f() { let _ = aeyo_vault::slot::seal_slots; }", "seal_slots"),
    ("slot::Recipient", "pub fn f() { let _: Option<aeyo_vault::slot::Recipient> = None; }", "Recipient"),
    ("slot::open_entry_secrets", "pub fn f() { let _ = aeyo_vault::slot::open_entry_secrets; }", "open_entry_secrets"),
    ("GenerationKeys::derive", "pub fn f() { let _ = aeyo_vault::derive::GenerationKeys::derive; }", "derive"),
    (
        "GenerationKeys::from_secret",
        "pub fn f() { let _ = aeyo_vault::derive::GenerationKeys::from_secret; }",
        "from_secret",
    ),
    (
        "a GenerationKeys's fields",
        "pub fn f(k: &aeyo_vault::derive::GenerationKeys) -> [u8; 32] { k.batch_root }",
        "batch_root",
    ),
    (
        "a NewDevice's HPKE secret field",
        "pub fn f(d: &aeyo_vault::pairing::NewDevice) -> [u8; 32] { d.hpke_secret }",
        "hpke_secret",
    ),
    ("a NewDevice's id field", "pub fn f(d: &aeyo_vault::pairing::NewDevice) -> [u8; 16] { d.id }", "id"),
    ("a Qr's HPKE key field", "pub fn f(q: &aeyo_vault::pairing::Qr) -> [u8; 32] { q.hpke }", "hpke"),
    ("a Qr's pairing secret field", "pub fn f(q: &aeyo_vault::pairing::Qr) -> [u8; 32] { q.s }", "`s`"),
    ("an Offer's pairing secret field", "pub fn f(o: &aeyo_vault::pairing::Offer) -> [u8; 32] { o.s }", "`s`"),
    (
        "a Reader's HPKE secret field",
        "pub fn f(r: &aeyo_vault::slot::Reader) -> [u8; 32] { r.hpke_secret }",
        "hpke_secret",
    ),
    (
        "an EntrySecrets' keys field",
        "pub fn f(s: &aeyo_vault::slot::EntrySecrets) { let _ = &s.new_keys; }",
        "new_keys",
    ),
    ("a Code from symbols", "pub fn f() { let _ = aeyo_vault::recovery::Code([0; 25]); }", "Code"),
    (
        "a NewDevice from fields",
        "pub fn f() { let _ = aeyo_vault::pairing::NewDevice { id: [0; 16], mailbox: [0; 16], p256: [0; 65], hpke_public: [0; 32], hpke_secret: [0; 32] }; }",
        "private",
    ),
    (
        "an AddedDevice from fields: its id is the one its key derives, never given",
        "pub fn f() { let _ = aeyo_vault::entry::AddedDevice { id: [0; 16], kind: aeyo_vault::entry::DeviceKind::Full, p256: [0; 65], hpke: [0; 32] }; }",
        "private",
    ),
    (
        "UpperKeys from a secret: they come only from a draw or an opened, committed secret",
        "pub fn f() { let _ = aeyo_vault::derive::UpperKeys::derive(&[0; 16], 1, &[0; 32]); }",
        "derive",
    ),
    (
        "the copy key of any upper keys: only the chain knows which generation is the first",
        "pub fn f(k: &aeyo_vault::derive::UpperKeys) { let _ = k.copy_key_of_first(); }",
        "copy_key_of_first",
    ),
    ("NewDevice::from_fields", "pub fn f() { let _ = aeyo_vault::pairing::NewDevice::from_fields; }", "from_fields"),
    (
        "a Qr from fields",
        "pub fn f() { let _ = aeyo_vault::pairing::Qr { kind: aeyo_vault::entry::DeviceKind::Full, device_id: [0; 16], p256: [0; 65], hpke: [0; 32], s: [0; 32], m: [0; 16], name: String::new() }; }",
        "private",
    ),
    ("an Offer from fields", "pub fn f() { let _ = aeyo_vault::pairing::Offer { s: [0; 32] }; }", "private"),
    ("a Derived from fields", "pub fn f(d: &aeyo_vault::recovery::Derived) -> [u8; 32] { d.sign_seed }", "sign_seed"),
    ("a Derived's secrets", "pub fn f(d: &aeyo_vault::recovery::Derived) { let _ = d.sign_seed(); }", "sign_seed"),
    (
        "a Reader from fields",
        "pub fn f() { let _ = aeyo_vault::slot::Reader { label: [0; 16], hpke_secret: [0; 32], held: None }; }",
        "private",
    ),
    ("Reader::from_fields", "pub fn f() { let _ = aeyo_vault::slot::Reader::from_fields; }", "from_fields"),
    ("Added::from_fields", "pub fn f() { let _ = aeyo_vault::writer::Added::from_fields; }", "from_fields"),
    (
        "an EntrySecrets from fields",
        "pub fn f(k: aeyo_vault::derive::GenerationKeys) -> aeyo_vault::slot::EntrySecrets { aeyo_vault::slot::EntrySecrets { new_keys: k, previous_keys: None, upper: None, previous_upper: None, name: None } }",
        "private",
    ),
];

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/surface")
}

/// Compiles `snippet` as the fixture crate's library, offline, against this crate without the feature. Returns whether
/// it built, and the compiler's output.
fn compile(snippet: &str) -> (bool, String) {
    let dir = fixture();
    std::fs::create_dir_all(dir.join("src")).expect("make the fixture's src");
    std::fs::write(dir.join("src/lib.rs"), snippet).expect("write the snippet");
    // The same versions as this crate's lock, so an offline build needs nothing the first build did not fetch.
    if !dir.join("Cargo.lock").exists() {
        std::fs::copy(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.lock"), dir.join("Cargo.lock")).ok();
    }
    let out = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args(["check", "--offline", "--quiet", "--message-format=short", "--manifest-path"])
        .arg(dir.join("Cargo.toml"))
        .env("CARGO_TARGET_DIR", PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/surface"))
        .output()
        .expect("run cargo");
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn what_a_device_does_compiles_and_no_test_tool_is_there() {
    let (built, output) = compile(&format!("{CONTROL}\n"));
    assert!(built, "the control must compile, or no refusal below means anything:\n{output}");
    for (what, snippet, phrase) in CLOSED {
        let (built, output) = compile(&format!("#[allow(unused)]\n{snippet}\n"));
        assert!(!built, "{what} compiles without the vectors feature");
        assert!(output.contains(phrase), "{what} fails, but not at `{phrase}`:\n{output}");
        assert!(REFUSALS.iter().any(|code| output.contains(code)), "{what} fails, but not as a refusal:\n{output}");
    }
}
