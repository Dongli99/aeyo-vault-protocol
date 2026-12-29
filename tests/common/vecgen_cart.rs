//! The vector generator for format 2 (`CART.md`): the derivations of §4, the root-entry rule over format-1 logs, the
//! request signature (§9.2) and the link (§7.4). Inputs are labelled seeds; every expected value is computed by the
//! library under test, and `tests/independent.rs` recomputes the derivations and the signed bytes from the text.

use super::vecgen::{err_name, file, seed, stream};
use super::vecgen_log::{Chain, Dev, Who, code, dev, secret, spec};
use super::{Script, hex};
use aeyo_vault::{
    b64,
    cart::{
        ids,
        keys::{self, AccountRoot, InviteKeys, InviteSecret, JoinValue, MemberKeys},
        link::{LINK_PREFIX, Link},
        request::{self, Auth, Authoriser},
    },
    derive::GenerationKeys,
    entry::Kind,
    recovery::Derived,
    vectors::{self as tools, cart as raw},
};
use serde_json::{Value, json};

fn private_generation(label: &str, g: u32) -> (GenerationKeys, [u8; 16], [u8; 32]) {
    let vault: [u8; 16] = seed("cart private vault id");
    let secret: [u8; 32] = seed(label);
    (GenerationKeys::from_secret(&vault, g, &secret), vault, secret)
}

fn root(label: &str) -> AccountRoot {
    let private = private_generation(label, 1).0;
    raw::account_root(&private)
}

// ---- cart-keys.json: §4.2 to §4.4 --------------------------------------------------------------------------------

fn join_vector(name: &str, root: &AccountRoot, context: &str, id: &[u8], j: &JoinValue) -> Value {
    json!({
        "op": "join_value", "name": name, "account_root": hex(root.as_bytes()), "context": context,
        "id": hex(id), "j": hex(j.as_bytes()),
    })
}

fn member_vector(name: &str, j: &JoinValue, root: &AccountRoot, first: &MemberKeys) -> Value {
    let keys = MemberKeys::derive(j, root);
    let (sign_seed, hpke_secret) = raw::member_secrets(&keys);
    let prk = tools::hkdf_extract(j.as_bytes(), root.as_bytes());
    let vault_id = ids::vault_id(first.signing_public());
    json!({
        "op": "member", "name": name, "j": hex(j.as_bytes()), "account_root": hex(root.as_bytes()),
        "prk": hex(&prk), "sign_seed": hex(&sign_seed), "signing_public": hex(keys.signing_public()),
        "hpke_ikm": hex(&tools::expand32(&prk, b"aeyo-cart/2 member hpke")), "hpke_secret": hex(&hpke_secret),
        "hpke_public": hex(keys.hpke_public()),
        "first_signing_public": hex(first.signing_public()), "vault_id": hex(&vault_id),
        "member_id": hex(&ids::member_id(&vault_id, first.signing_public())),
    })
}

fn invite_vector(name: &str, s: &InviteSecret, vault_id: &[u8; 16]) -> Value {
    let keys = InviteKeys::derive(s);
    let (sign_seed, hpke_secret) = raw::invite_secrets(&keys);
    let prk = tools::hkdf_extract(b"aeyo-cart/2 invite", s.as_bytes());
    json!({
        "op": "invite", "name": name, "s": hex(s.as_bytes()), "prk": hex(&prk), "sign_seed": hex(&sign_seed),
        "signing_public": hex(keys.signing_public()), "hpke_ikm": hex(&tools::expand32(&prk, b"aeyo-cart/2 invite hpke")),
        "hpke_secret": hex(&hpke_secret), "hpke_public": hex(keys.hpke_public()), "vault_id": hex(vault_id),
        "invite_id": hex(&ids::invite_id(vault_id, keys.signing_public())),
    })
}

fn keys_vectors() -> Value {
    let mut v = vec![];
    for (name, g, label) in [
        ("the account root, generation 1", 1, "cart private secret A"),
        ("the account root, generation 7", 7, "cart private secret B"),
        ("the same secret, generation 8", 8, "cart private secret B"),
    ] {
        let (private, vault, secret) = private_generation(label, g);
        v.push(json!({
            "op": "account_root", "name": name, "private_vault_id": hex(&vault), "generation": g, "secret": hex(&secret),
            "prk": hex(private.prk()),
            "account_root": hex(raw::account_root(&private).as_bytes()),
        }));
    }

    let (a, b) = (root("cart private secret A"), root("cart private secret B"));
    let cart: [u8; 16] = seed("cart private cart id");
    let other: [u8; 16] = seed("cart private cart id two");
    let invite: [u8; 16] = seed("cart invite id");
    let relay = "0f8a3c5e-1b2d-4e6f-9a0b-c1d2e3f40516";
    v.push(join_vector("at a share", &a, "share", &cart, &JoinValue::for_share(&a, &cart)));
    v.push(join_vector("the same account, another cart", &a, "share", &other, &JoinValue::for_share(&a, &other)));
    v.push(join_vector("another account, the same cart id", &b, "share", &cart, &JoinValue::for_share(&b, &cart)));
    v.push(join_vector("at a join", &a, "invite", &invite, &JoinValue::for_invite(&a, &invite)));
    v.push(join_vector("at the crossover", &a, "relay", relay.as_bytes(), &JoinValue::for_relay(&a, relay).unwrap()));

    // Two devices of one account hold one root and one private cart id, so they derive one founding key and one vault.
    let j = JoinValue::for_share(&a, &cart);
    let first = MemberKeys::derive(&j, &a);
    v.push(member_vector("the founding membership", &j, &a, &first));
    v.push(member_vector("the same account on its other device: the same keys and vault id", &j, &a, &first));
    let j2 = JoinValue::for_share(&a, &other);
    let first2 = MemberKeys::derive(&j2, &a);
    v.push(member_vector("another private cart: another vault id", &j2, &a, &first2));
    let rekey = member_vector("after a re-key, under a newer root: new keys, the id of the first", &j, &b, &first);
    v.push(rekey);

    let vault_id = ids::vault_id(first.signing_public());
    let s = InviteSecret::restore(&seed("cart invite s"));
    v.push(invite_vector("an invite", &s, &vault_id));
    v.push(invite_vector("the same secret, another vault", &s, &ids::vault_id(first2.signing_public())));
    v.push(invite_vector("another secret", &InviteSecret::restore(&seed("cart invite s two")), &vault_id));

    let (s_draw, lane_draw) = (stream("cart draw s", 32), stream("cart draw lane", 16));
    let drawn = InviteSecret::draw(&mut Script::one(&s_draw));
    let lane = keys::draw_lane(None, &mut Script::one(&lane_draw));
    let (assistants, theirs_draw): ([u8; 16], _) = (seed("cart assistants id"), stream("cart draw assistant lane", 8));
    let theirs = keys::draw_lane(Some(&assistants), &mut Script::one(&theirs_draw));
    v.push(
        json!({ "op": "draw_s", "name": "s is 32 bytes of the RNG", "rng": hex(&s_draw), "s": hex(drawn.as_bytes()) }),
    );
    v.push(json!({ "op": "draw_lane", "name": "a lane is 16 bytes of the RNG", "rng": hex(&lane_draw), "lane": hex(&lane) }));
    v.push(json!({
        "op": "draw_lane", "name": "an assistant's: the first 8 bytes of its assistants' id, then 8 of the RNG",
        "assistants_id": hex(&assistants), "rng": hex(&theirs_draw), "lane": hex(&theirs),
    }));
    file(
        "cart-keys",
        "CART.md §4.2 to §4.4: the account root from the private vault's generation g*; the join value in its three contexts ('share', 'invite', 'relay', then the id's bytes); the membership's keys, the invite's keys, and the ids; and the draws of s and a lane.",
        v,
    )
}

// ---- cart-generation.json: §4.5, §6.3 ------------------------------------------------------------------------------

fn generation_vectors() -> Value {
    let vault: [u8; 16] = seed("cart vault id A");
    let mut v = vec![];
    for (name, g, label, id) in [
        ("generation 1", 1u32, "cart secret A", vault),
        ("the same secret, generation 2", 2, "cart secret A", vault),
        ("the same secret, another vault", 1, "cart secret A", seed("cart vault id B")),
        ("generation 2^32 - 1", u32::MAX, "cart secret B", vault),
    ] {
        let secret: [u8; 32] = seed(label);
        let k = raw::generation_keys(&id, g, &secret);
        let r: [u8; 32] = seed("cart object r");
        v.push(json!({
            "op": "generation", "name": name, "vault_id": hex(&id), "generation": g, "secret": hex(&secret),
            "prk": hex(k.prk()), "batch_root": hex(k.batch_root()), "log_root": hex(k.log_root()),
            "commit": hex(k.commit()), "r": hex(&r), "object_key": hex(&raw::object_key(k.batch_root(), &r)),
            "previous_secret_key": hex(&raw::previous_secret_key(k.log_root())),
        }));
    }
    let label: [u8; 16] = seed("cart slot label");
    for (name, index, g) in [("a slot", 3u64, 4u32), ("the largest index and generation", u64::MAX, u32::MAX)] {
        v.push(json!({
            "op": "slot_info", "name": name, "vault_id": hex(&vault), "index": index.to_string(), "generation": g,
            "label": hex(&label), "info": hex(&raw::slot_info(&vault, index, g, &label)),
        }));
    }
    let lane: [u8; 16] = seed("cart lane");
    for (name, id, n) in [
        ("batch 1", vault, 1u64),
        ("batch 2 of the same lane", vault, 2),
        ("the largest number", vault, u64::MAX),
        ("the same lane and number in another vault", seed("cart vault id B"), 1),
    ] {
        v.push(json!({
            "op": "lane_tag", "name": name, "vault_id": hex(&id), "lane": hex(&lane), "n": n.to_string(),
            "tag": hex(&ids::lane_tag(&id, &lane, n)),
        }));
    }
    file(
        "cart-generation",
        "CART.md §4.5: PRK_g = HKDF-Extract(vault_id, G_g); batch_root, log_root and commit are HKDF-Expand(PRK_g, label || u32(g), 32); the object key; the sealed previous secret's key; a slot's HPKE info (§6.3); and the lane tag.",
        v,
    )
}

// ---- cart-root.json: §4.3's root entry ------------------------------------------------------------------------------

/// A private vault's log, built by format 1's writer, with the generation secrets it used.
pub struct Log<'a> {
    pub chain: Chain,
    code: &'a Derived,
    secret: String,
    count: u32,
}

impl<'a> Log<'a> {
    /// A genesis by `code` that adds `first`.
    pub fn new(code: &'a Derived, first: &Dev) -> Log<'a> {
        let mut chain = Chain::new(code);
        let label = "cart root 0".to_string();
        let mut s = spec(Kind::Genesis, Who::Code(code), &label);
        s.new_code = Some(code);
        s.added = Some(first);
        s.name = b"a phone".to_vec();
        chain.push(&s);
        Log { chain, code, secret: label, count: 1 }
    }

    pub fn by_code(&self) -> Who<'a> {
        Who::Code(self.code)
    }

    /// A change by `actor` that adds `added`, removes `removed`, and with `new_code` replaces the code.
    pub fn change(&mut self, actor: Who, added: Option<&Dev>, removed: &[&Dev], new_code: Option<&Derived>) {
        let label = format!("cart root {}", self.count);
        let mut s = spec(Kind::Change, actor, &label);
        s.previous = Some(secret(&self.secret));
        s.added = added;
        s.name = added.map(|_| b"a phone".to_vec()).unwrap_or_default();
        s.removed = removed.iter().map(|d| d.id).collect();
        s.removed.sort();
        s.new_code = new_code;
        self.chain.push(&s);
        self.secret = label;
        self.count += 1;
    }

    pub fn erase(&mut self, actor: Who) {
        let s = spec(Kind::Erase, actor, "cart root erase");
        self.chain.push(&s);
    }
}

pub struct RootCase {
    pub name: &'static str,
    pub bytes: Vec<Vec<u8>>,
    /// The devices the log ever listed.
    pub devices: Vec<Dev>,
}

/// Each rule of §4.3 and its negatives.
pub fn root_cases() -> Vec<RootCase> {
    let (a, b, c, d) = (dev("cart A"), dev("cart B"), dev("cart C"), dev("cart D"));
    let code = code("cart root code");
    let new_code = super::vecgen_log::code("cart root code two");
    let case = |name, log: Log, devices: &[&Dev]| RootCase {
        name,
        bytes: log.chain.bytes,
        devices: devices.iter().map(|&d| d.clone()).collect(),
    };
    // a adds b.
    let pair = || {
        let mut log = Log::new(&code, &a);
        log.change(Who::Device(&a), Some(&b), &[], None);
        log
    };
    // a adds b, b adds c.
    let three = || {
        let mut log = pair();
        log.change(Who::Device(&b), Some(&c), &[], None);
        log
    };
    let mut out = vec![case("genesis alone: rule 1", Log::new(&code, &a), &[&a])];
    out.push(case("an add is no root entry", pair(), &[&a, &b]));

    let mut log = three();
    log.change(Who::Device(&c), None, &[&a], None);
    out.push(case("a member removes another: rule 2", log, &[&a, &b, &c]));

    let mut log = pair();
    let by = log.by_code();
    log.change(by, None, &[&b], None);
    out.push(case("the code removes a device: rule 2", log, &[&a, &b]));

    let mut log = pair();
    let by = log.by_code();
    log.change(by, Some(&d), &[], Some(&new_code));
    out.push(case("the code replaces itself and removes nothing: a root entry, rule 2", log, &[&a, &b, &d]));

    let mut log = pair();
    let by = log.by_code();
    log.change(by, None, &[&b], Some(&new_code));
    out.push(case("the code replaces itself and removes a device: a root entry, rule 2", log, &[&a, &b]));

    let mut log = pair();
    log.change(Who::Device(&b), None, &[&b], None);
    let by = log.by_code();
    log.change(by, None, &[], Some(&new_code));
    out.push(case("a self-removal, then a code replacement: the replacement is one", log, &[&a, &b]));

    let mut log = pair();
    log.change(Who::Device(&a), None, &[], None);
    out.push(case("a rotation that removes nothing: no root entry", log, &[&a, &b]));

    let mut log = pair();
    log.change(Who::Device(&b), None, &[&b], None);
    out.push(case("a self-removal alone: the actor is among the removed, no root entry", log, &[&a, &b]));

    let mut log = pair();
    log.change(Who::Device(&b), None, &[&b], None);
    log.change(Who::Device(&a), None, &[], None);
    out.push(case("a self-removal, then a rotation: the rotation is one, rule 3", log, &[&a, &b]));

    let mut log = pair();
    log.change(Who::Device(&b), None, &[&b], None);
    log.change(Who::Device(&a), Some(&c), &[], None);
    out.push(case("a self-removal, then an add: the add is one, rule 3", log, &[&a, &b, &c]));

    let mut log = pair();
    log.change(Who::Device(&b), None, &[&b], None);
    log.change(Who::Device(&a), None, &[], None);
    log.change(Who::Device(&a), Some(&c), &[], None);
    out.push(case("rule 3 takes the first later change only", log, &[&a, &b, &c]));

    let mut log = three();
    log.change(Who::Device(&c), None, &[&c], None);
    log.change(Who::Device(&b), None, &[&b], None);
    out.push(case("two self-removals and nothing later: no root entry", log, &[&a, &b, &c]));

    let mut log = three();
    log.change(Who::Device(&c), None, &[&c], None);
    log.change(Who::Device(&b), None, &[&b], None);
    log.change(Who::Device(&a), None, &[], None);
    out.push(case("two self-removals, then a rotation: the rotation is one", log, &[&a, &b, &c]));

    let mut log = three();
    log.change(Who::Device(&b), None, &[&b, &c], None);
    out.push(case("a device that removes itself and another: still a self-removal", log, &[&a, &b, &c]));

    let mut log = three();
    log.change(Who::Device(&b), None, &[&b, &c], None);
    log.change(Who::Device(&a), None, &[], None);
    out.push(case("a removal of itself and another, then a rotation: rule 3 skips the actor's", log, &[&a, &b, &c]));

    let mut log = three();
    log.change(Who::Device(&c), None, &[&c], None);
    log.change(Who::Device(&a), None, &[&b], None);
    out.push(case("a self-removal, then a removal by another: that removal is one", log, &[&a, &b, &c]));

    let mut log = pair();
    log.change(Who::Device(&a), None, &[&b], None);
    log.erase(Who::Device(&a));
    out.push(case("an erase after a removal adds no root entry", log, &[&a, &b]));

    let mut log = pair();
    log.change(Who::Device(&b), None, &[&b], None);
    log.erase(Who::Device(&a));
    out.push(case("an erase is not a change: none after a self-removal", log, &[&a, &b]));
    out
}

fn root_vectors() -> Value {
    let v = root_cases()
        .into_iter()
        .map(|c| {
            let entries: Vec<_> = c.bytes.iter().map(|b| aeyo_vault::entry::Entry::parse(b).unwrap()).collect();
            json!({
                "name": c.name, "log": c.bytes.iter().map(|b| hex(b)).collect::<Vec<_>>(),
                "root_generation": keys::root_generation(&entries),
            })
        })
        .collect();
    file(
        "cart-root",
        "CART.md §4.3: the generation g* that the latest root entry of a private vault's log starts, over format-1 logs from genesis, each entry written as SPEC.md §6.2.",
        v,
    )
}

// ---- cart-request.json: §9.2 ----------------------------------------------------------------------------------------

struct Signed {
    method: &'static str,
    target: String,
    vault_id: [u8; 16],
    auth: Auth,
    body: Vec<u8>,
    key: [u8; 32],
}

fn request_json(name: &str, r: &Signed) -> Value {
    let message =
        request::signed_bytes(r.method, &r.target, &r.vault_id, r.auth.authoriser, &r.auth.principal_id, &r.body)
            .unwrap();
    let result = match request::verify(&r.auth, r.method, &r.target, &r.vault_id, &r.body, &r.key) {
        Ok(()) => json!("ok"),
        Err(e) => json!({ "error": err_name(e) }),
    };
    json!({
        "op": "verify", "name": name, "method": r.method, "target": r.target, "vault_id": hex(&r.vault_id),
        "authoriser": r.auth.authoriser.code(), "principal_id": hex(&r.auth.principal_id), "body": hex(&r.body),
        "key": hex(&r.key), "signed_bytes": hex(&message), "signature": hex(&r.auth.signature),
        "aeyo_auth": r.auth.encode(), "result": result,
    })
}

fn request_vectors() -> Value {
    let a = root("cart private secret A");
    let cart: [u8; 16] = seed("cart private cart id");
    let member = MemberKeys::derive(&JoinValue::for_share(&a, &cart), &a);
    let vault = ids::vault_id(member.signing_public());
    let id = ids::member_id(&vault, member.signing_public());
    let invite = InviteKeys::derive(&InviteSecret::restore(&seed("cart invite s")));
    let path = format!("/v2/carts/{}", b64::encode(&vault));

    let by_member = |method: &'static str, target: String, body: Vec<u8>| Signed {
        auth: request::sign_member(&member, id, method, &target, &vault, &body).unwrap(),
        method,
        target,
        vault_id: vault,
        body,
        key: *member.signing_public(),
    };
    let by_invite = |method: &'static str, target: String, body: Vec<u8>| Signed {
        auth: request::sign_invite(&invite, method, &target, &vault, &body).unwrap(),
        method,
        target,
        vault_id: vault,
        body,
        key: *invite.signing_public(),
    };
    let read = || by_member("GET", format!("{path}/log?from=0"), vec![]);
    let post = || by_member("POST", format!("{path}/batches"), stream("cart request body", 200));
    let join = || by_invite("POST", format!("{path}/log"), stream("cart join body", 100));

    let mut v = vec![
        request_json("a membership reads the log: no body", &read()),
        request_json("a membership uploads a batch", &post()),
        request_json(
            "a founding membership: POST /v2/carts",
            &by_member("POST", "/v2/carts".into(), stream("cart genesis body", 349)),
        ),
        request_json("an invite reads the log", &by_invite("GET", format!("{path}/log?from=0"), vec![])),
        request_json("an invite appends its join", &join()),
    ];
    let mut broken = |name: &str, make: &dyn Fn() -> Signed, edit: &dyn Fn(&mut Signed)| {
        let mut r = make();
        edit(&mut r);
        v.push(request_json(name, &r));
    };
    broken("another method", &read, &|r| r.method = "POST");
    broken("another target", &read, &|r| r.target = r.target.replace("from=0", "from=1"));
    broken("another vault", &read, &|r| r.vault_id[0] ^= 1);
    broken("another body", &post, &|r| r.body[0] ^= 1);
    broken("another principal", &post, &|r| r.auth.principal_id[0] ^= 1);
    broken("the invite's authoriser on a membership's signature", &post, &|r| r.auth.authoriser = Authoriser::Invite);
    broken("the membership's authoriser on an invite's signature", &join, &|r| {
        r.auth.authoriser = Authoriser::Membership
    });
    broken("another membership's key", &post, &|r| r.key = *invite.signing_public());
    broken("a changed signature", &join, &|r| r.auth.signature[0] ^= 1);

    let header = read().auth.encode();
    let mut bytes = b64::decode(&header).unwrap();
    let with_authoriser = |code: u8, bytes: &mut Vec<u8>| {
        bytes[0] = code;
        b64::encode(bytes)
    };
    let parse = |name: &str, text: String| {
        let result = match Auth::parse(&text) {
            Ok(a) => json!({ "authoriser": a.authoriser.code(), "principal_id": hex(&a.principal_id) }),
            Err(e) => json!({ "error": err_name(e) }),
        };
        json!({ "op": "auth_parse", "name": name, "text": text, "result": result })
    };
    v.push(parse("a membership's header", header.clone()));
    v.push(parse("an invite's header", join().auth.encode()));
    v.push(parse("one character short", header[..107].to_string()));
    v.push(parse("one character long", format!("{header}A")));
    v.push(parse("a character outside the alphabet: +", format!("{}+", &header[..107])));
    for code in [0, 2, 4] {
        v.push(parse(&format!("an authoriser of {code}"), with_authoriser(code, &mut bytes)));
    }
    file(
        "cart-request",
        "CART.md §9.2: the signed bytes of a request, its signature under the principal's Ed25519 key and its Aeyo-Auth header ('verify', with the key it is verified under), and the header's strict parse ('auth_parse'). The negatives change one field after signing.",
        v,
    )
}

// ---- cart-link.json: §7.4 --------------------------------------------------------------------------------------------

fn link(cart_name: &str, inviter_name: &str) -> Link {
    let secret = InviteSecret::restore(&seed("cart link s"));
    let (vault_id, anchor) = (seed("cart link vault id"), seed("cart link anchor"));
    raw::link(vault_id, secret, 1, anchor, [0x34, 0xc7, 0x59], cart_name, inviter_name)
}

fn link_fields(l: &Link) -> Value {
    json!({
        "vault_id": hex(l.vault_id()), "s": hex(l.secret().as_bytes()), "anchor_index": l.anchor_index().to_string(),
        "anchor_hash": hex(l.anchor_hash()), "colour": hex(&l.colour()), "cart_name": l.cart_name(),
        "inviter_name": l.inviter_name(),
    })
}

/// A link's bytes with the cart name and the inviter's name given as raw bytes, the cart name's length as `len` says.
pub fn link_body(len: u8, cart_name: &[u8], inviter_name: &[u8]) -> Vec<u8> {
    let l = link("x", "y");
    let mut out = l.encode().unwrap()[..92].to_vec();
    out.push(len);
    out.extend_from_slice(cart_name);
    out.extend_from_slice(inviter_name);
    out
}

fn link_vectors() -> Value {
    let mut v = vec![];
    let written = |name: &str, l: Link| {
        let body = l.encode().unwrap();
        let held = Link::parse(&body).unwrap();
        json!({
            "op": "encode", "name": name, "given": link_fields(&l), "held": link_fields(&held),
            "body": hex(&body), "text": l.text().unwrap(),
        })
    };
    v.push(written("a short link", link("Groceries", "Ada")));
    v.push(written(
        "at its longest: two names of 24 bytes, 141 bytes and 207 characters",
        link("abcdefghijklmnopqrstuvwx", "ABCDEFGHIJKLMNOPQRSTUVWX"),
    ));
    v.push(written("a cart name of 25 bytes is cut to 24", link("abcdefghijklmnopqrstuvwxy", "Ada")));
    v.push(written(
        "a name is cut on a character boundary: 8 three-byte characters fit, a ninth does not",
        link("買い物リスト食料品", "Ada"),
    ));
    v.push(written("names of one byte", link("a", "b")));
    v.push(written("a nameless inviter: no bytes after the cart name", link("Groceries", "")));

    let refused_write = |name: &str, l: Link| {
        let error = err_name(l.encode().expect_err(name));
        json!({ "op": "encode_refused", "name": name, "given": link_fields(&l), "error": error })
    };
    v.push(refused_write("an empty cart name", link("", "Ada")));
    v.push(refused_write("a zero byte in the cart name", link("Gro\0ceries", "Ada")));
    v.push(refused_write("a zero byte in the inviter's name", link("Groceries", "A\0a")));

    let parse_refused = |name: &str, body: Vec<u8>| {
        let error = err_name(Link::parse(&body).expect_err(name));
        json!({ "op": "parse_refused", "name": name, "body": hex(&body), "error": error })
    };
    let good = link("Groceries", "Ada").encode().unwrap();
    let with_version = |version: u8| [vec![version], good[1..].to_vec()].concat();
    v.push(parse_refused("no body", vec![]));
    v.push(parse_refused("version 1, a pairing code's", with_version(1)));
    v.push(parse_refused("version 3", with_version(3)));
    v.push(parse_refused("short of the fixed fields", good[..92].to_vec()));
    v.push(parse_refused("short of the fields before the colour", good[..50].to_vec()));
    v.push(parse_refused("a cart name longer than the body", link_body(9, b"Groceri", b"")));
    v.push(parse_refused("a cart name of length 0", link_body(0, b"", b"Ada")));
    v.push(parse_refused("a cart name of length 25", link_body(25, &[b'a'; 25], b"Ada")));
    v.push(parse_refused("an inviter's name of 25 bytes", link_body(1, b"a", &[b'b'; 25])));
    v.push(parse_refused("a cart name that is not UTF-8", link_body(2, &[0xc3, 0x28], b"Ada")));
    v.push(parse_refused("a cart name cut inside a character", link_body(2, &[0xe8, 0xb2], b"Ada")));
    v.push(parse_refused("an inviter's name that is not UTF-8", link_body(1, b"a", &[0xff])));
    v.push(parse_refused("a zero byte in the cart name", link_body(3, b"a\0b", b"Ada")));
    v.push(parse_refused("a zero byte in the inviter's name", link_body(1, b"a", b"A\0a")));

    let text_refused = |name: &str, text: String| {
        let error = err_name(Link::parse_text(&text).expect_err(name));
        json!({ "op": "text_refused", "name": name, "text": text, "error": error })
    };
    let longest = link("abcdefghijklmnopqrstuvwx", "ABCDEFGHIJKLMNOPQRSTUVWX").text().unwrap();
    // 140 bytes leave two spare bits in the last character, so this text holds a bit of its own.
    let spare = link("abcdefghijklmnopqrstuvwx", "ABCDEFGHIJKLMNOPQRSTUVW").text().unwrap();
    let last = spare.chars().last().unwrap();
    let flipped = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let flipped = flipped.as_bytes()[flipped.find(last).unwrap() ^ 1] as char;
    v.push(text_refused("no prefix", longest[LINK_PREFIX.len()..].to_string()));
    v.push(text_refused("a pairing code's prefix", longest.replace("/j#", "/p#")));
    v.push(text_refused("the prefix in capitals", longest.replace("https", "HTTPS")));
    v.push(text_refused("a character more than the longest link", format!("{longest}A")));
    v.push(text_refused("padding", format!("{spare}=")));
    v.push(text_refused("a bit past the last byte", format!("{}{flipped}", &spare[..spare.len() - 1])));
    v.push(text_refused("a space after the text", format!("{spare} ")));
    v.push(text_refused("nothing after the prefix", LINK_PREFIX.to_string()));
    file(
        "cart-link",
        "CART.md §7.4: a link written ('encode', whose 'held' fields are what a reader gets back), what a writer refuses ('encode_refused'), a body a reader refuses ('parse_refused') and a text it refuses ('text_refused').",
        v,
    )
}

pub fn all() -> Vec<(&'static str, Value)> {
    let mut files = vec![
        ("cart-keys.json", keys_vectors()),
        ("cart-generation.json", generation_vectors()),
        ("cart-root.json", root_vectors()),
        ("cart-request.json", request_vectors()),
        ("cart-link.json", link_vectors()),
    ];
    files.extend(super::vecgen_cart_envelope::all());
    files.extend(super::vecgen_cart_log::all());
    files.extend(super::vecgen_cart_state::all());
    files
}
