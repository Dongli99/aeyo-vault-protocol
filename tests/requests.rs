//! What a device needs to make a request and to keep an offer, as a build that ships has it: signing as the code (§13.2),
//! the headers (§13.1), the verdict on a genesis, the clear header of an envelope, and an offer that survives a restart.

mod common;

use aeyo_vault::{
    Error, b64,
    entry::Entry,
    envelope::{self, HEADER_LEN, Header, HeaderStop, Hold, Lookup, Refusal, Verdict},
    log::{self, Forbidden, Invalid, Moved, Party, Reject},
    pairing::{self, NewDevice, Offer},
    request::{self, Auth, Authoriser, HEADERS, RECOVERY_VAULT_ID, VerifyKey},
    vectors as tools,
};
use common::{
    Script,
    vecgen::{seed, stream},
    vecgen_log::world,
};

type Call<'a> = (&'a str, String, [u8; 16], &'a [u8], VerifyKey);
type Held = dyn Fn(&[u8; 32]) -> bool;
type Refused<'a> = (&'a str, &'a [u8], Party, &'a Held, Reject);

// ---- §13.2: signing as the code ---------------------------------------------------------------------------------

#[test]
fn a_request_signed_as_the_code_verifies_for_each_endpoint_the_code_calls() {
    let w = world();
    let (code, r) = (&w.code1, VerifyKey::Code(*w.code1.r_public()));
    let vault = b64::encode(&w.vault_id);
    let body = stream("sign_code body", 300);
    let genesis = &w.chain.bytes[0];
    let (genesis_vault, genesis_key) = request::genesis_signer(genesis).unwrap();
    let calls: [Call; 4] = [
        ("GET", format!("/v1/recovery/{}", b64::encode(code.r_public())), RECOVERY_VAULT_ID, &[], r),
        ("GET", format!("/v1/vaults/{vault}/log?from=0"), w.vault_id, &[], r),
        ("POST", format!("/v1/vaults/{vault}/log"), w.vault_id, &body, r),
        ("POST", "/v1/vaults".into(), genesis_vault, genesis, genesis_key),
    ];
    for (method, target, vault_id, body, key) in &calls {
        let auth = request::sign_code(code, method, target, vault_id, body).unwrap();
        assert_eq!((auth.authoriser, auth.device_id), (Authoriser::Code, [0; 16]), "{target}");
        assert_eq!(request::verify(&auth, method, target, vault_id, body, key), Ok(()), "{target}");
        // The header's own text reads back as the same signature.
        assert_eq!(Auth::parse(&auth.encode()), Ok(auth), "{target}");
        // The same bytes by the route the vectors take, which is the crate's signing rule and no other's.
        let signed = request::signed_bytes(method, target, vault_id, Authoriser::Code, &[0; 16], body).unwrap();
        assert_eq!(auth.signature, aeyo_vault::eddsa::sign(code.sign_seed(), &signed), "{target}");
    }
}

#[test]
fn a_signature_made_for_one_request_verifies_for_no_other() {
    let w = world();
    let r = VerifyKey::Code(*w.code1.r_public());
    let target = format!("/v1/vaults/{}/log?from=0", b64::encode(&w.vault_id));
    let auth = request::sign_code(&w.code1, "GET", &target, &w.vault_id, &[]).unwrap();
    assert_eq!(request::verify(&auth, "GET", &target, &w.vault_id, &[], &r), Ok(()));
    let other_target = target.replace("from=0", "from=1");
    let failure = request::verify(&auth, "GET", &other_target, &w.vault_id, &[], &r);
    assert_eq!(failure, Err(Error::Ed25519EquationFails), "another target");
    println!("signed for {target}, verified for {other_target}: {failure:?}");
    assert!(request::verify(&auth, "POST", &target, &w.vault_id, &[], &r).is_err(), "another method");
    assert!(request::verify(&auth, "GET", &target, &[1; 16], &[], &r).is_err(), "another vault");
    assert!(request::verify(&auth, "GET", &target, &w.vault_id, &[0], &r).is_err(), "another body");
    let other = VerifyKey::Code(*w.code2.r_public());
    assert!(request::verify(&auth, "GET", &target, &w.vault_id, &[], &other).is_err(), "another code");
}

// ---- §13.1: the headers -----------------------------------------------------------------------------------------

#[test]
fn the_headers_are_these_four_and_each_is_a_constant() {
    assert_eq!(
        HEADERS,
        [("User-Agent", "aeyo-vault/1"), ("Accept", "*/*"), ("Accept-Language", ""), ("Accept-Encoding", "identity")]
    );
}

// ---- §7: an offer survives a restart ----------------------------------------------------------------------------

#[test]
fn a_restored_offer_opens_the_message_a_drawn_one_was_sealed_for() {
    let w = world();
    let x = NewDevice::restore(w.x.id, &w.x.p256, &w.x.hpke_sk).unwrap();
    let drawn = Offer::draw(&mut Script::new([seed::<32>("restore s").to_vec(), seed::<16>("restore m").to_vec()]));
    let qr = pairing::parse_qr(&pairing::encode_qr(&x, &drawn, "Xavi’s phone").unwrap()).unwrap();
    let message =
        pairing::seal_pairing(&qr, &w.chain.bytes[1], b"Ada", &mut Script::one(&seed::<32>("restore ikm"))).unwrap();

    // The device stored `s` and `m`, and is back after a restart.
    let restored = Offer::restore(drawn.secret(), drawn.mailbox());
    assert_eq!((restored.secret(), restored.mailbox()), (drawn.secret(), drawn.mailbox()));
    let opened = pairing::open_pairing(&x, &restored, &message).unwrap();
    assert_eq!((opened.entry, opened.member_name), (w.chain.bytes[1].clone(), b"Ada".to_vec()));
    // An offer with another `s` opens nothing.
    let other = Offer::restore(&[9; 32], drawn.mailbox());
    assert!(pairing::open_pairing(&x, &other, &message).is_err());
}

// ---- §6.4: the verdict on a genesis -----------------------------------------------------------------------------

#[test]
fn a_genesis_is_judged_as_every_entry_is_on_the_empty_log_of_its_own_vault() {
    let w = world();
    let genesis = &w.chain.bytes[0];
    let none = |_: &[u8; 32]| false;
    let entry = log::genesis_verdict(genesis, &Party::Code, &none).unwrap();
    assert_eq!(entry, Entry::parse(genesis).unwrap());

    // Each refusal is `service_verdict`'s on the empty log, in its order.
    let mut flipped = genesis.clone();
    *flipped.last_mut().unwrap() ^= 1;
    let held = |_: &[u8; 32]| true;
    let cases: [Refused; 6] = [
        ("a signature that fails", &flipped, Party::Code, &none, Reject::Forbidden(Forbidden::SignatureInvalid)),
        ("another party", genesis, Party::Device(w.a.id), &none, Reject::Forbidden(Forbidden::ActorNotParty)),
        ("an R another vault holds", genesis, Party::Code, &held, Reject::Invalid(Invalid::NewCodeKeyHeld)),
        ("a change as the first entry", &w.chain.bytes[1], Party::Code, &none, Reject::Moved(Moved::IndexNotNext)),
        ("an erase as the first entry", &w.chain.bytes[5], Party::Code, &none, Reject::Moved(Moved::IndexNotNext)),
        (
            "bytes that are no entry",
            &genesis[..30],
            Party::Code,
            &none,
            Reject::Invalid(Invalid::Malformed(aeyo_vault::entry::ParseError::Truncated)),
        ),
    ];
    for (what, bytes, party, held, expected) in cases {
        assert_eq!(log::genesis_verdict(bytes, &party, held).unwrap_err(), expected, "{what}");
        if let Ok(parsed) = Entry::parse(bytes) {
            let state = tools::empty_state(parsed.head.vault_id);
            assert_eq!(
                log::service_verdict(&state, bytes, &party, held).unwrap_err(),
                expected,
                "{what}, as the service's"
            );
        }
    }
    // An unknown version is malformed, `400`, as it is for any entry the service is posted.
    let mut unknown = genesis.clone();
    unknown[0] = 2;
    let got = log::genesis_verdict(&unknown, &Party::Code, &none).unwrap_err();
    assert_eq!((got.status(), got.reason().as_str()), (400, "Malformed(UnknownVersion)"));
}

// ---- §5.1: an envelope's clear header ---------------------------------------------------------------------------

#[test]
fn an_envelopes_header_is_read_with_no_key_and_refused_as_open_batch_refuses() {
    let vault = [1u8; 16];
    let header = Header { vault_id: vault, generation: 3, d: [2; 16], n: 5, r: [4; 32] };
    // A header and a tag's worth of bytes: nothing past the header is read.
    let envelope = [header.encode().to_vec(), vec![0; 16]].concat();
    assert_eq!(envelope.len(), HEADER_LEN + 16);
    assert_eq!(Header::parse(&envelope, &vault), Ok(header.clone()));

    let edit = |at: usize, to: u8| {
        let mut e = envelope.clone();
        e[at] = to;
        e
    };
    let n_zero = Header { n: 0, ..header }.encode().to_vec();
    let cases: [(&str, Vec<u8>, HeaderStop); 6] = [
        ("an unknown version", edit(0, 2), HeaderStop::Hold(Hold::UnknownFormatVersion)),
        ("an unknown kind", edit(1, 2), HeaderStop::Hold(Hold::UnknownObjectKind)),
        (
            "shorter than a header and a tag",
            envelope[..HEADER_LEN + 15].to_vec(),
            HeaderStop::Refuse(Refusal::FieldsOverrun),
        ),
        ("another vault's id", edit(2, 9), HeaderStop::Refuse(Refusal::VaultMismatch)),
        ("n of 0", [n_zero, vec![0; 16]].concat(), HeaderStop::Refuse(Refusal::BatchNumberZero)),
        ("a version and a short body: the hold comes first", vec![9; 3], HeaderStop::Hold(Hold::UnknownFormatVersion)),
    ];
    for (what, bytes, stop) in cases {
        assert_eq!(Header::parse(&bytes, &vault), Err(stop), "{what}");
        // `open_batch` stops at the same place, before it asks for keys.
        let verdict = envelope::open_batch(&bytes, &vault, |_| panic!("{what}: the keys are asked for"));
        let expected = match stop {
            HeaderStop::Hold(h) => Verdict::Hold(h),
            HeaderStop::Refuse(r) => Verdict::Refuse(r),
        };
        assert_eq!(verdict, expected, "{what}");
    }
    // The keys are asked for once the header reads.
    let asked = std::cell::Cell::new(false);
    envelope::open_batch(&envelope, &vault, |h| {
        asked.set(true);
        assert_eq!(h, &header);
        Lookup::NotMember
    });
    assert!(asked.get());
}
