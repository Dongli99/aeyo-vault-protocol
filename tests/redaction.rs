//! `{:?}` of every type that holds a secret or the code shows none of it, so a log line or a panic message that formats
//! one tells the service nothing it could read. Each type is built with values the test knows, formatted, and searched
//! for each secret as a list of bytes, as hex, and by its first eight bytes alone.

mod common;

use aeyo_vault::{
    derive::GenerationKeys,
    envelope::{self, Batch, Verdict},
    log::{self, Outcome, Party},
    pairing::{self, NewDevice, Offer},
    recovery::Code,
    slot::Reader,
    vectors as tools,
    writer::{self, Added},
};
use common::{
    Draws, Script, hex,
    vecgen::{seed, sign_raw, stream},
    vecgen_log::{secret, world},
};

/// `shown` formats a value; none of `secrets` may be in it.
fn assert_no_secret(what: &str, shown: &str, secrets: &[&[u8]]) {
    for secret in secrets {
        let head = secret[..8].iter().map(|b| b.to_string()).collect::<Vec<_>>().join(", ");
        assert!(!shown.contains(&format!("{secret:?}")), "{what} shows a secret as a list:\n{shown}");
        assert!(!shown.contains(&hex(secret)), "{what} shows a secret as hex:\n{shown}");
        assert!(!shown.contains(&head), "{what} shows the start of a secret:\n{shown}");
    }
}

/// What `writer::write` draws for a change that adds a device on `world()`'s third state: `G_new`, then five slots.
fn draws() -> Script {
    Script::new([secret("4w").to_vec()].into_iter().chain((0..5).map(|i| stream(&format!("redaction slot {i}"), 32))))
}

#[test]
fn no_type_that_holds_a_secret_prints_it() {
    let w = world();
    let st = &w.chain.states[3];
    let x = NewDevice::restore(&w.x.p256, &w.x.hpke_sk).unwrap();
    let s_secret = seed::<32>("redaction s");
    let offer = Offer::draw(&mut Script::one(&s_secret));
    let qr = pairing::parse_qr(&pairing::encode_qr(&x, &offer, "Xavi’s phone").unwrap()).unwrap();
    let (g3, g4) = (secret("3"), secret("4w"));
    let prev = GenerationKeys::from_secret(st.vault_id(), st.generation(), &g3);
    let plan = tools::change(Party::Device(w.a.id), &prev).adding(Added::from_qr(&qr));
    let code = Code::generate(&mut Script::one(&seed::<25>("redaction code")));
    let derived = code.derive();
    let replacing = tools::change(Party::Code, &prev).replacing_code(&derived);

    let draft = writer::write(st, &plan, &mut draws()).unwrap();
    let draft_shown = format!("{draft:?}");
    let written =
        draft.finish_device(&sign_raw(&w.a.sk, &writer::write(st, &plan, &mut draws()).unwrap().message())).unwrap();
    let outcome = log::member_verdict(st, &written.bytes, &Reader::device(&x));
    let Outcome::Apply { secrets: Some(secrets), .. } = &outcome else { panic!("{outcome:?}") };
    let keys = written.keys.clone().unwrap();
    let held = Reader::device(&x).holding(&keys);
    let log: Vec<&[u8]> = w.chain.bytes[..3].iter().map(Vec::as_slice).chain([written.bytes.as_slice()]).collect();
    let joined = pairing::join(&log, &written.bytes, &x).unwrap();
    let anchor = aeyo_vault::log::Anchor::Entry { index: 3, hash: aeyo_vault::envelope::hash(&written.bytes) };
    let opened_log = aeyo_vault::log::open_log(*st.vault_id(), &log, &anchor, &Reader::device(&x)).unwrap();

    let marker: &[u8] = b"zebra-q7xk-marker";
    let batch = Batch { vault_id: *st.vault_id(), d: w.a.id, n: 1, prev: [0; 32], payload: marker };
    let signature = sign_raw(&w.a.sk, &batch.signed_message().unwrap());
    let envelope =
        envelope::seal_batch(&batch, &keys, &signature, &mut Script::one(&seed::<32>("redaction r"))).unwrap();
    let lookup = envelope::Lookup::Keys {
        batch_root: *keys.batch_root(),
        author_key: w.a.p256,
        author_kind: aeyo_vault::entry::DeviceKind::Full,
    };
    let Verdict::Accept(opened) = envelope::open_batch(&envelope, st.vault_id(), |_| lookup) else { panic!() };

    let everything: Vec<(&str, String, Vec<&[u8]>)> = vec![
        (
            "Derived",
            format!("{derived:?}"),
            vec![derived.c(), derived.prk(), derived.sign_seed(), derived.hpke_ikm(), derived.rh_secret()],
        ),
        ("GenerationKeys", format!("{keys:?}"), vec![keys.secret(), keys.prk(), keys.batch_root(), keys.log_root()]),
        ("NewDevice", format!("{x:?}"), vec![x.hpke_secret()]),
        ("Offer", format!("{offer:?}"), vec![&s_secret]),
        ("Qr", format!("{qr:?}"), vec![qr.s()]),
        ("EntrySecrets", format!("{secrets:?}"), vec![&g4, &g3]),
        ("Outcome", format!("{outcome:?}"), vec![&g4, &g3]),
        ("Reader", format!("{held:?}"), vec![x.hpke_secret(), &g4]),
        ("Plan", format!("{replacing:?}"), vec![&g3, derived.sign_seed()]),
        ("Draft", draft_shown, vec![&g4]),
        ("Written", format!("{written:?}"), vec![&g4]),
        ("Joined", format!("{joined:?}"), vec![&g4, &g3]),
        ("OpenLog", format!("{opened_log:?}"), vec![&g4, &g3, x.hpke_secret()]),
        ("Batch", format!("{batch:?}"), vec![marker]),
        ("Opened", format!("{opened:?}"), vec![marker]),
    ];
    for (what, shown, secrets) in &everything {
        assert_no_secret(what, shown, secrets);
    }

    // The code itself: not its symbols, in the stored form, as shown, or as the list they are held as.
    let shown = format!("{code:?}");
    for text in [String::from_utf8(code.stored_form().to_vec()).unwrap(), code.display()] {
        assert!(!shown.contains(&text), "Code shows its symbols: {shown}");
    }
    assert!(!shown.contains(&format!("{:?}", code.stored_form())));
    let indices: Vec<usize> = code
        .stored_form()
        .iter()
        .map(|b| aeyo_vault::recovery::ALPHABET.iter().position(|a| a == b).unwrap())
        .collect();
    assert!(!shown.contains(&format!("{indices:?}")), "Code shows its symbols as numbers: {shown}");
}

/// Version 3's upper secret and the key it is derived with, and every type that holds them.
#[test]
fn no_type_prints_an_upper_secret() {
    let w = world();
    let st = &w.chain.states[3];
    let prev = GenerationKeys::from_secret(st.vault_id(), st.generation(), &secret("3"));
    let plan = tools::change(Party::Device(w.a.id), &prev).starting_version3();
    let first = writer::write(st, &plan, &mut Draws(40)).unwrap();
    let message = first.message();
    let first = first.finish_device(&sign_raw(&w.a.sk, &message)).unwrap();
    let upper = first.upper.clone().unwrap();
    let change = tools::change(Party::Device(w.a.id), &upper);
    let draft = writer::write(&first.state, &change, &mut Draws(50)).unwrap();
    let draft_shown = format!("{draft:?}");
    let message = draft.message();
    let written = draft.finish_device(&sign_raw(&w.a.sk, &message)).unwrap();
    let second = written.upper.clone().unwrap();
    let a = NewDevice::restore(&w.a.p256, &w.a.hpke_sk).unwrap();
    let outcome = log::member_verdict(&first.state, &written.bytes, &Reader::device(&a));
    let Outcome::Apply { secrets: Some(secrets), .. } = &outcome else { panic!("{outcome:?}") };
    let log: Vec<&[u8]> =
        w.chain.bytes[..3].iter().map(Vec::as_slice).chain([first.bytes.as_slice(), &written.bytes]).collect();
    let anchor = aeyo_vault::log::Anchor::Entry { index: 4, hash: aeyo_vault::envelope::hash(&written.bytes) };
    let opened = aeyo_vault::log::open_log(*st.vault_id(), &log, &anchor, &Reader::device(&a)).unwrap();

    let held = [upper.secret(), upper.uprk(), second.secret(), second.uprk()];
    for (what, shown) in [
        ("UpperKeys", format!("{upper:?}")),
        ("Plan", format!("{change:?}")),
        ("Draft", draft_shown),
        ("Written", format!("{written:?}")),
        ("EntrySecrets", format!("{secrets:?}")),
        ("Outcome", format!("{outcome:?}")),
        ("OpenLog", format!("{opened:?}")),
    ] {
        assert_no_secret(what, &shown, &held.map(|s| s.as_slice()));
    }
}
