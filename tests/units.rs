//! Unit tests with hand-computed expectations, apart from the vector files.

mod common;

use aeyo_vault::{
    Error, aead,
    derive::GenerationKeys,
    ecdsa, eddsa,
    envelope::{self, Batch, Hold, Lookup, Refusal, Verdict},
    hpke_seal, keys,
    recovery::Code,
    vectors as tools,
};
use common::*;
use p256::ecdsa::{Signature, SigningKey, signature::Signer};

// ---- §5.4 ---------------------------------------------------------------------------------------------------

#[test]
fn padme_by_hand() {
    // E = floor(log2 L), S = floor(log2 E) + 1, z = E - S, m = 2^z - 1, (L + m) & ~m.
    for (l, class) in [
        (1, 4096),
        (4096, 4096),
        (4097, 4352), // E=12 S=4 z=8
        (5000, 5120), // 5255 & ~255
        (8192, 8192), // E=13 S=4 z=9: a power of two stays
        (8193, 8704), // (8193 + 511) & ~511
        (10000, 10240),
        (1 << 20, 1 << 20),
    ] {
        assert_eq!(envelope::size_class(l), class, "L = {l}");
    }
}

// ---- §4.2, §4.3 -----------------------------------------------------------------------------------------------

#[test]
fn derivations_separate_by_generation_vault_and_label() {
    let (v, v2, g) = ([1u8; 16], [2u8; 16], [3u8; 32]);
    let a = GenerationKeys::from_secret(&v, 1, &g);
    assert_eq!(a, GenerationKeys::from_secret(&v, 1, &g));
    assert_ne!(a.batch_root(), GenerationKeys::from_secret(&v, 2, &g).batch_root());
    assert_ne!(a.batch_root(), GenerationKeys::from_secret(&v2, 1, &g).batch_root());
    assert_ne!(a.batch_root(), a.log_root());
    assert_ne!(a.log_root(), a.commit());
    assert_ne!(tools::object_key(a.batch_root(), &[0; 32]), tools::object_key(a.batch_root(), &[1; 32]));
}

#[test]
fn an_object_opens_only_under_its_key_and_header() {
    let key = [7u8; 32];
    let sealed = aead::seal_object(&key, b"header", b"plaintext");
    assert_eq!(sealed.len(), 9 + 16);
    assert_eq!(aead::open_object(&key, b"header", &sealed).unwrap(), b"plaintext");
    assert_eq!(aead::open_object(&key, b"Header", &sealed), Err(Error::AeadOpenFailed));
    assert_eq!(aead::open_object(&[8; 32], b"header", &sealed), Err(Error::AeadOpenFailed));
    assert_eq!(aead::open_object(&key, b"header", &sealed[..10]), Err(Error::AeadOpenFailed));
    assert_eq!(aead::open_object(&key, b"header", &[]), Err(Error::AeadOpenFailed));
}

// ---- §4.4 -----------------------------------------------------------------------------------------------------

#[test]
fn x25519_validity_reasons() {
    let key = |hex: &str| -> [u8; 32] { unhex_n(hex) };
    let p = "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f";
    assert_eq!(
        keys::check_x25519_public(&key("0900000000000000000000000000000000000000000000000000000000000000")),
        Ok(())
    );
    assert_eq!(
        keys::check_x25519_public(&key("0900000000000000000000000000000000000000000000000000000000000080")),
        Err(Error::X25519TopBitSet)
    );
    assert_eq!(keys::check_x25519_public(&key(p)), Err(Error::X25519NotBelowP));
    assert_eq!(
        keys::check_x25519_public(&key("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")),
        Err(Error::X25519LowOrder)
    );
    assert_eq!(keys::check_x25519_public(&[0; 32]), Err(Error::X25519LowOrder));
    let mut one = [0u8; 32];
    one[0] = 1;
    assert_eq!(keys::check_x25519_public(&one), Err(Error::X25519LowOrder));
    for order8 in [
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    ] {
        assert_eq!(keys::check_x25519_public(&key(order8)), Err(Error::X25519LowOrder));
    }
}

#[test]
fn hpke_roundtrips_and_refuses_a_low_order_recipient() {
    let (sk, pk) = hpke_seal::derive_keypair(&[5; 32]);
    let sealed = tools::seal_base(&pk, b"info", b"aad", b"secret", &mut Script::one(&[9; 32])).unwrap();
    assert_eq!(hpke_seal::open_base(&sk, &sealed.enc, b"info", b"aad", &sealed.ciphertext).unwrap(), b"secret");
    // The same ikm_e gives the same bytes; another does not.
    assert_eq!(sealed, tools::seal_base(&pk, b"info", b"aad", b"secret", &mut Script::one(&[9; 32])).unwrap());
    assert_ne!(sealed.enc, tools::seal_base(&pk, b"info", b"aad", b"secret", &mut Script::one(&[10; 32])).unwrap().enc);
    assert_eq!(
        tools::seal_base(&[0; 32], b"info", b"aad", b"secret", &mut Script::one(&[9; 32])),
        Err(Error::HpkeEncapFailed)
    );

    let psk = [4u8; 32];
    let p = tools::seal_psk(&pk, b"info", &[], b"msg", &psk, b"id", &mut Script::one(&[9; 32])).unwrap();
    assert_eq!(hpke_seal::open_psk(&sk, &p.enc, b"info", &[], &p.ciphertext, &psk, b"id").unwrap(), b"msg");
    assert_eq!(
        hpke_seal::open_psk(&sk, &p.enc, b"info", &[], &p.ciphertext, &psk, b"other"),
        Err(Error::HpkeOpenFailed)
    );
    assert_eq!(
        hpke_seal::open_psk(&sk, &p.enc, b"info", &[], &p.ciphertext, &[5; 32], b"id"),
        Err(Error::HpkeOpenFailed)
    );
    assert_eq!(hpke_seal::open_base(&sk, &p.enc, b"info", &[], &p.ciphertext), Err(Error::HpkeOpenFailed));
}

// ---- §4.5, §4.6 -----------------------------------------------------------------------------------------------

#[test]
fn low_s_boundary_and_normalization() {
    let half = unhex_n::<32>("7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8");
    let sig = |s: [u8; 32]| {
        let mut out = [7u8; 64];
        out[32..].copy_from_slice(&s);
        out
    };
    assert!(ecdsa::is_low_s(&sig(half)));
    let mut above = half;
    above[31] += 1;
    assert!(!ecdsa::is_low_s(&sig(above)));
    // n - (half + 1) = half, and n - (n - 1) = 1.
    assert_eq!(ecdsa::normalize_low_s(&sig(above))[32..], half);
    let n_minus_1 = unhex_n::<32>("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550");
    let mut one = [0u8; 32];
    one[31] = 1;
    assert_eq!(ecdsa::normalize_low_s(&sig(n_minus_1))[32..], one);
    assert_eq!(ecdsa::normalize_low_s(&sig(half)), sig(half));
    // r is untouched.
    assert_eq!(ecdsa::normalize_low_s(&sig(n_minus_1))[..32], [7u8; 32]);
}

#[test]
fn sec1_generator() {
    let g: [u8; 33] = unhex_n("036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296");
    let u = keys::decompress_p256(&g).unwrap();
    assert_eq!(
        hex(&u),
        "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
    );
    assert_eq!(keys::validate_p256_uncompressed(&u), Ok(()));
}

#[test]
fn rfc8032_test_1_and_the_rule_on_a_real_signature() {
    let seed: [u8; 32] = unhex_n("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let pk = eddsa::public_key(&seed);
    assert_eq!(hex(&pk), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let sig = eddsa::sign(&seed, b"");
    assert_eq!(
        hex(&sig),
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    );
    assert_eq!(eddsa::verify(&pk, b"", &sig), Ok(()));
    assert_eq!(eddsa::verify(&pk, b"x", &sig), Err(Error::Ed25519EquationFails));
}

// ---- §8.1, §8.2 -----------------------------------------------------------------------------------------------

#[test]
fn recovery_code_typing_rules() {
    let shown = "ABCDE-FGHJK-MNPQR-STVWX-YZ012";
    let want = Code::parse(shown).unwrap();
    assert_eq!(want.display(), shown);
    assert_eq!(&want.stored_form(), b"ABCDEFGHJKMNPQRSTVWXYZ012");
    // ignored: hyphens and ASCII whitespace; folded: ASCII letters, O, I, L
    for same in
        ["abcdefghjkmnpqrstvwxyz012", " ABCDE FGHJK\tMNPQR\nSTVWX\u{c}YZ012\r", "ab-cd-ef-gh-jk-mn-pq-rs-tv-wx-yz-01-2"]
    {
        assert_eq!(Code::parse(same), Ok(want), "{same:?}");
    }
    assert_eq!(Code::parse("OILOILOILOILOILOILOILOILO"), Code::parse("0110110110110110110110110"));
    assert_eq!(Code::parse("oiloiloiloiloiloiloiloilo"), Code::parse("0110110110110110110110110"));
    // refused: U (either case), anything else outside the alphabet, other whitespace and dashes, and wrong counts
    for (bad, why) in [
        ("ABCDE-FGHJK-MNPQR-STVWX-YZ01U", Error::CodeInvalidCharacter),
        ("ABCDE-FGHJK-MNPQR-STVWX-YZ01u", Error::CodeInvalidCharacter),
        ("ABCDE-FGHJK-MNPQR-STVWX-YZ01!", Error::CodeInvalidCharacter),
        ("ABCDE\u{b}FGHJK-MNPQR-STVWX-YZ012", Error::CodeInvalidCharacter),
        ("ABCDE\u{a0}FGHJK-MNPQR-STVWX-YZ012", Error::CodeInvalidCharacter),
        ("ABCDE\u{2013}FGHJK-MNPQR-STVWX-YZ012", Error::CodeInvalidCharacter),
        ("\u{ff21}BCDE-FGHJK-MNPQR-STVWX-YZ012", Error::CodeInvalidCharacter),
        ("ABCDE-FGHJK-MNPQR-\u{17f}TVWX-YZ012", Error::CodeInvalidCharacter),
        ("ABCDE-FGHJK-MNPQR-STVWX-YZ0\u{131}2", Error::CodeInvalidCharacter),
        ("ABCDE-FGHJK-MNPQR-STVWX-YZ01", Error::CodeWrongLength),
        ("ABCDE-FGHJK-MNPQR-STVWX-YZ0123", Error::CodeWrongLength),
        ("", Error::CodeWrongLength),
    ] {
        assert_eq!(Code::parse(bad), Err(why), "{bad:?}");
    }
}

#[test]
fn recovery_value_is_125_bits_first_symbol_most_significant() {
    let value = |s: &str| Code::parse(s).unwrap().value();
    assert_eq!(value("00000-00000-00000-00000-00000"), [0; 16]);
    assert_eq!(hex(&value("00000-00000-00000-00000-00001")), "00000000000000000000000000000001");
    // "1" in the first place is 2^120, in the last 2^0.
    assert_eq!(hex(&value("10000-00000-00000-00000-00000")), "01000000000000000000000000000000");
    // the largest value is 2^125 - 1: the top 3 bits of the first byte are zero.
    assert_eq!(hex(&value("ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ")), "1fffffffffffffffffffffffffffffff");
    // generate keeps 5 bits of each byte it draws
    assert_eq!(Code::generate(&mut Script::one(&[0xff; 25])), Code::parse("ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ").unwrap());
}

// ---- §5.1: one test for each verdict -------------------------------------------------------------------------

struct Rig {
    keys: GenerationKeys,
    vault_id: [u8; 16],
    batch_root: [u8; 32],
    sk: SigningKey,
    pk: [u8; 65],
}

impl Rig {
    fn new() -> Rig {
        let sk = SigningKey::from_bytes(&[0x42u8; 32].into()).unwrap();
        let pk = sk.verifying_key().to_sec1_point(false).as_bytes().try_into().unwrap();
        Rig {
            keys: GenerationKeys::from_batch_root(&[1; 16], 1, &[2; 32]),
            vault_id: [1; 16],
            batch_root: [2; 32],
            sk,
            pk,
        }
    }

    fn lookup(&self) -> Lookup {
        Lookup::Keys { batch_root: self.batch_root, author_key: self.pk }
    }

    fn seal(&self, payload: &[u8]) -> Vec<u8> {
        let batch = Batch { vault_id: self.vault_id, d: [3; 16], n: 1, prev: [0; 32], payload };
        let sig: Signature = self.sk.sign(&batch.signed_message().unwrap());
        envelope::seal_batch(&batch, &self.keys, &sig.to_bytes().into(), &mut Script::one(&[4; 32])).unwrap()
    }

    fn open(&self, bytes: &[u8]) -> Verdict {
        envelope::open_batch(bytes, &self.vault_id, |_| self.lookup())
    }
}

#[test]
fn the_verdicts() {
    let rig = Rig::new();
    let good = rig.seal(b"a batch");
    assert_eq!(good.len(), 4096);
    let Verdict::Accept(o) = rig.open(&good) else { panic!("accept") };
    assert_eq!((o.payload.as_slice(), o.header.n, o.prev), (&b"a batch"[..], 1, [0; 32]));

    // a header byte beyond the version and kind is authenticated
    let mut b = good.clone();
    b[60] ^= 1;
    assert_eq!(rig.open(&b), Verdict::Refuse(Refusal::AuthenticationFailed));
    // holds are decided from the version and kind alone, before the vault id
    let mut b = good.clone();
    b[0] = 9;
    b[2] ^= 1;
    assert_eq!(rig.open(&b), Verdict::Hold(Hold::UnknownFormatVersion));
    let mut b = good.clone();
    b[1] = 9;
    assert_eq!(rig.open(&b), Verdict::Hold(Hold::UnknownObjectKind));
    let mut b = good.clone();
    b[2] ^= 1;
    assert_eq!(rig.open(&b), Verdict::Refuse(Refusal::VaultMismatch));
    assert_eq!(rig.open(&good[..93]), Verdict::Refuse(Refusal::FieldsOverrun));
    assert_eq!(rig.open(&[]), Verdict::Refuse(Refusal::FieldsOverrun));
    assert_eq!(rig.open(&[9]), Verdict::Hold(Hold::UnknownFormatVersion));
    assert_eq!(
        envelope::open_batch(&good, &rig.vault_id, |_| Lookup::Unreachable),
        Verdict::Hold(Hold::GenerationUnreachable)
    );
    assert_eq!(
        envelope::open_batch(&good, &rig.vault_id, |_| Lookup::NotMember),
        Verdict::Refuse(Refusal::AuthorNotMember)
    );
    // the lookup is told the header's generation, and called once
    let mut generation = None;
    envelope::open_batch(&good, &rig.vault_id, |h| {
        generation = Some(h.generation);
        rig.lookup()
    });
    assert_eq!(generation, Some(1));
}

#[test]
fn a_payload_is_padded_to_exactly_its_class() {
    let rig = Rig::new();
    // 196 + payload = unpadded length
    for (payload_len, envelope_len) in [(0, 4096), (3900, 4096), (3901, 4352), (4155, 4352), (4156, 4352), (4157, 4608)]
    {
        let sealed = rig.seal(&vec![0xab; payload_len]);
        assert_eq!(sealed.len(), envelope_len, "payload {payload_len}");
        assert!(matches!(rig.open(&sealed), Verdict::Accept(_)));
    }
}

#[test]
fn a_payload_beyond_u32_is_refused_not_wrapped() {
    // Zero pages that are never touched: the allocation is lazy, and the length is all the check reads.
    let payload = vec![0u8; u32::MAX as usize + 1];
    let batch = Batch { vault_id: [1; 16], d: [3; 16], n: 1, prev: [0; 32], payload: &payload };
    assert_eq!(batch.inner_prefix(), Err(Error::PayloadTooLong));
}

// ---- what the crate draws, and the keys it checks ---------------------------------------------------------------

use aeyo_vault::{
    log::State,
    pairing::{self, NewDevice, Offer},
    slot::SecretRefusal,
};

#[test]
fn keys_come_from_a_secret_only_if_it_reproduces_the_log_commitment() {
    let w = common::vecgen_log::world();
    let st = &w.chain.states[3];
    let right = common::vecgen_log::secret("2");
    let keys = st.keys_from_secret(2, &right).unwrap();
    assert_eq!((keys.generation(), keys.vault_id()), (2, st.vault_id()));
    assert_eq!(keys.secret(), &right);
    // Another secret, the same secret read as another generation, a generation the log has not reached or has not begun.
    let refused = Err(SecretRefusal::SlotCommitmentMismatch);
    assert_eq!(st.keys_from_secret(2, &common::vecgen_log::secret("zz")).map(|_| ()), refused);
    assert_eq!(st.keys_from_secret(3, &right).map(|_| ()), refused);
    assert_eq!(st.keys_from_secret(4, &common::vecgen_log::secret("4")).map(|_| ()), refused);
    assert_eq!(st.keys_from_secret(0, &right).map(|_| ()), refused);
}

#[test]
fn a_new_device_draws_its_id_then_its_hpke_seed_and_refuses_a_key_off_the_curve() {
    let g: [u8; 65] = common::vecgen_log::world().a.p256;
    let (id, ikm) = ([7u8; 16], [9u8; 32]);
    let device = NewDevice::generate(&g, &mut Script::new([id.to_vec(), ikm.to_vec()])).unwrap();
    let (sk, pk) = hpke_seal::derive_keypair(&ikm);
    assert_eq!((device.id(), device.p256()), (&id, &g));
    assert_eq!((device.hpke_secret(), device.hpke_public()), (&sk, &pk));
    // A device that stored itself comes back as itself, its public key derived from its secret.
    let back = NewDevice::restore(id, &g, &sk).unwrap();
    assert_eq!((back.id(), back.hpke_public()), (&id, &pk));
    // A key that is no point of the curve is no device's key.
    let mut off = g;
    off[64] ^= 1;
    assert_eq!(NewDevice::generate(&off, &mut Script::new([])).map(|_| ()), Err(Error::P256PointInvalid));
    assert_eq!(NewDevice::restore(id, &off, &sk).map(|_| ()), Err(Error::P256PointInvalid));
    let mut not_uncompressed = g;
    not_uncompressed[0] = 2;
    assert_eq!(NewDevice::restore(id, &not_uncompressed, &sk).map(|_| ()), Err(Error::Sec1Encoding));
}

#[test]
fn an_offer_draws_s_then_m_and_the_qr_code_shows_them() {
    let w = common::vecgen_log::world();
    let device = NewDevice::restore(w.x.id, &w.x.p256, &w.x.hpke_sk).unwrap();
    let (s, m) = ([3u8; 32], [4u8; 16]);
    let offer = Offer::draw(&mut Script::new([s.to_vec(), m.to_vec()]));
    assert_eq!(offer.mailbox(), &m);
    let qr = pairing::encode_qr(&device, &offer, "phone").unwrap();
    assert_eq!((&qr[82..114], &qr[114..130]), (&s[..], &m[..]));
    assert_eq!(&qr[1..17], &w.x.id);
    assert_eq!(&qr[50..82], &w.x.hpke_pk);
}

#[test]
fn a_new_vault_draws_its_id_and_nothing_else() {
    let id = [5u8; 16];
    let st = State::new_vault(&mut Script::one(&id));
    assert_eq!((st.vault_id(), st.entries(), st.generation()), (&id, 0, 0));
}

#[test]
fn keys_of_another_vault_seal_no_batch() {
    let rig = Rig::new();
    let batch = Batch { vault_id: [9; 16], d: [3; 16], n: 1, prev: [0; 32], payload: b"x" };
    let got = envelope::seal_batch(&batch, &rig.keys, &[0; 64], &mut Script::one(&[4; 32]));
    assert_eq!(got, Err(Error::KeysOfAnotherVault));
    // The generation in the clear header is the keys'.
    let sealed = rig.seal(b"x");
    assert_eq!(&sealed[18..22], &1u32.to_be_bytes());
}
