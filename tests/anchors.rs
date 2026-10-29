//! External anchors (vectors/external/SOURCE.md): the primitives against RFC 9180 Appendix A, Wycheproof, and
//! the Ed25519 edge cases of Chalkias, Garillot and Nikolaenko. Each primitive matches its anchor; the spec's own
//! checks refuse on top of it, and the differences are counted here, never bent to agree.

mod common;

use aeyo_vault::{aead, ecdsa, eddsa, hpke_seal, keys, vectors};
use common::*;
use std::collections::BTreeMap;

/// RFC 7748 §5's clamp. `rust-hpke` holds an X25519 secret clamped, where RFC 9180 Appendix A lists `skRm` and
/// `skEm` as `DeriveKeyPair` returns them. They are one scalar to X25519, and the public keys are identical.
fn clamp(mut sk: [u8; 32]) -> [u8; 32] {
    sk[0] &= 248;
    sk[31] &= 127;
    sk[31] |= 64;
    sk
}

#[test]
fn rfc9180_appendix_a_base_and_psk() {
    let rows = load("external/rfc9180-appendix-a.json");
    let mut checked = 0;
    for row in rows.as_array().unwrap() {
        let mode = row["mode"].as_u64().unwrap();
        assert_eq!(
            (row["kem_id"].as_u64(), row["kdf_id"].as_u64(), row["aead_id"].as_u64()),
            (Some(32), Some(1), Some(3))
        );
        let (sk_r, pk_r) = hpke_seal::derive_keypair(&unhex(s(row, "ikmR")));
        assert_eq!(hex(&sk_r), hex(&clamp(unhex_n(s(row, "skRm")))), "mode {mode} skR");
        assert_eq!(hex(&pk_r), s(row, "pkRm"), "mode {mode} pkR");
        let ikm_e: [u8; 32] = unhex_n(s(row, "ikmE"));
        let (sk_e, pk_e) = hpke_seal::derive_keypair(&ikm_e);
        assert_eq!(hex(&sk_e), hex(&clamp(unhex_n(s(row, "skEm")))), "mode {mode} skE");
        assert_eq!(hex(&pk_e), s(row, "pkEm"), "mode {mode} pkE");

        let info = unhex(s(row, "info"));
        let first = &row["encryptions"][0];
        let (aad, pt, ct) = (unhex(s(first, "aad")), unhex(s(first, "pt")), s(first, "ct"));
        let sealed = match mode {
            0 => vectors::seal_base(&pk_r, &info, &aad, &pt, &mut Script::one(&ikm_e)).unwrap(),
            1 => vectors::seal_psk(
                &pk_r,
                &info,
                &aad,
                &pt,
                &unhex_n(s(row, "psk")),
                &unhex(s(row, "psk_id")),
                &mut Script::one(&ikm_e),
            )
            .unwrap(),
            m => panic!("mode {m}"),
        };
        assert_eq!(hex(&sealed.enc), s(row, "enc"), "mode {mode} enc");
        assert_eq!(hex(&sealed.ciphertext), ct, "mode {mode} ct");
        let opened = match mode {
            0 => hpke_seal::open_base(&sk_r, &sealed.enc, &info, &aad, &sealed.ciphertext).unwrap(),
            _ => hpke_seal::open_psk(
                &sk_r,
                &sealed.enc,
                &info,
                &aad,
                &sealed.ciphertext,
                &unhex_n(s(row, "psk")),
                &unhex(s(row, "psk_id")),
            )
            .unwrap(),
        };
        assert_eq!(opened, pt, "mode {mode} open");
        checked += 1;
    }
    assert_eq!(checked, 2, "RFC 9180 Appendix A rows for suite 0x0020/0x0001/0x0003, modes 0 and 1");
    println!("anchor rfc9180: {checked} rows (base, psk), enc and ct identical");
}

fn groups(file: &str) -> Vec<serde_json::Value> {
    load(file)["testGroups"].as_array().unwrap().clone()
}

#[test]
fn wycheproof_x25519_primitive_matches_and_spec_check_refuses_on_top() {
    let (mut primitive_ok, mut valid, mut acceptable) = (0, 0, 0);
    // flag -> (cases, refused by §4.4's validity check)
    let mut by_flag: BTreeMap<String, (u32, u32)> = BTreeMap::new();
    let mut differ = 0;
    for g in groups("external/x25519_test.json") {
        for t in g["tests"].as_array().unwrap() {
            let (private, public): ([u8; 32], [u8; 32]) = (unhex_n(s(t, "private")), unhex_n(s(t, "public")));
            let got = x25519_dalek::x25519(private, public);
            let expected = s(t, "shared");
            match s(t, "result") {
                "valid" => {
                    valid += 1;
                    assert_eq!(hex(&got), expected, "tcId {}", t["tcId"]);
                    primitive_ok += 1;
                }
                "acceptable" => {
                    acceptable += 1;
                    if hex(&got) == expected {
                        primitive_ok += 1;
                    } else {
                        differ += 1;
                    }
                }
                r => panic!("result {r}"),
            }
            let refused = keys::check_x25519_public(&public).is_err();
            for f in t["flags"].as_array().unwrap() {
                let e = by_flag.entry(f.as_str().unwrap().to_string()).or_default();
                e.0 += 1;
                e.1 += u32::from(refused);
            }
        }
    }
    println!(
        "anchor x25519: {valid} valid + {acceptable} acceptable; primitive agrees on {primitive_ok}, differs on {differ} acceptable"
    );
    for (flag, (n, r)) in &by_flag {
        println!("  flag {flag}: {n} cases, {r} refused by §4.4's check");
    }
    // Wycheproof's `valid` cases are all ordinary keys: none of them may be refused by the spec's check.
    assert_eq!(by_flag["Normal"].1, 0);
    assert_eq!(valid, 264);
    assert_eq!(acceptable, 254);
}

#[test]
fn wycheproof_ecdsa_p256_p1363_primitive_matches_and_low_s_refuses_on_top() {
    let (mut valid, mut invalid, mut high_s_valid) = (0, 0, 0);
    for g in groups("external/ecdsa_secp256r1_sha256_p1363_test.json") {
        let key: [u8; 65] = unhex_n(s(&g["publicKey"], "uncompressed"));
        for t in g["tests"].as_array().unwrap() {
            let msg = unhex(s(t, "msg"));
            let Ok(sig) = <[u8; 64]>::try_from(unhex(s(t, "sig"))) else {
                assert_eq!(s(t, "result"), "invalid", "tcId {}: a signature of the wrong length", t["tcId"]);
                invalid += 1;
                continue;
            };
            let verdict = ecdsa::verify_p256(&key, &msg, &sig);
            match s(t, "result") {
                "valid" => {
                    assert!(verdict.is_ok(), "tcId {} {}", t["tcId"], t["comment"]);
                    valid += 1;
                    if !ecdsa::is_low_s(&sig) {
                        high_s_valid += 1;
                        assert!(ecdsa::verify_p256_low_s(&key, &msg, &sig).is_err());
                        // normalization keeps a valid signature valid, and makes it low-S
                        let n = ecdsa::normalize_low_s(&sig);
                        assert!(ecdsa::is_low_s(&n));
                        assert!(ecdsa::verify_p256_low_s(&key, &msg, &n).is_ok(), "tcId {}", t["tcId"]);
                    } else {
                        assert!(ecdsa::verify_p256_low_s(&key, &msg, &sig).is_ok());
                    }
                }
                "invalid" => {
                    assert!(verdict.is_err(), "tcId {} {}", t["tcId"], t["comment"]);
                    invalid += 1;
                }
                r => panic!("result {r}"),
            }
        }
    }
    println!(
        "anchor ecdsa p256 p1363: {valid} valid ({high_s_valid} high-S, refused by §4.5's low-S rule), {invalid} invalid"
    );
    assert_eq!(valid + invalid, 262);
}

#[test]
fn wycheproof_chacha20_poly1305() {
    let (mut valid, mut invalid, mut skipped) = (0, 0, 0);
    for g in groups("external/chacha20_poly1305_test.json") {
        if g["ivSize"] != 96 || g["tagSize"] != 128 {
            skipped += g["tests"].as_array().unwrap().len();
            continue;
        }
        for t in g["tests"].as_array().unwrap() {
            let (key, iv): ([u8; 32], [u8; 12]) = (unhex_n(s(t, "key")), unhex_n(s(t, "iv")));
            let (aad, msg, ct, tag) = (unhex(s(t, "aad")), unhex(s(t, "msg")), unhex(s(t, "ct")), unhex(s(t, "tag")));
            let mut sealed = ct.clone();
            sealed.extend_from_slice(&tag);
            match s(t, "result") {
                "valid" => {
                    assert_eq!(aead::seal(&key, &iv, &aad, &msg), sealed, "tcId {}", t["tcId"]);
                    assert_eq!(aead::open(&key, &iv, &aad, &sealed).unwrap(), msg, "tcId {}", t["tcId"]);
                    valid += 1;
                }
                "invalid" => {
                    assert!(aead::open(&key, &iv, &aad, &sealed).is_err(), "tcId {}", t["tcId"]);
                    invalid += 1;
                }
                r => panic!("result {r}"),
            }
        }
    }
    println!(
        "anchor chacha20-poly1305: {valid} valid, {invalid} invalid, {skipped} skipped (iv or tag size the spec does not use)"
    );
    assert_eq!(valid + invalid + skipped, 325);
}

#[test]
fn wycheproof_hkdf_sha256() {
    let (mut valid, mut invalid) = (0, 0);
    for g in groups("external/hkdf_sha256_test.json") {
        for t in g["tests"].as_array().unwrap() {
            let size = t["size"].as_u64().unwrap() as usize;
            let got = vectors::hkdf(&unhex(s(t, "salt")), &unhex(s(t, "ikm")), &unhex(s(t, "info")), size);
            match s(t, "result") {
                "valid" => {
                    assert_eq!(hex(&got.unwrap()), s(t, "okm"), "tcId {}", t["tcId"]);
                    valid += 1;
                }
                "invalid" => {
                    assert!(got.is_err(), "tcId {}: a size over 255 × 32", t["tcId"]);
                    invalid += 1;
                }
                r => panic!("result {r}"),
            }
        }
    }
    println!("anchor hkdf-sha256: {valid} valid, {invalid} invalid (size over 255 x 32)");
    assert_eq!(valid + invalid, 86);
}

/// The rule's verdict on each of Chalkias et al.'s twelve cases, from the condition table in their README. Only
/// case 3 passes a rule that bounds S, rejects non-canonical and small-order A and R, and is cofactorless.
const EDGE_CASES: [(&str, Result<(), aeyo_vault::Error>); 12] = [
    ("0: small A and R, S = 0", Err(aeyo_vault::Error::Ed25519SmallOrderKey)),
    ("1: small A, mixed R", Err(aeyo_vault::Error::Ed25519SmallOrderKey)),
    ("2: mixed A, small R", Err(aeyo_vault::Error::Ed25519SmallOrderR)),
    ("3: mixed A and R, passes unless full order is checked", Ok(())),
    ("4: mixed A and R, fails the cofactorless equation", Err(aeyo_vault::Error::Ed25519EquationFails)),
    ("5: mixed A, order-L R, fails the cofactorless equation", Err(aeyo_vault::Error::Ed25519EquationFails)),
    ("6: S > L", Err(aeyo_vault::Error::Ed25519SNotReduced)),
    ("7: S >> L", Err(aeyo_vault::Error::Ed25519SNotReduced)),
    ("8: non-canonical small R, reduced for the hash", Err(aeyo_vault::Error::Ed25519REncoding)),
    ("9: non-canonical small R, not reduced for the hash", Err(aeyo_vault::Error::Ed25519REncoding)),
    ("10: non-canonical small A, reduced for the hash", Err(aeyo_vault::Error::Ed25519KeyEncoding)),
    ("11: non-canonical small A, not reduced for the hash", Err(aeyo_vault::Error::Ed25519KeyEncoding)),
];

#[test]
fn ed25519_speccheck_cases() {
    let cases = load("external/ed25519-speccheck-cases.json");
    let cases = cases.as_array().unwrap();
    assert_eq!(cases.len(), 12);
    for (i, c) in cases.iter().enumerate() {
        let (a, sig): ([u8; 32], [u8; 64]) = (unhex_n(s(c, "pub_key")), unhex_n(s(c, "signature")));
        let verdict = eddsa::verify(&a, &unhex(s(c, "message")), &sig);
        println!("anchor ed25519-speccheck {}: {verdict:?}", EDGE_CASES[i].0);
        assert_eq!(verdict, EDGE_CASES[i].1, "{}", EDGE_CASES[i].0);
    }
}

#[test]
fn wycheproof_ed25519() {
    // The rule is stricter than RFC 8032, so a signature Wycheproof marks valid must pass, and one it marks
    // invalid must fail. "acceptable" cases are counted.
    let (mut valid, mut invalid, mut acceptable_accepted, mut acceptable_refused) = (0, 0, 0, 0);
    for g in groups("external/ed25519_test.json") {
        let a: [u8; 32] = unhex_n(s(&g["publicKey"], "pk"));
        for t in g["tests"].as_array().unwrap() {
            let msg = unhex(s(t, "msg"));
            let Ok(sig) = <[u8; 64]>::try_from(unhex(s(t, "sig"))) else {
                assert_eq!(s(t, "result"), "invalid");
                invalid += 1;
                continue;
            };
            let verdict = eddsa::verify(&a, &msg, &sig);
            match s(t, "result") {
                "valid" => {
                    assert!(verdict.is_ok(), "tcId {} {}", t["tcId"], t["comment"]);
                    valid += 1;
                }
                "invalid" => {
                    assert!(verdict.is_err(), "tcId {} {}", t["tcId"], t["comment"]);
                    invalid += 1;
                }
                _ if verdict.is_ok() => acceptable_accepted += 1,
                _ => acceptable_refused += 1,
            }
        }
    }
    println!(
        "anchor wycheproof ed25519: {valid} valid accepted, {invalid} invalid refused, acceptable: {acceptable_accepted} accepted, {acceptable_refused} refused"
    );
}
