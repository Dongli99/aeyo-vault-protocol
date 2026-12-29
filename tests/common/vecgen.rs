//! The vector generator. Its inputs are fixed, labelled seeds (`seed("…")`); nothing is typed by hand but the
//! hex of well-known constants (RFC 8032's first test, the P-256 group order, `p`). Every expected value is
//! computed by an independent route where one exists (a loop for Padmé, p256's own arithmetic for signatures);
//! the rest is the library under test: the anchors check its primitives, and `tests/independent.rs` recomputes the
//! compositions from SPEC.md without it.

use super::{Script, hex, load, s as jstr, unhex, unhex_n};
use aeyo_vault::{aead, derive, ecdsa, eddsa, envelope, hpke_seal, keys, recovery, vectors};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use ring::digest;
use serde_json::{Map, Value, json};

/// `n` bytes from a labelled seed: SHA-256 of the label and a counter, concatenated.
pub fn stream(label: &str, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 32);
    let mut counter = 0u32;
    while out.len() < n {
        let mut input = format!("aeyo-vault test seed: {label}: ").into_bytes();
        input.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(digest::digest(&digest::SHA256, &input).as_ref());
        counter += 1;
    }
    out.truncate(n);
    out
}

pub fn seed<const N: usize>(label: &str) -> [u8; N] {
    stream(label, N).try_into().unwrap()
}

pub fn file(kind: &str, about: &str, vectors: Vec<Value>) -> Value {
    let mut m = Map::new();
    m.insert("kind".into(), json!(kind));
    m.insert("about".into(), json!(about));
    m.insert("vectors".into(), Value::Array(vectors));
    Value::Object(m)
}

pub fn err_name(e: aeyo_vault::Error) -> String {
    format!("{e:?}")
}

fn verdict<T>(r: Result<T, aeyo_vault::Error>) -> Value {
    match r {
        Ok(_) => json!("ok"),
        Err(e) => json!({ "error": err_name(e) }),
    }
}

// ---- generation.json: §4.2 ------------------------------------------------------------------------------------

fn generation() -> Value {
    let vault_id: [u8; 16] = seed("vault id A");
    let mut v = vec![];
    for (name, g, secret_label, vault) in [
        ("generation 1", 1u32, "secret A", vault_id),
        ("the same secret, generation 2", 2, "secret A", vault_id),
        ("the same secret, another vault", 1, "secret A", seed("vault id B")),
        ("generation 2^32 - 1", u32::MAX, "secret B", vault_id),
    ] {
        let secret: [u8; 32] = seed(secret_label);
        let k = derive::GenerationKeys::from_secret(&vault, g, &secret);
        v.push(json!({
            "name": name, "vault_id": hex(&vault), "generation": g, "secret": hex(&secret),
            "prk": hex(k.prk()), "batch_root": hex(k.batch_root()), "log_root": hex(k.log_root()), "commit": hex(k.commit()),
        }));
    }
    file(
        "generation",
        "§4.2: PRK_g = HKDF-Extract(vault_id, G_g); batch_root, log_root and commit are HKDF-Expand(PRK_g, label || u32(g), 32). Seeds are labelled 'secret A' and so on (see tests/common/vecgen.rs).",
        v,
    )
}

// ---- object.json: §4.3 ----------------------------------------------------------------------------------------

fn object() -> Value {
    let batch_root: [u8; 32] = seed("object batch_root");
    let r: [u8; 32] = seed("object r");
    let aad = stream("object aad", 78);
    let plaintext = stream("object plaintext", 100);
    let key = vectors::object_key(&batch_root, &r);
    let sealed = aead::seal_object(&key, &aad, &plaintext);
    let mut v = vec![json!({
        "name": "a sealed object", "batch_root": hex(&batch_root), "r": hex(&r), "aad": hex(&aad),
        "plaintext": hex(&plaintext), "object_key": hex(&key), "sealed": hex(&sealed), "open": "ok",
    })];
    let mut flip = |name: &str, key: [u8; 32], aad: &[u8], sealed: &[u8]| {
        v.push(json!({
            "name": name, "object_key": hex(&key), "aad": hex(aad), "sealed": hex(sealed),
            "open": { "error": err_name(aead::open_object(&key, aad, sealed).unwrap_err()) },
        }));
    };
    let mut bad = sealed.clone();
    bad[0] ^= 1;
    flip("a ciphertext byte changed", key, &aad, &bad);
    let mut bad = sealed.clone();
    *bad.last_mut().unwrap() ^= 1;
    flip("a tag byte changed", key, &aad, &bad);
    let mut bad_aad = aad.clone();
    bad_aad[0] ^= 1;
    flip("the header (associated data) changed", key, &bad_aad, &sealed);
    flip("another batch_root's key", vectors::object_key(&seed("other root"), &r), &aad, &sealed);
    flip("another r", vectors::object_key(&batch_root, &seed("other r")), &aad, &sealed);
    file(
        "object",
        "§4.3: K_obj = HKDF(salt = r, IKM = batch_root, info = 'aeyo-vault/1 object key'); ChaCha20-Poly1305 with a 12-byte zero nonce, AAD the clear header; the sealed form is the ciphertext then the 16-byte tag.",
        v,
    )
}

// ---- hpke.json: §4.4 ------------------------------------------------------------------------------------------

fn hpke() -> Value {
    let vault_id: [u8; 16] = seed("hpke vault id");
    let (sk_r, pk_r) = hpke_seal::derive_keypair(&seed::<32>("hpke recipient ikm"));
    let mut slot_info = b"aeyo-vault/1 slot".to_vec();
    slot_info.extend_from_slice(&vault_id);
    slot_info.extend_from_slice(&7u64.to_be_bytes());
    slot_info.extend_from_slice(&3u32.to_be_bytes());
    slot_info.extend_from_slice(&seed::<16>("hpke slot label"));
    let head = stream("hpke entry head", 40);
    let secret: [u8; 32] = seed("hpke generation secret");
    let ikm_e: [u8; 32] = seed("hpke ephemeral ikm");

    let mut v = vec![];
    let base = vectors::seal_base(&pk_r, &slot_info, &head, &secret, &mut Script::one(&ikm_e)).unwrap();
    v.push(json!({
        "name": "a slot (base mode)", "mode": "base", "sk_r": hex(&sk_r), "pk_r": hex(&pk_r), "info": hex(&slot_info),
        "aad": hex(&head), "plaintext": hex(&secret), "ikm_e": hex(&ikm_e), "enc": hex(&base.enc),
        "ciphertext": hex(&base.ciphertext), "open": "ok",
    }));

    let m: [u8; 16] = seed("hpke mailbox id");
    let mut pairing_info = b"aeyo-vault/1 pairing".to_vec();
    pairing_info.extend_from_slice(&m);
    let psk: [u8; 32] = seed("hpke pairing secret");
    let message = stream("hpke pairing message", 300);
    let psk_sealed =
        vectors::seal_psk(&pk_r, &pairing_info, &[], &message, &psk, &pairing_info, &mut Script::one(&ikm_e)).unwrap();
    v.push(json!({
        "name": "a pairing message (PSK mode, info and psk_id the same, aad empty)", "mode": "psk",
        "sk_r": hex(&sk_r), "pk_r": hex(&pk_r), "info": hex(&pairing_info), "psk": hex(&psk), "psk_id": hex(&pairing_info),
        "aad": "", "plaintext": hex(&message), "ikm_e": hex(&ikm_e), "enc": hex(&psk_sealed.enc),
        "ciphertext": hex(&psk_sealed.ciphertext), "open": "ok",
    }));

    // Opening refusals.
    let tamper = |name: &str,
                  mode: &str,
                  info: &[u8],
                  aad: &[u8],
                  enc: &[u8; 32],
                  ct: &[u8],
                  psk: &[u8; 32],
                  sealed_with_psk: bool| {
        let r = if sealed_with_psk {
            hpke_seal::open_psk(&sk_r, enc, info, aad, ct, psk, &pairing_info)
        } else {
            hpke_seal::open_base(&sk_r, enc, info, aad, ct)
        };
        json!({
            "name": name, "mode": mode, "sk_r": hex(&sk_r), "info": hex(info), "aad": hex(aad), "enc": hex(enc),
            "ciphertext": hex(ct), "psk": hex(psk), "psk_id": hex(&pairing_info),
            "open": { "error": err_name(r.unwrap_err()) },
        })
    };
    let mut bad_info = slot_info.clone();
    bad_info[0] ^= 1;
    let mut bad_aad = head.clone();
    bad_aad[0] ^= 1;
    let mut bad_ct = base.ciphertext.clone();
    bad_ct[0] ^= 1;
    let mut bad_enc = base.enc;
    bad_enc[0] ^= 1;
    v.push(tamper("a slot, info changed", "base", &bad_info, &head, &base.enc, &base.ciphertext, &[0; 32], false));
    v.push(tamper("a slot, aad changed", "base", &slot_info, &bad_aad, &base.enc, &base.ciphertext, &[0; 32], false));
    v.push(tamper("a slot, ciphertext changed", "base", &slot_info, &head, &base.enc, &bad_ct, &[0; 32], false));
    v.push(tamper(
        "a slot, encapsulated key changed",
        "base",
        &slot_info,
        &head,
        &bad_enc,
        &base.ciphertext,
        &[0; 32],
        false,
    ));
    let mut bad_psk = psk;
    bad_psk[0] ^= 1;
    v.push(tamper(
        "a pairing message, another psk",
        "psk",
        &pairing_info,
        &[],
        &psk_sealed.enc,
        &psk_sealed.ciphertext,
        &bad_psk,
        true,
    ));
    v.push(tamper(
        "a pairing message opened as base mode",
        "base",
        &pairing_info,
        &[],
        &psk_sealed.enc,
        &psk_sealed.ciphertext,
        &psk,
        false,
    ));

    // Encapsulation refusal: a recipient of low order gives an all-zero shared secret.
    let zero_pk = [0u8; 32];
    let e = vectors::seal_base(&zero_pk, &slot_info, &head, &secret, &mut Script::one(&ikm_e)).unwrap_err();
    v.push(json!({
        "name": "a recipient key of low order (the u = 0 key): encapsulation fails; §4.4's check refuses such a key first",
        "mode": "base", "pk_r": hex(&zero_pk), "info": hex(&slot_info), "aad": hex(&head), "plaintext": hex(&secret),
        "ikm_e": hex(&ikm_e), "seal": { "error": err_name(e) },
    }));
    file(
        "hpke",
        "§4.4: single-shot HPKE, suite 0x0020/0x0001/0x0003. The ephemeral key is DeriveKeyPair(ikm_e). Secret keys are as RFC 7748 §5 clamps them; RFC 9180's skRm is the same scalar before clamping.",
        v,
    )
}

// ---- x25519.json: §4.4 ----------------------------------------------------------------------------------------

fn x25519() -> Value {
    let p_le = |low: u8| {
        let mut b = [0xffu8; 32];
        b[0] = low;
        b[31] = 0x7f;
        b
    };
    let mut basepoint = [0u8; 32];
    basepoint[0] = 9;
    let mut one = [0u8; 32];
    one[0] = 1;
    let mut with_top = basepoint;
    with_top[31] |= 0x80;
    let order8: [[u8; 32]; 2] = [
        unhex_n("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        unhex_n("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
    ];
    let mut random: [u8; 32] = seed("x25519 random key");
    random[31] &= 0x7f;
    let cases: Vec<(&str, [u8; 32])> = vec![
        ("the base point, u = 9", basepoint),
        ("a random key", random),
        ("p - 2, the largest u below p - 1", p_le(0xeb)),
        ("the top bit set", with_top),
        ("all 0xff: the top bit set", [0xff; 32]),
        ("2^255 - 1, u >= p", p_le(0xff)),
        ("p, an alias of 0", p_le(0xed)),
        ("p + 1, an alias of 1", p_le(0xee)),
        ("p + 9, an alias of the base point", p_le(0xf6)),
        ("u = 0, order 4", [0; 32]),
        ("u = 1, order 1", one),
        ("p - 1, order 2", p_le(0xec)),
        ("a point of order 8, first of libsodium's two", order8[0]),
        ("a point of order 8, second of libsodium's two", order8[1]),
    ];
    let v = cases
        .into_iter()
        .map(
            |(name, key)| json!({ "name": name, "key": hex(&key), "expect": verdict(keys::check_x25519_public(&key)) }),
        )
        .collect();
    file(
        "x25519-key",
        "§4.4: a valid X25519 public key has the top bit 0, u < p, and is not 0, 1, p - 1 or either point of order 8. The checks run in that order, and each key here breaks one.",
        v,
    )
}

// ---- sec1.json: §4.6 ------------------------------------------------------------------------------------------

pub fn p256_key(label: &str) -> SigningKey {
    SigningKey::from_bytes(&seed::<32>(label).into()).unwrap()
}

pub fn public_key(sk: &SigningKey) -> [u8; 65] {
    sk.verifying_key().to_sec1_point(false).as_bytes().try_into().unwrap()
}

fn sec1() -> Value {
    let mut v = vec![];
    let g_compressed: [u8; 33] = unhex_n("036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296");
    let mut compressed = vec![("the P-256 generator", g_compressed)];
    for label in ["sec1 key A", "sec1 key B", "sec1 key C"] {
        let u = public_key(&p256_key(label));
        let mut c = [0u8; 33];
        c[0] = 2 + (u[64] & 1);
        c[1..].copy_from_slice(&u[1..33]);
        compressed.push((label, c));
    }
    for (name, c) in &compressed {
        v.push(json!({ "name": name, "op": "decompress", "input": hex(c), "expect": match keys::decompress_p256(c) {
            Ok(u) => json!({ "uncompressed": hex(&u) }), Err(e) => json!({ "error": err_name(e) }) } }));
    }
    // x with no y: the first x from a seed that is off the curve.
    let off_curve = (0u32..)
        .map(|i| {
            let mut c = [0u8; 33];
            c[0] = 2;
            c[1..].copy_from_slice(&stream(&format!("sec1 x search {i}"), 32));
            c
        })
        .find(|c| keys::decompress_p256(c).is_err())
        .unwrap();
    let mut x_not_below_p = [0xffu8; 33];
    x_not_below_p[0] = 3;
    let mut tag04 = g_compressed;
    tag04[0] = 4;
    let mut tag00 = g_compressed;
    tag00[0] = 0;
    for (name, c) in [
        ("an x that has no y", off_curve),
        ("x >= p", x_not_below_p),
        ("tag 04 on 33 bytes", tag04),
        ("tag 00 on 33 bytes (the identity has only the one-byte encoding 00)", tag00),
    ] {
        v.push(
            json!({ "name": name, "op": "decompress", "input": hex(&c), "expect": verdict(keys::decompress_p256(&c)) }),
        );
    }

    let valid = public_key(&p256_key("sec1 key A"));
    let mut flipped_y = valid;
    flipped_y[64] ^= 1;
    let mut tag02 = valid;
    tag02[0] = 2;
    let mut zeros = [0u8; 65];
    zeros[0] = 4;
    for (name, u) in [
        ("a valid uncompressed key", valid),
        ("y changed: off the curve", flipped_y),
        ("tag 02 on 65 bytes", tag02),
        ("tag 00 on 65 bytes", [0u8; 65]),
        ("(0, 0): off the curve", zeros),
    ] {
        v.push(json!({ "name": name, "op": "validate", "input": hex(&u), "expect": verdict(keys::validate_p256_uncompressed(&u)) }));
    }
    file(
        "sec1",
        "§4.6, §6.4: 'decompress' turns a 33-byte SEC1 compressed P-256 key into the 65-byte uncompressed one; 'validate' checks a 65-byte one is a point of the curve other than the identity.",
        v,
    )
}

// ---- ecdsa.json: §4.5 -----------------------------------------------------------------------------------------

/// `n - s` for a signature's `s`, so a low-S signature becomes high-S, computed by p256's arithmetic.
pub fn flip_s(sig: &Signature) -> [u8; 64] {
    let (r, s) = (sig.r().to_bytes(), (-*sig.s().as_ref()).to_bytes());
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&r);
    out[32..].copy_from_slice(&s);
    out
}

/// A deterministic (RFC 6979) signature as a platform gives it: `s` in either half.
pub fn sign_raw(sk: &SigningKey, message: &[u8]) -> [u8; 64] {
    let sig: Signature = sk.sign(message);
    sig.to_bytes().into()
}

/// A deterministic (RFC 6979) signature with `s` in the low half, the form an entry carries.
pub fn sign_low_s(sk: &SigningKey, message: &[u8]) -> [u8; 64] {
    let sig: Signature = sk.sign(message);
    let sig = sig.normalize_s();
    sig.to_bytes().into()
}

fn ecdsa_vectors() -> Value {
    let sk = p256_key("ecdsa key");
    let pk = public_key(&sk);
    let message = stream("ecdsa message", 64);
    let sig: Signature = sk.sign(&message);
    let low = sig.normalize_s();
    let low_bytes: [u8; 64] = low.to_bytes().into();
    let high_bytes = flip_s(&low);

    let mut v = vec![];
    let mut verify = |name: &str, msg: &[u8], sig: &[u8; 64]| {
        for mode in ["batch", "entry"] {
            let r = if mode == "batch" {
                ecdsa::verify_p256(&pk, msg, sig)
            } else {
                ecdsa::verify_p256_low_s(&pk, msg, sig)
            };
            v.push(json!({ "name": name, "op": "verify", "mode": mode, "public_key": hex(&pk), "message": hex(msg), "signature": hex(sig), "expect": verdict(r) }));
        }
    };
    verify("a low-S signature", &message, &low_bytes);
    verify(
        "the same signature with s replaced by n - s (high-S): a batch takes it, an entry refuses it",
        &message,
        &high_bytes,
    );
    let mut other = message.clone();
    other[0] ^= 1;
    verify("a changed message", &other, &low_bytes);
    let mut bad = low_bytes;
    bad[0] ^= 1;
    verify("a changed r", &message, &bad);
    let mut zero_r = low_bytes;
    zero_r[..32].fill(0);
    verify("r = 0", &message, &zero_r);
    let mut zero_s = low_bytes;
    zero_s[32..].fill(0);
    verify("s = 0", &message, &zero_s);

    let cases = [
        ("s = (n - 1) / 2, the largest low s", "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8"),
        (
            "s = (n - 1) / 2 + 1, the smallest high s",
            "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a9",
        ),
        ("s = n - 1", "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550"),
        ("s = 1", "0000000000000000000000000000000000000000000000000000000000000001"),
    ];
    for (name, s_hex) in cases {
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&seed::<32>("ecdsa normalize r"));
        sig[32..].copy_from_slice(&unhex(s_hex));
        v.push(json!({ "name": name, "op": "normalize", "signature": hex(&sig),
            "low_s": ecdsa::is_low_s(&sig), "normalized": hex(&ecdsa::normalize_low_s(&sig)) }));
    }
    file(
        "ecdsa-p256",
        "§4.5: ECDSA P-256 with SHA-256, the 64-byte r || s form. 'batch' mode is FIPS 186-5 verification; 'entry' mode refuses a high-S signature first. 'normalize' gives the low-S form (s <= floor(n/2) = 7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8).",
        v,
    )
}

// ---- ed25519.json: §4.5 ---------------------------------------------------------------------------------------

fn l_le() -> [u8; 32] {
    unhex_n("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
}

pub fn add_l(s: &[u8]) -> [u8; 32] {
    let l = l_le();
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let t = u16::from(s[i]) + u16::from(l[i]) + carry;
        out[i] = t as u8;
        carry = t >> 8;
    }
    out
}

fn ed25519() -> Value {
    let mut v = vec![];
    // RFC 8032 §7.1, test 1.
    let rfc_seed: [u8; 32] = unhex_n("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let rfc_pk = eddsa::public_key(&rfc_seed);
    let rfc_sig = eddsa::sign(&rfc_seed, &[]);
    v.push(json!({ "name": "RFC 8032 §7.1 test 1", "op": "sign", "seed": hex(&rfc_seed), "public_key": hex(&rfc_pk), "message": "", "signature": hex(&rfc_sig) }));
    let seed_a: [u8; 32] = seed("ed25519 key A");
    let pk_a = eddsa::public_key(&seed_a);
    let msg = stream("ed25519 message", 80);
    let sig_a = eddsa::sign(&seed_a, &msg);
    v.push(json!({ "name": "a signature", "op": "sign", "seed": hex(&seed_a), "public_key": hex(&pk_a), "message": hex(&msg), "signature": hex(&sig_a) }));

    let verify = |name: &str, a: &[u8; 32], msg: &[u8], sig: &[u8; 64]| json!({ "name": name, "op": "verify", "public_key": hex(a), "message": hex(msg), "signature": hex(sig), "expect": verdict(eddsa::verify(a, msg, sig)) });
    v.push(verify("RFC 8032 test 1 verifies", &rfc_pk, &[], &rfc_sig));
    v.push(verify("a signature verifies", &pk_a, &msg, &sig_a));
    let mut other = msg.clone();
    other[0] ^= 1;
    v.push(verify("rule 4: a changed message", &pk_a, &other, &sig_a));
    let mut s_plus_l = sig_a;
    s_plus_l[32..].copy_from_slice(&add_l(&sig_a[32..]));
    v.push(verify("rule 1: S + L, the same signature in a non-reduced form", &pk_a, &msg, &s_plus_l));
    let identity = {
        let mut b = [0u8; 32];
        b[0] = 1;
        b
    };
    let mut small_r = sig_a;
    small_r[..32].copy_from_slice(&identity);
    v.push(verify("rule 3: R is the identity, of small order", &pk_a, &msg, &small_r));
    v.push(verify("rule 3: A is the identity, of small order", &identity, &msg, &sig_a));
    let mut y_not_below_p = [0xffu8; 32];
    y_not_below_p[0] = 0xee;
    y_not_below_p[31] = 0x7f;
    let mut bad_r = sig_a;
    bad_r[..32].copy_from_slice(&y_not_below_p);
    v.push(verify("rule 2: R has y = p + 1 (an alias of the identity)", &pk_a, &msg, &bad_r));
    v.push(verify("rule 2: A has y = p + 1 (an alias of the identity)", &y_not_below_p, &msg, &sig_a));
    let mut x0_signed = identity;
    x0_signed[31] |= 0x80;
    v.push(verify("rule 2: A has x = 0 with its sign bit set", &x0_signed, &msg, &sig_a));
    let no_point = (0u32..)
        .map(|i| -> [u8; 32] {
            let mut b = seed(&format!("ed25519 y search {i}"));
            b[31] &= 0x7f;
            b
        })
        .find(|b| curve25519_dalek::edwards::CompressedEdwardsY(*b).decompress().is_none())
        .unwrap();
    v.push(verify("rule 2: A is a y with no x", &no_point, &msg, &sig_a));

    // Chalkias, Garillot and Nikolaenko's twelve cases (vectors/external/ed25519-speccheck-cases.json).
    let cases = load("external/ed25519-speccheck-cases.json");
    for (i, c) in cases.as_array().unwrap().iter().enumerate() {
        let (a, sig): ([u8; 32], [u8; 64]) = (unhex_n(jstr(c, "pub_key")), unhex_n(jstr(c, "signature")));
        v.push(verify(&format!("Chalkias et al. case {i}"), &a, &unhex(jstr(c, "message")), &sig));
    }
    file(
        "ed25519",
        "§4.5: one verification rule: S < L; A and R canonical and decoding; neither of small order; the cofactorless equation. 'expect' names the first rule that fails. 'sign' vectors are RFC 8032 signing, deterministic.",
        v,
    )
}

// ---- size-class.json: §5.4 ------------------------------------------------------------------------------------

/// Padmé by a loop, not by the library's bit tricks: the independent route for this table.
fn padme(l: u64) -> u64 {
    if l <= 4096 {
        return 4096;
    }
    let mut e = 0u64;
    while (1u64 << (e + 1)) <= l {
        e += 1;
    }
    let mut s = 0u64;
    while (1u64 << (s + 1)) <= e {
        s += 1;
    }
    let z = e - (s + 1);
    let mask = (1u64 << z) - 1;
    (l + mask) & !mask
}

fn size_class() -> Value {
    let lengths = [
        196u64,
        4095,
        4096,
        4097,
        4351,
        4352,
        4353,
        5000,
        8191,
        8192,
        8193,
        10000,
        65536,
        100_000,
        1 << 20,
        (1 << 20) + 1,
        16 << 20,
    ];
    let v = lengths.iter().map(|&l| json!({ "unpadded": l, "class": padme(l) })).collect();
    file(
        "size-class",
        "§5.4: the envelope length an unpadded length is padded to: 4096 up to 4096, then Padmé. 196 is the smallest unpadded envelope (78 + 38 + 0 + 64 + 16).",
        v,
    )
}

// ---- envelope.json: §5 ----------------------------------------------------------------------------------------

struct Fixture {
    keys: derive::GenerationKeys,
    vault_id: [u8; 16],
    d: [u8; 16],
    generation: u32,
    secret: [u8; 32],
    batch_root: [u8; 32],
    sk: SigningKey,
    pk: [u8; 65],
}

fn fixture() -> Fixture {
    let vault_id: [u8; 16] = seed("envelope vault id");
    let secret: [u8; 32] = seed("envelope generation secret");
    let generation = 2;
    let keys = derive::GenerationKeys::from_secret(&vault_id, generation, &secret);
    let batch_root = *keys.batch_root();
    let sk = p256_key("envelope author key");
    let pk = public_key(&sk);
    Fixture { keys, vault_id, d: seed("envelope author id"), generation, secret, batch_root, sk, pk }
}

fn lookup_json(f: &Fixture) -> Value {
    json!({ "batch_root": hex(&f.batch_root), "author_key": hex(&f.pk) })
}

fn positive(f: &Fixture, name: &str, n: u64, prev: [u8; 32], payload_len: usize, high_s: bool) -> (Value, [u8; 32]) {
    let payload = stream(&format!("envelope payload {name}"), payload_len);
    let r: [u8; 32] = seed(&format!("envelope r {name}"));
    let batch = envelope::Batch { vault_id: f.vault_id, d: f.d, n, prev, payload: &payload };
    let m = batch.signed_message().unwrap();
    let sig: Signature = f.sk.sign(&m);
    let sig_bytes: [u8; 64] = if high_s { flip_s(&sig.normalize_s()) } else { sig.to_bytes().into() };
    let sealed = envelope::seal_batch(&batch, &f.keys, &sig_bytes, &mut Script::one(&r)).unwrap();
    let hash = batch.hash().unwrap();
    let unpadded = (envelope::HEADER_LEN + 38 + payload_len + 64 + 16) as u64;
    let v = json!({
        "name": name, "vault_id": hex(&f.vault_id), "d": hex(&f.d), "n": n, "prev": hex(&prev), "payload": hex(&payload),
        "generation": f.generation, "generation_secret": hex(&f.secret), "batch_root": hex(&f.batch_root), "r": hex(&r),
        "author_key": hex(&f.pk), "signed_message": hex(&m), "batch_hash": hex(&hash), "signature": hex(&sig_bytes),
        "unpadded_length": unpadded, "envelope_length": sealed.len(), "envelope": hex(&sealed),
        "verdict": "accept",
    });
    (v, hash)
}

/// Rebuilds the sealed inner plaintext of a fixture batch by hand, so a negative vector can break exactly one rule.
fn raw_envelope(f: &Fixture, n: u64, r: &[u8; 32], inner: &[u8]) -> Vec<u8> {
    let header =
        envelope::Header { vault_id: f.vault_id, generation: f.generation, d: f.d, n, r: *r, latest: None }.encode();
    let mut out = header.to_vec();
    out.extend_from_slice(&aead::seal_object(&vectors::object_key(&f.batch_root, r), &header, inner));
    out
}

fn envelope_vectors() -> Value {
    let f = fixture();
    let mut v = vec![];
    let (p1, h1) = positive(&f, "the first batch, n = 1 (prev zeros), a small payload", 1, [0; 32], 100, false);
    v.push(p1);
    let (p2, h2) =
        positive(&f, "n = 2 with prev the first batch's hash; unpadded length 4096 exactly", 2, h1, 3900, false);
    v.push(p2);
    let (p3, h3) =
        positive(&f, "unpadded length 4097, the first past the floor: padded by Padme to 4352", 3, h2, 3901, false);
    v.push(p3);
    let (p4, h4) = positive(&f, "an empty payload, the smallest envelope", 4, h3, 0, false);
    v.push(p4);
    let (p5, h5) = positive(&f, "a payload of 20000 bytes, in Padme's range", 5, h4, 20000, false);
    v.push(p5);
    let (p6, _) = positive(
        &f,
        "a batch signed with a high-S signature: accepted, since a batch's hash covers no signature",
        6,
        h5,
        50,
        true,
    );
    v.push(p6);

    // Negative and hold vectors, each built from the fixture and breaking one rule.
    let n = 9u64;
    let prev = [0x11u8; 32];
    let payload = stream("envelope negative payload", 200);
    let batch = envelope::Batch { vault_id: f.vault_id, d: f.d, n, prev, payload: &payload };
    let m = batch.signed_message().unwrap();
    let sig: [u8; 64] = {
        let s: Signature = f.sk.sign(&m);
        s.to_bytes().into()
    };
    let r: [u8; 32] = seed("envelope negative r");
    let good = envelope::seal_batch(&batch, &f.keys, &sig, &mut Script::one(&r)).unwrap();
    let inner_prefix = batch.inner_prefix().unwrap();
    let class_inner = |extra: i64| -> usize {
        let unpadded = (78 + inner_prefix.len() + 64 + 16) as u64;
        ((envelope::size_class(unpadded) as i64) - 78 - 16 + extra) as usize
    };
    let inner_with = |sig: &[u8; 64], total: usize, pad: u8| {
        let mut inner = inner_prefix.clone();
        inner.extend_from_slice(sig);
        inner.resize(total, pad);
        inner
    };

    let mut neg = |name: &str, bytes: Vec<u8>, lookup: Value, vault_id: &[u8; 16], verdict: Value| {
        v.push(json!({ "name": name, "vault_id": hex(vault_id), "envelope": hex(&bytes), "lookup": lookup, "verdict": verdict }));
    };
    let ok_lookup = lookup_json(&f);
    let refuse = |why: &str| json!({ "refuse": why });
    let hold = |why: &str| json!({ "hold": why });

    let mut b = good.clone();
    b[0] = 2;
    neg(
        "hold: a format version this build does not know",
        b,
        ok_lookup.clone(),
        &f.vault_id,
        hold("UnknownFormatVersion"),
    );
    let mut b = good.clone();
    b[1] = 2;
    neg("hold: an object kind this build does not know", b, ok_lookup.clone(), &f.vault_id, hold("UnknownObjectKind"));
    let mut b = good.clone();
    b[2] ^= 1;
    neg(
        "refuse: a vault id that is not this vault's",
        b.clone(),
        ok_lookup.clone(),
        &f.vault_id,
        refuse("VaultMismatch"),
    );
    neg(
        "hold: the generation is not reachable yet",
        good.clone(),
        json!("unreachable"),
        &f.vault_id,
        hold("GenerationUnreachable"),
    );
    neg(
        "refuse: the author is not a member in that generation",
        good.clone(),
        json!("not-member"),
        &f.vault_id,
        refuse("AuthorNotMember"),
    );
    let mut b = good.clone();
    b[good.len() - 1] ^= 1;
    neg("refuse: a tag byte changed", b, ok_lookup.clone(), &f.vault_id, refuse("AuthenticationFailed"));
    let mut b = good.clone();
    b[40] ^= 1;
    neg(
        "refuse: a header byte changed (the associated data)",
        b,
        ok_lookup.clone(),
        &f.vault_id,
        refuse("AuthenticationFailed"),
    );
    neg(
        "refuse: shorter than a header and a tag",
        good[..90].to_vec(),
        ok_lookup.clone(),
        &f.vault_id,
        refuse("FieldsOverrun"),
    );

    let mut inner = inner_with(&sig, class_inner(0), 0);
    inner[0] = 2;
    neg(
        "hold: an inner version this build does not know",
        raw_envelope(&f, n, &r, &inner),
        ok_lookup.clone(),
        &f.vault_id,
        hold("UnknownInnerVersion"),
    );
    let mut inner = inner_with(&sig, class_inner(0), 0);
    inner[1] = 2;
    neg(
        "hold: an inner kind this build does not know",
        raw_envelope(&f, n, &r, &inner),
        ok_lookup.clone(),
        &f.vault_id,
        hold("UnknownInnerKind"),
    );
    let mut inner = inner_with(&sig, class_inner(0), 0);
    inner[34..38].copy_from_slice(&0xffff_ffffu32.to_be_bytes());
    neg(
        "refuse: a payload length that overruns the inner plaintext",
        raw_envelope(&f, n, &r, &inner),
        ok_lookup.clone(),
        &f.vault_id,
        refuse("FieldsOverrun"),
    );
    let inner = vec![1u8, 1];
    neg(
        "refuse: an inner plaintext too short for its fixed fields",
        raw_envelope(&f, n, &r, &inner),
        ok_lookup.clone(),
        &f.vault_id,
        refuse("FieldsOverrun"),
    );
    let inner = inner_with(&sig, class_inner(1), 0);
    neg(
        "refuse: padded one byte past the size class",
        raw_envelope(&f, n, &r, &inner),
        ok_lookup.clone(),
        &f.vault_id,
        refuse("LengthNotClass"),
    );
    let inner = inner_with(&sig, class_inner(-1), 0);
    neg(
        "refuse: padded one byte short of the size class",
        raw_envelope(&f, n, &r, &inner),
        ok_lookup.clone(),
        &f.vault_id,
        refuse("LengthNotClass"),
    );
    let mut unpadded_inner = inner_prefix.clone();
    unpadded_inner.extend_from_slice(&sig);
    neg(
        "refuse: not padded at all",
        raw_envelope(&f, n, &r, &unpadded_inner),
        ok_lookup.clone(),
        &f.vault_id,
        refuse("LengthNotClass"),
    );
    let mut inner = inner_with(&sig, class_inner(0), 0);
    let last = inner.len() - 1;
    inner[last] = 1;
    neg(
        "refuse: the last padding byte is not zero",
        raw_envelope(&f, n, &r, &inner),
        ok_lookup.clone(),
        &f.vault_id,
        refuse("PaddingNotZero"),
    );
    let mut inner = inner_with(&sig, class_inner(0), 0);
    inner[inner_prefix.len() + 64] = 1;
    neg(
        "refuse: the first padding byte is not zero",
        raw_envelope(&f, n, &r, &inner),
        ok_lookup.clone(),
        &f.vault_id,
        refuse("PaddingNotZero"),
    );
    let mut bad_sig = sig;
    bad_sig[10] ^= 1;
    let inner = inner_with(&bad_sig, class_inner(0), 0);
    neg(
        "refuse: a signature that does not verify",
        raw_envelope(&f, n, &r, &inner),
        ok_lookup.clone(),
        &f.vault_id,
        refuse("SignatureInvalid"),
    );
    let other = p256_key("envelope other author");
    let other_sig: [u8; 64] = {
        let s: Signature = other.sign(&m);
        s.to_bytes().into()
    };
    let inner = inner_with(&other_sig, class_inner(0), 0);
    neg(
        "refuse: signed by another key than the log lists for the author",
        raw_envelope(&f, n, &r, &inner),
        ok_lookup.clone(),
        &f.vault_id,
        refuse("SignatureInvalid"),
    );
    let wrong_n_envelope = raw_envelope(&f, n + 1, &r, &inner_with(&sig, class_inner(0), 0));
    neg(
        "refuse: the header's n differs from the n that was signed",
        wrong_n_envelope,
        ok_lookup.clone(),
        &f.vault_id,
        refuse("SignatureInvalid"),
    );
    let zero_batch = envelope::Batch { vault_id: f.vault_id, d: f.d, n: 0, prev, payload: &payload };
    let zero_sig: [u8; 64] = {
        let s: Signature = f.sk.sign(&zero_batch.signed_message().unwrap());
        s.to_bytes().into()
    };
    neg(
        "refuse: n is 0, signed and sealed as if it were a batch number",
        raw_envelope(&f, 0, &r, &inner_with(&zero_sig, class_inner(0), 0)),
        ok_lookup.clone(),
        &f.vault_id,
        refuse("BatchNumberZero"),
    );

    file(
        "envelope",
        "§5: 'accept' vectors give every input and every derived byte; the others give an envelope, the vault it arrives at, the keys its header selects ('lookup': keys, 'unreachable' or 'not-member'), and the verdict: a refusal with its reason, or a hold. Each negative breaks one rule.",
        v,
    )
}

// ---- envelope-seal.json: §5.1, §13.3 ---------------------------------------------------------------------------

fn envelope_seal_vectors() -> Value {
    let f = fixture();
    let signature: [u8; 64] = seed("envelope-seal signature, not verified");
    let r: [u8; 32] = seed("envelope-seal r");
    let mut v = vec![];
    let mut case = |name: &str, n: u64, prev: [u8; 32], payload_zeros: usize| {
        let payload = vec![0u8; payload_zeros];
        let batch = envelope::Batch { vault_id: f.vault_id, d: f.d, n, prev, payload: &payload };
        let result = match envelope::seal_batch(&batch, &f.keys, &signature, &mut Script::one(&r)) {
            Ok(e) => json!({
                "envelope_length": e.len(), "envelope_sha256": hex(digest::digest(&digest::SHA256, &e).as_ref()),
            }),
            Err(e) => json!({ "error": err_name(e) }),
        };
        v.push(json!({
            "name": name, "vault_id": hex(&f.vault_id), "d": hex(&f.d), "n": n, "prev": hex(&prev),
            "payload_zeros": payload_zeros, "generation": f.generation, "batch_root": hex(&f.batch_root), "r": hex(&r),
            "signature": hex(&signature), "seal": result,
        }));
    };
    // The envelope is 196 bytes longer than its payload, before padding.
    const OVERHEAD: usize = 78 + 38 + 64 + 16;
    case("n = 0 is refused", 0, [0; 32], 10);
    case("n = 1 with a prev that is not zeros is refused", 1, [1; 32], 10);
    case("n = 2 with a prev of zeros is sealed: only the first batch is held to it", 2, [0; 32], 10);
    case("unpadded length 2^24 - 1 pads to 16 MiB exactly: sealed", 3, [7; 32], (1 << 24) - 1 - OVERHEAD);
    case("unpadded length 2^24 is already a class, 16 MiB: sealed", 3, [7; 32], (1 << 24) - OVERHEAD);
    case("unpadded length 2^24 + 1 pads to 16 MiB + 512 KiB: refused", 3, [7; 32], (1 << 24) + 1 - OVERHEAD);
    file(
        "envelope-seal",
        "§5.1, §13.3: the writer's refusals at seal. A payload is given as a count of zero bytes; the sealed result is given as its length and SHA-256, since an envelope at the 16 MiB boundary is too long for a vector. The signature is not verified here.",
        v,
    )
}

// ---- recovery.json: §8.1, §8.2 --------------------------------------------------------------------------------

fn recovery_vectors() -> Value {
    let mut v = vec![];
    let typing = [
        ("the shown form", "ABCDE-FGHJK-MNPQR-STVWX-YZ012"),
        ("lower case", "abcde-fghjk-mnpqr-stvwx-yz012"),
        ("no hyphens", "ABCDEFGHJKMNPQRSTVWXYZ012"),
        ("spaces, a tab and a line break between groups", "ABCDE FGHJK\tMNPQR\nSTVWX  YZ012 "),
        ("a form feed and a carriage return", "ABCDE\u{c}FGHJK\rMNPQR-STVWX-YZ012"),
        ("O reads as 0, and I and L as 1", "OILoil-0000000000-1111111111-OOOOO-LLLLL"),
        ("the same code with O, I, L spelled 0, 1, 1", "011011-0000000000-1111111111-00000-11111"),
        ("U is not in the alphabet", "ABCDE-FGHJK-MNPQR-STVWX-YZ01U"),
        ("lower-case u is not either", "ABCDE-FGHJK-MNPQR-STVWX-YZ01u"),
        ("24 symbols", "ABCDE-FGHJK-MNPQR-STVWX-YZ01"),
        ("26 symbols", "ABCDE-FGHJK-MNPQR-STVWX-YZ0123"),
        ("empty", ""),
        ("a vertical tab is not ASCII whitespace", "ABCDE\u{b}FGHJK-MNPQR-STVWX-YZ012"),
        ("a no-break space is not ASCII whitespace", "ABCDE\u{a0}FGHJK-MNPQR-STVWX-YZ012"),
        ("an en dash is not a hyphen-minus", "ABCDE\u{2013}FGHJK-MNPQR-STVWX-YZ012"),
        ("a full-width O does not fold", "\u{ff2f}BCDE-FGHJK-MNPQR-STVWX-YZ012"),
        ("an underscore", "ABCDE_FGHJK-MNPQR-STVWX-YZ012"),
        ("a long s upper-cases to S in Unicode, and does not fold", "ABCDE-FGHJK-MNPQR-\u{17f}TVWX-YZ012"),
        ("a dotless i upper-cases to I in Unicode, and does not fold", "ABCDE-FGHJK-MNPQR-STVWX-YZ0\u{131}2"),
    ];
    for (name, input) in typing {
        let expect = match recovery::Code::parse(input) {
            Ok(code) => {
                json!({ "stored_form": hex(&code.stored_form()), "stored_text": String::from_utf8(code.stored_form().to_vec()).unwrap() })
            }
            Err(e) => json!({ "error": err_name(e) }),
        };
        v.push(json!({ "name": name, "op": "parse", "input": input, "expect": expect }));
    }
    let random = recovery::Code::generate(&mut Script::one(&seed::<25>("recovery code entropy")));
    let codes = [
        ("a code from a fixed seed", random),
        ("the smallest code, c = 0", recovery::Code::parse("00000-00000-00000-00000-00000").unwrap()),
        (
            "the largest code, c = 2^125 - 1: the top 3 bits of c's 16 bytes are zero",
            recovery::Code::parse("ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ").unwrap(),
        ),
        ("the first symbol alone is most significant", recovery::Code::parse("10000-00000-00000-00000-00000").unwrap()),
    ];
    for (name, code) in codes {
        let d = code.derive();
        v.push(json!({
            "name": name, "op": "derive", "input": code.display(), "stored_form": hex(&code.stored_form()), "c": hex(d.c()),
            "prk_r": hex(d.prk()), "sign_seed": hex(d.sign_seed()), "r_public": hex(d.r_public()), "hpke_ikm": hex(d.hpke_ikm()),
            "rh_secret": hex(d.rh_secret()), "rh_public": hex(d.rh_public()),
        }));
    }
    file(
        "recovery",
        "§8.1, §8.2: 'parse' reads typed input into the stored form (25 upper-case ASCII bytes) or refuses it; 'derive' gives c (16 bytes, big-endian), the PRK, R's seed and public key, and RH's input and key pair (secret as RFC 7748 §5 clamps it).",
        v,
    )
}

/// Every vector file, by name.
pub fn all() -> Vec<(&'static str, Value)> {
    let mut files = vec![
        ("generation.json", generation()),
        ("object.json", object()),
        ("hpke.json", hpke()),
        ("x25519-key.json", x25519()),
        ("sec1.json", sec1()),
        ("ecdsa-p256.json", ecdsa_vectors()),
        ("ed25519.json", ed25519()),
        ("size-class.json", size_class()),
        ("envelope.json", envelope_vectors()),
        ("envelope-seal.json", envelope_seal_vectors()),
        ("recovery.json", recovery_vectors()),
    ];
    files.extend(super::vecgen_log::all());
    files.extend(super::vecgen_wire::all());
    files.extend(super::vecgen_cart::all());
    files.extend(super::vecgen_v3::all());
    files.extend(super::vecgen_cart_v3::all());
    files
}

pub fn render(value: &Value) -> String {
    let mut text = serde_json::to_string_pretty(value).unwrap();
    text.push('\n');
    text
}
