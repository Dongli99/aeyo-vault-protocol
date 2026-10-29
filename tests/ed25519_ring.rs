//! Measures what `ring` 0.17's Ed25519 verifier does with the twelve edge cases, so that §4.6's claim about it
//! rests on a run: it checks `S < L` and a canonical `R`, makes no small-order check, and no canonical check on `A`.

mod common;

use common::*;
use ring::signature::{ED25519, UnparsedPublicKey};

#[test]
fn ring_verdicts_on_the_edge_cases() {
    let cases = load("external/ed25519-speccheck-cases.json");
    let verdicts: Vec<bool> = cases
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            let sig = unhex(s(c, "signature"));
            UnparsedPublicKey::new(&ED25519, unhex(s(c, "pub_key"))).verify(&unhex(s(c, "message")), &sig).is_ok()
        })
        .collect();
    println!("ring accepts: {verdicts:?}");
    // Accepted: 0, 1, 2 and 3, so ring makes no small-order check on A or R (0 to 2 hold a point of small order);
    // and 11, a non-canonical A, so it makes no canonical check on A. Refused: 4 and 5 by the cofactorless
    // equation, 6 and 7 by S >= L, 8 and 9 by a non-canonical R, and 10 by its equation.
    assert_eq!(verdicts, [true, true, true, true, false, false, false, false, false, false, false, true]);
}
