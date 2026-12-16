//! §4.2, §7.3: the crossover's `j` derives only from a relay cart id in its exact form, so one account cannot found two
//! vaults for one relay cart by writing its id two ways.

mod common;

use aeyo_vault::cart::keys::JoinValue;
use common::vecgen_cart_envelope::account_root;

const ID: &str = "0f8a3c5e-1b2d-4e6f-9a0b-c1d2e3f40516";

#[test]
fn only_the_exact_lower_case_id_derives_a_join_value() {
    let root = account_root("relay id");
    let j = JoinValue::for_relay(&root, ID).expect("the exact form");
    assert!(j == JoinValue::for_relay(&root, ID).unwrap(), "one id, one j");

    let refused = [
        ID.to_uppercase(),
        ID.replacen('f', "F", 1),
        ID.replacen('-', "", 1),
        ID.replacen('-', "0", 1),
        ID[1..].to_string(),
        format!("{ID}0"),
        format!("{{{ID}}}"),
        ID.replacen('a', "g", 1),
        ID.replace('-', "_"),
        String::new(),
    ];
    for text in &refused {
        assert!(JoinValue::for_relay(&root, text).is_none(), "{text:?} is not the relay's form");
    }
}
