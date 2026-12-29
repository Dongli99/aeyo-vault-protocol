//! §7.6: `rules::listed` names the key the log lists for a membership against the roots its account holds: the current
//! root's, an older root's (a re-key owed, signed by that older key), or one no root derives.

mod common;

use aeyo_vault::cart::{
    keys::{AccountRoot, JoinValue, MemberKeys},
    rules::{self, Listed},
    writer::{self, Plan},
};
use common::{Draws, vecgen_cart_envelope::account_root};

#[test]
fn a_listed_key_is_matched_to_the_root_that_derives_it() {
    let (r0, r1, r2) = (account_root("listed r0"), account_root("listed r1"), account_root("listed r2"));
    let join = JoinValue::restore(&[3; 32]);
    let k0 = MemberKeys::derive(&join, &r0);
    let k1 = MemberKeys::derive(&join, &r1);
    let mut rng = Draws(0);
    let genesis = writer::write(None, &Plan::Genesis { founder: &k0, assistants: None }, &mut rng).unwrap();
    let state = genesis.state();
    let id = *state.members().next().unwrap().id();
    let roots = |rs: &[&AccountRoot]| rs.iter().map(|r| AccountRoot::restore(r.as_bytes())).collect::<Vec<_>>();

    assert_eq!(rules::listed(state, &id, &join, &roots(&[&r0])), Some(Listed::Current(k0.clone())));
    let owed = Listed::Owed { listed: k0.clone(), current: k1.clone() };
    assert_eq!(rules::listed(state, &id, &join, &roots(&[&r0, &r1])), Some(owed.clone()));
    assert_eq!(
        rules::listed(state, &id, &join, &roots(&[&r0, &r2, &r1])),
        Some(owed),
        "any older root, not only the last"
    );
    assert_eq!(
        rules::listed(state, &id, &join, &roots(&[&r1])),
        Some(Listed::Unknown),
        "the root that derived it is gone"
    );
    assert_eq!(rules::listed(state, &id, &join, &roots(&[&r2, &r1])), Some(Listed::Unknown));
    let other = JoinValue::restore(&[4; 32]);
    assert_eq!(rules::listed(state, &id, &other, &roots(&[&r0])), Some(Listed::Unknown), "another membership's join");
    assert_eq!(rules::listed(state, &[9; 16], &join, &roots(&[&r0])), None, "never listed");
    assert_eq!(rules::listed(state, &id, &join, &[]), None, "no root");

    let plan = Plan::Rekey { actor: &k0, successor: &k1, generation: genesis.keys().unwrap(), assistants: None };
    let rekeyed = writer::write(Some(state), &plan, &mut rng).unwrap();
    assert_eq!(rules::listed(rekeyed.state(), &id, &join, &roots(&[&r0, &r1])), Some(Listed::Current(k1)));
    assert_eq!(
        rules::listed(rekeyed.state(), &id, &join, &roots(&[&r0])),
        Some(Listed::Unknown),
        "a sibling's root unapplied"
    );
}
