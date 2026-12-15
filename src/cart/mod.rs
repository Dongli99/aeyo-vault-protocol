//! Format 2 (`CART.md`): the cart vault, whose members are accounts. Here are its keys (§4), the request signature
//! (§9.2) and the link (§7.4).
//!
//! **What a device does is public;** the raw derivations are the crate's own, public only behind `vectors`, as format
//! 1's are. Format 2 shares format 1's primitives and no label: every label of this module starts `"aeyo-cart/2 "`.

pub mod derive;
pub mod ids;
pub mod keys;
pub mod link;
pub mod request;
