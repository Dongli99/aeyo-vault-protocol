//! Format 2 (`CART.md`): the cart vault, whose members are accounts. Here are its keys (§4), the sealed batch envelope
//! (§5) with its snapshot parts, the membership log's entry (§6.2), its slots (§6.3) and its rules (§6.1, §6.4, §6.5),
//! its writer and the rules it decides by (§7.7), the request signature (§9.2), the lookup's body (§9.3) and the link
//! (§7.4).
//!
//! **What a device does is public;** the raw derivations are the crate's own, public only behind `vectors`, as format
//! 1's are. Format 2 shares format 1's primitives and no label: every label of this module starts `"aeyo-cart/2 "`.

mod cursor;
pub mod derive;
pub mod entry;
pub mod envelope;
pub mod ids;
pub mod keys;
pub mod link;
pub mod log;
pub mod request;
pub mod rules;
pub mod slot;
pub mod snapshot;
pub mod wire;
pub mod writer;
