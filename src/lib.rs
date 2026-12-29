//! The sealing code of the Aeyo vault protocol: version 1 (`SPEC.md`), its draft version 3 for a vault with an
//! assistant, and in `cart`, format 2's (`CART.md`).
//!
//! Every function here is deterministic given its inputs and its RNG argument: no I/O, no clock. **The crate draws every
//! random value itself, from the `rng` argument, afresh for each object, a retry's included.** A caller passes one
//! `&mut impl CryptoRng`, the platform's CSPRNG, and a test passes a replaying one, so a vector fixes every draw and
//! the output is the same on every platform. Each draw is one `fill_bytes` call of the length shown, and the order in
//! which a function draws is part of its contract:
//!
//! | Function | Draws, in order |
//! |---|---|
//! | `pairing::NewDevice::generate` | the HPKE key's seed (32) |
//! | `pairing::Offer::draw` | `s` (32) |
//! | `recovery::Code::generate` | the 25 symbols' bytes (25) |
//! | `writer::write` | `G_new`, or in version 3 `U_new` (32), then each slot's HPKE seed (32), the code's slot first, then the members' in ascending id; an erase draws nothing |
//! | `pairing::seal_pairing` | the HPKE seed (32) |
//! | `envelope::seal_batch`, `seal_assistant_batch` | `r` (32) |
//! | `cart::keys::InviteSecret::draw` | `s` (32) |
//! | `cart::keys::draw_lane` | the lane (16), or the last 8 bytes of an assistant's |
//! | `cart::envelope::seal_batch`, `seal_assistant_batch` | `r` (32) |
//! | `cart::writer::write` | `G_new` (32), then each slot's HPKE seed (32), in ascending label order; an erase draws nothing |
//!
//! **A key reaches a seal from a checked place only.** A secret is wrapped to a key a `log::State` holds, to a parsed QR
//! code's key, or to the writer's own; a batch is sealed under `derive::GenerationKeys`, which only the crate makes, from
//! a secret it drew or opened and checked against the log's commitment; what only a full device may do takes
//! `derive::UpperKeys`, made the same way, which no assistant's reading gives. A `State` is made only by an anchored fold
//! (`log::State::fold`, or `log::open_log`, which is that fold with what its reader opens), a member's verdict, or the
//! writer's own entry, and a `cart::log::State` likewise. The test tools that break these rules live in `vectors`, behind
//! the `vectors` cargo feature, which the tests and examples turn on and a build that ships does not.
//! With it off, the primitives (`aead`, `ecdsa`, `eddsa`, `hpke_seal`, `keys`) and the raw derivations are the crate's
//! own, and the public API is what a device does: write, verdict, fold, open a log, join, seal a batch, sign a request,
//! and read and write the bodies of §13.3 (`wire`).

#![forbid(unsafe_code)]

#[cfg(feature = "vectors")]
pub mod aead;
#[cfg(not(feature = "vectors"))]
mod aead;
pub mod b64;
pub mod cart;
pub mod derive;
#[cfg(feature = "vectors")]
pub mod ecdsa;
#[cfg(not(feature = "vectors"))]
mod ecdsa;
#[cfg(feature = "vectors")]
pub mod eddsa;
#[cfg(not(feature = "vectors"))]
mod eddsa;
pub mod entry;
pub mod envelope;
pub mod error;
#[cfg(feature = "vectors")]
pub mod hpke_seal;
#[cfg(not(feature = "vectors"))]
mod hpke_seal;
pub mod ids;
#[cfg(feature = "vectors")]
pub mod keys;
#[cfg(not(feature = "vectors"))]
mod keys;
pub mod log;
pub mod pairing;
pub mod recovery;
pub mod request;
pub mod rules;
pub mod slot;
#[cfg(feature = "vectors")]
pub mod vectors;
pub mod wire;
pub mod writer;

pub use error::Error;
