//! The sealing code of the Aeyo vault protocol (`SPEC.md`, version 1).
//!
//! Every function here is pure: no I/O, no clock, no randomness. A caller draws each random value the spec
//! names (a generation secret, an object's `r`, an HPKE ephemeral seed, a code's symbols) and passes it in, so a
//! test vector fixes every input and the output is the same on every platform.

#![forbid(unsafe_code)]

pub mod aead;
pub mod b64;
pub mod derive;
pub mod ecdsa;
pub mod eddsa;
pub mod entry;
pub mod envelope;
pub mod error;
pub mod hpke_seal;
pub mod keys;
pub mod log;
pub mod pairing;
pub mod recovery;
pub mod request;
pub mod rules;
pub mod slot;
pub mod writer;

pub use error::Error;
