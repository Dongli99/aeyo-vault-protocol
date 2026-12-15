#![allow(dead_code)]

use serde_json::Value;
use std::path::PathBuf;

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex: {s}");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

pub fn unhex_n<const N: usize>(s: &str) -> [u8; N] {
    unhex(s).try_into().unwrap_or_else(|v: Vec<u8>| panic!("expected {N} bytes, got {}", v.len()))
}

pub fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors")
}

pub fn load(relative: &str) -> Value {
    let path = vectors_dir().join(relative);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

pub fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("missing string {key} in {v}"))
}
pub mod vecgen;
pub mod vecgen_cart;
pub mod vecgen_cart_envelope;
pub mod vecgen_cart_log;
pub mod vecgen_log;
pub mod vecgen_wire;

/// A log state as the vectors give it.
pub fn state_json(st: &aeyo_vault::log::State) -> Value {
    let list = |items: Vec<String>| Value::Array(items.into_iter().map(Value::String).collect());
    serde_json::json!({
        "entries": st.entries(),
        "head_hash": hex(st.head_hash()),
        "generation": st.generation(),
        "commitments": list(st.commitments().iter().map(|c| hex(c)).collect()),
        "members": st.members().iter().map(|m| serde_json::json!({ "id": hex(&m.id), "p256": hex(&m.p256), "hpke": hex(&m.hpke) })).collect::<Vec<_>>(),
        "code": st.code().map(|c| serde_json::json!({ "signing": hex(&c.signing), "hpke": hex(&c.hpke) })),
        "listed_ids": list(st.listed_ids().iter().map(|i| hex(i)).collect()),
        "listed_p256": list(st.listed_p256().iter().map(|k| hex(k)).collect()),
        "erased": st.erased(),
    })
}

/// A service verdict as the vectors give it.
pub fn reject_json(r: &aeyo_vault::log::Reject) -> Value {
    serde_json::json!({ "status": r.status(), "reason": r.reason() })
}

/// An RNG that replays a script: each `fill_bytes` call takes the next chunk, which must be exactly as long as the
/// call asks, so a change of the crate's draw order or of a draw's length fails here rather than shifting a byte.
pub struct Script {
    chunks: std::collections::VecDeque<Vec<u8>>,
}

impl Script {
    pub fn new<I: IntoIterator<Item = Vec<u8>>>(chunks: I) -> Script {
        Script { chunks: chunks.into_iter().collect() }
    }

    /// One draw.
    pub fn one(chunk: &[u8]) -> Script {
        Script::new([chunk.to_vec()])
    }

    /// Every chunk has been drawn.
    pub fn assert_drained(&self) {
        assert!(self.chunks.is_empty(), "{} chunk(s) of the script were never drawn", self.chunks.len());
    }
}

impl rand_core::TryRng for Script {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        panic!("the crate draws bytes with fill_bytes only")
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        panic!("the crate draws bytes with fill_bytes only")
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let chunk = self.chunks.pop_front().expect("the crate drew more than the script holds");
        assert_eq!(chunk.len(), dst.len(), "the crate drew {} bytes where the script holds {}", dst.len(), chunk.len());
        dst.copy_from_slice(&chunk);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for Script {}
