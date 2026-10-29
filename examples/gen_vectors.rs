//! Writes `vectors/*.json`. Run it with `cargo run --example gen_vectors`; `tests/regenerate.rs` fails on any
//! difference between what this writes and what is committed.

#[path = "../tests/common/mod.rs"]
mod common;

fn main() {
    let dir = common::vectors_dir();
    for (name, value) in common::vecgen::all() {
        let path = dir.join(name);
        std::fs::write(&path, common::vecgen::render(&value)).expect("write a vector file");
        println!("wrote {}", path.display());
    }
}
