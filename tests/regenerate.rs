//! Regenerating the vectors from their seeds leaves every committed file byte for byte as it is.

mod common;

#[test]
fn committed_vectors_are_what_the_generator_writes() {
    for (name, value) in common::vecgen::all() {
        let path = common::vectors_dir().join(name);
        let committed = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{name}: {e}; run the generator"));
        assert!(committed == common::vecgen::render(&value), "{name} differs from the generator's output");
    }
}
