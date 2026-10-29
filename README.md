# Aeyo vault protocol: the published half

How Aeyo's apps keep a person's private data in sync without Aeyo, or anyone else, being able to read it. This
repo holds the part a privacy claim cannot be checked without:
- **the protocol spec:** the wire format, sealing, keys, pairing, recovery, and the vault service's API;
- **the sealing code,** in part: the crate `aeyo-vault`, which decides what leaves a person's device. It has the keys of
  §4, the batch envelope of §5 and the recovery code of §8.1 and §8.2 so far, and its test vectors.

⚠️ **Everything in this repo is meant to be published.** Once the spec is accepted, it becomes a public repo.
So every file added here is written to be read by anyone:
- no merge rules, which are the closed kernel's;
- no service internals beyond the API;
- no secrets.

The line between the two halves is a repo boundary, never a filter.

- `SPEC.md`: the protocol, a draft until it is accepted.
- `CHECK.md`: how anyone can check, with an intercepting proxy, that what their device sends is ciphertext.
- `Cargo.toml`, `src/`: the crate. Pure functions: no I/O, no clock, no randomness. A caller passes in each random value.
- `tests/`: the unit tests, the runner for every vector, and the check that the vectors regenerate byte for byte.
- `vectors/`: the test vectors, JSON with every byte in hex, and `vectors/external/`, other people's test data that the
  primitives are held to. See `vectors/README.md`.

`cargo test` runs everything. `cargo run --example gen_vectors` rewrites the vectors from their fixed seeds.
