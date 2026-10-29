# Aeyo vault protocol: the published half

How Aeyo's apps keep a person's private data in sync without Aeyo, or anyone else, being able to read it. This
repo holds the part a privacy claim cannot be checked without:
- **the protocol spec:** the wire format, sealing, keys, pairing, recovery, and the vault service's API;
- **the sealing code,** in part: the crate `aeyo-vault`, which decides what leaves a person's device. It has the keys of
  §4; the batch envelope of §5; the membership log of §6 (entries, slots, the log as state, and the verdicts of the
  service and of a member); pairing, §7; the recovery code of §8.1 and §8.2; and §13.1 and §13.2, the encodings and the
  signing of a request. It also writes the log's entries (`writer`): a genesis, a change or an erase, from the log's
  state and an intent, wrapping a secret only to a key the state or a scanned QR code gives; the caller signs in a
  second step, since a device signs with a platform key; and `rules` holds what a writer decides from the state (which
  devices a removal removes, whether the writer stops, whether a rotation is due). It does not yet have the service's
  endpoints (§10, §13.3), the attestation (§9) or recovery's steps (§8.3). Its test vectors pin the bytes.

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
