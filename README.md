# Aeyo vault protocol: the published half

How Aeyo's apps keep a person's private data in sync without Aeyo, or anyone else, being able to read it. This
repo holds the part a privacy claim cannot be checked without:
- **the protocol spec:** the wire format, sealing, keys, pairing, recovery, and the vault service's API;
- **the sealing code,** in part: the crate `aeyo-vault`, which decides what leaves a person's device. It has the keys of
  §4; the batch envelope of §5; the membership log of §6 (entries, slots, the log as state, and the verdicts of the
  service and of a member); pairing, §7, with the pairing check (`pairing::check`) and the link prefix (`pairing::QR_PREFIX`); the
  recovery code of §8.1 and §8.2; §13.1 and §13.2, the encodings and the
  signing of a request, the code's included (`request::sign_code`); and §13.3's bodies (`wire`). It also writes the
  log's entries (`writer`): a genesis, a change or an erase, from the log's state and an intent, wrapping a secret only
  to a key the state or a scanned QR code gives; the caller signs in a second step, since a device signs with a platform
  key; and `rules` holds what a writer decides from the state (which devices a removal removes, whether the writer
  stops, whether a rotation is due). It does not yet have the service's endpoints (§10, §13.3), the attestation (§9) or
  recovery's steps (§8.3). Its test vectors pin the bytes. What its types promise:
  - **A log is trusted only from an anchor the device holds:** the entry its pairing message carries, its own last
    applied entry, or the code's R. A `State` comes only from that fold (`open_log` is the same fold, with the
    generations and names its reader opens), from a member's verdict on the next entry, or from the writer's own entry;
    a device keeps its log's bytes and its head's hash, never a `State`.
  - **A key reaches a seal from a checked place only.** A secret is wrapped to a key the state holds, to a parsed QR
    code's key, or to the writer's own; a batch is sealed under the keys of a generation whose secret the crate drew or
    opened and checked against its commitment. A `Qr`, a `Derived`, a `NewDevice` and an `EntrySecrets` are made only by
    the act that gives their keys their provenance.
  - **The crate draws every random value itself,** from one RNG argument, afresh for each object, a retry's included,
    in an order its documentation fixes. No public function takes a seed.
  - **No id is drawn or carried beside its key.** A device's id, a pairing mailbox's id and a vault's id are each the
    first 16 bytes of a hash of a key (`ids`): the P-256 key, the new device's HPKE key, the code's first R. A value a
    client chose freely is a value no one else can check.
  - **`Debug` prints no secret.** No type that holds one, or the code, shows it in `{:?}`.

  Of format 2 (`CART.md`, a draft), the module `cart` has the keys, ids and derivations of §4, with the rule that names
  the private vault generation the account's root comes from (`cart::keys::root_generation`); the sealed batch envelope
  of §5, snapshot parts and coverage included (`cart::envelope`, `cart::snapshot`); the bytes of §6.2's entry, its hash,
  and its proof and signature verified under a key given (`cart::entry`); slots and the previous secret of §6.3
  (`cart::slot`); the log (`cart::log`): the log as state, folded only from an anchor (the last entry a member applied, a
  founder's genesis among them, the member's own key, a joiner's invite or a crosser's mark), §6.1's drop rules, §6.4's
  service verdict, §6.5's member verdict, a removed member's check of its own removal, and the opened log
  (`cart::log::open_log`), which gives a member or an invite every generation's keys it reaches, the walk back of §4.2
  included; the writer of each kind of entry (`cart::writer`), which signs and proves in one step, since a membership's
  and an invite's keys are software; what a writer decides from the state (`cart::rules`: which memberships a removal
  removes, whether the writer stops, whether a rotation is due, which invites have expired); the request signature of
  §9.2, with the key a genesis body adds (`cart::request`); the lookup's body of §9.3, its one body of its own, the
  others being format 1's `wire` (`cart::wire`); and the link and QR code text of §7.4 (`cart::link`). A build that
  ships can write, read and seal a cart vault. It does not yet have the procedures of §7 or the service's
  endpoints. What its types promise, besides the above:
  - **A log is trusted only from an anchor the device holds.** A `State` comes only from that fold (`open_log` is the same
    fold, with the generations its reader opens), a member's verdict, or the writer's own entry.
  - **A key reaches a seal from a checked place only.** The writer finds its actor by key in the state, seals each slot to
    the key the log lists for the seat after the entry, and takes only the current generation's keys; a batch is sealed
    only under the keys of its own vault. The walk back, and `GenerationKeys` itself, are the crate's own: a device gets
    them from the writer, the opened log or a member's verdict.
  - **A link is made from its invite entry and its secret, or parsed,** so it cannot carry an anchor a joiner refuses.
  - **A retry shares no draw:** every write draws the new secret and each slot's seed afresh.

⚠️ **Everything in this repo is meant to be published.** The spec was accepted on 2026-10-29, and the repo becomes public when it is released.
So every file added here is written to be read by anyone:
- no merge rules, which are the closed kernel's;
- no service internals beyond the API;
- no secrets.

The line between the two halves is a repo boundary, never a filter.

- `SPEC.md`: the protocol, version 1.
- `CART.md`: the cart vault, format 2: a draft, which no released build writes.
- `CHECK.md`: how anyone can check, with an intercepting proxy, that what their device sends is ciphertext.
- `SECURITY.md`: the audits Aeyo knows of, how one is listed, how to review the code with an AI, the range for
  testing, and where to report a problem.
- `LICENSE`: the Apache License 2.0.
- `Cargo.toml`, `src/`: the crate. No I/O and no clock; the one source of randomness is the RNG a caller passes in. The
  test tools that break the rules above (unchecked constructors, raw sealers, the unanchored fold) are in `vectors`,
  behind the `vectors` cargo feature, which the tests and examples turn on and a build that ships does not.
- `tests/`: the unit tests, the runner for every vector, the check that the vectors regenerate byte for byte, an
  independent recomputation of them from `SPEC.md` and `CART.md` (`independent.rs`), the service's attacks (`attacks.rs`), and a check
  that a build without the feature has none of the test tools (`surface.rs`).
- `vectors/`: the test vectors, JSON with every byte in hex, and `vectors/external/`, other people's test data that the
  primitives are held to. See `vectors/README.md`.

`cargo test` runs everything. `cargo run --example gen_vectors` rewrites the vectors from their fixed seeds.
